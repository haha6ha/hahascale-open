//! A sign-in, its ticket and its bridge process. Methods block, so the service calls them from its loop.
use crate::{
    api::{address, invalid, lock, problem, Control, Device, Fail, Flag, Login, SITE},
    core::{self, ExitDirectory, PathReports, Route, LINE},
    system,
    text::{is_hex, is_id, L},
};
use hahascale_runtime::Identity;
use std::{
    collections::HashSet,
    io::{Read, Write},
    os::fd::{AsRawFd, BorrowedFd, OwnedFd},
    os::unix::net::UnixStream,
    path::PathBuf,
    process::{Child, ChildStdin, Stdio},
    sync::{
        mpsc::{sync_channel, Receiver, SyncSender},
        Arc, Mutex, Weak,
    },
    thread,
    time::Duration,
};

pub enum Event {
    Line(String),
    /// A connection that had been established is gone.
    Closed,
}
enum Command {
    Text(String),
    /// A TUN descriptor for the next ADAPTER command.
    Tun(OwnedFd),
}

/// One bridge process, never reused across reconnects.
struct Run {
    api: Arc<Control>,
    ready: Flag,
    closed: Flag,
    child: Mutex<Option<Child>>,
    m: Mutex<RunState>,
}
#[derive(Default)]
struct RunState {
    commands: Option<SyncSender<Command>>,
    shared: Vec<Device>,
    direct: HashSet<String>,
    direct_exits: HashSet<String>,
    exit: Option<String>,
    exit_mode: Option<String>,
    paths: PathReports,
    keys: Option<Identity>,
    can_share: bool,
    share: bool,
    pending: Option<bool>,
    generation: u64,
    closing: bool,
    keep: bool,
    notify: bool,
    device: String,
    ip: String,
}

#[derive(Default)]
struct State {
    current: Option<Arc<Run>>,
    paused: Option<Arc<Control>>,
    disposed: bool,
    persistent: bool,
    wants: bool,
    saved_until: i64,
    /// The account that the controller verified, for its stored consent.
    owner: Option<(u64, String)>,
    always_share: bool,
}

/// Lock order: state first, then the data of a run.
struct Inner {
    events: Box<dyn Fn(Event) + Send + Sync>,
    bridge: PathBuf,
    folder: PathBuf,
    state: Mutex<State>,
}
pub struct Session(Arc<Inner>);

fn bridge_error() -> Fail {
    Fail::Problem(
        L(
            "组网组件无法建立连接，请检查网络及程序文件。",
            "Can't start the tunnel. Check your network and the application files.",
        )
        .into(),
    )
}
fn not_connected() -> Fail {
    Fail::Problem(L("请先连接 haha VPN。", "Connect to haha VPN first.").into())
}
fn valid_line(line: &str) -> bool {
    let mut fields = line.split('\t');
    let name = fields.next().unwrap_or("");
    line.len() <= LINE
        && !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_uppercase())
        && !matches!(name, "OPEN" | "IDENTITY" | "KNOWN")
        && fields.all(|f| !f.is_empty() && f.bytes().all(|b| (b' '..=b'~').contains(&b)))
}

impl Run {
    fn new(api: Arc<Control>, keep: bool) -> Arc<Self> {
        Arc::new(Self {
            api,
            ready: Flag::default(),
            closed: Flag::default(),
            child: Mutex::default(),
            m: Mutex::new(RunState {
                keep,
                ..RunState::default()
            }),
        })
    }
    fn closing(&self) -> bool {
        lock(&self.m).closing
    }
    fn put(&self, commands: impl IntoIterator<Item = Command>) -> Result<(), Fail> {
        let m = lock(&self.m);
        let sender = m.commands.as_ref().ok_or_else(not_connected)?;
        for command in commands {
            if sender.try_send(command).is_err() {
                return problem(L(
                    "组网通道繁忙，请稍后重试。",
                    "Tunnel busy. Try again shortly.",
                ));
            }
        }
        Ok(())
    }
}

impl Session {
    pub fn new(
        bridge: PathBuf,
        folder: PathBuf,
        events: Box<dyn Fn(Event) + Send + Sync>,
    ) -> Self {
        Self(Arc::new(Inner {
            events,
            bridge,
            folder,
            state: Mutex::default(),
        }))
    }

    // -- state ---------------------------------------------------------------
    fn current(&self) -> Option<Arc<Run>> {
        lock(&self.0.state).current.clone()
    }
    fn with<T>(&self, read: impl FnOnce(&RunState) -> T) -> Option<T> {
        self.current().map(|run| read(&lock(&run.m)))
    }
    pub fn ip(&self) -> String {
        self.with(|m| m.ip.clone()).unwrap_or_default()
    }
    /// Account and device of a live, verified connection.
    pub fn binding(&self) -> Option<String> {
        let run = self.current()?;
        let m = lock(&run.m);
        let account = run.api.account();
        (!m.closing
            && m.keep
            && !run.api.expired()
            && is_id(&m.device)
            && is_id(&account)
            && address(&m.ip))
        .then(|| format!("{account}/{}", m.device))
    }
    /// None until the bridge has reported.
    pub fn udp(&self) -> Option<bool> {
        self.with(|m| match m.paths.overall.as_str() {
            "" | "CHECK" => None,
            other => Some(other != "NOUDP"),
        })?
    }
    pub fn path(&self, ip: &str) -> Route {
        self.with(|m| m.paths.get(ip, m.direct.contains(ip)))
            .unwrap_or_else(|| PathReports::default().get(ip, false))
    }
    /// Whether the key of this device changed, and the safety code.
    pub fn safety(&self, ip: &str) -> Option<(bool, String)> {
        self.with(|m| m.paths.keys.get(ip).cloned())?
    }
    /// "DIRECT", "RELAY", or empty while nothing confirms the way.
    pub fn exit_path(&self, ip: &str) -> &'static str {
        self.with(|m| {
            if m.exit.as_deref() == Some(ip) {
                match m.exit_mode.as_deref() {
                    Some("DIRECT") => "DIRECT",
                    Some("RELAY") => "RELAY",
                    _ => "",
                }
            } else if m.direct_exits.contains(ip) {
                "DIRECT"
            } else {
                ""
            }
        })
        .unwrap_or("")
    }
    pub fn exit_direct(&self, ip: &str) -> bool {
        self.exit_path(ip) == "DIRECT"
    }
    pub fn share_choice(&self) -> &'static str {
        if lock(&self.0.state).always_share {
            "always"
        } else if self.with(|m| m.share) == Some(true) {
            "once"
        } else {
            "off"
        }
    }
    pub fn shared_devices(&self) -> Vec<Device> {
        self.with(|m| m.shared.clone()).unwrap_or_default()
    }
    /// The live sign-in, connected or not.
    pub fn api(&self) -> Option<Arc<Control>> {
        let state = lock(&self.0.state);
        let api = state.paused.clone().or_else(|| {
            let run = state.current.as_ref()?;
            let m = lock(&run.m);
            (m.keep && !m.closing).then(|| run.api.clone())
        })?;
        (!state.disposed && !api.expired()).then_some(api)
    }
    pub fn has_login(&self) -> bool {
        self.api().is_some()
    }
    pub fn username(&self) -> String {
        self.api().map(|a| a.username()).unwrap_or_default()
    }
    pub fn wants(&self) -> bool {
        lock(&self.0.state).wants
    }

    // -- saved sign-in -------------------------------------------------------
    fn track(&self) -> Arc<Control> {
        let api = Arc::new(Control::new());
        let (inner, id) = (Arc::downgrade(&self.0), api.id);
        api.on_renewed(Box::new(move || {
            if let Some(inner) = inner.upgrade() {
                inner.renewed(id);
            }
        }));
        api
    }
    pub fn restore(&self) -> bool {
        let mut state = lock(&self.0.state);
        if state.disposed || state.current.is_some() || state.paused.is_some() {
            return false;
        }
        let Some(login) = core::read_login(&self.0.folder) else {
            return false;
        };
        let api = self.track();
        api.restore(&login);
        state.persistent = true;
        state.saved_until = login.until;
        state.wants = login.connect;
        state.paused = Some(api);
        true
    }
    pub fn forget(&self) {
        self.0.forget(&mut lock(&self.0.state));
    }

    // -- connect -------------------------------------------------------------
    /// Reconnect with the stored sign-in, or show a code and wait for a browser.
    pub fn open(&self, browser: Option<(&dyn Fn(&str), &Flag)>) -> Result<(), Fail> {
        self.open_with(browser, None)
    }
    /// With an auth key instead of the browser, if there is one.
    pub fn open_with(&self, browser: Option<(&dyn Fn(&str), &Flag)>, key: Option<&str>) -> Result<(), Fail> {
        let run = {
            let mut state = lock(&self.0.state);
            if state.disposed || browser.is_none() != state.paused.is_some() {
                return Err(not_connected());
            }
            if state.current.is_some() {
                return problem(L("请先断开当前连接。", "Disconnect the current session first."));
            }
            let resumed = state.paused.take();
            let run = Run::new(resumed.unwrap_or_else(|| self.track()), browser.is_none());
            state.current = Some(run.clone());
            if browser.is_none() {
                self.0.remember(&mut state, &run.api, true);
            }
            run
        };
        let result = self.start(&run, browser, key);
        if result.is_err() {
            self.0.finish(&run);
        }
        result
    }
    fn start(
        &self,
        run: &Arc<Run>,
        browser: Option<(&dyn Fn(&str), &Flag)>,
        key: Option<&str>,
    ) -> Result<(), Fail> {
        match (browser, key) {
            (None, _) => run.api.validate()?,
            (Some(_), Some(key)) => run.api.key_login(key)?,
            (Some((display, cancel)), None) => run.api.browser_login(display, cancel)?,
        }
        let account = run.api.account();
        let keys = core::keys(&account)?;
        let ticket = run.api.ticket(&core::installation(&account)?, &keys.public())?;
        let field = |key: &str| ticket[key].as_str().unwrap_or_default().to_string();
        let (id, ip, token) = (field("id"), field("ip"), field("token"));
        if run.closing()
            || !is_id(&id)
            || ticket["mtu"] != 1280
            || !address(&ip)
            || !is_hex(&token, 64)
        {
            return Err(bridge_error());
        }
        if browser.is_some_and(|(_, cancel)| cancel.is_set()) {
            return Err(Fail::Canceled);
        }
        lock(&run.m).device = id.clone();
        {
            // Only after the controller has verified this account.
            let mut state = lock(&self.0.state);
            if !is_id(&account) {
                return Err(invalid());
            }
            let owner = Some((run.api.id, account.clone()));
            if state.owner != owner {
                state.owner = owner;
                state.always_share = core::read_consent(&self.0.folder, &account);
            }
        }
        // The secret reaches the bridge through its private pipe only.
        let saved = keys.to_text();
        let mut lines = saved.lines();
        let mut open = format!("IDENTITY\t{}\n", lines.next().unwrap_or_default());
        for line in lines {
            open += &format!("KNOWN\t{}\n", line.replace(' ', "\t"));
        }
        // From the first packet on, not only once the server has answered again.
        for line in core::lock_lines(&core::locking(&account)?.0) {
            open += &(line + "\n");
        }
        open += &format!("OPEN\t{token}\t{id}\t{ip}");
        lock(&run.m).keys = Some(keys);
        self.launch(run, open, ip)?;
        if !run.ready.wait(Duration::from_secs(20)) {
            return problem(L("等待组网组件响应超时。", "Tunnel startup timed out."));
        }
        if run.closing() {
            return Err(bridge_error());
        }
        Ok(())
    }
    fn launch(&self, run: &Arc<Run>, open: String, ip: String) -> Result<(), Fail> {
        let failed = |_| bridge_error();
        let (ours, theirs) = UnixStream::pair().map_err(failed)?;
        let mut command = system::unprivileged(&self.0.bridge, &theirs);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let (send, commands) = sync_channel(512);
        let _ = send.try_send(Command::Text(open));
        let mut child = command.spawn().map_err(failed)?;
        drop(theirs);
        let (stdin, stdout) = (child.stdin.take(), child.stdout.take());
        *lock(&run.child) = Some(child);
        let (Some(stdin), Some(stdout)) = (stdin, stdout) else {
            return Err(bridge_error());
        };
        {
            let mut m = lock(&run.m);
            if m.closing {
                drop(m);
                if let Some(mut child) = lock(&run.child).take() {
                    system::end(&mut child, Duration::ZERO);
                }
                return Err(bridge_error());
            }
            m.commands = Some(send);
        }
        let (inner, writer) = (self.0.clone(), run.clone());
        thread::spawn(move || {
            write_commands(&writer, commands, stdin, ours);
            inner.stop(&writer, true);
        });
        let (inner, reader) = (self.0.clone(), run.clone());
        thread::spawn(move || {
            inner.read_events(&reader, stdout, &ip);
            inner.stop(&reader, true);
        });
        Ok(())
    }

    fn connected(&self) -> Result<Arc<Run>, Fail> {
        self.current()
            .filter(|run| !lock(&run.m).ip.is_empty())
            .ok_or_else(not_connected)
    }
    pub fn send(&self, command: &str) -> Result<(), Fail> {
        if !valid_line(command) || command.starts_with("DIRECTSHARE") {
            return problem(L("组网指令无效。", "Invalid tunnel command."));
        }
        self.connected()?.put([Command::Text(command.into())])
    }
    /// Give the bridge its own copy of the TUN descriptor.
    pub fn attach(&self, tun: BorrowedFd) -> Result<(), Fail> {
        let copy = tun.try_clone_to_owned().map_err(|_| bridge_error())?;
        self.connected()?
            .put([Command::Tun(copy), Command::Text("ADAPTER\t1".into())])
    }

    // -- consent -------------------------------------------------------------
    /// "off", "once" or "always".
    pub fn set_consent(&self, choice: &str) -> Result<(), Fail> {
        let mut state = lock(&self.0.state);
        let (Some((owner, account)), Some(run)) = (state.owner.clone(), state.current.clone())
        else {
            return Err(not_connected());
        };
        let (pending, can_share) = {
            let m = lock(&run.m);
            (m.pending.is_some() || m.closing, m.can_share)
        };
        if owner != run.api.id
            || account != run.api.account()
            || run.api.expired()
            || pending
            || choice != "off" && !can_share
        {
            return Err(not_connected());
        }
        let always = choice == "always";
        let saved = always && state.always_share
            || core::write_consent(&self.0.folder, &account, always);
        if !saved && always {
            return Err(not_connected());
        }
        state.always_share = always;
        drop(state);
        let queued = self.0.queue_consent(&run, choice != "off");
        if saved {
            queued
        } else {
            Err(not_connected())
        }
    }

    // -- directory -----------------------------------------------------------
    fn checked<T>(&self, run: &Arc<Run>, result: Result<T, Fail>) -> Result<T, Fail> {
        if run.api.expired() {
            self.0.stop(run, true);
        }
        result
    }
    /// The devices of this account. Those shared by others are kept for shared_devices.
    pub fn devices(&self) -> Result<Vec<Device>, Fail> {
        let run = self.connected()?;
        let rows = self.checked(&run, run.api.devices())?;
        let (me, account) = (run.api.username(), run.api.account());
        let ip = lock(&run.m).ip.clone();
        let (own, shared) = split(rows, &me, &account, &ip);
        let mut m = lock(&run.m);
        if m.closing {
            return Err(not_connected());
        }
        m.shared = shared;
        Ok(own)
    }
    pub fn exit_peers(&self, rows: &[Device]) -> Result<ExitDirectory, Fail> {
        let run = self.connected()?;
        let (device, ip) = {
            let m = lock(&run.m);
            (m.device.clone(), m.ip.clone())
        };
        let reply = self.checked(&run, run.api.exit_peers(&device))?;
        if run.closing() {
            return Err(not_connected());
        }
        let own = rows.iter().map(|d| d.ip.as_str()).chain([ip.as_str()]);
        ExitDirectory::parse(&reply, &own.collect()).ok_or_else(invalid)
    }

    // -- stop ----------------------------------------------------------------
    /// Keep the sign-in and remember that this computer should stay offline.
    pub fn pause(&self) -> Result<(), Fail> {
        let run = {
            let mut state = lock(&self.0.state);
            if let Some(api) = state.paused.clone() {
                self.0.remember(&mut state, &api, false);
                return Ok(());
            }
            let run = state.current.clone().ok_or_else(not_connected)?;
            self.0.remember(&mut state, &run.api, false);
            run
        };
        self.0.finish(&run);
        Ok(())
    }
    /// Close the connection, but connect again at the next start.
    pub fn rest(&self) {
        let run = lock(&self.0.state).current.clone();
        if let Some(run) = run {
            self.0.finish(&run);
        }
    }
    /// Sign out: remove the local record and revoke the server session.
    pub fn disconnect(&self) {
        self.end(false);
    }
    /// The service is quitting. The saved sign-in remains.
    pub fn close(&self) {
        self.end(true);
    }
    fn end(&self, keep: bool) {
        let run = {
            let mut state = lock(&self.0.state);
            if keep {
                state.disposed = true;
            } else {
                self.0.forget(&mut state);
            }
            if let Some(api) = state.paused.take() {
                state.current = Some(Run::new(api, true));
            }
            if let (Some(run), false) = (&state.current, keep) {
                lock(&run.m).keep = false;
            }
            state.current.clone()
        };
        if let Some(run) = run {
            self.0.finish(&run);
        }
    }
}

fn write_commands(
    run: &Run,
    commands: Receiver<Command>,
    mut pipe: ChildStdin,
    adapter: UnixStream,
) {
    // Ends when stop() drops the sender, or when the bridge is gone.
    for command in commands {
        if run.closing() {
            return;
        }
        let done = match command {
            Command::Tun(tun) => system::send_descriptor(&adapter, tun.as_raw_fd()),
            Command::Text(line) => pipe.write_all((line + "\n").as_bytes()),
        };
        if done.is_err() {
            return;
        }
    }
}

impl Inner {
    fn forget(&self, state: &mut State) {
        state.wants = false;
        state.persistent = false;
        state.always_share = false;
        state.saved_until = 0;
        state.owner = None;
        core::clear_login(&self.folder);
    }
    fn renewed(&self, id: u64) {
        let mut state = lock(&self.state);
        let api = state
            .paused
            .clone()
            .or_else(|| state.current.as_ref().map(|r| r.api.clone()));
        let Some(api) = api.filter(|a| a.id == id && !state.disposed && state.persistent) else {
            return;
        };
        if let Some(login) = api.snapshot(state.wants) {
            if login.until != state.saved_until && core::write_login(&self.folder, &login) {
                state.saved_until = login.until;
            }
        }
    }
    fn remember(&self, state: &mut State, api: &Control, connect: bool) {
        if state.persistent && state.wants == connect {
            return;
        }
        state.wants = connect;
        let login: Option<Login> = api.snapshot(connect);
        let saved = login.filter(|l| core::write_login(&self.folder, l));
        state.persistent = saved.is_some();
        state.saved_until = saved.map_or(0, |l| l.until);
        if !state.persistent {
            core::clear_login(&self.folder);
        }
    }

    fn read_events(self: &Arc<Self>, run: &Arc<Run>, mut stdout: impl Read, ip: &str) {
        let (mut buffer, mut data) = (Vec::new(), [0u8; 65536]);
        let mut opened = false;
        while let Ok(n @ 1..) = stdout.read(&mut data) {
            buffer.extend_from_slice(&data[..n]);
            let mut rest = 0;
            while let Some(end) = buffer[rest..].iter().position(|b| *b == b'\n') {
                let raw = buffer[rest..rest + end].trim_ascii_end();
                let line = std::str::from_utf8(raw).unwrap_or("").to_string();
                rest += end + 1;
                // Never show or log child output.
                if run.closing() || !valid_line(&line) {
                    return;
                }
                if opened {
                    if !self.event(run, ip, &line) {
                        return;
                    }
                    continue;
                }
                if line != "READY" {
                    return;
                }
                opened = true;
                let mut state = lock(&self.state);
                {
                    let mut m = lock(&run.m);
                    if m.closing {
                        return;
                    }
                    m.keep = true;
                    m.ip = ip.into();
                }
                self.remember(&mut state, &run.api, true);
                drop(state);
                run.ready.set();
            }
            buffer.drain(..rest);
            if buffer.len() > LINE + 2 {
                return;
            }
        }
    }

    /// False if the bridge broke the protocol.
    fn event(self: &Arc<Self>, run: &Arc<Run>, ip: &str, line: &str) -> bool {
        let fields: Vec<_> = line.split('\t').collect();
        let mut m = lock(&run.m);
        if m.closing {
            return false;
        }
        match fields[..] {
            ["CAPABILITY", "DIRECTSHARE"] => {
                let first = !std::mem::replace(&mut m.can_share, true);
                drop(m);
                let always = {
                    let state = lock(&self.state);
                    state.always_share && state.owner.as_ref().is_some_and(|o| o.0 == run.api.id)
                };
                return !(first && always) || self.queue_consent(run, true).is_ok();
            }
            ["DIRECTSHARE", on @ ("0" | "1")] if m.can_share => {
                if on == "1" && m.pending != Some(true) {
                    return false;
                }
                m.share = on == "1";
                m.pending = None;
                return true;
            }
            ["DIRECTSHARE", ..] => return false,
            ["EXIT", target] => {
                m.exit = (target != ip && address(target)).then(|| target.into());
                m.exit_mode = None;
            }
            ["EXITPATH", target, mode @ ("DIRECT" | "RELAY")] => {
                if m.exit.as_deref() == Some(target) {
                    m.exit_mode = Some(mode.into());
                }
                return true;
            }
            ["KEY", id, key] => {
                let Some(keys) = m.keys.as_mut().filter(|_| is_id(id)) else { return false };
                // The next connection learns it again if it could not be saved.
                return keys.learn_text(id, key) && { core::save_keys(&run.api.account(), keys); true };
            }
            ["PATHS" | "SENT" | "CODE", ..] => {
                m.paths.apply(line, ip);
                return true;
            }
            [kind @ ("DIRECT" | "DIRECTEXIT"), ref peers @ ..] => {
                let found: HashSet<String> = peers.iter().map(|p| p.to_string()).collect();
                if peers.len() > 64
                    || found.len() != peers.len()
                    || peers.iter().any(|p| *p == ip || !address(p))
                {
                    return false;
                }
                if kind == "DIRECT" {
                    m.direct = found;
                } else {
                    m.direct_exits = found;
                }
                return true;
            }
            _ => {}
        }
        drop(m);
        (self.events)(Event::Line(line.into()));
        true
    }

    fn queue_consent(self: &Arc<Self>, run: &Arc<Run>, allow: bool) -> Result<(), Fail> {
        let generation = {
            let mut m = lock(&run.m);
            m.generation += 1;
            if m.share == allow {
                return Ok(());
            }
            m.pending = Some(allow);
            m.generation
        };
        let line = if allow { "DIRECTSHARE\t1" } else { "DIRECTSHARE\t0" };
        if let Err(e) = run.put([Command::Text(line.into())]) {
            if !allow {
                self.stop(run, true);
            }
            lock(&run.m).pending = None;
            return Err(e);
        }
        let (inner, weak): (_, Weak<Run>) = (self.clone(), Arc::downgrade(run));
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(5));
            let Some(run) = weak.upgrade() else { return };
            let late = {
                let m = lock(&run.m);
                m.pending.is_some() && m.generation == generation
            };
            if late {
                inner.stop(&run, true);
            }
        });
        Ok(())
    }

    fn stop(self: &Arc<Self>, run: &Arc<Run>, unexpected: bool) {
        {
            let mut m = lock(&run.m);
            if m.closing {
                return;
            }
            m.closing = true;
            m.notify = unexpected && !m.ip.is_empty();
            m.ip.clear();
            m.commands = None;
        }
        run.ready.set();
        let (inner, run) = (self.clone(), run.clone());
        thread::spawn(move || inner.shutdown(&run));
    }
    fn finish(self: &Arc<Self>, run: &Arc<Run>) {
        self.stop(run, false);
        while !run.closed.wait(Duration::from_secs(60)) {}
    }
    fn shutdown(&self, run: &Arc<Run>) {
        if let Some(mut child) = lock(&run.child).take() {
            system::end(&mut child, Duration::from_secs(1));
        }
        let (keep, notify) = {
            let m = lock(&run.m);
            (m.keep, m.notify)
        };
        let (kept, revoke, disposed) = {
            let mut state = lock(&self.state);
            let mine = state.current.as_ref().is_some_and(|r| Arc::ptr_eq(r, run));
            if run.api.expired() {
                self.forget(&mut state);
            }
            let kept = keep && !state.disposed && !run.api.expired() && mine;
            if kept {
                state.current = None;
                state.paused = Some(run.api.clone());
            }
            (kept, !keep || !state.persistent, state.disposed)
        };
        if !kept {
            if revoke {
                // Closing must still finish if the server cannot be reached.
                let (api, done) = (run.api.clone(), Arc::new(Flag::default()));
                let finished = done.clone();
                thread::spawn(move || {
                    let _ = api.logout();
                    finished.set();
                });
                done.wait(Duration::from_secs(3));
            }
            run.api.dispose();
            let mut state = lock(&self.state);
            if state.current.as_ref().is_some_and(|r| Arc::ptr_eq(r, run)) {
                state.current = None;
            }
        }
        run.closed.set();
        if notify && !disposed {
            (self.events)(Event::Closed);
        }
    }
}

/// The stored sign-in of another account is revoked without connecting.
pub fn revoke(folder: PathBuf) {
    let session = Session::new(PathBuf::new(), folder, Box::new(|_| ()));
    if session.restore() {
        session.disconnect();
    }
}

/// The devices of this account and those that others share with it. Anything else is dropped.
pub fn split(rows: Vec<Device>, me: &str, account: &str, ip: &str) -> (Vec<Device>, Vec<Device>) {
    let mut taken = HashSet::from([ip.to_string()]);
    let (mut own, mut shared) = (Vec::new(), Vec::new());
    let good = |d: &Device| d.tunnel && is_id(&d.id) && address(&d.ip);
    for d in &rows {
        if good(d)
            && !d.shared
            && d.owner == me
            && (d.owner_id.is_empty() || d.owner_id == account)
        {
            taken.insert(d.ip.clone());
            own.push(d.clone());
        }
    }
    for d in rows {
        if good(&d)
            && d.shared
            && !d.owner.trim().is_empty()
            && d.owner.to_lowercase() != me.to_lowercase()
            && d.owner_id != account
            && !d.access.is_empty()
            && (d.access != "none" || d.exit_node)
            && !d.limited
            && !d.owner_blocked
            && taken.insert(d.ip.clone())
        {
            shared.push(d);
        }
    }
    (own, shared)
}
pub fn site_device_page() -> String {
    format!("{SITE}/user/#/device")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lines() {
        for good in ["READY", "EXIT\tnone", "PEERS\t10.203.0.1"] {
            assert!(valid_line(good));
        }
        for bad in ["", "ready", "EXIT\t", "\tA", "OPEN\tx", "IDENTITY\tx", "EXIT\té", &"A".repeat(LINE + 1)] {
            assert!(!valid_line(bad), "{bad}");
        }
    }
}
