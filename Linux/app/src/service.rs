//! The background service behind "hahascale up". Runs as root and needs no desktop.
//!
//! One thread owns the connection and takes jobs from a queue. Each client of the socket has its own thread.
use crate::{
    adapter::{self, Adapter},
    api::{address, lock, problem, Control, Device, Fail, Flag, Login, HOST, VERSION},
    core::{self, Check, ExitDirectory, ExitSelection},
    extras::{Extras, SWITCHES},
    funnel::Funnel,
    say,
    peer::{self, Friends, Inbox},
    remote::{Remote, LISTS},
    session::{self, Event, Session},
    system::send_descriptor,
    shields,
    text::{self, is_hex, L},
};
use hahascale_serve::{cert::{self, Keeper}, lock::{self as locks, Lock, Signer}, release::Source};
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    fs,
    io::{Read, Write},
    os::{
        fd::{AsRawFd, IntoRawFd},
        unix::{fs::PermissionsExt, net::UnixListener, net::UnixStream},
    },
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering},
        mpsc::{channel, Receiver, RecvTimeoutError, Sender},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

pub const SOCKET: &str = "/run/hahascale/service.sock";
const FOLDER: &str = "/var/lib/hahascale/service";
const POLL: Duration = Duration::from_secs(15);
/// The seconds between two attempts to reconnect.
pub const DELAYS: [u64; 7] = [1, 3, 5, 10, 15, 30, 60];
/// An exit chosen for this connection only is given up after this time without an answer.
const ANSWER: Duration = Duration::from_secs(15);
const FIND: Duration = Duration::from_secs(3);
const LINE: usize = 16384;
const INBOX: &str = "inbox";
/// Any local user may ask for these.
const OPEN: [&str; 3] = ["status", "ping", "exits"];
const COMMANDS: [&str; 18] = [
    "up", "set", "down", "logout", "switch", "forget", "adopt", "login", "take", "serve", "drive", "policy", "trust", "funnel", "approve", "lock", "cert", "update",
];

/// The socket. Tests put it elsewhere.
pub fn socket_path() -> PathBuf {
    #[cfg(feature = "fixture")]
    if let Some(path) = std::env::var_os("HAHA_SOCKET") {
        return path.into();
    }
    SOCKET.into()
}
fn folder() -> PathBuf {
    #[cfg(feature = "fixture")]
    if let Some(path) = std::env::var_os("HAHA_FOLDER") {
        return path.into();
    }
    FOLDER.into()
}
fn bridge(engine: &Path) -> PathBuf {
    #[cfg(feature = "fixture")]
    if let Some(path) = std::env::var_os("HAHA_BRIDGE") {
        return path.into();
    }
    engine.join("hahascale-desk")
}

/// Reads one JSON object per line.
pub struct Lines<'a> {
    link: &'a UnixStream,
    rest: Vec<u8>,
    limit: usize,
}
impl<'a> Lines<'a> {
    pub fn new(link: &'a UnixStream, limit: usize) -> Self {
        Self {
            link,
            rest: Vec::new(),
            limit,
        }
    }
    /// None once the other end is closed. A timeout is an error that loses nothing.
    pub fn next(&mut self) -> std::io::Result<Option<Value>> {
        loop {
            if let Some(end) = self.rest.iter().position(|b| *b == b'\n') {
                let line: Vec<_> = self.rest.drain(..=end).collect();
                return Ok(serde_json::from_slice(&line)
                    .ok()
                    .filter(Value::is_object));
            }
            let mut data = [0; 4096];
            let n = self.link.read(&mut data)?;
            if n == 0 || self.rest.len() > self.limit {
                return Ok(None);
            }
            self.rest.extend_from_slice(&data[..n]);
        }
    }
}

/// One connection to the socket.
struct Client {
    link: UnixStream,
    gate: Mutex<()>,
    gone: Flag,
    uid: u32,
}
impl Client {
    fn new(link: UnixStream) -> Option<Self> {
        let mut peer = libc::ucred {
            pid: 0,
            uid: u32::MAX,
            gid: 0,
        };
        let mut size = std::mem::size_of_val(&peer) as libc::socklen_t;
        // SAFETY: the kernel writes at most size bytes into the local structure.
        let done = unsafe {
            libc::getsockopt(
                link.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut peer).cast(),
                &mut size,
            )
        };
        (done == 0).then(|| Self {
            link,
            gate: Mutex::default(),
            gone: Flag::default(),
            uid: peer.uid,
        })
    }
    fn say(&self, value: Value) {
        let _one = lock(&self.gate);
        if (&self.link)
            .write_all(format!("{value}\n").as_bytes())
            .is_err()
        {
            self.gone.set();
        }
    }
    /// The last answer.
    fn done(&self, mut value: Value) {
        value["done"] = true.into();
        self.say(value);
    }
    fn refuse(&self, message: &str) {
        self.done(json!({ "error": message }));
    }
}

type Job = Box<dyn FnOnce(&mut Service) + Send>;
type Done = Result<(), Fail>;

/// What the threads of the clients may see of the service.
struct Shared {
    jobs: Mutex<Sender<Job>>,
    operator: AtomicU32,
    /// While the loop connects, it cannot answer: who waits for the browser, and the status until then.
    login: Mutex<Option<(Option<Arc<Client>>, Value)>>,
    /// An update is on its way. It ends by starting this service again.
    updating: AtomicBool,
}
impl Shared {
    fn job(&self, job: impl FnOnce(&mut Service) + Send + 'static) {
        let _ = lock(&self.jobs).send(Box::new(job));
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Phase {
    Out,
    Login,
    Waiting,
    On,
    Down,
}
#[derive(Clone, Copy, PartialEq)]
enum Exit {
    None,
    Wait,
    Pending,
    On,
    Paused,
    Share,
    Changed,
    /// Gone while it was in use. Public traffic stays blocked until the user decides.
    Revoked,
}
struct Ping {
    client: Arc<Client>,
    ip: String,
    number: String,
    count: u64,
    until_direct: bool,
}

struct Service {
    shared: Arc<Shared>,
    engine: PathBuf,
    folder: PathBuf,
    session: Session,
    /// Events of an earlier session are ignored.
    generation: u64,
    adapter: Option<Adapter>,
    /// Open while the adapter is.
    inbox: Option<Inbox>,
    friends: Friends,
    extras: Extras,
    funnel: Funnel,
    remote: Remote,
    keeper: Keeper,
    /// The lock of the connected account, with the mark that the server gave for it.
    locked: Option<(Lock, Signer)>,
    lock_mark: String,
    /// Entries of "serve" that end with the command that made them, and the ones that they replaced.
    borrowed: Vec<(Arc<Client>, Value)>,
    /// Signs in once, without a browser.
    key: Option<String>,
    /// The user wants the adapter, now or after every start.
    want_adapter: bool,
    always_adapter: bool,
    retry_on: bool,
    retry_after: u64,
    /// Other devices cannot open connections to this one.
    shields: bool,
    auto_update: bool,
    phase: Phase,
    note: String,
    /// Counts the notes, so that a window shows each one once.
    notes: u64,
    next: Option<Instant>,
    rows: Vec<Device>,
    directory: ExitDirectory,
    wanted: Option<ExitSelection>,
    /// Remember the exit after this sign-in.
    keep: bool,
    /// The exit is coming back after an interruption, it was not just chosen.
    awaiting: bool,
    chosen: Instant,
    exit: Exit,
    /// All public traffic goes to the adapter.
    full: bool,
    ping: Option<Ping>,
    finding: Vec<(Arc<Client>, HashSet<String>)>,
}

/// For the parts that the systems share.
fn asking(api: &Control) -> impl Fn(&str, &Value) -> Result<Value, String> + '_ {
    |path, body| api.call(path, Some(body), true).map_err(reason)
}
fn reason(fail: Fail) -> String {
    match fail {
        Fail::Problem(text) => text,
        Fail::Canceled => L("已取消。", "Canceled.").into(),
    }
}
fn not_now() -> String {
    L("暂时无法连接。", "Unable to connect.").into()
}
fn no_firewall() -> &'static str {
    L("无法设置防火墙，请安装 nftables 或 iptables。", "Could not set up the firewall. Install nftables or iptables.")
}
fn interrupted() -> &'static str {
    L("连接中断。", "Connection interrupted.")
}

impl Service {
    fn new(shared: Arc<Shared>, engine: PathBuf, folder: PathBuf) -> Self {
        let always = text::read(&folder, "adapter", 8).is_none_or(|v| v != "off");
        let retry = text::read(&folder, "reconnect", 8).unwrap_or_default();
        let (on, seconds) = retry.split_once(' ').unwrap_or(("1", "5"));
        let friends = Friends::default();
        let extras = Extras::new(&folder, friends.clone());
        let funnel = Funnel::new(&folder);
        let remote = Remote::new(&folder);
        let [shields, auto_update] = ["shields", "auto-update"].map(|name| text::read(&folder, name, 8).is_some());
        Self {
            session: open_session(&shared, &engine, &folder, 0),
            shared,
            engine,
            folder,
            generation: 0,
            adapter: None,
            inbox: None,
            friends,
            extras,
            funnel,
            remote,
            keeper: Keeper::default(),
            locked: None,
            lock_mark: String::new(),
            borrowed: Vec::new(),
            key: None,
            want_adapter: always,
            always_adapter: always,
            retry_on: on != "0",
            retry_after: seconds.parse().ok().filter(|n| DELAYS.contains(n)).unwrap_or(5),
            shields,
            auto_update,
            phase: Phase::Out,
            note: String::new(),
            notes: 0,
            next: None,
            rows: Vec::new(),
            directory: ExitDirectory::default(),
            wanted: None,
            keep: false,
            awaiting: false,
            chosen: Instant::now(),
            exit: Exit::None,
            full: false,
            ping: None,
            finding: Vec::new(),
        }
    }
    fn fresh(&mut self) {
        self.generation += 1;
        self.session = open_session(&self.shared, &self.engine, &self.folder, self.generation);
    }

    // -- loop ----------------------------------------------------------------
    fn run(&mut self, jobs: Receiver<Job>, stopping: &AtomicBool) {
        self.obey();
        if self.session.restore() {
            self.phase = if self.session.wants() { Phase::Waiting } else { Phase::Down };
            self.next = (self.session.wants() && self.retry_on).then(Instant::now);
        }
        while !stopping.load(Ordering::Acquire) {
            let left = self
                .next
                .map_or(Duration::from_secs(3600), |at| at.saturating_duration_since(Instant::now()));
            match jobs.recv_timeout(left) {
                Ok(job) => job(self),
                Err(RecvTimeoutError::Timeout) if self.next.is_some_and(|at| at <= Instant::now()) => {
                    self.tick();
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            self.sync_funnel();
        }
        self.funnel.sync(None);
        self.release_adapter();
        if self.shields {
            shields::lower(); // Nothing is left behind once the adapter is gone.
        }
        self.session.close();
    }
    fn tick(&mut self) {
        self.next = None;
        match self.phase {
            Phase::Waiting => drop(self.connect(None)),
            Phase::On => {
                self.next = Some(Instant::now() + POLL);
                let _ = self.poll();
            }
            _ => {}
        }
    }

    // -- connection ----------------------------------------------------------
    /// With the stored sign-in, or for a client that shows the code for the browser.
    fn connect(&mut self, browser: Option<&Arc<Client>>) -> Done {
        let result = match browser {
            None => {
                let mut status = self.snapshot();
                status["state"] = "connecting".into();
                *lock(&self.shared.login) = Some((None, status));
                let result = self.session.open(None);
                *lock(&self.shared.login) = None;
                result
            }
            Some(client) => {
                *lock(&self.shared.login) = Some((Some(client.clone()), self.snapshot()));
                let show = |code: &str| {
                    client.say(json!({"code": code, "url": session::site_device_page()}));
                };
                let result = self.session.open_with(Some((&show, &client.gone)), self.key.take().as_deref());
                *lock(&self.shared.login) = None;
                result
            }
        };
        if let Err(e) = result {
            let Fail::Problem(message) = &e else {
                self.phase = Phase::Out;
                return Err(e);
            };
            if self.session.has_login() && self.session.wants() {
                self.retry(message);
            } else if browser.is_none() && !self.session.has_login() {
                self.sign_in_lost(interrupted());
            } else {
                self.signed_out(message);
            }
            return Err(e);
        }
        self.phase = Phase::On;
        self.remote.fresh();
        (self.locked, self.lock_mark) = (core::locking(&self.account()).ok(), String::new());
        self.note.clear();
        if self.wanted.is_none() {
            let binding = self.session.binding().unwrap_or_default();
            self.wanted = ExitSelection::load(&self.folder, &binding, &self.session.ip());
            self.keep = self.wanted.is_some();
        }
        self.suspend_exit();
        if browser.is_some() || self.always_adapter {
            self.want_adapter = self.always_adapter;
        }
        self.open_adapter();
        self.next = Some(Instant::now() + POLL);
        let _ = self.poll(); // Connected. The next poll tries again.
        Ok(())
    }
    fn say_note(&mut self, note: &str) {
        self.note = note.into();
        self.notes += 1;
    }
    /// Wait for the next attempt, or for the user if automatic ones are off.
    fn retry(&mut self, reason: &str) {
        self.phase = Phase::Waiting;
        self.schedule();
        let more = say!(" {} 秒后自动重试。", " {}s until retry.", self.retry_after);
        self.say_note(&(reason.to_string() + if self.next.is_some() { &more } else { "" }));
    }
    fn schedule(&mut self) {
        self.next = self.retry_on.then(|| Instant::now() + Duration::from_secs(self.retry_after));
    }
    fn set_retry(&mut self, on: bool, seconds: u64) {
        (self.retry_on, self.retry_after) = (on, seconds);
        if !text::write(&self.folder, "reconnect", Some(&format!("{} {seconds}", u8::from(on)))) {
            self.say_note(L("无法保存设置，仅在本次运行生效。", "Couldn't save. This change applies until the service restarts."));
        }
        // A connection that the user ended stays down.
        if self.phase == Phase::Waiting {
            self.schedule();
        }
    }
    fn lost(&mut self) {
        if self.phase != Phase::On {
            return;
        }
        self.end_ping();
        let blocked = self.full;
        self.release_adapter();
        self.forget_peers();
        let mut reason = interrupted().to_string();
        if blocked {
            reason += L(" 远端出口已断开，设备可能恢复本机网络。", " Remote exit disconnected. Local routing may resume.");
        }
        if self.session.has_login() {
            self.retry(&reason);
        } else {
            self.sign_in_lost(&reason);
        }
    }
    fn sign_in_lost(&mut self, reason: &str) {
        self.signed_out(&(reason.to_string() + L(" 请重新登录。", " Sign in again.")));
    }
    fn signed_out(&mut self, note: &str) {
        self.release_adapter();
        self.wanted = None;
        self.forget_peers();
        self.phase = Phase::Out;
        self.say_note(note);
        self.want_adapter = self.always_adapter;
        self.next = None;
    }
    fn forget_peers(&mut self) {
        self.rows.clear();
        self.directory = ExitDirectory::default();
        self.suspend_exit();
    }
    /// The chosen exit returns with the connection. An unsaved offer of the own exit does not.
    fn suspend_exit(&mut self) {
        if !self.keep && self.wanted.as_ref().is_some_and(ExitSelection::provider) {
            self.wanted = None;
        }
        self.awaiting = self.wanted.is_some();
        self.keep &= self.awaiting;
        self.exit = if self.awaiting { Exit::Wait } else { Exit::None };
    }

    // -- adapter -------------------------------------------------------------
    fn open_adapter(&mut self) {
        if self.adapter.is_some() || !self.want_adapter {
            return;
        }
        if self.shields && !shields::raise() {
            if self.note != no_firewall() {
                self.say_note(no_firewall());
            }
            return;
        }
        match Adapter::open(&self.engine.join("hahascale-adapter"), &self.session.ip()) {
            Err(e) if self.note == e.message() => {} // The next poll tries again.
            Err(e) => self.say_note(e.message()),
            Ok(adapter) => {
                if self.session.attach(adapter.tun()).is_ok() {
                    self.adapter = Some(adapter);
                    self.note.clear();
                }
            }
        }
    }
    fn release_adapter(&mut self) {
        self.full = false;
        self.inbox = None;
        self.extras.close();
        if self.adapter.is_some() {
            // The bridge has a copy of the adapter, which would keep it and its route.
            let _ = self.session.send("ADAPTER\t0");
            self.adapter = None;
            for _ in 0..50 {
                if !adapter::present() {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
    fn set_adapter(&mut self, mode: &str) -> Done {
        let (want, always) = match mode {
            "on" => (true, self.always_adapter),
            "always" => (true, true),
            "session" => (self.want_adapter, false),
            _ => (false, false),
        };
        if !want && self.full {
            return problem(L("请先将出口节点改为「无」。", "Select None to stop using the exit first."));
        }
        if want && self.phase == Phase::On && self.adapter.is_none() {
            let before = self.want_adapter;
            self.want_adapter = true;
            self.note.clear();
            self.open_adapter();
            if self.adapter.is_none() {
                self.want_adapter = before;
                return problem(std::mem::take(&mut self.note));
            }
        }
        if always != self.always_adapter {
            if !text::write(&self.folder, "adapter", if always { None } else { Some("off") }) {
                return problem(L("无法保存网卡选择，请检查存储权限。", "Could not save the adapter choice. Check storage access."));
            }
            self.always_adapter = always;
        }
        self.want_adapter = want;
        if !want {
            if self.wanted.as_ref().is_some_and(|w| !w.provider()) {
                self.stop_exit();
            }
            self.release_adapter();
        }
        Ok(())
    }
    /// What the policy of the administrator fixes.
    fn obey(&mut self) {
        let fixed = |name: &str| self.extras.policy.get(name).copied();
        let (shields, update) = (fixed("shields-up"), fixed("auto-update"));
        if let Some(Err(Fail::Problem(e))) = shields.map(|on| {
            if on && self.wanted.as_ref().is_some_and(ExitSelection::provider) {
                self.stop_exit();
            }
            self.set_shields(on)
        }) {
            self.say_note(&e);
        }
        if let Some(on) = update {
            self.auto_update = on;
        }
    }
    /// Without the adapter there is no address that the services could use.
    fn sync_extras(&mut self) {
        if self.adapter.is_some() && self.phase == Phase::On {
            let (ip, api) = (self.session.ip(), self.session.api());
            self.sync_certificate();
            self.extras.sync(&ip, &self.rows, api.as_deref(), self.shields);
            self.extras.note("cert", self.keeper.problem());
        }
    }
    fn own_row(&self) -> Option<&Device> {
        let ip = self.session.ip();
        self.rows.iter().find(|d| d.ip == ip)
    }
    /// Orders or renews the certificate of a public authority, if this device has a name for one.
    fn sync_certificate(&mut self) {
        let Some((id, name)) = self.own_row().map(|d| (d.id.clone(), d.cert_name.clone())) else { return };
        let Some(api) = self.session.api() else { return };
        let (store, shared, label) = (hahascale_links::Store::new(&self.folder.join("certificates")), self.shared.clone(), name.clone());
        let order = move || cert::obtain(&asking(&api), &id, HOST, &label, &store).map(drop);
        self.keeper.check(&self.extras.store, &name, order, move |_| shared.job(Service::sync_extras));
    }
    fn claim_name(&mut self, label: &str) -> Result<Option<String>, Fail> {
        let (Some(id), Some(api)) = (self.own_row().map(|d| d.id.clone()), self.session.api()) else { return Err(Fail::Problem(not_now())) };
        let name = cert::claim(&asking(&api), &id, HOST, label).map_err(Fail::Problem)?;
        for d in self.rows.iter_mut().filter(|d| d.id == id) {
            d.cert_name = name.clone().unwrap_or_default();
        }
        Ok(name)
    }
    /// The name of this device, a new one, or none. The order takes minutes, so it does not run here.
    fn cert(&mut self, client: &Arc<Client>, request: &Value) -> Done {
        self.need_connection()?;
        let name = match request["name"].as_str() {
            Some(label) => self.claim_name(label)?,
            None => self.own_row().map(|d| d.cert_name.clone()).filter(|n| !n.is_empty()),
        };
        if request["name"] == "" || request["look"] == true {
            self.sync_extras();
            client.done(json!({ "name": name }));
            return Ok(());
        }
        let Some(name) = name else {
            return problem(L("还没有证书名称。例如 hahascale cert nas。", "There is no name yet. Try hahascale cert nas."));
        };
        let (Some(id), Some(api)) = (self.own_row().map(|d| d.id.clone()), self.session.api()) else { return problem(not_now()) };
        client.say(json!({ "name": name }));
        let (store, shared, client) = (hahascale_links::Store::new(&self.folder.join("certificates")), self.shared.clone(), client.clone());
        thread::spawn(move || {
            let good = store.load(&name).is_some_and(|r| r.renew > hahascale_links::now());
            let result = if good { Ok(()) } else { cert::obtain(&asking(&api), &id, HOST, &name, &store).map(drop) };
            match result.map(|()| store.export(&name)) {
                Ok(Some((chain, key))) => client.done(json!({"name": name, "certificate": chain, "key": key})),
                Ok(None) => client.refuse(L("无法读取证书。", "Could not read the certificate.")),
                Err(e) => client.refuse(&e),
            }
            shared.job(Service::sync_extras);
        });
        Ok(())
    }

    // -- the lock --------------------------------------------------------------
    /// Asks for the lock again when the server says that it changed. What this computer knows stays in use otherwise.
    fn sync_lock(&mut self) {
        let Some((id, mark)) = self.own_row().map(|d| (d.id.clone(), d.lock.clone())) else { return };
        let (Some(api), Some((lock, _))) = (self.session.api(), &mut self.locked) else { return };
        if mark == self.lock_mark {
            return;
        }
        let result = lock.refresh(&asking(&api), &id);
        if result.is_ok() {
            self.lock_mark = mark;
            self.use_lock();
        }
        self.extras.note("lock", result.err());
    }
    fn use_lock(&mut self) {
        let Some((lock, _)) = &self.locked else { return };
        if !core::save_lock(&self.account(), lock) {
            self.say_note(L("无法保存设备锁。", "Could not save the lock."));
        }
        for line in core::lock_lines(self.locked.as_ref().map_or(&Lock::default(), |l| &l.0)) {
            if self.session.send(&line).is_err() {
                self.lock_mark.clear(); // The next poll sends it again.
                return;
            }
        }
    }
    fn lock(&mut self, client: &Arc<Client>, request: &Value) -> Done {
        self.need_connection()?;
        let key = core::keys(&self.account())?.public();
        let (Some(id), Some(api)) = (self.own_row().map(|d| d.id.clone()), self.session.api()) else { return problem(not_now()) };
        let Some((lock, signer)) = &mut self.locked else { return problem(L("无法读取或保存设备锁。", "Could not read or save the lock.")) };
        let me = locks::Me { id: &id, key: &key, signer };
        let result = locks::act(&asking(&api), lock, &me, &request["act"]);
        self.use_lock();
        client.done(json!({ "lock": result.map_err(Fail::Problem)? }));
        Ok(())
    }
    fn set_shields(&mut self, on: bool) -> Done {
        if on == self.shields {
            return Ok(());
        }
        if on && self.wanted.as_ref().is_some_and(ExitSelection::provider) {
            return problem(L("本机正在提供出口，请先关闭再拒绝连入。", "This device is an exit node. Stop that before you raise the shields."));
        }
        if on && !shields::raise() {
            return problem(no_firewall());
        }
        if !text::write(&self.folder, "shields", on.then_some("on")) {
            if on {
                shields::lower();
            }
            return problem(L("无法保存设置。", "Could not save the setting."));
        }
        if !on {
            shields::lower();
        }
        self.shields = on;
        Ok(())
    }
    // -- settings from the user center ----------------------------------------
    fn in_use(&self) -> serde_json::Map<String, Value> {
        let exit = self.wanted.as_ref();
        let mut used = serde_json::Map::new();
        used.insert("shields-up".into(), self.shields.into());
        used.insert("auto-update".into(), self.auto_update.into());
        used.insert("advertise-exit-node".into(), exit.is_some_and(ExitSelection::provider).into());
        used.insert("exit-node".into(), exit.filter(|w| !w.provider()).map_or("", |w| w.ip.as_str()).into());
        used.insert("advertise-routes".into(), self.extras.offered().into());
        used.insert("advertise-connector".into(), self.extras.sites().into());
        used.extend(LISTS.map(|name| (name.to_string(), self.extras.items(name).into())));
        let label = self.own_row().and_then(|d| cert::label(&d.cert_name, HOST)).unwrap_or_default();
        used.insert("cert".into(), label.into());
        used.extend(SWITCHES.iter().map(|(name, _)| (name.to_string(), self.extras.on(name).into())));
        used
    }
    /// Reports what is in use, and applies what the user center asks for.
    fn sync_remote(&mut self) {
        if self.phase != Phase::On || self.remote.busy {
            return;
        }
        let ip = self.session.ip();
        let me = self.rows.iter().find(|d| d.ip == ip).map(|d| (d.id.clone(), d.settings.clone()));
        let (Some((id, asked)), Some(api)) = (me, self.session.api()) else { return };
        self.remote.busy = true;
        let extras = &self.extras;
        self.remote.problems.retain(|name, p| p != "fixed" || [true, false].iter().any(|v| extras.fixed(name, *v).is_err()));
        // The second report confirms what the first answer asked for.
        for _ in 0..3 {
            let used = self.in_use();
            let extras = &self.extras;
            let broken = |name: &str| extras.problem(&[if matches!(name, "advertise-routes" | "advertise-connector") { "routes" } else { name }]).is_some();
            let Some(body) = self.remote.report(&id, &asked, &used, broken) else { break };
            let Ok(reply) = api.call("tunnel/settings", Some(&body), true) else {
                self.remote.failed();
                break;
            };
            let set = self.remote.answered(body, &reply);
            if set.is_empty() {
                break;
            }
            for (name, value) in set {
                match self.obey_remote(&name, &value, &used, None) {
                    Some("waiting") => self.remote.hold(&name, &value),
                    problem => self.remote.done(&name, problem),
                }
            }
        }
        self.remote.busy = false;
    }
    /// agreed is the user who said yes on this computer.
    fn obey_remote(&mut self, name: &str, value: &Value, used: &serde_json::Map<String, Value>, agreed: Option<u32>) -> Option<&'static str> {
        if used.get(name) == Some(value) {
            return None;
        }
        if value.as_bool().is_some_and(|on| self.extras.fixed(name, on).is_err()) {
            return Some("fixed");
        }
        let list = value.as_array().filter(|_| LISTS.contains(&name));
        let opens = list.is_some_and(|l| !self.extras.added(name, l).is_empty());
        if agreed.is_none() && (opens || self.remote.needs_consent(name, value)) {
            return Some("waiting");
        }
        if list.is_some() || name == "cert" {
            let result = match list {
                Some(list) => self.extras.take(name, list, agreed.unwrap_or(0)),
                None => self.claim_name(value.as_str().unwrap_or_default()).map(drop).map_err(reason),
            };
            self.sync_extras();
            return result.err().map(|e| {
                self.say_note(&e);
                "failed"
            });
        }
        if name == "shields-up" && *value == true && self.extras.netfilter() != "on" {
            return Some("failed");
        }
        let request = match name {
            "shields-up" => json!({ "shields": value }),
            "auto-update" => json!({ "auto_update": value }),
            "exit-node" => json!({ "exit": value }),
            "advertise-exit-node" => json!({"exit": if *value == true { "share" } else { "" }}),
            _ => json!({"extra": {name: value}}),
        };
        match self.apply(&request) {
            Ok(()) => None,
            Err(Fail::Problem(text)) => {
                self.say_note(&text);
                Some("failed")
            }
            Err(Fail::Canceled) => Some("failed"),
        }
    }
    /// What the user center asks for and somebody here has to answer.
    fn open_requests(&self) -> Vec<Value> {
        self.remote.waiting(&self.in_use()).into_iter().map(|(name, value)| {
            let list = value.as_array().map(Vec::as_slice).unwrap_or_default();
            let lines = if LISTS.contains(&name) { self.extras.added(name, list) } else { list.iter().filter_map(|v| v.as_str().map(Into::into)).collect() };
            json!({"name": name, "value": value, "adds": lines})
        }).collect()
    }
    /// The answer to exactly what the person saw.
    fn approve(&mut self, client: &Arc<Client>, request: &Value) -> Done {
        if client.uid != 0 {
            return problem(L("需要管理员权限，请在命令前加 sudo。", "Permission denied. Use sudo."));
        }
        self.need_connection()?;
        let owner = request["owner"].as_u64().and_then(|v| u32::try_from(v).ok()).unwrap_or(0);
        for asked in request["requests"].as_array().into_iter().flatten() {
            let Some(now) = self.open_requests().into_iter().find(|r| r == asked) else {
                return problem(L("请求刚才变了，请重新运行。", "The request has changed. Run this again."));
            };
            let (name, used) = (now["name"].as_str().unwrap_or_default(), self.in_use());
            let problem = if request["yes"] == true { self.obey_remote(name, &now["value"], &used, Some(owner)) } else { Some("declined") };
            self.remote.done(name, problem);
            if problem == Some("failed") {
                return Err(Fail::Problem(std::mem::take(&mut self.note)));
            }
        }
        client.done(self.snapshot());
        self.sync_remote();
        Ok(())
    }
    /// Once a day.
    fn update_daily(&self) {
        let last = text::read(&self.folder, "update.stamp", 20).and_then(|v| v.parse().ok()).unwrap_or(0);
        if !self.auto_update || (0..86400).contains(&(text::wall() - last)) {
            return;
        }
        if !text::write(&self.folder, "update.stamp", Some(&text::wall().to_string())) {
            return;
        }
        self.run_update(Source::Site);
    }
    /// Outside this service, because the update restarts it.
    fn run_update(&self, source: Source) {
        if self.shared.updating.swap(true, Ordering::AcqRel) {
            return;
        }
        let program = std::env::current_exe().unwrap_or_default();
        let unit = Path::new("/run/systemd/system").is_dir();
        let mut command = if unit {
            let mut command = Command::new("systemd-run");
            command.args(["--collect", "--quiet", "--unit=hahascale-update"]).arg(program);
            command
        } else {
            let mut command = Command::new("setsid");
            command.arg(program);
            command
        };
        command.args(["update", "--yes", "--source", source.word()]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        let shared = self.shared.clone();
        thread::spawn(move || {
            let _ = command.status();
            // Whoever is still here to see its end was not updated.
            let busy = || Command::new("systemctl").args(["is-active", "--quiet", "hahascale-update"]).status().is_ok_and(|s| s.success());
            while unit && busy() {
                thread::sleep(Duration::from_secs(1));
            }
            shared.updating.store(false, Ordering::Release);
        });
    }
    /// The next poll opens a new one.
    fn drop_adapter(&mut self, note: &str) {
        self.release_adapter();
        self.say_note(note);
        if self.wanted.as_ref().is_some_and(|w| !w.provider()) {
            let _ = self.session.send("EXIT\tnone");
            self.exit = Exit::Wait;
            self.awaiting = true;
        }
    }

    // -- devices and exit ----------------------------------------------------
    fn poll(&mut self) -> Done {
        if self.adapter.is_none() {
            self.open_adapter();
        } else if self.shields && !shields::raise() {
            // Another program removed the rules.
            self.drop_adapter(no_firewall());
        }
        self.update_daily();
        let rows = self.session.devices()?;
        let (me, chosen) = (self.session.ip(), self.wanted.as_ref().map(|w| w.ip.clone()));
        let mut peers: Vec<_> = rows
            .iter()
            .filter(|d| !d.limited && d.ip != me && address(&d.ip))
            .collect();
        *lock(&self.friends) = peers.iter().flat_map(|d| [d.ip.parse().ok(), d.ipv6.parse().ok()]).flatten().collect();
        if self.adapter.is_some() && self.inbox.is_none() {
            self.inbox = Inbox::open(&me, self.folder.join(INBOX), self.friends.clone());
        }
        peers.sort_by_key(|d| (Some(&d.ip) != chosen.as_ref(), !d.online));
        let mut seen = HashSet::new();
        let mut line = "PEERS".to_string();
        for d in peers.iter().filter(|d| seen.insert(&d.ip)).take(63) {
            line += &format!("\t{}", d.ip);
        }
        self.session.send(&line)?;
        let directory = self.session.exit_peers(&rows);
        self.rows = rows;
        let directory = directory?;
        if !directory.is_empty() || !self.directory.is_empty() {
            for command in directory.commands() {
                self.session.send(&command)?;
            }
        }
        self.directory = directory;
        self.sync_lock();
        self.sync_extras();
        self.review();
        self.sync_remote();
        Ok(())
    }
    fn check(&self) -> Check {
        self.wanted.as_ref().map_or(Check::Wait, |w| {
            w.evaluate(
                &self.session.ip(),
                &self.rows,
                &self.directory,
                self.session.binding().as_deref(),
                &self.session.shared_devices(),
            )
        })
    }
    /// Ask for the chosen exit once it is reachable and still the same device and grant.
    fn review(&mut self) {
        let Some(wanted) = &self.wanted else { return };
        match self.check() {
            Check::Changed => {
                let _ = self.session.send("EXIT\tnone");
                self.wanted = None;
                self.keep = false;
                core::write_exit(&self.folder, None);
                self.exit = if self.full { Exit::Revoked } else { Exit::Changed };
                self.say_note(L("原出口设备或授权已变更，请重新选择出口。", "Exit identity or access changed. Choose an exit again."));
            }
            _ if !self.keep && !self.awaiting && self.exit == Exit::Wait && self.chosen.elapsed() > ANSWER => {
                self.exit_failed();
            }
            Check::Wait => {
                if self.exit != Exit::Wait {
                    let _ = self.session.send("EXIT\tnone");
                }
                self.exit = Exit::Wait;
            }
            Check::Ready if self.exit != Exit::Wait => {}
            Check::Ready if wanted.provider() => {
                if self.session.send("EXIT\tshare").is_ok() {
                    self.exit = Exit::Pending;
                }
            }
            Check::Ready if self.adapter.is_some() => {
                let _ = self.session.send(&if wanted.shared {
                    "DISCOVER".into()
                } else {
                    format!("DISCOVER\t{}", wanted.ip)
                });
            }
            Check::Ready => {}
        }
    }

    fn handle(&mut self, line: &str) {
        if self.phase != Phase::On {
            return;
        }
        let parts: Vec<_> = line.split('\t').collect();
        match parts[..] {
            ["ADAPTER", "0"] if self.adapter.is_some() => self.drop_adapter(L(
                "虚拟网卡已停止，正在恢复。",
                "The adapter stopped. Restoring it.",
            )),
            ["PING", _, _, _, _, _, _, _, _, ..] => self.pinged(&parts),
            ["OFFER", ip] => {
                for (_, found) in &mut self.finding {
                    found.insert(ip.into());
                }
                let family = match &self.wanted {
                    Some(w) if w.ip == ip && self.exit == Exit::Wait => w.family,
                    _ => return,
                };
                if self.check() == Check::Ready && self.adapter.is_some() {
                    let command = match family {
                        0 => format!("EXIT\t{ip}"),
                        _ => format!("EXIT\t{ip}\t{family}"),
                    };
                    if self.session.send(&command).is_ok() {
                        self.exit = Exit::Pending;
                    }
                }
            }
            ["EXIT", state] => self.exit_changed(state),
            _ => {}
        }
    }
    fn exit_changed(&mut self, state: &str) {
        let Some(wanted) = &self.wanted else { return };
        let family = wanted.family;
        match state {
            "failed" => self.exit_failed(),
            "paused" if self.exit == Exit::On => self.exit = Exit::Paused,
            "share" if wanted.provider() => self.exit = Exit::Share,
            ip if ip == wanted.ip && matches!(self.exit, Exit::Pending | Exit::Paused) => {
                let Some(adapter) = &self.adapter else { return };
                if !self.full {
                    if let Err(e) = adapter.set_exit(Some(family)) {
                        return self.drop_adapter(e.message());
                    }
                }
                self.full = true;
                self.awaiting = false;
                self.exit = Exit::On;
            }
            _ => {}
        }
        self.awaiting &= self.exit != Exit::Share;
    }
    fn exit_failed(&mut self) {
        if self.keep || self.awaiting && !self.full {
            (self.exit, self.awaiting) = (Exit::Wait, true);
            return;
        }
        self.wanted = None;
        let _ = self.session.send("EXIT\tnone");
        if self.full {
            self.exit = Exit::Revoked;
            self.say_note(L("出口已停止。选择「无」恢复本机网络，或选择另一个出口。",
                "Exit stopped. Select None for your local connection or choose another exit."));
        } else {
            self.exit = Exit::None;
            self.say_note(L("出口不可用，已恢复本机网络。", "Exit unavailable. Local routing restored."));
        }
    }

    fn stop_exit(&mut self) {
        if self.wanted.is_some() || self.exit != Exit::None {
            let _ = self.session.send("EXIT\tnone");
        }
        self.wanted = None;
        (self.keep, self.awaiting) = (false, false);
        self.exit = Exit::None;
        core::write_exit(&self.folder, None);
        if std::mem::take(&mut self.full) {
            if let Some(Err(e)) = self.adapter.as_ref().map(|a| a.set_exit(None)) {
                self.drop_adapter(e.message());
            }
        }
    }
    /// Remember the exit now in use, or not.
    fn set_keep(&mut self, keep: bool) {
        let Some(wanted) = &self.wanted else { return };
        if keep {
            wanted.save(&self.folder);
        } else if self.awaiting {
            return self.stop_exit();
        } else {
            core::write_exit(&self.folder, None);
        }
        self.keep = keep;
    }
    /// An address or name, "share", or "" for none.
    fn choose_exit(&mut self, target: &str, family: u8, keep: bool) -> Done {
        if target.is_empty() {
            self.stop_exit();
            return Ok(());
        }
        if target == "share" && self.shields {
            return problem(L("已设置拒绝连入，不能提供出口。先运行 hahascale set --shields-up=false。", "The shields are up. Run hahascale set --shields-up=false before you offer an exit."));
        }
        let ip = if target == "share" { target.into() } else { self.find(target, true)? };
        let chosen = ExitSelection::capture(
            &self.session.ip(),
            &ip,
            &self.rows,
            &self.directory,
            &self.session.binding().unwrap_or_default(),
            &self.session.shared_devices(),
        );
        let Some(mut chosen) = chosen else {
            return problem(L(
                "这台设备不能用作出口节点。",
                "This device cannot be used as an exit node.",
            ));
        };
        if !chosen.provider() && !self.want_adapter {
            return problem(L(
                "使用其他设备的出口前，请先启用虚拟网卡。",
                "Enable the adapter before using another device as your exit.",
            ));
        }
        chosen.family = if chosen.provider() { 0 } else { family };
        let same = |w: &ExitSelection| {
            (&w.ip, &w.identity, w.family) == (&chosen.ip, &chosen.identity, chosen.family)
        };
        if self.wanted.as_ref().is_some_and(same) {
            self.set_keep(keep);
            return Ok(());
        }
        self.stop_exit();
        if keep {
            chosen.save(&self.folder);
        }
        self.wanted = Some(chosen);
        (self.exit, self.keep, self.chosen) = (Exit::Wait, keep, Instant::now());
        self.review();
        Ok(())
    }
    /// Ask every reachable device whether it offers an exit now.
    fn exits(&mut self, client: &Arc<Client>) -> Done {
        self.need_connection()?;
        let me = self.session.ip();
        let rows = self
            .rows
            .iter()
            .filter(|d| d.online && !d.limited && d.ip != me && address(&d.ip));
        let line = rows
            .take(63)
            .fold("DISCOVER".to_string(), |line, d| line + "\t" + &d.ip);
        self.session.send(&line)?;
        self.finding.push((client.clone(), HashSet::new()));
        let (shared, client) = (self.shared.clone(), client.clone());
        thread::spawn(move || {
            thread::sleep(FIND);
            shared.job(move |service| service.found(&client));
        });
        Ok(())
    }
    fn found(&mut self, client: &Arc<Client>) {
        let Some(at) = self.finding.iter().position(|(c, _)| Arc::ptr_eq(c, client)) else {
            return;
        };
        let (_, mut found) = self.finding.remove(at);
        if let (Some(w), Exit::On | Exit::Paused | Exit::Pending) = (&self.wanted, self.exit) {
            found.insert(w.ip.clone());
        }
        let mut rows = self.snapshot()["devices"].take();
        if let Some(rows) = rows.as_array_mut() {
            rows.retain(|r| r["ip"].as_str().is_some_and(|ip| found.contains(ip)));
        }
        client.done(json!({ "exits": rows }));
    }
    fn find(&self, target: &str, exits: bool) -> Result<String, Fail> {
        let (me, wanted) = (self.session.ip(), target.to_lowercase());
        let shared = self.session.shared_devices();
        let named = |d: &&Device| {
            d.ip == wanted
                || d.name.to_lowercase() == wanted
                || !d.alias.is_empty() && d.alias.to_lowercase() == wanted
        };
        let own = self.rows.iter().filter(|d| d.ip != me);
        let found: HashSet<_> = own
            .chain(shared.iter().filter(|d| exits && d.exit_node))
            .filter(named)
            .map(|d| &d.ip)
            .collect();
        match found.len() {
            0 => problem(say!("没有找到设备：{}", "No such device: {}", target)),
            1 => Ok(found.into_iter().next().cloned().unwrap_or_default()),
            _ => problem(L(
                "有多台同名设备，请改用 IP。",
                "Several devices have this name. Use the IP address.",
            )),
        }
    }

    // -- commands ------------------------------------------------------------
    /// The bridge answers for a shared device only over a granted exit or a verified direct path.
    fn may_ping(&self, d: &Device) -> bool {
        d.online
            && !d.limited
            && match (d.shared, d.exit_node) {
                (false, _) => true,
                (true, true) => self.directory.identity(&d.ip).is_some(),
                (true, false) => {
                    d.access != "none" && self.session.share_choice() != "off" && self.session.path(&d.ip).direct
                }
            }
    }
    fn snapshot(&self) -> Value {
        let (session, on) = (&self.session, self.phase == Phase::On);
        let me = session.ip();
        let shared = session.shared_devices();
        let rows: Vec<_> = self
            .rows
            .iter()
            .chain(&shared)
            .filter(|_| on)
            .map(|d| {
                let path = (d.ip != me && d.online).then(|| session.path(&d.ip));
                let path = path.as_ref();
                let safety = session.safety(&d.ip);
                json!({"id": d.id, "name": d.name, "ip": d.ip, "ipv6": d.ipv6, "os": d.os, "online": d.online,
                       "me": d.ip == me, "path": path.map_or("", |p| p.label()), "code": path.map_or("", |p| p.code()),
                       "direct": path.is_some_and(|p| p.direct), "relayed": path.is_some_and(|p| p.relayed),
                       "exit": d.exit_node || !d.shared && d.online,
                       "owner": if d.shared { d.owner.as_str() } else { "" },
                       "hint": path.map_or(String::new(), |p| p.hint()), "grant": self.directory.identity(&d.ip).is_some(),
                       "exit_direct": session.exit_direct(&d.ip), "exit_path": session.exit_path(&d.ip), "ping": d.ip != me && self.may_ping(d),
                       "e2ee": d.e2ee, "safety": safety.as_ref().map(|s| &s.1), "key_changed": safety.as_ref().is_some_and(|s| s.0),
                       "tags": d.labels.iter().filter(|l| l.starts_with("tag:")).collect::<Vec<_>>()})
            })
            .collect();
        let wanted = self.wanted.as_ref();
        let field = |read: fn(&ExitSelection) -> &String| wanted.map_or("", |w| read(w).as_str());
        let state = match self.phase {
            Phase::Out => "out",
            Phase::Login => "login",
            Phase::Waiting if self.next.is_none() => "down",
            Phase::Waiting => "waiting",
            Phase::On => "on",
            Phase::Down => "down",
        };
        let exit = match self.exit {
            Exit::None => "none",
            Exit::Wait => "wait",
            Exit::Pending => "pending",
            Exit::On => "on",
            Exit::Paused => "paused",
            Exit::Share => "share",
            Exit::Changed => "changed",
            Exit::Revoked => "revoked",
        };
        let mut extra = self.extras.status();
        extra["remote"] = self.open_requests().into();
        extra["unsigned"] = self.locked.as_ref().filter(|_| on).map(|(l, s)| l.open(s).into_iter().map(|d| json!({"name": d.name, "ip": d.ip})).collect::<Vec<_>>()).into();
        extra["cert"] = self.own_row().map(|d| d.cert_name.as_str()).filter(|_| on).into();
        json!({"version": VERSION, "state": state, "user": session.username(), "nickname": self.nicknames().get(&self.account()), "ip": if on { me.as_str() } else { "" },
               "adapter": self.adapter.is_some(), "adapter_wanted": self.want_adapter, "adapter_always": self.always_adapter,
               "note": self.note, "notes": self.notes, "wants": session.wants(), "files": peer::waiting(&self.folder.join(INBOX)).len(),
               "reconnect": {"on": self.retry_on, "seconds": self.retry_after},
               "exit": {"state": exit, "ip": field(|w| &w.ip), "name": field(|w| &w.name), "blocked": self.full,
                        "family": wanted.map_or(0, |w| w.family), "keep": self.keep, "awaiting": self.awaiting,
                        "path": if on { wanted.map_or("", |w| session.exit_path(&w.ip)) } else { "" },
                        "direct": on && wanted.is_some_and(|w| session.exit_direct(&w.ip))},
               "shields": self.shields, "auto_update": self.auto_update, "updating": self.shared.updating.load(Ordering::Acquire), "share": session.share_choice(), "operator": self.shared.operator.load(Ordering::Relaxed),
               "extra": extra,
               "udp": if on { session.udp() } else { None }, "devices": rows})
    }
    fn need_connection(&self) -> Done {
        if self.phase == Phase::On {
            return Ok(());
        }
        problem(L(
            "尚未连接，请先运行 hahascale up。",
            "Not connected. Run hahascale up first.",
        ))
    }
    /// The reason that the last attempt left behind.
    fn need_success(&self) -> Done {
        if self.phase == Phase::On {
            return Ok(());
        }
        problem(if self.note.is_empty() { not_now() } else { self.note.clone() })
    }
    fn set_operator(&self, request: &Value) {
        if let Some(id) = request["operator"].as_u64().and_then(|v| u32::try_from(v).ok()) {
            if text::write(&self.folder, "operator", Some(&id.to_string())) {
                self.shared.operator.store(id, Ordering::Relaxed);
            }
        }
    }
    fn choose_language(&self, request: &Value) {
        let value = if request["lang"] == "en" { "en" } else { "zh" };
        text::choose(&self.folder, value);
    }

    fn up(&mut self, client: &Arc<Client>, request: &Value) -> Done {
        self.choose_language(request);
        if client.uid == 0 {
            self.set_operator(request);
        }
        self.may_change(client, request)?;
        self.key = request["key"].as_str().map(Into::into);
        if request["login"] == true && self.phase != Phase::Out {
            self.sign_in_again(client)?;
        } else if self.phase == Phase::Out {
            core::write_exit(&self.folder, None);
            self.phase = Phase::Login;
            self.connect(Some(client))?;
        } else if self.phase != Phase::On {
            let _ = self.connect(None);
        }
        self.need_success()?;
        self.open_adapter();
        self.remote.changed_here();
        self.apply(request)?;
        client.done(self.snapshot());
        self.sync_remote();
        Ok(())
    }
    /// Add an account. The current one returns if nobody approves the code.
    fn sign_in_again(&mut self, client: &Arc<Client>) -> Done {
        self.end_ping();
        let former = self.account();
        self.store_profile()?;
        self.release_adapter();
        self.session.close();
        core::clear_login(&self.folder);
        core::write_exit(&self.folder, None);
        self.fresh();
        self.wanted = None;
        self.forget_peers();
        self.phase = Phase::Login;
        if let Err(e) = self.connect(Some(client)) {
            self.phase = Phase::Out;
            if !former.is_empty() {
                self.load_profile(&former)?;
            }
            return Err(e);
        }
        self.drop_profile(&self.account(), "");
        Ok(())
    }
    /// Refuses before anything changes.
    fn may_change(&self, client: &Client, request: &Value) -> Done {
        let extra = &request["extra"];
        if extra["ssh"] == true && client.uid != 0 {
            return problem(L("开启 SSH 服务需要 sudo。", "Turning on the SSH server needs sudo."));
        }
        // Refusing connections is a firewall rule itself.
        let rules = extra["netfilter-mode"].as_str().unwrap_or(self.extras.netfilter());
        if rules != "on" && request["shields"].as_bool().unwrap_or(self.shields) {
            return problem(L("--shields-up 需要 --netfilter-mode=on。", "--shields-up needs --netfilter-mode=on."));
        }
        for (name, value) in [("shields-up", &request["shields"]), ("auto-update", &request["auto_update"])] {
            if let Some(on) = value.as_bool() {
                self.extras.fixed(name, on).map_err(Fail::Problem)?;
            }
        }
        Ok(())
    }
    /// The settings of "up" and "set".
    fn apply(&mut self, request: &Value) -> Done {
        let family = request["family"].as_u64().filter(|f| [0, 4, 6].contains(f)).map(|f| f as u8);
        let target = request["exit"].as_str();
        let keep = request["keep"].as_bool();
        if let Some(mode) = request["adapter"].as_str() {
            self.set_adapter(mode)?;
        }
        if let Some(on) = request["shields"].as_bool() {
            self.set_shields(on)?;
            self.sync_extras();
        }
        if request["extra"].as_object().is_some_and(|e| !e.is_empty()) {
            self.extras.change(&request["extra"]).map_err(Fail::Problem)?;
            self.sync_extras();
            let names: Vec<_> = request["extra"].as_object().into_iter().flatten().map(|e| e.0.as_str()).collect();
            let routes = names.iter().any(|n| n.ends_with("-routes") || *n == "advertise-connector").then_some("routes");
            if let Some(e) = self.extras.problem(&[&names[..], routes.as_slice()].concat()) {
                return problem(e);
            }
        }
        if let Some(on) = request["auto_update"].as_bool() {
            if !text::write(&self.folder, "auto-update", on.then_some("on")) {
                return problem(L("无法保存设置。", "Could not save the setting."));
            }
            self.auto_update = on;
        }
        let retry = &request["reconnect"];
        if let (Some(on), Some(seconds)) = (retry["on"].as_bool(), retry["seconds"].as_u64().filter(|n| DELAYS.contains(n))) {
            self.set_retry(on, seconds);
        }
        if target == Some("") && self.phase != Phase::On {
            self.stop_exit(); // Forgets the exit that would return.
        } else if target.is_some() || family.is_some() {
            self.need_connection()?;
            self.poll()?;
            let now = self.wanted.as_ref().map(|w| (w.ip.clone(), w.family, self.keep));
            let (ip, old, kept) = now.unwrap_or_default();
            let keep = keep.unwrap_or(target.is_some() || kept);
            self.choose_exit(target.unwrap_or(&ip), family.unwrap_or(old), keep)?;
        } else if let Some(keep) = keep {
            self.set_keep(keep);
        }
        if let Some(share @ ("off" | "once" | "always")) = request["share"].as_str() {
            if share != self.session.share_choice() {
                self.need_connection()?;
                if self.session.set_consent(share).is_err() {
                    return problem(L(
                        "暂时无法更改跨账号直连，请稍后重试。",
                        "Could not change direct sharing. Try again shortly.",
                    ));
                }
            }
        }
        if let Some(name) = request["nickname"].as_str() {
            let account = self.account();
            if account.is_empty() {
                return problem(L("请先登录。", "Sign in first."));
            }
            self.set_nickname(&account, name.trim())?;
        }
        if request["hostname"].is_string() || request["tags"].is_array() {
            self.need_connection()?;
            let ip = self.session.ip();
            let (Some(me), Some(api)) = (self.rows.iter().find(|d| d.ip == ip), self.session.api())
            else {
                return problem(L("请稍后重试。", "Try again shortly."));
            };
            let mut labels = me.labels.clone();
            if let Some(tags) = request["tags"].as_array() {
                labels.retain(|l| !l.starts_with("tag:"));
                labels.extend(tags.iter().filter_map(|t| t.as_str().map(Into::into)));
            }
            api.edit_device(&me.id, request["hostname"].as_str().unwrap_or(&me.alias).trim(), &me.note, &labels)?;
            self.poll()?;
        }
        Ok(())
    }
    fn set(&mut self, client: &Arc<Client>, request: &Value) -> Done {
        if request["lang"].is_string() {
            self.choose_language(request);
        }
        if request["operator"].is_u64() {
            if client.uid != 0 {
                return problem(L("更改操作者需要 sudo。", "Changing the operator needs sudo."));
            }
            self.set_operator(request);
        }
        self.may_change(client, request)?;
        self.remote.changed_here();
        self.apply(request)?;
        client.done(self.snapshot());
        self.sync_remote();
        Ok(())
    }

    // -- shared ports, folders and the policy --------------------------------
    /// Folders are read as the user who shares them.
    fn serve(&mut self, client: &Arc<Client>, request: &Value) -> Done {
        let asked = request["owner"].as_u64().and_then(|v| u32::try_from(v).ok());
        let uid = asked.filter(|_| client.uid == 0).unwrap_or(client.uid);
        let port = request["port"].to_string();
        let before = self.extras.status()["serve"][&port].take();
        self.extras.serve(request, uid).map_err(Fail::Problem)?;
        self.remote.drop_list("serve");
        self.sync_extras();
        let gone = |service: &mut Self| {
            let _ = service.extras.put_back(&port, before.clone());
            service.sync_extras();
        };
        if !request["target"].is_null() {
            if let Some(e) = self.extras.problem(&["serve"]) {
                gone(self);
                return problem(e);
            }
        }
        if request["hold"] == true {
            self.borrowed.push((client.clone(), json!({"port": port, "before": before})));
            client.say(self.snapshot());
        } else {
            client.done(self.snapshot());
        }
        Ok(())
    }
    /// Raised shields also end the public links.
    fn sync_funnel(&mut self) {
        let api = self.session.api().filter(|_| self.phase == Phase::On && !self.shields);
        self.funnel.sync(api.as_deref());
    }
    fn funnel(&mut self, client: &Arc<Client>, request: &Value) -> Done {
        self.need_connection()?;
        if self.shields && (request["allow"] == true || request["target"].is_string() || request["turn"] == true) {
            return problem(L("本机拒绝其他设备连入。先运行 hahascale set --shields-up=false。", "The shields of this device are up. Run hahascale set --shields-up=false first."));
        }
        let Some(api) = self.session.api() else { return problem(not_now()) };
        self.sync_funnel();
        if let Some(on) = request["allow"].as_bool() {
            self.funnel.allow(&api, on)?;
            client.done(self.snapshot());
            return Ok(());
        }
        let me = self.rows.iter().find(|d| d.ip == self.session.ip()).map(|d| d.id.clone()).unwrap_or_default();
        let id = self.funnel.command(&api, &me, request)?;
        let hold = request["hold"] == true;
        if let Some(id) = id.as_ref().filter(|_| hold) {
            self.borrowed.push((client.clone(), json!({ "link": id })));
        }
        let reply = json!({"links": self.funnel.status(&api, &me, self.shields)?, "id": id});
        if hold { client.say(reply) } else { client.done(reply) }
        Ok(())
    }
    fn drive(&mut self, client: &Arc<Client>, request: &Value) -> Done {
        self.extras.share(request, client.uid).map_err(Fail::Problem)?;
        self.remote.drop_list("drive");
        self.sync_extras();
        if let Some(e) = self.extras.problem(&["drive"]) {
            return problem(e);
        }
        client.done(self.snapshot());
        Ok(())
    }
    fn policy(&mut self, client: &Arc<Client>) -> Done {
        if client.uid != 0 {
            return problem(L("需要管理员权限，请在命令前加 sudo。", "Permission denied. Use sudo."));
        }
        self.extras.load_policy();
        self.obey();
        self.sync_extras();
        client.done(self.snapshot());
        Ok(())
    }
    fn nicknames(&self) -> serde_json::Map<String, Value> {
        text::read(&self.folder, "nicknames", 65536).and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default()
    }
    fn set_nickname(&self, account: &str, name: &str) -> Done {
        if name.chars().count() > 48 || name.chars().any(char::is_control) {
            return problem(L("昵称最多 48 个字符。", "Use up to 48 characters for the nickname."));
        }
        let mut all = self.nicknames();
        all.remove(account);
        if !name.is_empty() {
            all.insert(account.into(), name.into());
        }
        if text::write(&self.folder, "nicknames", Some(&Value::from(all).to_string())) { Ok(()) } else { problem(L("无法保存设置。", "Could not save the setting.")) }
    }

    // -- accounts ------------------------------------------------------------
    fn account(&self) -> String {
        self.session.api().map(|a| a.account()).unwrap_or_default()
    }
    fn profile(&self, account: &str) -> PathBuf {
        self.folder.join("profiles").join(account)
    }
    /// Keep the current sign-in and exit for "switch".
    fn store_profile(&self) -> Done {
        let account = self.account();
        if account.is_empty() {
            return Ok(());
        }
        let folder = self.profile(&account);
        if !core::read_login(&self.folder).is_some_and(|l| core::write_login(&folder, &l)) {
            return problem(L(
                "无法保存当前登录，未切换账号。",
                "Could not keep the current sign-in. The account was not changed.",
            ));
        }
        core::write_exit(&folder, core::read_exit(&self.folder).as_deref());
        Ok(())
    }
    fn load_profile(&mut self, account: &str) -> Done {
        let folder = self.profile(account);
        let (login, chosen) = (core::read_login(&folder), core::read_exit(&folder));
        let _ = fs::remove_dir_all(&folder);
        match login {
            Some(login) => self.use_login(login, chosen.as_deref()),
            None => {
                self.fresh();
                self.signed_out("");
                return problem(L(
                    "这个账号的登录已失效，请重新登录。",
                    "The sign-in of this account ended. Sign in again.",
                ));
            }
        }
        Ok(())
    }
    fn use_login(&mut self, login: Login, chosen: Option<&str>) {
        let login = Login { connect: true, ..login };
        core::write_login(&self.folder, &login);
        core::write_exit(&self.folder, chosen);
        self.fresh();
        self.phase = Phase::Out;
        self.wanted = None;
        self.want_adapter = self.always_adapter;
        self.forget_peers();
        if self.session.restore() {
            self.phase = Phase::Waiting;
            let _ = self.connect(None);
        }
    }
    fn accounts(&self) -> Vec<(String, String, bool)> {
        let mut found = Vec::new();
        let current = self.account();
        if !current.is_empty() {
            found.push((current.clone(), self.session.username(), true));
        }
        let names = fs::read_dir(self.folder.join("profiles"))
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok()?.file_name().into_string().ok());
        let mut names: Vec<_> = names.filter(|n| *n != current).collect();
        names.sort();
        for id in names {
            if let Some(login) = core::read_login(&self.profile(&id)) {
                found.push((id, login.username, false));
            }
        }
        found
    }
    fn show_accounts(&self, client: &Client) {
        let nicknames = self.nicknames();
        let rows: Vec<_> = self
            .accounts()
            .into_iter()
            .map(|(id, name, current)| json!({"nickname": nicknames.get(&id), "id": id, "name": name, "current": current}))
            .collect();
        client.done(json!({ "accounts": rows }));
    }
    fn pick(&self, target: &Value) -> Result<(String, bool), Fail> {
        let target = target.as_str().unwrap_or_default();
        let nicknames = self.nicknames();
        self.accounts()
            .into_iter()
            .find(|(id, name, _)| {
                !target.is_empty() && (target == id || target.to_lowercase() == name.to_lowercase() || nicknames.get(id).is_some_and(|n| n == target))
            })
            .map(|(id, _, current)| (id, current))
            .ok_or_else(|| {
                Fail::Problem(
                    L(
                        "没有这个账号。用 hahascale switch --list 查看，或用 hahascale login 登录。",
                        "No such account. See hahascale switch --list, or sign in with hahascale login.",
                    )
                    .into(),
                )
            })
    }
    fn switch(&mut self, client: &Arc<Client>, request: &Value) -> Done {
        if !request["target"].is_null() {
            let (account, current) = self.pick(&request["target"])?;
            if !current {
                self.end_ping();
                self.store_profile()?;
                self.release_adapter();
                self.session.close();
                self.load_profile(&account)?;
            }
        }
        self.show_accounts(client);
        Ok(())
    }
    /// Sign a stored account out.
    fn forget(&mut self, client: &Arc<Client>, request: &Value) -> Done {
        let (account, current) = self.pick(&request["target"])?;
        if current {
            return problem(L(
                "这是当前账号，请用 hahascale logout。",
                "This is the current account. Use hahascale logout.",
            ));
        }
        self.drop_profile(&account, "");
        self.show_accounts(client);
        Ok(())
    }
    /// End a stored sign-in. in_use is the token of one that must stay valid.
    fn drop_profile(&self, account: &str, in_use: &str) {
        let folder = self.profile(account);
        if core::read_login(&folder).is_some_and(|l| l.token != in_use) {
            session::revoke(folder.clone());
        }
        let _ = fs::remove_dir_all(folder);
    }

    // -- the desktop window --------------------------------------------------
    /// The sign-in, for a window or a transfer of the person who owns it.
    fn login(&mut self, client: &Arc<Client>) -> Done {
        let login = self.session.api().and_then(|a| a.snapshot(true));
        client.done(json!({ "login": login.map(|l| l.json()) }));
        Ok(())
    }
    /// Connect with the sign-in of a window. It stays connected after the window closes.
    fn adopt(&mut self, client: &Arc<Client>, request: &Value) -> Done {
        let Some(login) = Login::parse(&request["login"]) else {
            return problem(L(
                "登录信息无效，请重新登录。",
                "Invalid sign-in. Sign in again.",
            ));
        };
        self.choose_language(request);
        let current = self.session.api().map(|a| (a.account(), a.token()));
        if current.as_ref() != Some(&(login.account.clone(), login.token.clone())) {
            let mut chosen = None;
            self.end_ping();
            self.release_adapter();
            if current.is_some_and(|c| c.0 == login.account) {
                chosen = core::read_exit(&self.folder);
                self.session.disconnect();
            } else if !self.account().is_empty() {
                self.store_profile()?;
                self.session.close();
            }
            self.drop_profile(&login.account, &login.token);
            if let Some(id) = request["installation"].as_str().filter(|v| is_hex(v, 64)) {
                core::keep_installation(&login.account, id);
            }
            self.use_login(login, chosen.as_deref());
        } else if self.phase != Phase::On {
            let _ = self.connect(None);
        }
        self.need_success()?;
        self.apply(request)?;
        client.done(self.snapshot());
        Ok(())
    }

    /// "rest" is the end of the window: the next start connects again.
    fn down(&mut self, client: &Arc<Client>, rest: bool) -> Done {
        if self.phase == Phase::Out {
            return problem(L("尚未登录。", "Not signed in."));
        }
        self.end_ping();
        self.release_adapter();
        if rest {
            self.session.rest();
        } else {
            self.session.pause()?;
        }
        self.phase = if self.session.wants() { Phase::Waiting } else { Phase::Down };
        self.note.clear();
        self.next = None;
        self.forget_peers();
        client.done(json!({}));
        Ok(())
    }
    fn logout(&mut self, client: &Arc<Client>) -> Done {
        self.end_ping();
        self.release_adapter();
        core::write_exit(&self.folder, None);
        if self.session.has_login() {
            self.session.disconnect();
        }
        self.session.forget();
        self.fresh();
        self.signed_out("");
        client.done(json!({}));
        Ok(())
    }

    /// Only for a key that the person has just seen as changed.
    fn trust(&mut self, client: &Arc<Client>, request: &Value) -> Done {
        self.need_connection()?;
        let word = |key: &str| request[key].as_str().unwrap_or_default();
        if !self.session.safety(word("ip")).is_some_and(|(changed, code)| changed && code == word("safety")) {
            return problem(L("这台设备的密钥没有变化，或刚才又变了。请重新查看。", "The key of this device has not changed, or it changed again. Look at it again."));
        }
        self.session.send(&format!("TRUST\t{}", word("ip")))?;
        client.done(json!({}));
        Ok(())
    }

    // -- ping ----------------------------------------------------------------
    fn start_ping(&mut self, client: &Arc<Client>, request: &Value) -> Done {
        if self.phase != Phase::On {
            return problem(L(
                "尚未连接。请运行 hahascale status 查看状态。",
                "Not connected. Run hahascale status.",
            ));
        }
        if self.ping.as_ref().is_some_and(|p| !p.client.gone.is_set()) {
            return problem(L("另一个 Ping 正在进行。", "Another ping is running."));
        }
        let (Some(target), Some(count @ 0..=100_000)) =
            (request["target"].as_str(), request["count"].as_u64())
        else {
            return problem("ping");
        };
        let shared = self.session.shared_devices().into_iter().find(|d| d.ip == target);
        let (command, ip) = match shared {
            Some(d) if self.may_ping(&d) => ("SHAREPING", d.ip),
            Some(_) => {
                return problem(L(
                    "暂时不能测试这台共享设备。对方需开启出口，或双方都允许直连。",
                    "This shared device cannot be tested now. It must offer its exit, or both sides must allow direct connections.",
                ))
            }
            None => ("PING", self.find(target, false)?),
        };
        let random = text::random::<4>().map_or(0, u32::from_le_bytes);
        let number = (random % 1_000_000_000 + 1).to_string();
        // The bridge knows these counts. Any other one is stopped here.
        let known = if [10, 30, 100].contains(&count) { count } else { 0 };
        self.session.send(&format!("{command}\t{ip}\t{known}\t{number}"))?;
        self.ping = Some(Ping {
            client: client.clone(),
            ip,
            number,
            count,
            until_direct: request["until_direct"] == true,
        });
        Ok(())
    }
    fn pinged(&mut self, parts: &[&str]) {
        let Some(ping) = self.ping.as_ref().filter(|p| p.number == parts[8]) else {
            return;
        };
        let ended = parts[7] == "1";
        let path = self.session.path(&ping.ip);
        let count: u64 = parts[1].parse().unwrap_or(0);
        let received: u64 = parts[2].parse().unwrap_or(0);
        let last: i64 = parts[6].parse().unwrap_or(-1);
        let enough = !ended
            && (ping.count > 0 && ping.count <= count
                || ping.until_direct && path.direct && count > 0 && last >= 0);
        ping.client.say(json!({"done": ended || enough, "ping": {"ip": ping.ip, "sent": count, "received": received,
            "average": parts[3], "least": parts[4], "most": parts[5], "last": last, "path": path.label(), "code": path.code(), "direct": path.direct, "relayed": path.relayed}}));
        if ended {
            self.ping = None;
        } else if enough || ping.client.gone.is_set() {
            self.stop_ping();
        }
    }
    fn stop_ping(&mut self) {
        let _ = self.session.send("STOPPING");
        self.ping = None;
    }
    fn end_ping(&mut self) {
        if let Some(ping) = self.ping.take() {
            ping.client.refuse(L("连接已断开。", "Disconnected."));
        }
    }
    fn abandoned(&mut self, client: &Arc<Client>) {
        if self.ping.as_ref().is_some_and(|p| Arc::ptr_eq(&p.client, client)) {
            self.stop_ping();
        }
        let ended = |b: &(Arc<Client>, Value)| Arc::ptr_eq(&b.0, client);
        while let Some(at) = self.borrowed.iter().position(ended) {
            let (_, row) = self.borrowed.remove(at);
            if let Some(id) = row["link"].as_str() {
                let api = self.session.api().filter(|_| self.phase == Phase::On);
                self.funnel.end(api.as_deref(), id);
                continue;
            }
            let _ = self.extras.put_back(row["port"].as_str().unwrap_or_default(), row["before"].clone());
            self.sync_extras();
        }
    }

    fn perform(&mut self, client: &Arc<Client>, name: &str, request: &Value) {
        let result = match name {
            "status" => {
                client.done(self.snapshot());
                Ok(())
            }
            "ping" => self.start_ping(client, request),
            "exits" => self.exits(client),
            "trust" => self.trust(client, request),
            "up" => self.up(client, request),
            "set" => self.set(client, request),
            "down" => self.down(client, request["rest"] == true),
            "logout" => self.logout(client),
            "switch" => self.switch(client, request),
            "forget" => self.forget(client, request),
            "adopt" => self.adopt(client, request),
            "serve" => self.serve(client, request),
            "drive" => self.drive(client, request),
            "funnel" => self.funnel(client, request),
            "policy" => self.policy(client),
            "approve" => self.approve(client, request),
            "lock" => self.lock(client, request),
            "cert" => self.cert(client, request),
            "update" => {
                self.run_update(Source::parse(request["source"].as_str().unwrap_or_default()));
                client.done(self.snapshot());
                Ok(())
            }
            _ => self.login(client),
        };
        match result {
            Ok(()) => {}
            Err(Fail::Canceled) => client.refuse(L("已取消。", "Canceled.")),
            Err(Fail::Problem(message)) => client.refuse(&message),
        }
    }
}

fn open_session(shared: &Arc<Shared>, engine: &Path, folder: &Path, generation: u64) -> Session {
    let shared = shared.clone();
    Session::new(
        bridge(engine),
        folder.into(),
        Box::new(move |event| {
            shared.job(move |service| {
                if service.generation == generation {
                    match event {
                        Event::Line(line) => service.handle(&line),
                        Event::Closed => service.lost(),
                    }
                }
            });
        }),
    )
}

// -- socket ------------------------------------------------------------------
fn listen(shared: Arc<Shared>, path: &Path) -> std::io::Result<()> {
    if let Some(folder) = path.parent() {
        fs::create_dir_all(folder)?;
    }
    let _ = fs::remove_file(path);
    let server = UnixListener::bind(path)?;
    // Client.uid decides what each user may do.
    fs::set_permissions(path, fs::Permissions::from_mode(0o666))?;
    thread::spawn(move || {
        for link in server.incoming() {
            match link {
                Ok(link) => {
                    let shared = shared.clone();
                    thread::spawn(move || serve(&shared, link));
                }
                Err(_) => thread::sleep(Duration::from_millis(100)),
            }
        }
    });
    Ok(())
}

fn serve(shared: &Shared, link: UnixStream) {
    let Some(client) = Client::new(link).map(Arc::new) else {
        return;
    };
    let _ = client.link.set_read_timeout(Some(Duration::from_secs(10)));
    let Ok(Some(request)) = Lines::new(&client.link, LINE).next() else {
        return;
    };
    let _ = client.link.set_read_timeout(None);
    let Some(name) = OPEN
        .iter()
        .chain(&COMMANDS)
        .find(|n| request["do"] == **n)
        .copied()
    else {
        return;
    };
    if !OPEN.contains(&name)
        && client.uid != 0
        && client.uid != shared.operator.load(Ordering::Relaxed)
    {
        return client.refuse(L(
            "需要管理员权限，请在命令前加 sudo。",
            "Permission denied. Use sudo.",
        ));
    }
    if name == "take" {
        return take(&client, &request);
    }
    if let Some((asking, status)) = &*lock(&shared.login) {
        if name == "status" {
            return client.done(status.clone());
        }
        if asking.as_ref().is_some_and(|c| !c.gone.is_set()) {
            return client.refuse(L("另一个登录正在进行。", "Another sign-in is in progress."));
        }
    }
    let job = client.clone();
    shared.job(move |service| service.perform(&job, name, &request));
    // Ends when the command finishes or is interrupted.
    while matches!((&client.link).read(&mut [0; 256]), Ok(1..)) {}
    client.gone.set();
    if matches!(name, "ping" | "serve" | "funnel") {
        shared.job(move |service| service.abandoned(&client));
    }
}

/// The names of the received files, or one of them. The user may not open the folder.
fn take(client: &Client, request: &Value) {
    let folder = folder().join(INBOX);
    let Some(name) = request["name"].as_str() else {
        return client.done(json!({ "files": peer::waiting(&folder) }));
    };
    let Some(path) = peer::find(&folder, name) else {
        return;
    };
    if request["remove"] == true {
        if fs::remove_file(path).is_ok() {
            client.done(json!({}));
        }
    } else if let Ok(file) = fs::File::open(path) {
        let _ = send_descriptor(&client.link, file.as_raw_fd());
    }
}

static WAKE: AtomicI32 = AtomicI32::new(-1);
extern "C" fn on_stop(_: libc::c_int) {
    // SAFETY: write is async-signal-safe, and the byte is static.
    unsafe { libc::write(WAKE.load(Ordering::Acquire), b"x".as_ptr().cast(), 1) };
}

pub fn main(engine: PathBuf) -> ExitCode {
    if cfg!(not(feature = "fixture")) && text::uid() != 0 {
        eprintln!("{}", L("请用管理员权限运行。", "Run this as root."));
        return ExitCode::FAILURE;
    }
    let folder = folder();
    text::load(&folder);
    let Ok((wake, waker)) = UnixStream::pair() else {
        return ExitCode::FAILURE;
    };
    WAKE.store(waker.into_raw_fd(), Ordering::Release);
    // SAFETY: the handler only writes to a socket that is never closed.
    unsafe {
        let handler = on_stop as extern "C" fn(libc::c_int) as libc::sighandler_t;
        libc::signal(libc::SIGTERM, handler);
        libc::signal(libc::SIGINT, handler);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN); // A bridge that ended must not end the service.
    }
    let (send, jobs) = channel();
    let operator = text::read(&folder, "operator", 12).and_then(|v| v.parse().ok());
    let shared = Arc::new(Shared {
        jobs: Mutex::new(send),
        operator: AtomicU32::new(operator.unwrap_or(0)),
        login: Mutex::default(),
        updating: AtomicBool::new(false),
    });
    if let Err(e) = listen(shared.clone(), &socket_path()) {
        eprintln!("hahascaled: {e}");
        return ExitCode::FAILURE;
    }
    let (waker, stopping) = (shared.clone(), Arc::new(AtomicBool::new(false)));
    let stop = stopping.clone();
    thread::spawn(move || {
        let _ = (&wake).read(&mut [0]);
        stop.store(true, Ordering::Release);
        if let Some((Some(client), _)) = &*lock(&waker.login) {
            client.gone.set(); // Do not wait for the browser.
        }
        waker.job(|_| ());
    });
    Service::new(shared, engine, folder).run(jobs, &stopping);
    ExitCode::SUCCESS
}
