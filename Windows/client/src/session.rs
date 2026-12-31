//! One sign-in and its tunnel, also across pauses and reconnects. Methods
//! that reach the network block and belong on a worker thread.
use crate::{
    api::{canceled, invalid, Api, Cancel, Res},
    sys::lock,
    engine::{self, Command, Engine, Event, Ticket},
    exit::{address, is_id, Device, Directory, SharedDevice},
    json::Json,
    lang::l,
    paths::{Path, Paths},
    store::{Store, CONNECT},
};
use hahascale_links::{Agent, Options};
use hahascale_runtime::{slot, Identity};
use hahascale_serve::station::Station;
use std::{
    collections::HashSet,
    sync::{Arc, Condvar, Mutex, Weak},
    time::{Duration, Instant},
};

const START: Duration = Duration::from_secs(20);
const CONSENT: Duration = Duration::from_secs(5);

fn failed() -> String {
    l("组网组件无法建立连接，请检查网络及程序文件。", "Can't start the tunnel. Check your network and the application files.").into()
}
fn offline() -> String {
    l("请先连接 haha VPN。", "Connect to haha VPN first.").into()
}
fn busy() -> String {
    l("组网通道繁忙，请稍后重试。", "Tunnel busy. Try again shortly.").into()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectShare {
    Off,
    Once,
    Always,
}
#[derive(Clone, Debug, PartialEq)]
pub enum Note {
    Tunnel(Event),
    /// Direct paths, the exit path or the last hop changed.
    Paths,
    /// Permission for direct sharing changed.
    Share,
    /// The connection ended without a request.
    Lost,
}
pub enum SignIn<'a> {
    Password { username: &'a str, password: &'a str, invite: Option<&'a str> },
    Browser { show: &'a dyn Fn(&str), cancel: &'a Cancel },
    /// Continue the saved or paused sign-in.
    Resume,
}

#[derive(Default)]
struct Run {
    id: u64,
    engine: Option<Engine>,
    ready: Option<bool>,
    closing: bool,
    keep_login: bool,
    ip: String,
    device: String,
    devices: HashSet<String>,
    shared: Vec<SharedDevice>,
    paths: Paths,
    keys: Option<Identity>,
    exit: Option<u16>,
    exit_direct: Option<bool>,
    can_share: bool,
    sharing: bool,
    pending: Option<bool>,
    consent: u64,
}
#[derive(Default)]
struct State {
    run: Option<(Arc<Api>, Run)>,
    paused: Option<Arc<Api>>,
    owner: Option<(Arc<Api>, String)>,
    always_share: bool,
    revoke_failed: bool,
    wants: bool,
    persistent: bool,
    saved_until: i64,
    disposed: bool,
    next: u64,
}
type Connect = Box<dyn Fn() -> Res<Api> + Send + Sync>;
type Launch = Box<dyn Fn(Ticket, Box<dyn Fn(Event) + Send>) -> std::io::Result<Engine> + Send + Sync>;
pub struct Session {
    me: Weak<Session>,
    state: Mutex<State>,
    changed: Condvar,
    store: Store,
    connect: Connect,
    launch: Launch,
    notify: Box<dyn Fn(Note) + Send + Sync>,
    /// What this device offers, for one account.
    station: Mutex<Option<(String, Arc<Station>)>>,
}
/// Captured before asking, so that a choice cannot reach another connection.
#[derive(Clone)]
pub struct Consent {
    owner: Option<(Arc<Api>, String)>,
    run: Option<(u64, u64)>,
    choice: DirectShare,
}

impl Session {
    pub fn new(store: Store, notify: impl Fn(Note) + Send + Sync + 'static) -> Arc<Session> {
        Self::with(store, Box::new(Api::new), Box::new(|t, f| Engine::start(t, None, f)), notify)
    }
    fn with(store: Store, connect: Connect, launch: Launch, notify: impl Fn(Note) + Send + Sync + 'static) -> Arc<Session> {
        Arc::new_cyclic(|me| Session {
            me: me.clone(),
            state: Mutex::default(),
            changed: Condvar::new(),
            store,
            connect,
            launch,
            notify: Box::new(notify),
            station: Mutex::default(),
        })
    }
    fn read<T>(&self, f: impl FnOnce(&State) -> T) -> T {
        f(&lock(&self.state))
    }
    fn live<T>(&self, f: impl FnOnce(&Api, &Run) -> Option<T>) -> Option<T> {
        self.read(|s| s.run.as_ref().filter(|(_, r)| !r.closing).and_then(|(a, r)| f(a, r)))
    }

    pub fn ip(&self) -> String {
        self.live(|_, r| Some(r.ip.clone())).unwrap_or_default()
    }
    /// "account/device" of a verified connection.
    pub fn binding(&self) -> Option<String> {
        let disposed = self.read(|s| s.disposed);
        self.live(|a, r| {
            let ok = !disposed && r.keep_login && !a.expired() && is_id(&r.device) && address(&r.ip);
            ok.then(|| format!("{}/{}", a.account(), r.device))
        })
    }
    /// None without a connection, or if its files cannot be read.
    pub fn station(&self) -> Option<Arc<Station>> {
        self.station_of(self.binding()?.split('/').next()?)
    }
    fn station_of(&self, account: &str) -> Option<Arc<Station>> {
        let mut now = lock(&self.station);
        if now.as_ref().is_none_or(|v| v.0 != account) {
            let files = Arc::new(self.store.files(account)?);
            *now = Some((account.into(), Arc::new(Station::open(files, &self.store.certificates(account), CONNECT)?)));
        }
        now.as_ref().map(|v| v.1.clone())
    }
    /// The key by which ssh knows this device, made when it is first needed.
    pub fn ssh_key(&self) -> Option<String> {
        use hahascale_serve::station::Files;
        let files = self.store.files(self.binding()?.split('/').next()?)?;
        // Two visitors at once must see the same.
        let _turn = lock(&self.station);
        if let Some(key) = files.read("ssh-key").ok()? {
            return Some(key);
        }
        let key = crate::sys::hex(&crate::sys::random::<32>().ok()?);
        files.write("ssh-key", &key).then_some(key)
    }
    /// The public key of this device in the tunnel.
    pub fn own_key(&self) -> Option<String> {
        self.live(|_, r| r.keys.as_ref().map(|k| k.public()))
    }
    /// For the shared code, which has another kind of JSON.
    pub fn ask_server(&self, path: &str, body: &serde_json::Value) -> Result<serde_json::Value, String> {
        let (api, id, ..) = self.connected().map_err(|e| e.to_string())?;
        let reply = self.checked(&api, id, api.call(path, Some(crate::offers::to_json(body)))).map_err(|e| e.to_string())?;
        Ok(crate::offers::to_value(&reply))
    }
    pub fn username(&self) -> String {
        self.read(|s| s.paused.as_ref().or(s.run.as_ref().map(|r| &r.0)).map(|a| a.username())).unwrap_or_default()
    }
    pub fn wants_connection(&self) -> bool {
        self.read(|s| s.wants)
    }
    pub fn persistent(&self) -> bool {
        self.read(|s| s.persistent)
    }
    /// For account pages. Pausing the tunnel does not sign out.
    pub fn account(&self) -> Option<Arc<Api>> {
        self.read(|s| Self::account_of(s))
    }
    fn account_of(s: &State) -> Option<Arc<Api>> {
        let run = s.run.as_ref().filter(|(_, r)| r.keep_login && !r.closing).map(|r| &r.0);
        s.paused.as_ref().or(run).filter(|a| !s.disposed && !a.expired()).cloned()
    }
    pub fn has_login(&self) -> bool {
        self.read(|s| {
            let run = s.run.as_ref().filter(|(_, r)| r.keep_login).map(|r| &r.0);
            !s.disposed && s.paused.as_ref().or(run).is_some_and(|a| !a.expired())
        })
    }
    pub fn path(&self, ip: &str) -> Path {
        self.live(|_, r| Some(r.paths.get(slot(ip).ok()?, Instant::now()))).unwrap_or_default()
    }
    pub fn udp(&self) -> Option<bool> {
        self.live(|_, r| r.paths.udp())
    }
    /// A connection with one known key, for the pictures of the pages.
    #[cfg(test)]
    pub fn show_key(&self, peer: u16, changed: bool) {
        let mut s = lock(&self.state);
        let api = Arc::new(Api::new().unwrap());
        let run = &mut s.run.get_or_insert_with(|| (api, Run::default())).1;
        run.paths.keys.insert(peer, (changed, "26394 45532 41530 19025 84316 00472 66021 71938".into()));
    }
    /// Whether the key of this device changed, and the safety code.
    pub fn safety(&self, ip: &str) -> Option<(bool, String)> {
        self.live(|_, r| r.paths.keys.get(&slot(ip).ok()?).cloned())
    }
    pub fn next_path_expiry(&self) -> Option<Duration> {
        self.live(|_, r| r.paths.next_expiry(Instant::now()))
    }
    pub fn direct_count(&self) -> usize {
        self.live(|_, r| Some(r.paths.direct.len())).unwrap_or(0)
    }
    /// Some(true) is direct, Some(false) is the relay.
    pub fn exit_path(&self, ip: &str) -> Option<bool> {
        self.live(|_, r| {
            let peer = slot(ip).ok()?;
            if r.exit == Some(peer) { r.exit_direct } else { r.paths.direct_exits.contains(&peer).then_some(true) }
        })
    }
    pub fn can_share_directly(&self) -> bool {
        self.live(|_, r| Some(r.can_share)).unwrap_or(false)
    }
    pub fn shares_directly(&self) -> bool {
        self.live(|_, r| Some(r.sharing)).unwrap_or(false)
    }
    pub fn changing_consent(&self) -> bool {
        self.live(|_, r| Some(r.pending.is_some())).unwrap_or(false)
    }
    pub fn revocation_failed(&self) -> bool {
        self.read(|s| s.revoke_failed)
    }
    pub fn direct_share(&self) -> DirectShare {
        if self.read(|s| s.always_share) {
            DirectShare::Always
        } else if self.shares_directly() {
            DirectShare::Once
        } else {
            DirectShare::Off
        }
    }
    pub fn shared_devices(&self) -> Vec<SharedDevice> {
        self.live(|_, r| Some(r.shared.clone())).unwrap_or_default()
    }

    fn track(&self) -> Res<Arc<Api>> {
        let api = Arc::new((self.connect)()?);
        let (me, this) = (self.me.clone(), Arc::downgrade(&api));
        *lock(&api.renewed) = Some(Box::new(move || {
            if let (Some(s), Some(api)) = (me.upgrade(), this.upgrade()) {
                s.renewed(&api);
            }
        }));
        Ok(api)
    }
    // Only an already saved sign-in of the active client is updated.
    fn renewed(&self, api: &Arc<Api>) {
        let mut s = lock(&self.state);
        let active = s.paused.as_ref().or(s.run.as_ref().map(|r| &r.0)).is_some_and(|a| Arc::ptr_eq(a, api));
        if s.disposed || !s.persistent || !active {
            return;
        }
        if let Some(login) = api.saved(s.wants).filter(|v| v.until != s.saved_until) {
            if self.store.save_login(&login) {
                s.saved_until = login.until;
            }
        }
    }
    fn remember(&self, s: &mut State, api: &Api, connect: bool) {
        if s.persistent && s.wants == connect {
            return;
        }
        s.wants = connect;
        let login = api.saved(connect).filter(|v| self.store.save_login(v));
        s.persistent = login.is_some();
        s.saved_until = login.map_or(0, |v| v.until);
        if !s.persistent {
            self.store.clear_login();
        }
    }
    fn forget(&self, s: &mut State) {
        s.wants = false;
        s.persistent = false;
        s.saved_until = 0;
        s.owner = None;
        s.always_share = false;
        s.revoke_failed = false;
        self.store.clear_login();
    }
    /// Loads the saved sign-in without contacting anything.
    pub fn restore(&self) -> bool {
        let Ok(api) = self.track() else {
            return false;
        };
        let mut s = lock(&self.state);
        if s.disposed || s.run.is_some() || s.paused.is_some() {
            return false;
        }
        let Some(login) = self.store.login() else {
            return false;
        };
        api.restore(&login);
        s.persistent = true;
        s.saved_until = login.until;
        s.wants = login.connect;
        s.paused = Some(api);
        true
    }
    /// Reads the saved consent once the server has confirmed the account.
    pub fn load_consent(&self, api: &Arc<Api>) {
        let mut s = lock(&self.state);
        let active = s.paused.as_ref().is_some_and(|a| Arc::ptr_eq(a, api))
            || s.run.as_ref().is_some_and(|(a, r)| Arc::ptr_eq(a, api) && !r.closing);
        let account = api.account();
        if s.disposed || !active || api.expired() || !is_id(&account)
            || s.owner.as_ref().is_some_and(|(a, id)| Arc::ptr_eq(a, api) && *id == account)
        {
            return;
        }
        s.always_share = self.store.direct_share(&account);
        s.revoke_failed = false;
        s.owner = Some((api.clone(), account));
    }

    pub fn open(&self, how: SignIn) -> Res<()> {
        let resume = matches!(how, SignIn::Resume);
        let fresh = if resume { None } else { Some(self.track()?) };
        let (api, id) = {
            let mut s = lock(&self.state);
            if s.disposed {
                return Err(offline());
            }
            if s.run.is_some() {
                return Err(l("请先断开当前连接。", "Disconnect the current session first.").into());
            }
            if resume != s.paused.is_some() {
                return Err(offline());
            }
            let api = s.paused.take().or(fresh).ok_or_else(offline)?;
            s.next += 1;
            let id = s.next;
            if resume {
                self.remember(&mut s, &api, true);
            }
            s.run = Some((api.clone(), Run { id, keep_login: resume, ..Default::default() }));
            (api, id)
        };
        let result = self.establish(&api, id, how);
        if result.is_err() {
            self.stop(id, false);
            self.wait_closed(id);
        }
        result
    }
    fn alive(&self, id: u64) -> bool {
        self.live(|_, r| Some(r.id == id)).unwrap_or(false)
    }
    fn establish(&self, api: &Arc<Api>, id: u64, how: SignIn) -> Res<()> {
        let mut wanted = None;
        let mut stop: Option<&Cancel> = None;
        match how {
            SignIn::Resume => api.validate()?,
            SignIn::Browser { show, cancel } => {
                stop = Some(cancel);
                api.browser_login(show, cancel)?;
            }
            SignIn::Password { username, password, invite } => {
                wanted = Some(username.trim().to_lowercase());
                api.login(username, password, invite)?;
            }
        }
        let account = api.account();
        if !self.alive(id) || !is_id(&account) || wanted.is_some_and(|v| v != api.username().to_lowercase()) {
            return Err(failed());
        }
        let installation = self
            .store
            .installation(&account)
            .map_err(|_| l("无法读取或保存本机设备标识。", "Could not read or save this device's identity."))?;
        let keys = self
            .store
            .keys(&account)
            .map_err(|_| l("无法读取或保存本机的加密密钥。", "Could not read or save the encryption key of this device."))?;
        let station = self
            .station_of(&account)
            .ok_or_else(|| l("无法读取设备锁或本机共享的设置，未连接。", "Could not read the lock or what this device shares, so nothing was connected."))?;
        station.fresh();
        let reply = api.ticket(&installation, &keys.public())?;
        let ticket = Ticket { signed: station.signed(), keys, token: reply.str("token").into(), id: reply.str("id").into(), ip: reply.str("ip").into() };
        if !self.alive(id) || !is_id(&ticket.id) || reply.get("mtu").int() != Some(1280) || !address(&ticket.ip)
            || !hahascale_runtime::hex(&ticket.token, 64)
        {
            return Err(failed());
        }
        if stop.is_some_and(Cancel::is_set) {
            return Err(canceled());
        }
        self.load_consent(api);
        let own = ticket.ip.clone();
        {
            let mut s = lock(&self.state);
            let Some((_, run)) = s.run.as_mut().filter(|(_, r)| r.id == id && !r.closing) else {
                return Err(failed());
            };
            run.device = ticket.id.clone();
            run.keys = Some(ticket.keys.clone());
            let me = self.me.clone();
            let engine = (self.launch)(ticket, Box::new(move |e| {
                if let Some(s) = me.upgrade() {
                    s.event(id, &own, e);
                }
            }));
            run.engine = Some(engine.map_err(|_| failed())?);
        }
        let (s, late) = self
            .changed
            .wait_timeout_while(lock(&self.state), START, |s| {
                s.run.as_ref().is_some_and(|(_, r)| r.id == id && r.ready.is_none())
            })
            .unwrap_or_else(|e| e.into_inner());
        if late.timed_out() {
            return Err(l("等待组网组件响应超时。", "Tunnel startup timed out.").into());
        }
        match &s.run {
            Some((_, r)) if r.id == id && r.ready == Some(true) && !r.closing => {
                drop(s);
                self.serve_links(api, id, installation);
                Ok(())
            }
            _ => Err(failed()),
        }
    }
    /// Public links are made in the user center. A connected device opens them.
    fn serve_links(&self, api: &Arc<Api>, id: u64, installation: String) {
        let Some(folder) = self.store.folder().map(|f| f.join("links")) else {
            return;
        };
        let (me, api) = (self.me.clone(), api.clone());
        std::thread::spawn(move || {
            let mut agent = Agent::new(move || Options { server: CONNECT.into(), port: 443, folder: folder.clone(), root: None });
            agent.set(true);
            while let Some(s) = me.upgrade().filter(|s| s.alive(id)) {
                if agent.due() {
                    if let Ok(reply) = s.checked(&api, id, api.serve_links(&installation)) {
                        agent.opened(reply.str("token"));
                    }
                }
                // Also wakes up when the connection ends.
                drop(s.changed.wait_timeout_while(lock(&s.state), Duration::from_secs(5), |s| {
                    s.run.as_ref().is_some_and(|(_, r)| r.id == id && !r.closing)
                }));
            }
        });
    }

    fn event(&self, id: u64, own: &str, event: Event) {
        let mut guard = lock(&self.state);
        let s = &mut *guard;
        let Some((api, run)) = s.run.as_mut().filter(|(_, r)| r.id == id && !r.closing) else {
            return;
        };
        let note = match event {
            Event::Closed(_) => {
                drop(guard);
                return self.stop(id, true);
            }
            Event::Ready => {
                run.keep_login = true;
                run.ip = own.into();
                run.ready = Some(true);
                run.can_share = true;
                if let Some(e) = run.engine.as_ref().filter(|_| self.store.shields()) {
                    e.send(Command::Shields(true));
                }
                let api = api.clone();
                self.remember(s, &api, true);
                let allowed = s.always_share && !api.expired()
                    && s.owner.as_ref().is_some_and(|(a, v)| Arc::ptr_eq(a, &api) && *v == api.account());
                if allowed {
                    let _ = self.queue_consent(s, true);
                }
                self.changed.notify_all();
                Note::Share
            }
            Event::DirectShare(on) => {
                if on && run.pending != Some(true) {
                    drop(guard);
                    return self.stop(id, true);
                }
                run.sharing = on;
                run.pending = None;
                Note::Share
            }
            Event::Exit(state) => {
                run.exit = match state {
                    engine::Exit::Peer(p) => Some(p),
                    _ => None,
                };
                run.exit_direct = None;
                drop(guard);
                (self.notify)(Note::Tunnel(event));
                return (self.notify)(Note::Paths);
            }
            Event::ExitPath(peer, direct) => {
                if run.exit != Some(peer) || run.exit_direct.replace(direct) == Some(direct) {
                    return;
                }
                Note::Paths
            }
            Event::Sent(peer, direct) => {
                if !run.paths.sent(peer, direct, Instant::now()) {
                    return;
                }
                Note::Paths
            }
            Event::Direct(peers) => {
                run.paths.direct = peers.into_iter().collect();
                Note::Paths
            }
            Event::DirectExit(peers) => {
                run.paths.direct_exits = peers.into_iter().collect();
                Note::Paths
            }
            Event::Paths { udp, peers } => {
                run.paths.report(udp, peers);
                Note::Paths
            }
            Event::Learned(id, key) => {
                if let Some(keys) = &mut run.keys {
                    keys.learn(id, key);
                    self.store.save_keys(&api.account(), keys);
                }
                return;
            }
            Event::Keys(keys) => {
                run.paths.keys = keys;
                Note::Paths
            }
            e @ (Event::Offer(_) | Event::Ping(_)) => Note::Tunnel(e),
        };
        drop(guard);
        (self.notify)(note);
    }

    pub fn send(&self, command: Command) -> Res<()> {
        self.live(|_, r| Some(r.engine.as_ref().filter(|_| !r.ip.is_empty()).map(|e| e.send(command))))
            .flatten()
            .ok_or_else(offline)
            .and_then(|sent| if sent { Ok(()) } else { Err(busy()) })
    }
    /// Lets the adapter hand over packets without the session lock.
    pub fn engine(&self) -> Option<Engine> {
        self.live(|_, r| r.engine.clone())
    }

    pub fn prepare_share(&self, choice: DirectShare) -> Consent {
        self.read(|s| Consent {
            owner: s.owner.clone(),
            run: s.run.as_ref().map(|(_, r)| (r.id, r.consent)),
            choice,
        })
    }
    pub fn apply_share(&self, c: Consent) -> Res<()> {
        let mut guard = lock(&self.state);
        let s = &mut *guard;
        let same = |a: &(Arc<Api>, String), b: &(Arc<Api>, String)| Arc::ptr_eq(&a.0, &b.0) && a.1 == b.1;
        let owner = c.owner.filter(|o| {
            s.owner.as_ref().is_some_and(|v| same(v, o))
                && o.0.account() == o.1
                && Self::account_of(s).is_some_and(|a| Arc::ptr_eq(&a, &o.0))
        });
        let run = s.run.as_ref().map(|(_, r)| r);
        let Some((_, account)) = owner.filter(|_| {
            run.map(|r| (r.id, r.consent)) == c.run
                && run.is_none_or(|r| r.pending.is_none())
                && (c.choice == DirectShare::Off || run.is_some_and(|r| r.can_share))
        }) else {
            return Err(offline());
        };
        let keep = c.choice == DirectShare::Always;
        // A previous permission may exist even if its record was unreadable,
        // so Off and Once always clear it.
        if (!keep || !s.always_share) && !self.store.save_direct_share(&account, keep) {
            if !keep {
                s.always_share = false;
                s.revoke_failed = true;
                if s.run.is_some() {
                    let _ = self.queue_consent(s, false);
                }
            }
            return Err(l("无法保存设置，请重试。", "Could not save the setting. Try again.").into());
        }
        s.always_share = keep;
        s.revoke_failed = false;
        if s.run.is_some() { self.queue_consent(s, c.choice != DirectShare::Off) } else { Ok(()) }
    }
    fn queue_consent(&self, s: &mut State, allow: bool) -> Res<()> {
        let Some((_, run)) = &mut s.run else {
            return Ok(());
        };
        run.consent += 1;
        if run.sharing == allow {
            return Ok(());
        }
        let (id, generation) = (run.id, run.consent);
        let sent = run.engine.as_ref().is_some_and(|e| e.send(Command::DirectShare(allow)));
        // Without an answer the actual permission is unknown: end the tunnel.
        let me = self.me.clone();
        let wait = if sent { CONSENT } else { Duration::ZERO };
        if sent {
            run.pending = Some(allow);
        }
        if sent || !allow {
            std::thread::spawn(move || {
                std::thread::sleep(wait);
                let Some(me) = me.upgrade() else {
                    return;
                };
                let stuck = me.live(|_, r| Some(r.id == id && r.consent == generation && (!sent || r.pending.is_some())));
                if stuck == Some(true) {
                    me.stop(id, true);
                }
            });
        }
        if sent { Ok(()) } else { Err(busy()) }
    }

    fn connected(&self) -> Res<(Arc<Api>, u64, String, String)> {
        self.read(|s| {
            s.run
                .as_ref()
                .filter(|(_, r)| !r.closing && !r.ip.is_empty())
                .map(|(a, r)| (a.clone(), r.id, r.ip.clone(), r.device.clone()))
        })
        .ok_or_else(offline)
    }
    fn checked<T>(&self, api: &Api, id: u64, result: Res<T>) -> Res<T> {
        if api.expired() {
            self.stop(id, true);
        }
        result
    }
    /// This account's own devices. Received shares are kept apart.
    pub fn devices(&self) -> Res<Vec<Device>> {
        let (api, id, own, _) = self.connected()?;
        let rows = self.checked(&api, id, api.devices())?;
        let (list, shared) = sort_devices(&rows, &api.username(), &api.account(), &own);
        let mut s = lock(&self.state);
        let Some((_, run)) = s.run.as_mut().filter(|(_, r)| r.id == id && !r.closing) else {
            return Err(offline());
        };
        run.devices = list.iter().map(|d| d.id.clone()).collect();
        run.shared = shared;
        Ok(list)
    }
    pub fn exit_peers(&self, devices: &[Device]) -> Res<Directory> {
        let (api, id, own, device) = self.connected()?;
        let reply = self.checked(&api, id, api.exit_peers(&device))?;
        if !self.alive(id) {
            return Err(offline());
        }
        Directory::new(&reply, &own, devices).ok_or_else(invalid)
    }
    /// What this device uses. The answer has what the user center asks for.
    pub fn report_settings(&self, body: &Json) -> Res<Json> {
        let (api, id, ..) = self.connected()?;
        self.checked(&api, id, api.call("tunnel/settings", Some(body.clone())))
    }
    /// Subnets that this device shares, and those of the other devices.
    pub fn report_routes(&self, body: &Json) -> Res<Json> {
        let (api, id, ..) = self.connected()?;
        self.checked(&api, id, api.call("tunnel/routes", Some(body.clone())))
    }
    pub fn favorite(&self, device: &str, on: bool) -> Res<()> {
        let (api, id, ..) = self.connected()?;
        if !self.live(|_, r| Some(r.devices.contains(device))).unwrap_or(false) {
            return Err(l("请刷新列表后再选择设备。", "Refresh the list and select a device.").into());
        }
        self.checked(&api, id, api.favorite(device, on))
    }

    fn stop(&self, id: u64, unexpected: bool) {
        let mut s = lock(&self.state);
        let Some((_, run)) = s.run.as_mut().filter(|(_, r)| r.id == id && !r.closing) else {
            return;
        };
        run.closing = true;
        run.ready = Some(false);
        let notify = unexpected && !run.ip.is_empty();
        run.ip.clear();
        if let Some(e) = run.engine.take() {
            e.stop();
        }
        self.changed.notify_all();
        let me = self.me.clone();
        std::thread::spawn(move || {
            if let Some(me) = me.upgrade() {
                me.shut_down(id, notify);
            }
        });
    }
    fn shut_down(&self, id: u64, notify: bool) {
        let mut s = lock(&self.state);
        let Some((api, keep)) = s.run.as_ref().filter(|(_, r)| r.id == id).map(|(a, r)| (a.clone(), r.keep_login)) else {
            return;
        };
        if api.expired() {
            self.forget(&mut s);
        }
        if keep && !s.disposed && !api.expired() {
            s.paused = Some(api);
        } else {
            let revoke = !keep || !s.persistent;
            drop(s);
            if revoke {
                let (tx, rx) = std::sync::mpsc::channel();
                let api = api.clone();
                std::thread::spawn(move || {
                    api.logout();
                    let _ = tx.send(());
                });
                let _ = rx.recv_timeout(Duration::from_secs(3));
            }
            api.close();
            s = lock(&self.state);
        }
        s.run = None;
        let tell = notify && !s.disposed;
        drop(s);
        self.changed.notify_all();
        if tell {
            (self.notify)(Note::Lost);
        }
    }
    fn wait_closed(&self, id: u64) {
        let _wait = self
            .changed
            .wait_timeout_while(lock(&self.state), Duration::from_secs(10), |s| {
                s.run.as_ref().is_some_and(|(_, r)| r.id == id)
            });
    }
    /// Stops the tunnel and keeps the sign-in. The next start stays paused.
    pub fn pause(&self) -> Res<()> {
        let id = {
            let mut guard = lock(&self.state);
            let s = &mut *guard;
            if s.disposed {
                return Err(offline());
            }
            if let Some(api) = s.paused.clone() {
                self.remember(s, &api, false);
                return Ok(());
            }
            let Some((api, id)) = s.run.as_ref().filter(|(_, r)| r.keep_login).map(|(a, r)| (a.clone(), r.id)) else {
                return Err(offline());
            };
            self.remember(s, &api, false);
            id
        };
        self.stop(id, false);
        self.wait_closed(id);
        Ok(())
    }
    fn finish(&self, keep: bool) {
        let id = {
            let mut guard = lock(&self.state);
            let s = &mut *guard;
            if keep {
                s.disposed = true;
            } else if !s.disposed {
                self.forget(s);
            }
            if let Some(api) = s.paused.take() {
                s.next += 1;
                s.run = Some((api, Run { id: s.next, keep_login: keep, ..Default::default() }));
            }
            let Some((_, run)) = &mut s.run else {
                return;
            };
            if !keep && !s.disposed {
                run.keep_login = false;
            }
            run.id
        };
        self.stop(id, false);
        self.wait_closed(id);
    }
    /// Signs out here and on the server.
    pub fn disconnect(&self) {
        self.finish(false);
    }
    /// Ends this process's use. A saved sign-in stays for the next start.
    pub fn close(&self) {
        self.finish(true);
    }
}

fn sort_devices(rows: &[Json], username: &str, account: &str, own: &str) -> (Vec<Device>, Vec<SharedDevice>) {
    let blocked = |d: &Json| ["blocked", "pendingApproval", "adminBlocked", "accountDisabled"].iter().any(|f| d.yes(f));
    let usable = |d: &&Json| d.yes("tunnel") && is_id(d.str("id")) && address(d.str("ip"));
    let mine: Vec<Device> = rows
        .iter()
        .filter(usable)
        .filter(|d| {
            let owner = d.str("ownerId");
            !d.yes("shared") && d.str("owner") == username && (owner.is_empty() || owner == account)
        })
        .map(|d| Device {
            id: d.str("id").into(),
            ip: d.str("ip").into(),
            ipv6: d.str("ipv6").into(),
            name: d.str("name").into(),
            os: d.str("os").into(),
            online: d.yes("online"),
            favorite: d.yes("favorite"),
            blocked: blocked(d),
            meta: d.clone(),
        })
        .collect();
    let mut taken: HashSet<&str> = mine.iter().map(|d| d.ip.as_str()).chain([own]).collect();
    let ids: HashSet<&str> = mine.iter().map(|d| d.id.as_str()).collect();
    let mut shared = Vec::new();
    for d in rows.iter().filter(usable) {
        let (owner, access) = (d.str("owner"), d.str("access"));
        if !d.yes("shared")
            || ids.contains(d.str("id"))
            || owner.trim().is_empty()
            || owner.to_lowercase() == username.to_lowercase()
            || d.str("ownerId") == account
            || access.is_empty()
            || access == "none" && !d.yes("exitNode")
            || blocked(d)
            || d.yes("ownerBlocked")
            || !taken.insert(d.str("ip"))
        {
            continue;
        }
        shared.push(SharedDevice {
            id: d.str("id").into(),
            ip: d.str("ip").into(),
            ipv6: d.str("ipv6").into(),
            name: d.str("name").into(),
            owner: owner.into(),
            access: access.into(),
            online: d.yes("online"),
            exit_node: d.yes("exitNode"),
            meta: d.clone(),
        });
    }
    (mine, shared)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::{api::tests::{fake, ok, signed, SALT, USER}, sys::scratch};
    use std::sync::mpsc;

    pub struct Fixture {
        pub session: Arc<Session>,
        notes: Mutex<mpsc::Receiver<Note>>,
        events: Arc<Mutex<Option<Box<dyn Fn(Event) + Send>>>>,
        calls: Arc<Mutex<Vec<String>>>,
        /// Every body sent to a path, and what the controller answers there.
        pub said: Arc<Mutex<Vec<(String, String)>>>,
        pub answers: Arc<Mutex<std::collections::HashMap<&'static str, String>>>,
        pub store: Store,
    }
    // The engine is real but its peer is a closed loopback port; the tests
    // deliver the events themselves.
    pub fn fixture(store: Store, me: u32) -> Fixture {
        let calls: Arc<Mutex<Vec<String>>> = Arc::default();
        let events: Arc<Mutex<Option<Box<dyn Fn(Event) + Send>>>> = Arc::default();
        let (tx, notes) = mpsc::channel();
        let (said, answers): (Arc<Mutex<Vec<_>>>, Arc<Mutex<std::collections::HashMap<_, String>>>) = Default::default();
        let (log, slot) = (calls.clone(), events.clone());
        let (bodies, given) = (said.clone(), answers.clone());
        let connect: Connect = Box::new(move || {
            let (log, bodies, given) = (log.clone(), bodies.clone(), given.clone());
            Ok(fake(move |path, body| {
                lock(&log).push(path.into());
                lock(&bodies).push((path.to_owned(), body.to_owned()));
                if let Some(v) = lock(&given).get(path) {
                    return ok(v);
                }
                match path {
                    "salt" => ok(SALT),
                    "login" => signed(),
                    "me" => (me, signed().1, String::new()),
                    "tunnel/ticket" => ok(&format!(
                        r#"{{"ok":true,"id":"{}","ip":"10.203.0.7","mtu":1280,"token":"{}"}}"#, "c".repeat(24), "d".repeat(64))),
                    _ => ok(r#"{"ok":true}"#),
                }
            }).0)
        });
        let launch: Launch = Box::new(move |t, f| {
            let hold = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = hold.local_addr().unwrap();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(20));
                drop(hold);
            });
            *lock(&slot) = Some(f);
            Engine::start(t, Some(address), |_| ())
        });
        let session = Session::with(store.clone(), connect, launch, move |n| {
            let _ = tx.send(n);
        });
        Fixture { session, notes: Mutex::new(notes), events, calls, said, answers, store }
    }
    impl Fixture {
        fn fire(&self, e: Event) {
            for _ in 0..500 {
                if let Some(f) = &*lock(&self.events) {
                    return f(e);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            panic!("engine was not started");
        }
        fn open(&self, how: SignIn<'_>) -> Res<()> {
            // A later run brings a new event sink.
            *lock(&self.events) = None;
            std::thread::scope(|s| {
                s.spawn(|| self.fire(Event::Ready));
                self.session.open(how)
            })
        }
        pub fn sign_in(&self) {
            self.open(SignIn::Password { username: "Alice", password: "secret", invite: None }).unwrap();
        }
        fn wait_for(&self, path: &str, times: usize) {
            for _ in 0..500 {
                if self.called(path) >= times {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(self.called(path), times);
        }
        fn called(&self, path: &str) -> usize {
            lock(&self.calls).iter().filter(|c| *c == path).count()
        }
    }
    #[test]
    fn sign_in_pause_resume_and_restart_keep_one_login() {
        let store = Store(Some(scratch("session")));
        let f = fixture(store.clone(), 200);
        assert!(!f.session.restore());
        f.sign_in();
        assert_eq!(f.session.ip(), "10.203.0.7");
        assert_eq!(f.session.binding().unwrap(), format!("{USER}/{}", "c".repeat(24)));
        assert!(f.session.persistent() && store.login().unwrap().connect);
        assert!(f.session.open(SignIn::Resume).is_err());
        f.wait_for("links/device", 1);
        f.session.pause().unwrap();
        assert!(f.session.ip().is_empty() && f.session.has_login() && f.session.binding().is_none());
        assert!(!store.login().unwrap().connect && f.called("logout") == 0);
        f.open(SignIn::Resume).unwrap();
        assert!(store.login().unwrap().connect && f.called("tunnel/ticket") == 2 && f.called("me") == 1);
        f.wait_for("links/device", 2);
        f.session.close();
        assert!(store.login().is_some() && f.called("logout") == 0 && !f.session.has_login());
        let next = fixture(store.clone(), 200);
        assert!(next.session.restore() && next.session.wants_connection() && next.session.username() == "alice");
        next.session.disconnect();
        assert!(store.login().is_none() && next.called("logout") == 1);
        assert!(lock(&f.notes).try_iter().all(|n| n != Note::Lost));
        std::fs::remove_dir_all(store.0.unwrap()).unwrap();
    }
    #[test]
    fn a_lost_tunnel_keeps_the_login_and_an_expired_one_does_not() {
        let store = Store(Some(scratch("lost")));
        let f = fixture(store.clone(), 401);
        f.sign_in();
        f.fire(Event::Closed(false));
        assert!(lock(&f.notes).iter().any(|n| n == Note::Lost));
        assert!(f.session.has_login() && f.session.wants_connection() && store.login().is_some());
        assert!(f.session.open(SignIn::Resume).is_err());
        assert!(!f.session.has_login() && store.login().is_none() && !f.session.wants_connection());
        std::fs::remove_dir_all(store.0.unwrap()).unwrap();
    }
    #[test]
    fn direct_sharing_needs_an_answer_and_the_same_connection() {
        let store = Store(Some(scratch("consent")));
        let f = fixture(store.clone(), 200);
        f.sign_in();
        let old = f.session.prepare_share(DirectShare::Always);
        let once = f.session.prepare_share(DirectShare::Once);
        f.session.apply_share(once).unwrap();
        assert!(f.session.changing_consent() && f.session.direct_share() == DirectShare::Off);
        f.fire(Event::DirectShare(true));
        assert!(f.session.shares_directly() && f.session.direct_share() == DirectShare::Once);
        assert!(f.session.apply_share(old).is_err() && !store.direct_share(USER));
        f.session.apply_share(f.session.prepare_share(DirectShare::Always)).unwrap();
        assert!(store.direct_share(USER) && f.session.direct_share() == DirectShare::Always);
        // An unrequested permission ends the connection.
        f.session.apply_share(f.session.prepare_share(DirectShare::Off)).unwrap();
        f.fire(Event::DirectShare(false));
        assert!(!store.direct_share(USER) && !f.session.shares_directly());
        f.fire(Event::DirectShare(true));
        assert!(lock(&f.notes).iter().any(|n| n == Note::Lost));
        std::fs::remove_dir_all(f.store.0.clone().unwrap()).unwrap();
    }
    #[test]
    fn received_shares_are_never_own_devices() {
        let row = |id: char, ip: u8, extra: &str| {
            format!(r#"{{"id":"{}","ip":"10.203.0.{ip}","name":"n","tunnel":true,{extra}}}"#, id.to_string().repeat(24))
        };
        let text = format!(
            "[{},{},{},{},{},{}]",
            row('1', 1, r#""owner":"alice","online":true"#),
            row('2', 2, r#""owner":"bob","ownerId":"bbbbbbbbbbbbbbbbbbbbbbbb""#),
            row('3', 3, r#""owner":"bob","shared":true,"access":"tcp:22""#),
            row('4', 4, r#""owner":"bob","shared":true,"access":"none""#),
            row('5', 1, r#""owner":"bob","shared":true,"access":"all""#),
            row('6', 6, r#""owner":"Alice","shared":true,"access":"all""#),
        );
        let rows = Json::parse(&text).unwrap();
        let (mine, shared) = sort_devices(rows.list().unwrap(), "alice", USER, "10.203.0.7");
        assert_eq!(mine.iter().map(|d| &d.id[..1]).collect::<String>(), "1");
        assert_eq!(shared.iter().map(|d| &d.id[..1]).collect::<String>(), "3");
    }
}
