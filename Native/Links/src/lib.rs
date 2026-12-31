//! Public links: visitors without the app reach one port of this device through the server.
//! The user center decides which ones there are.
//! This device waits for visitors on connections that it makes itself. Nothing listens here, and a
//! visitor gets no address in the mesh. Web pages are decrypted here and not on the server.
mod cert;
#[path = "../../Runtime/src/dial.rs"]
#[allow(dead_code)]
mod dial;
mod password;

pub use cert::{now, Ready, Store};
pub use password::password_proof;
use rustls::{pki_types::ServerName, ClientConfig, RootCertStore};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
        Arc, Mutex, MutexGuard, PoisonError,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpSocket, TcpStream, UdpSocket},
    sync::{mpsc, watch},
    time::{sleep, timeout},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// Connections that wait for the next visitor of a link.
const READY: usize = 4;
const VISITORS: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Web,
    Tcp,
    Udp,
}
impl Kind {
    fn parse(name: &str) -> Option<Self> {
        [Self::Web, Self::Tcp, Self::Udp].into_iter().find(|k| k.name() == name)
    }
    fn name(self) -> &'static str {
        ["web", "tcp", "udp"][self as usize]
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Link {
    id: String,
    kind: Kind,
    /// See [`target`].
    target: String,
}
/// The list as the server sends it. A target that is not allowed is left out here too.
fn list(text: &str) -> Option<Vec<Link>> {
    let rows = text.strip_prefix("links ")?.split(';').filter_map(|row| {
        let mut parts = row.split(',');
        let (id, kind, to) = (parts.next()?, Kind::parse(parts.next()?)?, target(parts.next()?)?);
        (id.len() == 24 && id.bytes().all(|b| b.is_ascii_hexdigit())).then(|| Link { id: id.into(), kind, target: to })
    });
    Some(rows.take(64).collect())
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(i32)]
enum State {
    #[default]
    Connecting = 0,
    /// Visitors can come.
    Ready = 1,
    /// Waits for the certificate. This takes up to a minute the first time.
    Certificate = 2,
    /// The site has asked for too many certificates this week.
    Limit = 3,
    /// The certificate could not be made. It is tried again.
    Failed = 4,
    /// The last visitor found nothing on the port here.
    Missing = 6,
}
pub struct Options {
    /// Host name of the server.
    pub server: String,
    pub port: u16,
    /// For the keys and certificates.
    pub folder: PathBuf,
    /// Tests only: another authority, as DER.
    pub root: Option<Vec<u8>>,
}

#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a person wrote: a port of this device, or an address in the local network with a port.
/// An address in the mesh has to be the one of this device. See [`own`].
pub fn target(text: &str) -> Option<String> {
    let text = text.trim();
    let text = text.strip_prefix("http://").unwrap_or(text).trim_end_matches('/');
    let port = |p: &str| p.bytes().all(|b| b.is_ascii_digit()).then(|| p.parse::<u16>().ok()).flatten().filter(|p| *p > 0);
    if let Some(p) = port(text) {
        return Some(format!("127.0.0.1:{p}"));
    }
    let (host, end) = text.rsplit_once(':')?;
    let p = port(end)?;
    if host.eq_ignore_ascii_case("localhost") {
        return Some(format!("127.0.0.1:{p}"));
    }
    if host == "[::1]" {
        return Some(format!("[::1]:{p}"));
    }
    let ip: Ipv4Addr = host.parse().ok()?;
    (ip.is_loopback() || ip.is_private()).then(|| format!("{ip}:{p}"))
}
/// The local end for a target in the mesh: the same address. Only this device can use it, so
/// a visitor never reaches another device of the mesh through this one.
fn own(at: SocketAddr) -> Option<SocketAddr> {
    matches!(at.ip(), IpAddr::V4(ip) if ip.octets().starts_with(&[10, 203])).then(|| SocketAddr::new(at.ip(), 0))
}

struct Shared {
    options: Options,
    token: String,
    /// The server does not accept the token any more.
    refused: AtomicBool,
    tls: TlsConnector,
    store: Store,
    states: Mutex<HashMap<String, State>>,
}
impl Shared {
    fn state(&self, id: &str, state: State) {
        if let Some(s) = lock(&self.states).get_mut(id) {
            *s = state;
        }
    }
}
/// Runs until it is dropped.
struct Host {
    shared: Arc<Shared>,
    /// Ends the thread when it is dropped.
    _stop: watch::Sender<()>,
}
impl Host {
    fn start(options: Options, token: &str) -> io::Result<Self> {
        let mut roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        if let Some(own) = &options.root {
            roots.add(own.clone().into()).map_err(io::Error::other)?;
        }
        let mut config = ClientConfig::builder_with_provider(provider()).with_safe_default_protocol_versions().map_err(io::Error::other)?
            .with_root_certificates(roots).with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let shared = Arc::new(Shared { token: token.into(), refused: AtomicBool::new(false), store: Store::new(&options.folder), options, tls: TlsConnector::from(Arc::new(config)), states: Mutex::default() });
        let (stop, mut stopped) = watch::channel(());
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let all = shared.clone();
        std::thread::Builder::new().name("links".into()).spawn(move || {
            runtime.block_on(async move {
                tokio::select! {
                    () = follow(all) => {}
                    _ = stopped.changed() => {}
                }
            });
            // Also ends every connection. A name lookup may still run and must not hold this up.
            runtime.shutdown_background();
        })?;
        Ok(Self { shared, _stop: stop })
    }
}
type Running = HashMap<String, (Link, tokio::task::JoinHandle<()>)>;
/// Links that stay the same keep their visitors.
fn apply(shared: &Arc<Shared>, running: &mut Running, wanted: Vec<Link>) {
    running.retain(|_, (link, task)| {
        let keep = wanted.contains(link);
        if !keep {
            task.abort();
        }
        keep
    });
    lock(&shared.states).retain(|id, _| running.contains_key(id));
    for link in wanted {
        if !running.contains_key(&link.id) {
            lock(&shared.states).insert(link.id.clone(), State::Connecting);
            let task = tokio::spawn(serve(shared.clone(), link.clone()));
            running.insert(link.id.clone(), (link, task));
        }
    }
}
/// Learns from the server what to serve. Without this connection the last list stays in use:
/// the server itself turns away what is not open any more.
async fn follow(shared: Arc<Shared>) {
    let (mut running, mut tries) = (Running::new(), 0);
    loop {
        let begun = Instant::now();
        let end = match connect(&shared, None, "device").await {
            Ok(line) => listen(&shared, &mut running, line.link).await.err().map_or(Stop::Again, Stop::from),
            Err(e) => e,
        };
        if matches!(end, Stop::Refused) {
            shared.refused.store(true, Relaxed);
            apply(&shared, &mut running, Vec::new());
            return std::future::pending().await;
        }
        if begun.elapsed() > Duration::from_secs(60) {
            tries = 0;
        }
        sleep(delay(tries)).await;
        tries += 1;
    }
}
async fn listen(shared: &Arc<Shared>, running: &mut Running, line: impl AsyncRead + AsyncWrite) -> io::Result<()> {
    let (mut from, mut to) = tokio::io::split(line);
    let mut told: HashMap<String, State> = HashMap::new();
    loop {
        // The server speaks every minute.
        let next = timeout(Duration::from_secs(150), until(&mut from, b"\n", 8192));
        tokio::pin!(next);
        let text = loop {
            tokio::select! {
                text = &mut next => break text??,
                () = sleep(Duration::from_millis(300)) => {
                    let states = lock(&shared.states).clone();
                    let news: String = states.iter().filter(|(id, s)| told.get(*id) != Some(s)).map(|(id, s)| format!("state {id} {}\n", *s as i32)).collect();
                    told = states;
                    if !news.is_empty() {
                        to.write_all(news.as_bytes()).await?;
                        to.flush().await?;
                    }
                }
            }
        };
        if text.is_empty() {
            to.write_all(b"\n").await?;
            to.flush().await?;
        } else if let Some(links) = list(&text) {
            apply(shared, running, links);
        }
    }
}

/// The part that every system shares: serves while it is allowed and connected, and says when the
/// platform has to ask the server for a token (`links/device`).
pub struct Agent {
    options: Box<dyn Fn() -> Options + Send>,
    host: Option<Host>,
    active: bool,
    next: Instant,
}
impl Agent {
    pub fn new(options: impl Fn() -> Options + Send + 'static) -> Self {
        Self { options: Box::new(options), host: None, active: false, next: Instant::now() }
    }
    /// Visitors only reach this device while it is connected and its user did not forbid it.
    pub fn set(&mut self, active: bool) {
        if self.active != active {
            (self.active, self.host, self.next) = (active, None, Instant::now());
        }
    }
    /// True at most once a minute, while a token is missing.
    pub fn due(&mut self) -> bool {
        let refused = self.host.as_ref().is_none_or(|h| h.shared.refused.load(Relaxed));
        let due = self.active && refused && Instant::now() >= self.next;
        if due {
            self.next = Instant::now() + Duration::from_secs(60);
        }
        due
    }
    pub fn opened(&mut self, token: &str) {
        if self.active && token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
            self.host = Host::start((self.options)(), token).ok();
        }
    }
}

enum Stop {
    Refused,
    Again,
}
impl From<io::Error> for Stop {
    fn from(_: io::Error) -> Self {
        Self::Again
    }
}
struct Line {
    link: tokio_rustls::client::TlsStream<TcpStream>,
    /// The full name of the link, as the server has it now.
    name: String,
}
/// Reads up to a mark, and nothing behind it.
async fn until(link: &mut (impl AsyncRead + Unpin), end: &[u8], most: usize) -> io::Result<String> {
    let mut raw = Vec::new();
    while !raw.ends_with(end) {
        if raw.len() >= most {
            return Err(io::ErrorKind::InvalidData.into());
        }
        raw.push(link.read_u8().await?);
    }
    raw.truncate(raw.len() - end.len());
    String::from_utf8(raw).map_err(io::Error::other)
}
async fn dial(shared: &Shared) -> io::Result<TcpStream> {
    let place = (shared.options.server.clone(), shared.options.port);
    let found = tokio::task::spawn_blocking(move || place.to_socket_addrs().map(|a| a.collect::<Vec<_>>())).await.map_err(io::Error::other)??;
    let mut last = io::ErrorKind::NotFound.into();
    for at in dial::controller_addresses(found) {
        let socket = if at.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() }?;
        match timeout(Duration::from_secs(6), socket.connect(at)).await {
            Ok(Ok(link)) => {
                link.set_nodelay(true)?;
                return Ok(link);
            }
            Ok(Err(e)) => last = e,
            Err(_) => last = io::ErrorKind::TimedOut.into(),
        }
    }
    Err(last)
}
async fn connect(shared: &Shared, link: Option<&Link>, path: &str) -> Result<Line, Stop> {
    let work = async {
        let socket = dial(shared).await?;
        let name = ServerName::try_from(shared.options.server.clone()).map_err(io::Error::other)?;
        let mut line = shared.tls.connect(name, socket).await?;
        let place = if shared.options.port == 443 { shared.options.server.clone() } else { format!("{}:{}", shared.options.server, shared.options.port) };
        let ask = format!("GET /api/links/{path} HTTP/1.1\r\nHost: {place}\r\nConnection: Upgrade\r\nUpgrade: hahascale-link\r\nAuthorization: Bearer {}\r\n{}\r\n", shared.token,
            // Without a link: says that targets with the own mesh address work here.
            link.map_or("X-Link-Mesh: 1\r\n".into(), |l| format!("X-Link: {}\r\n", l.id)));
        line.write_all(ask.as_bytes()).await?;
        line.flush().await?;
        let head = until(&mut line, b"\r\n\r\n", 8192).await?;
        match head.split(' ').nth(1) {
            Some("101") => {}
            Some("401") => return Err(Stop::Refused),
            _ => return Err(Stop::Again),
        }
        let name = head.split("\r\n").filter_map(|r| r.split_once(':')).find(|r| r.0.eq_ignore_ascii_case("x-link-host")).map(|r| r.1.trim().to_string());
        Ok(Line { link: line, name: name.ok_or(Stop::Again)? })
    };
    timeout(Duration::from_secs(20), work).await.unwrap_or(Err(Stop::Again))
}

type Config = Arc<rustls::ServerConfig>;
/// Certificates by name. A link can get a new name at any time.
type Known = Arc<Mutex<HashMap<String, (Config, i64)>>>;

async fn serve(shared: Arc<Shared>, link: Link) {
    let known = Known::default();
    let visitors = Arc::new(AtomicUsize::new(0));
    let (wanted, names) = mpsc::unbounded_channel();
    // Aborting this task drops the set, which ends everything of this link.
    let mut set = tokio::task::JoinSet::new();
    if link.kind == Kind::Web {
        set.spawn(certificates(shared.clone(), link.clone(), known.clone(), names));
    }
    for _ in 0..READY {
        set.spawn(wait(shared.clone(), link.clone(), known.clone(), wanted.clone(), visitors.clone()));
    }
    while let Some(end) = set.join_next().await {
        if matches!(end, Ok(true)) {
            shared.refused.store(true, Relaxed);
            return;
        }
    }
}
fn delay(tries: u32) -> Duration {
    // Not all at once after the server was away.
    let spread = now().unsigned_abs() % 7 * 130;
    Duration::from_millis((1000 << tries.min(5)) + spread)
}
/// One connection after another. True when the token is refused.
async fn wait(shared: Arc<Shared>, link: Link, known: Known, wanted: mpsc::UnboundedSender<String>, visitors: Arc<AtomicUsize>) -> bool {
    let mut guests = tokio::task::JoinSet::new();
    let mut tries = 0;
    loop {
        while guests.try_join_next().is_some() {}
        match one(&shared, &link, &known, &wanted, &visitors, &mut guests).await {
            Ok(()) => tries = 0,
            Err(Stop::Refused) => return true,
            Err(Stop::Again) => {
                if shared_state(&shared, &link.id) == State::Ready {
                    shared.state(&link.id, State::Connecting);
                }
                sleep(delay(tries)).await;
                tries += 1;
            }
        }
    }
}
fn shared_state(shared: &Shared, id: &str) -> State {
    lock(&shared.states).get(id).copied().unwrap_or_default()
}
struct Count(Arc<AtomicUsize>);
impl Drop for Count {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}
async fn one(shared: &Arc<Shared>, link: &Link, known: &Known, wanted: &mpsc::UnboundedSender<String>, visitors: &Arc<AtomicUsize>, guests: &mut tokio::task::JoinSet<()>) -> Result<(), Stop> {
    let mut line = connect(shared, Some(link), "host").await?;
    if link.kind == Kind::Web {
        let _ = wanted.send(line.name.clone());
    }
    let usable = || link.kind != Kind::Web || lock(known).contains_key(&line.name);
    if usable() && shared_state(shared, &link.id) != State::Missing {
        shared.state(&link.id, State::Ready);
    }
    loop {
        // The server speaks every 20 seconds.
        let text = timeout(Duration::from_secs(50), until(&mut line.link, b"\n", 1024)).await.map_err(|_| Stop::Again)??;
        if !text.is_empty() {
            break;
        }
        line.link.write_all(b"\n").await?;
        line.link.flush().await?;
    }
    let config = lock(known).get(&line.name).map(|c| c.0.clone());
    if link.kind == Kind::Web && config.is_none() || visitors.load(Relaxed) >= VISITORS {
        return Ok(());
    }
    visitors.fetch_add(1, Relaxed);
    let count = Count(visitors.clone());
    let (shared, link) = (shared.clone(), link.clone());
    guests.spawn(async move {
        let _count = count;
        let _ = visitor(&shared, &link, line.link, config).await;
    });
    Ok(())
}
async fn visitor(shared: &Shared, link: &Link, mut line: impl AsyncRead + AsyncWrite + Unpin, config: Option<Config>) -> io::Result<()> {
    let found = async {
        let at: SocketAddr = link.target.parse().map_err(io::Error::other)?;
        if link.kind == Kind::Udp {
            let any: IpAddr = if at.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { std::net::Ipv6Addr::UNSPECIFIED.into() };
            let here = UdpSocket::bind(own(at).unwrap_or((any, 0).into())).await?;
            here.connect(at).await?;
            return Ok((None, Some(here)));
        }
        let socket = if at.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() }?;
        if let Some(own) = own(at) {
            socket.bind(own)?;
        }
        let here = timeout(Duration::from_secs(3), socket.connect(at)).await??;
        here.set_nodelay(true)?;
        Ok::<_, io::Error>((Some(here), None))
    };
    let (stream, datagrams) = match found.await {
        Ok(found) => found,
        Err(e) => {
            shared.state(&link.id, State::Missing);
            return Err(e);
        }
    };
    if shared_state(shared, &link.id) == State::Missing {
        shared.state(&link.id, State::Ready);
    }
    line.write_all(b"+\n").await?;
    line.flush().await?;
    if let Some(here) = datagrams {
        return packets(line, here).await;
    }
    let Some(mut here) = stream else { return Ok(()) };
    if let Some(config) = config {
        let mut plain = timeout(Duration::from_secs(15), TlsAcceptor::from(config).accept(line)).await??;
        tokio::io::copy_bidirectional(&mut plain, &mut here).await?;
    } else {
        tokio::io::copy_bidirectional(&mut line, &mut here).await?;
    }
    Ok(())
}
/// Every datagram follows its length.
async fn packets(line: impl AsyncRead + AsyncWrite, here: UdpSocket) -> io::Result<()> {
    let (mut from, mut to) = tokio::io::split(line);
    let inward = async {
        let mut data = vec![0; 65535];
        loop {
            let n = from.read_u16().await? as usize;
            from.read_exact(&mut data[..n]).await?;
            let _ = here.send(&data[..n]).await; // Lost, as anywhere on the way.
        }
    };
    let outward = async {
        let mut data = vec![0; 65537];
        loop {
            let Ok(n) = here.recv(&mut data[2..]).await else {
                sleep(Duration::from_millis(50)).await; // Nothing listens there at the moment.
                continue;
            };
            data[..2].copy_from_slice(&(n as u16).to_be_bytes());
            to.write_all(&data[..2 + n]).await?;
            to.flush().await?;
        }
    };
    tokio::select! {
        end = inward => end,
        end = outward => end,
    }
}

// -- certificates ------------------------------------------------------------
pub fn base64(raw: &[u8]) -> String {
    const SET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for part in raw.chunks(3) {
        let n = part.iter().fold(0u32, |a, b| a << 8 | *b as u32) << (8 * (3 - part.len()));
        for i in 0..4 {
            out.push(if i > part.len() { '=' } else { SET[(n >> (18 - 6 * i) & 63) as usize] as char });
        }
    }
    out
}
/// The value of a string in a flat object. PEM only needs these escapes.
fn field(json: &str, name: &str) -> Option<String> {
    let rest = json.split_once(&format!("\"{name}\":\""))?.1;
    Some(rest.split('"').next()?.replace("\\r", "").replace("\\n", "\n"))
}
async fn order(shared: &Shared, link: &Link, store: &Store) -> Result<(), State> {
    let Ok(mut line) = connect(shared, Some(link), "certificate").await else { return Err(State::Connecting) };
    let ask = store.request(&line.name).ok_or(State::Failed)?;
    let work = async {
        line.link.write_all((base64(&ask) + "\n").as_bytes()).await?;
        line.link.flush().await?;
        until(&mut line.link, b"\n", 65536).await
    };
    let Ok(Ok(reply)) = timeout(Duration::from_secs(200), work).await else { return Err(State::Failed) };
    match field(&reply, "pem") {
        Some(pem) => store.save(&line.name, &pem).map(drop).ok_or(State::Failed),
        None if field(&reply, "error").as_deref() == Some("limit") => Err(State::Limit),
        None => Err(State::Failed),
    }
}
async fn certificates(shared: Arc<Shared>, link: Link, known: Known, mut names: mpsc::UnboundedReceiver<String>) -> bool {
    let mut name = String::new();
    let mut pause = Duration::from_secs(3600);
    loop {
        // A new name, or time to look at the old one again.
        if let Ok(Some(next)) = timeout(pause, names.recv()).await {
            if next == name && pause > Duration::from_secs(1) && lock(&known).contains_key(&name) {
                continue;
            }
            name = next;
        }
        pause = Duration::from_secs(3600);
        if name.is_empty() {
            continue;
        }
        let load = || {
            let ready = shared.store.load(&name)?;
            lock(&known).insert(name.clone(), (ready.config, ready.renew));
            Some(ready.renew > now())
        };
        let found = load();
        if found == Some(true) {
            shared.state(&link.id, State::Ready);
            continue;
        }
        if found.is_none() {
            shared.state(&link.id, State::Certificate);
        }
        match order(&shared, &link, &shared.store).await {
            Ok(()) if load().is_some() => shared.state(&link.id, State::Ready),
            end => {
                // An older certificate stays in use while it is valid.
                let state = end.err().unwrap_or(State::Failed);
                if found.is_none() {
                    shared.state(&link.id, state);
                }
                pause = Duration::from_secs(if state == State::Connecting { 5 } else { 960 });
                while let Ok(next) = names.try_recv() {
                    if next != name {
                        name = next;
                        pause = Duration::ZERO;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn targets() {
        for (text, want) in [("25565", "127.0.0.1:25565"), (" localhost:80 ", "127.0.0.1:80"), ("http://localhost:3000/", "127.0.0.1:3000"), ("192.168.1.9:80", "192.168.1.9:80"), ("[::1]:80", "[::1]:80"), ("10.0.0.2:1", "10.0.0.2:1"), ("10.203.0.5:80", "10.203.0.5:80")] {
            assert_eq!(target(text).as_deref(), Some(want), "{text}");
        }
        for text in ["", "0", "65536", "+80", "8.8.8.8:80", "example.com:80", "169.254.169.254:80", "0.0.0.0:80", "192.168.1.9", ":80", "192.168.1.9:80/a"] {
            assert_eq!(target(text), None, "{text}");
        }
    }
    #[test]
    fn mesh() {
        let at = |text: &str| text.parse::<SocketAddr>().unwrap();
        assert_eq!(own(at("10.203.0.5:80")), Some(at("10.203.0.5:0")));
        for text in ["127.0.0.1:80", "10.20.3.5:80", "192.168.1.9:80", "[::1]:80"] {
            assert_eq!(own(at(text)), None, "{text}");
        }
    }
    #[test]
    fn pieces() {
        assert_eq!([&b"a"[..], b"ab", b"abc", b""].map(base64), ["YQ==", "YWI=", "YWJj", ""]);
        assert_eq!(field(r#"{"pem":"A\nB\n"}"#, "pem").as_deref(), Some("A\nB\n"));
        assert_eq!(field(r#"{"error":"limit"}"#, "pem"), None);
    }
    #[test]
    fn lists() {
        let id = "a".repeat(24);
        assert_eq!(list("links "), Some(vec![]));
        assert_eq!(list("else"), None);
        let one = Link { id: id.clone(), kind: Kind::Tcp, target: "127.0.0.1:80".into() };
        assert_eq!(list(&format!("links {id},tcp,127.0.0.1:80;{id},web,8.8.8.8:80;{id},ftp,1;x,tcp,1")), Some(vec![one]));
    }
    #[test]
    fn agent() {
        let folder = std::env::temp_dir();
        let mut a = Agent::new(move || Options { server: "localhost".into(), port: 1, folder: folder.clone(), root: None });
        assert!(!a.due());
        a.set(true);
        assert!(a.due() && !a.due());
        a.opened("short");
        assert!(a.host.is_none());
        a.opened(&"c".repeat(64));
        assert!(a.host.is_some());
        a.set(false);
        assert!(a.host.is_none() && !a.due());
        a.set(true);
        assert!(a.due());
    }
}
