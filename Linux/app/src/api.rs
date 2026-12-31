//! Controller client. Calls block. Credentials never leave the fixed HTTPS origin or follow a redirect.
use crate::text::{self, is_hex, is_id, wall, L};
use hahascale_core::pair::{grouped, Kind, Pair as Sealed, OVERHEAD};
use hahascale_serve::release::{self, Source};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::{
    io::{self, Read},
    net::{TcpStream, ToSocketAddrs},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Condvar, Mutex, MutexGuard, OnceLock,
    },
    thread,
    time::{Duration, Instant},
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Sign-in, API and tunnel. The pages and the saved data stay with SITE.
pub const HOST: &str = "v2.haha2.cc.cd";
#[cfg(not(feature = "fixture"))]
pub const SITE: &str = "https://haha2.cc.cd";
#[cfg(feature = "fixture")]
pub const SITE: &str = "https://tunnel.example.test";
const COOKIE: &str = "__Host-p2plink";
const LIMIT: u64 = 16 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(15);

/// A message that is safe to show, or the user's own cancellation.
#[derive(Debug, Clone, PartialEq)]
pub enum Fail {
    Problem(String),
    Canceled,
}
pub fn problem<T>(message: impl Into<String>) -> Result<T, Fail> {
    Err(Fail::Problem(message.into()))
}
pub fn invalid() -> Fail {
    Fail::Problem(
        L(
            "控制端响应无效，请核对服务地址与版本。",
            "Invalid server response. Check the address and server version.",
        )
        .into(),
    )
}

/// A lock whose data stays usable. Release builds abort on a panic anyway.
pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Set once, and others can wait for it.
#[derive(Default)]
pub struct Flag(Mutex<bool>, Condvar);
impl Flag {
    pub fn set(&self) {
        *lock(&self.0) = true;
        self.1.notify_all();
    }
    pub fn is_set(&self) -> bool {
        *lock(&self.0)
    }
    pub fn wait(&self, limit: Duration) -> bool {
        let guard = lock(&self.0);
        *self
            .1
            .wait_timeout_while(guard, limit, |on| !*on)
            .unwrap_or_else(|e| e.into_inner())
            .0
    }
}

pub fn cjk(c: char) -> bool {
    matches!(c, '\u{3400}'..='\u{4dbf}' | '\u{4e00}'..='\u{9fff}')
}
pub fn is_username(value: &str) -> bool {
    (2..=24).contains(&value.chars().count())
        && value
            .chars()
            .all(|c| cjk(c) || c.is_ascii_alphanumeric() || c == '_' || c == '-')
}
pub fn is_token(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
pub fn address(value: &str) -> bool {
    slot(value).is_some()
}
fn slot(value: &str) -> Option<u16> {
    let [a, b, c, d] = value.parse::<std::net::Ipv4Addr>().ok()?.octets();
    let n = u16::from_be_bytes([c, d]);
    (a == 10 && b == 203 && (1..65534).contains(&n)).then_some(n)
}

pub fn host_name() -> String {
    let mut data = [0u8; 256];
    // SAFETY: the buffer is writable for its whole length. One byte stays zero.
    unsafe { libc::gethostname(data.as_mut_ptr().cast(), data.len() - 1) };
    let end = data.iter().position(|b| *b == 0).unwrap_or(0);
    String::from_utf8_lossy(&data[..end]).trim().to_string()
}

pub fn text(value: &Value, key: &str) -> String {
    value[key].as_str().unwrap_or_default().to_string()
}
pub fn flag(value: &Value, key: &str) -> bool {
    value[key] == Value::Bool(true)
}

/// A device ID that is safe in a path.
pub fn device_id(key: &str) -> Result<&str, Fail> {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"_.:-".contains(&b);
    if !(1..=180).contains(&key.len()) || !key.bytes().all(plain) || matches!(key, "." | "..") {
        return problem(L("设备编号格式不正确。", "Invalid device ID."));
    }
    Ok(key)
}

/// One row of the device directory. Unknown or malformed fields read as empty.
#[derive(Debug, Clone, Default)]
pub struct Device {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub ipv6: String,
    pub os: String,
    pub owner: String,
    pub owner_id: String,
    pub access: String,
    pub alias: String,
    pub note: String,
    pub hostname: String,
    pub version: String,
    pub last_seen: String,
    pub expires: String,
    pub labels: Vec<String>,
    pub online: bool,
    pub shared: bool,
    pub tunnel: bool,
    /// Its version can encrypt.
    pub e2ee: bool,
    pub exit_node: bool,
    pub owner_blocked: bool,
    pub favorite: bool,
    pub pending: bool,
    /// Set by the owner. The other two can only be lifted by an administrator.
    pub blocked: bool,
    pub locked: bool,
    pub limited: bool,
    /// Set in the own row while the user center wants a setting changed.
    pub settings: String,
    /// Set in the own row. It changes with the lock of the account.
    pub lock: String,
    /// Its whole name on the internet, if it has a certificate.
    pub cert_name: String,
}
impl Device {
    pub fn parse(row: &Value) -> Result<Self, Fail> {
        let (id, name) = (text(row, "id"), text(row, "name"));
        if id.trim().is_empty()
            || id.chars().count() > 180
            || name.trim().is_empty()
            || name.chars().count() > 512
        {
            return Err(invalid());
        }
        let labels = row["labels"].as_array().into_iter().flatten();
        Ok(Self {
            id,
            name,
            ip: text(row, "ip"),
            ipv6: text(row, "ipv6"),
            os: text(row, "os"),
            owner: text(row, "owner"),
            owner_id: text(row, "ownerId"),
            access: text(row, "access"),
            alias: text(row, "alias"),
            note: text(row, "note"),
            hostname: text(row, "hostname"),
            version: text(row, "version"),
            last_seen: text(row, "lastSeen"),
            expires: text(row, "expiresAt"),
            labels: labels
                .filter_map(|v| v.as_str().map(Into::into))
                .take(128)
                .collect(),
            online: flag(row, "online"),
            shared: flag(row, "shared"),
            tunnel: flag(row, "tunnel"),
            e2ee: flag(row, "e2ee"),
            exit_node: flag(row, "exitNode"),
            owner_blocked: flag(row, "ownerBlocked"),
            favorite: flag(row, "favorite"),
            pending: flag(row, "pendingApproval"),
            blocked: flag(row, "blocked"),
            locked: flag(row, "adminBlocked") || flag(row, "accountDisabled"),
            limited: ["blocked", "pendingApproval", "adminBlocked", "accountDisabled"]
                .iter()
                .any(|k| flag(row, k)),
            settings: text(row, "settings"),
            lock: text(row, "lock"),
            cert_name: Some(text(row, "certName")).filter(|n| hahascale_serve::cert::label(n, HOST).is_some()).unwrap_or_default(),
        })
    }
}

/// A stored sign-in. The controller's session cookie, bound to one account.
#[derive(Debug, Clone, PartialEq)]
pub struct Login {
    pub account: String,
    pub username: String,
    pub token: String,
    pub until: i64,
    pub connect: bool,
}
impl Login {
    pub fn valid(&self) -> bool {
        let now = wall();
        now < self.until
            && self.until <= now + 731 * 86400
            && is_id(&self.account)
            && is_username(&self.username)
            && is_token(&self.token)
    }
    pub fn json(&self) -> Value {
        json!({"account": self.account, "username": self.username, "token": self.token,
               "until": self.until, "connect": self.connect})
    }
    pub fn parse(value: &Value) -> Option<Self> {
        let login = Self {
            account: text(value, "account"),
            username: text(value, "username"),
            token: text(value, "token"),
            until: value["until"].as_i64()?,
            connect: value["connect"].as_bool()?,
        };
        (value.as_object()?.len() == 5 && login.valid()).then_some(login)
    }
}

// -- transport ---------------------------------------------------------------
/// Remembers when the last handshake of this thread ended, so that only the request is timed.
struct Tls(Arc<rustls::ClientConfig>);
thread_local!(static READY: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) });
impl ureq::TlsConnector for Tls {
    fn connect(
        &self,
        name: &str,
        io: Box<dyn ureq::ReadWrite>,
    ) -> Result<Box<dyn ureq::ReadWrite>, ureq::Error> {
        let stream = ureq::TlsConnector::connect(&self.0, name, io)?;
        READY.set(Some(Instant::now()));
        Ok(stream)
    }
}
fn tls() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let roots = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            #[allow(deprecated)] // The note is about post-quantum keys, which ring does not have.
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("ring supports TLS 1.2 and 1.3")
                .with_root_certificates(roots)
                .with_no_client_auth()
                .into()
        })
        .clone()
}
/// A connection is used once, so an answer always belongs to its own request.
fn agent(limit: Duration) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .tls_connector(Arc::new(Tls(tls())))
        .try_proxy_from_env(false)
        .redirects(0)
        .max_idle_connections(0)
        .timeout_connect(limit)
        .timeout_read(limit)
        .timeout_write(limit)
        .user_agent(concat!("hahascale/", env!("CARGO_PKG_VERSION")))
        .build()
}
fn request(method: &str, path: &str, limit: Duration) -> ureq::Request {
    #[cfg(feature = "fixture")]
    return agent(limit)
        .request(method, &format!("http://127.0.0.1:9000{path}"))
        .set("Host", "tunnel.example.test");
    #[cfg(not(feature = "fixture"))]
    if path.starts_with("/api/") && path != NOTICE {
        agent(limit).request(method, &format!("https://{HOST}{path}"))
    } else {
        agent(limit).request(method, &format!("{SITE}{path}"))
    }
}
fn slow(error: &ureq::Transport) -> bool {
    let mut source = std::error::Error::source(error);
    while let Some(e) = source {
        if let Some(e) = e.downcast_ref::<io::Error>() {
            return matches!(
                e.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            );
        }
        source = e.source();
    }
    false
}

/// Only a short, plain Chinese sentence from the controller is displayed.
fn failure(status: u16, message: Option<&str>) -> Fail {
    if let Some(message) = message {
        let plain = |c: char| {
            matches!(c, '\u{3400}'..='\u{9fff}' | ' ' | '0'..='9')
                || "，。、！？；：“”「」【】（）".contains(c)
        };
        if message.chars().count() <= 120
            && message.chars().all(plain)
            && message
                .chars()
                .any(|c| matches!(c, '\u{3400}'..='\u{9fff}'))
        {
            return Fail::Problem(message.into());
        }
    }
    Fail::Problem(
        match status {
            401 => L(
                "登录失败或会话已过期，请重新登录。",
                "Sign-in failed or your session expired. Sign in again.",
            ),
            403 => L(
                "当前账号没有这项操作的权限。",
                "This account does not have permission.",
            ),
            404 => L(
                "未找到设备或分享，请刷新列表。",
                "Device or share not found. Refresh the list.",
            ),
            409 => L(
                "控制端数据已变化，请刷新后重试。",
                "Server data changed. Refresh and try again.",
            ),
            429 => L(
                "请求过于频繁，请稍后重试。",
                "Too many requests. Try again later.",
            ),
            503 => L(
                "控制端尚未确认组网策略，请刷新核实结果，原权限可能仍然生效。",
                "Network policy unconfirmed. Refresh to verify. Previous access may still apply.",
            ),
            _ => L(
                "控制端未接受请求，请核对参数和服务状态。",
                "Request denied. Check the input and server status.",
            ),
        }
        .into(),
    )
}

fn cookie(value: &str) -> Result<Option<(String, i64)>, Fail> {
    let mut parts = value.split(';').map(str::trim);
    let (name, token) = parts
        .next()
        .and_then(|p| p.split_once('='))
        .unwrap_or_default();
    if name != COOKIE {
        return Ok(None);
    }
    if !token.is_empty() && !is_token(token) {
        return problem(L(
            "控制端会话设置无效，请重新登录。",
            "Invalid session settings. Sign in again.",
        ));
    }
    let (mut age, mut expires) = (None, 0);
    for (key, value) in parts.filter_map(|p| p.split_once('=')) {
        if key.eq_ignore_ascii_case("max-age") && value.len() <= 9 {
            age = value.parse::<u32>().ok();
        } else if key.eq_ignore_ascii_case("expires") {
            expires = http_date(value).unwrap_or(0);
        }
    }
    Ok(Some((
        token.into(),
        age.map_or(expires, |age| wall() + i64::from(age)),
    )))
}

fn civil(year: i64, month: i64, day: i64, time: &str) -> Option<i64> {
    let mut clock = time.splitn(3, ':').map(|v| match v.as_bytes() {
        [a, b] if a.is_ascii_digit() && b.is_ascii_digit() => v.parse::<i64>().ok(),
        _ => None,
    });
    let (h, m, s) = (clock.next()??, clock.next()??, clock.next()??);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = [31, 28 + i64::from(leap), 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=days[month as usize - 1]).contains(&day)
        || h > 23
        || m > 59
        || s > 60
    {
        return None;
    }
    let before = year - 1;
    let whole = 365 * (year - 1970) + (before / 4 - before / 100 + before / 400) - 477
        + days[..month as usize - 1].iter().sum::<i64>()
        + day
        - 1;
    Some(whole * 86400 + h * 3600 + m * 60 + s)
}
fn http_date(value: &str) -> Option<i64> {
    let parts: Vec<_> = value.split([' ', '-']).filter(|v| !v.is_empty()).collect();
    let [_, day, month, year, time, "GMT"] = parts[..] else {
        return None;
    };
    let month = "JanFebMarAprMayJunJulAugSepOctNovDec".find(month)? / 3 + 1;
    civil(year.parse().ok()?, month as i64, day.parse().ok()?, time)
}
/// UTC seconds of a controller timestamp.
pub fn moment(value: &str) -> Option<i64> {
    let value = value
        .strip_suffix('Z')
        .or_else(|| value.strip_suffix("+00:00"))?;
    let (value, fraction) = value.split_once('.').unwrap_or((value, "0"));
    let (date, time) = value.split_once('T')?;
    let digits = |v: &str| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit());
    let parts: Vec<_> = date.split('-').collect();
    let [y, m, d] = parts[..] else { return None };
    if (y.len(), m.len(), d.len()) != (4, 2, 2) || ![y, m, d, fraction].iter().all(|v| digits(v)) {
        return None;
    }
    civil(y.parse().ok()?, m.parse().ok()?, d.parse().ok()?, time)
}

// -- control -----------------------------------------------------------------
#[derive(Default, Clone)]
struct Auth {
    username: String,
    account: String,
    token: String,
    until: i64,
    expired: bool,
    admin: bool,
    latency: Option<(u64, Instant)>,
    /// Changes with every sign-in, so that nothing outlives the one it was made for.
    realm: u64,
}
type Renewed = Box<dyn Fn() + Send + Sync>;

/// One sign-in.
pub struct Control {
    pub id: u64,
    serial: Mutex<()>,
    auth: Mutex<Auth>,
    disposed: AtomicBool,
    renewed: OnceLock<Arc<Renewed>>,
}
fn unique() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

impl Control {
    pub fn new() -> Self {
        Self {
            id: unique(),
            serial: Mutex::default(),
            auth: Mutex::default(),
            disposed: AtomicBool::new(false),
            renewed: OnceLock::new(),
        }
    }
    pub fn on_renewed(&self, action: Renewed) {
        let _ = self.renewed.set(Arc::new(action));
    }
    fn reset(&self) {
        *lock(&self.auth) = Auth {
            realm: unique(),
            ..Auth::default()
        };
    }
    pub fn dispose(&self) {
        self.disposed.store(true, Ordering::Relaxed);
        self.reset();
    }
    pub fn disposed(&self) -> bool {
        self.disposed.load(Ordering::Relaxed)
    }
    pub fn username(&self) -> String {
        lock(&self.auth).username.clone()
    }
    pub fn account(&self) -> String {
        lock(&self.auth).account.clone()
    }
    pub fn token(&self) -> String {
        lock(&self.auth).token.clone()
    }
    /// Known after validate.
    pub fn admin(&self) -> bool {
        lock(&self.auth).admin
    }
    pub fn expired(&self) -> bool {
        lock(&self.auth).expired
    }
    fn realm(&self) -> u64 {
        lock(&self.auth).realm
    }

    fn send(&self, path: &str, body: Option<&Value>, ack: bool) -> Result<Value, Fail> {
        let auth = {
            let mut auth = lock(&self.auth);
            let copy = auth.clone();
            auth.latency = None;
            copy
        };
        let signed = !auth.token.is_empty();
        let mut query = request(
            if body.is_some() { "POST" } else { "GET" },
            &format!("/api/{path}"),
            TIMEOUT,
        )
        .set("X-P2P-Link", "1")
        .set("X-P2P-Client", "linux")
        .set("X-P2P-Version", VERSION)
        .set("Accept-Language", text::language())
        .set("Accept", "application/json");
        if !auth.account.is_empty() {
            query = query.set("X-P2P-Account", &auth.account);
        }
        if signed {
            query = query.set("Cookie", &format!("{COOKIE}={}", auth.token));
            if let Some((ms, at)) = auth.latency {
                if at.elapsed() < Duration::from_secs(60) {
                    query = query.set("X-P2P-Latency-Ms", &ms.to_string());
                }
            }
        }
        READY.set(None);
        let started = Instant::now();
        let raw = body.map(Value::to_string);
        let reply = match &raw {
            Some(raw) => query
                .set("Content-Type", "application/json")
                .send_bytes(raw.as_bytes()),
            None => query.call(),
        };
        let offline = |late: bool| {
            Fail::Problem(
                if late {
                    L(
                        "控制端请求超时或已取消，请先刷新确认结果。",
                        "Request timed out or was canceled. Refresh to check the result first.",
                    )
                } else {
                    L(
                        "无法连接控制端，请检查网络、地址及证书。",
                        "Can't reach the server. Check your network, address and certificate.",
                    )
                }
                .into(),
            )
        };
        let reply = match reply {
            Ok(reply) | Err(ureq::Error::Status(_, reply)) => reply,
            Err(ureq::Error::Transport(e)) => return Err(offline(slow(&e))),
        };
        let code = reply.status();
        let cookies: Vec<String> = reply
            .all("set-cookie")
            .into_iter()
            .map(Into::into)
            .collect();
        let mut payload = Vec::new();
        reply
            .into_reader()
            .take(LIMIT + 1)
            .read_to_end(&mut payload)
            .map_err(|e| {
                offline(matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ))
            })?;
        let elapsed = READY.get().unwrap_or(started).elapsed().as_millis() as u64;
        if code == 401 || code == 409 && path == "me" {
            let mut now = lock(&self.auth);
            if now.realm == auth.realm && !now.username.is_empty() {
                now.expired = true;
            }
        }
        if (300..400).contains(&code) {
            return problem(L(
                "已拒绝重定向，请直接填写控制端地址。",
                "Redirect blocked. Enter the final server address directly.",
            ));
        }
        if payload.len() as u64 > LIMIT {
            return Err(invalid());
        }
        let empty = payload.iter().all(u8::is_ascii_whitespace);
        let data = match serde_json::from_slice::<Value>(&payload) {
            Ok(data) if data.is_object() => Some(data),
            _ if empty => None,
            _ if code == 200 => return Err(invalid()),
            _ => return Err(failure(code, None)),
        };
        let error = data.as_ref().map(|d| &d["error"]).filter(|e| {
            !matches!(e, Value::Null | Value::Bool(false)) && e.as_str() != Some("")
        });
        if !(200..300).contains(&code) || error.is_some() {
            if code == 401 && path == "key-login" {
                return problem(L("授权密钥无效、已使用或已过期。", "The auth key is invalid, used or expired."));
            }
            return Err(failure(code, error.and_then(Value::as_str)));
        }
        let data = data
            .filter(|d| !ack || flag(d, "ok"))
            .ok_or_else(invalid)?;
        let mut changed = None;
        for value in &cookies {
            changed = cookie(value)?.or(changed);
        }
        let mut now = lock(&self.auth);
        if now.realm != auth.realm {
            return Ok(data);
        }
        if let Some((token, until)) = changed {
            (now.token, now.until) = (token, until);
            drop(now);
            if let (true, Some(renewed)) = (signed && path != "logout", self.renewed.get()) {
                let renewed = renewed.clone();
                thread::spawn(move || renewed());
            }
        } else if signed
            && !matches!(path, "peer" | "logout")
            && elapsed <= 60000
            && raw.map_or(0, |r| r.len()) <= 8192
            && payload.len() <= 16384
        {
            now.latency = Some((elapsed, Instant::now()));
        }
        Ok(data)
    }

    // -- sign-in -------------------------------------------------------------
    /// With a password. A registration code, even an empty one, creates the account.
    pub fn login(&self, username: &str, password: &str, code: Option<&str>) -> Result<(), Fail> {
        let _one = lock(&self.serial);
        self.reset();
        let path = if code.is_some() { "register" } else { "login" };
        let result = self.send("salt", Some(&json!({ "username": username })), false).and_then(|reply| {
            let salt = reply["salt"].as_str().filter(|s| !s.is_empty()).ok_or_else(invalid)?;
            // The password itself never leaves this computer.
            let mut body = json!({"username": username, "proof": hahascale_links::password_proof(password, salt)});
            if let Some(code) = code {
                body["code"] = code.into();
            }
            self.accept(&self.send(path, Some(&body), false)?)
        });
        if result.is_err() {
            self.reset();
        }
        result
    }
    /// With an auth key of the user center, for a computer without a browser.
    pub fn key_login(&self, key: &str) -> Result<(), Fail> {
        let _one = lock(&self.serial);
        self.reset();
        let result = self.send("key-login", Some(&json!({ "key": key })), false).and_then(|reply| self.accept(&reply));
        if result.is_err() {
            self.reset();
        }
        result
    }
    pub fn browser_login(&self, display: &dyn Fn(&str), cancel: &Flag) -> Result<(), Fail> {
        let _one = lock(&self.serial);
        self.reset();
        let result = self
            .wait_browser(display, cancel)
            .and_then(|reply| self.accept(&reply))
            .and_then(|()| {
                if cancel.is_set() {
                    let _ = self.send("logout", Some(&json!({})), true);
                    return Err(Fail::Canceled);
                }
                Ok(())
            });
        if result.is_err() {
            self.reset();
        }
        result
    }
    fn wait_browser(&self, display: &dyn Fn(&str), cancel: &Flag) -> Result<Value, Fail> {
        let check = || {
            if cancel.is_set() {
                Err(Fail::Canceled)
            } else {
                Ok(())
            }
        };
        check()?;
        let started = Instant::now();
        let name = Some(host_name())
            .filter(|n| (1..=60).contains(&n.chars().count()))
            .unwrap_or_else(|| "Linux".into());
        let start = self.send(
            "device-login/start",
            Some(&json!({ "deviceName": name })),
            true,
        )?;
        let (device, user) = (text(&start, "deviceCode"), text(&start, "userCode"));
        let interval = start["interval"].as_u64().unwrap_or(0);
        let seconds = start["expiresIn"].as_u64().unwrap_or(0);
        let code = user.len() == 9
            && user.bytes().enumerate().all(|(i, b)| {
                if i == 4 {
                    b == b'-'
                } else {
                    b.is_ascii_uppercase() || b.is_ascii_digit()
                }
            });
        if !is_hex(&device, 64)
            || !code
            || !(1..=15).contains(&interval)
            || !(1..=300).contains(&seconds)
        {
            return Err(invalid());
        }
        let body = json!({ "deviceCode": device });
        let mut done = false;
        let mut wait = || -> Result<Value, Fail> {
            check()?;
            display(&user);
            while started.elapsed().as_secs() < seconds {
                cancel.wait(Duration::from_secs(interval));
                check()?;
                if started.elapsed().as_secs() >= seconds {
                    break;
                }
                let reply = self.send("device-login/poll", Some(&body), false)?;
                match reply["status"].as_str() {
                    Some("approved") => {
                        done = true;
                        return Ok(reply);
                    }
                    Some("denied" | "expired") => {
                        done = true;
                        break;
                    }
                    Some("pending") if flag(&reply, "ok") && self.token().is_empty() => {}
                    _ => break,
                }
            }
            problem(L(
                "登录未获确认，请重新登录。",
                "The sign-in was not approved. Sign in again.",
            ))
        };
        let result = wait();
        if !done && !self.disposed() {
            let _ = self.send("device-login/cancel", Some(&body), false);
        }
        result
    }
    fn accept(&self, reply: &Value) -> Result<(), Fail> {
        let user = &reply["user"];
        let (id, name) = (text(user, "id"), text(user, "username"));
        let mut auth = lock(&self.auth);
        if self.disposed()
            || name.trim().is_empty()
            || !is_id(&id)
            || reply["mode"] != "local"
            || flag(reply, "demo")
            || auth.token.is_empty()
        {
            return Err(invalid());
        }
        (auth.account, auth.username) = (id, name);
        Ok(())
    }
    pub fn logout(&self) -> Result<(), Fail> {
        let _one = lock(&self.serial);
        let result = if self.disposed() || self.username().is_empty() {
            Ok(())
        } else {
            self.send("logout", Some(&json!({})), true).map(drop)
        };
        self.reset();
        result
    }
    pub fn restore(&self, login: &Login) {
        let mut auth = lock(&self.auth);
        auth.username = login.username.clone();
        auth.account = login.account.clone();
        auth.token = login.token.clone();
        auth.until = login.until;
    }
    /// The sign-in to keep on this computer. A session-only cookie is never saved.
    pub fn snapshot(&self, connect: bool) -> Option<Login> {
        let auth = lock(&self.auth);
        (!self.disposed() && !auth.expired && !auth.token.is_empty() && auth.until != 0).then(
            || Login {
                account: auth.account.clone(),
                username: auth.username.clone(),
                token: auth.token.clone(),
                until: auth.until,
                connect,
            },
        )
    }

    pub fn call(&self, path: &str, body: Option<&Value>, ack: bool) -> Result<Value, Fail> {
        self.call_in(self.realm(), path, body, ack)
    }
    fn call_in(
        &self,
        realm: u64,
        path: &str,
        body: Option<&Value>,
        ack: bool,
    ) -> Result<Value, Fail> {
        let _one = lock(&self.serial);
        {
            let auth = lock(&self.auth);
            if self.disposed() || realm != auth.realm || auth.username.is_empty() || auth.expired {
                return problem(L("请先登录控制端。", "Sign in to the server first."));
            }
        }
        self.send(path, body, ack)
    }
    pub fn validate(&self) -> Result<(), Fail> {
        let reply = self.call("me", None, false)?;
        let user = &reply["user"];
        let mut auth = lock(&self.auth);
        if flag(&reply, "demo")
            || user["id"] != auth.account.as_str()
            || user["username"] != auth.username.as_str()
            || reply["mode"] != "local"
        {
            auth.expired = true;
            return Err(invalid());
        }
        auth.admin = user["role"] == "admin";
        Ok(())
    }

    // -- network -------------------------------------------------------------
    pub fn ticket(&self, installation: &str, key: &str) -> Result<Value, Fail> {
        let name = Some(host_name())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| "Linux".into());
        let body = json!({"installation": installation, "name": name, "os": "Linux",
                          "clientVersion": VERSION, "meshIPv6": true, "publicKey": key});
        self.call("tunnel/ticket", Some(&body), true)
    }
    pub fn exit_peers(&self, device: &str) -> Result<Value, Fail> {
        if !is_id(device) {
            return Err(invalid());
        }
        self.call(
            &format!("tunnel/exit-peers?deviceId={device}"),
            None,
            false,
        )
    }
    pub fn devices(&self) -> Result<Vec<Device>, Fail> {
        let reply = self.call("devices", None, false)?;
        let rows = reply["devices"].as_array().ok_or_else(invalid)?;
        let rows = rows
            .iter()
            .map(Device::parse)
            .collect::<Result<Vec<_>, _>>()?;
        let ids: std::collections::HashSet<_> = rows.iter().map(|d| &d.id).collect();
        if ids.len() != rows.len() {
            return Err(invalid());
        }
        Ok(rows)
    }
    pub fn edit_device(
        &self,
        key: &str,
        alias: &str,
        note: &str,
        labels: &[String],
    ) -> Result<(), Fail> {
        let long = |v: &str, n| v.chars().count() > n;
        if long(alias, 48)
            || long(note, 240)
            || labels.len() > 8
            || labels.iter().any(|v| v.trim().is_empty() || long(v, 24))
        {
            return problem(L(
                "别名最多 48 字，备注最多 240 字，标签最多 8 个，每个最多 24 字。",
                "Use up to 48 characters for the alias and 240 for notes. Add up to 8 tags of 24 characters each.",
            ));
        }
        let key = device_id(key)?;
        let body = json!({"alias": alias, "note": note, "labels": labels});
        self.call(&format!("devices/{key}/edit"), Some(&body), true)
            .map(drop)
    }

    pub fn pair(&self, code: Option<&str>) -> Result<Pair<'_>, Fail> {
        let sealed = match code {
            None => Sealed::create().map_err(|_| invalid())?,
            Some(code) => match Sealed::join(code) {
                Some(v) => v,
                None => return problem(L(
                    "请输入 16 位配对码。",
                    "Enter the 16-character pairing code.",
                )),
            },
        };
        let realm = self.realm();
        let action = if code.is_none() { "create" } else { "join" };
        let body = json!({"action": action, "mode": "relay", "sealed": true, "code": sealed.room});
        let reply = self.call("peer", Some(&body), false)?;
        let (found, key) = (text(&reply, "code"), text(&reply, "key"));
        if realm != self.realm()
            || found != sealed.room
            || !is_hex(&key, 48)
        {
            return Err(invalid());
        }
        Ok(Pair {
            api: self,
            realm,
            code: grouped(&sealed.code),
            sealed,
            key,
            ack: 0,
            joined: false,
            pending: None,
            number: 0,
        })
    }
}

// -- transfers ---------------------------------------------------------------
#[derive(Debug, Clone, PartialEq)]
pub struct Incoming {
    pub id: String,
    pub name: String,
    pub size: u64,
}
/// A transfer pairing belongs to a single sign-in.
pub struct Pair<'a> {
    api: &'a Control,
    realm: u64,
    /// For people. The controller never gets it.
    pub code: String,
    sealed: Sealed,
    key: String,
    ack: u64,
    pub joined: bool,
    pub pending: Option<Incoming>,
    /// Links the content of the pending file to its name.
    number: u32,
}
pub const LARGEST: u64 = 1 << 20;

/// Invisible and direction-changing characters could disguise a name.
fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}' | '\u{70f}' | '\u{890}'..='\u{891}'
            | '\u{8e2}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0001}' | '\u{e0020}'..='\u{e007f}')
}
pub fn valid_text(value: &str) -> bool {
    !value.trim().is_empty() && value.chars().count() <= 512 && !value.chars().any(hidden)
}
pub fn valid_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ').to_lowercase();
    let device = matches!(stem.as_str(), "con" | "prn" | "aux" | "nul")
        || ["com", "lpt"].iter().any(|p| {
            stem.strip_prefix(p).is_some_and(|n| {
                n.chars().count() == 1 && n.chars().all(|c| "123456789¹²³".contains(c))
            })
        });
    valid_text(name)
        && name.chars().count() <= 100
        && name == name.trim()
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.contains(['<', '>', ':', '"', '/', '\\', '|', '?', '*'])
        && !device
}

fn bytes(value: &Value) -> Option<Vec<u8>> {
    STANDARD.decode(value.as_str()?).ok()
}
impl Pair<'_> {
    fn exchange(&self, action: &str, fields: Value, ack: bool, peer: bool) -> Result<Value, Fail> {
        let active = || {
            if self.realm != self.api.realm() || self.api.disposed() || self.api.expired() {
                return problem(L(
                    "配对已结束，请重新登录并配对。",
                    "Pairing ended. Sign in and pair again.",
                ));
            }
            if peer && !self.joined {
                return problem(L("请等待另一台设备加入。", "Wait for your other device."));
            }
            Ok(())
        };
        active()?;
        let mut body = json!({"action": action, "code": self.sealed.room, "key": self.key});
        if let (Some(body), Value::Object(fields)) = (body.as_object_mut(), fields) {
            body.extend(fields);
        }
        let reply = self.api.call_in(self.realm, "peer", Some(&body), ack)?;
        active()?;
        Ok(reply)
    }
    pub fn poll(&mut self) -> Result<Vec<String>, Fail> {
        let reply = self.exchange("poll", json!({ "ack": self.ack }), false, false)?;
        let joined = reply["joined"].as_bool().ok_or_else(invalid)?;
        let rows = reply["messages"].as_array().ok_or_else(invalid)?;
        let file = &reply["file"];
        if rows.len() > 16 || !joined && (self.joined || !rows.is_empty() || !file.is_null()) {
            return Err(invalid());
        }
        let (mut cursor, mut lines) = (self.ack, Vec::new());
        for row in rows {
            cursor += 1;
            let line = bytes(&row["message"]).and_then(|m| self.sealed.text(&m));
            let line = line.filter(|v| valid_text(v)).ok_or_else(invalid)?;
            if row["id"].as_u64() != Some(cursor) {
                return Err(invalid());
            }
            lines.push(line);
        }
        let pending = if file.is_null() {
            None
        } else if let Some(known) = self.pending.take().filter(|f| file["id"] == f.id.as_str()) {
            Some(known)
        } else {
            let (number, name) = bytes(&file["name"]).and_then(|n| self.sealed.name(&n)).ok_or_else(invalid)?;
            self.number = number;
            let found = Incoming {
                id: text(file, "id"),
                name,
                size: file["size"].as_u64().unwrap_or(0).saturating_sub(OVERHEAD as u64),
            };
            if !is_id(&found.id) || !valid_name(&found.name) || !(1..=LARGEST).contains(&found.size)
            {
                return Err(invalid());
            }
            Some(found)
        };
        (self.joined, self.pending, self.ack) = (joined, pending, cursor);
        Ok(lines)
    }
    fn seal(&self, kind: Kind, number: u32, data: &[u8]) -> Result<String, Fail> {
        self.sealed.seal(kind, number, data).map(|v| STANDARD.encode(v)).map_err(|_| invalid())
    }
    pub fn say(&mut self, message: &str) -> Result<(), Fail> {
        if !valid_text(message) {
            return problem(L(
                "请输入 1–512 个字符的单行文字。",
                "Enter 1–512 characters on one line.",
            ));
        }
        let number = self.sealed.next();
        let sealed = self.seal(Kind::Text, number, message.as_bytes())?;
        self.exchange("send", json!({ "message": sealed }), true, true)
            .map(drop)
    }
    pub fn upload(&mut self, name: &str, data: &[u8]) -> Result<(), Fail> {
        if !valid_name(name) {
            return problem(L(
                "文件名无效，请改用不超过 100 字的普通文件名。",
                "Choose a plain filename of up to 100 characters.",
            ));
        }
        if !(1..=LARGEST).contains(&(data.len() as u64)) {
            return problem(L(
                "请选择 1 字节至 1 MiB 的文件。",
                "Choose a file between 1 byte and 1 MiB.",
            ));
        }
        let number = self.sealed.next();
        let fields = json!({"name": self.seal(Kind::Name, number, name.as_bytes())?,
                            "data": self.seal(Kind::File, number, data)?});
        self.exchange("upload", fields, true, true).map(drop)
    }
    fn same(&self, file: &Incoming) -> Result<(), Fail> {
        if self.pending.as_ref() == Some(file) {
            return Ok(());
        }
        problem(L(
            "待接收文件已变化，请重新选择。",
            "Incoming file changed. Select it again.",
        ))
    }
    pub fn download(&self, file: &Incoming) -> Result<Vec<u8>, Fail> {
        self.same(file)?;
        let reply = self.exchange("download", json!({ "id": file.id }), false, true)?;
        let data = bytes(&reply["data"]).and_then(|d| self.sealed.file(self.number, &d));
        data.filter(|d| reply["id"] == file.id.as_str() && d.len() as u64 == file.size)
            .ok_or_else(invalid)
    }
    pub fn discard(&mut self, file: &Incoming) -> Result<(), Fail> {
        self.same(file)?;
        self.exchange("discard", json!({ "id": file.id }), true, true)?;
        self.pending = None;
        Ok(())
    }
    /// False if the server did not confirm that the relay copies are gone.
    pub fn close(&self) -> bool {
        let body = json!({"action": "close", "code": self.sealed.room, "key": self.key});
        self.api.call_in(self.realm, "peer", Some(&body), true).is_ok()
    }
}

// -- public data -------------------------------------------------------------
/// A file of the official site or GitHub. GitHub sends its files from another host, so its answers may lead on.
fn download(url: &str, limit: u64, seconds: u64) -> Option<Vec<u8>> {
    let mut url = url.to_string();
    for _ in 0..5 {
        let reply = match url.strip_prefix(release::SITE) {
            Some(path) => request("GET", path, Duration::from_secs(seconds)),
            None => agent(Duration::from_secs(seconds)).request("GET", &url),
        }.call().ok()?;
        match reply.status() {
            200 => return body(reply, limit),
            301 | 302 | 303 | 307 | 308 => {
                let next = reply.header("Location").unwrap_or_default().to_string();
                if !release::follow(&url) || !release::follow(&next) {
                    return None;
                }
                url = next;
            }
            _ => return None,
        }
    }
    None
}
fn body(reply: ureq::Response, limit: u64) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    reply.into_reader().take(limit + 1).read_to_end(&mut data).ok()?;
    (data.len() as u64 <= limit).then_some(data)
}
/// The newest published version, or exactly this one. Sends no account data. No URL in the feed is ever opened.
pub fn published(source: Source, version: Option<&str>) -> Option<String> {
    let feed = download(&source.feed(version), release::FEED as u64, 15)?;
    release::version(&feed, "linuxDesktop").filter(|v| version.is_none_or(|w| w == v))
}
/// The published version if it is newer.
pub fn latest_release(source: Source) -> Option<Option<String>> {
    let latest = published(source, None)?;
    Some((release::numbers(&latest)? > release::numbers(VERSION)?).then_some(latest))
}
const NOTICE: &str = "/api/release-notice";
/// The administrator's words about the new version, in Chinese and English. Empty if there are none.
pub fn release_words() -> [String; 2] {
    let reply = request("GET", NOTICE, Duration::from_secs(7)).call().ok().filter(|r| r.status() == 200);
    let data: Value = reply.and_then(|r| body(r, 32768)).and_then(|v| serde_json::from_slice(&v).ok()).unwrap_or_default();
    both(&data["linux"])
}
/// A language without words shows those of the other one.
fn both(own: &Value) -> [String; 2] {
    let word = |key: &str| own[key].as_str().unwrap_or_default();
    let (zh, en) = (word("zh"), word("en"));
    [if zh.is_empty() { en } else { zh }.into(), if en.is_empty() { zh } else { en }.into()]
}
pub fn install_script(source: Source, version: &str) -> Option<Vec<u8>> {
    download(&source.file(version, &format!("install-{version}.sh")), 1 << 20, 30).filter(|s| s.starts_with(b"#!/bin/sh\n# hahascale for Linux."))
}
/// Milliseconds to open an HTTPS connection to the server.
pub fn reach(v6: bool) -> Option<u64> {
    let found = (HOST, 443).to_socket_addrs().ok()?.find(|a| a.is_ipv6() == v6)?;
    let started = Instant::now();
    let limit = Duration::from_secs(5);
    let mut link = TcpStream::connect_timeout(&found, limit).ok()?;
    link.set_read_timeout(Some(limit)).ok()?;
    link.set_write_timeout(Some(limit)).ok()?;
    let mut session = rustls::ClientConnection::new(tls(), HOST.try_into().ok()?).ok()?;
    session.complete_io(&mut link).ok()?;
    Some(started.elapsed().as_millis() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn words() {
        assert_eq!(both(&json!({"zh": "请更新", "en": ""})), ["请更新", "请更新"]);
        assert_eq!(both(&json!({"zh": "请更新", "en": "Update"})), ["请更新", "Update"]);
        assert_eq!(both(&Value::Null), ["", ""]);
    }
    #[test]
    fn times() {
        assert_eq!(moment("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(moment("2024-02-29T12:30:05.123Z"), Some(1709209805));
        assert_eq!(moment("2026-12-28T03:18:00+00:00"), Some(1798427880));
        assert_eq!(moment("2000-03-01T00:00:00Z"), Some(951868800));
        for bad in ["", "2023-02-29T00:00:00Z", "2024-01-01", "2024-01-01T00:00:00", "2024-1-01T00:00:00Z",
                    "2024-01-01T00:00:00.Z", "2024-13-01T00:00:00Z", "+024-01-01T00:00:00Z"] {
            assert_eq!(moment(bad), None, "{bad}");
        }
        assert_eq!(http_date("Thu, 29 Feb 2024 12:30:05 GMT"), Some(1709209805));
        assert_eq!(http_date("soon"), None);
    }
    #[test]
    fn addresses() {
        for good in ["10.203.0.1", "10.203.255.253"] {
            assert!(address(good));
        }
        for bad in ["10.203.0.0", "10.203.255.254", "10.203.255.255", "10.204.0.1", "10.203.0.01", "10.203.0", " 10.203.0.1"] {
            assert!(!address(bad), "{bad}");
        }
    }
    #[test]
    fn cookies() {
        let token = "a".repeat(43);
        let (found, until) = cookie(&format!("{COOKIE}={token}; Path=/; Max-Age=100")).unwrap().unwrap();
        assert!(found == token && (99..=101).contains(&(until - wall())));
        assert_eq!(cookie(&format!("{COOKIE}={token}")).unwrap(), Some((token, 0)));
        assert_eq!(cookie("other=1").unwrap(), None);
        assert!(cookie(&format!("{COOKIE}=bad")).is_err());
        assert_eq!(cookie(&format!("{COOKIE}=; Max-Age=0")).unwrap().unwrap().0, "");
    }
    #[test]
    fn messages_from_the_server() {
        assert_eq!(failure(400, Some("设备已停用。")), Fail::Problem("设备已停用。".into()));
        for odd in ["see http://x", "123", "", &"长".repeat(121)] {
            assert_eq!(failure(404, Some(odd)), failure(404, None));
        }
    }
    #[test]
    fn names() {
        for good in ["a.txt", "报告 1.pdf", "console.log", "com10", "é"] {
            assert!(valid_name(good), "{good}");
        }
        for bad in ["", ".a", "a.", " a", "a/b", "a\\b", "con", "CON.txt", "nul .x", "com1.txt", "lpt²", "a\u{202e}b", "a\nb", &"a".repeat(101)] {
            assert!(!valid_name(bad), "{bad}");
        }
    }
    #[test]
    fn logins() {
        let mut login = Login { account: "a".repeat(24), username: "用户1".into(), token: "t".repeat(43), until: wall() + 9, connect: true };
        assert_eq!(Login::parse(&login.json()), Some(login.clone()));
        let mut extra = login.json();
        extra["x"] = 1.into();
        assert_eq!(Login::parse(&extra), None);
        login.until = wall();
        assert!(!login.valid());
    }
}
