//! The user's own session with the fixed controller. Requests run one at a
//! time on worker threads. Answers are checked before anything uses them.
use crate::{
    exit::is_id,
    http,
    json::{object, Json},
    lang::{english, l},
    store::{is_token, ticks, Login, CONNECT, SITE},
    sys,
};
use std::{
    io,
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Condvar, Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};

/// Text for the user, already in the interface language.
pub type Res<T> = Result<T, String>;
pub fn invalid() -> String {
    l("控制端响应无效，请核对服务地址与版本。", "Invalid server response. Check the address and server version.").into()
}
pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}
const COOKIE: &str = "__Host-p2plink";
const LIMIT: usize = 16 * 1024 * 1024;
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DURATIONS: [i64; 9] = [1, 3, 7, 14, 30, 90, 180, 365, 730];

pub fn duration_label(days: i64) -> String {
    let months = match days {
        730 => 24,
        365 => 12,
        v => v / 30,
    };
    let one = |n: i64, zh, en, ens| format!("{n}{}", l(zh, if n == 1 { en } else { ens }));
    if months == 0 { one(days, " 天", " day", " days") } else { one(months, " 个月", " month", " months") }
}

/// Lets a caller end a wait from another thread.
#[derive(Default)]
pub struct Cancel(Mutex<bool>, Condvar);
impl Cancel {
    pub fn cancel(&self) {
        *lock(&self.0) = true;
        self.1.notify_all();
    }
    pub fn is_set(&self) -> bool {
        *lock(&self.0)
    }
    /// True when cancelled before the time was up.
    pub fn wait(&self, time: Duration) -> bool {
        let guard = lock(&self.0);
        *self.1.wait_timeout_while(guard, time, |set| !*set).unwrap_or_else(|e| e.into_inner()).0
    }
}
pub fn canceled() -> String {
    l("操作已取消。", "Canceled.").into()
}

pub struct Call<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
    pub body: Option<&'a str>,
}
type Transport = Box<dyn Fn(&Call) -> io::Result<http::Reply> + Send + Sync>;

#[derive(Default)]
struct State {
    username: String,
    account: String,
    mode: String,
    admin: bool,
    token: String,
    /// Unix milliseconds; None is a cookie for this run only.
    until: Option<i64>,
    latency: Option<(u128, Instant)>,
    generation: u64,
}
pub struct Api {
    send: Transport,
    serial: Mutex<()>,
    state: Mutex<State>,
    expired: AtomicBool,
    closed: AtomicBool,
    /// Runs after the server extended the sign-in.
    pub renewed: Mutex<Option<Box<dyn Fn() + Send>>>,
}

fn chinese(c: char) -> bool {
    ('\u{3400}'..='\u{9fff}').contains(&c)
}
fn refused(status: u32, error: &str) -> String {
    // Never show an echoed request, body, address, cookie or key.
    if error.chars().count() <= 120
        && error.chars().any(chinese)
        && error.chars().all(|c| chinese(c) || c.is_ascii_digit() || "，。、！？；：“”「」【】（） ".contains(c))
    {
        return error.into();
    }
    match status {
        401 => l("登录失败或会话已过期，请重新登录。", "Sign-in failed or your session expired. Sign in again."),
        403 => l("当前账号没有这项操作的权限。", "This account does not have permission."),
        404 => l("未找到设备或分享，请刷新列表。", "Device or share not found. Refresh the list."),
        409 => l("控制端数据已变化，请刷新后重试。", "Server data changed. Refresh and try again."),
        503 => l("控制端尚未确认组网策略，请刷新核实结果，原权限可能仍然生效。", "Network policy unconfirmed. Refresh to verify. Previous access may still apply."),
        429 => l("请求过于频繁，请稍后重试。", "Too many requests. Try again later."),
        _ => l("控制端未接受请求，请核对参数和服务状态。", "Request denied. Check the input and server status."),
    }
    .into()
}
/// The sign-in cookie of an answer: token and end. An empty token clears it.
fn cookie(lines: &[String]) -> Option<(String, Option<i64>)> {
    lines.iter().rev().find_map(|line| {
        let mut parts = line.split(';').map(str::trim);
        let token = parts.next()?.strip_prefix(COOKIE)?.strip_prefix('=')?.to_owned();
        let (mut secure, mut hidden, mut root, mut until) = (false, false, false, None);
        for part in parts {
            let (name, value) = part.split_once('=').unwrap_or((part, ""));
            match name.to_ascii_lowercase().as_str() {
                "secure" => secure = true,
                "httponly" => hidden = true,
                "path" => root = value == "/",
                "domain" => return None,
                "max-age" => until = value.parse::<i64>().ok().map(|s| sys::wall() + s.min(800 * 86400) * 1000),
                _ => (),
            }
        }
        (secure && hidden && root && (token.is_empty() || is_token(&token))).then_some((token, until))
    })
}

impl Api {
    pub fn new() -> Res<Api> {
        let client = http::Client::new().map_err(|_| invalid())?;
        Ok(Self::with(Box::new(move |c| {
            let to = http::Target { host: CONNECT, port: 443, secure: true };
            client.send(&to, c.method, c.path, c.headers, c.body.map(str::as_bytes), 15_000, LIMIT)
        })))
    }
    pub fn with(send: Transport) -> Api {
        Api {
            send,
            serial: Mutex::new(()),
            state: Mutex::default(),
            expired: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            renewed: Mutex::new(None),
        }
    }
    pub fn username(&self) -> String {
        lock(&self.state).username.clone()
    }
    pub fn account(&self) -> String {
        lock(&self.state).account.clone()
    }
    /// This account manages the site.
    pub fn admin(&self) -> bool {
        !self.closed.load(Relaxed) && !self.expired() && lock(&self.state).admin
    }
    pub fn expired(&self) -> bool {
        self.expired.load(Relaxed)
    }
    pub fn close(&self) {
        self.closed.store(true, Relaxed);
        self.reset();
    }
    fn reset(&self) {
        let mut s = lock(&self.state);
        *s = State { generation: s.generation + 1, ..Default::default() };
        self.expired.store(false, Relaxed);
    }

    fn request(&self, path: &str, body: Option<&Json>, ack: bool) -> Res<Json> {
        let (account, token, sample, generation) = {
            let mut s = lock(&self.state);
            let sample = s.latency.take().filter(|(_, at)| at.elapsed().as_secs() < 60);
            (s.account.clone(), s.token.clone(), sample.map(|v| v.0.to_string()), s.generation)
        };
        let signed = !token.is_empty();
        let cookie_line = format!("{COOKIE}={token}");
        let mut headers = vec![
            ("X-P2P-Link", "1"),
            ("X-P2P-Client", "windows"),
            ("X-P2P-Version", VERSION),
            ("Accept-Language", if english() { "en" } else { "zh" }),
            ("Accept", "application/json"),
        ];
        if !account.is_empty() {
            headers.push(("X-P2P-Account", &account));
        }
        if signed {
            headers.push(("Cookie", &cookie_line));
            // Only the next request carries a recent sample from this sign-in.
            if let Some(v) = &sample {
                headers.push(("X-P2P-Latency-Ms", v));
            }
        }
        let text = body.map(Json::to_string);
        if text.is_some() {
            headers.push(("Content-Type", "application/json; charset=utf-8"));
        }
        let from = Instant::now();
        let reply = (self.send)(&Call {
            method: if text.is_some() { "POST" } else { "GET" },
            path: &format!("/api/{path}"),
            headers: &headers,
            body: text.as_deref(),
        })
        .map_err(|e| {
            // 12002 is a WinHTTP timeout, 12017 a cancelled request.
            if e.kind() == io::ErrorKind::TimedOut || matches!(e.raw_os_error(), Some(12002 | 12017)) {
                l("控制端请求超时或已取消，请先刷新确认结果。", "Request timed out or was canceled. Refresh to check the result first.")
            } else {
                l("无法连接控制端，请检查网络、地址及证书。", "Can't reach the server. Check your network, address and certificate.")
            }
        })?;
        let time = from.elapsed().as_millis();
        let code = reply.status;
        if code == 401 || code == 409 && path == "me" {
            let s = lock(&self.state);
            if s.generation == generation && !s.username.is_empty() {
                self.expired.store(true, Relaxed);
            }
        }
        if (300..400).contains(&code) {
            return Err(l("已拒绝重定向，请直接填写控制端地址。", "Redirect blocked. Enter the final server address directly.").into());
        }
        let good = (200..300).contains(&code);
        let value = std::str::from_utf8(&reply.body).ok().and_then(Json::parse);
        let error = value.as_ref().map_or("", |v| v.str("error"));
        if !good || !error.is_empty() {
            return Err(refused(code, error));
        }
        let value = value.filter(|v| matches!(v, Json::Object(_)) && (!ack || v.yes("ok"))).ok_or_else(invalid)?;
        let mut s = lock(&self.state);
        if s.generation != generation {
            return Ok(value);
        }
        if !reply.cookies.is_empty() {
            let Some((token, until)) = cookie(&reply.cookies) else {
                return Err(l("控制端会话设置无效，请重新登录。", "Invalid session settings. Sign in again.").into());
            };
            s.token = token;
            s.until = until;
            drop(s);
            if signed && !matches!(path, "login" | "register" | "password" | "logout") {
                if let Some(f) = &*lock(&self.renewed) {
                    f();
                }
            }
        } else if signed
            && !matches!(path, "peer" | "password" | "logout")
            && time <= 60_000
            && text.as_ref().is_none_or(|t| t.len() <= 8192)
            && reply.body.len() <= 16384
        {
            s.latency = Some((time, Instant::now()));
        }
        Ok(value)
    }

    fn adopt(&self, reply: &Json) -> Res<()> {
        let user = reply.get("user");
        let mut s = lock(&self.state);
        if user.str("username").trim().is_empty()
            || reply.str("mode") != "local"
            || reply.yes("demo")
            || s.token.is_empty()
            || !is_id(user.str("id"))
            || self.closed.load(Relaxed)
        {
            return Err(invalid());
        }
        s.account = user.str("id").into();
        s.username = user.str("username").into();
        s.admin = user.str("role") == "admin";
        s.mode = "local".into();
        Ok(())
    }
    fn start(&self, begin: impl FnOnce() -> Res<Json>) -> Res<()> {
        let _one = lock(&self.serial);
        self.reset();
        let result = begin().and_then(|r| self.adopt(&r));
        if result.is_err() {
            self.reset();
        }
        result
    }
    pub fn login(&self, username: &str, password: &str, invite: Option<&str>) -> Res<()> {
        let username = username.trim();
        if username.is_empty() || password.is_empty() {
            return Err(l("请填写用户名和密码。", "Enter your username and password.").into());
        }
        self.start(|| {
            let reply = self.request("salt", Some(&object([("username", username.into())])), false)?;
            let salt = reply.str("salt");
            if salt.is_empty() {
                return Err(invalid());
            }
            // The password itself never leaves this computer.
            let proof = hahascale_links::password_proof(password, salt);
            let mut body = object([("username", username.into()), ("proof", proof.into())]);
            if let Some(code) = invite {
                body.set("code", code);
            }
            self.request(if invite.is_some() { "register" } else { "login" }, Some(&body), false)
        })
    }
    pub fn browser_login(&self, show: impl Fn(&str), cancel: &Cancel) -> Res<()> {
        self.start(|| self.wait_for_browser(show, cancel))?;
        if cancel.is_set() {
            self.logout();
            return Err(canceled());
        }
        Ok(())
    }
    fn wait_for_browser(&self, show: impl Fn(&str), cancel: &Cancel) -> Res<Json> {
        let from = Instant::now();
        let name = Some(computer()).filter(|v| v.chars().count() <= 60).unwrap_or("Windows".into());
        let start = self.request("device-login/start", Some(&object([("deviceName", name.into())])), true)?;
        let (device, user) = (start.str("deviceCode"), start.str("userCode"));
        let (interval, life) = (start.get("interval").int().unwrap_or(0), start.get("expiresIn").int().unwrap_or(0));
        let part = |v: &str| v.len() == 4 && v.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
        if !hahascale_runtime::hex(device, 64)
            || !user.split_once('-').is_some_and(|(a, b)| part(a) && part(b))
            || !(1..=15).contains(&interval)
            || !(1..=300).contains(&life)
        {
            return Err(invalid());
        }
        let body = object([("deviceCode", device.into())]);
        let quit = |error: String| {
            let _ = self.request("device-login/cancel", Some(&body), false);
            Err(error)
        };
        if cancel.is_set() {
            return quit(canceled());
        }
        show(user);
        loop {
            if cancel.wait(Duration::from_secs(interval as u64)) {
                return quit(canceled());
            }
            if from.elapsed().as_secs() >= life as u64 {
                return quit(invalid());
            }
            let reply = match self.request("device-login/poll", Some(&body), false) {
                Ok(v) => v,
                Err(e) => return quit(e),
            };
            match reply.str("status") {
                "approved" => return Ok(reply),
                "denied" | "expired" => return Err(invalid()),
                "pending" if reply.yes("ok") && lock(&self.state).token.is_empty() => (),
                _ => return quit(invalid()),
            }
        }
    }
    /// Best effort. The local sign-in is gone either way.
    pub fn logout(&self) {
        let _one = lock(&self.serial);
        if !self.closed.load(Relaxed) && !lock(&self.state).username.is_empty() {
            let _ = self.request("logout", Some(&object([])), true);
        }
        self.reset();
    }
    /// A request as the signed-in user: GET without a body, POST with one.
    pub fn call(&self, path: &str, body: Option<Json>) -> Res<Json> {
        let generation = lock(&self.state).generation;
        let _one = lock(&self.serial);
        let s = lock(&self.state);
        if self.closed.load(Relaxed) || s.generation != generation || s.username.is_empty() || self.expired() {
            return Err(l("请先登录控制端。", "Sign in to the server first.").into());
        }
        drop(s);
        self.request(path, body.as_ref(), false)
    }
    /// A change that the server must acknowledge.
    pub fn change(&self, path: &str, body: Json) -> Res<()> {
        if self.call(path, Some(body))?.yes("ok") { Ok(()) } else { Err(invalid()) }
    }

    pub fn saved(&self, connect: bool) -> Option<Login> {
        let s = lock(&self.state);
        if self.expired() || s.token.is_empty() {
            return None;
        }
        Some(Login {
            account: s.account.clone(),
            username: s.username.clone(),
            token: s.token.clone(),
            until: ticks(s.until?),
            connect,
        })
    }
    pub fn restore(&self, login: &Login) {
        let mut s = lock(&self.state);
        s.account = login.account.clone();
        s.username = login.username.clone();
        s.token = login.token.clone();
        s.until = Some((login.until - ticks(0)) / 10_000);
        s.mode = "local".into();
    }
    /// The restored sign-in must still belong to the same account.
    pub fn validate(&self) -> Res<()> {
        let reply = self.call("me", None)?;
        let user = reply.get("user");
        let mut s = lock(&self.state);
        if reply.yes("demo") || user.str("id") != s.account || user.str("username") != s.username || reply.str("mode") != s.mode {
            self.expired.store(true, Relaxed);
            return Err(invalid());
        }
        s.admin = user.str("role") == "admin";
        Ok(())
    }

    pub fn ticket(&self, installation: &str, key: &str) -> Res<Json> {
        let reply = self.call(
            "tunnel/ticket",
            Some(object([
                ("installation", installation.into()),
                ("name", computer().into()),
                ("os", "Windows".into()),
                ("clientVersion", VERSION.into()),
                ("meshIPv6", true.into()),
                ("publicKey", key.into()),
            ])),
        )?;
        if reply.yes("ok") { Ok(reply) } else { Err(invalid()) }
    }
    /// The answer has the token with which this device waits for visitors.
    pub fn serve_links(&self, installation: &str) -> Res<Json> {
        self.call("links/device", Some(object([("installation", installation.into()), ("allow", true.into())])))
    }
    pub fn devices(&self) -> Res<Vec<Json>> {
        let reply = self.call("devices", None)?;
        let rows = reply.get("devices").list().ok_or_else(invalid)?;
        let mut ids = std::collections::HashSet::new();
        let len = |v: &str| v.encode_utf16().count();
        if rows.iter().any(|d| {
            let (id, name) = (d.str("id"), d.str("name"));
            id.trim().is_empty() || len(id) > 180 || !ids.insert(id) || name.trim().is_empty() || len(name) > 512
                || len(d.str("ip")) > 128 || d.items("labels").len() > 128
        }) {
            return Err(invalid());
        }
        Ok(rows.to_vec())
    }
    pub fn exit_peers(&self, device: &str) -> Res<Json> {
        if is_id(device) { self.call(&format!("tunnel/exit-peers?deviceId={device}"), None) } else { Err(invalid()) }
    }
    pub fn favorite(&self, id: &str, on: bool) -> Res<()> {
        self.change(&format!("devices/{}/edit", item(id)?), object([("favorite", on.into())]))
    }
    pub fn block(&self, id: &str, on: bool) -> Res<()> {
        self.change(&format!("devices/{}/block", item(id)?), object([("blocked", on.into())]))
    }
    pub fn edit_device(&self, id: &str, alias: &str, note: &str, labels: &[String]) -> Res<()> {
        let len = |v: &str| v.encode_utf16().count();
        if len(alias) > 48 || len(note) > 240 || labels.len() > 8 || labels.iter().any(|v| v.trim().is_empty() || len(v) > 24) {
            return Err(l(
                "别名最多 48 字，备注最多 240 字，标签最多 8 个，每个最多 24 字。",
                "Use up to 48 characters for the alias and 240 for notes. Add up to 8 tags of 24 characters each.",
            )
            .into());
        }
        let labels: Vec<Json> = labels.iter().map(|v| v.as_str().into()).collect();
        let body = object([("alias", alias.into()), ("note", note.into()), ("labels", labels.into())]);
        self.change(&format!("devices/{}/edit", item(id)?), body)
    }

    pub fn shares(&self, received: bool) -> Res<Vec<Json>> {
        let reply = self.call(if received { "received" } else { "shares" }, None)?;
        let rows = reply.get("shares").list().ok_or_else(invalid)?;
        if rows.iter().any(|r| {
            r.str("id").trim().is_empty() || received && (r.str("state") != "accepted" || r.str("owner").is_empty())
        }) {
            return Err(invalid());
        }
        Ok(rows.to_vec())
    }
    pub fn preview_invite(&self, url: &str) -> Res<Json> {
        let reply = self.call("invitations/preview", Some(object([("token", invite(url)?.into())])))?;
        let to = reply.str("recipient");
        if !(to == self.username() || to.is_empty() && reply.has("recipient"))
            || ["owner", "deviceName", "access"].iter().any(|f| reply.str(f).is_empty())
        {
            return Err(invalid());
        }
        Ok(reply)
    }
    pub fn accept_invite(&self, url: &str) -> Res<()> {
        self.change("invitations/accept", object([("token", invite(url)?.into())]))
    }
    /// Revokes a sent share or leaves a received one.
    pub fn end_share(&self, id: &str, received: bool) -> Res<()> {
        self.change(&format!("shares/{}/{}", item(id)?, if received { "leave" } else { "revoke" }), object([]))
    }
    pub fn edit_share(&self, id: &str, access: &str) -> Res<()> {
        let access = if access == "all" || access == "none" { access.into() } else { ports(access)? };
        self.change(&format!("shares/{}/edit", item(id)?), object([("access", access.into())]))
    }

    pub fn settings(&self) -> Res<Json> {
        let reply = self.call("settings", None)?;
        let days = reply.get("sessionLoginDays").int().unwrap_or(0);
        if reply.get("networkName").text().is_none() || days != 0 && !DURATIONS.contains(&days) {
            return Err(invalid());
        }
        Ok(reply)
    }
    pub fn save_setting(&self, name: &str, value: Json) -> Res<()> {
        self.change("settings/general", object([(name, value)]))
    }
    pub fn sessions(&self) -> Res<Vec<Json>> {
        let reply = self.call("sessions", None)?;
        reply.get("sessions").list().map(<[Json]>::to_vec).ok_or_else(invalid)
    }
    /// None ends every other session.
    pub fn end_session(&self, id: Option<&str>) -> Res<()> {
        let path = match id {
            Some(id) => format!("sessions/{}/revoke", item(id)?),
            None => "sessions/revoke-others".into(),
        };
        self.change(&path, object([]))
    }
    pub fn logs(&self) -> Res<Vec<Json>> {
        let reply = self.call("logs", None)?;
        reply.get("logs").list().map(<[Json]>::to_vec).ok_or_else(invalid)
    }
}

pub fn computer() -> String {
    std::env::var("COMPUTERNAME").ok().filter(|v| !v.trim().is_empty()).unwrap_or("Windows".into())
}
fn item(id: &str) -> Res<&str> {
    if is_id(id) { Ok(id) } else { Err(l("记录编号无效，请刷新。", "Invalid record ID. Refresh.").into()) }
}
fn invite(url: &str) -> Res<&str> {
    url.trim()
        .strip_prefix(SITE)
        .and_then(|v| v.strip_prefix('/'))
        .map(|v| v.strip_prefix("user/").or_else(|| v.strip_prefix("user")).unwrap_or(v))
        .and_then(|v| v.strip_prefix("#/invite/"))
        .filter(|v| is_token(v))
        .ok_or_else(|| {
            l(
                "分享链接来源或格式异常，已拒绝显示。请刷新分享列表确认。",
                "Share link blocked due to an unexpected origin or format. Refresh your shares to verify.",
            )
            .into()
        })
}
/// "tcp:443,8443;udp:19132" in canonical order.
pub fn ports(raw: &str) -> Res<String> {
    let mut text = raw.trim().to_lowercase();
    for c in [",", ":", ";"] {
        text = text.split(c).map(|v| v.trim_matches(' ')).collect::<Vec<_>>().join(c);
    }
    if text.is_empty() || text.len() > 300 {
        return Err(l("请指定协议和具体端口。", "Set a protocol and specific ports.").into());
    }
    let mut out: Vec<String> = Vec::new();
    for group in text.split(';') {
        let parsed = group.split_once(':').filter(|(p, _)| {
            matches!(*p, "tcp" | "udp") && !out.iter().any(|v| v.starts_with(p))
        });
        let numbers: Option<Vec<u32>> = parsed.and_then(|(_, list)| {
            list.split(',')
                .map(|v| {
                    let plain = v.len() <= 5 && !v.starts_with('0') && !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit());
                    if plain { v.parse().ok() } else { None }
                })
                .collect()
        });
        let (Some((protocol, _)), Some(mut numbers)) = (parsed, numbers) else {
            return Err(l(
                "请用 tcp:443,8443;udp:19132 格式，同一协议的端口用逗号分隔。",
                "Use tcp:443,8443;udp:19132. Separate ports for each protocol with commas.",
            )
            .into());
        };
        numbers.sort_unstable();
        numbers.dedup();
        if numbers.len() > 24 || numbers.last().is_some_and(|v| *v > 65535) {
            return Err(l("每种协议最多 24 个端口，范围是 1 到 65535。", "Use up to 24 ports per protocol in the range 1–65535.").into());
        }
        let list: Vec<_> = numbers.iter().map(u32::to_string).collect();
        out.push(format!("{protocol}:{}", list.join(",")));
    }
    Ok(out.join(";"))
}

/// A published version, with the administrator's words in Chinese and English.
#[derive(Clone, Default)]
pub struct Release {
    pub version: (u32, u32, u32),
    pub words: [String; 2],
}
/// The latest published version, without any account data in the request.
pub fn latest_release() -> Option<Release> {
    let version = release(&public("/releases.json")?)?;
    let newer = Some(version) > self::version(VERSION);
    let words = if newer { public("/api/release-notice").and_then(|v| words(&v)) } else { None };
    Some(Release { version, words: words.unwrap_or_default() })
}
fn public(path: &str) -> Option<String> {
    let to = http::Target { host: SITE.strip_prefix("https://")?, port: 443, secure: true };
    let reply = http::Client::new().ok()?.send(&to, "GET", path, &[], None, 7000, 32768).ok()?;
    if reply.status == 200 { String::from_utf8(reply.body).ok() } else { None }
}
/// A language without words shows those of the other one.
fn words(text: &str) -> Option<[String; 2]> {
    let root = Json::parse(text)?;
    let own = root.get("windows");
    let (zh, en) = (own.str("zh"), own.str("en"));
    Some([if zh.is_empty() { en } else { zh }.into(), if en.is_empty() { zh } else { en }.into()])
}
fn release(text: &str) -> Option<(u32, u32, u32)> {
    let root = Json::parse(text)?;
    let windows = root.get("windows");
    if root.get("schema").int() != Some(1) || windows.get("files").list().is_none() {
        return None;
    }
    version(windows.str("latest"))
}
pub fn version(text: &str) -> Option<(u32, u32, u32)> {
    let v: Vec<u32> = text.split('.').map(|p| p.parse().ok()).collect::<Option<_>>()?;
    match v[..] {
        [a, b, c] if format!("{a}.{b}.{c}") == text => Some((a, b, c)),
        _ => None,
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::Arc;
    pub const USER: &str = "aaaaaaaaaaaaaaaaaaaaaaaa";
    type Seen = Arc<Mutex<Vec<String>>>;
    /// Answers come from `f(path, body)` as (status, text, cookie line).
    pub fn fake(f: impl Fn(&str, &str) -> (u32, String, String) + Send + Sync + 'static) -> (Api, Seen) {
        let seen: Seen = Arc::default();
        let log = seen.clone();
        let api = Api::with(Box::new(move |c| {
            let path = c.path.strip_prefix("/api/").unwrap();
            let heads: Vec<_> = c.headers.iter().map(|(a, b)| format!("{a}: {b}")).collect();
            lock(&log).push(format!("{} {path} {} | {}", c.method, c.body.unwrap_or(""), heads.join("; ")));
            let (status, text, line) = f(path, c.body.unwrap_or(""));
            Ok(http::Reply { status, body: text.into(), cookies: if line.is_empty() { vec![] } else { vec![line] } })
        }));
        (api, seen)
    }
    pub const SALT: &str = r#"{"salt":"sssssssssssssssssssssssssssssssssssssssssss"}"#;
    pub fn signed() -> (u32, String, String) {
        (
            200,
            format!(r#"{{"ok":true,"mode":"local","user":{{"id":"{USER}","username":"alice"}}}}"#),
            format!("{COOKIE}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400; Secure", "T".repeat(43)),
        )
    }
    pub fn ok(text: &str) -> (u32, String, String) {
        (200, text.into(), String::new())
    }
    #[test]
    fn sign_in_binds_cookie_account_and_latency() {
        let (api, seen) = fake(|path, _| match path {
            "salt" => ok(SALT),
            "login" => signed(),
            "me" => (409, "{}".into(), String::new()),
            _ => ok(r#"{"ok":true,"devices":[]}"#),
        });
        assert!(api.call("devices", None).is_err());
        api.login(" alice ", "secret", None).unwrap();
        assert_eq!((api.username(), api.account()), ("alice".into(), USER.into()));
        assert!(api.devices().unwrap().is_empty() && api.devices().unwrap().is_empty());
        let log = lock(&seen).clone();
        assert!(log[0].starts_with(r#"POST salt {"username":"alice"}"#));
        let proof = hahascale_links::password_proof("secret", &"s".repeat(43));
        assert!(log[1].starts_with(&format!(r#"POST login {{"username":"alice","proof":"{proof}"}}"#)) && !log[1].contains("Cookie"));
        assert!(!log.concat().contains("secret"));
        assert!(log[2].contains("X-P2P-Account: aaaa") && log[2].contains("Cookie: __Host-p2plink=TTT"));
        assert!(!log[2].contains("Latency") && log[3].contains("X-P2P-Latency-Ms: "));
        let saved = api.saved(true).unwrap();
        let (other, _) = fake(|_, _| signed());
        other.restore(&saved);
        assert!(other.saved(true).unwrap() == saved && other.validate().is_ok());
        assert!(api.validate().is_err() && api.expired() && api.saved(true).is_none() && api.devices().is_err());
    }
    #[test]
    fn odd_answers_never_become_a_session() {
        for (text, line) in [
            (signed().1, String::new()),
            (signed().1.replace("local", "headscale"), signed().2),
            (signed().1.replace(USER, "short"), signed().2),
            (signed().1.replace("\"ok\"", "\"demo\""), signed().2),
            (signed().1, signed().2.replace("; Secure", "")),
            (signed().1, signed().2.replace("HttpOnly", "Domain=cc.cd; HttpOnly")),
            ("[]".into(), signed().2),
        ] {
            let (api, _) = fake(move |path, _| if path == "salt" { ok(SALT) } else { (200, text.clone(), line.clone()) });
            assert!(api.login("alice", "secret", None).is_err());
            assert!(api.username().is_empty() && api.saved(true).is_none());
        }
    }
    #[test]
    fn server_text_is_shown_only_when_harmless() {
        assert_eq!(refused(400, "邀请码无效，请重试。"), "邀请码无效，请重试。");
        for text in ["Bad <b>", "密码 secret", "", "123"] {
            assert_ne!(refused(400, text), text);
        }
        let (api, _) = fake(|_, _| (302, String::new(), String::new()));
        assert!(api.login("a", "b", None).is_err());
    }
    #[test]
    fn browser_sign_in_shows_the_code_and_can_be_cancelled() {
        let start = format!(r#"{{"ok":true,"deviceCode":"{}","userCode":"AB12-CD34","interval":1,"expiresIn":60}}"#, "b".repeat(64));
        let polls = Mutex::new(0);
        let first = start.clone();
        let (api, _) = fake(move |path, _| match path {
            "device-login/start" => ok(&first),
            _ => {
                *lock(&polls) += 1;
                if *lock(&polls) < 2 { ok(r#"{"ok":true,"status":"pending"}"#) } else {
                    let (a, b, c) = signed();
                    (a, b.replace("\"ok\":true", "\"ok\":true,\"status\":\"approved\""), c)
                }
            }
        });
        let shown = Mutex::new(String::new());
        api.browser_login(|c| *lock(&shown) = c.into(), &Cancel::default()).unwrap();
        assert_eq!(*lock(&shown), "AB12-CD34");
        let (api, seen) = fake(move |path, _| ok(if path.ends_with("start") { &start } else { r#"{"ok":true}"# }));
        let stop = Cancel::default();
        assert!(api.browser_login(|_| stop.cancel(), &stop).is_err());
        assert!(lock(&seen).last().unwrap().starts_with("POST device-login/cancel"));
    }
    #[test]
    fn inputs_are_checked_before_sending() {
        assert_eq!(ports(" TCP: 8443 , 443,443 ; udp:1 ").unwrap(), "tcp:443,8443;udp:1");
        for bad in ["", "all", "tcp:", "tcp:0", "tcp:070", "tcp:70000", "tcp:1;tcp:2", "icmp:1", "tcp:1,,2"] {
            assert!(ports(bad).is_err(), "{bad}");
        }
        let token = "x".repeat(43);
        for good in ["/#/invite/", "/user/#/invite/", "/user#/invite/"] {
            assert_eq!(invite(&format!(" {SITE}{good}{token} ")).unwrap(), token);
        }
        for bad in [format!("https://evil.test/#/invite/{token}"), format!("{SITE}.evil/#/invite/{token}"), format!("{SITE}/#/invite/x")] {
            assert!(invite(&bad).is_err());
        }
        assert_eq!(release(r#"{"schema":1,"windows":{"latest":"1.9.16","files":[]}}"#), Some((1, 9, 16)));
        for bad in [r#"{"schema":2,"windows":{"latest":"1.9.16","files":[]}}"#, r#"{"schema":1,"windows":{"latest":"1.09.6","files":[]}}"#, r#"{"schema":1}"#] {
            assert_eq!(release(bad), None);
        }
        let both = |zh: &str, en: &str| Some([zh.to_string(), en.to_string()]);
        assert_eq!(words(r#"{"windows":{"zh":"请更新","en":""},"linux":{"zh":"x","en":"x"}}"#), both("请更新", "请更新"));
        assert_eq!(words(r#"{"windows":{"zh":"请更新","en":"Update"}}"#), both("请更新", "Update"));
        assert_eq!(words("{}"), both("", ""));
        assert_eq!(words("<html>"), None);
    }
}
