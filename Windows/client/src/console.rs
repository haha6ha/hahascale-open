//! What the command line `hahascale` asks of the running program. It comes
//! over a pipe that only programs of the same user can open: one line of JSON
//! in, lines of JSON out, the last with "done" or "error".
use crate::{
    adapter,
    api::Cancel,
    app::*,
    engine::{Command, Ping},
    exit::{Device, SharedDevice},
    grant,
    json::{object, Json},
    lang::l,
    link::peer,
    offers::{self, to_json, to_value},
    pipe::Pipe,
    process, remote,
    session::{DirectShare, Session},
    win::Ui,
};
use serde_json::{json, Value};
use std::{
    io,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        mpsc, Arc, Mutex,
    },
    time::{Duration, Instant},
};

const LONGEST: usize = 256 * 1024;
/// Numbers of tests that the window did not start.
const PINGS: u64 = 1 << 40;
/// Signing in, connecting and the question of Windows about the adapter.
const PATIENCE: Duration = Duration::from_secs(180);

/// Answers of the program that a waiting command needs.
#[derive(Default)]
pub struct Hooks {
    code: String,
    offers: Option<Vec<u16>>,
    ping: Option<mpsc::Sender<Ping>>,
}
impl Hooks {
    pub fn code(&mut self, code: Option<&str>) {
        self.code = code.unwrap_or_default().into();
    }
    pub fn offered(&mut self, p: u16) {
        if let Some(v) = self.offers.as_mut().filter(|v| !v.contains(&p)) {
            v.push(p);
        }
    }
    /// True when the update belongs to a command.
    pub fn pinged(&self, p: &Ping) -> bool {
        if let Some(to) = self.ping.as_ref().filter(|_| p.id >= PINGS) {
            let _ = to.send(p.clone());
        }
        p.id >= PINGS
    }
}

type Res<T> = Result<T, String>;
fn no<T>(zh: &'static str, en: &'static str) -> Res<T> {
    Err(l(zh, en).into())
}
fn ask<R: Send + 'static>(ui: &Ui, f: impl FnOnce(&mut App) -> R + Send + 'static) -> Res<R> {
    ui.call(f).ok_or_else(|| l("hahascale 已退出。", "hahascale has quit.").into())
}
fn settle(ui: &Ui, limit: Duration, done: impl Fn(&App) -> bool + Copy + Send + 'static) -> Res<bool> {
    let end = Instant::now() + limit;
    while !ask(ui, move |a| done(a))? {
        if Instant::now() > end {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(true)
}

/// Must match the name in cli.rs.
fn name(user: &str) -> String {
    format!("hahascale-cli-{user}")
}
pub fn listen(ui: &Ui) {
    let Ok(user) = process::user_sid(None) else { return };
    let ui = ui.clone();
    std::thread::spawn(move || {
        let Ok(mut next) = Pipe::serve(&name(&user), &user, true) else { return };
        loop {
            let came = next.accept(u32::MAX).is_ok();
            // The next one exists before this one is served, so the name stays taken.
            let spare = loop {
                match Pipe::serve(&name(&user), &user, false) {
                    Ok(p) => break p,
                    Err(_) => std::thread::sleep(Duration::from_millis(200)),
                }
            };
            let pipe = std::mem::replace(&mut next, spare);
            if came {
                let ui = ui.clone();
                std::thread::spawn(move || serve(&ui, &pipe));
            }
        }
    });
}
fn line(pipe: &Pipe) -> io::Result<Json> {
    let mut data = Vec::new();
    let mut part = [0; 1024];
    while data.last() != Some(&b'\n') {
        let n = pipe.read(&mut part, 5000)?;
        if n == 0 || data.len() + n > LONGEST {
            return Err(crate::sys::bad());
        }
        data.extend(&part[..n]);
    }
    std::str::from_utf8(&data).ok().and_then(Json::parse).ok_or_else(crate::sys::bad)
}
struct Link<'a>(&'a Pipe);
impl Link<'_> {
    /// False once the command has ended, for example after Ctrl+C.
    fn say(&self, value: &Json) -> bool {
        self.0.write(format!("{value}\n").as_bytes(), 5000).is_ok()
    }
    fn alive(&self) -> bool {
        self.say(&object([("wait", true.into())]))
    }
    fn note(&self, text: &str) {
        self.say(&object([("note", text.into())]));
    }
}
fn serve(ui: &Ui, pipe: &Pipe) {
    let Ok(request) = line(pipe) else { return };
    let link = Link(pipe);
    let answer = match run(ui, &link, &request) {
        Ok(Json::Object(mut fields)) => {
            fields.push(("done".into(), true.into()));
            Json::Object(fields)
        }
        Ok(_) => object([("done", true.into())]),
        Err(e) => object([("error", e.into())]),
    };
    // The other side closes first. Closing here would drop what it has not read.
    if link.say(&answer) {
        let _ = pipe.read(&mut [0; 1], 5000);
    }
}
fn run(ui: &Ui, link: &Link, request: &Json) -> Res<Json> {
    static ONE: Mutex<()> = Mutex::new(());
    match request.str("do") {
        "status" => return ask(ui, |a| status(a)),
        "ping" => return ping(ui, link, request),
        // These may wait for a person or for minutes, and change nothing that the others do.
        "serve" | "drive" => return share(ui, link, request),
        "cert" => return cert(ui, link, request),
        "lock" => {
            let result = offers::act(&session(ui)?, &to_value(request.get("act")));
            ask(ui, |a| a.use_lock())?;
            return Ok(object([("lock", to_json(&result?))]));
        }
        _ => (),
    }
    let Ok(_one) = ONE.try_lock() else {
        return no("另一个 hahascale 命令正在运行，请稍候。", "Another hahascale command is still running.");
    };
    match request.str("do") {
        "up" => {
            connect(ui, link, request.yes("login"))?;
            change(ui, link, request.get("set"))?;
        }
        "set" => change(ui, link, request.get("set"))?,
        "down" => down(ui)?,
        "logout" => {
            settle(ui, PATIENCE, idle)?;
            if ask(ui, |a| a.session.is_some())? {
                ask(ui, |a| a.leave("", false))?;
                settle(ui, PATIENCE, idle)?;
            }
        }
        "approve" => approve(ui, request)?,
        "exits" => return exits(ui),
        "switch" => return switch(ui, request.str("target")),
        "forget" => return forget(ui, request.str("target")),
        _ => return no("此版本不支持这个命令。请更新并重新启动 hahascale。", "This version does not know the command. Update and restart hahascale."),
    }
    ask(ui, |a| status(a))
}

// ---- what this device offers ----

fn session(ui: &Ui) -> Res<Arc<Session>> {
    match ask(ui, |a| a.session.clone().filter(|_| connected(a)))? {
        Some(s) if s.station().is_some() => Ok(s),
        _ => no("尚未连接。先运行 hahascale up。", "Not connected. Run hahascale up first."),
    }
}
/// "serve" and "drive". With "hold", the port is open until the command ends.
fn share(ui: &Ui, link: &Link, request: &Json) -> Res<Json> {
    let station = session(ui)?.station().ok_or_else(|| l("尚未连接。", "Not connected."))?;
    let (name, request) = (request.str("do").to_owned(), to_value(request));
    let port = request["port"].to_string();
    let before = station.status()["serve"][&port].take();
    station.change(&name, &request)?;
    ask(ui, move |a| {
        a.remote.drop_list(&a.store, &name);
        a.sync_station();
        a.sync_remote();
    })?;
    let now = ask(ui, |a| status(a))?;
    if request["hold"] == true {
        link.say(&now);
        while link.alive() {
            std::thread::sleep(Duration::from_millis(500));
        }
        station.put_back(&port, before);
        ask(ui, |a| {
            a.sync_station();
            a.sync_remote();
        })?;
    }
    Ok(now)
}
fn cert(ui: &Ui, link: &Link, request: &Json) -> Res<Json> {
    let s = session(ui)?;
    let station = s.station().ok_or_else(|| l("尚未连接。", "Not connected."))?;
    if request.yes("look") {
        return Ok(to_json(&json!({ "name": station.status()["cert"] })));
    }
    let (tx, rx) = mpsc::channel();
    let label = request.get("name").text().map(str::to_owned);
    std::thread::spawn(move || tx.send(station.certificate(&offers::caller(&s), label.as_deref())));
    let reply: Result<Value, String> = loop {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(reply) => break reply,
            Err(_) if link.alive() => (),
            Err(_) => return Err(String::new()),
        }
    };
    ask(ui, |a| {
        a.sync_station();
        a.refresh_devices();
    })?;
    Ok(to_json(&reply?))
}
/// Only what the person has seen: a request that changed meanwhile is not answered.
fn approve(ui: &Ui, request: &Json) -> Res<()> {
    let (seen, yes) = (request.items("requests").to_vec(), request.yes("yes"));
    let same = ask(ui, move |a| {
        let now = a.open_requests();
        let same = seen.iter().all(|r| now.contains(r));
        if same {
            // The window may be asking the same question.
            a.close_question();
            seen.iter().for_each(|r| a.answer_remote(r.str("name"), yes));
        }
        same
    })?;
    if same { Ok(()) } else { no("请求刚才变了，请重新运行。", "The request has changed. Run this again.") }
}

// ---- what is in use ----

fn idle(a: &App) -> bool {
    !a.working && !a.changing
}
fn connected(a: &App) -> bool {
    a.session.is_some() && !a.paused && !a.working && !a.my_ip.is_empty()
}
fn on(a: &App) -> bool {
    a.session.is_some() && !a.paused && !a.my_ip.is_empty()
}
fn row(a: &App, id: &str, ip: &str, ipv6: &str, name: &str, os: &str, online: bool, owner: &str, meta: &Json) -> Json {
    let me = ip == a.my_ip;
    let path = a.session.as_ref().filter(|_| !me && online).map(|s| s.path(ip));
    let safety = a.session.as_ref().and_then(|s| s.safety(ip));
    let exit = a.session.as_ref().and_then(|s| s.exit_path(ip));
    let tags: Vec<Json> = meta.items("labels").iter().filter(|v| v.text().is_some_and(|t| t.starts_with("tag:"))).cloned().collect();
    object([
        ("id", id.into()),
        ("ip", ip.into()),
        ("ipv6", ipv6.into()),
        ("name", name.into()),
        ("os", os.into()),
        ("version", meta.str("version").into()),
        ("online", online.into()),
        ("me", me.into()),
        ("owner", owner.into()),
        ("path", path.as_ref().map_or("", |p| p.label()).into()),
        ("direct", path.as_ref().is_some_and(|p| p.direct).into()),
        ("relayed", path.as_ref().is_some_and(|p| p.relayed()).into()),
        ("exit_direct", (exit == Some(true)).into()),
        ("key_changed", safety.as_ref().is_some_and(|v| v.0).into()),
        ("safety", safety.map_or(Json::Null, |v| v.1.into())),
        ("tags", tags.into()),
    ])
}
fn rows(a: &App) -> Vec<Json> {
    let own = a.devices.iter().map(|d| row(a, &d.id, &d.ip, &d.ipv6, &d.name, &d.os, d.online, "", &d.meta));
    own.chain(a.shared.iter().map(|d| row(a, &d.id, &d.ip, &d.ipv6, &d.name, d.meta.str("os"), d.online, &d.owner, &d.meta))).collect()
}
fn status(a: &mut App) -> Json {
    let settings = Json::Object(a.network_values().into_iter().map(|(k, v)| (k.into(), v)).collect());
    let network = a.network_state();
    let mut extra = a.station().map(|s| to_json(&s.status())).unwrap_or_default();
    if !extra.is_null() {
        extra.set("remote", a.open_requests());
    }
    let a = &*a;
    let state = match &a.session {
        _ if a.login_cancel.is_some() => "login",
        None if a.working => "connecting",
        None => "out",
        Some(_) if connected(a) => "on",
        Some(_) if a.working => "connecting",
        Some(_) if a.retrying() => "waiting",
        Some(_) => "down",
    };
    let exit = match a.exit {
        Exit::None | Exit::Adapter => "none",
        Exit::Share => "share",
        Exit::Peer(_) => "on",
        Exit::Pending => "pending",
        Exit::Recover => "wait",
        Exit::Paused => "paused",
        Exit::Revoked => "revoked",
        Exit::Changed => "changed",
    };
    let sharing = a.exit == Exit::Share || a.goal == Goal::Share || a.chosen.as_ref().is_some_and(|c| c.provider());
    let chosen = a.chosen.as_ref().filter(|c| !c.provider());
    let ip = if sharing { "share" } else { chosen.map_or("", |c| &c.ip) };
    let name = a.lookup(ip).map(|d| d.name.as_str()).or(chosen.map(|c| c.name.as_str())).unwrap_or_default();
    let session = a.session.as_ref();
    let share = match session.map_or(DirectShare::Off, |s| s.direct_share()) {
        DirectShare::Off => "off",
        DirectShare::Once => "once",
        DirectShare::Always => "always",
    };
    object([
        ("version", env!("CARGO_PKG_VERSION").into()),
        ("state", state.into()),
        ("user", session.map(|s| s.username()).unwrap_or_default().into()),
        ("ip", if on(a) { a.my_ip.as_str() } else { "" }.into()),
        ("adapter", a.tun.is_some().into()),
        ("adapter_always", a.always_adapter.into()),
        (
            "exit",
            object([
                ("state", exit.into()),
                ("ip", ip.into()),
                ("name", name.into()),
                ("family", i64::from(a.family).into()),
                ("blocked", (a.full && !matches!(a.exit, Exit::Peer(_))).into()),
            ]),
        ),
        ("share", share.into()),
        ("shields", a.store.shields().into()),
        ("update_check", a.store.update_check().into()),
        ("auto_update", a.store.auto_update().into()),
        ("settings", settings),
        ("network", network),
        ("extra", extra),
        ("udp", session.and_then(|s| s.udp()).map_or(Json::Null, Json::Bool)),
        ("devices", if on(a) { rows(a) } else { Vec::new() }.into()),
    ])
}
enum Found {
    Own(Device),
    Shared(SharedDevice),
}
/// By address or name.
fn find(a: &App, target: &str) -> Res<Found> {
    let target = target.to_lowercase();
    let fits = |v: [&str; 3]| v.iter().any(|v| v.to_lowercase() == target);
    let mut found: Vec<_> = a.devices.iter().filter(|d| fits([&d.ip, &d.ipv6, &d.name])).cloned().map(Found::Own).collect();
    found.extend(a.shared.iter().filter(|d| fits([&d.ip, &d.ipv6, &d.name])).cloned().map(Found::Shared));
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => Err(format!("{}{target}", l("没有找到设备：", "No such device: "))),
        _ => no("有多台同名设备，请改用 IP。", "Several devices have this name. Use the IP address."),
    }
}

// ---- the connection ----

/// The reason that the window shows, if there is one.
fn failure(ui: &Ui) -> Res<String> {
    let text = ask(ui, |a| a.bubble_text().to_owned())?;
    let known = !text.is_empty() && !text.ends_with('…');
    Ok(if known { text } else { l("暂时无法连接，请检查网络后重试。", "Unable to connect. Check your network and try again.").into() })
}
fn fresh_list(ui: &Ui) -> Res<()> {
    ask(ui, |a| a.refresh_devices())?;
    settle(ui, Duration::from_secs(20), |a| !a.loading).map(|_| ())
}
fn connect(ui: &Ui, link: &Link, login: bool) -> Res<()> {
    // The start of the program restores the last connection by itself.
    settle(ui, PATIENCE, |a| idle(a) || a.login_cancel.is_some())?;
    if ask(ui, |a| a.login_cancel.is_some())? {
        return no("hahascale 窗口中正在等待登录，请先完成或取消。", "The hahascale window is waiting for a sign-in. Finish or cancel it first.");
    }
    if login {
        let before = put_aside(ui)?;
        let done = sign_in(ui, link);
        if let (Err(_), Some(account)) = (&done, before) {
            resume_account(ui, &account)?;
        }
        done?;
    } else if ask(ui, |a| a.session.is_none())? {
        sign_in(ui, link)?;
    } else if ask(ui, |a| a.paused)? {
        ask(ui, |a| a.change_connection(false))?;
        settle(ui, PATIENCE, idle)?;
        if !ask(ui, |a| connected(a))? {
            return Err(failure(ui)?);
        }
    }
    fresh_list(ui)
}
fn sign_in(ui: &Ui, link: &Link) -> Res<()> {
    ask(ui, |a| a.browser_sign_in())?;
    let mut shown = false;
    loop {
        let (code, cancel, done) = ask(ui, |a| (a.hooks.code.clone(), a.login_cancel.clone(), idle(a)))?;
        if done {
            break;
        }
        if !shown && !code.is_empty() {
            shown = true;
            link.say(&object([("url", crate::link::device_page().into()), ("code", code.into())]));
        }
        if !link.alive() {
            cancel.iter().for_each(|c: &std::sync::Arc<Cancel>| c.cancel());
            settle(ui, PATIENCE, idle)?;
            return no("已取消。", "Canceled.");
        }
        std::thread::sleep(Duration::from_millis(400));
    }
    if ask(ui, |a| connected(a))? { Ok(()) } else { Err(failure(ui)?) }
}
fn down(ui: &Ui) -> Res<()> {
    settle(ui, PATIENCE, |a| idle(a) || a.login_cancel.is_some())?;
    if ask(ui, |a| a.session.is_some() && !a.paused && idle(a))? {
        ask(ui, |a| a.change_connection(false))?;
        settle(ui, PATIENCE, idle)?;
    }
    // A disconnected device no longer tries by itself.
    ask(ui, |a| a.reset_retry())
}

// ---- accounts ----

/// Keeps the current sign-in for later and leaves it. Its account.
fn put_aside(ui: &Ui) -> Res<Option<String>> {
    let kept = ask(ui, |a| {
        let Some(s) = a.session.clone() else { return Ok(None) };
        let login = s.account().and_then(|v| v.saved(s.wants_connection())).filter(|v| a.store.keep_login(v));
        let Some(login) = login else {
            return no("无法保存当前账号的登录状态，未切换。", "Could not keep the current sign-in. Nothing was changed.");
        };
        a.leave("", true);
        Ok(Some(login.account))
    })??;
    settle(ui, PATIENCE, idle)?;
    if kept.is_some() {
        ask(ui, |a| a.store.clear_login())?;
    }
    Ok(kept)
}
fn resume_account(ui: &Ui, account: &str) -> Res<()> {
    let account = account.to_owned();
    ask(ui, move |a| {
        let login = a.store.kept_logins().into_iter().find(|v| v.account == account);
        if let Some(login) = login.filter(|_| a.session.is_none()) {
            if a.store.save_login(&login) {
                a.store.drop_login(&account);
                a.restore();
            }
        }
    })?;
    settle(ui, PATIENCE, idle).map(|_| ())
}
fn accounts(ui: &Ui) -> Res<Json> {
    ask(ui, |a| {
        let now = a.session.as_ref().and_then(|s| s.account()).map(|v| (v.account(), v.username()));
        let entry = |id: &str, name: &str, current: bool| object([("id", id.into()), ("name", name.into()), ("current", current.into())]);
        let mut out: Vec<Json> = now.iter().map(|(id, name)| entry(id, name, true)).collect();
        let others = a.store.kept_logins().into_iter().filter(|v| now.as_ref().is_none_or(|n| n.0 != v.account));
        out.extend(others.map(|v| entry(&v.account, &v.username, false)));
        object([("accounts", out.into())])
    })
}
/// The account with this name or number. True for the current one.
fn account(ui: &Ui, target: &str) -> Res<(String, bool)> {
    let list = accounts(ui)?;
    let found = list.items("accounts").iter().find(|v| v.str("id") == target || v.str("name").to_lowercase() == target.to_lowercase());
    let Some(found) = found else {
        return Err(format!("{}{target}", l("没有登录过这个账号，请用 hahascale login 登录：", "Not signed in to this account, use hahascale login: ")));
    };
    Ok((found.str("id").into(), found.yes("current")))
}
fn switch(ui: &Ui, target: &str) -> Res<Json> {
    settle(ui, PATIENCE, idle)?;
    if !target.is_empty() {
        let (id, current) = account(ui, target)?;
        if !current {
            put_aside(ui)?;
            let chosen = id.clone();
            ask(ui, move |a| {
                if let Some(mut login) = a.store.kept_logins().into_iter().find(|v| v.account == chosen) {
                    login.connect = true;
                    a.store.keep_login(&login);
                }
            })?;
            resume_account(ui, &id)?;
            if !ask(ui, |a| on(a))? {
                return Err(failure(ui)?);
            }
        }
    }
    accounts(ui)
}
fn forget(ui: &Ui, target: &str) -> Res<Json> {
    settle(ui, PATIENCE, idle)?;
    let (id, current) = account(ui, target)?;
    if current {
        return no("这是当前账号，请用 hahascale logout 退出。", "This is the current account. Use hahascale logout.");
    }
    let login = ask(ui, move |a| {
        let login = a.store.kept_logins().into_iter().find(|v| v.account == id);
        a.store.drop_login(&id);
        login
    })?;
    // Signs out on the server too, if it answers.
    if let (Some(login), Ok(api)) = (login, crate::api::Api::new()) {
        api.restore(&login);
        api.logout();
    }
    accounts(ui)
}

// ---- settings ----

fn change(ui: &Ui, link: &Link, set: &Json) -> Res<()> {
    let text = |name: &str| set.get(name).text().map(str::to_owned);
    let flag = |name: &str| matches!(set.get(name), Json::Bool(_)).then(|| set.yes(name));
    settle(ui, PATIENCE, idle)?;
    let (ready, shields, sharing, own) = ask(ui, |a| {
        let sharing = a.exit == Exit::Share || a.goal == Goal::Share;
        (connected(a), a.store.shields(), sharing, a.lookup(&a.my_ip).cloned())
    })?;
    let offline = ["shields-up", "update-check", "auto-update"];
    let names: &[(String, Json)] = if let Json::Object(v) = set { v } else { &[] };
    if !ready && names.iter().any(|(n, _)| !offline.contains(&n.as_str())) {
        return no("尚未连接。先运行 hahascale up。", "Not connected. Run hahascale up first.");
    }
    // Everything is checked before the first change.
    let share = flag("advertise-exit-node");
    let mut exit = text("exit-node");
    if let Some(v) = exit.as_mut().filter(|v| !v.is_empty()) {
        let target = v.clone();
        *v = ask(ui, move |a| find(a, &target))?.map(|d| match d {
            Found::Own(d) => d.ip,
            Found::Shared(d) => d.ip,
        })?;
        if !crate::tun::exit_supported() {
            return Err(crate::route::exit_unavailable().into());
        }
        if flag("adapter") == Some(false) {
            return no("使用出口节点需要虚拟网卡。", "An exit node needs the virtual adapter.");
        }
    }
    let shielded = flag("shields-up").unwrap_or(shields);
    if shielded && share == Some(true) {
        return no("已设置拒绝连入，不能提供出口。先运行 hahascale set --shields-up=false。", "The shields are up. Run hahascale set --shields-up=false before you offer an exit.");
    }
    if flag("shields-up") == Some(true) && sharing && share != Some(false) && exit.is_none() {
        return no("本机正在提供出口，请先关闭再拒绝连入。", "This device is an exit node. Stop that before you raise the shields.");
    }
    let tag = ask(ui, |a| a.tag())?;
    let apply = |name: &str, value: Json| remote::apply(ui, &tag, name, &value).unwrap_or_else(|| ask(ui, |_| ()));

    if let Some(name) = text("hostname") {
        let (Some(me), Some(api)) = (own, ask(ui, |a| a.session.as_ref().and_then(|s| s.account()))?) else {
            return no("尚未连接。先运行 hahascale up。", "Not connected. Run hahascale up first.");
        };
        let labels: Vec<String> = me.meta.items("labels").iter().filter_map(|v| v.text().map(Into::into)).collect();
        api.edit_device(&me.id, name.trim(), me.meta.str("note"), &labels).map_err(|e| e.to_string())?;
    }
    for name in ["update-check", "auto-update"] {
        if let Some(v) = flag(name) {
            apply(name, v.into())?;
        }
    }
    for name in ["accept-dns", "accept-routes", "report-posture", "ssh"] {
        if let Some(v) = flag(name) {
            apply(name, v.into())?;
        }
    }
    if let Some(v) = text("advertise-routes") {
        let nets: Vec<Json> = v.split(',').map(str::trim).filter(|v| !v.is_empty()).map(Into::into).collect();
        apply("advertise-routes", nets.into())?;
    }
    if let Some(v) = text("advertise-connector") {
        let sites: Vec<Json> = v.split(',').map(str::trim).filter(|v| !v.is_empty()).map(Into::into).collect();
        apply("advertise-connector", sites.into())?;
        ask(ui, |a| a.remote.drop_list(&a.store, "advertise-connector"))?;
    }
    if let Some(v) = text("direct-sharing") {
        direct_sharing(ui, &v)?;
    }
    if let Some(v) = text("exit-node-protocol") {
        let family = match v.as_str() {
            "ipv4" => 4,
            "ipv6" => 6,
            _ => 0,
        };
        let used = ask(ui, move |a| {
            let changed = std::mem::replace(&mut a.family, family) != family;
            a.dirty = true;
            a.chosen.as_ref().filter(|c| changed && !c.provider()).map(|c| c.ip.clone())
        })?;
        // The exit in use starts again with it.
        exit = exit.or(used.filter(|_| share != Some(true)));
    }
    // Serving others ends before the shields go up, and the other way round.
    if share == Some(false) || exit.is_some() && sharing {
        apply("advertise-exit-node", false.into())?;
    }
    if let Some(v) = flag("shields-up") {
        apply("shields-up", v.into())?;
    }
    // An exit in use ends before the adapter goes.
    if exit.as_ref().is_some_and(String::is_empty) {
        apply("exit-node", "".into())?;
        exit = None;
    }
    let exit_needs = exit.as_ref().is_some_and(|v| !v.is_empty()) && !ask(ui, |a| a.adapter_ready())?;
    match flag("adapter") {
        Some(false) => {
            if ask(ui, |a| a.tun.is_some() || a.always_adapter)? {
                ask(ui, |a| a.adapter_off())?;
                settle(ui, PATIENCE, idle)?;
            }
        }
        Some(true) => adapter_on(ui, link)?,
        None if exit_needs => adapter_on(ui, link)?,
        None => (),
    }
    if share == Some(true) {
        apply("advertise-exit-node", true.into())?;
    } else if let Some(ip) = exit {
        apply("exit-node", ip.into())?;
    }
    if ready { fresh_list(ui) } else { Ok(()) }
}
fn adapter_on(ui: &Ui, link: &Link) -> Res<()> {
    if ask(ui, |a| a.tun.is_some())? {
        if !ask(ui, |a| a.always_adapter)? {
            allow(link);
            ask(ui, |a| a.toggle_always_adapter())?;
            settle(ui, PATIENCE, idle)?;
        }
        return Ok(());
    }
    allow(link);
    ask(ui, |a| a.adapter_on(true))?;
    settle(ui, PATIENCE, idle)?;
    if ask(ui, |a| a.tun.is_some())? {
        return Ok(());
    }
    let why = ask(ui, |a| a.bubble_text().to_owned())?;
    Err(if why.is_empty() { l("无法启用虚拟网卡。", "Could not turn on the virtual adapter.").into() } else { why })
}
fn allow(link: &Link) {
    if !adapter::elevated() && !grant::exists() {
        link.note(l("请在 Windows 弹出的窗口中允许启用虚拟网卡。", "Allow the virtual adapter in the window that Windows opens."));
    }
}
fn direct_sharing(ui: &Ui, mode: &str) -> Res<()> {
    let mode = match mode {
        "always" => DirectShare::Always,
        "once" => DirectShare::Once,
        _ => DirectShare::Off,
    };
    let Some(s) = ask(ui, |a| a.session.clone())? else {
        return no("尚未连接。先运行 hahascale up。", "Not connected. Run hahascale up first.");
    };
    if s.direct_share() == mode && !s.revocation_failed() {
        return Ok(());
    }
    s.apply_share(s.prepare_share(mode)).map_err(|e| e.to_string())?;
    let end = Instant::now() + Duration::from_secs(20);
    while s.changing_consent() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(100));
    }
    ask(ui, |a| a.dirty = true)?;
    if s.direct_share() == mode { Ok(()) } else { no("未能更改直连设置，请重试。", "Could not change direct sharing. Try again.") }
}

// ---- exits and tests ----

fn exits(ui: &Ui) -> Res<Json> {
    if !ask(ui, |a| connected(a))? {
        return no("尚未连接。", "Not connected.");
    }
    fresh_list(ui)?;
    let count = ask(ui, |a| {
        a.hooks.offers = Some(Vec::new());
        a.discover_all()
    })?;
    std::thread::sleep(Duration::from_millis(3500 + 12 * count as u64));
    ask(ui, |a| {
        let offers = a.hooks.offers.take().unwrap_or_default();
        let found: Vec<Json> = rows(a).into_iter().filter(|d| peer(d.str("ip")).is_some_and(|p| offers.contains(&p))).collect();
        object([("exits", found.into())])
    })
}
fn ping(ui: &Ui, link: &Link, request: &Json) -> Res<Json> {
    static NEXT: AtomicU64 = AtomicU64::new(PINGS);
    let id = NEXT.fetch_add(1, Relaxed);
    let (target, until) = (request.str("target").to_owned(), request.yes("until_direct"));
    let Some(count) = request.get("count").int().and_then(|n| u32::try_from(n).ok()) else {
        return no("次数无效。", "Invalid count.");
    };
    let (tx, rx) = mpsc::channel();
    let ip = ask(ui, move |a| {
        if !connected(a) {
            return no("尚未连接。", "Not connected.");
        }
        let (ip, shared) = match find(a, &target)? {
            Found::Own(d) if d.ip == a.my_ip => return no("这是本机。", "This is this device."),
            Found::Own(d) if !a.may_ping(&d.ip) => return no("设备离线或已暂停，现在不能测试。", "The device is offline or paused."),
            Found::Own(d) => (d.ip, false),
            Found::Shared(d) if a.shared_probe(&d).is_none() => return Err(a.shared_ping_hint(&d).into()),
            Found::Shared(d) => (d.ip, true),
        };
        if a.ping.running || a.hooks.ping.is_some() {
            return no("另一个 Ping 正在运行。", "Another ping is running.");
        }
        let Some(peer) = peer(&ip) else { return no("次数无效。", "Invalid address.") };
        if !(shared || a.send_peers()) || !a.send(Command::Ping { peer, count, id, shared }) {
            return no("网络繁忙，请稍后重试。", "The network is busy. Try again.");
        }
        a.hooks.ping = Some(tx);
        Ok(ip)
    })??;
    let stop = || {
        ask(ui, |a| {
            a.hooks.ping = None;
            a.send(Command::StopPing);
        })
    };
    let (mut last, mut quiet) = (Json::Null, 0);
    loop {
        let p = match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(p) => p,
            // The window or a lost connection may have ended it.
            Err(_) if quiet >= 10 || !link.alive() => break,
            Err(_) => {
                quiet += 1;
                continue;
            }
        };
        quiet = 0;
        let (to, by) = (ip.clone(), p.direct);
        let (direct, relayed, label, changed) = ask(ui, move |a| {
            let path = a.path(&to);
            (by.unwrap_or(path.direct), path.relayed(), path.label(), path.changed())
        })?;
        last = object([
            ("ip", ip.as_str().into()),
            ("sent", (p.count as i64).into()),
            ("received", (p.received as i64).into()),
            ("average", (p.average as i64).into()),
            ("last", p.last.map_or(Json::Null, |v| (v as i64).into())),
            ("direct", direct.into()),
            ("path", label.into()),
            ("relayed", relayed.into()),
            ("key_changed", changed.into()),
        ]);
        if p.end || until && direct && p.last.is_some() || !link.say(&object([("ping", last.clone())])) {
            break;
        }
    }
    stop()?;
    Ok(object([("ping", last)]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{session::tests::fixture, store::Store, sys::{lock, scratch}};

    /// Only one command changes the program at a time.
    static TURN: Mutex<()> = Mutex::new(());
    /// One request as the command line sends it, while this thread is the program.
    fn talk(a: &mut App, request: &str) -> Vec<Json> {
        let (server, client) = crate::pipe::tests::pair();
        let ui = a.ui.clone();
        let serve = std::thread::spawn(move || super::serve(&ui, &server));
        let text = format!("{request}\n");
        let reader = std::thread::spawn(move || {
            client.write(text.as_bytes(), 1000).unwrap();
            let (mut data, mut part) = (Vec::new(), [0; 4096]);
            loop {
                let n = client.read(&mut part, 20_000).unwrap();
                data.extend(&part[..n]);
                let lines: Vec<_> = String::from_utf8_lossy(&data).lines().filter_map(Json::parse).collect();
                if lines.last().is_some_and(|v| v.has("done") || v.has("error")) {
                    return lines;
                }
            }
        });
        while !serve.is_finished() {
            for job in a.ui.take() {
                job(a);
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        reader.join().unwrap()
    }
    fn program(name: &str) -> (App, crate::session::tests::Fixture) {
        crate::lang::choose(None, crate::lang::Choice::Chinese);
        let f = fixture(Store(Some(scratch(name))), 200);
        f.sign_in();
        let own = "c".repeat(24);
        let list = format!(
            r#"{{"devices":[{{"id":"{own}","ip":"10.203.0.7","name":"pc","owner":"alice","tunnel":true,"note":"n","labels":["tag:a"]}},
            {{"id":"{}","ip":"10.203.0.9","name":"NAS","owner":"alice","tunnel":true,"online":true}}]}}"#,
            "d".repeat(24)
        );
        lock(&f.answers).insert("devices", list);
        let mut a = App::new(f.store.clone()).unwrap();
        a.session = Some(f.session.clone());
        (a.my_ip, a.exit) = ("10.203.0.7".into(), Exit::None);
        a.load_devices();
        for _ in 0..200 {
            a.ui.take().into_iter().for_each(|job| job(&mut a));
            std::thread::sleep(Duration::from_millis(5));
        }
        (a, f)
    }
    #[test]
    fn a_command_reads_and_changes_the_program() {
        let _turn = lock(&TURN);
        let (mut a, f) = program("console");
        let v = talk(&mut a, r#"{"do":"status"}"#).remove(0);
        assert_eq!((v.str("state"), v.str("ip"), v.items("devices").len()), ("on", "10.203.0.7", 2));
        assert!(v.items("devices")[0].yes("me") && v.items("devices")[0].items("tags").len() == 1 && v.get("exit").str("state") == "none");
        let v = talk(&mut a, r#"{"do":"set","set":{"shields-up":true,"update-check":false,"hostname":"office"}}"#);
        assert!(v.last().unwrap().yes("shields") && !v.last().unwrap().yes("update_check") && a.store.shields(), "{v:?}");
        let said = lock(&f.said).iter().find(|v| v.0.ends_with("/edit")).map(|v| Json::parse(&v.1).unwrap()).unwrap();
        assert_eq!((said.str("alias"), said.str("note"), said.items("labels").len()), ("office", "n", 1));
        // Refused as a whole: the name stays.
        lock(&f.said).clear();
        let v = talk(&mut a, r#"{"do":"set","set":{"hostname":"x","advertise-exit-node":true}}"#);
        assert!(v[0].str("error").contains("--shields-up=false") && !lock(&f.said).iter().any(|v| v.0.ends_with("/edit")), "{v:?}");
        assert!(talk(&mut a, r#"{"do":"set","set":{"exit-node":"nobody"}}"#)[0].str("error").contains("nobody"));
        assert!(talk(&mut a, r#"{"do":"ping","target":"pc","count":1}"#)[0].has("error"));
        assert!(talk(&mut a, r#"{"do":"else"}"#)[0].has("error"));
        std::fs::remove_dir_all(f.store.0.clone().unwrap()).unwrap();
    }
    /// For trying the real command by hand. Takes the pipe of this user for a while.
    #[test]
    #[ignore]
    fn a_program_for_the_real_command() {
        let _turn = lock(&TURN);
        let (mut a, f) = program("real-command");
        listen(&a.ui);
        let end = Instant::now() + Duration::from_secs(60);
        while Instant::now() < end {
            a.ui.take().into_iter().for_each(|job| job(&mut a));
            std::thread::sleep(Duration::from_millis(2));
        }
        std::fs::remove_dir_all(f.store.0.clone().unwrap()).unwrap();
    }
    #[test]
    fn accounts_are_kept_apart() {
        let _turn = lock(&TURN);
        let (mut a, f) = program("accounts");
        let v = talk(&mut a, r#"{"do":"switch"}"#).remove(0);
        assert!(v.items("accounts").len() == 1 && v.items("accounts")[0].yes("current"));
        let v = talk(&mut a, r#"{"do":"switch","target":"bob"}"#); assert!(v[0].str("error").contains("bob"), "{v:?}");
        let mut other = f.session.account().unwrap().saved(false).unwrap();
        (other.account, other.username) = ("b".repeat(24), "bob".into());
        assert!(a.store.keep_login(&other));
        let v = talk(&mut a, r#"{"do":"switch"}"#).remove(0);
        assert_eq!(v.items("accounts").iter().map(|v| v.str("name")).collect::<Vec<_>>().last(), Some(&"bob"));
        assert!(a.store.kept_logins()[0].account == other.account);
        a.store.drop_login(&other.account);
        assert!(a.store.kept_logins().is_empty());
        std::fs::remove_dir_all(f.store.0.clone().unwrap()).unwrap();
    }
    #[test]
    fn a_dead_program_answers_nothing_and_long_requests_are_refused() {
        let (server, client) = crate::pipe::tests::pair();
        let more = std::thread::spawn(move || client.write(&vec![b'x'; LONGEST + 2000], 1000));
        assert!(line(&server).is_err());
        drop(server);
        let _ = more.join().unwrap();
        let ui = Ui::new();
        ui.end();
        assert!(ask(&ui, |_| ()).is_err());
    }
    #[test]
    fn both_programs_use_the_same_names() {
        let cli = include_str!("cli.rs");
        assert!(cli.contains("\"update-source.txt\"") && include_str!("store.rs").contains("\"update-source.txt\""));
        assert!([crate::store::CONNECT, "P2PLink"].iter().all(|v| cli.contains(&format!("\"{v}\""))) && cli.contains("hahascale-cli-{user}"));
    }
}
