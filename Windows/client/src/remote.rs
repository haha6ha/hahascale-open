//! Settings that were asked for in the user center, and changes from the
//! command line. This device decides: some need a confirmation here first,
//! and the server only learns what is in use.
use crate::{
    adapter,
    app::*,
    engine::{Choice, Command},
    exit::{address, is_id, Selection},
    json::{object, Json},
    lang::l,
    link::{flow, Tag},
    offers::{to_json, to_value, LISTS},
    store::Store,
    tun,
    win::Ui,
};
use hahascale_runtime::subnet::Net;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

/// These open this device to others. The first time is confirmed here.
const OPENING: [&str; 4] = ["advertise-connector", "advertise-exit-node", "advertise-routes", "ssh"];
/// After an answer that says nothing, for example from a server without this feature.
const PAUSE: Duration = Duration::from_secs(300);
/// Until a change of the exit has taken effect.
const SETTLE: Duration = Duration::from_secs(12);

fn on(value: &Json) -> bool {
    match value {
        Json::Bool(v) => *v,
        Json::Text(v) => !v.is_empty(),
        Json::List(v) => !v.is_empty(),
        _ => false,
    }
}
fn fields(value: &Json) -> &[(String, Json)] {
    if let Json::Object(v) = value { v } else { &[] }
}

#[derive(Default)]
pub struct Remote {
    /// The account whose answers these are.
    account: String,
    revision: String,
    /// The last report that the server has.
    said: Option<Json>,
    wait: Option<Instant>,
    agreed: BTreeSet<String>,
    /// Why a request is not in use: waiting, declined or failed.
    problems: BTreeMap<String, String>,
    /// Requests that wait for an answer on this device.
    open: BTreeMap<String, Json>,
    busy: bool,
}
impl Remote {
    fn attach(&mut self, store: &Store, account: &str) {
        if self.account == account {
            return;
        }
        let saved = store.remote(account);
        *self = Remote {
            account: account.into(),
            agreed: saved.items("agreed").iter().filter_map(|v| v.text().map(Into::into)).collect(),
            problems: fields(saved.get("problems")).iter().filter_map(|(k, v)| Some((k.clone(), v.text()?.into()))).collect(),
            open: fields(saved.get("open")).iter().cloned().collect(),
            ..Default::default()
        };
    }
    fn save(&self, store: &Store) {
        store.save_remote(&self.account, &object([
            ("agreed", self.agreed.iter().map(|v| v.as_str().into()).collect::<Vec<Json>>().into()),
            ("problems", self.problems()),
            ("open", Json::Object(self.open.clone().into_iter().collect())),
        ]));
    }
    fn problems(&self) -> Json {
        Json::Object(self.problems.iter().map(|(k, v)| (k.clone(), v.as_str().into())).collect())
    }
    /// A new connection may reach another server.
    pub fn fresh(&mut self) {
        (self.revision, self.said, self.wait) = (String::new(), None, None);
    }
    /// The next report, if the server has something to say or does not know
    /// this yet. `asked` is the revision in the own row of the list, or empty.
    fn report(&mut self, store: &Store, device: &str, asked: &str, used: &Json) -> Option<Json> {
        let before = (self.agreed.len(), self.problems.len());
        for name in OPENING.iter().filter(|n| on(used.get(n))) {
            self.agreed.insert((*name).into());
        }
        // Done here in the meantime.
        let several = |name: &str| LISTS.contains(&name) || matches!(name, "advertise-connector" | "cert");
        self.problems.retain(|name, _| several(name) || !on(used.get(name)));
        self.open.retain(|name, _| self.problems.contains_key(name));
        if before != (self.agreed.len(), self.problems.len()) {
            self.save(store);
        }
        let body = object([
            ("deviceId", device.into()),
            ("revision", self.revision.as_str().into()),
            ("used", used.clone()),
            ("problems", self.problems()),
        ]);
        let news = !asked.is_empty() && asked != self.revision;
        let quiet = self.wait.is_some_and(|at| at > Instant::now());
        (!quiet && (news || self.said.as_ref() != Some(&body))).then_some(body)
    }
    fn failed(&mut self) {
        self.wait = Some(Instant::now() + PAUSE);
    }
    /// What the server wants now. Each one needs `done`, and then another report.
    fn answered(&mut self, body: Json, reply: &Json) -> Vec<(String, Json)> {
        let revision = reply.get("revision").text().filter(|r| r.is_empty() || is_id(r));
        let (Some(revision), Json::Object(set)) = (revision, reply.get("set")) else {
            self.failed();
            return Vec::new();
        };
        (self.said, self.revision) = (Some(body), revision.into());
        set.clone()
    }
    /// A change here makes an older request for the same list pointless.
    pub fn drop_list(&mut self, store: &Store, name: &str) {
        let open = self.open.contains_key(name);
        if open || self.problems.contains_key(name) {
            self.done(store, name, open.then_some("declined"));
        }
    }
    fn needs_consent(&self, name: &str, value: &Json) -> bool {
        OPENING.contains(&name) && on(value) && !self.agreed.contains(name)
    }
    fn done(&mut self, store: &Store, name: &str, problem: Option<&str>) {
        match problem {
            Some(p) => self.problems.insert(name.into(), p.into()),
            None => self.problems.remove(name),
        };
        self.open.retain(|n, _| n != name);
        self.save(store);
    }
    fn hold(&mut self, store: &Store, name: &str, value: Json) {
        self.problems.insert(name.into(), "waiting".into());
        self.open.insert(name.into(), value);
        self.save(store);
    }
}

impl App {
    fn in_use(&mut self) -> Json {
        let more = self.network_values();
        let exit = self.chosen.as_ref().filter(|c| !c.provider()).map_or("", |c| c.ip.as_str());
        let mut used = object([
            ("shields-up", self.store.shields().into()),
            ("exit-node", exit.into()),
            ("advertise-exit-node", self.sharing_exit().into()),
            ("update-check", self.store.update_check().into()),
            ("auto-update", self.store.auto_update().into()),
        ]);
        for (name, value) in more {
            used.set(name, value);
        }
        for (name, value) in self.station().map(|s| s.used()).into_iter().flatten() {
            used.set(name, to_json(&value));
        }
        used
    }
    fn sharing_exit(&self) -> bool {
        self.providing() || self.goal == Goal::Share && self.exit == Exit::Pending
    }
    /// Reports what is in use, and applies what the user center asks for.
    pub fn sync_remote(&mut self) {
        let me = self.devices.iter().find(|d| d.ip == self.my_ip).map(|d| (d.id.clone(), d.meta.str("settings").to_owned()));
        let (Some(s), Some((id, asked))) = (self.session.clone(), me) else { return };
        let Some(binding) = s.binding().filter(|_| !self.remote.busy && !self.paused && !self.working && !self.closing) else { return };
        self.remote.attach(&self.store, binding.split('/').next().unwrap_or_default());
        self.remote.busy = true;
        let tag = self.tag();
        flow(&self.ui, move |ui| {
            // The second report confirms what the first answer asked for.
            let round = || {
                let (t, id, asked) = (tag.clone(), id.clone(), asked.clone());
                let body = ui.call(move |a| {
                    let used = a.in_use();
                    if a.still(&t) { a.remote.report(&a.store, &id, &asked, &used) } else { None }
                })??;
                let reply = s.report_settings(&body);
                let set = ui.call(move |a| match reply {
                    Ok(reply) => a.remote.answered(body, &reply),
                    Err(_) => {
                        a.remote.failed();
                        Vec::new()
                    }
                })?;
                for (name, value) in &set {
                    obey(ui, &tag, name, value)?;
                }
                (!set.is_empty()).then_some(())
            };
            let _ = (0..3).try_for_each(|_| round());
            ui.call(|a| {
                a.remote.busy = false;
                a.ask_remote();
                a.ask_unsigned();
            })
        });
    }
    /// One question at a time, and never over another one.
    fn ask_remote(&mut self) {
        let next = self.remote.open.iter().next().map(|(k, v)| (k.clone(), v.clone()));
        let Some((name, value)) = next.filter(|_| !self.asking() && !self.closing && !self.paused) else { return };
        let question = if name == "exit-node" {
            let ip = value.text().unwrap_or_default();
            let who = self.lookup(ip).map_or(ip.to_owned(), |d| format!("{} ({ip})", d.name));
            if crate::lang::english() {
                format!("The user center asks this PC to use {who} as its exit node. This turns on the virtual adapter and keeps it on. Continue?")
            } else {
                format!("用户中心请求让本机使用出口 {who}。需要启用虚拟网卡并保持开启，是否继续？")
            }
        } else if name == "advertise-routes" {
            let nets: Vec<_> = value.list().unwrap_or_default().iter().filter_map(Json::text).collect();
            let nets = nets.join(", ");
            if crate::lang::english() {
                format!("The user center asks this PC to share its local network {nets}. Your other devices could then reach printers, routers and computers there through this PC. Allow it?")
            } else {
                format!("用户中心请求共享本机所在的局域网 {nets}。你的其他设备将能通过这台电脑访问其中的打印机、路由器和电脑。是否允许？")
            }
        } else if name == "ssh" {
            l(
                "用户中心请求让同账号的设备通过 SSH 登录这台电脑。它们无需密码，就能以当前 Windows 用户的身份运行命令、读取和修改文件。是否允许？",
                "The user center asks to let the devices of your account sign in to this PC over SSH. Without a password, they could run commands and read or change files as the current Windows user. Allow it?",
            )
            .to_owned()
        } else if let Some(added) = self.station().and_then(|s| s.added(&name, &to_value(&value))) {
            hahascale_serve::station::question(&name, &added)
        } else {
            l(
                "用户中心请求让本机提供出口。同账号设备和获得授权的其他账号将使用这台电脑的公网地址，会消耗本机流量，并对外显示本机的公网 IP。是否允许？",
                "The user center asks this PC to run as an exit node. Your devices and other authorized accounts would use this PC’s public IP. This uses your data and exposes your public IP to sites. Allow it?",
            )
            .to_owned()
        };
        let (yes, no) = (name.clone(), name);
        self.ask_either(question, move |a| a.answer_remote(&yes, true), move |a| a.answer_remote(&no, false));
    }
    /// The answer of the person here, in the window or on the command line.
    pub fn answer_remote(&mut self, name: &str, yes: bool) {
        let Some(value) = self.remote.open.get(name).cloned() else { return };
        if !yes {
            self.remote.done(&self.store, name, Some("declined"));
            return self.refresh_devices();
        }
        self.remote.open.remove(name);
        self.remote.agreed.insert(name.into());
        let (tag, name) = (self.tag(), name.to_owned());
        flow(&self.ui, move |ui| {
            if name == "exit-node" {
                ui.call(|a| {
                    if a.tun.is_none() && !a.changing {
                        a.adapter_on(true);
                    }
                })?;
            }
            let failed = apply(ui, &tag, &name, &value)?.is_err();
            ui.call(move |a| {
                a.remote.done(&a.store, &name, failed.then_some("failed"));
                a.refresh_devices();
            })
        });
    }
    /// What waits for an answer: name, value, and the entries that would be new.
    pub fn open_requests(&self) -> Vec<Json> {
        let adds = |name: &str, value: &Json| self.station().and_then(|s| s.added(name, &to_value(value))).unwrap_or_default();
        let row = |(name, value): (&String, &Json)| {
            let adds: Vec<Json> = adds(name, value).into_iter().map(Json::from).collect();
            object([("name", name.as_str().into()), ("value", value.clone()), ("adds", adds.into())])
        };
        self.remote.open.iter().map(row).collect()
    }
    pub fn adapter_ready(&self) -> bool {
        self.tun.is_some() || self.parked.is_some() || adapter::elevated()
    }
}

/// None once the program ends.
fn obey(ui: &Ui, tag: &Tag, name: &str, value: &Json) -> Option<()> {
    let (n, v) = (name.to_owned(), value.clone());
    let go = ui.call(move |a| {
        let used = a.in_use();
        // Only what a list adds is asked, but each time.
        let list = LISTS.contains(&n.as_str());
        let adds = list && a.station().and_then(|s| s.added(&n, &to_value(&v))).is_some_and(|v| !v.is_empty());
        if used.get(&n) == &v {
            a.remote.done(&a.store, &n, None);
        } else if used.get(&n).is_null() {
            a.remote.done(&a.store, &n, Some("failed"));
        } else if adds || a.remote.needs_consent(&n, &v) || n == "exit-node" && on(&v) && !a.adapter_ready() && tun::exit_supported() {
            a.remote.hold(&a.store, &n, v);
        } else {
            return true;
        }
        false
    })?;
    if go {
        let (n, failed) = (name.to_owned(), apply(ui, tag, name, value)?.is_err());
        ui.call(move |a| a.remote.done(&a.store, &n, failed.then_some("failed")))?;
    }
    Some(())
}

fn unsaved() -> String {
    l("无法保存设置。", "Could not save the setting.").into()
}
/// Changes one setting and waits until it has taken effect. An exit that is
/// away stays chosen. None once the program ends.
pub fn apply(ui: &Ui, tag: &Tag, name: &str, value: &Json) -> Option<Result<(), String>> {
    let yes = on(value);
    match name {
        "shields-up" => ui.call(move |a| {
            if !a.store.save_shields(yes) {
                return Err(unsaved());
            }
            // Without a connection the next one starts with it.
            if a.my_ip.is_empty() || a.paused || a.send(Command::Shields(yes)) { Ok(()) } else { Err(unsaved()) }
        }),
        "update-check" => ui.call(move |a| if a.keep_update_check(yes) { Ok(()) } else { Err(unsaved()) }),
        "auto-update" => ui.call(move |a| if a.store.save_auto_update(yes) { Ok(()) } else { Err(unsaved()) }),
        "accept-dns" | "accept-routes" | "report-posture" | "ssh" | "advertise-routes" => {
            let value = if name == "advertise-routes" {
                let nets: Option<Vec<Json>> = value.list().unwrap_or_default().iter().map(|v| Some(Net::parse(v.text()?)?.to_string().into())).collect();
                let Some(nets) = nets.filter(|n| n.len() <= 16) else {
                    return Some(Err(l("请填写私有局域网的网络地址和前缀长度，避开组网地址。", "Enter private networks such as 192.168.1.0/24, apart from the mesh.").into()));
                };
                nets.into()
            } else {
                Json::Bool(yes)
            };
            let name = name.to_owned();
            ui.call(move |a| {
                if !a.save_network(&name, value) {
                    return Err(unsaved());
                }
                a.sync_network();
                a.sync_station();
                Ok(())
            })
        }
        "advertise-connector" | "drive" | "serve" | "cert" => {
            let Some(s) = ui.call(|a| a.session.clone())? else { return Some(Err(unsaved())) };
            let Some(station) = s.station() else { return Some(Err(unsaved())) };
            let done = if name == "cert" {
                station.claim(&crate::offers::caller(&s), value.text().unwrap_or_default()).map(drop)
            } else {
                station.apply(name, &to_value(value))
            };
            ui.call(move |a| {
                a.sync_station();
                a.sync_network();
                done
            })
        }
        "advertise-exit-node" => {
            if !yes && !ui.call(|a| a.sharing_exit())? {
                return Some(Ok(()));
            }
            use_exit(ui, tag, if yes { "share" } else { "" })
        }
        "exit-node" => {
            let ip = value.text().unwrap_or_default();
            if ip.is_empty() && !ui.call(|a| a.chosen.as_ref().is_some_and(|c| !c.provider()) || a.full)? {
                return Some(Ok(()));
            }
            use_exit(ui, tag, ip)
        }
        _ => Some(Err(l("此设备不支持这项设置。", "This device does not support this setting.").into())),
    }
}
fn settle(ui: &Ui, done: impl Fn(&App) -> bool + Copy + Send + 'static) -> Option<bool> {
    let end = Instant::now() + SETTLE;
    loop {
        if ui.call(move |a| done(a))? {
            return Some(true);
        }
        if Instant::now() > end {
            return Some(false);
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}
fn use_exit(ui: &Ui, tag: &Tag, to: &str) -> Option<Result<(), String>> {
    let failed = || Some(Err(l("无法切换出口，请稍后重试。", "Could not change the exit. Try again.").to_owned()));
    if !settle(ui, |a| !a.changing && !a.working && a.exit != Exit::Pending)? {
        return failed();
    }
    // The routes of one exit end before this device can serve others.
    if !address(to) {
        let t = tag.clone();
        let sent = ui.call(move |a| a.still(&t) && a.set_exit(Goal::None, None, false))?;
        if !sent || !settle(ui, |a| !a.changing && a.exit == Exit::None && !a.full)? {
            return failed();
        }
        if to.is_empty() {
            return Some(Ok(()));
        }
        let t = tag.clone();
        let sent = ui.call(move |a| {
            let expected = a.capture("share");
            a.still(&t) && expected.is_some() && a.set_exit(Goal::Share, expected, true)
        })?;
        return if sent && settle(ui, |a| a.exit == Exit::Share)? { Some(Ok(())) } else { failed() };
    }
    if !tun::exit_supported() {
        return Some(Err(crate::route::exit_unavailable().into()));
    }
    let (t, ip) = (tag.clone(), to.to_owned());
    ui.call(move |a| {
        let Some(expected) = a.capture(&ip).filter(|_| a.still(&t)) else {
            return Err(l("没有找到这个出口，或它没有对本机授权。", "This exit was not found, or this device may not use it.").into());
        };
        if a.keep_exit(expected) { Ok(()) } else { Err(unsaved()) }
    })
}
impl App {
    /// Chooses an exit that may be away. It is used as soon as it answers.
    fn keep_exit(&mut self, mut to: Selection) -> bool {
        if !self.send(Command::Exit(Choice::None, 0)) {
            return false;
        }
        to.family = self.family;
        self.chosen = Some(to);
        self.always_exit = true;
        self.save_always_exit();
        self.wait_for_exit();
        self.find_previous_exit(true);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::scratch;

    fn used(share: bool) -> Json {
        object([("shields-up", false.into()), ("exit-node", "".into()), ("advertise-exit-node", share.into())])
    }
    #[test]
    fn reports_news_once_and_keeps_open_questions() {
        let store = Store(Some(scratch("remote")));
        let account = "b".repeat(24);
        let a = "a".repeat(24);
        let mut r = Remote::default();
        r.attach(&store, &account);
        let body = r.report(&store, "id", "", &used(false)).unwrap();
        assert!(body.str("revision").is_empty() && fields(body.get("problems")).is_empty());
        assert!(r.answered(body, &Json::parse(r#"{"ok":true,"revision":"","set":{}}"#).unwrap()).is_empty());
        assert!(r.report(&store, "id", "", &used(false)).is_none());
        let body = r.report(&store, "id", &a, &used(false)).unwrap();
        let reply = object([("revision", a.as_str().into()), ("set", object([("advertise-exit-node", true.into())]))]);
        let set = r.answered(body, &reply);
        assert_eq!(set, [("advertise-exit-node".to_string(), Json::Bool(true))]);
        assert!(r.needs_consent(&set[0].0, &set[0].1) && !r.needs_consent("shields-up", &true.into()));
        r.hold(&store, "advertise-exit-node", true.into());
        let body = r.report(&store, "id", &a, &used(false)).unwrap();
        assert_eq!(body.get("problems").str("advertise-exit-node"), "waiting");
        // A restart keeps the question.
        let mut r = Remote::default();
        r.attach(&store, &account);
        assert_eq!(r.open.get("advertise-exit-node"), Some(&Json::Bool(true)));
        r.done(&store, "advertise-exit-node", Some("declined"));
        assert!(r.open.is_empty() && r.report(&store, "id", "", &used(false)).unwrap().get("problems").str("advertise-exit-node") == "declined");
        // Turned on here: that is the consent, and nothing is open any more.
        let body = r.report(&store, "id", "", &used(true)).unwrap();
        assert!(fields(body.get("problems")).is_empty());
        let mut r = Remote::default();
        r.attach(&store, &account);
        assert!(!r.needs_consent("advertise-exit-node", &true.into()));
        // Another account asks again.
        r.attach(&store, &"c".repeat(24));
        assert!(r.needs_consent("advertise-exit-node", &true.into()));
        std::fs::remove_dir_all(store.0.unwrap()).unwrap();
    }
    #[test]
    fn a_server_without_this_is_left_alone() {
        let store = Store(None);
        let mut r = Remote::default();
        let body = r.report(&store, "id", "", &used(false)).unwrap();
        assert!(r.answered(body, &Json::parse(r#"{"ok":true}"#).unwrap()).is_empty());
        assert!(r.report(&store, "id", "", &used(true)).is_none());
        r.fresh();
        assert!(r.report(&store, "id", "", &used(true)).is_some());
    }
    #[test]
    fn a_request_is_applied_or_asks_here_first() {
        use crate::{sys::lock, engine, session::tests::fixture};
        let f = fixture(Store(Some(scratch("remote-flow"))), 200);
        f.sign_in();
        let own = "c".repeat(24);
        // The tests share one language.
        crate::lang::choose(f.store.folder(), crate::lang::Choice::Chinese);
        let mut a = App::new(f.store.clone()).unwrap();
        a.session = Some(f.session.clone());
        (a.my_ip, a.exit) = ("10.203.0.7".into(), Exit::None);
        // Runs until every thread is done.
        let settle = |a: &mut App| {
            for _ in 0..80 {
                for job in a.ui.take() {
                    job(a);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(!a.remote.busy);
        };
        let ask = |a: &mut App, revision: &str, set: &str| {
            lock(&f.said).clear();
            let row = format!(r#"{{"devices":[{{"id":"{own}","ip":"10.203.0.7","name":"pc","owner":"alice","tunnel":true,"settings":"{revision}"}}]}}"#);
            lock(&f.answers).extend([("devices", row), ("tunnel/settings", format!(r#"{{"ok":true,"revision":"{revision}","set":{set}}}"#))]);
            a.load_devices();
            settle(a);
            // A real one asks once.
            lock(&f.answers).insert("tunnel/settings", format!(r#"{{"ok":true,"revision":"{revision}","set":{{}}}}"#));
            let said = lock(&f.said);
            let last = said.iter().rev().find(|v| v.0 == "tunnel/settings").map(|v| Json::parse(&v.1).unwrap());
            last
        };
        // The fake controller repeats its request, which is then already in use.
        let last = ask(&mut a, &"1".repeat(24), r#"{"shields-up":true,"update-check":false}"#).unwrap();
        assert!(last.get("used").yes("shields-up") && !last.get("used").yes("update-check") && a.store.shields());
        assert_eq!((last.str("revision"), last.get("problems").to_string().as_str()), ("1".repeat(24).as_str(), "{}"));
        assert!(ask(&mut a, "", "{}").is_none(), "nothing new");
        // Serving as an exit asks once on this device.
        let last = ask(&mut a, &"2".repeat(24), r#"{"advertise-exit-node":true}"#).unwrap();
        assert!(last.get("problems").str("advertise-exit-node") == "waiting" && a.asking() && a.exit == Exit::None);
        a.unask(false);
        settle(&mut a);
        assert!(!a.asking() && a.remote.problems["advertise-exit-node"] == "declined");
        ask(&mut a, &"3".repeat(24), r#"{"advertise-exit-node":true}"#);
        a.unask(true);
        settle(&mut a);
        a.exit_changed(engine::Exit::None);
        settle(&mut a);
        assert_eq!(a.goal, Goal::Share);
        a.exit_changed(engine::Exit::Share);
        settle(&mut a);
        assert!(a.exit == Exit::Share && a.always_exit && a.remote.problems.is_empty());
        let last = lock(&f.said).iter().rev().find(|v| v.0 == "tunnel/settings").map(|v| Json::parse(&v.1).unwrap()).unwrap();
        assert!(last.get("used").yes("advertise-exit-node") && last.get("problems").to_string() == "{}");
        std::fs::remove_dir_all(f.store.0.clone().unwrap()).unwrap();
    }
}
