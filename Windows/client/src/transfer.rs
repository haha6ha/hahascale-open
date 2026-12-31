//! Text and small files between two devices of one account, relayed by the
//! server.
use crate::{
    api::{invalid, Api, Res},
    sys::lock,
    app::*,
    gfx::Tone,
    json::{object, Json},
    lang::l,
    link::flow,
    prefs::group,
    sys::{base64, printable, unbase64},
    ui::*,
    win::pick,
};
use hahascale_core::pair::{grouped, Kind, Pair as Sealed, OVERHEAD};
use hahascale_runtime::hex;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

const MAX_FILE: i64 = 1_048_576;
const HISTORY: usize = 16384;

#[derive(Clone, Debug, PartialEq)]
struct File {
    id: String,
    name: String,
    size: i64,
    /// Links the content to the name.
    number: u32,
}
struct State {
    sealed: Sealed,
    ack: i64,
    joined: bool,
    file: Option<File>,
    closed: bool,
}
struct Link {
    api: Arc<Api>,
    /// For people. The controller never gets it, only the room.
    code: String,
    room: String,
    key: String,
    state: Mutex<State>,
    /// One exchange at a time, its answer included.
    turn: Mutex<()>,
}
/// The current pairing.
#[derive(Clone)]
pub struct Pair(Arc<Link>);

impl State {
    fn new(sealed: Sealed) -> Self {
        State { sealed, ack: 0, joined: false, file: None, closed: false }
    }
}

#[cfg(test)]
impl Pair {
    pub fn sample(api: Arc<Api>, joined: bool) -> Pair {
        let file = joined.then(|| File { id: "a".repeat(24), name: "notes.txt".into(), size: 2048, number: 1 });
        let sealed = Sealed::join("ABCDEFGHJKLMNPQR").unwrap();
        let state = State { joined, file, ..State::new(sealed) };
        Pair(Arc::new(Link { api, code: "ABCD-EFGH-JKLM-NPQR".into(), room: String::new(), key: String::new(), state: Mutex::new(state), turn: Mutex::new(()) }))
    }
}

fn valid_text(v: &str) -> bool {
    !v.trim().is_empty() && v.encode_utf16().count() <= 512 && printable(v)
}
fn valid_name(v: &str) -> bool {
    let stem = v.split('.').next().unwrap_or("").trim_end_matches(' ').to_lowercase();
    let numbered = ["com", "lpt"].iter().any(|p| stem.strip_prefix(p).is_some_and(|n| n.chars().count() == 1 && "123456789¹²³".contains(n)));
    valid_text(v)
        && v.encode_utf16().count() <= 100
        && v == v.trim()
        && !v.starts_with('.')
        && !v.ends_with('.')
        && !v.contains(['"', '<', '>', '|', ':', '*', '?', '\\', '/'])
        && !numbered
        && !["con", "prn", "aux", "nul"].contains(&&*stem)
}
fn changed() -> String {
    l("待接收文件已变化，请重新操作。", "Incoming file changed. Try again.").into()
}
fn size_note() -> String {
    l("请选择 1 字节至 1 MiB 的文件。", "Choose a file between 1 byte and 1 MiB.").into()
}
fn failed() -> String {
    l("未能完成操作，请检查网络、文件和目录权限。", "Could not complete the action. Check the network and file permissions.").into()
}
/// The checked parts of one poll: messages, the peer's presence, a file.
fn read_poll(r: &Json, now: &mut State) -> Option<(Vec<String>, bool, Option<File>)> {
    let joined = r.get("joined").bool()?;
    let rows = r.get("messages").list().filter(|v| v.len() <= 16)?;
    let mut out = Vec::new();
    for (i, m) in rows.iter().enumerate() {
        let said = now.sealed.text(&unbase64(m.str("message"))?)?;
        if m.get("id").int() != Some(now.ack + 1 + i as i64) || !valid_text(&said) {
            return None;
        }
        out.push(said);
    }
    let f = r.get("file");
    let file = if f.is_null() {
        None
    } else if let Some(known) = now.file.clone().filter(|v| v.id == f.str("id")) {
        Some(known)
    } else {
        let (number, name) = now.sealed.name(&unbase64(f.str("name"))?)?;
        let v = File { id: f.str("id").into(), name, size: f.get("size").int()? - OVERHEAD as i64, number };
        if !hex(&v.id, 24) || !valid_name(&v.name) || !(1..=MAX_FILE).contains(&v.size) {
            return None;
        }
        Some(v)
    };
    (joined || !now.joined && out.is_empty() && file.is_none()).then_some((out, joined, file))
}
impl Link {
    fn body<const N: usize>(&self, action: &str, more: [(&str, Json); N]) -> Json {
        let mut b = object([("action", action.into()), ("code", (&*self.room).into()), ("key", (&*self.key).into())]);
        for (name, value) in more {
            b.set(name, value);
        }
        b
    }
    fn active(&self, need_peer: bool) -> Res<()> {
        let s = lock(&self.state);
        if s.closed || self.api.expired() {
            Err(l("配对已结束，请重新登录并配对。", "Pairing ended. Sign in and pair again.").into())
        } else if need_peer && !s.joined {
            Err(l("请等待另一台设备加入。", "Wait for your other device.").into())
        } else {
            Ok(())
        }
    }
    fn exchange(&self, body: Json, need_peer: bool, answer: bool) -> Res<Json> {
        self.active(need_peer)?;
        let r = self.api.call("peer", Some(body))?;
        self.active(need_peer)?;
        if answer || r.yes("ok") { Ok(r) } else { Err(invalid()) }
    }
    fn join(api: Arc<Api>, code: Option<&str>) -> Res<Link> {
        let (action, sealed) = match code {
            None => ("create", Sealed::create().map_err(|_| failed())?),
            Some(c) => {
                let wrong = || l("请输入 16 位配对码。", "Enter the 16-character pairing code.");
                ("join", Sealed::join(c).ok_or_else(wrong)?)
            }
        };
        let (room, code) = (sealed.room.clone(), grouped(&sealed.code));
        let r = api.call(
            "peer",
            Some(object([("action", action.into()), ("mode", "relay".into()), ("sealed", true.into()), ("code", (&*room).into())])),
        )?;
        let key = r.str("key").to_owned();
        if r.str("code") != room || !hex(&key, 48) {
            return Err(invalid());
        }
        Ok(Link { api, code, room, key, state: Mutex::new(State::new(sealed)), turn: Mutex::new(()) })
    }
    fn poll(&self) -> Res<Vec<String>> {
        let ack = lock(&self.state).ack;
        let r = self.exchange(self.body("poll", [("ack", ack.into())]), false, true)?;
        let mut s = lock(&self.state);
        let (messages, joined, file) = read_poll(&r, &mut s).ok_or_else(invalid)?;
        s.ack += messages.len() as i64;
        (s.joined, s.file) = (joined, file);
        Ok(messages)
    }
    fn pending(&self, file: &File) -> Res<()> {
        if lock(&self.state).file.as_ref() == Some(file) { Ok(()) } else { Err(changed()) }
    }
    fn download(&self, file: &File) -> Res<Vec<u8>> {
        self.pending(file)?;
        let r = self.exchange(self.body("download", [("id", (&*file.id).into())]), true, true)?;
        self.pending(file)?;
        let data = unbase64(r.str("data")).and_then(|d| lock(&self.state).sealed.file(file.number, &d));
        data.filter(|d| r.str("id") == file.id && d.len() as i64 == file.size).ok_or_else(invalid)
    }
    /// Encrypted parts of one message or file.
    fn seal<const N: usize>(&self, parts: [(Kind, &[u8]); N]) -> Res<[Json; N]> {
        let mut s = lock(&self.state);
        let number = s.sealed.next();
        let mut out = [const { None }; N];
        for (to, (kind, data)) in out.iter_mut().zip(parts) {
            *to = Some(base64(&s.sealed.seal(kind, number, data).map_err(|_| failed())?));
        }
        Ok(out.map(|v| v.unwrap_or_default().into()))
    }
    fn discard(&self, file: &File) -> Res<()> {
        self.pending(file)?;
        self.exchange(self.body("discard", [("id", (&*file.id).into())]), true, false)?;
        lock(&self.state).file = None;
        Ok(())
    }
    /// False when the server did not confirm that it forgot everything.
    fn end(&self) -> bool {
        {
            let mut s = lock(&self.state);
            if std::mem::replace(&mut s.closed, true) {
                return true;
            }
            (s.joined, s.file) = (false, None);
        }
        self.api.expired() || self.api.change("peer", self.body("close", [])).is_ok()
    }
}
impl Pair {
    pub fn close(self) {
        std::thread::spawn(move || self.0.end());
    }
}
fn read_file(path: &str) -> Res<(String, Vec<u8>)> {
    let name = Path::new(path).file_name().and_then(|n| n.to_str()).unwrap_or("").to_owned();
    if !valid_name(&name) {
        return Err(l("请先将文件改用有效的短文件名。", "Give the file a valid shorter name first.").into());
    }
    let size = fs::metadata(path).map_err(|_| failed())?.len();
    if size < 1 || size > MAX_FILE as u64 {
        return Err(size_note());
    }
    let data = crate::sys::read_small(Path::new(path), MAX_FILE as u64).map_err(|_| failed())?;
    if data.is_empty() { Err(size_note()) } else { Ok((name, data)) }
}
fn write_file(path: &str, data: &[u8]) -> Res<()> {
    let mut out = OpenOptions::new().write(true).create_new(true).open(path).map_err(|_| failed())?;
    out.write_all(data).map_err(|_| failed())
}

impl App {
    pub fn transfer(&mut self) {
        if self.api().is_none_or(|a| a.expired()) || self.demo || self.working || self.closing {
            return self.say(l("请先登录用户账号。", "Sign in to your user account first."));
        }
        if self.page() != "transfer" {
            self.transfer_from = if self.page() == "shares" { "shares" } else { "account" };
        }
        let back = act(|a| {
            a.end_pair();
            if a.transfer_from == "shares" { a.share_list(a.incoming) } else { a.open_account() }
        });
        self.sheet("transfer", l("设备互传", "Transfers"), Some(back), None, transfer_page);
    }
    /// Closing the sheet ends the pairing.
    pub fn end_pair(&mut self) {
        if let Some(p) = self.pair.take() {
            p.close();
        }
        self.clear_pair();
    }
    fn clear_pair(&mut self) {
        self.pair = None;
        self.win.cancel("pair");
        self.stop_editing();
        for key in ["pair-code", "pair-text", "pair-history"] {
            self.texts.remove(key);
        }
        self.dirty = true;
    }
    fn same_pair(&self, p: &Pair) -> bool {
        self.pair.as_ref().is_some_and(|v| Arc::ptr_eq(&v.0, &p.0))
    }
    /// Runs one step of the pairing in the background.
    fn exchange<T: Send + 'static>(
        &mut self,
        f: impl FnOnce(&Link) -> Res<T> + Send + 'static,
        done: impl FnOnce(&mut App, T) + Send + 'static,
    ) {
        let Some(p) = self.pair.clone().filter(|_| !self.frozen) else { return };
        self.frozen = true;
        self.say(l("正在处理…", "Working…"));
        flow(&self.ui, move |ui| {
            let _one = lock(&p.0.turn);
            let reply = f(&p.0);
            let q = p.clone();
            ui.call(move |a| {
                a.frozen = false;
                if !a.same_pair(&q) {
                    return;
                }
                a.say("");
                match reply {
                    Ok(v) => done(a, v),
                    Err(e) => a.pair_failed(&q, e, false),
                }
            })
        });
    }
    fn pair_failed(&mut self, p: &Pair, why: String, polling: bool) {
        let over = p.0.api.expired();
        if polling || over {
            self.end_pair();
        }
        if over { self.session_over() } else { self.say(why) }
    }
    fn start_pair(&mut self, join: bool) {
        let Some(api) = self.api().filter(|_| self.pair.is_none() && !self.frozen) else { return };
        let code = join.then(|| self.typed_text("pair-code").trim().to_owned());
        self.stop_editing();
        self.frozen = true;
        self.say(l("正在处理…", "Working…"));
        let (sid, visit) = (self.sid, self.visit);
        flow(&self.ui, move |ui| {
            let made = Link::join(api.clone(), code.as_deref());
            ui.call(move |a| {
                let here = a.sid == sid && a.visit == visit && !a.closing;
                if here {
                    a.frozen = false;
                    a.say("");
                }
                match made {
                    Ok(v) if here => {
                        a.clear_pair();
                        a.pair = Some(Pair(Arc::new(v)));
                        a.next_poll();
                    }
                    Ok(v) => Pair(Arc::new(v)).close(),
                    Err(_) if here && api.expired() => a.session_over(),
                    Err(e) if here => a.say(e),
                    Err(_) => (),
                }
            })
        });
    }
    fn next_poll(&mut self) {
        self.win.after("pair", Duration::from_secs(2), App::poll_pair);
    }
    fn poll_pair(&mut self) {
        let Some(p) = self.pair.clone() else { return };
        if self.frozen {
            return self.next_poll();
        }
        flow(&self.ui, move |ui| {
            let _one = lock(&p.0.turn);
            let reply = p.0.poll();
            let q = p.clone();
            ui.call(move |a| {
                if !a.same_pair(&q) {
                    return;
                }
                a.dirty = true;
                match reply {
                    Ok(said) => {
                        for m in said {
                            a.pair_line(l("对方 · ", "Peer · "), &m);
                        }
                        a.next_poll();
                    }
                    Err(e) => a.pair_failed(&q, e, true),
                }
            })
        });
    }
    fn pair_line(&mut self, who: &str, said: &str) {
        let mut all = format!("{}{who}{said}\n", self.typed_text("pair-history"));
        while all.encode_utf16().count() > HISTORY {
            all.drain(..=all.find('\n').unwrap_or(all.len() - 1));
        }
        self.texts.insert("pair-history", all);
        // The view limits this to the end of the text.
        self.view.offsets.insert("pair-history".into(), f32::MAX);
        self.dirty = true;
    }
    fn send_text(&mut self) {
        let said = self.typed_text("pair-text").to_owned();
        if !valid_text(&said) {
            return self.say(l("请输入 1–512 个字符的单行文字。", "Enter 1–512 characters on one line."));
        }
        let copy = said.clone();
        self.exchange(
            move |p| {
                let [message] = p.seal([(Kind::Text, copy.as_bytes())])?;
                p.exchange(p.body("send", [("message", message)]), true, false)
            },
            move |a, _| {
                a.pair_line(l("我 · ", "Me · "), &said);
                a.put("pair-text", "");
            },
        );
    }
    /// The file dialog runs its own message loop, so it opens after the
    /// current event.
    fn pick_file(&mut self, save: Option<String>, title: &'static str, then: impl FnOnce(&mut App, String) + Send + 'static) {
        let Some(p) = self.pair.clone().filter(|_| !self.frozen) else { return };
        self.stop_editing();
        self.say("");
        self.frozen = true;
        let ui = self.ui.clone();
        self.outside.push(Box::new(move |window| {
            let path = pick(window, save.as_deref(), title);
            ui.post(move |a| {
                a.frozen = false;
                a.dirty = true;
                if let Some(path) = path.filter(|_| a.same_pair(&p) && !a.closing) {
                    then(a, path);
                }
            });
        }));
    }
    fn upload(&mut self) {
        self.pick_file(None, l("选择要通过中继发送的文件", "Choose a file to send via relay"), |a, path| match read_file(&path) {
            Err(e) => a.say(e),
            Ok((name, data)) => {
                let ask = format!(
                    "{}{name}{}{}{}",
                    l("通过服务器中继发送 ", "Send via server relay: "),
                    l("（", " ("),
                    data.len(),
                    l(" 字节）？", " bytes)?")
                );
                a.approve(ask, move |a| {
                    let (name, data) = (name.clone(), data.clone());
                    a.exchange(
                        move |p| {
                            let [name, data] = p.seal([(Kind::Name, name.as_bytes()), (Kind::File, &data)])?;
                            p.exchange(p.body("upload", [("name", name), ("data", data)]), true, false)
                        },
                        |a, _| a.say(l("已交给中继，等待对方保存或拒绝。", "Sent to relay. Waiting for acceptance or rejection.")),
                    );
                });
            }
        });
    }
    fn save_file(&mut self, file: &File) {
        let file = file.clone();
        // The sender must not choose an executable extension or a directory.
        let name = format!("{}.download", file.name);
        self.pick_file(Some(name), l("保存到新文件，不覆盖已有文件", "Save as a new file without overwriting"), move |a, path| {
            if path.chars().skip(2).any(|c| c == ':') || Path::new(&path).exists() {
                return a.say(l("请使用尚不存在的新文件名。", "Choose a filename that does not exist."));
            }
            a.exchange(
                move |p| {
                    write_file(&path, &p.download(&file)?)?;
                    Ok(p.discard(&file).is_ok())
                },
                |a, clean| {
                    a.say(if clean {
                        l("已保存到所选位置。请在打开前核实文件来源和类型。", "File saved. Check its source and type before opening.")
                    } else {
                        l("文件已保存，服务器未确认清除。请核实本机文件后拒绝重复接收。", "File saved. Server cleanup unconfirmed. Verify your copy and decline duplicates.")
                    });
                },
            );
        });
    }
    fn stop_pair(&mut self) {
        let Some(p) = self.pair.take() else { return };
        self.clear_pair();
        flow(&self.ui, move |ui| {
            let clean = p.0.end();
            ui.call(move |a| {
                if !clean && a.page() == "transfer" && a.pair.is_none() {
                    a.say(l("已在本机断开，服务器未确认清除。配对将在到期后失效。", "Disconnected locally. Server cleanup unconfirmed. Pairing will expire."));
                }
            })
        });
    }
}
pub fn transfer_page(a: &App) -> Node {
    let state = a.pair.as_ref().map(|p| {
        let s = lock(&p.0.state);
        (p.0.code.clone(), s.joined, s.file.clone())
    });
    let mut body = vec![group(vec![
        text(format!("{}   ·   {}", a.account, crate::store::SITE), 13., Tone::Muted),
        text(
            l(
                "文字和文件端到端加密，服务器只负责转发，不能读取。配对码只告诉自己的设备。",
                "Messages and files are end-to-end encrypted. The server relays them but cannot read them. Keep the pairing code to yourself.",
            ),
            13.,
            Tone::Muted,
        )
        .top(8.),
    ])
    .top(8.)];
    let title = match &state {
        None => l("登录同一账号的两台设备可以配对", "Pair two devices signed in to the same account").into(),
        Some((_, true, _)) => l("已配对 · 服务器中继", "Paired · Server relay").into(),
        Some((code, ..)) => format!("{}{code}", l("等待加入 · 配对码 ", "Waiting · Code ")),
    };
    let mut card = vec![text(title, 16., Tone::Ink).bold()];
    match state {
        None => {
            card.push(
                text(
                    l(
                        "配对码 2 分钟有效，加入后可用 10 分钟。安卓端请勾选中继。",
                        "Codes last 2 minutes. Sessions last 10 minutes. Select the relay on Android.",
                    ),
                    13.,
                    Tone::Muted,
                )
                .margin(0., 8., 0., 12.),
            );
            card.push(primary(l("生成配对码", "Create code"), |a| a.start_pair(false)));
            let name = l("或输入另一台设备的配对码", "Or enter a code from your other device");
            labelled(&mut card, name, field("pair-code", name, "", 24, false));
            card.push(button(l("加入配对", "Pair"), |a| a.start_pair(true)).enter().top(12.));
        }
        Some((code, joined, file)) => {
            if joined {
                let mut history = scroll("pair-history", text(a.typed_text("pair-history"), 14., Tone::Ink));
                history.grow = false;
                let frame = layers(vec![history.height(124.)]).back(Tone::Bg).line(Tone::Stroke).radius(12.).pad(12., 12.);
                card.push(frame.top(12.));
                let name = l("单行文字 · 最多 512 个字符", "Single line · Up to 512 characters");
                labelled(&mut card, name, field("pair-text", name, "", 512, false));
                card.push(primary(l("发送文字", "Send text"), App::send_text).enter().top(12.));
                card.push(button(l("发送文件 · 最多 1 MiB", "Send file · Up to 1 MiB"), App::upload).top(8.));
            } else {
                card.push(button(l("复制配对码", "Copy code"), move |a| a.copy(&code)).top(12.));
            }
            if let Some(f) = file {
                let info = format!("{}{}    {}{}", l("待接收文件    ", "Incoming file    "), f.name, f.size, l(" 字节", " bytes"));
                card.push(text(info, 14., Tone::Ink).margin(0., 14., 0., 8.));
                let (one, two) = (f.clone(), f);
                card.push(crate::ping::even(
                    vec![
                        primary(l("另存为", "Save as"), move |a| a.save_file(&one)),
                        button(l("拒绝文件", "Decline"), move |a| {
                            let f = two.clone();
                            a.exchange(move |p| p.discard(&f), |a, _| a.say(l("已拒绝文件。", "File declined.")));
                        }),
                    ],
                    8.,
                ));
            }
            card.push(button(l("断开并清除", "Disconnect and clear"), App::stop_pair).top(12.));
        }
    }
    body.push(group(card));
    col(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names_from_the_other_device_are_plain_files() {
        for good in ["a.txt", "报告 1.pdf", "console.log", "com10.txt", "a b"] {
            assert!(valid_name(good), "{good}");
        }
        let long = "a".repeat(101);
        for bad in ["", " a", "a.", ".a", "a/b", "a:b", "CON", "con.txt", "nul .txt", "Com1.x", "lpt²", "a\u{202e}b", "a\nb", &long] {
            assert!(!valid_name(bad), "{bad}");
        }
    }
    #[test]
    fn a_poll_with_gaps_or_early_content_is_refused() {
        let mut a = Sealed::create().unwrap();
        let get = |t: &str, s: &mut State| read_poll(&Json::parse(t).unwrap(), s);
        let mut s = State::new(Sealed::join(&a.code).unwrap());
        let mut seal = |kind, text: &str| {
            let number = a.next();
            base64(&a.seal(kind, number, text.as_bytes()).unwrap())
        };
        assert!(get(r#"{"joined":false,"messages":[]}"#, &mut s).is_some());
        assert!(get(&format!(r#"{{"joined":false,"messages":[{{"id":1,"message":"{}"}}]}}"#, seal(Kind::Text, "x")), &mut s).is_none());
        assert!(get(r#"{"messages":[]}"#, &mut s).is_none());
        (s.joined, s.ack) = (true, 4);
        let id = "0123456789abcdef01234567";
        let ok = get(
            &format!(
                r#"{{"joined":true,"messages":[{{"id":5,"message":"{}"}},{{"id":6,"message":"{}"}}],"file":{{"id":"{id}","name":"{}","size":35}}}}"#,
                seal(Kind::Text, "x"), seal(Kind::Text, "y"), seal(Kind::Name, "a.txt")
            ),
            &mut s,
        );
        let (said, _, file) = ok.unwrap();
        assert_eq!((said, file), (vec!["x".into(), "y".into()], Some(File { id: id.into(), name: "a.txt".into(), size: 3, number: 4 })));
        let file = |name: &str, size| format!(r#"{{"joined":true,"messages":[],"file":{{"id":"{id}","name":"{name}","size":{size}}}}}"#);
        for bad in [
            r#"{"joined":false,"messages":[]}"#.into(),
            format!(r#"{{"joined":true,"messages":[{{"id":6,"message":"{}"}}]}}"#, seal(Kind::Text, "x")),
            r#"{"joined":true,"messages":[{"id":5,"message":"readable"}]}"#.into(),
            file("a.txt", 35),
            file(&seal(Kind::Name, "../a"), 35),
            file(&seal(Kind::Name, "a"), 1048577 + 32),
        ] {
            assert!(get(&bad, &mut s).is_none(), "{bad}");
        }
    }
}
