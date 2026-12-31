//! Text and file transfer between two devices of one account.
use super::{ui::*, App, Tint};
use gtk::{glib, prelude::*};
use hahascale::{
    api::{problem, valid_name, Control, Fail, Incoming, Pair, LARGEST, SITE},
    say,
    text::{self, L},
};
use std::{
    cell::RefCell,
    fs,
    io::Write,
    path::PathBuf,
    rc::Rc,
    sync::{
        mpsc::{channel, Receiver, RecvTimeoutError, Sender},
        Arc,
    },
    thread,
    time::Duration,
};

enum Job {
    Pair(Option<String>),
    Say(String),
    Send(String, Vec<u8>),
    Save(Incoming, PathBuf),
    Decline(Incoming),
    Stop,
}
/// What the window shows of the pairing.
#[derive(Clone, Default)]
struct View {
    code: Option<String>,
    joined: bool,
    pending: Option<Incoming>,
}
struct Desk {
    window: gtk::Window,
    jobs: Sender<Job>,
    view: RefCell<View>,
    body: gtk::Box,
    setup: gtk::Box,
    chat: gtk::Box,
    incoming: gtk::Box,
    stop: gtk::Button,
    state: gtk::Label,
    status: gtk::Label,
    file: gtk::Label,
    history: gtk::TextView,
    draft: gtk::Entry,
}
thread_local!(static DESK: RefCell<Option<Rc<Desk>>> = const { RefCell::new(None) });
fn desk() -> Option<Rc<Desk>> {
    DESK.with_borrow(Clone::clone)
}
fn tell(action: impl FnOnce(&Desk) + Send + 'static) {
    glib::idle_add_once(move || {
        if let Some(desk) = desk() {
            action(&desk);
        }
    });
}

impl Desk {
    /// What the button acts on may have changed since the click.
    fn act_on(&self, file: &Incoming) -> bool {
        let same = self.view.borrow().pending.as_ref().is_some_and(|f| f.id == file.id);
        if !same {
            self.status.set_text(L("待接收文件已变化，请重新操作。", "Incoming file changed. Try again."));
        }
        same
    }
    fn send_file(&self) {
        self.status.set_text("");
        let Some(path) = self.choose(None) else { return };
        match load(&path) {
            Err(words) => self.status.set_text(words),
            Ok((name, data)) => {
                let words = say!("通过服务器中继发送 {}（{} 字节）？", "Send via server relay: {} ({} bytes)?", name, data.len());
                let ask = gtk::MessageDialog::new(
                    Some(&self.window), gtk::DialogFlags::MODAL, gtk::MessageType::Question, gtk::ButtonsType::None, &words);
                ask.set_title(L("设备互传   ·   hahascale", "Transfers   ·   hahascale"));
                ask.add_button(L("是", "Yes"), gtk::ResponseType::Yes);
                ask.add_button(L("否", "No"), gtk::ResponseType::No);
                ask.set_default_response(gtk::ResponseType::No);
                let yes = ask.run() == gtk::ResponseType::Yes;
                ask.close();
                if yes {
                    self.send(Job::Send(name, data));
                }
            }
        }
    }
    fn send(&self, job: Job) {
        self.body.set_sensitive(false);
        self.status.set_text(L("正在处理…", "Working…"));
        let _ = self.jobs.send(job);
    }
    fn show(&self, view: View) {
        self.setup.show_if(view.code.is_none());
        self.stop.show_if(view.code.is_some());
        self.chat.show_if(view.joined);
        self.incoming.show_if(view.pending.is_some());
        self.state.set_text(&match &view.code {
            None => L("登录同一账号的两台设备可以配对", "Pair two devices signed in to the same account").into(),
            Some(_) if view.joined => L("已配对 · 服务器中继", "Paired · Server relay").into(),
            Some(code) => L("等待加入 · 配对码 ", "Waiting · Code ").to_string() + code,
        });
        if let Some(f) = &view.pending {
            self.file.set_text(&say!("待接收文件    {}    {} 字节", "Incoming file    {}    {} bytes", f.name, f.size));
        }
        if view.code.is_none() {
            if let Some(b) = self.history.buffer() {
                b.set_text("");
            }
        }
        self.view.replace(view);
    }
    fn line(&self, words: &str) {
        if let Some(b) = self.history.buffer() {
            b.insert(&mut b.end_iter(), &format!("{words}\n"));
            // Only the last part of a long talk is kept, in whole lines.
            if b.char_count() > 16384 {
                let mut cut = b.iter_at_offset(b.char_count() - 16384);
                cut.forward_line();
                b.delete(&mut b.start_iter(), &mut cut);
            }
            self.history.scroll_to_iter(&mut b.end_iter(), 0.0, false, 0.0, 0.0);
        }
    }
    fn choose(&self, save: Option<&Incoming>) -> Option<PathBuf> {
        let (title, action, yes) = match save {
            None => (L("选择要通过中继发送的文件", "Choose a file to send via relay"), gtk::FileChooserAction::Open, L("发送", "Send")),
            Some(_) => (L("保存到新文件，不覆盖已有文件", "Save as a new file without overwriting"), gtk::FileChooserAction::Save, L("保存", "Save")),
        };
        let dialog = gtk::FileChooserNative::new(Some(title), Some(&self.window), action, Some(yes), Some(L("取消", "Cancel")));
        if let Some(file) = save {
            dialog.set_current_folder(text::home());
            // An untrusted sender must not choose a runnable extension or a folder.
            dialog.set_current_name(&format!("{}.download", file.name));
        }
        let picked = dialog.run() == gtk::ResponseType::Accept;
        let path = dialog.filename();
        dialog.destroy();
        path.filter(|_| picked)
    }
}

fn load(path: &std::path::Path) -> Result<(String, Vec<u8>), &'static str> {
    let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    if !valid_name(&name) {
        return Err(L("请先将文件改用有效的短文件名。", "Give the file a valid shorter name first."));
    }
    let size = fs::metadata(path).map_or(0, |m| if m.is_file() { m.len() } else { 0 });
    if !(1..=LARGEST).contains(&size) {
        return Err(L("请选择 1 字节至 1 MiB 的文件。", "Choose a file between 1 byte and 1 MiB."));
    }
    let failed = L("未能完成操作，请检查网络、文件和目录权限。", "Could not complete the action. Check the network and file permissions.");
    fs::read(path).map(|data| (name, data)).map_err(|_| failed)
}

/// Owns the pairing. One job at a time, and a poll between them.
fn run(api: &Control, jobs: &Receiver<Job>) {
    let mut pair: Option<Pair> = None;
    loop {
        let wait = Duration::from_secs(if pair.is_some() { 2 } else { 3600 });
        let job = match jobs.recv_timeout(wait) {
            Ok(job) => Some(job),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        let polled = job.is_none();
        let mut note = String::new();
        let mut lines = Vec::new();
        let result = perform(api, &mut pair, job, &mut note, &mut lines);
        if let Err(Fail::Problem(message)) = &result {
            note = message.clone();
            if polled || api.expired() {
                if let Some(old) = pair.take() {
                    old.close();
                }
            }
        }
        let view = pair.as_ref().map_or(View::default(), |p| View { code: Some(p.code.clone()), joined: p.joined, pending: p.pending.clone() });
        let failed = result.is_err();
        tell(move |desk| {
            let same = desk.view.borrow().code == view.code;
            desk.show(view);
            for line in &lines {
                desk.line(line);
            }
            if !polled || failed || !same {
                desk.status.set_text(&note);
                desk.body.set_sensitive(true);
            }
        });
    }
    if let Some(pair) = pair {
        pair.close();
    }
}
fn perform<'a>(api: &'a Control, pair: &mut Option<Pair<'a>>, job: Option<Job>, note: &mut String, lines: &mut Vec<String>) -> Result<(), Fail> {
    let poll = |pair: &mut Pair, lines: &mut Vec<String>| -> Result<(), Fail> {
        lines.extend(pair.poll()?.iter().map(|l| L("对方 · ", "Peer · ").to_string() + l));
        Ok(())
    };
    match (job, pair.as_mut()) {
        (Some(Job::Pair(code)), None) => *pair = Some(api.pair(code.as_deref())?),
        (Some(Job::Stop), _) => {
            if pair.take().is_some_and(|old| !old.close()) {
                *note = L("已在本机断开，服务器未确认清除。配对将在到期后失效。", "Disconnected locally. Server cleanup unconfirmed. Pairing will expire.").into();
            }
        }
        (None, Some(p)) => poll(p, lines)?,
        (Some(Job::Say(words)), Some(p)) => {
            p.say(&words)?;
            lines.push(L("我 · ", "Me · ").to_string() + &words);
            tell(|desk| desk.draft.set_text(""));
        }
        (Some(Job::Send(name, data)), Some(p)) => {
            p.upload(&name, &data)?;
            *note = L("已交给中继，等待对方保存或拒绝。", "Sent to relay. Waiting for acceptance or rejection.").into();
        }
        (Some(Job::Save(file, path)), Some(p)) => {
            if path.symlink_metadata().is_ok() {
                return problem(L("请使用尚不存在的新文件名。", "Choose a filename that does not exist."));
            }
            let data = p.download(&file)?;
            let mut out = fs::OpenOptions::new().write(true).create_new(true).open(&path)
                .or_else(|_| problem(L("无法保存到这个位置。", "Could not save to this place.")))?;
            if out.write_all(&data).is_err() {
                let _ = fs::remove_file(&path);
                return problem(L("无法保存到这个位置。", "Could not save to this place."));
            }
            *note = if p.discard(&file).is_ok() {
                L("已保存到所选位置。请在打开前核实文件来源和类型。", "File saved. Check its source and type before opening.")
            } else {
                L("文件已保存，服务器未确认清除。请核实本机文件后拒绝重复接收。",
                  "File saved. Server cleanup unconfirmed. Verify your copy and decline duplicates.")
            }.into();
        }
        (Some(Job::Decline(file)), Some(p)) => {
            p.discard(&file)?;
            *note = L("已拒绝文件。", "File declined.").into();
        }
        _ => {}
    }
    Ok(())
}

impl App {
    pub fn transfer(&self) {
        if let Some(desk) = desk() {
            return desk.window.present();
        }
        let Some(api) = self.api() else {
            return self.message(L("请先登录用户账号。", "Sign in to your user account first."));
        };
        let (jobs, list) = channel();
        let window = gtk::Window::new(gtk::WindowType::Toplevel);
        window.set_title(L("设备互传   ·   hahascale", "Transfers   ·   hahascale"));
        window.set_transient_for(Some(&self.window));
        window.set_modal(true);
        window.set_position(gtk::WindowPosition::CenterOnParent);
        window.set_skip_taskbar_hint(true);
        window.set_default_size(480, 680);
        window.set_size_request(320, 310);
        let act = |title: &str, main: bool, action: fn(&Desk)| {
            small_button(title, if main { "main" } else { "soft" }, move || {
                if let Some(desk) = desk() {
                    action(&desk);
                }
            }).least(-1, 38).gap(5, 5).after(8)
        };
        let code = entry("", 24, "", false).least(-1, 37);
        let draft = entry("", 512, "", false).least(-1, 37);
        let c = code.clone();
        let join = small_button(L("加入配对", "Pair"), "soft", move || {
            let value = c.text().trim().to_string();
            c.set_text("");
            if let Some(desk) = desk() {
                desk.send(Job::Pair(Some(value)));
            }
        }).least(-1, 38).gap(8, 5);
        let start = |b: gtk::Button| {
            b.set_halign(gtk::Align::Start);
            b.any()
        };
        let line = |items: Vec<gtk::Button>| {
            let all = gtk::Box::new(gtk::Orientation::Horizontal, 0);
            items.iter().for_each(|b| all.add(b));
            all.any()
        };
        let setup = stack(vec![
            label(L("配对码 2 分钟有效，加入后可用 10 分钟。安卓端请勾选中继。",
                    "Codes last 2 minutes. Sessions last 10 minutes. Select the relay on Android."), 13, Tint::Muted, false).any(),
            start(act(L("生成配对码", "Create code"), true, |d| d.send(Job::Pair(None)))),
            field(L("或输入另一台设备的配对码", "Or enter a code from your other device"), &code),
            start(join),
        ]);
        let file = label("", 14, Tint::Ink, false);
        let incoming = stack(vec![file.clone().any(), line(vec![
            act(L("另存为", "Save as"), true, |d| {
                let file = d.view.borrow().pending.clone();
                if let Some(file) = file {
                    d.status.set_text("");
                    if let Some(path) = d.choose(Some(&file)).filter(|_| d.act_on(&file)) {
                        d.send(Job::Save(file, path));
                    }
                }
            }),
            act(L("拒绝文件", "Decline"), false, |d| {
                let file = d.view.borrow().pending.clone();
                if let Some(file) = file {
                    d.send(Job::Decline(file));
                }
            }),
        ])]).gap(0, 12);
        let history = gtk::TextView::new();
        history.set_editable(false);
        history.set_cursor_visible(false);
        history.set_wrap_mode(gtk::WrapMode::WordChar);
        let view = scroll(&history.clone().side(8).gap(6, 6)).least(-1, 148);
        let chat = stack(vec![
            card(view.any(), "field", 0, 0).any(),
            field(L("单行文字 · 最多 512 个字符", "Single line · Up to 512 characters"), &draft),
            line(vec![
                act(L("发送文字", "Send text"), true, |d| d.send(Job::Say(d.draft.text().into()))),
                act(L("发送文件 · 最多 1 MiB", "Send file · Up to 1 MiB"), false, Desk::send_file),
            ]),
            incoming.clone().any(),
        ]);
        draft.connect_activate(|e| {
            if let Some(desk) = desk() {
                desk.send(Job::Say(e.text().into()));
            }
        });
        let state = label("", 16, Tint::Ink, true).gap(0, 8);
        let status = label("", 13, Tint::Violet, false).gap(4, 4);
        let stop = act(L("断开并清除", "Disconnect and clear"), false, |d| d.send(Job::Stop));
        stop.set_halign(gtk::Align::Start);
        let work = stack(vec![state.clone().any(), setup.clone().any(), chat.clone().any(), status.clone().any(), stop.clone().any()]);
        let body = stack(vec![
            card(stack(vec![
                label(L("设备互传", "Transfers"), 20, Tint::Ink, true).any(),
                label(&format!("{}   ·   {SITE}", api.username()), 14, Tint::Muted, false).gap(4, 0).any(),
                label(L("文字和文件端到端加密，服务器只负责转发，不能读取。配对码只告诉自己的设备。",
                        "Messages and files are end-to-end encrypted. The server relays them but cannot read them. Keep the pairing code to yourself."), 13, Tint::Muted, false).gap(6, 0).any(),
            ]).any(), "plaincard", 14, 14).gap(0, 12).any(),
            card(work.any(), "plaincard", 14, 14).any(),
        ]);
        window.add(&scroll(&body.clone().side(14).gap(14, 14)).class("haha night"));
        window.show_all();
        let desk = Rc::new(Desk { window: window.clone(), jobs, view: RefCell::default(), body, setup, chat, incoming, stop, state, status, file, history, draft });
        desk.show(View::default());
        DESK.set(Some(desk));
        // Dropping the desk closes the channel, and the thread ends the pairing.
        window.connect_destroy(|_| drop(DESK.take()));
        let api: Arc<Control> = api;
        thread::spawn(move || run(&api, &list));
    }
}
