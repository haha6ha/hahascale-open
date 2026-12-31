//! The state of the application, its pages and what the pointer and the
//! keyboard do to them. Everything here runs on the window's thread.
use crate::{
    api::Api,
    autostart::Autostart,
    engine::{self, Command, Ping},
    exit::{Device, Directory, Selection, SharedDevice},
    gfx::{is_light, Canvas, Font, Gfx, Rect, Tone},
    lang::{self, l},
    link::Adapter,
    session::{Note, Session},
    store::{Reconnect, Store, Theme},
    ui::*,
    update::Outcome,
    win::{self, Outside, Ui, Win},
};
use std::{
    collections::HashMap,
    path::Path,
    rc::Rc,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::*;

pub type Build = Rc<dyn Fn(&App) -> Node>;
struct Sheet {
    title: String,
    back: Act,
    refresh: Option<Act>,
}
#[derive(Clone)]
pub struct Screen {
    pub name: &'static str,
    build: Build,
    sheet: Option<Rc<Sheet>>,
}
/// Where this device's Internet traffic goes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Exit {
    None,
    Share,
    Peer(u16),
    Pending,
    /// Looking for the same exit again.
    Recover,
    /// The chosen exit answers no more.
    Paused,
    /// It stopped while in use; local routes stay off until the user decides.
    Revoked,
    Changed,
    Adapter,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Goal {
    Nothing,
    None,
    Share,
    Peer(u16),
}
struct Bubble {
    text: String,
    from: Option<Instant>,
    leaving: Option<Instant>,
}
struct Ask {
    text: String,
    yes: Act,
    no: Option<Act>,
}
struct Popup {
    menu: Menu,
    x: f32,
    y: f32,
}
struct Grab {
    start: (f32, f32),
    last: f32,
    at: Instant,
    scroll: Option<Area>,
    pressed: Option<(Rect, String)>,
    dragging: bool,
    bar: bool,
    speed: f32,
}
#[derive(Clone)]
struct Area {
    key: String,
    height: f32,
    content: f32,
}

pub struct App {
    pub ui: Ui,
    pub win: Win,
    pub outside: Vec<Outside>,
    pub dirty: bool,
    pub hand: bool,
    pub g: Gfx,
    canvas: Option<(Canvas, (u32, u32))>,
    tree: Option<Node>,
    pub view: View,
    pub size: (f32, f32),
    pub light: bool,
    pointer: (f32, f32),
    grab: Option<Grab>,
    focus: Option<String>,
    by_keyboard: bool,
    editing: Option<&'static str>,
    pub texts: HashMap<&'static str, String>,

    pub screen: Screen,
    backdrop: Option<Screen>,
    /// Counts page changes, so that a late answer finds out it is not wanted.
    pub visit: u64,
    /// The page ignores input while something is running.
    pub frozen: bool,
    /// The box on the registration page.
    pub agreed: bool,
    bubble: Option<Bubble>,
    ask: Option<Ask>,
    popup: Option<Popup>,
    tip: Option<(String, Rect)>,

    pub store: Store,
    pub language: lang::Choice,
    pub theme: Theme,
    pub reconnect: Reconnect,
    pub autostart: Autostart,

    pub session: Option<Arc<Session>>,
    /// Changes with every session, see `Ui::on`.
    pub sid: u64,
    pub epoch: Arc<AtomicU64>,
    /// One change of the adapter at a time. Only background threads wait.
    pub net: Arc<Mutex<()>>,
    pub tun: Option<Adapter>,
    /// Approved, with its interface closed.
    pub parked: Option<Adapter>,
    pub restore_for: Option<String>,
    pub adapter_binding: Option<String>,
    pub always_adapter: bool,
    pub asked_for_adapter: bool,
    pub account: String,
    pub my_ip: String,
    pub working: bool,
    pub changing: bool,
    pub loading: bool,
    pub after_loading: Vec<Act>,
    pub paused: bool,
    pub closing: bool,
    pub background: bool,
    pub auto_attempt: bool,
    pub notified: bool,
    pub login_cancel: Option<Arc<crate::api::Cancel>>,

    pub devices: Vec<Device>,
    pub shared: Vec<SharedDevice>,
    pub directory: Directory,
    pub stale: bool,
    pub filter: usize,
    /// The device shown beside the list in a wide window.
    pub selected: String,

    pub exit: Exit,
    pub goal: Goal,
    /// Internet routes of the adapter are on.
    pub full: bool,
    pub chosen: Option<Selection>,
    pub awaiting: bool,
    pub always_exit: bool,
    pub load_saved_exit: bool,
    pub family: u8,
    pub offers: Vec<u16>,
    pub discovered: Instant,
    pub searching: bool,

    pub ping: crate::ping::Test,
    pub hooks: crate::console::Hooks,
    pub prefs: crate::prefs::Prefs,
    pub remote: crate::remote::Remote,
    /// Who may sign in here. False until the server has said it.
    pub ssh_rules: std::sync::Arc<std::sync::Mutex<serde_json::Value>>,
    /// Keys of new devices that this window has asked about.
    pub unsigned_seen: std::collections::BTreeSet<String>,
    pub network: crate::network::Network,
    pub pair: Option<crate::transfer::Pair>,
    pub transfer_from: &'static str,
    /// Which side of the shares is shown.
    pub incoming: bool,
    /// Seconds between two refreshes, 0 while polling is off.
    pub poll_every: u64,

    pub release: Option<crate::api::Release>,
    pub checking: bool,
    pub asked_release: bool,
    /// How much of an update has arrived, in percent.
    pub updating: Option<u32>,
    pub checked: Option<Instant>,
    pub demo: bool,
}

pub fn mix(at: Instant, over: u64) -> f32 {
    (at.elapsed().as_secs_f32() * 1000. / over as f32).min(1.)
}

// ---- shared looks ----

pub fn button(title: impl Into<String>, f: impl Fn(&mut App) + 'static) -> Node {
    action(title, Tone::Soft, Tone::Violet, f)
}
pub fn primary(title: impl Into<String>, f: impl Fn(&mut App) + 'static) -> Node {
    action(title, Tone::Accent, Tone::White, f)
}
/// Highlighted when it is the current choice.
pub fn choice(title: impl Into<String>, on: bool, f: impl Fn(&mut App) + 'static) -> Node {
    if on { primary(title, f) } else { button(title, f) }
}
fn action(title: impl Into<String>, back: Tone, ink: Tone, f: impl Fn(&mut App) + 'static) -> Node {
    let title = title.into();
    text(title.clone(), 15., ink).bold().centered().back(back).radius(13.).min_h(48.).pad(12., 11.).name(title).on(f)
}
pub fn plain(title: impl Into<String>, f: impl Fn(&mut App) + 'static) -> Node {
    let mut n = action(title, Tone::Soft, Tone::Violet, f).min_h(0.);
    n.back = None;
    n
}
/// Turns any content into something to press.
pub fn press(body: Node, name: impl Into<String>, f: impl Fn(&mut App) + 'static) -> Node {
    body.name(name).on(f).radius(13.)
}
pub fn icon_button(glyph: &'static str, title: impl Into<String>, tone: Tone, f: impl Fn(&mut App) + 'static) -> Node {
    layers(vec![icon(glyph, tone, 21.)]).size(48., 48.).radius(24.).name(title).tip().on(f)
}
pub fn card(body: Node, pad: f32) -> Node {
    layers(vec![body]).pad(pad, pad).back(Tone::Surface).radius(12.)
}
pub fn dot(online: bool) -> Node {
    space().size(9., 9.).radius(5.).back(if online { Tone::Green } else { Tone::Away }).right(11.)
}
pub fn data_row(title: &str, value: impl Into<String>) -> Node {
    let mut value = text(value, 14., Tone::Ink).grow().h(Side::End);
    value.margin = [4., 0., 0., 0.];
    row(vec![text(title, 13., Tone::Muted).margin(4., 0., 4., 0.), value]).margin(0., 9., 0., 9.)
}
pub fn labelled(form: &mut Vec<Node>, title: &str, input: Node) {
    form.push(text(title, 13., Tone::Muted).bold().margin(0., 15., 0., 6.));
    form.push(input);
}
pub fn switch_row(title: &str, detail: impl Into<String>, on: bool, enabled: bool, f: impl Fn(&mut App) + 'static) -> Node {
    let detail = detail.into();
    let mut words = vec![text(title, 15., Tone::Ink).bold()];
    if !detail.is_empty() {
        words.push(text(detail, 13., Tone::Muted).top(4.));
    }
    press(row(vec![col(words).grow(), switch(on).left(8.)]).min_h(48.).pad(0., 8.), title, f).off(!enabled)
}

impl App {
    pub fn new(store: Store) -> windows::core::Result<App> {
        let g = Gfx::new()?;
        let mut app = App {
            ui: Ui::new(),
            win: Win::none(),
            outside: Vec::new(),
            dirty: true,
            hand: false,
            g,
            canvas: None,
            tree: None,
            view: View::default(),
            size: (452., 691.),
            light: false,
            pointer: (-1., -1.),
            grab: None,
            focus: None,
            by_keyboard: false,
            editing: None,
            texts: HashMap::new(),
            screen: Screen { name: "", build: Rc::new(|_| space()), sheet: None },
            backdrop: None,
            visit: 0,
            frozen: false,
            agreed: false,
            bubble: None,
            ask: None,
            popup: None,
            tip: None,
            language: lang::load(store.folder()),
            theme: store.theme(),
            reconnect: store.reconnect(),
            autostart: Autostart::new(),
            session: None,
            sid: 0,
            epoch: Arc::default(),
            net: Arc::default(),
            tun: None,
            parked: None,
            restore_for: None,
            adapter_binding: None,
            always_adapter: false,
            asked_for_adapter: false,
            account: String::new(),
            my_ip: String::new(),
            working: false,
            changing: false,
            loading: false,
            after_loading: Vec::new(),
            paused: false,
            closing: false,
            background: false,
            auto_attempt: false,
            notified: false,
            login_cancel: None,
            devices: Vec::new(),
            shared: Vec::new(),
            directory: Directory::default(),
            stale: false,
            filter: 0,
            selected: String::new(),
            exit: Exit::None,
            goal: Goal::Nothing,
            full: false,
            chosen: None,
            awaiting: false,
            always_exit: false,
            load_saved_exit: false,
            family: 0,
            offers: Vec::new(),
            discovered: Instant::now(),
            searching: false,
            ping: crate::ping::Test::new(store.ping_count().unwrap_or(10)),
            hooks: Default::default(),
            prefs: Default::default(),
            remote: Default::default(),
            ssh_rules: std::sync::Arc::new(std::sync::Mutex::new(false.into())),
            unsigned_seen: Default::default(),
            network: Default::default(),
            pair: None,
            transfer_from: "account",
            incoming: false,
            poll_every: 0,
            release: None,
            checking: false,
            asked_release: false,
            updating: None,
            checked: None,
            demo: false,
            store,
        };
        app.light = is_light(app.theme);
        app.login("");
        Ok(app)
    }
    /// An automatic retry runs in the background. It must not lock settings.
    pub fn busy(&self) -> bool {
        self.working && !self.auto_attempt
    }
    pub fn page(&self) -> &'static str {
        self.screen.name
    }
    pub fn typed_text(&self, key: &str) -> &str {
        self.texts.get(key).map_or("", String::as_str)
    }

    // ---- navigation ----

    fn go(&mut self, next: Screen) {
        self.stop_coasting();
        self.grab = None;
        self.popup = None;
        self.tip = None;
        if self.screen.name != next.name {
            // Only a list can be a backdrop. Never keep a sign-in form, a
            // confirmation or a sign-in code behind another page.
            if matches!(self.screen.name, "home" | "account" | "shares") {
                self.backdrop = Some(self.screen.clone());
            }
            if next.name != "home" && next.name != "account" {
                self.view.offsets.remove(next.name);
            }
            self.stop_editing();
            self.focus = None;
        }
        self.screen = next;
        self.visit += 1;
        self.frozen = false;
        // Progress belongs to the page that started it.
        if self.bubble.as_ref().is_some_and(|b| b.text.ends_with('…')) {
            self.bubble = None;
        }
        self.dirty = true;
        self.update_polling();
        self.update_tray();
    }
    pub fn show(&mut self, name: &'static str, build: impl Fn(&App) -> Node + 'static) {
        self.go(Screen { name, build: Rc::new(build), sheet: None });
    }
    /// A card over the last list. Without `back` closing it returns home.
    pub fn sheet(&mut self, name: &'static str, title: impl Into<String>, back: Option<Act>, refresh: Option<Act>, build: impl Fn(&App) -> Node + 'static) {
        let sheet = Sheet { title: title.into(), back: back.unwrap_or_else(|| act(App::home)), refresh };
        self.go(Screen { name, build: Rc::new(build), sheet: Some(Rc::new(sheet)) });
    }
    /// Short text at the bottom. Text ending in "…" stays until replaced.
    pub fn say(&mut self, note: impl Into<String>) {
        let text = note.into();
        self.dirty = true;
        self.win.cancel("bubble");
        self.bubble = None;
        if text.is_empty() {
            return;
        }
        let shown = self.win.visible();
        self.bubble = Some(Bubble { text, from: shown.then(Instant::now), leaving: None });
        self.time_bubble();
    }
    // A notice raised while the window is hidden waits until it is shown.
    fn time_bubble(&mut self) {
        let (visible, Some(b)) = (self.win.visible(), &mut self.bubble) else {
            return;
        };
        if !visible {
            return;
        }
        let from = *b.from.get_or_insert_with(Instant::now);
        let wait = if from.elapsed() < Duration::from_millis(150) {
            Duration::from_millis(15)
        } else if b.text.ends_with('…') {
            return;
        } else {
            let whole = Duration::from_secs_f32((2. + b.text.encode_utf16().count() as f32 * 0.04).min(8.));
            match b.leaving {
                None if from.elapsed() < whole => whole - from.elapsed(),
                None => {
                    b.leaving = Some(Instant::now());
                    Duration::from_millis(15)
                }
                Some(t) if t.elapsed() < Duration::from_millis(200) => Duration::from_millis(15),
                _ => {
                    self.bubble = None;
                    self.dirty = true;
                    return;
                }
            }
        };
        self.dirty = true;
        self.win.after("bubble", wait, App::time_bubble);
    }
    pub fn bubble_text(&self) -> &str {
        self.bubble.as_ref().map_or("", |b| &b.text)
    }
    /// Asks before an action, like Android's confirm sheet.
    pub fn approve(&mut self, text: impl Into<String>, yes: impl Fn(&mut App) + 'static) {
        if !self.win.visible() {
            self.reveal();
        }
        self.popup = None;
        self.stop_editing();
        self.focus = Some(l("确认", "Confirm").into());
        self.ask = Some(Ask { text: text.into(), yes: act(yes), no: None });
        self.dirty = true;
    }
    pub fn ask_either(&mut self, text: impl Into<String>, yes: impl Fn(&mut App) + 'static, no: impl Fn(&mut App) + 'static) {
        self.approve(text, yes);
        if let Some(a) = &mut self.ask {
            a.no = Some(act(no));
        }
    }
    pub fn asking(&self) -> bool {
        self.ask.is_some()
    }
    /// Another answer has come in the meantime.
    pub fn close_question(&mut self) {
        (self.ask, self.focus, self.dirty) = (None, None, true);
    }
    pub fn unask(&mut self, yes: bool) {
        self.focus = None;
        self.dirty = true;
        if let Some(f) = self.ask.take().and_then(|a| if yes { Some(a.yes) } else { a.no }) {
            f(self);
        }
    }

    // ---- what the window shows ----

    fn page_tree(&self, s: &Screen) -> Node {
        let mut body = (s.build)(self).v(Side::Stretch);
        if let Some(sheet) = &s.sheet {
            let wide = crate::home::wide(self.size);
            let back = sheet.back.clone();
            let mut head = vec![text(&*sheet.title, 22., Tone::Ink).bold().grow()];
            if let Some(f) = sheet.refresh.clone() {
                head.push(icon_button("refresh", l("刷新", "Refresh"), Tone::Muted, move |a| f(a)));
            }
            head.push(icon_button("close", l("关闭", "Close"), Tone::Muted, move |a| back(a)));
            body = body.v(Side::Start);
            let mut panel = col(vec![row(head), scroll(s.name, layers(vec![body]).pads(0., 0., 0., 16.))])
                .back(Tone::Surface)
                .radius(22.)
                .pads(20., 16., 20., 0.)
                .margin(12., 12., 12., 0.)
                .max_w(490.)
                .v(if wide { Side::Center } else { Side::End });
            panel.upper = !wide;
            let mut stack = Vec::new();
            if let Some(b) = &self.backdrop {
                stack.push(self.page_tree(b).ghost());
                stack.push(space().back(Tone::Scrim).v(Side::Stretch));
            }
            let back = sheet.back.clone();
            // No name: the keyboard uses Esc or the close button.
            stack.push(space().v(Side::Stretch).alpha(0.).on(move |a| back(a)));
            stack.push(panel);
            return layers(stack).v(Side::Stretch);
        }
        let mut page = vec![body.grow()];
        if let Some(n) = self.release_notice(s.name) {
            page.push(n);
        }
        let page = col(page).v(Side::Stretch);
        if matches!(s.name, "home" | "login" | "browser-login") { page } else { page.margin(16., 8., 16., 0.) }
    }
    fn whole(&self) -> Node {
        let covered = self.ask.is_some() || self.popup.is_some();
        let mut page = self.page_tree(&self.screen).off(self.frozen);
        page.ghost = covered;
        let mut all = vec![page];
        if let Some(b) = &self.bubble {
            let shown = b.from.map_or(1., |t| mix(t, 150));
            let left = b.leaving.map_or(1., |t| 1. - mix(t, 200));
            all.push(
                text(&*b.text, 14., Tone::White)
                    .centered()
                    .back(Tone::Bubble)
                    .radius(22.)
                    .pads(20., 11., 20., 12.)
                    .margin(16., 0., 16., 28.)
                    .max_w(380.)
                    .h(Side::Center)
                    .v(Side::End)
                    .alpha(shown * left)
                    .ghost(),
            );
        }
        if let Some(a) = &self.ask {
            all.push(space().back(Tone::Scrim).v(Side::Stretch));
            all.push(space().v(Side::Stretch).alpha(0.).on(|a| a.unask(false)));
            let mut panel = col(vec![
                row(vec![
                    text(l("请确认", "Confirm"), 22., Tone::Ink).bold().grow(),
                    icon_button("close", l("取消", "Cancel"), Tone::Muted, |a| a.unask(false)),
                ]),
                text(&*a.text, 15., Tone::Muted).margin(0., 8., 0., 20.),
                primary(l("确认", "Confirm"), |a| a.unask(true)).min_h(46.),
            ])
            .back(Tone::Surface)
            .radius(22.)
            .pad(20., 16.)
            .margin(12., 12., 12., 0.)
            .max_w(490.)
            .v(Side::End);
            panel.upper = true;
            all.push(panel);
        }
        if let Some(p) = &self.popup {
            all.push(space().v(Side::Stretch).alpha(0.).on(App::close_menu));
            all.push(self.popup_tree(p));
        }
        if let Some((name, r)) = &self.tip {
            let font = Font { size: 12., bold: false, mono: false, center: false, single: false };
            let w = self.g.text(name, font, 300.).map_or(0., |t| t.1) + 16.;
            let below = r.y + r.h + 4.;
            let y = if below + 28. > self.size.1 { r.y - 30. } else { below };
            let x = (r.x + (r.w - w) / 2.).clamp(4., (self.size.0 - w - 4.).max(4.));
            all.push(
                text(&**name, 12., Tone::Ink)
                    .back(Tone::Surface)
                    .line(Tone::Stroke)
                    .radius(6.)
                    .pad(8., 5.)
                    .width(w)
                    .margin(x, y, 0., 0.)
                    .h(Side::Start)
                    .v(Side::Start)
                    .ghost(),
            );
        }
        layers(all).v(Side::Stretch)
    }
    fn popup_tree(&self, p: &Popup) -> Node {
        let font = Font { size: 15., bold: false, mono: false, center: false, single: true };
        let rows = (p.menu)(self);
        let words = |t: &str| self.g.text(t, font, 1000.).map_or(0., |v| v.1);
        let widest = rows.iter().map(|i| words(&i.text) + if i.icon.is_some() { 36. } else { 0. }).fold(0., f32::max);
        let w = (widest + 37.).max(202.).min(self.size.0 - 8.);
        let h = (rows.len() as f32 * 42. + 12.).min(self.size.1 - 8.);
        let x = p.x.min(self.size.0 - w - 4.).max(4.);
        let y = if p.y + h + 4. > self.size.1 { (p.y - h).max(4.) } else { p.y };
        let list = rows.into_iter().map(|i| {
            let mut line = Vec::new();
            if let Some(glyph) = i.icon {
                line.push(icon(glyph, Tone::Muted, 20.).margin(2., 0., 14., 0.));
            }
            line.push(text(&*i.text, 15., if i.current { Tone::Violet } else { Tone::Ink }).single().grow());
            let f = i.act.clone();
            let mut n = press(row(line).min_h(42.).pads(10., 0., 15., 0.), i.text, move |a| {
                a.close_menu();
                f(a);
            })
            .radius(6.)
            .off(!i.enabled);
            n.hot = Some(Tone::Soft);
            n
        });
        layers(vec![scroll("menu", col(list.collect()))])
            .back(Tone::Surface)
            .line(Tone::Stroke)
            .radius(10.)
            .pad(6., 6.)
            .size(w, h)
            .margin(x, y, 0., 0.)
            .h(Side::Start)
            .v(Side::Start)
    }
    pub fn rebuild(&mut self) {
        let mut tree = self.whole();
        tree.layout(&self.g, self.size.0, self.size.1);
        // The keyboard focus follows its element by name.
        self.view.focus = None;
        if let (Some(name), true) = (&self.focus, self.by_keyboard) {
            let mut stops = Vec::new();
            self.view.stops(&tree, 0., &mut stops);
            self.view.focus = stops.iter().find(|s| s.0.name == *name).map(|s| s.0.rect);
        }
        self.tree = Some(tree);
        self.aim();
    }
    /// Applies what an event changed. Called after each one.
    pub fn settle(&mut self) {
        if std::mem::take(&mut self.dirty) {
            self.rebuild();
            self.place_input();
            self.win.redraw();
        }
    }
    fn place_input(&mut self) {
        self.view.editing = None;
        let (Some(key), Some(tree)) = (self.editing, &self.tree) else {
            return;
        };
        let whole = Rect::new(0., 0., self.size.0, self.size.1);
        let found = seek(&self.view, tree, 0., whole, None, &|n| matches!(&n.kind, Kind::Field { key: k, .. } if *k == key));
        let covered = self.ask.is_some() || self.popup.is_some() || self.frozen;
        let place = found.filter(|_| !covered).and_then(|f| {
            let (r, p) = (f.rect, f.node.pad);
            let inner = Rect::new(r.x + p[0], r.y + (r.h - 24.) / 2., r.w - p[0] - p[2], 24.);
            (inner.meet(&f.clip).h >= 23.9).then_some(inner)
        });
        self.view.editing = place.map(|_| key);
        let scale = self.win.dpi() / 96.;
        self.win.place(place, scale);
    }
    pub fn paint(&mut self) {
        let pixels = win::client(self.win.window);
        let scale = self.win.dpi() / 96.;
        let size = (pixels.0 as f32 / scale, pixels.1 as f32 / scale);
        if self.tree.is_none() || self.size != size {
            self.size = size;
            self.rebuild();
            self.place_input();
        }
        if self.canvas.as_ref().is_none_or(|c| c.1 != pixels && !c.0.resize(pixels.0, pixels.1)) {
            self.canvas = Canvas::new(&self.g, self.win.window as isize, pixels.0, pixels.1).ok().map(|c| (c, pixels));
        }
        let Some(mut c) = self.canvas.take() else {
            return;
        };
        c.1 = pixels;
        c.0.begin(scale * 96., self.light);
        self.draw(&mut c.0);
        if c.0.end() {
            self.canvas = Some(c);
        } else {
            self.win.redraw();
        }
    }
    pub fn draw(&self, c: &mut Canvas) {
        if let Some(t) = &self.tree {
            self.view.draw(c, &self.g, t, &self.texts, Rect::new(0., 0., self.size.0, self.size.1), 0., 1.);
        }
    }
    pub fn retint(&mut self) {
        self.light = is_light(self.theme);
        self.win.colors(self.light);
        self.dirty = true;
    }

    // ---- pointer ----

    /// The element to press at a point.
    fn target(&self, x: f32, y: f32) -> Option<&Node> {
        let mut found = None;
        self.view.hit(self.tree.as_ref()?, x, y, &mut |n, _| {
            let yes = n.on.is_some() || n.menu.is_some() || matches!(n.kind, Kind::Field { .. });
            if yes {
                found = Some(n);
            }
            yes
        });
        found
    }
    fn aim(&mut self) {
        let (x, y) = self.pointer;
        let found = self.target(x, y).map(|n| (n.on.is_some().then_some(n.rect), n.on.is_some(), n.tip.then(|| (n.name.clone(), n.rect))));
        let (hover, hand, tip) = found.unwrap_or_default();
        self.hand = hand;
        if self.view.hover != hover {
            self.view.hover = hover;
            self.win.redraw();
            self.win.cancel("tip");
            if self.tip.take().is_some() {
                self.dirty = true;
            }
            if let Some(tip) = tip.filter(|_| self.grab.is_none()) {
                self.win.after("tip", Duration::from_millis(600), move |a| {
                    if a.view.hover == Some(tip.1) {
                        a.tip = Some(tip);
                        a.dirty = true;
                    }
                });
            }
        }
    }
    /// The innermost scrolling area at a point that has more than it shows.
    fn area(&self, x: f32, y: f32) -> Option<(Area, Rect)> {
        fn look(view: &View, n: &Node, x: f32, y: f32, dy: f32, out: &mut Option<(Area, Rect)>) {
            let r = Rect { y: n.rect.y - dy, ..n.rect };
            let bar = matches!(n.kind, Kind::Scroll(..)) && Rect { w: r.w + 10., ..r }.has(x, y);
            if n.ghost || !r.has(x, y) && !bar {
                return;
            }
            let mut inner = dy;
            if let Kind::Scroll(key, _) = &n.kind {
                let content = content_height(n);
                inner += view.offset(key, &n.rect, content);
                if content > r.h + 1. {
                    *out = Some((Area { key: key.clone(), height: r.h, content }, r));
                }
            } else if n.back.is_some() && n.radius >= 22. {
                *out = None;
            }
            n.items().iter().for_each(|i| look(view, i, x, y, inner, out));
        }
        let mut out = None;
        look(&self.view, self.tree.as_ref()?, x, y, 0., &mut out);
        out
    }
    /// Moves an area. False at an end.
    fn shift(&mut self, a: &Area, by: f32) -> bool {
        let max = (a.content - a.height).max(0.);
        let old = self.view.offsets.get(&a.key).copied().unwrap_or(0.).clamp(0., max);
        let new = (old + by).clamp(0., max);
        self.view.offsets.insert(a.key.clone(), new);
        self.place_input();
        self.aim();
        self.win.redraw();
        new > 0. && new < max
    }
    pub fn moved(&mut self, x: f32, y: f32) {
        self.pointer = (x, y);
        let Some(mut g) = self.grab.take() else {
            return self.aim();
        };
        let area = g.scroll.clone();
        if g.bar {
            if let Some(a) = &area {
                self.shift(a, (y - g.last) * a.content / a.height);
            }
            g.last = y;
        } else {
            if !g.dragging && (x - g.start.0).powi(2) + (y - g.start.1).powi(2) >= 64. {
                g.dragging = true;
                self.win.cancel("hold");
                self.view.pressed = None;
                g.pressed = None;
                self.win.redraw();
            }
            if let (true, Some(a)) = (g.dragging, &area) {
                let dy = g.last - y;
                let rate = dy / (g.at.elapsed().as_millis() as f32).max(8.);
                g.speed = if self.shift(a, dy) { (g.speed * 0.45 + rate * 0.55).clamp(-3., 3.) } else { 0. };
                (g.at, g.last) = (Instant::now(), y);
            }
        }
        self.grab = Some(g);
        self.aim();
    }
    pub fn down(&mut self, x: f32, y: f32) {
        self.pointer = (x, y);
        self.stop_coasting();
        self.tip = None;
        self.by_keyboard = false;
        self.dirty = true;
        let found = self.target(x, y).map(|n| (n.rect, n.name.clone(), n.menu.is_some(), if let Kind::Field { key, .. } = n.kind { Some(key) } else { None }));
        if let Some((.., Some(key))) = found {
            return self.edit(key);
        }
        self.stop_editing();
        let scroll = self.area(x, y);
        let bar = scroll.as_ref().is_some_and(|(_, r)| x > r.x + r.w);
        let hold = !bar && found.as_ref().is_some_and(|f| f.2);
        let pressed = found.filter(|_| !bar).map(|f| (f.0, f.1));
        self.view.pressed = pressed.as_ref().map(|p| p.0);
        self.grab = Some(Grab {
            start: (x, y),
            last: y,
            at: Instant::now(),
            scroll: scroll.map(|s| s.0),
            pressed,
            dragging: false,
            bar,
            speed: 0.,
        });
        if hold {
            self.win.after("hold", Duration::from_millis(500), |a| {
                if a.grab.as_ref().is_some_and(|g| !g.dragging) {
                    a.lost();
                    let (x, y) = a.pointer;
                    a.context(x, y);
                }
            });
        }
    }
    pub fn up(&mut self, x: f32, y: f32) {
        self.pointer = (x, y);
        self.win.cancel("hold");
        self.view.pressed = None;
        self.dirty = true;
        let Some(g) = self.grab.take() else {
            return;
        };
        if g.dragging && !g.bar {
            if let (Some(a), true) = (g.scroll, g.at.elapsed().as_millis() <= 85 && g.speed.abs() >= 0.12) {
                self.coast(a, g.speed, Instant::now());
            }
            return;
        }
        let act = self.target(x, y).filter(|n| g.pressed.as_ref().is_some_and(|p| p.0 == n.rect && p.1 == n.name)).and_then(|n| n.on.clone());
        if let Some(f) = act {
            f(self);
        }
    }
    fn coast(&mut self, a: Area, speed: f32, at: Instant) {
        self.win.after("coast", Duration::from_millis(15), move |app| {
            let past = (at.elapsed().as_millis() as f32).min(48.);
            let speed = speed * (-past / 190.).exp();
            if speed.abs() >= 0.025 && app.shift(&a, speed * past) {
                app.coast(a, speed, Instant::now());
            }
        });
    }
    fn stop_coasting(&mut self) {
        self.win.cancel("coast");
        self.win.cancel("hold");
    }
    /// The press ends without a click.
    pub fn lost(&mut self) {
        self.win.cancel("hold");
        if self.grab.take().is_some() {
            self.view.pressed = None;
            self.win.redraw();
        }
    }
    pub fn wheel(&mut self, x: f32, y: f32, by: f32) {
        self.stop_coasting();
        if let Some((a, _)) = self.area(x, y) {
            self.shift(&a, by);
        }
    }
    pub fn context(&mut self, x: f32, y: f32) {
        if self.popup.is_some() {
            self.close_menu();
            self.settle();
        }
        let menu = self.target(x, y).filter(|n| !n.off).and_then(|n| n.menu.clone());
        if let Some(menu) = menu {
            self.open_menu(menu, x, y);
        }
    }
    pub fn open_menu(&mut self, menu: Menu, x: f32, y: f32) {
        self.stop_editing();
        self.view.offsets.remove("menu");
        self.popup = Some(Popup { menu, x, y });
        self.focus = None;
        self.dirty = true;
    }
    /// Below the element that was just pressed.
    pub fn drop_menu(&mut self, menu: impl Fn(&App) -> Vec<Item> + 'static) {
        let r = self.target(self.pointer.0, self.pointer.1).filter(|_| !self.by_keyboard).map(|n| n.rect).or(self.view.focus);
        let r = r.unwrap_or(Rect::new(self.pointer.0, self.pointer.1, 0., 0.));
        self.open_menu(Rc::new(menu), r.x, r.y + r.h);
    }
    fn close_menu(&mut self) {
        self.popup = None;
        self.focus = None;
        self.dirty = true;
    }

    pub fn popup_off(&mut self) {
        self.popup = None;
        self.ask = None;
        self.dirty = true;
    }

    // ---- typing ----

    pub fn is_editing(&self, key: &str) -> bool {
        self.editing == Some(key)
    }
    pub fn edit(&mut self, key: &'static str) {
        if self.editing == Some(key) {
            return;
        }
        let Some(tree) = &self.tree else { return };
        let whole = Rect::new(0., 0., self.size.0, self.size.1);
        let found = seek(&self.view, tree, 0., whole, None, &|n| matches!(&n.kind, Kind::Field { key: k, .. } if *k == key));
        let Some(Kind::Field { limit, secret, .. }) = found.map(|f| &f.node.kind) else {
            return;
        };
        let (limit, secret) = (*limit, *secret);
        self.editing = Some(key);
        self.focus = None;
        let text = self.typed_text(key).to_owned();
        self.win.edit(key, &text, limit, secret);
        self.dirty = true;
    }
    pub fn stop_editing(&mut self) {
        if self.editing.take().is_some() {
            self.win.stop_edit();
            self.dirty = true;
        }
    }
    pub fn typed(&mut self, key: &'static str, text: String) {
        if self.editing == Some(key) && self.typed_text(key) != text {
            self.texts.insert(key, text);
            if key == "search" {
                self.view.offsets.remove("home");
            }
            self.dirty = true;
        }
    }
    pub fn put(&mut self, key: &'static str, text: impl Into<String>) {
        let text = text.into();
        if self.editing == Some(key) {
            self.win.set_text(&text);
        }
        self.texts.insert(key, text);
        self.dirty = true;
    }

    // ---- keyboard ----

    fn step(&mut self, back: bool) {
        self.settle();
        let Some(tree) = &self.tree else { return };
        let mut stops = Vec::new();
        self.view.stops(tree, 0., &mut stops);
        if stops.is_empty() {
            return;
        }
        let now = stops.iter().position(|(n, _)| match (&n.kind, self.editing) {
            (Kind::Field { key, .. }, Some(e)) => *key == e,
            (_, None) => self.focus.as_deref() == Some(&n.name),
            _ => false,
        });
        let next = match now {
            None if back => stops.len() - 1,
            None => 0,
            Some(i) if back => (i + stops.len() - 1) % stops.len(),
            Some(i) => (i + 1) % stops.len(),
        };
        let node = stops[next].0;
        let (name, rect) = (node.name.clone(), node.rect);
        let key = if let Kind::Field { key, .. } = node.kind { Some(key) } else { None };
        // Bring it into view.
        let whole = Rect::new(0., 0., self.size.0, self.size.1);
        let found = seek(&self.view, tree, 0., whole, None, &|n| n.rect == rect && n.name == name);
        let nudge = found.and_then(|f| {
            let (r, c) = (f.rect, f.clip);
            let by = if r.y < c.y { r.y - c.y - 8. } else { (r.y + r.h - c.y - c.h + 8.).max(0.) };
            f.scroll.filter(|_| by != 0. && r.h < c.h).map(|s| (Area { key: s.0, height: s.1, content: s.2 }, by))
        });
        if let Some((a, by)) = nudge {
            self.shift(&a, by);
        }
        match key {
            Some(k) => {
                self.focus = None;
                self.edit(k);
            }
            None => {
                self.stop_editing();
                self.focus = Some(name);
            }
        }
        self.dirty = true;
    }
    /// True when the key was used.
    pub fn key(&mut self, key: u16, shift: bool) -> bool {
        let overlay = self.popup.is_some() || self.ask.is_some();
        match key {
            VK_ESCAPE if self.popup.is_some() => self.close_menu(),
            VK_ESCAPE if self.ask.is_some() => self.unask(false),
            VK_ESCAPE => {
                if self.session.is_none() || self.busy() || self.page() == "home" {
                    return false;
                }
                match self.screen.sheet.as_ref().map(|s| s.back.clone()) {
                    Some(back) => back(self),
                    None => self.home(),
                }
            }
            VK_TAB => {
                self.by_keyboard = true;
                self.step(shift);
            }
            VK_DOWN | VK_UP if self.popup.is_some() => {
                self.by_keyboard = true;
                self.step(key == VK_UP);
            }
            VK_RETURN | VK_SPACE if self.focus.is_some() && self.editing.is_none() => {
                self.by_keyboard = true;
                self.settle();
                let Some(tree) = &self.tree else { return true };
                let mut stops = Vec::new();
                self.view.stops(tree, 0., &mut stops);
                let name = self.focus.clone();
                let act = stops.iter().find(|s| Some(&s.0.name) == name.as_ref()).and_then(|s| s.0.on.clone());
                if let Some(f) = act {
                    f(self);
                }
            }
            VK_RETURN if !overlay => {
                self.settle();
                let whole = Rect::new(0., 0., self.size.0, self.size.1);
                let act = self.tree.as_ref().filter(|_| !self.frozen).and_then(|t| seek(&self.view, t, 0., whole, None, &|n| n.enter));
                match act.and_then(|f| f.node.on.clone()) {
                    Some(f) => f(self),
                    None => return false,
                }
            }
            VK_F5 if !overlay => match self.page() {
                "account" => self.open_account(),
                "home" | "details" | "ping" => self.refresh_devices(),
                _ => return false,
            },
            VK_APPS | VK_F10 if key == VK_APPS || shift => {
                let Some(name) = self.focus.clone() else { return false };
                let whole = Rect::new(0., 0., self.size.0, self.size.1);
                let found = self.tree.as_ref().and_then(|t| seek(&self.view, t, 0., whole, None, &|n| n.name == name));
                if let Some((menu, r)) = found.and_then(|f| f.node.menu.clone().map(|m| (m, f.rect))) {
                    self.open_menu(menu, r.x, r.y + r.h);
                }
            }
            VK_PRIOR | VK_NEXT | VK_HOME | VK_END | VK_UP | VK_DOWN => {
                let Some((a, _)) = self.area(self.size.0 / 2., self.size.1 - 40.) else {
                    return false;
                };
                let page = a.height * 0.9;
                self.shift(&a, match key {
                    VK_PRIOR => -page,
                    VK_NEXT => page,
                    VK_HOME => -a.content,
                    VK_END => a.content,
                    VK_UP => -48.,
                    _ => 48.,
                });
            }
            _ => return false,
        }
        true
    }

    // ---- window and tray ----

    pub fn shown(&mut self, minimized: bool) {
        if minimized && self.win.tray && !self.closing {
            return self.hide_to_tray();
        }
        self.dirty = true;
        self.update_polling();
        self.refresh_routes();
        self.time_bubble();
        if self.win.visible() {
            self.check_release(false);
        }
    }
    pub fn reveal(&mut self) {
        if self.closing {
            return;
        }
        self.outside.push(Box::new(win::reveal));
        if self.session.is_some() && !self.paused && !self.working && !self.loading {
            self.load_devices();
        }
    }
    pub fn hide_to_tray(&mut self) {
        if !self.win.tray || self.closing {
            return;
        }
        self.ask = None;
        self.popup = None;
        // A hidden continuous test must not run unattended.
        if self.ping.running {
            self.home();
        }
        if self.page() == "login" && !self.working {
            self.login("");
        }
        self.outside.push(Box::new(win::hide));
        self.update_tray();
        if !std::mem::replace(&mut self.notified, true) {
            self.win.balloon(l("已转到后台。单击图标打开，右键退出。", "Running in the background. Click to open, right-click to quit."));
        }
    }
    pub fn close_window(&mut self) {
        if let Some(c) = &self.login_cancel {
            c.cancel();
        }
        if self.closing {
            return;
        }
        if self.win.tray {
            return self.hide_to_tray();
        }
        self.quit();
    }
    fn tray_state(&self) -> String {
        if self.working {
            return l("正在更新连接…", "Updating…").into();
        }
        if self.session.is_none() {
            return l("未登录", "Signed out").into();
        }
        if self.paused {
            return if self.retrying() { l("等待重连", "Reconnecting") } else { l("已断开", "Disconnected") }.into();
        }
        format!("{}  ·  {}", l("已连接", "Connected"), self.my_ip)
    }
    pub fn tray_tip(&self) -> String {
        format!("hahascale  ·  {}", self.tray_state())
    }
    pub fn update_tray(&self) {
        self.win.tray_tip(&self.tray_tip());
    }
    /// None is a separator.
    pub fn tray_items(&self) -> Vec<Option<Item>> {
        let ready = !self.working && !self.changing && !self.closing;
        let mut out = vec![
            Some(item(format!("hahascale   ·   {}", self.tray_state()), App::reveal).on(false)),
            Some(item(l("打开 hahascale", "Open hahascale"), App::reveal)),
        ];
        if self.session.is_some() {
            out.push(None);
            let title = if self.paused { l("重新连接", "Reconnect") } else { l("断开连接", "Disconnect") };
            out.push(Some(item(title, App::toggle_connection).on(ready)));
            if self.retrying() {
                out.push(Some(item(l("停止自动重连", "Stop retrying"), App::stop_retry).on(ready)));
            }
            if !self.paused {
                let copy = |a: &mut App| {
                    if !a.paused && !a.my_ip.is_empty() {
                        a.copy(&a.my_ip.clone());
                    }
                };
                out.push(Some(item(l("复制本机 IP", "Copy local IP"), copy).on(ready)));
                let exit = format!("{}{}", l("出口节点    ", "Exit node    "), self.exit_label());
                let open = |a: &mut App| {
                    if a.session.is_some() && !a.paused && !a.working {
                        a.reveal();
                        if a.ping.running {
                            a.home();
                        }
                        a.choose_exit();
                    }
                };
                out.push(Some(item(exit, open).on(ready)));
            }
            let settings = |a: &mut App| {
                if a.session.is_some() && !a.busy() {
                    a.reveal();
                    if a.ping.running {
                        a.home();
                    }
                    a.open_account();
                }
            };
            out.push(Some(item(l("设置", "Settings"), settings).on(!self.busy() && !self.changing && !self.closing)));
        }
        out.push(None);
        out.push(Some(item(l("退出程序", "Quit hahascale"), App::quit).on(!self.closing)));
        out
    }

    // ---- small things ----

    pub fn copy(&mut self, text: &str) {
        if win::copy(text) {
            self.say(format!("{}{text}", l("已复制  ", "Copied  ")));
        } else {
            self.say(text);
        }
    }
    /// Opens a page of the site in the browser.
    pub fn open_web(&mut self, route: &str) {
        let page = match route {
            "site" => "/",
            "terms" => "/terms.html",
            "admin" if !self.api().is_some_and(|a| a.admin()) => return,
            "admin" => "/admin/",
            "shares" => "/user/#/shares",
            _ => "/user/#/devices",
        };
        let url = format!("{}{page}", crate::store::SITE);
        if !self.browse(&url) {
            if !self.win.visible() {
                self.reveal();
            }
            self.say(format!("{}{url}", l("无法打开浏览器，请访问 ", "Could not open browser. Visit ")));
        }
    }
    pub fn browse(&self, url: &str) -> bool {
        !self.demo && win::browse(url)
    }
    pub fn api(&self) -> Option<Arc<Api>> {
        self.session.as_ref()?.account()
    }
    pub fn send(&mut self, command: Command) -> bool {
        let Some(s) = &self.session else { return false };
        let ok = s.send(command).is_ok();
        if !ok {
            self.say(l("连接异常，请重新登录。", "Connection error. Please sign in again."));
        }
        ok
    }
    pub fn lookup(&self, ip: &str) -> Option<&Device> {
        self.devices.iter().find(|d| d.ip == ip)
    }
    pub fn note(&mut self, note: Note) {
        use engine::Event::*;
        if self.paused {
            return;
        }
        match note {
            Note::Lost => {
                if !self.working {
                    self.connection_lost(l("连接中断。", "Connection interrupted."));
                }
            }
            Note::Paths => self.refresh_routes(),
            _ if self.working => (),
            Note::Share => self.dirty = true,
            Note::Tunnel(Offer(p)) => self.offered(p),
            Note::Tunnel(Exit(e)) => self.exit_changed(e),
            Note::Tunnel(Ping(p)) => self.pinged(p),
            Note::Tunnel(_) => (),
        }
    }
    fn pinged(&mut self, p: Ping) {
        if !self.hooks.pinged(&p) && self.page() == "ping" && p.id == self.ping.id {
            self.ping_update(p);
        }
    }

    // ---- updates ----

    pub fn check_release(&mut self, manual: bool) {
        let auto = self.store.auto_update() && std::env::current_exe().is_ok_and(|p| crate::update::installed(p.parent().unwrap_or(&p)));
        if self.closing || self.demo || self.updating.is_some() || !manual && (!self.background || !auto && !self.win.visible()) {
            return;
        }
        // Every start looks once, and a program that keeps running looks again after six hours.
        let recent = self.checked.is_some_and(|t| t.elapsed() < Duration::from_secs(6 * 3600));
        if !manual && (recent || !auto && !self.store.update_check()) {
            return;
        }
        if manual {
            self.asked_release = true;
            self.say(l("正在检查更新…", "Checking for updates…"));
        }
        if self.checking {
            return;
        }
        self.checking = true;
        self.checked = Some(Instant::now());
        let ui = self.ui.clone();
        let source = self.store.update_source();
        std::thread::spawn(move || {
            let latest = crate::api::latest_release(source);
            ui.post(move |a| {
                a.checking = false;
                if source != a.store.update_source() {
                    // Chosen anew in the meantime.
                    a.checked = None;
                    let asked = std::mem::take(&mut a.asked_release);
                    return a.check_release(asked);
                }
                let asked = std::mem::take(&mut a.asked_release) && a.page() == "account";
                match latest {
                    Some(v) => {
                        a.release = Some(v).filter(|v| Some(v.version) > crate::api::version(crate::api::VERSION));
                        if asked {
                            a.say(if a.release.is_none() { l("已是最新版本。", "You're up to date.") } else { "" });
                        } else if auto {
                            a.install_update();
                        }
                    }
                    None if asked => a.say(l("暂时无法检查更新，请稍后重试。", "Couldn't check for updates. Try again later.")),
                    None => (),
                }
                a.dirty = true;
            });
        });
    }
    fn later_release(&mut self) {
        self.release = None;
        self.checked = Some(Instant::now());
        self.dirty = true;
    }
    /// Downloads the version of the notice and hands over to its installer.
    fn install_update(&mut self) {
        let Some(found) = self.release.as_ref().and_then(|r| r.found.clone()).filter(|_| self.updating.is_none()) else { return };
        let (Some(data), Ok(program)) = (self.store.folder().map(Path::to_owned), std::env::current_exe()) else { return };
        self.updating = Some(0);
        self.dirty = true;
        let ui = self.ui.clone();
        std::thread::spawn(move || {
            let last = std::cell::Cell::new(0);
            let progress = |n: u32| {
                if last.replace(n) != n {
                    ui.post(move |a| {
                        a.updating = Some(n);
                        a.dirty = true;
                    });
                }
            };
            let done = crate::update::install(&found, program.parent().unwrap_or(&program), &data, progress);
            ui.post(move |a| {
                a.updating = None;
                a.later_release();
                match done {
                    Ok(Outcome::Started) => a.say(l("安装程序正在更新 hahascale。", "The installer is updating hahascale.")),
                    Ok(Outcome::Saved(path)) => {
                        a.say(format!("{}{}", l("免安装版已保存，请退出后解压使用：", "The portable version was saved. Quit, then extract it: "), path.display()));
                        if let Some(folder) = path.parent() {
                            a.browse(&folder.to_string_lossy());
                        }
                    }
                    Err(e) => a.say(e),
                }
            });
        });
    }
    fn release_notice(&self, page: &str) -> Option<Node> {
        let release = self.release.as_ref().filter(|_| matches!(page, "login" | "home" | "account"))?;
        let v = release.version;
        let title = format!("{}{}.{}.{}", l("有新版本  ·  hahascale ", "Update available  ·  hahascale "), v.0, v.1, v.2);
        let mut body = vec![text(title, 15., Tone::Ink).bold()];
        let words = &release.words[usize::from(crate::lang::english())];
        if !words.is_empty() {
            body.push(text(words.as_str(), 14., Tone::Muted).top(6.));
        }
        body.push(match self.updating {
            Some(n) => text(format!("{}{n}%", l("正在下载更新… ", "Downloading the update… ")), 14., Tone::Violet).top(10.),
            None => wrap(vec![
                primary(l("立即更新", "Update now"), App::install_update).top(8.),
                button(l("稍后", "Later"), App::later_release).margin(6., 8., 6., 0.),
            ]),
        });
        let x = if page == "account" { 0. } else { 12. };
        Some(card(col(body), 12.).margin(x, 8., x, 0.))
    }
}

pub fn epoch(a: &App) -> u64 {
    a.epoch.load(Relaxed)
}

#[cfg(test)]
#[path = "pages.rs"]
mod pages;
