//! The desktop window of hahascale. It shows and changes the connection of the background service.
mod exits;
mod home;
mod link;
mod ping;
mod settings;
mod shares;
mod signin;
mod transfer;
mod tray;
mod ui;

use gtk::{gdk, gio, glib, prelude::*, Widget};
use hahascale::{
    account::Preferences,
    api::{self, Control, Device, Fail, SITE},
    session,
    text::{self, L},
};
use hahascale_serve::release::Source;
use link::Status;
use serde_json::json;
use std::{
    cell::{Cell, RefCell},
    collections::HashSet,
    path::PathBuf,
    rc::Rc,
    sync::Arc,
    time::{Duration, Instant},
};
use ui::{Look, Tint};

// Compilers put this into every ARM program, zig does not. It may change no register but r0.
#[cfg(target_arch = "arm")]
std::arch::global_asm!(
    ".arm",
    ".globl __aeabi_read_tp",
    ".hidden __aeabi_read_tp",
    ".type __aeabi_read_tp, %function",
    "__aeabi_read_tp:",
    "mrc p15, 0, r0, c13, c0, 3",
    "bx lr",
);

/// Runs after every change of the status or the devices, as long as its page is open.
pub type Live = Rc<dyn Fn(&App)>;
pub fn live(action: impl Fn(&App) + 'static) -> Live {
    Rc::new(action)
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Page {
    Start,
    Login,
    Code,
    Locked,
    Home,
    Account,
    Shares,
}
/// How the main page uses the window.
#[derive(Clone, Copy, PartialEq, Default)]
pub struct Layout {
    pub wide: bool,
    pub rail: bool,
    /// The path of a device goes under its name.
    pub below: bool,
    /// Width of the details.
    split: i32,
}
/// A card over the page.
#[derive(Clone)]
pub struct Sheet {
    pub kind: &'static str,
    /// Where the way back leads, for a sheet that several pages open.
    pub parent: &'static str,
    holder: gtk::EventBox,
    panel: gtk::EventBox,
    head: gtk::Box,
    scroll: gtk::ScrolledWindow,
    back: Live,
    refresh: Option<fn(&App)>,
    live: Vec<Live>,
}

pub struct State {
    pub page: Page,
    /// Changes with every page, so that a late answer does not show on another one.
    pub visit: u64,
    pub status: Status,
    pub rows: Vec<Device>,
    pub shared: Vec<Device>,
    /// The device list could not be read.
    pub stale: bool,
    pub api: Option<Arc<Control>>,
    pub preferences: Option<Preferences>,
    pub busy: bool,
    /// The settings are being read.
    pub syncing: bool,
    /// The received shares are shown.
    pub incoming: bool,
    pub theme: String,
    pub home: home::Home,
    pub ping: ping::Ping,
    release: Option<(String, [String; 2])>,
    /// The user asked for the update of the notice.
    updating: bool,
    checking: bool,
    /// The last look for an update of this run.
    checked: Option<Instant>,
    page_live: Vec<Live>,
    pub loaded: Option<Instant>,
}

pub struct App {
    pub window: gtk::ApplicationWindow,
    pub folder: PathBuf,
    pub s: RefCell<State>,
    overlay: gtk::Overlay,
    base: gtk::Box,
    notice: gtk::Box,
    toast: gtk::Label,
    /// Floats above everything, like the notices of Android.
    bubble: gtk::Box,
    /// Changes with every message, so that an earlier one does not hide the next.
    said: Cell<u64>,
    /// The details beside the list, on a wide window.
    pub split: RefCell<Option<gtk::Box>>,
    pub sheet: RefCell<Option<Sheet>>,
    dialog: RefCell<Option<gtk::EventBox>>,
    /// Pages with a limited width.
    clamps: RefCell<Vec<(Widget, i32)>>,
    pub layout: Cell<Layout>,
    noted: Cell<bool>,
    asking: Cell<bool>,
    loading: Cell<bool>,
    fitting: Cell<bool>,
    /// The settings behind a sheet are older than the connection.
    behind: Cell<bool>,
    pub cancel: RefCell<Option<std::os::unix::net::UnixStream>>,
}

thread_local!(static APP: RefCell<Option<Rc<App>>> = const { RefCell::new(None) });
fn found() -> Option<Rc<App>> {
    APP.with_borrow(Clone::clone)
}
pub fn app() -> Rc<App> {
    found().expect("the window exists before anything uses it")
}
/// Run on the thread of the window, from any thread.
pub fn post(action: impl FnOnce(&App) + Send + 'static) {
    glib::idle_add_once(move || {
        if let Some(app) = found() {
            action(&app);
        }
    });
}
/// Run job on another thread and then the rest here.
pub fn work<T: Send + 'static>(job: impl FnOnce() -> T + Send + 'static, then: impl FnOnce(&App, T) + 'static) {
    glib::MainContext::default().spawn_local(async move {
        if let (Ok(value), Some(app)) = (gio::spawn_blocking(job).await, found()) {
            then(&app, value);
        }
    });
}

impl App {
    pub fn get<T>(&self, read: impl FnOnce(&State) -> T) -> T {
        read(&self.s.borrow())
    }
    pub fn set(&self, change: impl FnOnce(&mut State)) {
        change(&mut self.s.borrow_mut());
    }
    pub fn api(&self) -> Option<Arc<Control>> {
        self.get(|s| s.api.clone())
    }

    // -- pages ---------------------------------------------------------------
    pub fn show_page(&self, page: Page, body: &impl IsA<Widget>, live: Vec<Live>) {
        self.close_sheet();
        self.clamps.borrow_mut().clear();
        self.split.replace(None);
        self.end_progress();
        self.set(|s| {
            s.page = page;
            s.visit += 1;
            s.page_live = live;
        });
        ui::clear(&self.base);
        self.base.pack_start(body, true, true, 0);
        self.base.show_all();
        self.show_release();
        self.refresh_live();
        // No button starts with the keyboard outline.
        self.window.set_focus(None::<&Widget>);
    }
    pub fn clamp(&self, widget: &impl IsA<Widget>, width: i32) {
        widget.set_halign(gtk::Align::Center);
        self.clamps.borrow_mut().push((widget.clone().upcast(), width));
        self.fit_later();
    }
    pub fn close_sheet(&self) {
        self.stop_ping();
        if let Some(sheet) = self.sheet.take() {
            self.set(|s| s.visit += 1);
            // SAFETY: the sheet is out of use, and its updates went with it.
            unsafe { sheet.holder.destroy() };
        }
    }
    /// A new sheet takes the place of the former. It keeps the position when it shows the same page again.
    pub fn open_sheet(
        &self, kind: &'static str, title: &str, body: gtk::Box, live: Vec<Live>,
        back: impl Fn(&App) + 'static, refresh: Option<fn(&App)>,
    ) {
        let offset = self.sheet.borrow().as_ref().filter(|s| s.kind == kind).and_then(|s| ui::bar(&s.scroll)).map(|b| b.value());
        self.close_sheet();
        self.end_progress();
        let mut tools = Vec::new();
        if let Some(refresh) = refresh {
            tools.push(ui::icon_button("refresh", L("刷新", "Refresh"), Tint::Muted, move || refresh(&app())).any());
        }
        tools.push(ui::icon_button("close", L("关闭", "Close"), Tint::Muted, || app().back()).any());
        let head = ui::row(ui::label(title, 22, Tint::Ink, true).any(), tools).gap(16, 0);
        let scroll = ui::scroll(&body.gap(0, 16));
        let inside = ui::stack(vec![head.clone().any()]);
        inside.pack_start(&scroll, true, true, 0);
        let panel = gtk::EventBox::new();
        panel.add(&ui::card(inside.any(), "sheet", 20, 0).any());
        panel.set_halign(gtk::Align::Center);
        panel.connect_button_release_event(|_, _| glib::Propagation::Stop);
        let holder = gtk::EventBox::new().class("scrim");
        holder.add(&panel);
        holder.connect_button_release_event(|_, _| {
            app().back();
            glib::Propagation::Stop
        });
        scroll.child().into_iter().for_each(|c| {
            c.connect_size_allocate(|_, _| {
                if let Some(app) = found() {
                    app.fit_later();
                }
            });
        });
        ui::start_at(&scroll, offset.unwrap_or(0.0));
        self.overlay.add_overlay(&holder);
        self.overlay.reorder_overlay(&self.bubble, -1);
        holder.show_all();
        *self.sheet.borrow_mut() = Some(Sheet {
            kind, parent: "", holder, panel, head, scroll: scroll.clone(), back: Rc::new(back), refresh, live,
        });
        self.fit();
        self.refresh_live();
        self.window.set_focus(None::<&Widget>);
    }
    pub fn sheet_is(&self, kind: &str) -> bool {
        self.sheet.borrow().as_ref().is_some_and(|s| s.kind == kind)
    }
    /// Escape, the close button and a click beside a card.
    pub fn back(&self) {
        let back = self.sheet.borrow().as_ref().map(|s| s.back.clone());
        match back {
            _ if self.get(|s| s.busy) => {}
            Some(back) => {
                back(self);
                if self.sheet.borrow().is_none() && self.behind.take() && self.get(|s| s.page) == Page::Account {
                    self.show_account();
                }
            }
            None if matches!(self.get(|s| s.page), Page::Account | Page::Shares) => self.home(),
            None => {}
        }
    }
    pub fn message(&self, text: &str) {
        self.said.set(self.said.get() + 1);
        self.toast.set_text(text);
        self.bubble.show_if(!text.is_empty());
        if !text.is_empty() {
            // The width of the text, up to that of the bubble.
            let most = (self.window.size().0 - 32).min(380) - 40;
            let natural = self.toast.create_pango_layout(Some(text)).pixel_size().0 + 2;
            self.toast.set_size_request(natural.min(most), -1);
            self.fade(0.0, 1.0, 150, |_| ());
        }
        self.time_message();
    }
    /// Progress ("…") stays until it is replaced or the page changes. A notice of a hidden window waits.
    fn time_message(&self) {
        let text = self.toast.text();
        if text.is_empty() || text.ends_with('…') || !self.window.is_visible() {
            return;
        }
        let (said, time) = (self.said.get(), (2000 + 40 * text.chars().count() as u64).min(8000));
        glib::timeout_add_local_once(Duration::from_millis(time), move || {
            let app = app();
            if app.said.get() == said && app.window.is_visible() {
                app.fade(1.0, 0.0, 200, |app| app.message(""));
            }
        });
    }
    fn fade(&self, from: f64, to: f64, time: u64, then: fn(&App)) {
        let (said, start) = (self.said.get(), Instant::now());
        self.bubble.set_opacity(from);
        glib::timeout_add_local(Duration::from_millis(16), move || {
            let app = app();
            if app.said.get() != said {
                return glib::ControlFlow::Break;
            }
            let part = (start.elapsed().as_millis() as f64 / time as f64).min(1.0);
            app.bubble.set_opacity(from + (to - from) * part);
            if part < 1.0 {
                return glib::ControlFlow::Continue;
            }
            then(&app);
            glib::ControlFlow::Break
        });
    }
    fn end_progress(&self) {
        if self.toast.text().ends_with('…') {
            self.message("");
        }
    }
    pub fn toast_text(&self) -> String {
        self.toast.text().into()
    }
    pub fn says(&self, text: &str) -> bool {
        self.toast.text() == text
    }
    pub fn refresh_live(&self) {
        let sheet = self.sheet.borrow().as_ref().map(|s| s.live.clone()).unwrap_or_default();
        for action in self.get(|s| s.page_live.clone()).into_iter().chain(sheet) {
            action(self);
        }
    }

    fn fit_later(&self) {
        if !self.fitting.replace(true) {
            glib::idle_add_local_once(|| {
                if let Some(app) = found() {
                    app.fitting.set(false);
                    app.fit();
                }
            });
        }
    }
    /// GTK has neither a greatest width nor the height of wrapped text in a scrolled area.
    pub fn fit(&self) {
        let (width, height) = self.window.size();
        let wide = width >= 760 && height >= 440;
        let rail = wide || width >= 540 && height < 440;
        let room = width - 32 - if wide { 110 } else if rail { 92 } else { 0 };
        let split = if wide { (f64::from(room) / 2.05) as i32 - 16 } else { 0 };
        let row = if wide { room - split - 16 } else { room } - 50 - 31;
        let layout = Layout { wide, rail, below: row < 249, split };
        if let Some(panel) = self.split.borrow().as_ref() {
            panel.set_size_request(split, -1);
        }
        for (widget, most) in self.clamps.borrow().iter() {
            widget.set_size_request((*most).min(width - 48), -1);
        }
        if let Some(sheet) = self.sheet.borrow().as_ref() {
            let outer = (width - 24).min(490);
            let inner = outer - 40;
            sheet.panel.set_size_request(outer, -1);
            sheet.panel.set_valign(if wide { gtk::Align::Center } else { gtk::Align::End });
            if let Some(card) = sheet.panel.child() {
                card.switch_class("wide", wide);
            }
            let tall = |w: &Widget, width| if w.is_visible() { w.preferred_height_for_width(width).1 } else { 0 };
            let room = height - 12 - 16 - tall(sheet.head.upcast_ref(), inner);
            let need = sheet.scroll.child().map_or(0, |c| {
                let need = tall(&c, inner);
                if need > room { tall(&c, inner - 10) } else { need }
            });
            let now = need.min(room).max(1);
            if sheet.scroll.min_content_height() != now {
                sheet.scroll.set_max_content_height(-1);
                sheet.scroll.set_min_content_height(now);
            }
        }
        let old = self.layout.replace(layout);
        if old != (Layout { split: old.split, ..layout }) && self.get(|s| s.page) == Page::Home {
            glib::idle_add_local_once(|| {
                let app = app();
                if app.get(|s| s.page) == Page::Home && app.sheet.borrow().is_none() {
                    app.home();
                }
            });
        }
    }

    /// Ask before something that cannot be taken back lightly.
    pub fn approve(&self, words: &str, title: Option<&str>, yes: impl Fn(&App) + 'static) {
        self.close_dialog();
        let title = title.unwrap_or(L("请确认", "Confirm"));
        let head = ui::row(
            ui::label(title, 22, Tint::Ink, true).any(),
            vec![ui::icon_button("close", L("取消", "Cancel"), Tint::Muted, || app().close_dialog()).any()],
        );
        let accept = ui::main_button(L("确认", "Confirm"), move || {
            let app = app();
            app.close_dialog();
            yes(&app);
        }).least(-1, 46);
        let body = ui::stack(vec![head.any(), ui::label(words, 15, Tint::Muted, false).gap(8, 20).any(), accept.clone().any()]);
        let panel = gtk::EventBox::new();
        panel.add(&ui::card(body.any(), "sheet", 20, 16));
        panel.set_valign(gtk::Align::End);
        panel.set_halign(gtk::Align::Center);
        panel.set_size_request((self.window.size().0 - 24).min(490), -1);
        panel.connect_button_release_event(|_, _| glib::Propagation::Stop);
        let holder = gtk::EventBox::new().class("scrim");
        holder.add(&panel);
        holder.connect_button_release_event(|_, _| {
            app().close_dialog();
            glib::Propagation::Stop
        });
        self.overlay.add_overlay(&holder);
        holder.show_all();
        *self.dialog.borrow_mut() = Some(holder);
        accept.grab_focus();
        self.reveal();
    }
    fn close_dialog(&self) {
        if let Some(dialog) = self.dialog.take() {
            // SAFETY: nothing else refers to the closed dialog.
            unsafe { dialog.destroy() };
        }
    }

    pub fn copy(&self, value: &str) {
        clipboard(value);
        self.message(&(L("已复制  ", "Copied  ").to_string() + value));
    }
    pub fn open(&self, url: &str) {
        if gtk::show_uri_on_window(Some(&self.window), url, gtk::current_event_time()).is_err() {
            self.message(&(L("无法打开浏览器，请访问 ", "Could not open the browser. Visit ").to_string() + url));
        }
    }
    pub fn open_web(&self, route: &str) {
        self.open(&format!("{SITE}{route}"));
    }

    // -- status --------------------------------------------------------------
    pub fn poll(&self) {
        if self.asking.replace(true) {
            return;
        }
        work(link::status, |app, status| {
            app.asking.set(false);
            app.apply(status);
        });
    }
    /// The one place that decides which main page is right.
    pub fn apply(&self, status: Status) {
        let before = self.get(|s| s.status.clone());
        let (signed, mine) = (status.signed(), status.mine());
        let state = status.state.clone();
        let other = status.user != before.user;
        self.set(|s| {
            s.status = status;
            if !signed || other {
                (s.api, s.preferences, s.loaded) = (None, None, None);
                s.rows.clear();
                s.shared.clear();
            }
        });
        self.updated(before.updating);
        let (page, busy) = self.get(|s| (s.page, s.busy));
        if busy {
            return;
        }
        let (now, was) = (state == "on", before.state == "on");
        let (note, news) = self.get(|s| (s.status.note.clone(), s.status.notes != before.notes && !before.state.is_empty()));
        let first = before.state.is_empty();
        match (signed, mine) {
            (false, _) if !matches!(page, Page::Login | Page::Code) => {
                let note = self.get(|s| s.status.note.clone());
                self.login(&note);
            }
            (false, _) => {}
            (true, false) if page != Page::Locked => self.locked(),
            (true, false) => {}
            (true, true) => {
                if self.api().is_none() {
                    self.fetch_login();
                }
                let kind = self.sheet.borrow().as_ref().map(|s| s.kind);
                let entry = matches!(page, Page::Start | Page::Login | Page::Code | Page::Locked);
                // The settings stay in front when the connection comes and goes.
                let settings = page == Page::Account;
                if entry || now != was && !settings || page == Page::Home && kind.is_none() && state != before.state {
                    self.home();
                }
                if first && state == "down" && self.get(|s| s.status.wants && s.status.retry) {
                    self.reconnect(); // The window ended the connection when it quit.
                }
                if settings && now != was {
                    match kind {
                        None if now => self.show_account(), // Reads what could not be read before.
                        None | Some("vpn" | "options" | "network") => self.redraw_options(),
                        _ => self.behind.set(true),
                    }
                }
                if settings && now && !was {
                    self.message(L("已重新连接。", "Reconnected."));
                } else if state == "connecting" && before.state != "connecting" {
                    self.message(L("正在重新连接…", "Reconnecting…"));
                } else if before.state == "connecting" {
                    self.end_progress();
                }
            }
        }
        if news && signed && mine && !note.is_empty() {
            self.message(&note);
        }
        let due = self.get(|s| s.loaded.is_none_or(|at| at.elapsed() > Duration::from_secs(8)));
        if signed && mine && state == "on" && (due || before.state != "on") {
            self.load_devices();
        }
        if self.get(|s| s.status != before) {
            self.refresh_live();
            tray::update(self);
        }
    }
    fn fetch_login(&self) {
        if self.loading.replace(true) {
            return;
        }
        work(link::login, |app, login| {
            app.loading.set(false);
            if let Some(login) = login.filter(|l| l.username == app.get(|s| s.status.user.clone())) {
                let api = Control::new();
                api.restore(&login);
                app.set(|s| s.api = Some(Arc::new(api)));
                app.load_devices();
            }
        });
    }
    pub fn load_devices(&self) {
        let Some(api) = self.api() else { return };
        if !self.get(|s| s.status.on()) || self.loading.replace(true) {
            return;
        }
        let ip = self.get(|s| s.status.ip.clone());
        self.set(|s| s.loaded = Some(Instant::now()));
        work(
            move || {
                let rows = api.devices().map(|rows| session::split(rows, &api.username(), &api.account(), &ip));
                (api, rows)
            },
            |app, (api, rows)| {
                app.loading.set(false);
                if !app.api().is_some_and(|a| Arc::ptr_eq(&a, &api)) {
                    return;
                }
                if api.expired() {
                    // The service may have a newer sign-in, or it finds out as well.
                    app.set(|s| s.api = None);
                    return;
                }
                let failed = L("更新列表失败，已暂停 Ping。", "Refresh failed. Ping paused.");
                if rows.is_err() {
                    app.message(failed);
                } else if app.says(failed) {
                    app.message("");
                }
                app.set(|s| {
                    s.stale = rows.is_err();
                    if let Ok((own, shared)) = rows {
                        (s.rows, s.shared) = (own, shared);
                    }
                });
                app.refresh_live();
            },
        );
    }

    /// Send a request to the service, show progress and then the new status.
    pub fn request(&self, request: serde_json::Value, progress: &str, then: impl FnOnce(&App) + 'static) {
        if self.get(|s| s.busy) {
            return;
        }
        self.busy(true);
        self.message(progress);
        work(
            move || (link::ask(request), link::status()),
            |app, (result, status)| {
                app.busy(false);
                app.message("");
                let failed = result.err();
                app.apply(status);
                match failed {
                    None => then(app),
                    Some(e) => app.fail(&e),
                }
            },
        );
    }
    pub fn fail(&self, error: &Fail) {
        if let Fail::Problem(message) = error {
            self.message(message);
        }
    }
    /// The page may be used although something runs.
    pub fn unlock(&self) {
        self.base.set_sensitive(true);
    }
    pub fn busy(&self, on: bool) {
        self.set(|s| s.busy = on);
        self.base.set_sensitive(!on);
        tray::update(self);
        if let Some(sheet) = self.sheet.borrow().as_ref() {
            sheet.scroll.set_sensitive(!on);
        }
    }

    // -- account data --------------------------------------------------------
    /// Read something for the page in front. A late answer is dropped.
    pub fn read<T: Send + 'static>(
        &self, job: impl FnOnce(&Control) -> Result<T, Fail> + Send + 'static, then: impl FnOnce(&App, T) + 'static,
    ) {
        let Some(api) = self.api() else {
            return self.message(L("连接暂不可用，请刷新重试。", "Unavailable. Refresh to retry."));
        };
        let visit = self.get(|s| s.visit);
        work(
            move || (job(&api), api),
            move |app, (result, api)| {
                if api.expired() {
                    app.set(|s| s.api = None);
                }
                if visit == app.get(|s| s.visit) {
                    match result {
                        Ok(value) => then(app, value),
                        Err(_) => {
                            app.synced();
                            app.message(L("暂时无法读取账号数据，请刷新重试。", "Could not load account data. Refresh to retry."));
                        }
                    }
                }
            },
        );
    }
    /// Change something. The page is locked until the server answers.
    pub fn save(&self, job: impl FnOnce(&Control) -> Result<(), Fail> + Send + 'static, then: impl FnOnce(&App) + 'static) {
        let Some(api) = self.api() else {
            return self.message(L("登录不可用，请重新连接。", "Reconnect to continue."));
        };
        if self.get(|s| s.busy) {
            return;
        }
        self.busy(true);
        self.message(L("正在保存…", "Saving…"));
        let visit = self.get(|s| s.visit);
        work(
            move || (job(&api), api),
            move |app, (result, api)| {
                app.busy(false);
                app.message("");
                if api.expired() {
                    app.set(|s| s.api = None);
                }
                if visit != app.get(|s| s.visit) {
                    return app.set(|s| s.preferences = None);
                }
                match result {
                    Ok(()) => then(app),
                    Err(_) => app.message(L("未能确认更改，请刷新后重试。", "Change not confirmed. Refresh and try again.")),
                }
            },
        );
    }

    // -- updates -------------------------------------------------------------
    pub fn check_release(&self, manual: bool) {
        // Every start looks once, and a program that keeps running looks again after six hours.
        let recent = self.get(|s| s.checked.is_some_and(|at| at.elapsed() < Duration::from_secs(6 * 3600)));
        if !manual && (recent || !self.window.is_visible() || !self.update_check()) || self.get(|s| s.checking || s.updating) {
            return;
        }
        self.set(|s| {
            s.checking = true;
            s.checked = Some(Instant::now());
        });
        if manual {
            self.message(L("正在检查更新…", "Checking for updates…"));
        }
        let source = self.update_source();
        let look = move || api::latest_release(source).map(|v| v.map(|v| (v, api::release_words())));
        work(look, move |app, found| {
            app.set(|s| s.checking = false);
            if source != app.update_source() {
                // Chosen anew in the meantime.
                app.set(|s| s.checked = None);
                return app.check_release(manual);
            }
            if manual {
                app.message(match &found {
                    None => L("暂时无法检查更新，请稍后重试。", "Couldn't check for updates. Try again later."),
                    Some(None) => L("已是最新版本。", "You're up to date."),
                    Some(Some(_)) => "",
                });
            }
            if let Some(found) = found {
                app.set(|s| s.release = found);
                app.show_release();
            }
        });
    }
    pub fn update_check(&self) -> bool {
        text::read(&self.folder, "update-check.txt", 8).is_none_or(|v| v.trim() != "0")
    }
    pub fn update_source(&self) -> Source {
        Source::parse(&text::read(&self.folder, "update-source.txt", 8).unwrap_or_default())
    }
    pub fn set_update_source(&self, source: Source) {
        let saved = text::write(&self.folder, "update-source.txt", Some(source.word()));
        if saved {
            self.set(|s| (s.release, s.checked) = (None, None));
        }
        self.draw_settings();
        if saved {
            self.check_release(false);
        } else {
            self.message(L("无法保存设置。", "Could not save the setting."));
        }
    }
    /// The service downloads and installs it, and starts again with the new version.
    fn install_update(&self) {
        if !self.get(|s| s.status.state != "none" && s.status.mine()) {
            return self.message(L("请在终端运行 sudo hahascale update。", "Run sudo hahascale update in a terminal."));
        }
        self.set(|s| s.updating = true);
        self.show_release();
        let request = json!({"do": "update", "source": self.update_source().word()});
        work(move || link::ask(request), |app, reply| {
            if let Err(e) = reply {
                app.set(|s| s.updating = false);
                app.show_release();
                if let Fail::Problem(e) = e {
                    app.message(&e);
                }
            }
        });
    }
    /// After an update this window goes on as the new program.
    fn updated(&self, before: bool) {
        let (version, running, asked) = self.get(|s| (s.status.version.clone(), s.status.updating, s.updating));
        let replaced = || std::fs::read_link("/proc/self/exe").is_ok_and(|p| p.to_string_lossy().ends_with(" (deleted)"));
        if !version.is_empty() && version != api::VERSION && replaced() {
            use std::os::unix::process::CommandExt;
            let mut next = std::process::Command::new(link::program().with_file_name("hahascale-window"));
            if !self.window.is_visible() {
                next.arg("--background");
            }
            let _ = next.exec();
        }
        if asked && before && !running && version == api::VERSION {
            self.set(|s| (s.updating, s.release, s.checked) = (false, None, Some(Instant::now())));
            self.show_release();
            self.message(L("更新没有完成，请检查网络后重试，或在终端运行 sudo hahascale update。", "The update did not finish. Check your connection and try again, or run sudo hahascale update in a terminal."));
        }
    }
    pub fn set_update_check(&self) {
        let on = !self.update_check();
        let saved = text::write(&self.folder, "update-check.txt", Some(if on { "1" } else { "0" }));
        if saved && !on {
            self.set(|s| s.release = None);
        }
        self.draw_settings();
        if !saved {
            self.message(L("无法保存设置。", "Could not save the setting."));
        } else if on {
            self.check_release(false);
        }
    }
    /// Only inside the page. It never takes the focus or opens a hidden window.
    fn show_release(&self) {
        ui::clear(&self.notice);
        let (page, release) = self.get(|s| (s.page, s.release.clone()));
        let Some((release, words)) = release.filter(|_| matches!(page, Page::Login | Page::Home | Page::Account)) else { return };
        let title = L("有新版本  ·  hahascale ", "Update available  ·  hahascale ").to_string() + &release;
        let later = |app: &App| {
            app.set(|s| {
                s.release = None;
                s.checked = Some(Instant::now());
            });
            app.show_release();
        };
        let update = ui::main_button(L("立即更新", "Update now"), || app().install_update());
        let wait = ui::soft_button(L("稍后", "Later"), move || later(&app()));
        // Outside the scrolled page, so the narrowest line decides how tall the window has to be.
        let wide = |label: gtk::Label| {
            label.set_width_chars(30);
            label
        };
        let mut body = vec![wide(ui::label(&title, 15, Tint::Ink, true)).any()];
        let words = &words[usize::from(!text::chinese())];
        if !words.is_empty() {
            body.push(wide(ui::label(words, 14, Tint::Muted, false)).gap(6, 0).any());
        }
        body.push(if self.get(|s| s.updating) {
            wide(ui::label(L("正在下载并安装更新…", "Downloading and installing the update…"), 14, Tint::Violet, false)).gap(10, 0).any()
        } else {
            ui::beside(update.after(6).any(), wait.any()).gap(8, 0).any()
        });
        let body = ui::stack(body);
        self.notice.add(&ui::card(body.any(), "plaincard", 14, 14).side(16).gap(8, 12));
        self.notice.show_all();
    }

    // -- window --------------------------------------------------------------
    pub fn reveal(&self) {
        self.window.show();
        self.window.deiconify();
        self.window.present();
        self.poll();
        self.time_message();
    }
    fn hide(&self) {
        if let Some(link) = self.cancel.take() {
            let _ = link.shutdown(std::net::Shutdown::Both);
        }
        if !tray::shown() {
            // Without a tray there is no way to end the connection from here, so it stays.
            return self.leave();
        }
        // A hidden test must not run on.
        if self.sheet_is("ping") {
            self.home();
        }
        if self.get(|s| s.page == Page::Login && !s.busy) {
            self.login("");
        }
        self.window.hide();
        if !self.noted.replace(true) {
            let note = gio::Notification::new("hahascale");
            note.set_body(Some(L(
                "已转到后台。单击图标打开，右键退出。",
                "Running in the background. Click to open, right-click to quit.",
            )));
            if let Some(owner) = self.window.application() {
                owner.send_notification(Some("background"), &note);
            }
        }
    }
    /// Quitting ends the connection. The sign-in stays, and the next start connects again.
    pub fn quit(&self) {
        let ends = self.get(|s| s.status.signed() && s.status.mine() && s.status.state != "down");
        if !ends {
            return self.leave();
        }
        self.stop_ping();
        self.busy(true);
        self.window.hide();
        work(|| link::ask(serde_json::json!({"do": "down", "rest": true})), |app, _| app.leave());
    }
    fn leave(&self) {
        self.stop_ping();
        if let Some(owner) = self.window.application() {
            owner.quit();
        }
    }
    pub fn apply_theme(&self, choice: &str) {
        let choice = if matches!(choice, "light" | "dark") { choice } else { "system" };
        self.set(|s| s.theme = choice.into());
        ui::set_light(match choice {
            "light" => true,
            "dark" => false,
            _ => system_light(),
        });
    }
}

pub fn clipboard(value: &str) {
    gtk::Clipboard::get(&gdk::SELECTION_CLIPBOARD).set_text(value);
}
fn system_light() -> bool {
    let Some(settings) = gtk::Settings::default() else { return false };
    let scheme = gio::SettingsSchemaSource::default()
        .and_then(|s| s.lookup("org.gnome.desktop.interface", true))
        .filter(|s| s.has_key("color-scheme"))
        .map(|_| gio::Settings::new("org.gnome.desktop.interface").string("color-scheme"));
    let theme = settings.gtk_theme_name().unwrap_or_default().to_lowercase();
    !(scheme.is_some_and(|s| s == "prefer-dark") || settings.is_gtk_application_prefer_dark_theme() || theme.contains("dark"))
}
/// Several sorted sets of rows show each address once.
pub fn unique<'a>(rows: impl Iterator<Item = &'a Device>) -> Vec<&'a Device> {
    let mut seen = HashSet::new();
    rows.filter(|d| seen.insert(&d.ip)).collect()
}

fn build(owner: &gtk::Application) {
    let folder = text::data_folder();
    text::load(&folder);
    let window = gtk::ApplicationWindow::new(owner);
    window.set_title("hahascale");
    window.set_default_size(468, 730);
    window.set_size_request(396, 480);
    let icons: Vec<_> = [16, 32, 48, 128]
        .iter()
        .filter_map(|n| gdk::pixbuf_get_from_surface(&*ui::app_icon(*n)?, 0, 0, *n, *n))
        .collect();
    window.set_icon_list(&icons);
    let base = gtk::Box::new(gtk::Orientation::Vertical, 0);
    let notice = gtk::Box::new(gtk::Orientation::Vertical, 0);
    let toast = gtk::Label::new(None);
    toast.set_line_wrap(true);
    toast.set_line_wrap_mode(gtk::pango::WrapMode::WordChar);
    toast.set_justify(gtk::Justification::Center);
    let bubble = gtk::Box::new(gtk::Orientation::Vertical, 0).class("bubble").side(16).gap(0, 28);
    bubble.add(&toast);
    bubble.set_halign(gtk::Align::Center);
    bubble.set_valign(gtk::Align::End);
    bubble.show_if(false);
    let all = ui::stack(vec![]);
    all.pack_start(&base, true, true, 0);
    all.pack_start(&notice, false, false, 0);
    // What follows the width of the window must not keep it from getting smaller.
    let free = gtk::ScrolledWindow::new(gtk::Adjustment::NONE, gtk::Adjustment::NONE);
    free.set_policy(gtk::PolicyType::External, gtk::PolicyType::Never);
    free.add(&all);
    let overlay = gtk::Overlay::new();
    overlay.add(&free);
    overlay.add_overlay(&bubble);
    overlay.set_overlay_pass_through(&bubble, true);
    // Not on the window itself: some desktops have GTK draw the title bar inside it.
    let view = gtk::Box::new(gtk::Orientation::Vertical, 0).class("haha view");
    view.pack_start(&overlay, true, true, 0);
    window.add(&view);
    let theme = text::read(&folder, "ui-theme.txt", 16).unwrap_or_default();
    let app = Rc::new(App {
        window: window.clone(),
        s: RefCell::new(State {
            page: Page::Start,
            visit: 0,
            status: Status::default(),
            rows: vec![],
            shared: vec![],
            stale: false,
            api: None,
            preferences: None,
            busy: false,
            syncing: false,
            incoming: false,
            theme: String::new(),
            home: home::Home::default(),
            ping: ping::Ping::new(&folder),
            release: None,
            updating: false,
            checking: false,
            checked: None,
            page_live: vec![],
            loaded: None,
        }),
        folder,
        overlay: overlay.clone(),
        base,
        notice,
        toast,
        bubble,
        said: Cell::new(0),
        split: RefCell::default(),
        sheet: RefCell::default(),
        dialog: RefCell::default(),
        clamps: RefCell::default(),
        layout: Cell::default(),
        noted: Cell::new(false),
        asking: Cell::new(false),
        loading: Cell::new(false),
        fitting: Cell::new(false),
        behind: Cell::new(false),
        cancel: RefCell::default(),
    });
    APP.set(Some(app.clone()));
    app.apply_theme(theme.trim());
    app.show_page(Page::Start, &ui::centered(L("正在连接后台服务…", "Contacting the background service…"), 15, Tint::Muted, false), vec![]);
    view.show_all();
    window.connect_size_allocate(|_, _| {
        if let Some(app) = found() {
            app.fit_later();
        }
    });
    window.connect_delete_event(|_, _| {
        crate::app().hide();
        glib::Propagation::Stop
    });
    // Minimizing goes to the tray too.
    window.connect_window_state_event(|_, event| {
        let small = gdk::WindowState::ICONIFIED;
        if event.changed_mask().contains(small) && event.new_window_state().contains(small) && tray::shown() {
            crate::app().hide();
        }
        glib::Propagation::Proceed
    });
    window.connect_is_active_notify(|w| {
        if w.is_active() {
            crate::app().check_release(false);
            crate::app().share_language();
        }
    });
    window.connect_key_press_event(|_, event| {
        let app = crate::app();
        let key = event.keyval();
        if key == gdk::keys::constants::Escape {
            if app.dialog.borrow().is_some() {
                app.close_dialog();
            } else {
                app.back();
            }
        } else if key == gdk::keys::constants::F5 {
            let refresh = app.sheet.borrow().as_ref().map(|s| s.refresh);
            match refresh {
                Some(Some(refresh)) => refresh(&app),
                None if app.get(|s| s.page) == Page::Account => app.show_account(),
                None => app.load_devices(),
                _ => {}
            }
        } else {
            return glib::Propagation::Proceed;
        }
        glib::Propagation::Stop
    });
    tray::start();
    app.poll();
    let ticks = Cell::new(0u32);
    glib::timeout_add_local(Duration::from_millis(1500), move || {
        let app = crate::app();
        ticks.set(ticks.get().wrapping_add(1));
        if app.window.is_visible() || ticks.get() % 6 == 0 {
            app.poll();
        }
        glib::ControlFlow::Continue
    });
}

fn main() -> glib::ExitCode {
    if std::env::args().any(|a| a == "--version") {
        println!("{}", api::VERSION);
        return glib::ExitCode::SUCCESS;
    }
    ui::bring_font();
    // GTK ends the program where libGL is missing, and this window does not use it.
    std::env::set_var("GDK_GL", "disable");
    glib::set_prgname(Some("hahascale"));
    glib::set_application_name("hahascale");
    let owner = gtk::Application::new(Some("cc.cd.haha2.hahascale"), gio::ApplicationFlags::HANDLES_COMMAND_LINE);
    owner.connect_startup(|_| std::env::remove_var("GDK_GL"));
    owner.connect_command_line(|owner, line| {
        let words = line.arguments();
        let has = |name: &str| words.iter().any(|w| w == name);
        if has("--quit") {
            match found() {
                Some(app) => app.quit(),
                None => owner.quit(),
            }
            return 0;
        }
        let first = found().is_none();
        if first {
            build(owner);
        }
        if !has("--background") {
            app().reveal();
        } else if first {
            // Without a tray there would be no way back to a hidden window.
            glib::timeout_add_local_once(Duration::from_secs(5), || {
                let app = app();
                if !tray::shown() && !app.window.is_visible() {
                    app.window.iconify();
                    app.window.show();
                }
            });
        }
        0
    });
    owner.run()
}
