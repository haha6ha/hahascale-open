//! Settings and their sheets. All of them work offline except the choices
//! that the server keeps.
use crate::{
    api::{Api, Res, DURATIONS},
    app::*,
    exit::address,
    gfx::Tone,
    json::Json,
    lang::{self, l, Choice},
    link::flow,
    session::{DirectShare, Session},
    store::{Reconnect, Theme, DELAYS, SITE},
    ui::*,
};
use hahascale_serve::release::Source;
use std::{rc::Rc, sync::Arc, time::Duration};

/// Settings kept by the server, and how the open sheets were reached.
#[derive(Default)]
pub struct Prefs {
    pub loaded: Option<Json>,
    pub saving: bool,
    syncing: bool,
    delays: bool,
    network_from_home: bool,
    vpn_from: &'static str,
    direct_from: &'static str,
}
const PAGE: usize = 20;

// ---- shared looks ----

pub fn group(rows: Vec<Node>) -> Node {
    col(rows).back(Tone::Surface).line(Tone::Stroke).radius(16.).pad(16., 12.).bottom(12.)
}
pub fn option(title: impl Into<String>, detail: impl Into<String>, f: impl Fn(&mut App) + 'static) -> Node {
    let (title, detail) = (title.into(), detail.into());
    let mut words = vec![text(&*title, 15., Tone::Ink).bold()];
    if !detail.is_empty() {
        words.push(text(detail, 13., Tone::Muted).top(4.));
    }
    press(row(vec![col(words).grow(), icon("next", Tone::Muted, 16.).left(8.)]).min_h(54.).pad(0., 9.), title, f)
}
fn hint(note: &str) -> Node {
    text(note, 13., Tone::Muted)
}
pub fn previous_next(start: usize, count: usize, go: impl Fn(&mut App, usize) + Clone + 'static) -> Vec<Node> {
    let other = go.clone();
    vec![
        button(l("上一页", "Previous"), move |a| go(a, start - PAGE)).off(start == 0),
        button(l("下一页", "Next"), move |a| other(a, start + PAGE)).off(start + PAGE >= count),
    ]
}
/// "2026-01-31 08:00" in local time.
pub fn event_time(value: &str) -> String {
    use windows_sys::Win32::{Foundation::*, System::Time::*};
    let Some(ms) = crate::exit::date(value) else { return "—".into() };
    let ticks = (ms + 11_644_473_600_000) as u64 * 10_000;
    let file = FILETIME { dwLowDateTime: ticks as u32, dwHighDateTime: (ticks >> 32) as u32 };
    // SAFETY: plain structures owned by this function.
    let t = unsafe {
        let (mut utc, mut local) = (std::mem::zeroed::<SYSTEMTIME>(), std::mem::zeroed::<SYSTEMTIME>());
        if FileTimeToSystemTime(&file, &mut utc) == 0 || SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) == 0 {
            return "—".into();
        }
        local
    };
    format!("{:04}-{:02}-{:02} {:02}:{:02}", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute)
}
fn language_name(c: Choice) -> &'static str {
    match c {
        Choice::System => l("跟随系统", "Use system language"),
        Choice::Chinese => "简体中文",
        Choice::English => "English",
    }
}
fn theme_name(t: Theme) -> &'static str {
    match t {
        Theme::System => l("跟随系统", "Use system theme"),
        Theme::Light => l("浅色", "Light"),
        Theme::Dark => l("深色", "Dark"),
    }
}
fn share_name(mode: DirectShare) -> &'static str {
    match mode {
        DirectShare::Off => l("关闭", "Off"),
        DirectShare::Once => l("仅本次连接", "This connection only"),
        DirectShare::Always => l("始终开启", "Always on"),
    }
}
fn direct_title() -> &'static str {
    l("跨账号直连", "Direct connections for shares")
}
fn delay_name(seconds: u32) -> String {
    format!("{seconds}{}", l(" 秒", if seconds == 1 { " second" } else { " seconds" }))
}

impl App {
    /// A settings page. The two lists fill the window, the rest are sheets.
    pub fn preference(&mut self, name: &'static str, title: &'static str, refresh: Option<Act>, build: impl Fn(&App) -> Node + 'static) {
        if name != "account" && name != "shares" {
            return self.sheet(name, title, Some(act(App::settings_back)), refresh, build);
        }
        self.show(name, move |a| {
            let switch = plain(if lang::english() { "中文" } else { "EN" }, |a| {
                if !a.prefs.saving && !a.busy() {
                    a.choose_language(if lang::english() { Choice::Chinese } else { Choice::English });
                }
            });
            let mut switch = switch.size(48., 48.).pad(2., 5.).name(if lang::english() { "切换到中文" } else { "Switch to English" }).tip();
            if let Kind::Text { font, .. } = &mut switch.kind {
                font.size = 14.;
            }
            let mut head = vec![
                icon_button("back", l("返回", "Back"), Tone::Ink, App::home),
                text(title, 20., Tone::Ink).bold().left(6.).grow(),
                switch,
            ];
            if let Some(f) = refresh.clone() {
                head.push(icon_button("refresh", l("刷新", "Refresh"), Tone::Muted, move |a| f(a)));
            }
            if name == "shares" {
                head.push(a.avatar());
            }
            // Content scrolls to the window edge. The gap below it is part of the page.
            col(vec![row(head).bottom(8.), scroll(name, layers(vec![build(a)]).pads(0., 0., 0., 12.))]).v(Side::Stretch)
        });
    }
    pub fn choose_language(&mut self, to: Choice) {
        let saved = lang::choose(self.store.folder(), to);
        self.language = to;
        if self.session.is_none() {
            // The sign-in page has no other text to keep.
            let register = self.typed_text("user").to_owned();
            self.login("");
            self.put("user", register);
        } else {
            match self.page() {
                "shares" => self.share_list(self.incoming),
                _ => self.draw_settings(),
            }
        }
        self.update_tray();
        if !saved && self.store.folder().is_some() {
            self.say(l("无法保存语言选择，仅本次生效。", "Language changed for this session only."));
        }
    }
    fn choose_theme(&mut self, to: Theme) {
        if self.prefs.saving || self.busy() {
            return;
        }
        self.theme = to;
        let saved = self.store.save_theme(to);
        self.retint();
        self.draw_settings();
        if !saved && self.store.folder().is_some() {
            self.say(l("无法保存主题选择，仅本次生效。", "Theme changed for this session only."));
        }
    }

    // ---- the list ----

    pub fn open_account(&mut self) {
        if self.closing || self.busy() || self.prefs.saving {
            return;
        }
        if self.page() != "account" {
            self.view.offsets.remove("account");
        }
        // The retry owns the connection. It reads the settings once it succeeds.
        let api = self.api().filter(|_| !self.auto_attempt);
        self.prefs.syncing = api.is_some();
        self.draw_settings();
        let (Some(_), Some(s)) = (api, self.session.clone()) else { return };
        self.say(l("正在同步设置…", "Syncing settings…"));
        self.read(
            move |api| {
                api.validate()?;
                s.load_consent(api);
                api.settings()
            },
            |a, data| {
                a.prefs.loaded = Some(data);
                a.prefs.syncing = false;
                a.say("");
            },
            |a| a.prefs.syncing = false,
        );
    }
    /// Sharing needs live data. Every other settings page works offline.
    pub fn settings_open(&self) -> bool {
        self.page() == "account" || self.page() != "account-share" && self.page().starts_with("account-")
    }
    pub fn settings_back(&mut self) {
        if self.prefs.saving {
            return;
        }
        let from = match self.page() {
            "account-share" => return self.share_list(self.incoming),
            "account-vpn" => self.prefs.vpn_from,
            "account-direct" => self.prefs.direct_from,
            "account-network" if self.prefs.network_from_home => "home",
            _ => "account",
        };
        match from {
            "account-network" => self.network_settings(),
            "account-windows" => self.windows_options(),
            "exit" => self.choose_exit(),
            "home" => self.home(),
            _ if self.prefs.loaded.is_none() && self.session.is_some() => {
                let kept = self.view.offsets.get("account").copied();
                self.open_account();
                if let Some(v) = kept {
                    self.view.offsets.insert("account".into(), v);
                }
            }
            _ => self.draw_settings(),
        }
    }
    fn draw_settings(&mut self) {
        self.preference("account", l("设置", "Settings"), Some(act(App::open_account)), settings);
    }
    fn adapter_rows(&self) -> Vec<Node> {
        let up = self.tun.is_some();
        let online = self.session.is_some() && !self.paused && address(&self.my_ip);
        let can = online && !self.working && !self.closing && !self.changing && self.exit != Exit::Pending;
        let bound = self.session.as_ref().is_some_and(|s| s.binding().is_some());
        let detail = if !online {
            l("连接私人网络后可用", "Connect to the private network first").into()
        } else if up {
            format!("{}{}", l("已启用 · ", "On · "), self.my_ip)
        } else {
            l("已关闭 · 仅应用内连接", "Off · In-app connection only").into()
        };
        let always = if online && !bound {
            l("需要可保存的登录状态。", "A saved sign-in is required.")
        } else {
            l(
                "此账号在本机连接时自动启用，Windows 只需授权一次。手动断开后暂停，重新连接时恢复。",
                "Enable on connection for this account and PC. Windows asks for approval once. A manual disconnect pauses it until you reconnect.",
            )
        };
        vec![
            switch_row(l("虚拟网卡", "Virtual adapter"), detail, up, can, |a| a.change_adapter(false)),
            switch_row(l("总是开启", "Always on"), always, self.always_adapter, can && bound, App::toggle_always_adapter),
        ]
    }
    fn reconnect_rows(&self) -> Vec<Node> {
        let now = self.reconnect;
        let mut rows = vec![switch_row(
            l("断线自动重连", "Auto-reconnect"),
            l("网络意外中断时自动重试。手动断开后保持断开。", "Retry after a network interruption. Disconnecting manually stops retries."),
            now.on,
            true,
            move |a| a.set_reconnect(Reconnect { on: !now.on, ..now }),
        )];
        if now.on {
            let title = l("重试间隔", "Retry interval");
            let line = row(vec![
                text(title, 15., Tone::Ink).bold().grow(),
                text(delay_name(now.seconds), 15., Tone::Violet).bold().right(8.),
                icon("next", Tone::Muted, 16.),
            ]);
            rows.push(press(line.min_h(48.), title, |a| {
                a.prefs.delays = !a.prefs.delays;
                a.dirty = true;
            }));
            if self.prefs.delays {
                rows.extend(DELAYS.into_iter().map(|seconds| {
                    let on = seconds == now.seconds;
                    let title = delay_name(seconds) + if on { l("（当前）", " (current)") } else { "" };
                    choice(title, on, move |a| a.set_reconnect(Reconnect { on: true, seconds })).top(4.)
                }));
            }
        }
        rows.extend(self.adapter_rows());
        rows
    }
    fn set_reconnect(&mut self, to: Reconnect) {
        if self.closing {
            return;
        }
        self.reconnect = to;
        self.prefs.delays = false;
        let saved = self.store.save_reconnect(to);
        if !to.on {
            self.reset_retry();
            if self.auto_attempt {
                self.stop_retry();
            }
        } else if !self.auto_attempt && self.paused {
            self.schedule_retry();
        }
        self.update_tray();
        self.dirty = true;
        if !saved {
            self.say(l("无法保存设置，仅在本次运行生效。", "Couldn't save. This change applies until you quit."));
        }
    }
    fn set_autostart(&mut self) {
        let saved = self.autostart.set(!self.autostart.enabled());
        self.dirty = true;
        if !saved {
            self.say(l("无法更改开机自启动，请检查 Windows 启动应用设置。", "Could not change this. Check Startup apps in Windows settings."));
        }
    }

    fn set_update_check(&mut self) {
        if !self.keep_update_check(!self.store.update_check()) {
            self.say(l("无法保存设置。", "Could not save the setting."));
        }
    }
    fn update_sources(&mut self) {
        self.preference("account-update", l("更新来源", "Update source"), None, |a| {
            let mut all = vec![hint(l("检查更新和下载安装包都使用这里的选择。", "Used to check for updates and to download them.")).bottom(12.)];
            all.extend(Source::ALL.map(|s| choice(source_name(s), s == a.store.update_source(), move |a| a.choose_source(s)).bottom(9.)));
            col(all)
        });
    }
    fn choose_source(&mut self, source: Source) {
        if !self.store.save_update_source(source) {
            return self.say(l("无法保存设置。", "Could not save the setting."));
        }
        self.release = None;
        self.checked = None;
        self.draw_settings();
        self.check_release(false);
    }
    pub fn keep_update_check(&mut self, on: bool) -> bool {
        self.dirty = true;
        if !self.store.save_update_check(on) {
            return false;
        }
        if on {
            self.check_release(false);
        } else {
            self.release = None;
        }
        true
    }

    // ---- requests ----

    /// Reads from the account. A late reply may belong to a different page,
    /// session or sign-in and is dropped then.
    pub fn read<T: Send + 'static>(
        &mut self,
        request: impl FnOnce(&Arc<Api>) -> Res<T> + Send + 'static,
        display: impl FnOnce(&mut App, T) + Send + 'static,
        failed: impl FnOnce(&mut App) + Send + 'static,
    ) {
        let Some(api) = self.api() else {
            return self.say(l("连接暂不可用，请刷新重试。", "Unavailable. Refresh to retry."));
        };
        let (sid, visit) = (self.sid, self.visit);
        flow(&self.ui, move |ui| {
            let reply = request(&api);
            ui.call(move |a| {
                if a.closing || a.sid != sid {
                    return;
                }
                a.dirty = true;
                match reply {
                    Ok(data) if a.visit == visit && a.is_account(&api) => display(a, data),
                    Ok(_) => (),
                    Err(_) if api.expired() => a.session_over(),
                    Err(_) if a.visit == visit => {
                        failed(a);
                        a.say(l("暂时无法读取账号数据，请刷新重试。", "Could not load account data. Refresh to retry."));
                    }
                    Err(_) => (),
                }
            })
        });
    }
    pub fn save(&mut self, change: impl FnOnce(&Api) -> Res<()> + Send + 'static, saved: impl FnOnce(&mut App) + Send + 'static) {
        if self.prefs.saving || self.busy() || self.closing {
            return;
        }
        if self.auto_attempt {
            return self.say(l("正在重新连接，请稍后再试。", "Reconnecting. Try again shortly."));
        }
        let Some(api) = self.api() else {
            return self.say(l("登录不可用，请重新连接。", "Reconnect to continue."));
        };
        self.stop_editing();
        self.prefs.saving = true;
        self.frozen = true;
        self.say(l("正在保存…", "Saving…"));
        let (sid, visit) = (self.sid, self.visit);
        flow(&self.ui, move |ui| {
            let reply = change(&api);
            ui.call(move |a| {
                if a.closing || a.sid != sid {
                    return;
                }
                a.prefs.saving = false;
                a.dirty = true;
                let here = a.visit == visit;
                a.frozen &= !here;
                match reply {
                    Ok(()) if a.is_account(&api) => {
                        if here {
                            a.say("");
                            saved(a);
                        } else {
                            a.prefs.loaded = None;
                        }
                    }
                    Ok(()) => (),
                    Err(_) if api.expired() => a.session_over(),
                    Err(_) if here => a.say(l("未能确认更改，请刷新后重试。", "Change not confirmed. Refresh and try again.")),
                    Err(_) => (),
                }
            })
        });
    }
    pub fn is_account(&self, api: &Arc<Api>) -> bool {
        self.api().is_some_and(|v| Arc::ptr_eq(&v, api))
    }
    pub fn session_over(&mut self) {
        self.leave(l("登录已过期，请重新登录。", "Session expired. Sign in again."), false);
    }
    fn keep(&mut self, name: &'static str, value: Json, note: &'static str) {
        let copy = value.clone();
        self.save(
            move |api| api.save_setting(name, copy),
            move |a| {
                if let Some(data) = &mut a.prefs.loaded {
                    data.set(name, value);
                }
                a.draw_settings();
                a.say(note);
            },
        );
    }

    // ---- single choices ----

    fn languages(&mut self) {
        self.preference("account-language", l("语言", "Language"), None, |a| {
            col([Choice::System, Choice::Chinese, Choice::English].into_iter().map(|c| {
                choice(language_name(c), c == a.language, move |a| {
                    if !a.prefs.saving && !a.busy() {
                        a.choose_language(c);
                    }
                })
                .bottom(9.)
            }).collect())
        });
    }
    fn themes(&mut self) {
        self.preference("account-theme", l("主题", "Theme"), None, |a| {
            let all = [Theme::System, Theme::Light, Theme::Dark];
            col(all.into_iter().map(|t| choice(theme_name(t), t == a.theme, move |a| a.choose_theme(t)).bottom(9.)).collect())
        });
    }
    fn edit_network(&mut self) {
        let Some(data) = &self.prefs.loaded else { return };
        let name = data.str("networkName").to_owned();
        let title = l("网络显示名", "Network name");
        self.put("network-name", name);
        self.preference("account-name", title, None, move |_| {
            col(vec![
                text(l("留空使用默认名称", "Leave blank for the default name"), 14., Tone::Muted),
                field("network-name", title, "", 36, false).margin(0., 12., 0., 18.),
                primary(l("保存", "Save"), |a| {
                    let value = a.typed_text("network-name").trim().to_owned();
                    a.keep("networkName", value.into(), l("显示名称已更新", "Name updated"));
                })
                .enter(),
            ])
        });
        self.start_typing("network-name");
    }
    /// Puts the caret into a field of the page that was just opened.
    pub fn start_typing(&mut self, key: &'static str) {
        self.win.after("focus", Duration::ZERO, move |a| {
            a.settle();
            a.edit(key);
        });
    }
    fn invites(&mut self) {
        let Some(data) = &self.prefs.loaded else { return };
        let next = !data.yes("receiveInvites");
        let note = if next {
            l("开启后，其他用户可以向你创建新分享。", "Other users will be able to send you new shares.")
        } else {
            l(
                "关闭后，其他用户将无法向你创建新分享。已接受的分享会保留。",
                "Other users will no longer be able to send you new shares. Existing shares are kept.",
            )
        };
        self.approve(note, move |a| a.keep("receiveInvites", next.into(), l("邀请设置已更新", "Invite preference updated")));
    }
    fn session_length(&mut self) {
        let Some(data) = &self.prefs.loaded else { return };
        let now = data.get("sessionLoginDays").int().unwrap_or(0);
        self.preference("account-duration", l("Windows 登录有效期", "Windows session length"), None, move |_| {
            let mut body = vec![text(
                l(
                    "仅对本机本次登录立即生效。使用时自动续期，重新登录恢复 14 天。",
                    "Applies immediately to this sign-in only. Renews with use. Signing in again resets it to 14 days.",
                ),
                14.,
                Tone::Muted,
            )
            .margin(0., 2., 0., 16.)];
            for days in DURATIONS {
                let on = days == now;
                let title = format!("{}{}", crate::api::duration_label(days), if on { l(" · 当前", " · Current") } else { "" });
                body.push(
                    choice(title, on, move |a| a.keep("sessionLoginDays", days.into(), l("已更新登录有效期", "Session length updated"))).bottom(9.),
                );
            }
            col(body)
        });
    }

    // ---- sessions and activity ----

    fn sessions(&mut self) {
        self.preference("account-sessions", l("登录会话", "Sessions"), Some(act(App::sessions)), |_| loading());
        self.read(|api| api.sessions(), |a, v| a.show_sessions(Rc::new(v), 0), |_| ());
    }
    pub fn show_sessions(&mut self, items: Rc<Vec<Json>>, start: usize) {
        self.view.offsets.remove("account-sessions");
        self.preference("account-sessions", l("登录会话", "Sessions"), Some(act(App::sessions)), move |_| {
            let mut list = Vec::new();
            if items.is_empty() {
                list.push(text(l("暂无会话", "No sessions"), 14., Tone::Muted));
            }
            for item in items.iter().skip(start).take(PAGE) {
                let name = Some(item.str("client")).filter(|v| !v.trim().is_empty()).unwrap_or(l("未知客户端", "Unknown client"));
                let when = event_time(item.str("expiresAt"));
                let expiry = if lang::english() { format!("Expires {when}") } else { format!("{when} 到期") };
                if item.yes("current") {
                    list.push(text(format!("{name}{}", l(" · 本次登录", " · This sign-in")), 15., Tone::Violet).bold().top(7.));
                    list.push(text(expiry, 13., Tone::Muted).margin(0., 4., 0., 7.));
                    continue;
                }
                let id = item.str("id").to_owned();
                let ask = format!("{}\n{name}\n{expiry}", l("注销此登录会话？", "Sign out this session?"));
                let none = id.trim().is_empty();
                list.push(
                    option(name, expiry, move |a| {
                        let id = id.clone();
                        a.approve(&*ask, move |a| {
                            let id = id.clone();
                            a.save(move |api| api.end_session(Some(&id)), App::sessions);
                        });
                    })
                    .off(none),
                );
            }
            if items.len() > PAGE {
                let all = items.clone();
                let mut line = vec![text(format!("{} / {}", start / PAGE + 1, items.len().div_ceil(PAGE)), 15., Tone::Ink).grow()];
                line.extend(previous_next(start, items.len(), move |a, n| a.show_sessions(all.clone(), n)).into_iter().map(|b| b.left(8.).width(110.)));
                list.push(row(line).bottom(14.));
            }
            if items.iter().any(|v| !v.yes("current")) {
                list.push(button(l("注销其他所有会话", "Sign out all other sessions"), |a| {
                    a.approve(l("注销此账号的所有其他网页和客户端会话？", "Sign out every other browser and app session?"), |a| {
                        a.save(|api| api.end_session(None), App::sessions);
                    });
                }));
            }
            col(list)
        });
    }
    fn activity(&mut self) {
        self.preference("account-activity", l("最近活动", "Recent activity"), Some(act(App::activity)), |_| loading());
        self.read(
            |api| api.logs(),
            |a, items| {
                a.preference("account-activity", l("最近活动", "Recent activity"), Some(act(App::activity)), move |_| {
                    if items.is_empty() {
                        return text(l("暂无活动记录", "No recent activity"), 14., Tone::Muted);
                    }
                    col(items.iter().take(30).map(|v| {
                        let mut detail = event_time(v.str("at"));
                        if !v.str("detail").trim().is_empty() {
                            detail += "  ·  ";
                            detail += v.str("detail");
                        }
                        group(vec![
                            text(v.str("action"), 15., Tone::Ink).bold().top(7.),
                            text(detail, 13., Tone::Muted).margin(0., 5., 0., 7.),
                        ])
                    }).collect())
                });
            },
            |_| (),
        );
    }

    // ---- direct connections for shares ----

    fn direct_state(&self) -> &'static str {
        match &self.session {
            Some(s) if s.revocation_failed() => {
                l("无法清除保存的同意 · 请重试关闭", "Could not clear saved consent · Retry turning off")
            }
            Some(s) if s.changing_consent() => l("正在确认…", "Confirming…"),
            Some(s) => share_name(s.direct_share()),
            None => share_name(DirectShare::Off),
        }
    }
    // Without support there is nothing to consent to, unless a saved choice
    // must be revoked.
    fn direct_available(&self) -> bool {
        self.session.as_ref().is_some_and(|s| {
            !s.changing_consent() && (s.can_share_directly() && !self.paused || s.direct_share() == DirectShare::Always || s.revocation_failed())
        })
    }
    /// Exit and private network sheets show a button, Settings shows a row.
    pub fn direct_option(&self) -> Node {
        button(format!("{} · {}", direct_title(), self.direct_state()), App::direct_sheet).off(!self.direct_available())
    }
    fn direct_sheet(&mut self) {
        if self.page() != "account-direct" {
            self.prefs.direct_from = self.page();
        }
        self.preference("account-direct", direct_title(), None, direct_page);
    }
    fn choose_direct(&mut self, mode: DirectShare) {
        let Some(s) = self.session.clone() else { return };
        if self.working || self.closing || s.changing_consent() {
            return;
        }
        let consent = s.prepare_share(mode);
        if mode == DirectShare::Off {
            return self.apply_direct(&s, consent);
        }
        let scope = match mode {
            DirectShare::Always if lang::english() => format!(
                "Always allow cross-account P2P for {} on this PC? This applies after reconnecting or restarting until you turn it off.",
                s.username()
            ),
            DirectShare::Always => {
                format!("在此电脑上为账号 {} 始终开启跨账号 P2P 直连？重连或重启后也会尝试直连，直到你关闭此设置。", s.username())
            }
            _ => l(
                "仅本次连接允许跨账号 P2P 直连？断开后自动关闭。",
                "Allow cross-account P2P for this connection only? Disconnecting turns it off.",
            )
            .into(),
        };
        let rules = l(
            "仅限已获授权且双方都同意的现有和新增共享。对方可能看到你的公网和局域网地址。请仅对可信用户开启。服务和出口权限不变。",
            "Only authorized current and future shares where both sides agree are eligible. Peers may see your public and LAN addresses. Enable only for trusted users. Service and exit permissions stay unchanged.",
        );
        let sid = self.sid;
        self.approve(format!("{scope}\n\n{rules}"), move |a| {
            if !a.working && !a.closing && a.sid == sid {
                a.apply_direct(&s, consent.clone());
            }
        });
    }
    fn apply_direct(&mut self, s: &Arc<Session>, consent: crate::session::Consent) {
        let result = s.apply_share(consent);
        self.dirty = true;
        if let Err(e) = result {
            if s.revocation_failed() {
                self.say(l("无法清除保存的同意，请在重启前重试关闭。", "Could not clear saved consent. Retry turning it off before restarting."));
            } else {
                self.say(e.to_string());
            }
        }
    }

    // ---- network and Windows ----

    pub fn network_settings(&mut self) {
        if !matches!(self.page(), "account-network" | "account-vpn" | "account-direct") {
            self.prefs.network_from_home = self.page() == "home";
        }
        self.preference("account-network", l("私人网络", "Private network"), None, network_page);
    }
    pub fn vpn_settings(&mut self) {
        if self.page() != "account-vpn" {
            self.prefs.vpn_from = self.page();
        }
        self.preference("account-vpn", l("系统 VPN 设置", "System VPN settings"), None, |a| {
            col(vec![
                group(a.adapter_rows()),
                hint(l(
                    "虚拟网卡默认总是开启，Windows 只需管理员确认一次。它让其他应用访问私人网络，不会自动选择出口节点。",
                    "The adapter is always on by default. Windows asks for administrator approval once. It connects other apps to your private network. Exit selection stays separate.",
                )),
            ])
        });
    }
    fn windows_options(&mut self) {
        self.preference("account-windows", l("Windows 选项", "Windows options"), None, |a| {
            let background = if a.win.has_tray() {
                l("最小化或点 × 后，hahascale 仍在托盘运行。单击图标打开，右键退出程序。", "Minimize or close to keep running. Click the tray icon to open, right-click to quit.")
            } else {
                l("系统托盘不可用。请最小化窗口保持在线。", "Tray unavailable. Minimize this window to stay online.")
            };
            let storage = if a.session.as_ref().is_some_and(|s| s.persistent()) {
                l("登录状态由当前 Windows 账户加密保存。退出账号会清除登录状态。", "Your Windows account protects this session. Sign out to clear it.")
            } else {
                l("当前登录仅在程序运行期间有效。", "This sign-in is available only while the app is running.")
            };
            col(vec![
                group(a.reconnect_rows()),
                group(vec![
                    text(l("后台运行", "Background"), 15., Tone::Ink).bold().top(7.),
                    hint(background).margin(0., 5., 0., 8.),
                    text(l("登录状态", "Saved sign-in"), 15., Tone::Ink).bold().top(8.),
                    hint(storage).margin(0., 5., 0., 8.),
                ]),
                button(l("退出程序", "Quit app"), App::quit),
            ])
        });
    }
}

fn source_name(source: Source) -> &'static str {
    match source {
        Source::Site => l("官网", "Official website"),
        Source::Github => "GitHub",
    }
}
pub fn loading() -> Node {
    text(l("读取中…", "Loading…"), 14., Tone::Muted)
}
fn settings(a: &App) -> Node {
    let admin = a.api().is_some_and(|v| v.admin());
    let data = a.prefs.loaded.as_ref();
    let ready = data.is_some() && !a.prefs.syncing;
    let missing = if a.prefs.syncing { l("正在同步…", "Syncing…") } else { l("点上方刷新重试", "Refresh to retry") };
    let role = if admin { l("管理员", "Administrator") } else { l("普通用户", "Member") };
    let mut profile = vec![
        text(&*a.account, 20., Tone::Ink).bold(),
        hint(&format!("{role} · {SITE}")).margin(0., 4., 0., 6.),
        data_row(l("管理范围", "Managed devices"), l("同账号设备", "Devices on this account")),
        option(
            l("私人网络", "Private network"),
            if a.paused {
                l("连接状态与接入说明", "Connection status and setup")
            } else {
                l("连接状态、内网 IP 和延迟测试", "Connection, private IP and latency test")
            },
            App::network_settings,
        ),
    ];
    profile.extend(a.reconnect_rows());
    if a.api().is_some() {
        profile.push(option(direct_title(), a.direct_state(), App::direct_sheet).off(!a.direct_available()));
    }
    let name = data.map_or(missing, |d| Some(d.str("networkName")).filter(|v| !v.is_empty()).unwrap_or(l("默认名称", "Default name")));
    let receive = data.map_or(missing, |d| if d.yes("receiveInvites") { l("已开启", "On") } else { l("已关闭", "Off") });
    let days = data.map(|d| d.get("sessionLoginDays").int().unwrap_or(0));
    let length = match days {
        None => missing.into(),
        Some(0) => l("需更新控制端", "Server update required").into(),
        Some(n) => crate::api::duration_label(n).to_string(),
    };
    let choices = vec![
        option(l("语言", "Language"), language_name(a.language), App::languages),
        option(l("主题", "Theme"), theme_name(a.theme), App::themes),
        switch_row(
            l("开机自启动", "Start with Windows"),
            l("登录 Windows 后在托盘中启动，并恢复上次的连接。", "Starts in the tray when you sign in to Windows and restores your last connection."),
            a.autostart.enabled(),
            true,
            App::set_autostart,
        ),
        switch_row(
            l("自动检查更新", "Check for updates automatically"),
            l("每次启动时检查，有新版本时在页面内提示。", "Checks at every start and shows a notice when there is a new version."),
            a.store.update_check(),
            true,
            App::set_update_check,
        ),
        option(l("更新来源", "Update source"), source_name(a.store.update_source()), App::update_sources),
        option(l("网络显示名", "Network name"), name, App::edit_network).off(!ready),
        option(l("接收新邀请", "Receive new invites"), receive, App::invites).off(!ready),
        option(l("Windows 登录有效期", "Windows session length"), length, App::session_length).off(!ready || days == Some(0)),
    ];
    let mut actions = vec![
        option(l("设备互传", "Device transfer"), l("同账号设备 · HTTPS 中继", "Same account · HTTPS relay"), App::transfer),
        option(l("登录会话", "Sessions"), l("查看或注销其他会话", "View or sign out of other sessions"), App::sessions),
        option(l("最近活动", "Recent activity"), l("显示最近 30 条操作", "View the last 30 actions"), App::activity),
        option(l("网页用户中心", "Web console"), l("在浏览器中单独登录", "Sign in separately in a browser"), |a| a.open_web("")),
    ];
    if admin {
        actions.push(option(
            l("管理后台", "Admin console"),
            l("管理员需在浏览器中重新登录", "Administrators must sign in again in a browser"),
            |a| a.open_web("admin"),
        ));
    }
    actions.push(option(l("协议和隐私", "Terms and privacy"), l("用户协议和隐私政策", "Terms of use and privacy policy"), |a| a.open_web("terms")));
    let version = crate::api::VERSION;
    actions.push(option(l("检查更新", "Check for updates"), format!("{}{version}", l("当前版本 ", "Current version ")), |a| a.check_release(true)));
    let mut out = button(l("退出登录", "Sign out"), App::sign_out).back(Tone::Surface);
    recolor(&mut out, Tone::Danger);
    let foot = press(
        text(format!("hahascale   ·   Windows {version}"), 13., Tone::Muted).centered().pad(12., 11.),
        l("Windows 选项", "Windows options"),
        App::windows_options,
    );
    col(vec![group(profile), group(choices), group(actions), out, foot.tip().margin(0., 16., 0., 8.)])
}
pub fn recolor(n: &mut Node, to: Tone) {
    if let Kind::Text { tone, .. } = &mut n.kind {
        *tone = to;
    }
}
fn direct_page(a: &App) -> Node {
    let s = a.session.as_ref();
    let mode = s.map_or(DirectShare::Off, |s| s.direct_share());
    let capable = s.is_some_and(|s| s.can_share_directly()) && !a.paused;
    let pending = s.is_some_and(|s| s.changing_consent());
    let retry = s.is_some_and(|s| s.revocation_failed());
    let mut body = vec![
        text(format!("{} · {SITE}", a.account), 14., Tone::Violet).bold().margin(0., 8., 0., 10.),
        hint(l(
            "「仅本次连接」在断线时结束。「始终开启」只保存在本机，重连或重新登录此账号时生效。选择「关闭」可取消。",
            "This connection only ends on disconnect. Always on is saved on this device for this account and server, including after reconnecting or signing in again. Choose Off to revoke it.",
        )),
        hint(l(
            "开启后，与本机有有效分享关系且双方都同意直连的设备可能看到你的公网 IP。同一网络中的设备还可能看到你的局域网地址。请只对可信账号开启。服务和出口权限仍由控制端决定。",
            "Devices with an active share to or from this device may see your public IP if both sides agree. Devices on the same network may also see your LAN address. Enable this only for trusted accounts. The controller still enforces service and exit permissions.",
        ))
        .top(10.),
    ];
    for m in [DirectShare::Off, DirectShare::Once, DirectShare::Always] {
        let off = pending || m != DirectShare::Off && !capable;
        body.push(choice(share_name(m), !retry && mode == m, move |a| a.choose_direct(m)).off(off).top(10.));
    }
    if retry {
        body.push(text(a.direct_state(), 13., Tone::Amber).top(10.));
    } else if !capable {
        body.push(hint(l("连接 VPN 后才能开启跨账号直连。", "Connect to the VPN to allow direct connections.")).top(10.));
    } else if mode != DirectShare::Off {
        body.push(
            hint(l(
                "已允许尝试直连。对方未同意、网络不通或控制端不允许时使用中继。",
                "Direct connections are allowed. The relay is used if the other device has not agreed, the network is unreachable or the controller restricts access.",
            ))
            .top(10.),
        );
    }
    col(body)
}
fn network_page(a: &App) -> Node {
    let connected = !a.paused && !a.my_ip.is_empty();
    let state = if !connected {
        l("已断开", "Disconnected").into()
    } else {
        match a.session.as_ref().map_or(0, |s| s.direct_count()) {
            0 => l("已连接 · 暂无已验证的直连设备", "Connected · No confirmed direct peers").into(),
            n if lang::english() => format!("Connected · Direct peers: {n}"),
            n => format!("已连接 · 直连 {n} 台"),
        }
    };
    let mut body = vec![
        text(state, 17., if connected { Tone::Green } else { Tone::Muted }).bold().bottom(12.),
        data_row(l("控制端", "Server"), SITE),
    ];
    if connected {
        body.push(data_row(l("内网 IP", "Private IP"), &*a.my_ip));
        body.push(data_row(l("仅路由", "Only route"), if a.full { a.exit_label() } else { "10.203.0.0/16".into() }));
    }
    if a.prefs.network_from_home {
        body.extend(a.reconnect_rows());
    }
    if connected {
        body.push(
            button(l("复制 IP", "Copy IP"), |a| {
                let ip = a.my_ip.clone();
                a.copy(&ip);
            })
            .margin(0., 6., 0., 10.),
        );
        body.push(hint(l("长按或右键点击设备可测试延迟。", "Hold or right-click a device to test latency.")));
    }
    body.push(
        hint(if a.full {
            l("出口设备可能看到未加密内容，只选择可信设备。中继服务器不能读取。断开后会恢复原来的网络。", "The exit device can see unencrypted traffic. Choose a trusted device. The relay cannot read it. Disconnecting restores the original network.")
        } else {
            l("可访问同账号设备及明确分享的服务。没有选择出口时，其他应用的公网流量不经过 VPS。", "Reach devices on your account and services shared with you. Without an exit node, other apps’ internet traffic stays off the VPS.")
        })
        .top(16.),
    );
    body.push(
        hint(l(
            "同账号设备会交换网络地址，服务和出口流量优先尝试直连。跨账号默认中继，双方均同意后才尝试直连。设备之间的流量端到端加密，VPS 不能读取。",
            "Devices on your account exchange network addresses for direct paths, including exit traffic. Shared devices use the relay unless both sides opt in. Traffic between devices is end-to-end encrypted. The VPS cannot read it.",
        ))
        .top(8.),
    );
    if a.api().is_some() {
        body.push(a.direct_option().top(12.));
    }
    body.push(primary(if connected { l("断开连接", "Disconnect") } else { l("重新连接", "Reconnect") }, App::toggle_connection).top(14.));
    col(body)
}
