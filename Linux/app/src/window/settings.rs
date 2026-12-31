//! Settings, sessions and recent activity.
use super::{app, exits::share_choice, tray, ui::*, App, Page, Tint};
use gtk::{glib, prelude::*, Widget};
use hahascale::{
    account::{duration_label, when, DURATIONS},
    api::{SITE, VERSION},
    extra::{autostart_file, set_autostart},
    say,
    text::{self, L},
};
use hahascale_serve::release::Source;
use serde_json::{json, Value};

pub fn event_time(value: &str) -> String {
    when(value)
        .and_then(|t| glib::DateTime::from_unix_local(t).ok()?.format("%Y-%m-%d %H:%M").ok())
        .map_or("—".into(), Into::into)
}
fn language_name(choice: &str) -> &'static str {
    match choice {
        "zh" => "简体中文",
        "en" => "English",
        _ => L("跟随系统", "Use system language"),
    }
}
fn source_name(source: Source) -> &'static str {
    match source {
        Source::Site => L("官网", "Official website"),
        Source::Github => "GitHub",
    }
}
fn theme_name(choice: &str) -> &'static str {
    match choice {
        "light" => L("浅色", "Light"),
        "dark" => L("深色", "Dark"),
        _ => L("跟随系统", "Use system theme"),
    }
}

impl App {
    /// A full page with a way back.
    pub fn plain_page(&self, page: Page, title: &str, tools: Vec<Widget>, body: gtk::Box) {
        let mut all = vec![small_button(L("EN", "中文"), "soft", move || {
            let app = app();
            let saved = app.choose_language(if text::chinese() { "en" } else { "zh" });
            match page {
                Page::Shares => app.redraw_shares(),
                _ => app.draw_settings(),
            }
            app.unsaved_language(saved);
        }).least(48, 48).middle().hint(L("Switch to English", "切换到中文")).any()];
        all.extend(tools);
        let back = icon_button("back", L("返回", "Back"), Tint::Ink, || app().home());
        let head = row(beside(back.any(), label(title, 20, Tint::Ink, true).side(6).any()).any(), all).side(16).gap(8, 8);
        let view = scroll(&body.gap(0, 12)).side(16);
        let same = self.get(|s| s.page) == page;
        let old = if same { self.scrolled(None) } else { None };
        start_at(&view, old.unwrap_or(0.0));
        let inside = stack(vec![head.any()]);
        inside.pack_start(&view, true, true, 0);
        self.show_page(page, &inside, vec![]);
        self.scrolled(Some(view));
    }
    /// The position of the page in front, or remember its scrolled area.
    fn scrolled(&self, view: Option<gtk::ScrolledWindow>) -> Option<f64> {
        thread_local!(static VIEW: std::cell::RefCell<Option<glib::WeakRef<gtk::ScrolledWindow>>> = const { std::cell::RefCell::new(None) });
        VIEW.with_borrow_mut(|v| match view {
            Some(view) => {
                *v = Some(view.downgrade());
                None
            }
            None => v.as_ref()?.upgrade().and_then(|v| bar(&v)).map(|b| b.value()),
        })
    }

    pub fn show_account(&self) {
        self.sync_settings(self.api().is_some() && self.get(|s| s.status.on()));
    }
    fn sync_settings(&self, signed: bool) {
        self.draw_page(signed);
        if signed {
            self.message(L("正在同步设置…", "Syncing settings…"));
            self.read(|api| { api.validate()?; api.settings() }, |app, data| {
                app.set(|s| s.preferences = Some(data));
                app.synced();
            });
        }
    }
    /// The answer, or none, is here.
    pub fn synced(&self) {
        if self.get(|s| s.syncing) {
            self.draw_settings();
            if self.toast_text().ends_with('…') {
                self.message("");
            }
        }
    }
    /// The page or sheet that shows the switches of the connection.
    pub fn redraw_options(&self) {
        let kind = self.sheet.borrow().as_ref().map(|s| (s.kind, s.parent));
        match kind {
            Some(("vpn", parent)) => self.system_vpn(parent),
            Some(("options", _)) => self.linux_options(),
            Some(("network", _)) => self.network_settings(),
            _ if self.get(|s| s.page) == Page::Account => self.draw_settings(),
            _ => {}
        }
    }
    pub fn reconnect_options(&self) -> gtk::Box {
        let (on, now) = self.get(|s| (s.status.retry, s.status.retry_after));
        let apply = |on: bool, seconds: u64| {
            app().request(json!({"do": "set", "reconnect": {"on": on, "seconds": seconds}}), "", App::redraw_options);
        };
        let body = stack(vec![switch_row(
            L("断线自动重连", "Auto-reconnect"),
            L("网络意外中断时自动重试。手动断开后保持断开。", "Retry after a network interruption. Disconnecting manually stops retries."),
            on, move || apply(!on, now),
        ).any()]);
        if on {
            let delay = |n: u64| n.to_string() + if n == 1 { L(" 秒", " second") } else { L(" 秒", " seconds") };
            let choices = stack(hahascale::service::DELAYS.iter().map(|&n| {
                let title = delay(n) + if n == now { L("（当前）", " (current)") } else { "" };
                choice(&title, n == now, move || apply(true, n)).least(-1, 48).gap(4, 0).any()
            }).collect());
            choices.show_if(false);
            let line = row(label(L("重试间隔", "Retry interval"), 15, Tint::Ink, true).any(),
                           vec![word(&delay(now), 15, Tint::Violet, true).after(8).any(), icon("next", Tint::Muted, 16).any()]);
            let list = choices.clone();
            body.add(&button(&line, "plain", move || {
                list.show_if(!list.is_visible());
                app().fit();
            }).least(-1, 48).named(L("重试间隔", "Retry interval")));
            body.add(&choices);
        }
        body.add(&self.adapter_rows());
        body
    }
    fn adapter_rows(&self) -> gtk::Box {
        let s = self.get(|s| s.status.clone());
        let (on, up, always) = (s.on(), s.adapter, s.adapter_always);
        let can = on && !matches!(s.exit.as_str(), "wait" | "pending");
        let detail = if !on {
            L("连接私人网络后可用", "Connect to the private network first").to_string()
        } else if up {
            L("已启用 · ", "On · ").to_string() + &s.ip
        } else {
            L("已关闭 · 仅应用内连接", "Off · In-app connection only").into()
        };
        let set = |value: &'static str| app().request(json!({"do": "set", "adapter": value}), "", App::redraw_options);
        stack(vec![
            switch_row(L("虚拟网卡", "Virtual adapter"), &detail, up, move || {
                if !up {
                    return set("on");
                }
                let s = app().get(|s| s.status.clone());
                if !s.blocked && !(s.exit_keep && s.exit_ip != "share") {
                    return set("off");
                }
                app().approve(L("关闭虚拟网卡会停止使用远端出口，公网流量恢复本机网络。继续吗？",
                                "Turning off the adapter stops the remote exit and restores local routing. Continue?"), None, move |_| set("off"));
            }).enabled(can).any(),
            switch_row(L("总是开启", "Always on"),
                       L("此账号在本机连接时自动启用。手动断开后暂停，重新连接时恢复。",
                         "Enable on connection for this account and PC. A manual disconnect pauses it until you reconnect."),
                       always, move || set(if always { "session" } else { "always" })).enabled(can).any(),
        ])
    }
    pub fn system_vpn(&self, parent: &'static str) {
        let body = stack(vec![
            group(vec![self.adapter_rows().any()]),
            label(L("虚拟网卡由后台服务管理，无需再次授权。它让其他应用访问私人网络，不会自动选择出口节点。",
                    "The background service manages the adapter, so no further approval is needed. It connects other apps to your private network. Exit selection stays separate."),
                  13, Tint::Muted, false).any(),
        ]);
        self.open_sheet("vpn", L("系统 VPN 设置", "System VPN settings"), body, vec![], move |app| match parent {
            "exit" => app.choose_exit(),
            _ => app.close_sheet(),
        }, None);
        self.sheet.borrow_mut().iter_mut().for_each(|s| s.parent = parent);
    }
    pub fn draw_settings(&self) {
        self.draw_page(false);
    }
    fn draw_page(&self, syncing: bool) {
        self.set(|s| s.syncing = syncing);
        let (user, state, share, theme, saved) =
            self.get(|s| (s.status.user.clone(), s.status.state.clone(), s.status.share.clone(), s.theme.clone(), s.preferences.clone()));
        let admin = self.get(|s| s.api.as_ref().is_some_and(|a| a.admin()));
        let role = if admin { L("管理员", "Administrator") } else { L("普通用户", "Member") };
        let missing = if state != "on" { L("连接后可用", "Available once connected") } else if syncing { L("正在同步…", "Syncing…") } else { L("点上方刷新重试", "Refresh to retry") };
        let network = if state == "on" { L("连接状态、内网 IP 和延迟测试", "Connection, private IP and latency test") }
            else { L("连接状态与接入说明", "Connection status and setup") };
        let profile = group(vec![
            label(&user, 20, Tint::Ink, true).any(),
            label(&format!("{role} · {SITE}"), 13, Tint::Muted, false).gap(4, 6).any(),
            data_row(L("管理范围", "Managed devices"), L("同账号设备", "Devices on this account")),
            option(L("私人网络", "Private network"), network, || app().network_settings()).any(),
            self.reconnect_options().any(),
            option(L("跨账号直连", "Direct connections for shares"), share_choice(&share), || app().direct_sheet(""))
                .enabled(state == "on" || share == "always").any(),
        ]);
        let name = saved.as_ref().map_or(missing.into(), |p| if p.name.is_empty() { L("默认名称", "Default name").into() } else { p.name.clone() });
        let invites = saved.as_ref().map_or(missing, |p| if p.invites { L("已开启", "On") } else { L("已关闭", "Off") });
        let days = saved.as_ref().map_or(missing.into(), |p| if p.days > 0 { duration_label(p.days) } else { L("需更新控制端", "Server update required").into() });
        let ready = saved.is_some() && !syncing && state == "on";
        let choices = group(vec![
            option(L("语言", "Language"), language_name(&self.language()), || app().languages()).any(),
            option(L("主题", "Theme"), theme_name(&theme), || app().themes()).any(),
            switch_row(
                L("开机自启动", "Start at sign-in"),
                L("登录桌面后在托盘中启动，并恢复上次的连接。", "Starts in the tray when you sign in to the desktop and restores your last connection."),
                autostart_file().exists(), || {
                    let saved = set_autostart(&super::link::program(), !autostart_file().exists());
                    app().draw_settings();
                    if !saved {
                        app().message(L("无法更改开机自启动，请检查 ~/.config 的权限。", "Could not change this. Check access to ~/.config."));
                    }
                }).any(),
            switch_row(
                L("自动检查更新", "Check for updates automatically"),
                L("每次启动时检查，有新版本时在页面内提示。", "Checks at every start and shows a notice when there is a new version."),
                self.update_check(), || app().set_update_check()).any(),
            option(L("更新来源", "Update source"), source_name(self.update_source()), || app().update_sources()).any(),
            option(L("网络显示名", "Network name"), &name, || app().edit_network()).enabled(ready).any(),
            option(L("接收新邀请", "Receive new invites"), invites, || app().invites()).enabled(ready).any(),
            option(L("Linux 登录有效期", "Linux session length"), &days, || app().session_length())
                .enabled(ready && saved.as_ref().is_some_and(|p| p.days > 0)).any(),
        ]);
        let mut actions = vec![
            option(L("设备互传", "Device transfer"), L("同账号设备 · HTTPS 中继", "Same account · HTTPS relay"), || app().transfer()).any(),
            option(L("登录会话", "Sessions"), L("查看或注销其他会话", "View or sign out of other sessions"), || app().account_sessions()).any(),
            option(L("最近活动", "Recent activity"), L("显示最近 30 条操作", "View the last 30 actions"), || app().recent_activity()).any(),
            option(L("网页用户中心", "Web console"), L("在浏览器中单独登录", "Sign in separately in a browser"), || app().open_web("/user/#/devices")).any(),
        ];
        if admin {
            actions.push(option(L("管理后台", "Admin console"), L("管理员需在浏览器中重新登录", "Administrators must sign in again in a browser"),
                                || app().open_web("/admin/")).any());
        }
        actions.push(option(L("协议和隐私", "Terms and privacy"), L("用户协议和隐私政策", "Terms of use and privacy policy"), || app().open_web("/terms.html")).any());
        actions.push(option(L("检查更新", "Check for updates"), &(L("当前版本 ", "Current version ").to_string() + VERSION), || app().check_release(true)).any());
        let actions = group(actions);
        let sign_out = wide_button(L("退出登录", "Sign out"), "quiet c-danger", || {
            let words = L("断开网络并清除本机的登录状态？", "Disconnect and clear your saved sign-in?");
            app().approve(words, None, |app| app.request(json!({"do": "logout"}), L("正在退出登录…", "Signing out…"), |_| ()));
        });
        let version = button(&centered(&format!("hahascale   ·   Linux {VERSION}"), 13, Tint::Muted, false), "plain", || app().linux_options())
            .least(-1, 48).hint(L("Linux 选项", "Linux options"));
        let body = stack(vec![profile, choices, actions, sign_out.any(), version.gap(16, 8).any()]);
        let refresh = icon_button("refresh", L("刷新", "Refresh"), Tint::Muted, || app().show_account());
        self.plain_page(Page::Account, L("设置", "Settings"), vec![refresh.any()], body);
    }

    fn unsaved_language(&self, saved: bool) {
        if !saved {
            self.message(L("无法保存语言选择，仅本次生效。", "Language changed for this session only."));
        }
    }

    // -- choices -------------------------------------------------------------
    fn language(&self) -> String {
        text::read(&self.folder, "ui-language.txt", 16).map(|v| v.trim().to_string()).filter(|v| v == "zh" || v == "en").unwrap_or("system".into())
    }
    fn picks<T: Clone + PartialEq + 'static>(&self, items: Vec<(T, String)>, now: &T, height: i32, pick: impl Fn(&App, T) + Clone + 'static) -> gtk::Box {
        let rows = items.into_iter().map(|(value, title)| {
            let (on, pick) = (value == *now, pick.clone());
            choice(&title, on, move || pick(&app(), value.clone())).least(-1, height).gap(0, 9).any()
        });
        stack(rows.collect())
    }
    fn languages(&self) {
        let items = ["system", "zh", "en"].map(|c| (c.to_string(), language_name(c).to_string()));
        let body = self.picks(items.into(), &self.language(), 46, |app, value| {
            let saved = app.choose_language(&value);
            app.draw_settings();
            app.unsaved_language(saved);
        });
        self.open_sheet("language", L("语言", "Language"), body, vec![], App::close_sheet, None);
    }
    fn themes(&self) {
        let items = ["system", "light", "dark"].map(|c| (c.to_string(), theme_name(c).to_string()));
        let body = self.picks(items.into(), &self.get(|s| s.theme.clone()), 46, |app, value| {
            app.apply_theme(&value);
            let saved = text::write(&app.folder, "ui-theme.txt", Some(&value));
            app.draw_settings();
            if !saved {
                app.message(L("无法保存主题选择，仅本次生效。", "Theme changed for this session only."));
            }
        });
        self.open_sheet("theme", L("主题", "Theme"), body, vec![], App::close_sheet, None);
    }
    fn update_sources(&self) {
        let items = Source::ALL.map(|s| (s, source_name(s).to_string()));
        let body = stack(vec![
            label(L("检查更新和下载安装包都使用这里的选择。", "Used to check for updates and to download them."), 14, Tint::Muted, false).gap(0, 12).any(),
            self.picks(items.into(), &self.update_source(), 46, App::set_update_source).any(),
        ]);
        self.open_sheet("update", L("更新来源", "Update source"), body, vec![], App::close_sheet, None);
    }
    fn edit_network(&self) {
        let name = self.get(|s| s.preferences.as_ref().map(|p| p.name.clone())).unwrap_or_default();
        let entry = entry(&name, 36, "", false);
        let e = entry.clone();
        let save = move || {
            let value = e.text().trim().to_string();
            let name = value.clone();
            app().save(move |api| api.set_general(json!({ "networkName": name })), move |app| {
                app.set(|s| s.preferences.iter_mut().for_each(|p| p.name = value.clone()));
                app.draw_settings();
                app.message(L("显示名称已更新", "Name updated"));
            });
        };
        let enter = save.clone();
        entry.connect_activate(move |_| enter());
        let body = stack(vec![
            label(L("留空使用默认名称", "Leave blank for the default name"), 14, Tint::Muted, false).any(),
            framed(&entry, vec![], "field").gap(12, 18).any(),
            main_button(L("保存", "Save"), save).least(-1, 44).any(),
        ]);
        self.open_sheet("name", L("网络显示名", "Network name"), body, vec![], App::close_sheet, None);
        entry.grab_focus();
    }
    fn invites(&self) {
        let on = !self.get(|s| s.preferences.as_ref().is_some_and(|p| p.invites));
        let words = if on {
            L("开启后，其他用户可以向你创建新分享。", "Other users will be able to send you new shares.")
        } else {
            L("关闭后，其他用户将无法向你创建新分享。已接受的分享会保留。",
              "Other users will no longer be able to send you new shares. Existing shares are kept.")
        };
        let title = if on { L("开启接收邀请", "Turn on invites") } else { L("关闭接收邀请", "Turn off invites") };
        self.approve(words, Some(title), move |app| {
            app.save(move |api| api.set_general(json!({ "receiveInvites": on })), move |app| {
                app.set(|s| s.preferences.iter_mut().for_each(|p| p.invites = on));
                app.draw_settings();
                app.message(L("邀请设置已更新", "Invite preference updated"));
            });
        });
    }
    fn session_length(&self) {
        let now = self.get(|s| s.preferences.as_ref().map_or(0, |p| p.days));
        let items = DURATIONS.map(|n| (n, duration_label(n) + if n == now { L(" · 当前", " · Current") } else { "" }));
        let picks = self.picks(items.into(), &now, 44, |app, days| {
            app.save(move |api| api.set_general(json!({ "sessionLoginDays": days })), move |app| {
                app.set(|s| s.preferences.iter_mut().for_each(|p| p.days = days));
                app.draw_settings();
                app.message(L("已更新登录有效期", "Session length updated"));
            });
        });
        let note = label(L("仅对本机本次登录立即生效。使用时自动续期，重新登录恢复 14 天。",
                           "Applies immediately to this sign-in only. Renews with use. Signing in again resets it to 14 days."), 14, Tint::Muted, false);
        let body = stack(vec![note.gap(2, 16).any(), picks.any()]);
        self.open_sheet("duration", L("Linux 登录有效期", "Linux session length"), body, vec![], App::close_sheet, None);
    }
    fn linux_options(&self) {
        let tray = if tray::shown() {
            L("最小化或点 × 后，hahascale 仍在托盘运行。单击图标打开，右键退出程序。", "Minimize or close to keep running. Click the tray icon to open, right-click to quit.")
        } else {
            L("系统托盘不可用。关闭窗口后组网由后台服务保持。", "Tray unavailable. The background service keeps the connection when you close this window.")
        };
        let head = |title| label(title, 15, Tint::Ink, true).side(8).gap(7, 0).any();
        let note = |words| label(words, 13, Tint::Muted, false).side(8).gap(5, 8).any();
        let body = stack(vec![
            group(vec![self.reconnect_options().any()]),
            group(vec![
                head(L("后台运行", "Background")),
                note(tray),
                head(L("登录状态", "Saved sign-in")),
                note(L("登录状态保存在只有系统管理员能读取的文件中。退出账号会清除登录状态。",
                       "Only the system administrator can read this session. Sign out to clear it.")),
            ]),
            soft_button(L("退出程序", "Quit app"), || app().quit()).any(),
        ]);
        self.open_sheet("options", L("Linux 选项", "Linux options"), body, vec![], App::close_sheet, None);
    }

    // -- records -------------------------------------------------------------
    fn loading(&self, kind: &'static str, title: &str, refresh: fn(&App)) {
        let body = stack(vec![label(L("读取中…", "Loading…"), 14, Tint::Muted, false).any()]);
        self.open_sheet(kind, title, body, vec![], App::close_sheet, Some(refresh));
    }
    fn account_sessions(&self) {
        self.loading("sessions", L("登录会话", "Sessions"), App::account_sessions);
        self.read(|api| api.list("sessions"), |app, rows| app.show_sessions(&rows, 0));
    }
    fn show_sessions(&self, rows: &[Value], first: usize) {
        let body = stack(vec![]);
        if rows.is_empty() {
            body.add(&label(L("暂无会话", "No sessions"), 14, Tint::Muted, false));
        }
        for item in rows.iter().skip(first).take(20) {
            let name = item["client"].as_str().filter(|v| !v.is_empty()).unwrap_or(L("未知客户端", "Unknown client")).to_string();
            let expiry = say!("{} 到期", "Expires {}", event_time(item["expiresAt"].as_str().unwrap_or_default()));
            if item["current"] == true {
                body.add(&label(&(name + L(" · 本次登录", " · This sign-in")), 15, Tint::Violet, true).side(8).gap(7, 0));
                body.add(&label(&expiry, 13, Tint::Muted, false).side(8).gap(4, 7));
                continue;
            }
            let id = item["id"].as_str().unwrap_or_default().to_string();
            let words = format!("{}\n{name}\n{expiry}", L("注销此登录会话？", "Sign out this session?"));
            let on = !id.is_empty();
            body.add(&option(&name, &expiry, move || {
                let id = id.clone();
                app().approve(&words, None, move |app| {
                    let id = id.clone();
                    app.save(move |api| api.end_session(Some(&id)), App::account_sessions);
                });
            }).enabled(on));
        }
        if rows.len() > 20 {
            let all = rows.to_vec();
            body.add(&pager(rows.len(), first, move |app, n| app.show_sessions(&all, n)));
        }
        if rows.iter().any(|r| r["current"] != true) {
            body.add(&soft_button(L("注销其他所有会话", "Sign out all other sessions"), || {
                let words = L("注销此账号的所有其他网页和客户端会话？", "Sign out every other browser and app session?");
                app().approve(words, None, |app| app.save(|api| api.end_session(None), App::account_sessions));
            }).gap(8, 0));
        }
        self.open_sheet("sessions", L("登录会话", "Sessions"), body, vec![], App::close_sheet, Some(App::account_sessions));
    }
    fn recent_activity(&self) {
        self.loading("activity", L("最近活动", "Recent activity"), App::recent_activity);
        self.read(|api| api.list("logs"), |app, rows| {
            let body = stack(vec![]);
            for item in rows.iter().take(30) {
                let mut detail = event_time(item["at"].as_str().unwrap_or_default());
                if let Some(more) = item["detail"].as_str().filter(|v| !v.is_empty()) {
                    detail += &format!("  ·  {more}");
                }
                let action = item["action"].as_str().unwrap_or_default();
                body.add(&group(vec![
                    label(action, 15, Tint::Ink, true).gap(7, 0).any(),
                    label(&detail, 13, Tint::Muted, false).gap(5, 7).any(),
                ]));
            }
            if rows.is_empty() {
                body.add(&label(L("暂无活动记录", "No recent activity"), 14, Tint::Muted, false));
            }
            app.open_sheet("activity", L("最近活动", "Recent activity"), body, vec![], App::close_sheet, Some(App::recent_activity));
        });
    }
}
pub fn pager(total: usize, first: usize, show: impl Fn(&App, usize) + 'static) -> Widget {
    let show = std::rc::Rc::new(show);
    let s = show.clone();
    let before = soft_button(L("上一页", "Previous"), move || s(&app(), first.saturating_sub(20))).enabled(first > 0);
    let after = soft_button(L("下一页", "Next"), move || show(&app(), first + 20)).enabled(first + 20 < total);
    let page = label(&format!("{} / {}", first / 20 + 1, total.div_ceil(20)), 14, Tint::Muted, false);
    row(page.any(), vec![before.after(8).any(), after.any()]).gap(4, 12).any()
}
