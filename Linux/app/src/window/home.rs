//! The device directory and the details of a device.
use super::{app, link, live, ping::route_tint, ui::*, unique, work, App, Live, Page, Tint};
use gtk::{gdk, glib, pango, prelude::*, Widget};
use hahascale::{
    api::Device,
    say,
    text::{self, L},
};
use serde_json::json;

#[derive(Default)]
pub struct Home {
    query: String,
    filter: usize,
    selected: String,
    /// What the list shows now.
    shown: Vec<Row>,
    title: String,
    offset: f64,
    view: glib::WeakRef<gtk::ScrolledWindow>,
    panel: Vec<Live>,
}
#[derive(Clone, PartialEq, Debug, Default)]
struct Row {
    ip: String,
    name: String,
    under: String,
    access: String,
    favorite: bool,
    online: bool,
    shared: bool,
    route: Vec<(String, Tint)>,
    picked: bool,
}

pub fn filters() -> [&'static str; 6] {
    [L("全部", "All"), L("在线", "Online"), L("收藏", "Favorites"), L("我的", "Mine"), L("共享", "Shared"), L("离线", "Offline")]
}
pub fn exit_path(mode: &str) -> &'static str {
    match mode {
        "DIRECT" => L("P2P 直连", "P2P direct"),
        "RELAY" => L("VPS 中继", "VPS relay"),
        _ => L("路径未确认", "Unconfirmed"),
    }
}
fn exit_tint(mode: &str) -> Tint {
    if mode == "DIRECT" { Tint::Green } else { Tint::Muted }
}
fn services(d: &Device) -> String {
    let all = if d.access == "all" { L("不限服务", "All services") } else { &d.access };
    match (d.exit_node, d.access.as_str()) {
        (true, "none") => L("仅出口节点", "Exit node only").into(),
        (true, _) => all.to_string() + L("  ·  出口节点", "  ·  Exit node"),
        _ => all.into(),
    }
}
/// Host names come from other computers.
fn host_name(d: &Device) -> &str {
    let host = d.hostname.trim();
    let odd = |c: char| c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}');
    if host.chars().count() <= 256 && !host.chars().any(odd) { host } else { "" }
}

impl App {
    /// The device, and whether another account shares it.
    pub fn lookup(&self, ip: &str) -> Option<Device> {
        self.get(|s| s.rows.iter().chain(&s.shared).find(|d| d.ip == ip).cloned())
    }
    pub fn availability(&self, d: &Device) -> (String, Tint) {
        let s = self.s.borrow();
        let peer = s.status.peer(&d.ip);
        if s.stale || !s.status.on() {
            (L("状态待刷新", "Status unavailable").into(), Tint::Muted)
        } else if d.limited {
            (L("已暂停", "Paused").into(), Tint::Amber)
        } else if !d.online {
            (L("离线", "Offline").into(), Tint::Muted)
        } else if d.ip == s.status.ip {
            (L("在线", "Online").into(), Tint::Green)
        } else if d.shared && d.access == "none" {
            (exit_path(&peer.exit_path).into(), exit_tint(&peer.exit_path))
        } else {
            (peer.path.clone(), route_tint(peer.direct, peer.relayed && !d.shared))
        }
    }

    // -- page ----------------------------------------------------------------
    fn header(&self) -> (Widget, Live) {
        let (state, on, user) = self.get(|s| (s.status.state.clone(), s.status.on(), s.status.user.clone()));
        let title = if on { L("断开连接", "Disconnect") } else { L("重新连接", "Reconnect") };
        let toggle = button(&switch(on), "plain", || app().toggle_connection()).least(-1, 48).after(10).hint(title);
        let words = match state.as_str() {
            "on" => L("已连接", "Connected"),
            "waiting" | "connecting" => L("等待重连", "Reconnecting"),
            _ => L("已断开", "Disconnected"),
        };
        let identity = single("", 13, Tint::Muted, false);
        let info = stack(vec![single(words, 16, if on { Tint::Green } else { Tint::Ink }, true).any(), identity.clone().any()]);
        let status = button(&info.middle(), "plain", || app().network_settings()).least(-1, 48).hint(L("私人网络", "Private network"));
        let refresh = icon_button("refresh", L("刷新", "Refresh"), Tint::Muted, || app().load_devices()).enabled(on);
        let web = icon_button("web", L("网页控制台", "Web console"), Tint::Accent, || app().open_web("/user/#/devices"));
        let mut tools = vec![refresh.any(), web.any()];
        if !self.layout.get().rail {
            tools.push(icon_button("share", L("分享", "Sharing"), Tint::Ink, || app().open_shares()).any());
        }
        tools.push(self.avatar());
        let all = beside(toggle.any(), row(status.any(), tools).any()).side(16).gap(7, 7);
        let update = live(move |app| {
            let text = if on { app.get(|s| s.status.ip.clone()) } else { user.clone() };
            identity.set_text(&text);
            identity.set_tooltip_text(Some(&text));
        });
        (all.any(), update)
    }
    pub fn avatar(&self) -> Widget {
        let user = self.get(|s| s.status.user.clone());
        let first: String = user.chars().next().unwrap_or('H').to_uppercase().collect();
        let circle = gtk::Label::new(Some(&first)).class("avatar").least(40, 40);
        let b = button(&circle, "icon", || app().show_account()).middle().named(L("账户设置", "Account settings"));
        b.set_margin_start(4);
        b.set_tooltip_text(Some(&user));
        b.any()
    }
    fn rail(&self) -> Widget {
        let item = |glyph, title: &str, on: bool, action: fn()| {
            let color = if on { Tint::Violet } else { Tint::Muted };
            let words = stack(vec![icon(glyph, color, 21).any(), centered(title, 13, color, on).gap(3, 0).any()]).gap(6, 6);
            button(&words, if on { "soft tab" } else { "plain" }, action).gap(0, 6).named(title).any()
        };
        let all = stack(vec![
            item("device", L("设备", "Devices"), true, || app().scroll_top()),
            item("share", L("分享", "Sharing"), false, || app().open_shares()),
            item("settings", L("设置", "Settings"), false, || app().show_account()),
        ]);
        let wide = self.layout.get().wide;
        let all = card(all.any(), "card rail", 8, 8).least(if wide { 96 } else { 86 }, -1);
        all.set_valign(gtk::Align::Start);
        let view = scroll(&all).after(16);
        view.set_policy(gtk::PolicyType::Never, gtk::PolicyType::External);
        view.set_hexpand(false); // Its labels would like more room.
        view.any()
    }
    fn exit_card(&self) -> (Widget, Live) {
        let value = label("", 16, Tint::Ink, true);
        let words = stack(vec![label(L("出口节点", "EXIT NODE"), 12, Tint::Muted, true).any(), value.clone().gap(3, 0).any()]);
        let line = row(words.any(), vec![icon("arrow", Tint::Violet, 20).any()]);
        let choice = button(&card(line.any(), "card exit", 15, 9), "plain", || app().choose_exit()).side(16).gap(2, 10);
        let choice = choice.named(L("出口节点", "Exit node"));
        let b = choice.clone();
        let update = live(move |app| {
            let (words, color) = app.exit_label();
            value.set_text(&words);
            tint(&value, color);
            b.set_sensitive(app.get(|s| s.status.on() || s.status.exit_keep));
        });
        (choice.any(), update)
    }
    fn search(&self) -> Widget {
        let prompt = L("搜索设备、IP 或标签", "Search devices, IPs or tags");
        let query = self.get(|s| s.home.query.clone());
        let entry = entry(&query, 120, prompt, false).hint(prompt);
        let e = entry.clone();
        let clear = icon_button("close", L("清空搜索", "Clear search"), Tint::Muted, move || e.set_text(""));
        clear.show_if(!query.is_empty());
        let filter = icon_button("filter", L("筛选设备", "Filter devices"), Tint::Violet, || ());
        filter.switch_class("picked", self.get(|s| s.home.filter > 0));
        filter.connect_clicked(|b| {
            let items = filters().into_iter().enumerate().map(|(n, title)| {
                let mut item = item(title, "", true, move || app().filter(n));
                if app().get(|s| s.home.filter) == n {
                    item.color = Tint::Violet;
                }
                item
            });
            menu(items.collect()).popup_at_widget(b, gdk::Gravity::SouthWest, gdk::Gravity::NorthWest, None);
        });
        let c = clear.clone();
        entry.connect_changed(move |e| {
            let value = e.text().to_string();
            c.show_if(!value.is_empty());
            app().set(|s| s.home.query = value);
            app().scroll_top();
            app().refresh_live();
        });
        let frame = framed(&entry, vec![clear.any(), filter.any()], "field search");
        let glyph = icon("search", Tint::Muted, 20);
        glyph.set_margin_start(14);
        frame.pack_start(&glyph, false, false, 0);
        frame.reorder_child(&glyph, 0);
        frame.any()
    }
    fn scroll_top(&self) {
        self.set(|s| s.home.offset = 0.0);
        if let Some(view) = self.get(|s| s.home.view.upgrade()) {
            scroll_to(&view, 0.0);
        }
    }
    fn filter(&self, n: usize) {
        self.set(|s| (s.home.filter, s.home.offset) = (n, 0.0));
        self.home();
    }

    pub fn home(&self) {
        let (header, show_header) = self.header();
        let (choice, show_exit) = self.exit_card();
        let (state, filter, name) = self.get(|s| {
            let name = s.preferences.as_ref().map(|p| p.name.trim().to_string()).unwrap_or_default();
            (s.status.state.clone(), s.home.filter, name)
        });
        let mut updates = vec![show_header, show_exit];
        let list = stack(vec![]);
        let count = word("", 12, Tint::Muted, false);
        let title = if name.is_empty() { L("我的设备", "My devices").into() } else { name };
        let mut tools = vec![count.clone().any()];
        if filter > 0 && state == "on" {
            tools.push(small_button(&format!("{}  ×", filters()[filter]), "soft", || app().filter(0)).any());
        }
        let head = row(single(&title, 18, Tint::Ink, true).any(), tools).side(3).least(-1, 52);
        head.set_spacing(8);
        let inside = stack(vec![head.any(), list.clone().any()]).gap(0, 4);
        let view = scroll(&inside);
        let browser = stack(vec![]);
        if state == "on" {
            let frame = self.search();
            browser.add(&frame);
        }
        browser.pack_start(&view, true, true, 0);
        let main = gtk::Box::new(gtk::Orientation::Horizontal, 0).side(16).gap(4, 0);
        let layout = self.layout.get();
        if layout.rail {
            main.set_margin_start(if layout.wide { 14 } else { 6 });
            main.pack_start(&self.rail(), false, false, 0);
        }
        main.pack_start(&browser, true, true, 0);
        let panel = stack(vec![]);
        let mut split = None;
        if layout.wide && state == "on" {
            let holder = gtk::Box::new(gtk::Orientation::Vertical, 0).class("card side").gap(0, 4);
            holder.set_margin_start(16);
            holder.set_hexpand(false);
            holder.pack_start(&panel.clone().side(17).gap(15, 15), true, true, 0);
            main.pack_start(&holder, false, false, 0);
            split = Some(holder);
        }
        updates.push(live(move |app| app.update_list(&list, &count, &panel)));
        let page = stack(vec![header, choice]);
        page.pack_start(&main, true, true, 0);
        let offset = self.get(|s| s.home.offset);
        self.set(|s| s.home.shown.clear());
        self.set(|s| s.home.title.clear());
        self.set(|s| s.home.view.set(Some(&view)));
        start_at(&view, offset);
        view.vadjustment().connect_value_changed(|b| {
            let app = app();
            if app.get(|s| s.page) == Page::Home {
                app.set(|s| s.home.offset = b.value());
            }
        });
        self.show_page(Page::Home, &page, updates);
        self.split.replace(split);
        self.fit();
    }
    // -- list ----------------------------------------------------------------
    fn compute(&self) -> (Vec<Row>, usize, usize, usize) {
        let s = self.s.borrow();
        let terms: Vec<_> = s.home.query.to_lowercase().split_whitespace().map(String::from).collect();
        let (own_ip, user) = (&s.status.ip, &s.status.user);
        let matches = |d: &Device| {
            let online = d.online && !d.limited;
            let kind = match s.home.filter {
                1 => online,
                2 => d.favorite,
                3 => !d.shared,
                4 => d.shared,
                5 => !online,
                _ => true,
            };
            let owner = if d.shared { &d.owner } else { user };
            let hay = [&d.name, &d.ip, &d.ipv6, owner, &d.access, &d.hostname, &d.version, &d.note, &d.os, &d.labels.join(" ")];
            let hay = hay.map(|v| v.to_lowercase()).join(" ");
            kind && terms.iter().all(|t| hay.contains(t.as_str()))
        };
        let mut own = unique(s.rows.iter());
        own.sort_by_key(|d| (d.ip != *own_ip, !d.favorite, !d.online, d.name.to_lowercase()));
        let mut shared = unique(s.shared.iter());
        shared.sort_by_key(|d| (d.owner.to_lowercase(), !d.online, d.name.to_lowercase()));
        let (mut online, mut total, mut given) = (0, 0, 0);
        let mut found = Vec::new();
        for d in own.into_iter().chain(shared).filter(|d| matches(d)) {
            let good = d.online && !d.limited && !s.stale;
            if d.shared {
                given += 1;
            } else {
                total += 1;
                online += usize::from(good);
            }
            let mine = d.ip == *own_ip;
            let mut route = Vec::new();
            if d.shared && d.exit_node && d.access != "none" && d.online {
                let peer = s.status.peer(&d.ip);
                route.push((L("服务 · ", "Services · ").to_string() + &peer.path, route_tint(peer.direct, false)));
                route.push((L("出口 · ", "Exit · ").to_string() + exit_path(&peer.exit_path), exit_tint(&peer.exit_path)));
            } else if d.limited || !s.stale && !(mine && d.online) {
                route.push(self.availability(d));
            }
            let under = if d.shared { "  ·  ".to_string() + &d.owner } else if mine { L("  ·  本机", "  ·  This device").into() } else { String::new() };
            found.push(Row {
                ip: d.ip.clone(),
                name: d.name.clone(),
                under: d.ip.clone() + &under,
                access: if d.shared { services(d) } else { String::new() },
                favorite: d.favorite,
                online: good,
                shared: d.shared,
                route,
                picked: false,
            });
        }
        (found, online, total, given)
    }
    fn update_list(&self, list: &gtk::Box, count: &gtk::Label, panel: &gtk::Box) {
        let state = self.get(|s| s.status.state.clone());
        if state != "on" {
            if list.children().is_empty() {
                list.add(&label(L("网络已断开，重连后刷新设备。", "Reconnect to see your devices."), 14, Tint::Muted, false).gap(20, 0));
                list.add(&main_button(L("重新连接", "Reconnect"), || app().toggle_connection()).gap(16, 0));
                if state != "down" {
                    list.add(&soft_button(L("停止自动重连", "Stop retrying"), || app().stop_retry()).gap(10, 0));
                }
                list.show_all();
            }
            return;
        }
        let (mut rows, online, total, given) = self.compute();
        let mut words = say!("{} 在线  /  {} 台", "{} / {} online", online, total);
        if given > 0 {
            words += &say!("  ·  {} 台分享", "  ·  {} shared", given);
        }
        count.set_text(if self.get(|s| s.stale) { L("等待刷新", "Unavailable") } else { &words });
        if self.layout.get().wide {
            let picked = self.get(|s| s.home.selected.clone());
            let at = rows.iter().position(|r| r.ip == picked).unwrap_or(0);
            if let Some(row) = rows.get_mut(at) {
                row.picked = true;
                let ip = row.ip.clone();
                self.set(|s| s.home.selected = ip);
            }
        }
        // Rebuilt only after a change, so that the pointer and the keyboard keep their place.
        let query = self.get(|s| s.home.query.clone());
        let title = format!("{query}\n{}", self.get(|s| s.loaded.is_some()));
        if !list.children().is_empty() && self.get(|s| s.home.shown == rows && s.home.title == title) {
            self.update_panel(panel, false);
            return;
        }
        clear(list);
        let mut shared = false;
        for r in &rows {
            if r.shared && !shared {
                shared = true;
                list.add(&label(L("分享给我的设备", "Shared with me"), 17, Tint::Ink, true).side(3).gap(20, 6));
                list.add(&label(L("点击查看详情，长按或右键可测试延迟。", "Select a device for details or right-click to test latency."),
                                13, Tint::Muted, false).side(3).gap(0, 8));
            }
            list.add(&self.device_row(r, &query));
        }
        if rows.is_empty() {
            let narrowed = !query.trim().is_empty() || self.get(|s| s.home.filter) > 0;
            let words = if narrowed {
                L("没有找到匹配的设备", "No matching devices")
            } else if self.get(|s| s.loaded.is_none() || s.rows.is_empty() && s.api.is_none()) {
                L("正在读取设备…", "Loading devices…")
            } else {
                L("暂无设备。设备加入网络后，点击刷新即可查看。", "No devices yet. Refresh after a device joins the network.")
            };
            let blank = stack(vec![
                icon(if narrowed { "search" } else { "device" }, Tint::Muted, 28).any(),
                centered(words, 13, Tint::Muted, false).gap(10, 0).any(),
            ]);
            if narrowed {
                blank.add(&soft_button(L("清除筛选", "Clear filters"), || {
                    app().set(|s| s.home.query.clear());
                    app().filter(0);
                }).gap(12, 0));
            }
            list.add(&blank.side(14).gap(20, 20));
        }
        list.show_all();
        self.set(|s| (s.home.shown, s.home.title) = (rows, title));
        self.update_panel(panel, true);
    }
    fn device_row(&self, r: &Row, query: &str) -> Widget {
        let name = single(&r.name, 16, Tint::Ink, true);
        let under = single(&r.under, 14, Tint::Muted, false).class("mono");
        highlight(&name, &r.name, query);
        highlight(&under, &r.under, query);
        let line = row(name.any(), if r.favorite { vec![icon("star", Tint::Violet, 14).any()] } else { vec![] });
        let mut words = vec![line.any(), under.gap(4, 0).any()];
        if !r.access.is_empty() {
            words.push(single(&r.access, 13, Tint::Violet, true).gap(3, 0).any());
        }
        let below = self.layout.get().below;
        let route = r.route.iter().map(|(words, color)| {
            let l = word(words, 12, *color, false);
            l.set_xalign(if below { 0.0 } else { 1.0 });
            if !below && l.preferred_width().1 > 96 {
                l.set_line_wrap(true);
                l.set_justify(gtk::Justification::Right);
                l.set_max_width_chars(1);
                l.set_size_request(96, -1);
            }
            l.any()
        });
        let paths = stack(route.collect()).middle();
        let line = if below {
            words.push(paths.any());
            stack(words).middle()
        } else {
            paths.set_margin_start(4);
            row(stack(words).middle().any(), vec![paths.any()])
        };
        let body = beside(dot(if r.online { Tint::Green } else { Tint::Idle }).any(), line.any());
        let ip = r.ip.clone();
        let open = button(&body, "device", move || {
            let app = app();
            app.set(|s| s.home.selected = ip.clone());
            if app.layout.get().wide {
                app.refresh_live();
            } else {
                app.details(&ip);
            }
        }).least(-1, 67).named(&format!("{}  {}  {}", r.name, r.ip, r.route.first().map_or("", |v| &v.0)));
        open.set_tooltip_text(Some(&if r.shared {
            L("查看分享详情", "View share details").into()
        } else {
            let state = r.route.first().map_or(L("在线", "Online"), |v| &v.0);
            state.to_string() + L("  ·  长按或右键查看更多", "  ·  Hold or right-click for actions")
        }));
        let ip = r.ip.clone();
        with_menu(&open, move || app().device_menu(&ip));
        let ip = r.ip.clone();
        let copy = icon_button("copy", &(L("复制 ", "Copy ").to_string() + &ip), Tint::Muted, move || app().copy(&ip));
        let ip = r.ip.clone();
        with_menu(&copy, move || app().device_menu(&ip));
        let line = row(open.any(), vec![copy.after(2).any()]);
        line.switch_class("picked", r.picked);
        let all = stack(vec![line.any()]).class("line");
        all.any()
    }
    pub fn device_menu(&self, ip: &str) -> gtk::Menu {
        let Some(d) = self.lookup(ip) else { return menu(vec![]) };
        let (peer, own) = self.get(|s| (s.status.peer(ip), s.status.ip == ip));
        let mut items = Vec::new();
        if !own {
            let route = if peer.ping && !d.shared { format!("  ·  {}", peer.path) } else { String::new() };
            let (name, ip) = (d.name.clone(), d.ip.clone());
            items.push(item(&format!("Ping{route}"), "ping", peer.ping, move || app().show_ping(&name, &ip)));
        }
        let mut copy = |title: &str, value: &str| {
            if !value.is_empty() {
                let value = value.to_string();
                items.push(item(title, "copy", true, move || app().copy(&value)));
            }
        };
        copy(L("复制 IPv4 地址", "Copy IPv4 address"), &d.ip);
        copy(L("复制 IPv6 地址", "Copy IPv6 address"), &d.ipv6);
        copy(L("复制主机名", "Copy host name"), host_name(&d));
        if !d.shared {
            let title = if d.favorite { L("取消置顶", "Unpin") } else { L("置顶", "Pin to top") };
            items.push(item(title, "pin", true, move || app().pin(&d)));
        }
        menu(items)
    }
    fn pin(&self, d: &Device) {
        let (id, ip, on) = (d.id.clone(), d.ip.clone(), !d.favorite);
        self.save(move |api| api.favorite(&id, on), move |app| {
            app.set(|s| s.rows.iter_mut().filter(|d| d.ip == ip).for_each(|d| d.favorite = on));
            app.home();
            app.load_devices();
        });
    }

    // -- details -------------------------------------------------------------
    fn update_panel(&self, panel: &gtk::Box, rebuild: bool) {
        if !self.layout.get().wide || panel.parent().is_none() {
            return;
        }
        let ip = self.get(|s| s.home.selected.clone());
        if rebuild || panel.children().is_empty() || panel.widget_name() != ip {
            clear(panel);
            panel.set_widget_name(&ip);
            let mut updates = vec![];
            match self.lookup(&ip) {
                Some(d) => {
                    let (body, live) = self.device_details(&d);
                    panel.pack_start(&scroll(&body), true, true, 0);
                    updates = live;
                }
                None => panel.add(&label(L("选择一台设备查看详情", "Select a device to view details"), 13, Tint::Muted, false)),
            }
            panel.show_all();
            self.set(|s| s.home.panel = updates);
        }
        for action in self.get(|s| s.home.panel.clone()) {
            action(self);
        }
    }
    fn details(&self, ip: &str) {
        if let Some(d) = self.lookup(ip) {
            let (body, live) = self.device_details(&d);
            self.open_sheet("details", L("设备详情", "Device details"), body, live, App::close_sheet, None);
        }
    }
    fn device_details(&self, d: &Device) -> (gtk::Box, Vec<Live>) {
        let system = d.os.to_lowercase();
        let glyph = if ["android", "ios", "ipad"].iter().any(|k| system.contains(k)) { "mobile" }
            else if system.contains("linux") { "server" } else { "device" };
        let badge = gtk::Box::new(gtk::Orientation::Vertical, 0).class("badge").least(48, 48).after(13).middle();
        badge.pack_start(&icon(glyph, Tint::Violet, 24), true, true, 0);
        let state = if d.shared { label("", 14, Tint::Muted, false) } else { label("", 13, Tint::Muted, true) };
        let words = stack(vec![label(&d.name, 20, Tint::Ink, true).any(), state.clone().gap(5, 0).any()]).middle();
        let mut tools = vec![];
        if !d.shared {
            let copy = d.clone();
            let title = if d.favorite { L("取消置顶", "Unpin") } else { L("置顶设备", "Pin device") };
            tools.push(icon_button("pin", title, if d.favorite { Tint::Violet } else { Tint::Muted }, move || app().pin(&copy)).any());
        }
        let body = stack(vec![beside(badge.any(), row(words.any(), tools).any()).gap(8, 10).any()]);
        let add = |w: Widget| body.add(&w);
        if d.shared {
            add(label(&services(d), 14, Tint::Violet, true).gap(0, 6).any());
        }
        let hint = if d.shared { label("", 13, Tint::Muted, false) } else { label("", 15, Tint::Muted, true) };
        add(hint.clone().any());
        let own = self.get(|s| s.status.ip == d.ip);
        let (name, ip) = (d.name.clone(), d.ip.clone());
        let ping = soft_button("Ping", move || app().show_ping(&name, &ip)).gap(10, 0);
        let exits = soft_button(L("查看出口节点", "View exit nodes"), || app().choose_exit()).gap(8, 0);
        if d.shared && d.exit_node {
            add(exits.clone().any());
        }
        add(address(L("IPv4 地址", "IPv4 address"), &d.ip).gap(19, 11).any());
        if !d.ipv6.is_empty() {
            add(address(L("IPv6 地址", "IPv6 address"), &d.ipv6).gap(0, 11).any());
        }
        let user = self.get(|s| s.status.user.clone());
        add(data_row(L("所有者", "Owner"), if d.shared { &d.owner } else { &user }));
        if d.shared && !d.os.is_empty() {
            add(data_row(L("操作系统", "Operating system"), &d.os));
        }
        add(data_row(L("网络", "Network"), "haha VPN"));
        // Own devices keep Ping in the menu of the list only.
        if d.shared {
            add(ping.clone().any());
        } else {
            add(label(L("同账号设备连接后，可直接用这个 IP 访问对方已开启的服务。",
                        "Once both devices connect with the same account, use this IP to access services on the other device."),
                      13, Tint::Muted, false).gap(0, 6).any());
        }
        let security = self.security(d, own);
        add(security.0);
        if !host_name(d).is_empty() {
            add(address(L("主机名", "Host name"), host_name(d)).gap(10, 11).any());
        }
        for (title, value) in [
            (L("版本", "Version"), &d.version), (L("最近活动", "Recent activity"), &d.last_seen),
            (L("过期时间", "Expires"), &d.expires), (L("标签", "Tags"), &d.labels.join(", ")), (L("备注", "Notes"), &d.note),
        ] {
            if !value.is_empty() {
                add(data_row(title, value));
            }
        }
        if !d.shared && !d.owner.is_empty() {
            let (a, b) = (d.clone(), d.clone());
            let title = if d.favorite { L("取消收藏", "Unfavorite") } else { L("收藏设备", "Favorite") };
            add(even(8, vec![
                soft_button(title, move || app().pin(&a)).any(),
                soft_button(L("编辑资料", "Edit details"), move || app().edit_device(&b)).any(),
            ]).gap(14, 0).any());
            if !d.locked {
                let copy = d.clone();
                let b = soft_button(block_title(d), move || app().confirm_block(&copy)).gap(10, 0);
                if !(d.blocked || d.pending) {
                    b.style_context().add_class("c-halt");
                }
                add(b.any());
            }
        }
        let ip = d.ip.clone();
        let update = live(move |app| {
            let Some(d) = app.lookup(&ip) else { return };
            let (words, color) = app.availability(&d);
            let peer = app.get(|s| s.status.peer(&ip));
            if d.shared {
                state.set_text(&if d.online && d.exit_node { exit_path(&peer.exit_path) } else { &words });
                hint.set_text(app.shared_hint(&d));
                ping.set_sensitive(peer.ping);
                exits.set_sensitive(d.online && app.get(|s| s.status.on() && !s.stale));
                return;
            }
            let online = d.online && !d.limited && app.get(|s| s.status.on() && !s.stale);
            let system = if d.os.is_empty() { String::new() } else { format!(" · {}", d.os) };
            state.set_text(&format!("●  {}{system}", if online { L("在线", "Online") } else { &words }));
            tint(&state, if online { Tint::Green } else { color });
            hint.set_text(&(L("当前路径 · ", "Current path · ").to_string() + &words));
            hint.set_tooltip_text(Some(&peer.hint));
            tint(&hint, color);
            hint.show_if(online && !own);
        });
        (body, vec![update, security.1])
    }
    /// The state of the encryption, and what to do after a key changed.
    fn security(&self, d: &Device, own: bool) -> (Widget, Live) {
        let title = label("", 15, Tint::Green, true);
        let heading = label(L("安全码", "Safety code"), 12, Tint::Muted, false).gap(8, 0);
        let code = label("", 15, Tint::Ink, false).class("mono").gap(4, 0);
        let note = label("", 13, Tint::Muted, false).gap(8, 0);
        let ip = d.ip.clone();
        let trust = soft_button(L("信任新密钥", "Trust the new key"), move || {
            let (ip, safety) = (ip.clone(), app().get(|s| s.status.peer(&ip).safety));
            app().approve(L("已核对安全码，确认信任这台设备的新密钥？", "Trust the new key of this device? Compare the safety code first."), None, move |app| {
                app.request(json!({"do": "trust", "ip": ip, "safety": safety}), "", |_| ());
            });
        }).gap(10, 0);
        let all = stack(vec![title.clone().any(), heading.clone().any(), code.clone().any(), note.clone().any(), trust.clone().any()]).gap(6, 12);
        let (ip, shown) = (d.ip.clone(), all.clone());
        let update = live(move |app| {
            let Some(d) = app.lookup(&ip) else { return };
            let peer = app.get(|s| s.status.peer(&ip));
            let (known, old) = (!peer.safety.is_empty(), d.online && !d.e2ee);
            shown.show_if(!own && (known || old));
            title.set_text(if peer.key_changed { L("密钥已变化，互访已停止", "Key changed. Connection stopped") }
                else if known { L("端到端加密已开启", "End-to-end encrypted") }
                else { L("需要更新", "Update needed") });
            tint(&title, if known && !peer.key_changed { Tint::Green } else { Tint::Amber });
            code.set_text(&peer.safety);
            heading.show_if(known);
            code.show_if(known);
            note.set_text(if peer.key_changed {
                L("对方可能重装过系统或应用，也可能有人冒充。请通过电话等方式与对方核对安全码，一致后再信任。",
                  "The device may have been reinstalled, or someone may be impersonating it. Compare the code with the other device, for example by phone, before you trust it.")
            } else if known {
                L("服务器不能读取你们之间传输的内容。两台设备显示相同的安全码，就说明没有人冒充。",
                  "The server cannot read what these devices exchange. If both show the same code, nobody is impersonating them.")
            } else {
                L("此设备的版本还不支持端到端加密，更新到 2.0.0 或更高版本后才能互访。",
                  "This device does not support end-to-end encryption yet. Update it to 2.0.0 or later to connect.")
            });
            trust.show_if(peer.key_changed);
        });
        (all.any(), update)
    }
    /// What a test of a shared device measures, or why there is none.
    pub fn shared_hint(&self, d: &Device) -> &'static str {
        let (peer, stale) = self.get(|s| (s.status.peer(&d.ip), s.stale || !s.status.on()));
        if stale {
            L("分享已变更或列表待刷新。请返回设备列表。", "The share changed or the list needs refreshing. Return to the device list.")
        } else if !d.online {
            L("设备离线，上线后可重新测试。", "Device offline. Try again when it reconnects.")
        } else if d.exit_node && peer.grant {
            L("通过 VPS 中继测量出口发现请求的往返时间。对方需开启出口。", "Measures an exit discovery round trip via the VPS relay. The peer must be sharing its exit.")
        } else if d.exit_node {
            L("未确认出口授权，暂时无法测试。", "Exit access is unconfirmed. Ping is unavailable.")
        } else if peer.ping {
            L("测量已验证的 UDP 直连探测往返时间。", "Measures the round trip of a UDP probe on the verified direct path.")
        } else {
            L("仅共享服务时，Ping 需要已验证的跨账号直连。", "Service-only shares require a verified direct connection for Ping.")
        }
    }
    fn confirm_block(&self, d: &Device) {
        let blocked = d.blocked || d.pending;
        let words = if blocked { L("确认恢复这台设备的网络访问权限？", "Restore network access for this device?") }
            else { L("确认暂停这台设备的网络访问权限？", "Suspend network access for this device?") };
        let id = d.id.clone();
        let body = stack(vec![
            label(&d.name, 18, Tint::Ink, true).gap(8, 10).any(),
            label(words, 15, Tint::Muted, false).gap(0, 20).any(),
            main_button(block_title(d), move || {
                let id = id.clone();
                app().save(move |api| api.block(&id, !blocked), |app| {
                    app.home();
                    app.load_devices();
                });
            }).any(),
        ]);
        self.open_sheet("device-confirm", block_title(d), body, vec![], App::home, None);
    }
    fn edit_device(&self, d: &Device) {
        let alias = entry(&d.alias, 48, L("留空使用主机名", "Leave blank to use the host name"), false);
        let note = entry(&d.note, 240, L("仅自己可见", "Private notes"), false);
        let tags = entry(&d.labels.join(","), 199, L("逗号分隔，最多 8 个", "Up to 8 tags, separated by commas"), false);
        let body = stack(vec![
            field(L("设备别名", "Device alias"), &alias),
            field(L("我的备注", "My notes"), &note),
            field(L("设备标签", "Device tags"), &tags),
        ]);
        let id = d.id.clone();
        body.add(&main_button(L("保存资料", "Save details"), move || {
            let labels = tags.text().replace('，', ",");
            let labels: Vec<String> = if labels.trim().is_empty() { vec![] } else { labels.split(',').map(|v| v.trim().into()).collect() };
            if labels.len() > 8 || labels.iter().any(|v| !(1..=24).contains(&v.chars().count())) {
                return app().message(L("最多填写 8 个标签，每个 1–24 个字符。", "Use up to 8 tags of 1–24 characters each."));
            }
            let (id, alias, note) = (id.clone(), alias.text().trim().to_string(), note.text().trim().to_string());
            app().save(move |api| api.edit_device(&id, &alias, &note, &labels), |app| {
                app.home();
                app.load_devices();
            });
        }).gap(18, 0));
        self.open_sheet("device-edit", L("编辑资料", "Edit details"), body, vec![], App::close_sheet, None);
    }

    // -- connection ----------------------------------------------------------
    pub fn toggle_connection(&self) {
        if !self.get(|s| s.status.on()) {
            return self.reconnect();
        }
        let down = |app: &App| app.request(json!({"do": "down"}), L("正在断开…", "Disconnecting…"), App::home);
        let (exit, ip, adapter) = self.get(|s| (s.status.exit.clone(), s.status.exit_ip.clone(), s.status.adapter));
        if matches!(exit.as_str(), "none" | "") && !adapter {
            return down(self);
        }
        self.approve(if ip.is_empty() || ip == "share" && !self.get(|s| s.status.exit_keep) {
            L("断开组网也会停止出口和虚拟网卡。继续吗？", "Disconnecting also stops exit sharing and the virtual adapter. Continue?")
        } else {
            L("断开后将使用本机网络。下次在本次登录中连接时，会尝试恢复同一出口。若不想恢复，请先选择「无」。继续吗？",
              "Disconnecting restores local routing. Reconnecting in this session will retry the same exit. Select None first to forget it. Continue?")
        }, None, down);
    }
    pub fn stop_retry(&self) {
        self.request(json!({"do": "down"}), "", App::home);
    }
    pub fn reconnect(&self) {
        // Without a network this takes long. The window stays usable, so this does not count as busy.
        if self.get(|s| s.busy || s.status.state == "connecting") {
            return;
        }
        self.set(|s| s.status.state = "connecting".into());
        if self.get(|s| s.page) == Page::Home {
            self.home();
        }
        self.message(L("正在重新连接…", "Reconnecting…"));
        let request = json!({"do": "up", "lang": text::language()});
        work(move || (link::ask(request), link::status()), |app, (result, status)| {
            let on = status.on();
            app.apply(status);
            if let (Err(e), false) = (result, on) {
                app.fail(&e);
            }
        });
    }
}

fn block_title(d: &Device) -> &'static str {
    if d.pending { L("批准设备", "Approve device") } else if d.blocked { L("恢复设备", "Resume device") } else { L("暂停设备", "Pause device") }
}
fn address(title: &str, value: &str) -> gtk::Button {
    let text = single(value, 16, Tint::Violet, true).class("mono").gap(4, 0);
    let words = stack(vec![label(title, 12, Tint::Muted, false).any(), text.any()]);
    let copy = value.to_string();
    button(&row(words.any(), vec![icon("copy", Tint::Violet, 20).any()]), "soft", move || app().copy(&copy))
        .named(&(L("复制 ", "Copy ").to_string() + value))
}
/// Mark the search words.
fn highlight(label: &gtk::Label, value: &str, query: &str) {
    let low = value.to_lowercase();
    if low.len() != value.len() {
        return;
    }
    let marks = pango::AttrList::new();
    for term in query.to_lowercase().split_whitespace() {
        if let Some(at) = low.find(term) {
            let [r, g, b] = rgb(Tint::Violet).map(|v| (v * 65535.0) as u16);
            let mut color = pango::AttrColor::new_foreground(r, g, b);
            color.set_start_index(at as u32);
            color.set_end_index((at + term.len()) as u32);
            marks.insert(color);
        }
    }
    label.set_attributes(Some(&marks));
}
