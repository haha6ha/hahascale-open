//! The device list, the sheet of one device and its menu.
use crate::{
    app::*,
    engine::Command,
    exit::{Device, SharedDevice},
    gfx::Tone,
    json::Json,
    lang::l,
    paths::Path,
    ping::even,
    prefs::recolor,
    sys::printable,
    ui::*,
};

/// Room for the details beside the list.
pub fn wide(size: (f32, f32)) -> bool {
    size.0 >= 760. && size.1 >= 440.
}
fn filters() -> [&'static str; 6] {
    [
        l("全部", "All"),
        l("在线", "Online"),
        l("收藏", "Favorites"),
        l("我的", "Mine"),
        l("共享", "Shared"),
        l("离线", "Offline"),
    ]
}
fn host_name(meta: &Json) -> &str {
    let host = meta.str("hostname").trim();
    if host.chars().count() <= 256 && printable(host) { host } else { "" }
}
fn lower(c: char) -> char {
    c.to_lowercase().next().unwrap_or(c)
}
/// Where `term` starts in `text`, ignoring case, as start and length in
/// UTF-16 units.
fn find(text: &str, term: &str) -> Option<(u32, u32)> {
    let (t, w): (Vec<char>, Vec<char>) = (text.chars().map(lower).collect(), term.chars().map(lower).collect());
    let at = t.windows(w.len().max(1)).position(|v| v == w)?;
    let units = |v: &[char]| v.iter().map(|c| c.len_utf16() as u32).sum();
    let real: Vec<char> = text.chars().collect();
    Some((units(&real[..at]), units(&real[at..at + w.len()])))
}
fn path_tone(p: &Path) -> Tone {
    if p.direct {
        Tone::Green
    } else if p.relayed() {
        Tone::Violet
    } else {
        Tone::Muted
    }
}
fn access_name(d: &SharedDevice) -> String {
    match (d.exit_node, d.access.as_str()) {
        (true, "none") => l("仅出口节点", "Exit node only").into(),
        (exit, access) => {
            let services = if access == "all" { l("不限服务", "All services") } else { access };
            format!("{services}{}", if exit { l("  ·  出口节点", "  ·  Exit node") } else { "" })
        }
    }
}

struct Line {
    ip: String,
    node: Node,
}

impl App {
    pub fn path(&self, ip: &str) -> Path {
        self.session.as_ref().map_or_else(Path::default, |s| s.path(ip))
    }
    pub fn availability(&self, d: &Device) -> String {
        if self.stale {
            l("状态待刷新", "Status unavailable").into()
        } else if d.blocked {
            l("已暂停", "Paused").into()
        } else if !d.online {
            l("离线", "Offline").into()
        } else if d.ip == self.my_ip {
            l("在线", "Online").into()
        } else {
            self.path(&d.ip).label().into()
        }
    }
    pub fn home(&mut self) {
        self.stop_test();
        self.ping.shared = None;
        self.show("home", home_page);
    }
    fn choose_filter(&mut self, n: usize) {
        if self.page() == "home" {
            self.filter = n;
            self.view.offsets.remove("home");
            self.dirty = true;
        }
    }
    /// The left column of a wide or a very low window.
    fn rail(&self) -> Option<f32> {
        if wide(self.size) {
            Some(96.)
        } else {
            (self.size.0 >= 540. && self.size.1 < 440.).then_some(86.)
        }
    }
    fn split(&self) -> bool {
        wide(self.size) && !self.paused
    }

    // ---- menu ----

    pub fn actions(&self, ip: &str, shared: Option<&SharedDevice>) -> Vec<Item> {
        let own = self.lookup(ip);
        let mut menu = Vec::new();
        if ip != self.my_ip {
            let may = shared.map_or_else(|| self.may_ping(ip), |d| self.shared_probe(d).is_some());
            let path = if shared.is_none() && may { format!("  ·  {}", self.path(ip).label()) } else { String::new() };
            let (target, shared) = (ip.to_owned(), shared.cloned());
            let ping = move |a: &mut App| match &shared {
                Some(d) => a.ping_shared(d),
                None => {
                    if let Some(d) = a.lookup(&target).cloned() {
                        a.ping(&d);
                    }
                }
            };
            menu.push(item(format!("Ping{path}"), ping).icon("ping").on(may));
        }
        let mut copy = |title: &str, value: &str| {
            if !value.is_empty() {
                let value = value.to_owned();
                menu.push(item(title, move |a| a.copy(&value)).icon("copy"));
            }
        };
        copy(l("复制 IPv4 地址", "Copy IPv4 address"), ip);
        copy(l("复制 IPv6 地址", "Copy IPv6 address"), shared.map(|d| &*d.ipv6).or(own.map(|d| &*d.ipv6)).unwrap_or(""));
        copy(l("复制主机名", "Copy host name"), shared.map(|d| &d.meta).or(own.map(|d| &d.meta)).map_or("", host_name));
        menu
    }
    fn device_menu(&self, ip: &str) -> Vec<Item> {
        let mut menu = self.actions(ip, None);
        if let Some(d) = self.lookup(ip) {
            let ip = ip.to_owned();
            menu.push(item(if d.favorite { l("取消置顶", "Unpin") } else { l("置顶", "Pin to top") }, move |a| a.pin(&ip)).icon("pin"));
        }
        menu
    }

    // ---- parts ----

    pub fn avatar(&self) -> Node {
        let letter = self.account.chars().next().map_or("H".into(), |c| c.to_uppercase().to_string());
        layers(vec![layers(vec![text(letter, 16., Tone::Violet).bold().centered()]).size(40., 40.).radius(20.).back(Tone::Soft)])
            .name(l("账户设置", "Account settings"))
            .tip()
            .radius(20.)
            .size(40., 40.)
            .on(App::open_account)
            .left(4.)
    }
    fn header(&self, rail: bool) -> Node {
        let power = if self.paused { l("重新连接", "Reconnect") } else { l("断开连接", "Disconnect") };
        let toggle = press(layers(vec![switch(!self.paused)]), power, App::toggle_connection).tip().size(46., 48.).right(10.);
        let state = if !self.paused {
            l("已连接", "Connected")
        } else if self.retrying() {
            l("等待重连", "Reconnecting")
        } else {
            l("已断开", "Disconnected")
        };
        let identity = if self.paused { &self.account } else { &self.my_ip };
        let info = col(vec![
            text(state, 16., if self.paused { Tone::Ink } else { Tone::Green }).bold().single(),
            text(&**identity, 13., Tone::Muted).single(),
        ]);
        let status = press(layers(vec![info]).min_h(48.), l("私人网络", "Private network"), App::network_settings).tip().grow();
        let mut tools = vec![
            icon_button("refresh", l("刷新", "Refresh"), Tone::Muted, App::refresh_devices).off(self.paused),
            icon_button("web", l("网页控制台", "Web console"), Tone::Accent, |a| a.open_web("")),
        ];
        if !rail {
            tools.push(icon_button("share", l("分享", "Sharing"), Tone::Ink, App::open_shares));
        }
        // The state keeps at least 108 units.
        if self.size.0 - 32. < 50. + 10. + 44. + 3. * 48. + 108. {
            let tools = tools.into_iter().map(|t| layers(vec![t.h(Side::Center)])).collect();
            return col(vec![row(vec![toggle, status, self.avatar()]), even(tools, 0.).top(7.)]).margin(16., 7., 16., 0.);
        }
        row(vec![toggle, status, row(tools), self.avatar()]).min_h(48.).margin(16., 7., 16., 7.)
    }
    fn exit_card(&self) -> Node {
        let tone = match self.exit {
            Exit::None => Tone::Ink,
            Exit::Share | Exit::Peer(_) => Tone::Violet,
            _ => Tone::Amber,
        };
        let title = l("出口节点", "EXIT NODE");
        let words = col(vec![text(title, 12., Tone::Muted).bold(), text(self.exit_label(), 16., tone).bold().top(3.)]);
        let line = row(vec![words.grow(), text("▾", 20., Tone::Violet).bold().left(10.)]);
        press(line.back(Tone::Surface).line(Tone::Stroke).pad(15., 9.), l("出口节点", "Exit node"), App::choose_exit)
            .radius(15.)
            .off(self.paused && !self.keeping_exit())
            .margin(16., 2., 16., 10.)
    }
    fn search_bar(&self) -> Node {
        let prompt = l("搜索设备、IP 或标签", "Search devices, IPs or tags");
        let mut input = field("search", prompt, prompt, 120, false).min_h(48.).pad(10., 0.).grow();
        (input.back, input.line) = (None, None);
        let mut bar = vec![icon("search", Tone::Muted, 20.), input];
        if !self.typed_text("search").is_empty() {
            bar.push(icon_button("close", l("清空搜索", "Clear search"), Tone::Muted, |a| {
                a.view.offsets.remove("home");
                a.put("search", "");
            }));
        }
        let mut pick = icon_button("filter", l("筛选设备", "Filter devices"), Tone::Violet, |a| {
            a.drop_menu(|a| {
                let all = filters().into_iter().enumerate().map(|(n, title)| {
                    let mut i = item(title, move |a| a.choose_filter(n));
                    i.current = n == a.filter;
                    i
                });
                all.collect()
            });
        });
        if self.filter != 0 {
            pick = pick.back(Tone::Soft);
        }
        bar.push(pick);
        let line = if self.is_editing("search") { Tone::Accent } else { Tone::Stroke };
        row(bar).back(Tone::Surface).line(line).radius(26.).pads(15., 0., 2., 0.)
    }
    fn navigation(&self, width: f32) -> Node {
        let entry = |glyph, title: &'static str, on: bool, f: fn(&mut App)| {
            let tone = if on { Tone::Violet } else { Tone::Muted };
            let mut words = text(title, 13., tone).centered().top(3.);
            if on {
                words = words.bold();
            }
            let n = press(col(vec![icon(glyph, tone, 21.).h(Side::Center), words]).pad(4., 6.), title, f).bottom(6.);
            if on { n.back(Tone::Soft) } else { n }
        };
        let top: fn(&mut App) = |a| {
            a.view.offsets.remove("home");
            a.dirty = true;
        };
        let list = col(vec![
            entry("device", l("设备", "Devices"), true, top),
            entry("share", l("分享", "Sharing"), false, App::open_shares),
            entry("settings", l("设置", "Settings"), false, App::open_account),
        ]);
        let list = list.back(Tone::Surface).line(Tone::Stroke).radius(20.).pad(8., 8.);
        let mut n = scroll("rail", list).width(width).margin(if width > 90. { -2. } else { -10. }, 0., 16., 0.);
        n.grow = false;
        n
    }

    // ---- the list ----

    fn matches(&self, terms: &[&str], shared: bool, online: bool, favorite: bool, words: &[&str], meta: &Json) -> bool {
        let shown = match self.filter {
            1 => online,
            2 => favorite,
            3 => !shared,
            4 => shared,
            5 => !online,
            _ => true,
        };
        let mut all = words.join(" ");
        for name in ["hostname", "version", "note", "os"] {
            all = all + " " + meta.str(name);
        }
        for v in meta.items("labels") {
            all = all + " " + v.text().unwrap_or("");
        }
        shown && terms.iter().all(|t| find(&all, t).is_some())
    }
    /// One row: the dot, name and address, and the state on the right.
    fn device_row(&self, terms: &[&str], online: bool, favorite: bool, name: &str, address: String, access: Option<String>, paths: Vec<(String, Tone)>) -> Node {
        let mark = |t: &str| terms.iter().find_map(|w| find(t, w));
        let title = text(name, 16., Tone::Ink).bold().single().found(mark(name));
        let part = mark(&address);
        let mut words = vec![
            if favorite { row(vec![title.grow(), icon("star", Tone::Violet, 14.)]) } else { title },
            text(address, 14., Tone::Muted).mono().found(part).top(4.),
        ];
        if let Some(v) = access {
            words.push(text(v, 13., Tone::Violet).bold().top(3.));
        }
        let badges: Vec<Node> = paths.into_iter().filter(|p| !p.0.is_empty()).map(|(t, tone)| text(t, 12., tone)).collect();
        // Narrow lists put the state underneath.
        let below = self.list_width() < 330.;
        let mut line = vec![dot(online)];
        if below || badges.is_empty() {
            words.extend(badges);
            line.push(col(words).grow());
        } else {
            line.push(col(words).grow());
            line.push(col(badges.into_iter().map(|b| b.h(Side::End)).collect()).max_w(96.).left(4.));
        }
        row(line).min_h(67.).pads(6., 8., 5., 8.)
    }
    fn list_width(&self) -> f32 {
        let room = self.size.0 - 32. - self.rail().map_or(0., |w| w + if w > 90. { 14. } else { 6. });
        if self.split() { (room - 16.) / 2. } else { room }
    }
    fn tile(&self, ip: &str, body: Node, menu: impl Fn(&App) -> Vec<Item> + Clone + 'static) -> Line {
        let (value, other) = (ip.to_owned(), menu.clone());
        let copy = icon_button("copy", format!("{}{ip}", l("复制 ", "Copy ")), Tone::Muted, move |a| a.copy(&value)).menu(other);
        Line { ip: ip.into(), node: row(vec![body.menu(menu).grow(), copy]).pads(0., 0., 2., 0.).radius(12.) }
    }
    fn own_rows(&self, terms: &[&str]) -> (Vec<Line>, usize) {
        let mut online = 0;
        let mut rows = Vec::new();
        for d in &self.devices {
            let live = d.online && !d.blocked;
            if !self.matches(terms, false, live, d.favorite, &[&d.name, &d.ip, &d.ipv6, &d.os, &self.account], &d.meta) {
                continue;
            }
            online += usize::from(live);
            let status = self.availability(d);
            let path = self.path(&d.ip);
            let offline = !d.online && !self.stale;
            let shown = d.blocked || offline || d.online && !self.stale && d.ip != self.my_ip;
            let tone = if d.blocked {
                Tone::Amber
            } else if offline {
                Tone::Muted
            } else {
                path_tone(&path)
            };
            let address = format!("{}{}", d.ip, if d.ip == self.my_ip { l("  ·  本机", "  ·  This device") } else { "" });
            let badge = if shown { status.clone() } else { String::new() };
            let body = self.device_row(terms, live && !self.stale, d.favorite, &d.name, address, None, vec![(badge, tone)]);
            let (one, two) = (d.ip.clone(), d.ip.clone());
            let body = press(body, format!("{}  {}  {status}", d.name, d.ip), move |a| a.open_details(&one));
            rows.push(self.tile(&d.ip, body, move |a| a.device_menu(&two)));
        }
        (rows, online)
    }
    fn shared_rows(&self, terms: &[&str]) -> Vec<Line> {
        let mut list: Vec<&SharedDevice> = self.shared.iter().collect();
        list.sort_by_cached_key(|d| (d.owner.to_lowercase(), !d.online, d.name.to_lowercase()));
        let mut rows = Vec::new();
        for d in list {
            if !self.matches(terms, true, d.online, false, &[&d.name, &d.ip, &d.ipv6, &d.owner, &d.access], &d.meta) {
                continue;
            }
            let exit_tone = if self.session.as_ref().and_then(|s| s.exit_path(&d.ip)) == Some(true) { Tone::Green } else { Tone::Muted };
            let exit = self.exit_path(&d.ip);
            let path = self.path(&d.ip);
            let direct = if path.direct { Tone::Green } else { Tone::Muted };
            let badges = match (d.online, d.exit_node, d.access != "none") {
                (false, ..) => vec![(l("离线", "Offline").into(), Tone::Muted)],
                (_, true, false) => vec![(exit.into(), exit_tone)],
                (_, true, true) => vec![
                    (format!("{}{}", l("服务 · ", "Services · "), path.label()), direct),
                    (format!("{}{exit}", l("出口 · ", "Exit · ")), exit_tone),
                ],
                _ => vec![(path.label().into(), direct)],
            };
            let body = self.device_row(terms, d.online, false, &d.name, format!("{}  ·  {}", d.ip, d.owner), Some(access_name(d)), badges);
            let (one, two) = (d.ip.clone(), d.clone());
            let name = format!("{}  {}  {}", d.name, d.ip, l("查看分享详情", "View share details"));
            let body = press(body, name, move |a| a.open_details(&one));
            rows.push(self.tile(&d.ip, body, move |a| a.actions(&two.ip, Some(&two))));
        }
        rows
    }

    // ---- one device ----

    fn open_details(&mut self, ip: &str) {
        self.selected = ip.into();
        self.dirty = true;
        if self.split() {
            return;
        }
        let ip = ip.to_owned();
        self.sheet("details", l("设备详情", "Device details"), None, None, move |a| {
            a.details(&ip).unwrap_or_else(|| text(l("状态待刷新", "Status unavailable"), 14., Tone::Muted))
        });
    }
    fn details(&self, ip: &str) -> Option<Node> {
        if let Some(d) = self.lookup(ip) {
            return Some(self.own_details(d));
        }
        self.shared.iter().find(|d| d.ip == ip).map(|d| self.shared_details(d))
    }
    fn heading(&self, os: &str, name: &str, state: Node, pin: Option<Node>) -> Node {
        let system = os.to_lowercase();
        let has = |v: &[&str]| v.iter().any(|v| system.contains(v));
        let glyph = if has(&["android", "ios", "ipad"]) {
            "mobile"
        } else if has(&["linux"]) {
            "server"
        } else {
            "device"
        };
        let sign = layers(vec![icon(glyph, Tone::Violet, 24.).h(Side::Center)]).size(48., 48.).radius(14.).back(Tone::Soft).right(13.);
        let mut line = vec![sign, col(vec![text(name, 20., Tone::Ink).bold(), state.top(5.)]).grow()];
        line.extend(pin);
        row(line).margin(0., 8., 0., 10.)
    }
    fn own_details(&self, d: &Device) -> Node {
        let live = !self.stale && d.online && !d.blocked;
        let state = if self.stale {
            l("状态待刷新", "Status unavailable")
        } else if d.blocked {
            l("已暂停", "Paused")
        } else if d.online {
            l("在线", "Online")
        } else {
            l("离线", "Offline")
        };
        let system = if d.os.is_empty() { String::new() } else { format!(" · {}", d.os) };
        let tone = if d.blocked {
            Tone::Amber
        } else if live {
            Tone::Green
        } else {
            Tone::Muted
        };
        let title = if d.favorite { l("取消置顶", "Unpin") } else { l("置顶设备", "Pin device") };
        let ip = d.ip.clone();
        let pin = icon_button("pin", title, if d.favorite { Tone::Violet } else { Tone::Muted }, move |a| a.pin(&ip));
        let mut body = vec![self.heading(&d.os, &d.name, text(format!("●  {state}{system}"), 13., tone).bold(), Some(pin))];
        if self.may_ping(&d.ip) {
            let path = self.path(&d.ip);
            body.push(text(format!("{}{}", l("当前路径 · ", "Current path · "), path.label()), 15., path_tone(&path)).bold());
        }
        body.push(address_field(l("IPv4 地址", "IPv4 address"), &d.ip).top(19.));
        if !d.ipv6.is_empty() {
            body.push(address_field(l("IPv6 地址", "IPv6 address"), &d.ipv6));
        }
        body.push(data_row(l("所有者", "Owner"), &*self.account));
        body.push(data_row(l("网络", "Network"), "haha VPN"));
        body.push(
            text(
                l(
                    "同账号设备连接后，可直接用这个 IP 访问对方已开启的服务。",
                    "Once both devices connect with the same account, use this IP to access services on the other device.",
                ),
                13.,
                Tone::Muted,
            )
            .bottom(6.),
        );
        self.security(&mut body, &d.ip, &d.meta);
        self.metadata(&mut body, &d.meta);
        col(body)
    }
    fn shared_details(&self, d: &SharedDevice) -> Node {
        let live = self.current_share(d);
        let state = match live {
            None => l("状态待刷新", "Status unavailable"),
            Some(d) if !d.online => l("离线", "Offline"),
            Some(d) if d.exit_node => self.exit_path(&d.ip),
            Some(d) => self.path(&d.ip).label(),
        };
        let mut body = vec![
            self.heading("", &d.name, text(state, 14., Tone::Muted), None),
            text(access_name(d), 14., Tone::Violet).bold().bottom(6.),
            text(self.shared_ping_hint(d), 13., Tone::Muted),
        ];
        if d.exit_node && crate::tun::exit_supported() {
            body.push(button(l("查看出口节点", "View exit nodes"), App::choose_exit).off(!live.is_some_and(|d| d.online)).top(8.));
        }
        body.push(address_field(l("IPv4 地址", "IPv4 address"), &d.ip).top(19.));
        if !d.ipv6.is_empty() {
            body.push(address_field(l("IPv6 地址", "IPv6 address"), &d.ipv6));
        }
        body.push(data_row(l("所有者", "Owner"), &*d.owner));
        body.push(data_row(l("网络", "Network"), "haha VPN"));
        let target = d.clone();
        body.push(button("Ping", move |a| a.ping_shared(&target)).off(self.shared_probe(d).is_none()).top(10.));
        self.security(&mut body, &d.ip, &d.meta);
        self.metadata(&mut body, &d.meta);
        col(body)
    }
    /// The state of the encryption, and what to do after a key changed.
    fn security(&self, body: &mut Vec<Node>, ip: &str, data: &Json) {
        let Some((changed, code)) = self.session.as_ref().and_then(|s| s.safety(ip)) else {
            if ip != self.my_ip && data.yes("online") && data.get("e2ee").bool() == Some(false) {
                let note = l(
                    "此设备的版本还不支持端到端加密，更新到 2.0.0 或更高版本后才能互访。",
                    "This device does not support end-to-end encryption yet. Update it to 2.0.0 or later to connect.",
                );
                body.push(text(note, 13., Tone::Amber).bottom(8.));
            }
            return;
        };
        let mut rows = vec![];
        rows.push(if changed {
            text(l("密钥已变化，互访已停止", "Key changed. Connection stopped"), 15., Tone::Amber).bold()
        } else {
            text(l("端到端加密已开启", "End-to-end encrypted"), 15., Tone::Green).bold()
        });
        rows.push(text(l("安全码", "Safety code"), 12., Tone::Muted).top(8.));
        rows.push(text(code, 15., Tone::Ink).mono().top(4.));
        let note = if changed {
            l(
                "对方可能重装过系统或应用，也可能有人冒充。请通过电话等方式与对方核对安全码，一致后再信任。",
                "The device may have been reinstalled, or someone may be impersonating it. Compare the code with the other device, for example by phone, before you trust it.",
            )
        } else {
            l(
                "服务器不能读取你们之间传输的内容。两台设备显示相同的安全码，就说明没有人冒充。",
                "The server cannot read what these devices exchange. If both show the same code, nobody is impersonating them.",
            )
        };
        rows.push(text(note, 13., Tone::Muted).top(8.));
        if changed {
            let ip = ip.to_owned();
            rows.push(
                button(l("信任新密钥", "Trust the new key"), move |a| {
                    let peer = hahascale_runtime::slot(&ip);
                    a.approve(l("已核对安全码，确认信任这台设备的新密钥？", "Trust the new key of this device? Compare the safety code first."), move |a| {
                        if let Ok(peer) = peer {
                            a.send(Command::Trust(peer));
                        }
                    });
                })
                .top(10.),
            );
        }
        body.push(col(rows).margin(0., 6., 0., 12.));
    }
    fn metadata(&self, body: &mut Vec<Node>, data: &Json) {
        let host = host_name(data);
        if !host.is_empty() {
            body.push(address_field(l("主机名", "Host name"), host).top(10.));
        }
        for (name, title) in [
            ("version", l("版本", "Version")),
            ("lastSeen", l("最近活动", "Recent activity")),
            ("expiresAt", l("过期时间", "Expires")),
        ] {
            if !data.str(name).is_empty() {
                body.push(data_row(title, data.str(name)));
            }
        }
        let labels: Vec<&str> = data.items("labels").iter().filter_map(Json::text).collect();
        if !labels.is_empty() {
            body.push(data_row(l("标签", "Tags"), labels.join(", ")));
        }
        if !data.str("note").is_empty() {
            body.push(data_row(l("备注", "Notes"), data.str("note")));
        }
        if data.yes("shared") {
            return;
        }
        let (one, two) = (data.clone(), data.clone());
        let title = if data.yes("favorite") { l("取消收藏", "Unfavorite") } else { l("收藏设备", "Favorite") };
        let favorite = button(title, move |a| {
            if a.unchanged(&one) {
                a.pin(one.str("ip"));
            }
        });
        let edit = button(l("编辑资料", "Edit details"), move |a| {
            if a.unchanged(&two) {
                a.edit_device(&two);
            }
        });
        body.push(even(vec![favorite, edit], 8.).top(14.));
        if data.yes("adminBlocked") || data.yes("accountDisabled") {
            return;
        }
        let blocked = data.yes("blocked") || data.yes("pendingApproval");
        let title = if data.yes("pendingApproval") {
            l("批准设备", "Approve device")
        } else if blocked {
            l("恢复设备", "Resume device")
        } else {
            l("暂停设备", "Pause device")
        };
        let row = data.clone();
        let mut block = button(title, move |a| {
            if a.unchanged(&row) {
                a.confirm_block(&row, title, blocked);
            }
        });
        if !blocked {
            recolor(&mut block, Tone::PauseText);
        }
        body.push(block.top(10.));
    }
    /// The action was meant for exactly this state of the device.
    fn unchanged(&mut self, device: &Json) -> bool {
        let same = |now: &Json| {
            ["id", "owner", "ownerId"].iter().all(|f| now.str(f) == device.str(f))
                && ["shared", "blocked", "pendingApproval", "accountDisabled", "adminBlocked"].iter().all(|f| now.yes(f) == device.yes(f))
        };
        let current = self.lookup(device.str("ip")).is_some_and(|d| same(&d.meta));
        let mine = self.api().is_some_and(|a| a.username() == device.str("owner"));
        let ok = !self.paused && !self.stale && !device.yes("shared") && current && mine;
        if !ok {
            self.say(l("设备已变更，请刷新列表后重新选择。", "Device changed. Refresh and select it again."));
        }
        ok
    }
    fn confirm_block(&mut self, device: &Json, title: &'static str, blocked: bool) {
        let device = device.clone();
        self.sheet("device-confirm", title, None, None, move |_| {
            let note = if blocked {
                l("确认恢复这台设备的网络访问权限？", "Restore network access for this device?")
            } else {
                l("确认暂停这台设备的网络访问权限？", "Suspend network access for this device?")
            };
            let row = device.clone();
            col(vec![
                text(device.str("name"), 18., Tone::Ink).bold().margin(0., 8., 0., 10.),
                text(note, 15., Tone::Muted).bottom(20.),
                primary(title, move |a| {
                    if a.unchanged(&row) {
                        let id = row.str("id").to_owned();
                        a.save(move |api| api.block(&id, !blocked), back_to_list);
                    }
                }),
            ])
        });
    }
    fn edit_device(&mut self, device: &Json) {
        let labels: Vec<&str> = device.items("labels").iter().filter_map(Json::text).collect();
        self.put("alias", device.str("alias"));
        self.put("note", device.str("note"));
        self.put("tags", labels.join(","));
        let device = device.clone();
        self.sheet("device-edit", l("编辑资料", "Edit details"), None, None, move |_| {
            let mut form = Vec::new();
            for (key, title, prompt, limit) in [
                ("alias", l("设备别名", "Device alias"), l("留空使用主机名", "Leave blank to use the host name"), 48),
                ("note", l("我的备注", "My notes"), l("仅自己可见", "Private notes"), 240),
                ("tags", l("设备标签", "Device tags"), l("逗号分隔，最多 8 个", "Up to 8 tags, separated by commas"), 199),
            ] {
                labelled(&mut form, title, field(key, title, prompt, limit, false));
            }
            let row = device.clone();
            form.push(primary(l("保存资料", "Save details"), move |a| a.save_device(&row)).enter().top(18.));
            col(form)
        });
    }
    fn save_device(&mut self, device: &Json) {
        if !self.unchanged(device) {
            return;
        }
        let trimmed = |a: &App, key| a.typed_text(key).trim().to_owned();
        let (alias, note, tags) = (trimmed(self, "alias"), trimmed(self, "note"), trimmed(self, "tags"));
        let labels: Vec<String> = if tags.is_empty() { Vec::new() } else { tags.split([',', '，']).map(|v| v.trim().to_owned()).collect() };
        if labels.len() > 8 || labels.iter().any(|v| v.is_empty() || v.encode_utf16().count() > 24) {
            return self.say(l("最多填写 8 个标签，每个 1–24 个字符。", "Use up to 8 tags of 1–24 characters each."));
        }
        let id = device.str("id").to_owned();
        self.save(move |api| api.edit_device(&id, &alias, &note, &labels), back_to_list);
    }
}
fn back_to_list(a: &mut App) {
    a.home();
    a.refresh_devices();
}
fn address_field(title: &str, value: &str) -> Node {
    let copied = value.to_owned();
    let words = col(vec![text(title, 12., Tone::Muted), text(value, 16., Tone::Violet).bold().mono().top(4.)]);
    press(
        row(vec![words.grow(), icon("copy", Tone::Violet, 20.)]).min_h(57.).pad(14., 11.).back(Tone::Soft),
        format!("{}{value}", l("复制 ", "Copy ")),
        move |a| a.copy(&copied),
    )
    .bottom(11.)
}

fn home_page(a: &App) -> Node {
    let rail = a.rail();
    let name = a.prefs.loaded.as_ref().map_or("", |d| d.str("networkName"));
    let name = if name.trim().is_empty() { l("我的设备", "My devices") } else { name };
    let mut title = vec![text(name, 18., Tone::Ink).bold().single().grow()];
    let mut list = Vec::new();
    let mut detail = None;
    if a.paused {
        list.push(text(l("网络已断开，重连后刷新设备。", "Reconnect to see your devices."), 14., Tone::Muted).top(20.));
        list.push(primary(l("重新连接", "Reconnect"), App::toggle_connection).top(16.));
        if a.retrying() {
            list.push(button(l("停止自动重连", "Stop retrying"), App::stop_retry).top(10.));
        }
    } else {
        let query = a.typed_text("search");
        let terms: Vec<&str> = query.split_whitespace().collect();
        let (own, online) = a.own_rows(&terms);
        let shared = if a.stale || a.filter == 2 { Vec::new() } else { a.shared_rows(&terms) };
        let mut count = if a.stale {
            l("等待刷新", "Unavailable").into()
        } else {
            format!("{online}{}{}{}", l(" 在线  /  ", " / "), own.len(), l(" 台", " online"))
        };
        if !shared.is_empty() {
            count += &format!("  ·  {}{}", shared.len(), l(" 台分享", " shared"));
        }
        title.push(text(count, 12., Tone::Muted).single());
        if a.filter != 0 {
            title.push(button(format!("{}  ×", filters()[a.filter]), |a| a.choose_filter(0)).left(8.));
        }
        let selected = if a.split() {
            let all = || own.iter().chain(&shared).map(|v| &v.ip);
            all().find(|ip| **ip == a.selected).or(all().next()).cloned()
        } else {
            None
        };
        let line = |v: Line| {
            let on = selected.as_ref() == Some(&v.ip);
            let node = if on { v.node.back(Tone::Soft) } else { v.node };
            col(vec![node, space().height(1.).back(Tone::Stroke)])
        };
        let empty = own.is_empty() && shared.is_empty();
        list.extend(own.into_iter().map(line));
        if !shared.is_empty() {
            list.push(text(l("分享给我的设备", "Shared with me"), 17., Tone::Ink).bold().margin(3., 20., 0., 6.));
            let note = l("点击查看详情，长按或右键可测试延迟。", "Select a device for details or right-click to test latency.");
            list.push(text(note, 13., Tone::Muted).margin(3., 0., 0., 8.));
            list.extend(shared.into_iter().map(line));
        }
        if empty {
            let filtered = !terms.is_empty() || a.filter != 0;
            let note = if filtered {
                l("没有找到匹配的设备", "No matching devices")
            } else {
                l("暂无设备。设备加入网络后，点击刷新即可查看。", "No devices yet. Refresh after a device joins the network.")
            };
            let mut blank = vec![
                icon(if filtered { "search" } else { "device" }, Tone::Muted, 28.).h(Side::Center),
                text(note, 13., Tone::Muted).centered().top(10.),
            ];
            if filtered {
                blank.push(
                    button(l("清除筛选", "Clear filters"), |a| {
                        a.put("search", "");
                        a.choose_filter(0);
                    })
                    .top(12.),
                );
            }
            list.push(col(blank).margin(14., 20., 14., 20.));
        }
        if a.split() {
            let body = selected.as_deref().and_then(|ip| a.details(ip));
            let body = body.unwrap_or_else(|| text(l("选择一台设备查看详情", "Select a device to view details"), 13., Tone::Muted));
            let key = format!("detail {}", selected.unwrap_or_default());
            let panel = col(vec![scroll(key, body)]).back(Tone::Surface).line(Tone::Stroke).radius(18.).pad(17., 15.).margin(16., 0., 0., 4.);
            detail = Some(panel.grow().v(Side::Stretch));
        }
    }
    let content = col(vec![row(title).min_h(52.).margin(3., 0., 3., 0.), col(list)]).bottom(4.);
    let mut browser = Vec::new();
    if !a.paused {
        browser.push(a.search_bar());
    }
    browser.push(scroll("home", content));
    let mut directory: Vec<Node> = rail.map(|w| a.navigation(w).v(Side::Stretch)).into_iter().collect();
    directory.push(col(browser).grow().v(Side::Stretch));
    directory.extend(detail);
    col(vec![a.header(rail.is_some()), a.exit_card(), row(directory).margin(16., 4., 16., 0.).grow().v(Side::Stretch)]).v(Side::Stretch)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_search_marks_the_first_match_without_case() {
        assert_eq!(find("My-PC", "pc"), Some((3, 2)));
        assert_eq!(find("设备😀a", "A"), Some((4, 1)));
        assert_eq!(find("a", "abc"), None);
    }
}
