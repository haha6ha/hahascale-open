//! The exit node and the virtual adapter. Internet traffic is only ever sent
//! through a device the user chose, and local routes return only when the
//! user decides so or the connection ends.
use crate::{
    adapter::{self, Broker},
    sys::lock,
    app::*,
    engine::{self, Choice, Command, Sink},
    exit::{Directory, Review, Selection, SharedDevice},
    gfx::Tone,
    grant,
    lang::l,
    link::{flow, peer, release, Adapter, Tag},
    pipe::Pipe,
    session::Session,
    tun,
    ui::*,
    win::Ui,
};
use std::{
    io,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc,
    },
    time::{Duration, Instant},
};

static SERIAL: AtomicU64 = AtomicU64::new(0);

pub fn recovery_hint() -> &'static str {
    l(
        "已连接，虚拟网卡未恢复。请检查权限和驱动后重新打开虚拟网卡。",
        "Connected, but the adapter was not restored. Check permissions and drivers, then turn the adapter on again.",
    )
}
pub fn exit_unavailable() -> &'static str {
    l(
        "当前系统可组网和提供出口。借用其他设备的出口需要 Windows 10 2004 或更高版本。",
        "This system can join the private network and offer an exit. Using another device as an exit needs Windows 10 version 2004 or later.",
    )
}
fn component_ready() -> bool {
    std::env::current_exe().ok().and_then(|e| tun::component(e.parent()?).ok()).is_some()
}

impl App {
    pub fn keeping_exit(&self) -> bool {
        self.always_exit && self.chosen.is_some()
    }
    pub fn providing(&self) -> bool {
        self.exit == Exit::Share || self.always_exit && self.chosen.as_ref().is_some_and(Selection::provider)
    }
    fn chosen_family(&self) -> u8 {
        self.chosen.as_ref().map_or(0, |c| c.family)
    }
    fn reset_choice(&mut self) {
        self.chosen = None;
        self.awaiting = false;
    }
    pub fn exit_state(&mut self) {
        self.dirty = true;
        self.update_polling();
        self.update_tray();
    }
    /// The connection ends. With `recover` the same exit is looked for later.
    pub fn suspend_exit(&mut self, recover: bool) {
        self.epoch.fetch_add(1, Relaxed);
        self.shared.clear();
        self.ping.shared = None;
        if !recover {
            self.restore_for = None;
        } else if self.tun.is_some() && !self.my_ip.is_empty() {
            self.restore_for = Some(self.my_ip.clone());
        }
        if !recover || self.exit == Exit::Revoked || self.exit == Exit::Share && !self.always_exit {
            self.reset_choice();
        }
        self.awaiting = self.chosen.is_some();
        self.exit = if self.awaiting { Exit::Recover } else { Exit::None };
        self.goal = Goal::Nothing;
        self.stale = true;
        self.dirty = true;
    }
    pub fn wait_for_exit(&mut self) {
        self.goal = Goal::Nothing;
        self.exit = Exit::Recover;
        self.awaiting = true;
        self.exit_state();
    }
    fn decline_restore(&mut self) {
        self.clear_always_exit();
        self.reset_choice();
        self.goal = Goal::Nothing;
        self.exit = if self.full { Exit::Revoked } else { Exit::Changed };
        self.exit_state();
        self.say(l("原出口设备或授权已变更，请重新选择出口。", "Exit identity or access changed. Choose an exit again."));
    }
    fn review(&self, wait: bool, directory: &Directory) -> Review {
        match (&self.chosen, self.session.as_ref().and_then(|s| s.binding())) {
            (Some(c), Some(b)) => c.review(&self.my_ip, &self.devices, directory, &b, wait, &self.shared),
            _ => Review::Wait,
        }
    }
    /// A provider may leave the online list. Wait for the exact grant to
    /// return; a replacement is never used. False stops the update.
    pub fn check_exit(&mut self, directory: &Directory) -> bool {
        if !self.keeping_exit() || self.awaiting {
            return true;
        }
        if self.session.as_ref().is_none_or(|s| s.binding().is_none()) {
            return false;
        }
        let check = self.review(true, directory);
        if check == Review::Ready {
            return true;
        }
        if !self.send(Command::Exit(Choice::None, 0)) {
            return false;
        }
        if check == Review::Changed { self.decline_restore() } else { self.wait_for_exit() }
        true
    }
    pub fn find_previous_exit(&mut self, grants: bool) {
        let Some(saved) = self.chosen.clone() else { return };
        if !self.awaiting || self.paused || self.working || self.changing || self.stale || self.exit != Exit::Recover {
            return;
        }
        if (saved.shared || saved.provider()) && !grants {
            return;
        }
        match self.review(self.always_exit, &self.directory) {
            Review::Changed => return self.decline_restore(),
            Review::Wait => return,
            Review::Ready => (),
        }
        if saved.provider() {
            if self.always_exit && self.send(Command::Exit(Choice::Share, 0)) {
                self.goal = Goal::Share;
                self.exit = Exit::Pending;
                self.exit_state();
            }
        } else if self.tun.is_some() || self.parked.is_some() || adapter::elevated() {
            if self.page() != "exit" || self.always_exit {
                self.send(Command::Discover(if saved.shared { Vec::new() } else { vec![saved.ip] }));
            }
        }
    }
    pub fn may_use_exit(&self, p: u16) -> bool {
        let ip = engine::ip(p);
        ip != self.my_ip && (self.directory.can_use(&ip) || self.devices.iter().any(|d| !d.blocked && d.ip == ip))
    }

    // ---- the saved choice ----

    pub fn restore_exit_choice(&mut self) {
        let Some(binding) = self.session.as_ref().and_then(|s| s.binding()) else {
            return;
        };
        if !std::mem::take(&mut self.load_saved_exit) {
            return;
        }
        let Some(saved) = self.store.exit(&binding, &self.my_ip) else { return };
        if !saved.provider() && !tun::exit_supported() {
            return;
        }
        self.family = saved.family;
        self.chosen = Some(saved);
        self.always_exit = true;
        self.awaiting = true;
        self.exit = Exit::Recover;
        self.goal = Goal::Nothing;
        self.stale = true;
    }
    pub fn clear_always_exit(&mut self) {
        if (self.always_exit || self.load_saved_exit) && !self.store.save_exit(None) {
            self.say(l("未能删除已保存的出口设置。请在退出前重试。", "Could not clear the saved exit. Retry before quitting."));
        }
        self.always_exit = false;
        self.load_saved_exit = false;
    }
    pub fn save_always_exit(&mut self) {
        if self.keeping_exit() && !self.store.save_exit(self.chosen.as_ref()) {
            self.store.save_exit(None);
            self.say(l("未能保存出口设置，仅在本次登录内重试。", "Could not save the exit. Retrying for this sign-in only."));
        }
    }
    pub fn capture(&self, ip: &str) -> Option<Selection> {
        let binding = self.session.as_ref()?.binding()?;
        Selection::capture(&self.my_ip, ip, &self.devices, &self.directory, &binding, &self.shared)
    }
    fn toggle_always_exit(&mut self) {
        if self.working || self.changing || self.paused || self.exit == Exit::Pending || self.session.is_none() {
            return;
        }
        if self.always_exit {
            self.clear_always_exit();
            if self.awaiting {
                return self.choose(Goal::None);
            }
            if self.chosen.as_ref().is_some_and(Selection::provider) {
                self.reset_choice();
            }
        } else {
            if self.exit == Exit::Share {
                self.chosen = self.capture("share");
                if self.chosen.is_none() {
                    return;
                }
            }
            self.always_exit = true;
        }
        self.save_always_exit();
        self.dirty = true;
    }

    // ---- labels ----

    pub fn exit_path(&self, ip: &str) -> &'static str {
        match self.session.as_ref().and_then(|s| s.exit_path(ip)) {
            Some(true) => l("P2P 直连", "P2P direct"),
            Some(false) => l("VPS 中继", "VPS relay"),
            None => l("路径未确认", "Unconfirmed"),
        }
    }
    pub fn exit_label(&self) -> String {
        let name = self.chosen.as_ref().map(|c| c.name.clone()).unwrap_or_default();
        match self.exit {
            Exit::Recover if self.chosen.is_some() => {
                if self.always_exit {
                    if self.chosen.as_ref().is_some_and(Selection::provider) {
                        return l("等待恢复本机出口", "Waiting to resume sharing").into();
                    }
                    if self.full {
                        return name + l(" · 等待恢复，出口流量已暂停", " · Waiting, exit traffic paused");
                    }
                    if !self.paused && self.tun.is_none() && self.parked.is_none() && !adapter::elevated() {
                        return name + l(" · 请启用虚拟网卡", " · Enable virtual adapter");
                    }
                }
                name + l(" · 等待恢复，当前使用本机网络", " · Waiting, using local network")
            }
            Exit::Recover | Exit::None => l("无", "None").into(),
            Exit::Changed => l("出口授权或设备已变更 · 请重新选择", "Exit changed · Select again").into(),
            Exit::Adapter => l("出口未恢复 · 检查虚拟网卡", "Exit unavailable · Check adapter").into(),
            Exit::Share => l("本机正在提供出口", "Sharing this PC").into(),
            Exit::Paused => l("出口失联 · 等待重连", "Exit offline · Waiting").into(),
            Exit::Revoked => l("出口已停止 · 选择「无」恢复原网络", "Exit stopped · Select None to restore local routing").into(),
            Exit::Pending if self.awaiting && self.chosen.is_some() => name + l(" · 正在恢复…", " · Restoring…"),
            Exit::Pending => l("正在确认…", "Confirming…").into(),
            Exit::Peer(p) => {
                let ip = engine::ip(p);
                let who = match self.lookup(&ip) {
                    None => format!("{}{ip}", l("共享出口  ", "Shared exit  ")),
                    Some(d) => format!("{}   ·   {ip}", d.name),
                };
                format!("{who} · {}", self.exit_path(&ip))
            }
        }
    }

    // ---- choosing ----

    pub fn choose_exit(&mut self) {
        if self.working || self.changing {
            return;
        }
        if self.paused {
            if self.keeping_exit() {
                self.approve(l("取消始终开启并忘记已选择的出口？", "Turn off Always On and forget the selected exit?"), |a| {
                    if a.paused {
                        a.clear_always_exit();
                        a.reset_choice();
                        a.exit = Exit::None;
                        a.goal = Goal::Nothing;
                        a.home();
                    }
                });
            }
            return;
        }
        self.offers.clear();
        self.discovered = Instant::now();
        self.searching = true;
        self.sheet("exit", l("出口节点", "Exit node"), None, None, exit_page);
        let visit = self.visit;
        self.load_devices_then(move |a| a.discover_exits(visit));
    }
    fn discover_exits(&mut self, visit: u64) {
        if self.visit != visit || self.working || self.paused {
            return;
        }
        self.discovered = Instant::now();
        let exits = self.discover_all();
        self.win.after("search", Duration::from_millis(3500 + 12 * exits as u64), move |a| {
            if a.visit == visit {
                a.searching = false;
                a.dirty = true;
            }
        });
    }
    /// Asks every device. The number of exits of other accounts among them.
    pub fn discover_all(&mut self) -> usize {
        let own: Vec<_> = self.devices.iter().filter(|d| !d.blocked && d.ip != self.my_ip).take(63).map(|d| d.ip.clone()).collect();
        let exits = self.directory.exit_count();
        if !own.is_empty() || exits > 0 {
            self.send(Command::Discover(own));
        }
        exits
    }
    /// An exit answered.
    pub fn offered(&mut self, p: u16) {
        if !self.may_use_exit(p) {
            return;
        }
        self.hooks.offered(p);
        if self.page() == "exit" && !self.offers.contains(&p) {
            self.offers.push(p);
            self.searching = false;
            self.dirty = true;
        }
        self.resume_offered(p);
    }
    fn choose(&mut self, to: Goal) {
        if self.changing || self.working || self.paused || self.exit == Exit::Pending && to != Goal::None {
            return;
        }
        let mut warning = match to {
            Goal::None | Goal::Nothing => return self.apply_choice(Goal::None, None, false),
            Goal::Share => {
                if self.full {
                    return self.say(l("请先选择「无」，停止使用其他出口。", "Select None before sharing."));
                }
                l("允许同账号设备和获得此出口授权的其他账号使用这台电脑的公网地址？会消耗本机流量，并对外显示本机的公网 IP。", "Let your devices and other accounts authorized for this exit use this PC’s public IP? This uses your data and exposes your public IP to sites.")
            }
            Goal::Peer(p) => {
                if !tun::exit_supported() {
                    return self.say(exit_unavailable());
                }
                if self.tun.is_none() {
                    self.vpn_settings();
                    return self.say(l("使用其他设备的出口前，请先启用虚拟网卡。", "Enable the adapter before using another device as your exit."));
                }
                if !self.offers.contains(&p) || !self.may_use_exit(p) {
                    return;
                }
                l(
                    "使用所选设备转发公网流量并设置虚拟网卡 DNS？局域网和更具体的路由仍可能直连，其他网卡可能参与 DNS 解析。仅选择可信设备。",
                    "Route public traffic through this exit and set DNS on the adapter? LAN and more specific routes may stay local. Other adapters may resolve DNS. Choose a trusted device.",
                )
            }
        }
        .to_owned();
        warning.shrink_to_fit();
        let ip = if let Goal::Peer(p) = to { engine::ip(p) } else { "share".into() };
        let Some(expected) = self.capture(&ip) else { return };
        let title = if expected.provider() {
            l("将此设备用作出口节点", "Run as exit node").to_owned()
        } else {
            format!("{}  ·  {ip}", expected.name)
        };
        let tag = self.tag();
        let confirm = move |keep: bool, tag: Tag, expected: Selection| {
            move |a: &mut App| {
                if a.still(&tag) && !a.working && !a.changing && a.exit != Exit::Pending {
                    a.apply_choice(to, Some(expected.clone()), keep);
                }
            }
        };
        self.sheet("exit-confirm", title, None, None, move |a| {
            let mut body = vec![text(&*warning, 15., Tone::Muted).margin(0., 8., 0., 16.)];
            if !expected.provider() {
                body.push(a.family_selector());
            }
            let persistent = a.session.as_ref().is_some_and(|s| s.persistent());
            if persistent {
                body.push(always_hint().margin(0., 10., 0., 10.));
                body.push(primary(l("始终开启", "Always on"), confirm(true, tag.clone(), expected.clone())));
            }
            let once = choice(l("仅本次连接", "This connection only"), !persistent, confirm(false, tag.clone(), expected.clone()));
            body.push(once.top(9.));
            col(body)
        });
    }
    fn family_selector(&self) -> Node {
        let mut rows = vec![text(l("出口网络", "Exit network"), 15., Tone::Ink).bold().margin(0., 16., 0., 6.)];
        let free = !self.full && !self.changing && self.exit != Exit::Pending;
        for (mode, name) in [(0, l("自动（IPv4 和 IPv6）", "Automatic (IPv4 and IPv6)")), (4, l("仅 IPv4", "IPv4 only")), (6, l("仅 IPv6", "IPv6 only"))] {
            let on = self.family == mode;
            let ring = layers(vec![space().size(10., 10.).radius(5.).back(if on { Tone::Accent } else { Tone::Surface }).h(Side::Center).v(Side::Center)])
                .size(20., 20.)
                .radius(10.)
                .line(if on { Tone::Accent } else { Tone::Muted })
                .right(9.);
            rows.push(press(row(vec![ring, text(name, 14., Tone::Ink)]).min_h(32.), name, move |a| {
                a.family = mode;
                a.dirty = true;
            }).off(!free));
        }
        rows.push(text(
            if self.full {
                l("先选择「无」再更改协议。", "Select None before changing the protocol.")
            } else {
                l("单选一种协议会阻止另一种的公网流量。IPv6 需要支持它的出口。", "Single-family mode blocks the other family on the exit. IPv6 needs a capable exit.")
            },
            13.,
            Tone::Muted,
        ));
        col(rows)
    }
    fn apply_choice(&mut self, to: Goal, expected: Option<Selection>, keep: bool) {
        if self.session.is_none() || self.paused || self.working || self.closing {
            return;
        }
        if let Some(e) = &expected {
            // A refresh or a changed grant can arrive while the sheet is open.
            let binding = self.session.as_ref().and_then(|s| s.binding()).unwrap_or_default();
            let fits = match to {
                Goal::Peer(p) => self.tun.is_some() && self.offers.contains(&p) && self.may_use_exit(p),
                _ => !self.full,
            };
            if !fits || e.review(&self.my_ip, &self.devices, &self.directory, &binding, false, &self.shared) != Review::Ready {
                self.choose_exit();
                return self.say(l("出口或授权已更改，请重新选择。", "The exit or grant changed. Select again."));
            }
        }
        if matches!(to, Goal::Peer(_)) && self.discovered.elapsed() > Duration::from_secs(27) {
            self.choose_exit();
            return self.say(l("列表已过期，已重新查找，请再次选择。", "List expired. Choose a device again."));
        }
        if self.set_exit(to, expected, keep) {
            self.home();
        }
    }
    /// The checked part of a choice. False when the tunnel did not take it.
    pub fn set_exit(&mut self, to: Goal, expected: Option<Selection>, keep: bool) -> bool {
        if to == Goal::None {
            self.clear_always_exit();
            self.reset_choice();
        }
        let mut selection = expected.filter(|_| to != Goal::Share || keep);
        if let Some(s) = selection.as_mut().filter(|s| !s.provider()) {
            s.family = self.family;
        }
        let command = match to {
            Goal::Peer(p) => Choice::Peer(p),
            Goal::Share => Choice::Share,
            _ => Choice::None,
        };
        if !self.send(Command::Exit(command, selection.as_ref().map_or(0, |s| s.family))) {
            return false;
        }
        if to != Goal::None {
            if keep { self.always_exit = true } else { self.clear_always_exit() }
        }
        self.chosen = selection;
        self.awaiting = false;
        self.goal = to;
        self.exit = Exit::Pending;
        self.exit_state();
        self.save_always_exit();
        true
    }

    // ---- answers of the engine ----

    pub fn exit_changed(&mut self, state: engine::Exit) {
        use engine::Exit as E;
        let fits = move |a: &App| match state {
            E::None => a.goal == Goal::None,
            E::Share => a.goal == Goal::Share,
            E::Peer(p) => a.goal == Goal::Peer(p) && a.tun.is_some(),
            E::Failed | E::Paused => true,
        };
        if self.paused || !fits(self) {
            return;
        }
        if state == E::Failed && (self.keeping_exit() || self.awaiting && self.chosen.is_some() && !self.full) {
            return self.wait_for_exit();
        }
        if state == E::Paused {
            if matches!(self.goal, Goal::Peer(_)) {
                self.exit = Exit::Paused;
                self.exit_state();
            }
            return;
        }
        let shown = match state {
            E::Share => Exit::Share,
            E::Peer(p) => Exit::Peer(p),
            _ => Exit::None,
        };
        if self.changing && shown == self.exit {
            return;
        }
        let enable = matches!(state, E::Peer(_));
        let (tag, net) = (self.tag(), self.net.clone());
        flow(&self.ui, move |ui| {
            let _one = lock(&net);
            let t = tag.clone();
            // None: nothing to do. Some(None): only the state changes.
            let step = ui.call(move |a| {
                if !a.still(&t) || !fits(a) {
                    return None;
                }
                // Never restore local Internet routes merely because the
                // exit stopped or its grant ended.
                if state == E::Failed && a.full && a.tun.is_some() {
                    a.reset_choice();
                    a.exit = Exit::Revoked;
                    a.goal = Goal::Nothing;
                    a.exit_state();
                    a.say(l("出口已停止。选择「无」恢复本机网络，或选择另一个出口。", "Exit stopped. Select None for your local connection or choose another exit."));
                    return None;
                }
                a.changing = true;
                a.dirty = true;
                Some(a.tun.clone().filter(|_| a.full != enable).map(|t| (t, a.chosen_family())))
            })?;
            let Some(work) = step else { return Some(()) };
            let result = match &work {
                Some((t, family)) => t.broker.exit(enable.then_some(*family)),
                None => Ok(()),
            };
            let (switched, ok, t) = (work.is_some(), result.is_ok(), tag.clone());
            let failed = ui.call(move |a| {
                a.changing = false;
                a.dirty = true;
                if !a.still(&t) {
                    return None;
                }
                if !ok {
                    a.full = false;
                    a.send(Command::Exit(Choice::None, 0));
                    a.stop_exit();
                    let gone = a.tun.take();
                    a.send(Command::Adapter(None));
                    a.home();
                    a.say(l("无法切换路由，虚拟网卡已关闭。", "Route change failed. The adapter was closed."));
                    return gone;
                }
                if switched {
                    a.full = enable;
                }
                // The user chose something else while the routes changed.
                if !fits(a) {
                    return None;
                }
                a.awaiting = false;
                if !enable && !(state == E::Share && a.keeping_exit()) {
                    a.reset_choice();
                }
                a.exit = shown;
                a.exit_state();
                if state == E::Failed {
                    a.say(l("出口不可用，已恢复本机网络。", "Exit unavailable. Local routing restored."));
                }
                None
            })?;
            if let Some(t) = failed {
                t.broker.close();
            }
            Some(())
        });
    }
    fn stop_exit(&mut self) {
        if self.keeping_exit() {
            self.wait_for_exit();
        } else {
            self.reset_choice();
            self.exit = Exit::None;
            self.goal = Goal::None;
        }
    }

    // ---- the adapter ----

    fn adapter_failed(&mut self, id: u64) {
        let is = move |a: &App| a.tun.as_ref().is_some_and(|t| t.id == id);
        if !is(self) {
            return;
        }
        let (net, sid) = (self.net.clone(), self.sid);
        flow(&self.ui, move |ui| {
            let _one = lock(&net);
            let gone = ui.call(move |a| {
                if a.sid != sid || !is(a) {
                    return None;
                }
                a.full = false;
                a.send(Command::Adapter(None));
                if !a.providing() {
                    a.send(Command::Exit(Choice::None, 0));
                    a.stop_exit();
                }
                a.tun.take()
            })?;
            let Some(t) = gone else { return Some(()) };
            t.broker.close();
            ui.call(move |a| {
                if a.sid == sid && !a.closing {
                    a.home();
                    a.say(l("虚拟网卡已停止。", "Adapter stopped."));
                }
            })
        });
    }
    /// Turns the adapter on or off. `remember` keeps it on for this account.
    pub fn change_adapter(&mut self, remember: bool) {
        if self.working || self.changing || self.session.is_none() || self.paused || self.exit == Exit::Pending {
            return;
        }
        self.say("");
        if self.tun.is_some() {
            if self.full {
                return self.say(l("请先将出口节点改为「无」。", "Select None to stop using the exit first."));
            }
            return self.adapter_off();
        }
        if !grant::exists() && !component_ready() {
            return self.say(l("缺少 Wintun 组件，请修复安装或重新完整解压。", "The Wintun component is missing. Repair the installation or extract the complete ZIP."));
        }
        if !adapter::elevated() {
            return self.adapter_on(remember);
        }
        // Windows asks nothing when this program already runs elevated.
        let tag = self.tag();
        self.approve(
            l("允许 Windows 按需安装 Wintun 驱动，并启用 10.203.0.0/16 虚拟网卡？本次登录期间重连同一地址时会尝试恢复网卡。请只连接你信任的设备。", "Allow Windows to install the Wintun driver if needed and enable the adapter for 10.203.0.0/16? Reconnecting to the same address in this session will also restore the adapter. Only connect trusted devices."),
            move |a| {
                if a.still(&tag) && !a.working && !a.changing && a.tun.is_none() {
                    a.adapter_on(remember);
                }
            },
        );
    }
    pub fn adapter_on(&mut self, remember: bool) {
        self.changing = true;
        self.dirty = true;
        let (tag, net, owner) = (self.tag(), self.net.clone(), self.win.window as isize);
        flow(&self.ui, move |ui| {
            // The user may take a while: the network lock stays free.
            let slot = peer(&tag.ip);
            let mut result = slot.ok_or_else(crate::sys::bad).and_then(|s| adapter::request_access(s, owner, remember)).map(Some);
            let _one = lock(&net);
            if let Ok(pipe) = &mut result {
                let pipe = pipe.take();
                let t = tag.clone();
                let go = ui.call(move |a| a.still(&t) && !a.working && a.tun.is_none())?;
                if go {
                    match open_adapter(ui, &tag, pipe)? {
                        Ok(true) => {
                            let t = tag.clone();
                            let keep = ui.call(move |a| {
                                a.restore_for = None;
                                !a.still(&t) || !remember || a.remember_adapter(true)
                            })?;
                            if !keep {
                                release(ui, false)?;
                            }
                        }
                        Ok(false) => (),
                        Err(e) => result = Err(e),
                    }
                }
            }
            let note = result.err().map(|e| match e.kind() {
                io::ErrorKind::Interrupted => canceled(),
                k if k == tun::conflict().kind() => {
                    l("现有网络路由与 10.203.0.0/16 冲突。未更改现有路由。", "An existing route overlaps 10.203.0.0/16. Existing routes were left unchanged.")
                }
                io::ErrorKind::InvalidData => unverified(),
                _ => l("无法启用网卡。请检查当前账号的管理员权限、网卡助手及 Wintun 组件。", "Check administrator access for this account, the adapter helper and Wintun."),
            });
            ui.call(move |a| {
                a.changing = false;
                a.dirty = true;
                if let Some(n) = note.filter(|_| a.still(&tag)) {
                    a.say(n);
                }
            })
        });
    }
    pub fn adapter_off(&mut self) {
        self.changing = true;
        self.dirty = true;
        let (tag, net) = (self.tag(), self.net.clone());
        flow(&self.ui, move |ui| {
            let _one = lock(&net);
            let go = ui.call(move |a| {
                if !a.still(&tag) || a.always_adapter && !a.remember_adapter(false) {
                    return false;
                }
                a.restore_for = None;
                if !a.providing() {
                    a.clear_always_exit();
                    a.reset_choice();
                    a.exit = Exit::None;
                    a.goal = Goal::Nothing;
                    a.send(Command::Exit(Choice::None, 0));
                }
                true
            })?;
            if go {
                release(ui, false)?;
                drop_approval(ui)?;
            }
            ui.call(|a| {
                a.changing = false;
                a.dirty = true;
            })
        });
    }
    pub fn toggle_always_adapter(&mut self) {
        let ready = self.session.as_ref().is_some_and(|s| s.binding().is_some());
        if self.working || self.changing || self.closing || self.paused || !ready {
            return;
        }
        let on = !self.always_adapter;
        if on && self.tun.is_none() {
            return self.change_adapter(true);
        }
        self.changing = true;
        self.say("");
        let (sid, owner) = (self.sid, self.win.window as isize);
        flow(&self.ui, move |ui| {
            let mut note = None;
            let mut go = true;
            if on {
                // Windows asks again next time if it could not store this.
                match grant::exists().then_some(true).map_or_else(|| adapter::authorize(owner), Ok) {
                    Ok(true) => (),
                    Ok(false) => note = Some(l("Windows 未能保存授权，下次启用网卡时仍会询问。", "Windows could not store the approval and will ask again next time.")),
                    Err(e) => {
                        go = false;
                        note = Some(if e.kind() == io::ErrorKind::Interrupted { canceled() } else { unverified() });
                    }
                }
            }
            let saved = ui.call(move |a| go && a.sid == sid && !a.closing && a.remember_adapter(on))?;
            if saved && !on {
                drop_approval(ui)?;
            }
            ui.call(move |a| {
                a.changing = false;
                a.dirty = true;
                if let Some(n) = note.filter(|_| a.sid == sid) {
                    a.say(n);
                }
            })
        });
    }
    fn remember_adapter(&mut self, on: bool) -> bool {
        let key = self.session.as_ref().and_then(|s| s.binding());
        if key.is_none() || key != self.adapter_binding || !self.store.save_adapter(&key.unwrap_or_default(), on) {
            self.say(l("无法保存网卡选择，请检查登录状态和存储权限。", "Could not save the adapter choice. Check sign-in and storage access."));
            return false;
        }
        self.always_adapter = on;
        self.dirty = true;
        true
    }
    pub fn reset_adapter_choice(&mut self) {
        self.always_adapter = false;
        self.asked_for_adapter = false;
        self.adapter_binding = None;
    }
    /// The exit that was in use answers again after a reconnection.
    fn resume_offered(&mut self, p: u16) {
        let Some(saved) = self.chosen.clone() else { return };
        let ready = |a: &App| {
            tun::exit_supported()
                && a.awaiting
                && a.chosen.as_ref() == Some(&saved)
                && a.exit == Exit::Recover
                && !a.stale
                && !a.working
                && a.review(a.always_exit, &a.directory) == Review::Ready
        };
        if peer(&saved.ip) != Some(p) || self.changing || self.paused || self.closing || !ready(self) {
            return;
        }
        self.changing = true;
        let (tag, net, family) = (self.tag(), self.net.clone(), saved.family);
        let same = saved.clone();
        flow(&self.ui, move |ui| {
            let opened = match net.try_lock() {
                Err(_) => Some(Ok(false)),
                Ok(_one) => open_adapter(ui, &tag, None),
            }?;
            ui.call(move |a| {
                a.changing = false;
                a.dirty = true;
                if !a.still(&tag) {
                    return;
                }
                let ready = a.awaiting && a.chosen.as_ref() == Some(&same) && a.exit == Exit::Recover && !a.stale && !a.working;
                match opened {
                    Ok(true) if ready && a.review(a.always_exit, &a.directory) == Review::Ready => {
                        if a.send(Command::Exit(Choice::Peer(p), family)) {
                            a.goal = Goal::Peer(p);
                            a.exit = Exit::Pending;
                            a.exit_state();
                        }
                    }
                    Ok(_) => (),
                    Err(_) => {
                        if !a.always_exit {
                            a.reset_choice();
                            a.exit = Exit::Adapter;
                        }
                        a.goal = Goal::Nothing;
                        a.exit_state();
                        a.say(l("无法恢复虚拟网卡，请检查 Wintun 和管理员权限后再选择出口。", "Could not restore the adapter. Check Wintun and administrator rights, then choose the exit again."));
                    }
                }
            })
        });
    }
}
fn canceled() -> &'static str {
    l("已取消授权，当前连接保持不变。", "Permission cancelled. Your connection is unchanged.")
}
fn unverified() -> &'static str {
    l("网卡助手校验失败，请修复安装或重新完整解压。", "Could not verify the adapter helper. Repair the installation or extract the complete ZIP.")
}

/// Reuses the approved helper of this run or the given new one. Never asks.
/// The caller holds `App::net`.
fn open_adapter(ui: &Ui, tag: &Tag, pipe: Option<Pipe>) -> Option<io::Result<bool>> {
    let (up, parked, session) = ui.call(|a| (a.tun.is_some(), a.parked.take(), a.session.clone()))?;
    let (Some(slot), Some(session), false) = (peer(&tag.ip), session, up) else {
        return Some(Ok(up));
    };
    let mut parked = parked;
    if let Some(p) = parked.take_if(|p| !p.broker.available() || p.broker.slot != slot || pipe.is_some()) {
        p.broker.close();
    }
    let adapter = match (parked, pipe) {
        (Some(p), _) => p,
        (None, Some(pipe)) => connect(ui, &session, pipe, slot),
        (None, None) if adapter::elevated() => match adapter::request_access(slot, 0, false) {
            Ok(pipe) => connect(ui, &session, pipe, slot),
            Err(e) => return Some(Err(e)),
        },
        (None, None) => return Some(Err(io::ErrorKind::PermissionDenied.into())),
    };
    if let Err(e) = adapter.broker.resume() {
        adapter.broker.close();
        return Some(Err(e));
    }
    // The adapter is new, so that it has no names or subnets yet.
    let setup = ui.call(|a| a.network.setup())?;
    let wired = adapter.broker.setup(&setup).is_ok();
    let (t, mine) = (tag.clone(), adapter.clone());
    let kept = ui.call(move |a| {
        if !a.still(&t) || !mine.broker.available() {
            return false;
        }
        let broker = mine.broker.clone();
        let sink: Sink = Arc::new(move |p| broker.write(p));
        a.network.wired(mine.id, setup, wired);
        a.tun = Some(mine);
        a.dirty = true;
        a.send(Command::Adapter(Some(sink)))
    })?;
    if !kept {
        adapter.broker.close();
    }
    Some(Ok(kept))
}
fn connect(ui: &Ui, session: &Arc<Session>, pipe: Pipe, slot: u16) -> Adapter {
    let id = SERIAL.fetch_add(1, Relaxed);
    let (ui, session) = (ui.clone(), Arc::downgrade(session));
    // Packets go to whichever tunnel the session has at that moment.
    let deliver = move |p: &[u8]| {
        if let Some(e) = session.upgrade().and_then(|s| s.engine()) {
            e.packet(p.to_vec());
        }
    };
    let failed = move || ui.post(move |a| a.adapter_failed(id));
    Adapter { id, broker: Broker::new(pipe, slot, deliver, failed) }
}
/// The approval belongs to the Windows user. Any account may still need it.
fn drop_approval(ui: &Ui) -> Option<()> {
    if ui.call(|a| a.tun.is_none() && a.parked.is_none() && !a.store.any_adapter())? {
        crate::task::revoke();
    }
    Some(())
}
/// After connecting. At most one automatic prompt for each sign-in, and none
/// once the approval is stored.
pub fn restore_adapter(ui: &Ui, s: &Arc<Session>, sid: u64) -> Option<bool> {
    let key = s.binding();
    let bound = key.clone();
    let (tag, net, always, earlier, up) = ui.call(move |a| {
        if a.adapter_binding != bound {
            a.reset_adapter_choice();
            a.adapter_binding = bound.clone();
        }
        a.always_adapter = bound.is_some_and(|k| a.store.adapter(&k));
        (a.tag(), a.net.clone(), a.always_adapter, a.restore_for.clone(), a.tun.is_some())
    })?;
    if tag.sid != sid {
        return Some(false);
    }
    if let Some(old) = earlier {
        let _one = lock(&net);
        let done = if old != tag.ip {
            release(ui, false)?;
            Ok(false)
        } else {
            open_adapter(ui, &tag, None)?
        };
        let (ok, t) = (matches!(done, Ok(true)), tag.clone());
        ui.call(move |a| {
            a.restore_for = None;
            if done.is_err() && a.still(&t) && a.awaiting && !a.always_exit {
                a.reset_choice();
                a.exit = Exit::Adapter;
            }
        })?;
        if ok || !always {
            return Some(ok);
        }
    }
    if !always || up {
        return Some(true);
    }
    let Some(slot) = peer(&tag.ip) else { return Some(false) };
    // The stored helper has its own Wintun.
    let granted = !adapter::elevated() && grant::exists();
    if !granted && !component_ready() {
        return Some(false);
    }
    let pipe = if granted {
        adapter::run_granted(slot)
    } else {
        let t = tag.clone();
        let owner = ui.call(move |a| {
            if !a.still(&t) || std::mem::replace(&mut a.asked_for_adapter, true) {
                return None;
            }
            a.say(l("正在启用虚拟网卡，请在 Windows 窗口中允许…", "Turning on the adapter. Approve it in the Windows prompt…"));
            Some(a.win.window as isize)
        })?;
        let Some(owner) = owner else { return Some(false) };
        adapter::request_access(slot, owner, true)
    };
    let Ok(pipe) = pipe else { return Some(false) };
    let _one = lock(&net);
    let (t, k) = (tag.clone(), key.clone().unwrap_or_default());
    if !ui.call(move |a| a.still(&t) && a.store.adapter(&k) && a.tun.is_none())? {
        return Some(false);
    }
    let ok = matches!(open_adapter(ui, &tag, Some(pipe))?, Ok(true));
    if ok {
        // Keeps the approval in use, see `drop_approval`.
        ui.call(move |a| a.store.save_adapter(&key.unwrap_or_default(), true))?;
    }
    Some(ok)
}

fn always_hint() -> Node {
    text(
        l(
            "始终开启会记住所选出口或本机提供模式，重连或恢复登录后重新核验。等待期间可能使用本机网络。选「无」停止并忘记。",
            "Always on remembers your exit or sharing mode and checks it again when you reconnect. Local routing may resume while waiting. Select None to stop and forget.",
        ),
        13.,
        Tone::Muted,
    )
}
fn exit_page(a: &App) -> Node {
    let mut body = Vec::new();
    if a.exit != Exit::None || a.keeping_exit() {
        let title = l("出口始终开启", "Always On");
        let state = if a.always_exit { l("开启", "On") } else { l("关闭", "Off") };
        let line = row(vec![
            text(title, 15., Tone::Ink).bold().grow(),
            text(state, 14., if a.always_exit { Tone::Green } else { Tone::Muted }).bold(),
        ]);
        body.push(press(line.min_h(48.).pad(12., 11.), title, App::toggle_always_exit).off(a.exit == Exit::Pending).margin(0., 10., 0., 4.));
        body.push(always_hint().bottom(10.));
    }
    body.push(choice(l("无 · 使用原网络", "None · Use original network"), a.exit == Exit::None, |a| a.choose(Goal::None)).top(10.));
    let on = a.providing();
    let title = if on { l("停止提供出口", "Stop sharing") } else { l("将此设备用作出口节点", "Run as exit node") };
    body.push(choice(title, on, move |a| a.choose(if on { Goal::None } else { Goal::Share })).margin(0., 9., 0., 10.));
    body.push(a.direct_option().bottom(12.));
    let title = if !a.offers.is_empty() {
        l("可用的出口节点", "Available exit nodes")
    } else if a.searching {
        l("正在检查本账号和已授权的共享出口…", "Checking your devices and shared exits…")
    } else {
        l("没有发现可用的出口节点", "No exit nodes found")
    };
    body.push(text(title, 15., Tone::Ink).bold());
    for p in a.offers.iter().copied().filter(|p| a.may_use_exit(*p)) {
        let ip = engine::ip(p);
        let own = a.lookup(&ip).map(|d| d.name.clone());
        let shared: Option<SharedDevice> = a.shared.iter().find(|d| d.ip == ip && d.exit_node).cloned();
        let name = own.unwrap_or_else(|| match &shared {
            None => l("其他账号共享", "Shared by another account").into(),
            Some(s) => format!("{} · {}", s.name, s.owner),
        });
        let current = a.exit == Exit::Peer(p);
        let inks = if current { (Tone::White, Tone::White) } else { (Tone::Ink, Tone::Muted) };
        let words = col(vec![
            text(&*name, 15., inks.0).bold(),
            text(format!("{ip} · {}", a.exit_path(&ip)), 13., inks.1).top(3.),
        ]);
        let words = words.pad(12., 11.).back(if current { Tone::Accent } else { Tone::Soft });
        let mut entry = press(words, format!("{name} {ip}"), move |a| a.choose(Goal::Peer(p))).off(!tun::exit_supported()).grow();
        let mut line = Vec::new();
        if let Some(s) = shared {
            let (one, two) = (s.clone(), s.clone());
            entry = entry.menu(move |a| a.actions(&one.ip, Some(&one)));
            let ping = icon_button("ping", l("Ping 共享出口", "Ping shared exit"), Tone::Muted, move |a| a.ping_shared(&two)).off(a.shared_probe(&s).is_none());
            line.push(entry);
            line.push(ping);
        } else {
            line.push(entry);
        }
        body.push(row(line).margin(0., 3., 0., 4.));
    }
    let help = if tun::exit_supported() {
        l("使用其他设备的出口需要先启用虚拟网卡。本机作为出口无需网卡。先走 VPS 中继，直连验证通过后自动切换。", "Enable the adapter to use a remote exit. Providing one needs no adapter. Traffic starts on the VPS relay and switches to a verified direct path automatically.")
    } else {
        exit_unavailable()
    };
    body.push(text(help, 13., Tone::Muted).margin(0., 10., 0., 13.));
    body.push(button(l("重新查找", "Check again"), App::choose_exit));
    col(body)
}
