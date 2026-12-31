//! Latency tests inside the app. Nothing here touches the system.
use crate::{
    app::*,
    engine::{Command, Ping},
    exit::{Device, SharedDevice},
    gfx::Tone,
    lang::l,
    link::peer,
    store::COUNTS,
    ui::*,
};
use std::collections::VecDeque;

const CELLS: usize = 3;
/// The current or last test.
pub struct Test {
    pub id: u64,
    pub running: bool,
    pub ip: String,
    pub count: u32,
    pub shared: Option<SharedDevice>,
    name: String,
    /// The exact grant a shared exit is tested under.
    grant: Option<String>,
    path: Option<bool>,
    recent: VecDeque<(u64, Option<u64>)>,
    last: Option<Ping>,
    able: bool,
}
impl Test {
    pub fn new(count: u32) -> Test {
        Test {
            id: 0,
            running: false,
            ip: String::new(),
            count,
            shared: None,
            name: String::new(),
            grant: None,
            path: None,
            recent: VecDeque::new(),
            last: None,
            able: false,
        }
    }
}

impl App {
    pub fn may_ping(&self, ip: &str) -> bool {
        self.session.is_some() && !self.stale && !self.paused && ip != self.my_ip && self.lookup(ip).is_some_and(|d| d.online && !d.blocked)
    }
    /// The same share with the same rights, if it is still there.
    pub fn current_share(&self, d: &SharedDevice) -> Option<&SharedDevice> {
        if self.paused || self.stale || d.id.is_empty() || d.ip == self.my_ip || self.lookup(&d.ip).is_some() {
            return None;
        }
        self.shared.iter().find(|v| v.id == d.id && v.ip == d.ip && v.owner == d.owner && v.exit_node == d.exit_node && v.access == d.access)
    }
    /// How a shared device can be tested: true over a verified direct path,
    /// false through the relay.
    pub fn shared_probe(&self, d: &SharedDevice) -> Option<bool> {
        let d = self.current_share(d)?;
        let s = self.session.as_ref()?;
        probe_mode(d, self.directory.can_use(&d.ip), s.shares_directly() && s.path(&d.ip).direct)
    }
    pub fn shared_ping_hint(&self, d: &SharedDevice) -> &'static str {
        let Some(now) = self.current_share(d) else {
            return l("分享已变更或列表待刷新。请返回设备列表。", "The share changed or the list needs refreshing. Return to the device list.");
        };
        if !now.online {
            return l("设备离线，上线后可重新测试。", "Device offline. Try again when it reconnects.");
        }
        match self.shared_probe(d) {
            Some(false) => l("通过 VPS 中继测量出口发现请求的往返时间。对方需开启出口。", "Measures an exit discovery round trip via the VPS relay. The peer must be sharing its exit."),
            Some(true) => l("测量已验证的 UDP 直连探测往返时间。", "Measures the round trip of a UDP probe on the verified direct path."),
            None if now.exit_node => l("未确认出口授权，暂时无法测试。", "Exit access is unconfirmed. Ping is unavailable."),
            None => l("仅共享服务时，Ping 需要已验证的跨账号直连。", "Service-only shares require a verified direct connection for Ping."),
        }
    }
    fn can_run_ping(&self) -> bool {
        match &self.ping.shared {
            None => self.may_ping(&self.ping.ip),
            Some(d) => self.shared_probe(d).is_some() && (!d.exit_node || self.ping.grant == self.directory.identity(&d.ip)),
        }
    }
    pub fn ping(&mut self, d: &Device) {
        if self.ping.running || self.working || !self.may_ping(&d.ip) {
            return;
        }
        self.ping.shared = None;
        self.show_ping(d.name.clone(), d.ip.clone());
    }
    pub fn ping_shared(&mut self, d: &SharedDevice) {
        if self.ping.running || self.working || self.shared_probe(d).is_none() {
            return;
        }
        self.ping.grant = if d.exit_node { self.directory.identity(&d.ip) } else { None };
        self.ping.shared = Some(d.clone());
        self.show_ping(d.name.clone(), d.ip.clone());
    }
    fn show_ping(&mut self, name: String, ip: String) {
        self.ping.name = name;
        self.ping.ip = ip;
        self.sheet("ping", l("Ping 这台设备", "Ping device"), None, None, ping_page);
        self.ping.able = true;
        self.start_ping();
    }
    /// After every refresh: a device that went away ends the test.
    pub fn check_ping(&mut self) {
        let able = self.can_run_ping();
        if self.page() != "ping" || std::mem::replace(&mut self.ping.able, able) == able {
            return;
        }
        if able {
            self.say(l("可以重新测试。", "You can test again."));
        } else {
            self.stop_test();
            self.say(l("当前不可 Ping，设备上线后可重新测试。", "Ping is unavailable. Try again when the device is online."));
        }
    }
    fn start_ping(&mut self) {
        if self.ping.running || !self.can_run_ping() {
            return;
        }
        let own = self.ping.shared.is_none();
        self.ping.path = None;
        self.ping.recent.clear();
        self.ping.last = None;
        self.ping.id += 1;
        self.say("");
        let Some(p) = peer(&self.ping.ip) else { return };
        let command = Command::Ping { peer: p, count: self.ping.count, id: self.ping.id, shared: !own };
        self.ping.running = (!own || self.send_peers()) && self.send(command);
    }
    /// Leaving the page ends the test.
    pub fn stop_test(&mut self) {
        if std::mem::take(&mut self.ping.running) {
            if let Some(s) = &self.session {
                let _ = s.send(Command::StopPing);
            }
        }
        self.dirty = true;
    }
    pub fn ping_update(&mut self, p: Ping) {
        if !self.ping.running || p.received > p.count {
            return;
        }
        if let Some(d) = &self.ping.shared {
            if !self.can_run_ping() || p.direct.is_none() || p.direct != self.shared_probe(d) {
                return;
            }
            if p.count > 0 {
                self.ping.path = p.direct;
            }
        }
        let (done, last) = (u64::from(p.count), p.last.map(u64::from));
        if done > 0 && !self.ping.recent.iter().any(|s| s.0 == done) {
            self.ping.recent.push_back((done, last));
            if self.ping.recent.len() > CELLS {
                self.ping.recent.pop_front();
            }
        }
        self.ping.running = !p.end;
        self.ping.last = Some(p);
        self.dirty = true;
    }
    fn choose_count(&mut self, n: u32) {
        if n == self.ping.count || !self.can_run_ping() {
            return;
        }
        self.stop_test();
        self.ping.count = n;
        self.store.save_ping_count(n);
        self.start_ping();
    }
}
pub fn probe_mode(d: &SharedDevice, grant: bool, direct: bool) -> Option<bool> {
    if !d.online {
        None
    } else if d.exit_node {
        grant.then_some(false)
    } else {
        (!d.access.is_empty() && d.access != "none" && direct).then_some(true)
    }
}
fn exit_mode(direct: Option<bool>) -> &'static str {
    match direct {
        Some(true) => l("P2P 直连", "P2P direct"),
        Some(false) => l("VPS 中继", "VPS relay"),
        None => l("路径未确认", "Unconfirmed"),
    }
}
/// Columns of equal width.
pub fn even(cells: Vec<Node>, gap: f32) -> Node {
    let n = cells.len();
    let mut line = row(cells.into_iter().enumerate().map(|(i, c)| c.grow().right(if i + 1 < n { gap } else { 0. })).collect());
    line.v = Side::Start;
    line
}
fn ping_page(a: &App) -> Node {
    let t = &a.ping;
    let mut body = vec![text(&*t.name, 19., Tone::Ink).bold().single().margin(0., 8., 0., 4.)];
    let route = match t.shared {
        Some(_) => format!("{}   /   {}   /   {}", t.ip, l("应用内 Ping", "In-app Ping"), exit_mode(t.path)),
        None => format!("{}  ·  ICMP", t.ip),
    };
    body.push(text(route, 13., Tone::Muted));
    let hint = match &t.shared {
        Some(d) => a.shared_ping_hint(d).to_owned(),
        None => {
            let may = a.may_ping(&t.ip);
            let path = a.path(&t.ip);
            let line = if may {
                format!("{}{}", l("当前路径 · ", "Current path · "), path.label())
            } else {
                a.lookup(&t.ip).map_or_else(|| l("状态待刷新", "Status unavailable").into(), |d| a.availability(d))
            };
            let tone = if path.direct && may {
                Tone::Green
            } else if path.relayed() {
                Tone::Violet
            } else {
                Tone::Muted
            };
            body.push(text(line, 15., tone).bold().top(8.));
            if may { path.hint() } else { String::new() }
        }
    };
    if !hint.is_empty() {
        body.push(text(hint, 13., Tone::Muted).top(4.));
    }
    let done = t.last.as_ref().map_or(0, |p| u64::from(p.count));
    let total = if t.count == 0 { "∞".into() } else { t.count.to_string() };
    let ended = match t.last {
        None => "",
        _ if t.running => "",
        _ if done > 0 && done == u64::from(t.count) => l("已完成  ", "Complete  "),
        _ => l("已停止  ", "Stopped  "),
    };
    let progress = format!("{ended}{done} / {total}");
    body.push(row(vec![text(l("测试次数", "Ping count"), 13., Tone::Muted).grow(), text(progress, 13., Tone::Violet).bold()]).margin(0., 14., 0., 6.));
    let chips = COUNTS.into_iter().map(|n| {
        let title = if n == 0 { l("持续", "Loop").into() } else { n.to_string() };
        let on = t.count == n;
        let mut chip = text(title.clone(), 14., if on { Tone::Violet } else { Tone::Muted }).centered();
        if on {
            chip = chip.bold().back(Tone::Soft);
        } else {
            chip = chip.back(Tone::Surface).line(Tone::Stroke);
        }
        chip.radius(22.).min_h(48.).pad(2., 6.).name(title).on(move |a| a.choose_count(n))
    });
    body.push(even(chips.collect(), 6.).bottom(12.));
    let first = t.recent.front().map_or(1, |s| s.0);
    let cells = (0..CELLS).map(|i| {
        let n = first + i as u64;
        let (value, tone) = match t.recent.get(i) {
            None => ("—".into(), Tone::Violet),
            Some((_, None)) => (l("超时", "Timeout").into(), Tone::Amber),
            Some((_, Some(ms))) => (format!("{ms} ms"), Tone::Green),
        };
        let number = if crate::lang::english() { format!("Ping {n}") } else { format!("第 {n} 次") };
        col(vec![text(number, 13., Tone::Muted).centered(), text(value, 16., tone).bold().centered().top(4.)])
            .back(Tone::Soft)
            .radius(12.)
            .pad(3., 10.)
    });
    body.push(even(cells.collect(), 7.).bottom(14.));
    let (stats, tone, range) = match &t.last {
        Some(p) if p.count > 0 => {
            let lost = p.count - p.received;
            let rate = (lost as f64 * 100. / p.count as f64).round();
            let stats = if crate::lang::english() {
                format!("{} received · {lost} lost ({rate}%)", p.received)
            } else {
                format!("成功 {} · 丢包 {lost}（{rate}%）", p.received)
            };
            let range = if p.received == 0 {
                l("尚未收到回复", "No reply yet").into()
            } else {
                format!("{}{} ms · {}{} ms · {}{} ms", l("平均 ", "Avg "), p.average, l("最短 ", "Min "), p.min, l("最长 ", "Max "), p.max)
            };
            (stats, if lost == 0 { Tone::Green } else { Tone::Ink }, range)
        }
        _ if t.running => (l("等待设备回应…", "Waiting for the device…").into(), Tone::Ink, String::new()),
        _ => (l("没有测试结果", "No samples").into(), Tone::Ink, String::new()),
    };
    body.push(text(stats, 16., tone).bold());
    body.push(text(range, 13., Tone::Muted).margin(0., 5., 0., 14.));
    let title = if t.running {
        l("停止 Ping", "Stop ping")
    } else {
        l("再次 Ping", "Ping again")
    };
    let running = t.running;
    body.push(
        primary(title, move |a| {
            if running {
                // The engine answers with the final result.
                a.send(Command::StopPing);
            } else {
                a.start_ping();
            }
        })
        .off(!t.running && !a.can_run_ping()),
    );
    if t.shared.is_some() {
        body.push(
            text(
                l(
                    "仅测试对端响应，不会切换出口或开放系统 Ping。每次最多等待 2 秒。",
                    "Tests peer replies only. This does not switch exits or enable system Ping. Each probe waits up to 2 seconds.",
                ),
                13.,
                Tone::Muted,
            )
            .top(8.),
        );
    }
    col(body)
}
