//! One engine per VPN run. It owns the tunnel protocol, both UDP sockets, the
//! VPN descriptor and the exit selection. The service keeps the network
//! permission, the TLS stream, the saved record and everything visible.
use crate::{
    address,
    choice::{self, Choice, Target},
    device::{Tun, Wake},
    offers::{Offers, Order},
};
use hahascale_core::{mesh_echo6, mesh_peer, transport::valid_inner, MTU};
use hahascale_links::{Agent, Options};
use hahascale_runtime::{
    doors::Serve,
    echo,
    grants::Directory,
    hex,
    hosted::Channel,
    names::Names,
    now, slot,
    subnet::{local_traffic, Net, Upstream},
    Identity, Runtime,
};
use hahascale_serve::station::Signed;
use std::{
    collections::{BTreeMap, VecDeque},
    fmt::Write,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Condvar, Mutex, MutexGuard},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

// The controller answers a registration within a few seconds.
const CONTROL_MS: u64 = 12000;
const TICK_MS: u64 = 1000;

fn wall() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |d| d.as_millis() as u64)
}
fn bad() -> io::Error {
    io::ErrorKind::InvalidInput.into()
}
fn number<T: std::str::FromStr>(text: &str) -> io::Result<T> {
    text.parse().map_err(|_| bad())
}
fn list(slots: &[u16]) -> String {
    let parts: Vec<_> = slots.iter().map(u16::to_string).collect();
    parts.join(",")
}
fn flag(value: bool) -> String {
    u8::from(value).to_string()
}

enum Link {
    None,
    /// Upgrading, or waiting for the service to protect the UDP sockets.
    Wire(Channel),
    Live(Box<Runtime>),
}
struct Test {
    id: u64,
    ping: echo::Ping,
    recent: [i64; 3],
    running: bool,
    stopped: bool,
    shared: bool,
}
impl Test {
    fn complete(&mut self, outcome: echo::Outcome) {
        let elapsed = match outcome {
            echo::Outcome::Reply(ms) => ms.max(1) as i64,
            _ => -1,
        };
        let done = self.ping.totals()[0] as usize;
        if done < 3 {
            self.recent[done] = elapsed;
        } else {
            self.recent.rotate_left(1);
            self.recent[2] = elapsed;
        }
        self.running = !self.ping.complete(outcome).1;
    }
}

pub struct Core {
    closed: bool,
    offers: Option<Offers>,
    /// Requests to the server, and the one that the service works on.
    pub orders: VecDeque<Order>,
    ordered: Option<Order>,
    /// The own devices, for shared ports and subnets, and when the server named them.
    own: (Vec<u16>, u64),
    /// Numbers the connection, so a late thread cannot touch the next one.
    serial: i32,
    link: Link,
    links: Option<Agent>,
    /// The secret of this device and the first key of every other one.
    identity: Option<Identity>,
    /// Whether the key of a device changed, and the safety code.
    keys: BTreeMap<u16, (bool, String)>,
    greeted: bool,
    started: bool,
    opened: u64,
    slot: u16,
    lan: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
    tun: Option<Tun>,
    full: bool,
    tun_family: u8,
    /// The interface must be built again for this connection.
    stale: bool,
    share: bool,
    /// Refuse connections that other devices start.
    shields: bool,
    /// Answers for device names, and where all other questions go.
    names: Option<(Names, Option<IpAddr>)>,
    scope: String,
    device: String,
    selected: i32,
    choice: Option<Choice>,
    serial_choice: u64,
    always: bool,
    failed: bool,
    ended: bool,
    /// What the runtime currently negotiates or provides.
    applied: i32,
    online: bool,
    auth: Directory,
    refresh: bool,
    scan: bool,
    fetched: (u64, u64),
    /// Until then a page wants the grants of shared exits.
    wanted: u64,
    /// When they were last asked for.
    granted: Option<u64>,
    test: Option<Test>,
    tests: u64,
    next_ping: u64,
    tx: u64,
    rx: u64,
    record: Option<Option<String>>,
    events: VecDeque<String>,
    report: String,
    next_report: u64,
    next_tick: u64,
}

impl Core {
    pub fn connected(&self) -> bool {
        self.started && !self.closed
    }
    /// The ports that this phone answers itself.
    pub fn set_doors(&mut self, (ports, serve): (Vec<u16>, Serve)) {
        if let Ok(rt) = self.rt() {
            rt.set_doors(&ports, serve);
        }
    }
    pub fn set_own(&mut self, own: Vec<u16>) {
        self.own = (own, now());
        let Self { link, own, .. } = self;
        if let Link::Live(rt) = link {
            rt.set_own(&own.0, own.1);
        }
    }
    pub fn lock_devices(&mut self, signed: Signed) {
        if let Ok(rt) = self.rt() {
            rt.lock(signed);
        }
    }
    fn rt(&mut self) -> io::Result<&mut Runtime> {
        match &mut self.link {
            Link::Live(rt) => Ok(rt),
            _ => Err(io::ErrorKind::NotConnected.into()),
        }
    }
    fn wire(&mut self) -> Option<&mut Channel> {
        match &mut self.link {
            Link::None => None,
            Link::Wire(wire) => Some(wire),
            Link::Live(rt) => Some(rt.wire()),
        }
    }
    fn valid_choice(&self) -> bool {
        self.choice.as_ref().is_some_and(|c| {
            i32::from(c.slot) == self.selected && c.authorized(&self.auth, now(), wall())
        })
    }
    fn family(&self) -> u8 {
        self.choice.as_ref().map_or(0, |c| c.family)
    }
    /// The service collects the record under the lock that a manual change also
    /// takes, so an outdated one can never overwrite a newer choice.
    fn save(&mut self, record: Option<String>) {
        self.record = Some(record);
        self.events.push_back("SAVE".into());
    }
    fn end_exit(&mut self) {
        if self.selected == 0 {
            return;
        }
        let hold = self.always && self.selected > 0;
        self.selected = 0;
        self.choice = None;
        self.serial_choice += 1;
        self.always = false;
        let record = hold.then(|| choice::paused(&self.scope, &self.device));
        self.save(record.flatten());
        // Never silently put public traffic back on the local network.
        self.ended = self.full || hold;
        self.failed = !self.ended;
    }

    fn open(&mut self, args: &[&str]) -> io::Result<String> {
        let [authority, token, ip, server, source] = args else {
            return Err(bad());
        };
        self.disconnect();
        let mut wire = Channel::new(authority, token, slot(ip)?)?;
        let server: IpAddr = number(server)?;
        // An IPv6 controller has no trusted IPv4 registration endpoint.
        wire.remote = match server {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(ip) => ip.to_ipv4_mapped(),
        };
        (self.lan, self.v6) = address::select(number(source)?);
        self.slot = wire.slot;
        self.link = Link::Wire(wire);
        self.serial += 1;
        self.opened = now();
        Ok(self.serial.to_string())
    }
    /// Nothing leaves these sockets before START. The service asks again for
    /// fewer of them when Android refuses to keep one outside the VPN.
    fn sockets(&mut self, mode: &str) -> io::Result<String> {
        if self.started || !self.greeted {
            return Err(bad());
        }
        let identity = self.identity.clone().ok_or_else(bad)?;
        let mut wire = match std::mem::replace(&mut self.link, Link::None) {
            Link::Wire(wire) => wire,
            Link::Live(rt) => rt.into_wire(),
            Link::None => return Err(bad()),
        };
        if mode != "2" {
            self.v6 = None;
        }
        if mode == "0" {
            wire.remote = None;
        }
        let rt = Runtime::hosted(wire, self.lan.unwrap_or(Ipv4Addr::UNSPECIFIED), self.v6, identity)?;
        #[cfg(unix)]
        let fds = {
            let (_, a, b) = rt.descriptors();
            for fd in [a, b] {
                crate::device::buffer_burst(fd);
            }
            format!("{a},{b}")
        };
        #[cfg(not(unix))]
        let fds = "-1,-1".to_owned();
        self.link = Link::Live(Box::new(rt));
        Ok(fds)
    }
    /// Called after a fresh, authenticated handshake. No cached lease, guest
    /// list or packet flow survives a reconnection.
    fn start(&mut self, args: &[&str]) -> io::Result<String> {
        let [device, scope, saved] = args else {
            return Err(bad());
        };
        if !hex(device, 24) || self.started {
            return Err(bad());
        }
        let own = i32::from(self.slot);
        let first = self.device.is_empty();
        let same = self.device == *device;
        let shields = self.shields;
        self.rt()?.set_shields(shields);
        // Before the first packet of another device.
        if let Some(offers) = self.offers.clone() {
            offers.fresh();
            self.lock_devices(offers.signed());
            self.set_doors(offers.doors());
        }
        self.device = (*device).to_owned();
        self.scope = (*scope).to_owned();
        if !first {
            if !same || self.selected == own {
                self.end_exit();
            }
        } else if *saved != "-" {
            match choice::decode(saved, scope, device, wall()) {
                Some(None) => self.selected = -1,
                Some(Some(c)) if c.slot != self.slot => {
                    self.selected = i32::from(c.slot);
                    self.choice = Some(c);
                }
                _ if choice::was_consumer(saved, scope, device) => {
                    self.ended = true;
                    self.save(choice::paused(scope, device));
                }
                _ => {
                    self.failed = true;
                    self.save(None);
                }
            }
            self.always = self.selected != 0;
        }
        self.refresh = self.selected != 0;
        self.share = false;
        self.started = true;
        self.stale = true;
        Ok(String::new())
    }
    fn disconnect(&mut self) {
        if let Link::Live(rt) = &self.link {
            let (tx, rx) = rt.provided();
            self.tx += tx;
            self.rx += rx;
        }
        self.link = Link::None;
        self.links = None;
        self.own.0.clear();
        // Whoever waits for an answer hears that there is none.
        self.orders.clear();
        self.ordered = None;
        self.keys.clear();
        self.greeted = false;
        self.started = false;
        self.share = false;
        self.applied = 0;
        self.online = false;
        // Keep the choice only for retries of this run. No traffic can resume
        // on a cached permission or lease.
        if let Some(c) = &mut self.choice {
            c.verified = None;
        }
        self.auth = Directory::default();
        self.refresh = false;
        self.wanted = 0;
        self.granted = None;
        self.scan = false;
        self.test = None;
        // A withdrawn choice or a new key must reach storage even if the
        // network is gone.
        self.events.retain(|e| e == "SAVE" || e == "KEYS");
        self.report.clear();
        if !self.full {
            self.tun = None;
        }
    }

    /// One private interface is always replaced by the next, never closed
    /// first, so that no packet can escape in between.
    fn want(&self) -> Option<bool> {
        let hold = self.ended || self.selected > 0 && self.always;
        let full = hold
            || self.selected > 0
                && (self.full
                    || self.online && self.applied == self.selected && self.valid_choice());
        (self.stale || full != self.full || full && self.tun_family != self.family())
            .then_some(full)
    }
    fn install(&mut self, args: &[&str]) -> io::Result<String> {
        let [fd, full, family] = args else {
            return Err(bad());
        };
        let tun = Tun::adopt(number(fd)?)?;
        if !self.started {
            return Err(bad());
        }
        self.tun = Some(tun);
        self.full = *full == "1";
        self.tun_family = number(family)?;
        self.stale = false;
        self.resolve();
        Ok(String::new())
    }
    /// With an exit in use, no question may leave beside it.
    fn resolve(&mut self) {
        let names = self.names.clone();
        let full = self.full;
        if let Ok(rt) = self.rt() {
            let upstream = match &names {
                Some(_) if full => Upstream::Exit(Ipv4Addr::new(223, 5, 5, 5)),
                Some((_, Some(server))) => Upstream::Server(*server),
                _ => Upstream::None,
            };
            rt.set_names(names.map(|n| n.0), upstream);
        }
    }

    fn step(&mut self) -> io::Result<()> {
        let at = now();
        if at >= self.next_tick {
            // The service rechecks its login and its own state.
            self.next_tick = at + TICK_MS;
            self.events.push_back("TICK".into());
        }
        if !self.greeted {
            if let Link::Wire(wire) = &mut self.link {
                if let Some(json) = wire.greeting()? {
                    if json.len() > 400 {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    let json = String::from_utf8(json).map_err(|_| io::ErrorKind::InvalidData)?;
                    self.greeted = true;
                    self.events.push_back("HELLO\t".to_owned() + &json);
                }
            }
            return Ok(());
        }
        if !self.started {
            return Ok(());
        }
        self.select(at)?;
        if let Some(full) = self.want() {
            let family = self.family();
            self.events
                .push_back(format!("TUN\t{}\t{family}", u8::from(full)));
            return Ok(());
        }
        self.ping(at)?;
        self.incoming()?;
        self.outgoing()?;
        self.learn()?;
        self.observe(at);
        Ok(())
    }
    fn select(&mut self, at: u64) -> io::Result<()> {
        if self
            .choice
            .as_ref()
            .is_some_and(|c| c.ended(&self.auth, wall()))
        {
            self.end_exit();
        }
        let target = if self.selected > 0 && !self.valid_choice() {
            0
        } else {
            self.selected
        };
        let family = self.family();
        let update = self.auth.refresh(at, wall());
        let changed = target != self.applied;
        let known = if update.is_some() { self.own.clone() } else { Default::default() };
        let rt = self.rt()?;
        if let Some((own, guests)) = update {
            rt.update_authorized(&own, &guests);
            let (own, at) = known;
            rt.set_own(&own, at);
        }
        if changed {
            rt.provide_exit(false);
            rt.select_exit(None)?;
            rt.set_exit_family(family)?;
            if target > 0 {
                rt.select_exit(Some(target as u16))?;
            }
            rt.provide_exit(target == -1);
        } else {
            rt.set_exit_family(family)?;
        }
        let online = rt.exit_status().is_some_and(|s| matches!(s[2], 1 | 2));
        self.applied = target;
        if changed || online != self.online {
            self.next_report = at;
        }
        self.online = online;
        Ok(())
    }
    fn ping(&mut self, at: u64) -> io::Result<()> {
        let own = self.slot;
        let Some(test) = self.test.as_mut().filter(|t| t.running) else {
            return Ok(());
        };
        let Link::Live(rt) = &mut self.link else {
            return Err(bad());
        };
        // A shared device is only tested while its grant lasts.
        if test.shared && !test.ping.authorized(&self.auth, rt, at, wall()) {
            test.running = false;
            test.stopped = true;
            return Ok(());
        }
        // A sleeping phone or stalled VPN must not restart an unattended test.
        if test.ping.stalled(at) {
            test.running = false;
            test.stopped = true;
            return Ok(());
        }
        if let Some(outcome) = test.ping.result(rt, at) {
            test.complete(outcome);
            if !test.running {
                return Ok(());
            }
        }
        match test.ping.poll(own, at, &mut self.next_ping)? {
            Some(echo::Probe::Echo(request)) => {
                self.tx += request.len() as u64;
                rt.submit_tun(&request)?;
            }
            Some(echo::Probe::Exit(peer)) => rt.probe_exit(peer)?,
            Some(echo::Probe::Service) | None => (),
        }
        Ok(())
    }
    fn incoming(&mut self) -> io::Result<()> {
        let own = self.slot;
        for packet in self.rt()?.poll()? {
            let n = packet.len() as u64;
            // The runtime has checked who may speak for a subnet.
            if local_traffic(&packet, own, false) || self.rt()?.carries(&packet, false) {
            } else if mesh_peer(&packet, own, false).is_none() {
                // A public reply. The runtime has matched its token and flow.
                if !self.full || self.applied != self.selected || !self.valid_choice() {
                    continue;
                }
            } else {
                let v6 = packet[0] >> 4 == 6;
                // Answer a validated Echo here. Forwarding the request as well
                // could cause a second reply from the Android kernel.
                if if v6 {
                    packet[6] == 58 && packet[40] == 128
                } else {
                    packet[9] == 1 && packet[20] == 8
                } {
                    let answer = if v6 {
                        mesh_echo6(&packet, own)
                    } else {
                        echo::reply(&packet)
                    };
                    if let Some(answer) = answer {
                        self.rx += n;
                        self.tx += answer.len() as u64;
                        self.rt()?.submit_tun(&answer)?;
                    }
                    continue;
                }
                // Replies meant for another app's own ping go to the adapter.
                if let Some(test) = self.test.as_mut().filter(|t| t.running) {
                    if let Some(outcome) = test.ping.echo_result(&packet, now()) {
                        test.complete(outcome);
                        self.rx += n;
                        continue;
                    }
                }
            }
            if let Some(tun) = &mut self.tun {
                tun.write(&packet)?;
                self.rx += n;
            }
        }
        Ok(())
    }
    /// A short train of ACKs drains in one turn. Selection and permission are
    /// checked again for every public packet.
    fn outgoing(&mut self) -> io::Result<()> {
        let until = now() + 2;
        let mut packet = [0; MTU + 1];
        for count in 0..32 {
            if count > 0 && now() >= until || !self.rt()?.wire().can_send_packet() {
                break;
            }
            let Some(tun) = &mut self.tun else { break };
            let n = tun.read(&mut packet)?;
            if n == 0 {
                break;
            }
            let data = &packet[..n];
            // Only the authenticated control path may emit exit envelopes.
            if mesh_peer(data, self.slot, true).is_some()
                || local_traffic(data, self.slot, true)
                || self.rt()?.carries(data, true)
                || self.full
                    && self.online
                    && self.applied > 0
                    && self.applied == self.selected
                    && valid_inner(data, self.slot, true)
                    && self.valid_choice()
            {
                self.tx += n as u64;
                self.rt()?.submit_tun(data)?;
            }
        }
        Ok(())
    }
    /// The service stores the first key of every device with this one's secret.
    fn learn(&mut self) -> io::Result<()> {
        while let Some((id, key)) = self.rt()?.learned() {
            if let Some(identity) = &mut self.identity {
                identity.learn(id, key);
            }
            if !self.events.iter().any(|e| e == "KEYS") {
                self.events.push_back("KEYS".into());
            }
        }
        Ok(())
    }
    /// Tell the service when something in the notification may have changed.
    fn observe(&mut self, at: u64) {
        if at < self.next_report {
            return;
        }
        self.next_report = at + 1000;
        if let Link::Live(rt) = &mut self.link {
            self.keys = rt.protected();
        }
        let path = self.exit_path(self.applied.max(0) as u16);
        let mut report = format!(
            "{}{}{}{}{}{path}",
            self.selected, self.applied, self.online, self.full, self.ended
        );
        if let Ok(rt) = self.rt() {
            for kind in [0, 4] {
                let _ = write!(report, ";{}", list(&rt.paths(kind)));
            }
        }
        for (peer, _) in self.keys.iter().filter(|(_, k)| k.0) {
            let _ = write!(report, ";{peer}");
        }
        if report != self.report {
            self.report = report;
            self.events.push_back("STATE".into());
        }
    }
    /// Descriptors to watch and the longest sleep before a timer is due.
    fn idle(&mut self) -> ([i32; 3], u64) {
        let testing = self.test.as_ref().is_some_and(|t| t.running);
        #[cfg(unix)]
        let tun = self.tun.as_ref().map_or(-1, Tun::fd);
        #[cfg(not(unix))]
        let tun = -1;
        let started = self.started;
        let Link::Live(rt) = &mut self.link else {
            return ([-1; 3], TICK_MS);
        };
        if !started {
            return ([-1; 3], TICK_MS);
        }
        let ms = if rt.wire().more() {
            0
        } else if rt.provider_active() {
            1
        } else if rt.serving() || rt.searching() {
            10
        } else if testing {
            50
        } else {
            100
        };
        #[cfg(unix)]
        let (_, a, b) = rt.descriptors();
        #[cfg(not(unix))]
        let (a, b) = (-1, -1);
        // Let the kernel queue packets while the TLS writer catches up.
        let tun = if rt.wire().can_send_packet() { tun } else { -1 };
        ([tun, a, b], ms)
    }

    fn route(rt: &Runtime, peer: u16) -> &'static str {
        if rt.paths(7).contains(&peer) {
            "V6"
        } else if rt.paths(1).contains(&peer) {
            "LAN"
        } else {
            "DIRECT"
        }
    }
    fn changed(&self, peer: u16) -> bool {
        self.keys.get(&peer).is_some_and(|k| k.0)
    }
    fn exit_path(&self, peer: u16) -> &'static str {
        let Link::Live(rt) = &self.link else {
            return "WAIT";
        };
        if peer == 0 {
            "WAIT"
        } else if self.changed(peer) {
            "CHANGED"
        } else if rt.paths(10).contains(&peer) {
            "FALLBACK"
        } else if rt.paths(6).contains(&peer) {
            Self::route(rt, peer)
        } else if rt.paths(5).contains(&peer) {
            "RELAY"
        } else {
            match rt.exit_status() {
                Some([a, b, 1]) if u16::from_be_bytes([a, b]) == peer => "RELAY",
                Some([a, b, 2]) if u16::from_be_bytes([a, b]) == peer => Self::route(rt, peer),
                _ => "WAIT",
            }
        }
    }
    fn path(&self, peer: u16) -> &'static str {
        let Link::Live(rt) = &self.link else {
            return "NOUDP";
        };
        if self.changed(peer) {
            return "CHANGED";
        }
        if rt.paths(10).contains(&peer) {
            return "FALLBACK";
        }
        // A validated route does not override a packet that was relayed.
        if rt.paths(2).contains(&peer) {
            return "RELAY";
        }
        if !rt.available() {
            return "NOUDP";
        }
        if rt.paths(0).contains(&peer) {
            return Self::route(rt, peer);
        }
        if rt.paths(8).contains(&peer) {
            return "PROBE";
        }
        if rt.paths(9).contains(&peer) {
            return if self.lan.is_none() {
                "NOLAN"
            } else {
                "NOADDR"
            };
        }
        match rt.controlled() {
            None if now() - self.opened < CONTROL_MS => "CHECK",
            Some(at) if now().saturating_sub(at) < CONTROL_MS => {
                if self.lan.is_none() {
                    "NOLAN"
                } else {
                    "WAIT"
                }
            }
            _ => "NOCTL",
        }
    }

    /// The service stores the returned record before it commits the choice.
    fn propose(&mut self, args: &[&str]) -> Option<(i32, Option<Choice>, Option<String>)> {
        let [peer, family, target, always] = args else {
            return None;
        };
        let peer: i32 = peer.parse().ok()?;
        let family = family.parse().ok().filter(|f| matches!(f, 0 | 4 | 6))?;
        if !self.started {
            return None;
        }
        let chosen = if peer > 0 {
            let slot = u16::try_from(peer).ok()?;
            if slot == self.slot || !self.rt().ok()?.offers().contains(&slot) {
                return None;
            }
            let at = now();
            let target = match target.split_once(':')? {
                ("own", id) if hex(id, 24) => Target::Own(id.to_owned()),
                ("shared", grant) => {
                    let grant = choice::identity(grant)?;
                    if self.auth.host(slot, at, wall()) != Some(&grant) {
                        return None;
                    }
                    Target::Shared(grant)
                }
                _ => return None,
            };
            Some(Choice {
                slot,
                family,
                target,
                verified: Some(at),
            })
        } else {
            if !matches!(peer, -1 | 0) || *target != "-" {
                return None;
            }
            None
        };
        let record = if *always == "1" {
            if peer == 0 {
                return None;
            }
            Some(choice::encode(&self.scope, &self.device, chosen.as_ref())?)
        } else {
            None
        };
        Some((peer, chosen, record))
    }

    fn command(&mut self, op: &str, args: &[&str]) -> io::Result<String> {
        let at = now();
        Ok(match (op, args) {
            // The saved text, or "-" on the first start. A damaged one is refused,
            // because every other device would report a replaced key.
            ("IDENTITY", [saved]) => {
                let identity = if *saved == "-" {
                    Identity::generate()?
                } else {
                    Identity::parse(saved).ok_or_else(bad)?
                };
                let public = identity.public();
                self.identity = Some(identity);
                public
            }
            ("KEYS", _) => self.identity.as_ref().ok_or_else(bad)?.to_text(),
            ("SAFETY", [peer]) => match self.keys.get(&number(peer)?) {
                Some((changed, code)) => format!("{}\t{code}", u8::from(*changed)),
                None => String::new(),
            },
            ("TRUST", [peer]) => {
                let peer = number(peer)?;
                self.rt()?.trust(peer);
                String::new()
            }
            ("OPEN", _) => return self.open(args),
            ("UDP", [mode]) => return self.sockets(mode),
            ("START", _) => return self.start(args),
            ("TUN", _) => return self.install(args),
            // Public links of the user center. Their keys stay in this folder.
            ("LINKS", [folder]) if self.started => {
                let folder = std::path::PathBuf::from(folder);
                let mut agent = Agent::new(move || Options {
                    server: "v2.haha2.cc.cd".into(),
                    port: 443,
                    folder: folder.clone(),
                    root: None,
                });
                agent.set(true);
                self.links = Some(agent);
                String::new()
            }
            ("LINKED", [token]) => {
                self.links.as_mut().ok_or_else(bad)?.opened(token);
                String::new()
            }
            ("LOST", [link]) => {
                if number::<i32>(link)? == self.serial {
                    self.disconnect();
                }
                String::new()
            }
            ("SHARE", [on]) => {
                self.share = self.rt()?.set_direct_share(*on == "1");
                flag(self.share)
            }
            // It stays set for the connections of this run.
            ("SHIELDS", [on]) => {
                self.shields = *on == "1";
                let shields = self.shields;
                if let Ok(rt) = self.rt() {
                    rt.set_shields(shields);
                }
                String::new()
            }
            // What this device shares, and `network@slot` behind other devices.
            ("SUBNETS", [provide, via]) => {
                let rows = |v: &str| -> Vec<String> { v.split(',').filter(|v| !v.is_empty()).map(Into::into).collect() };
                let provide: Option<Vec<_>> = rows(provide).iter().map(|v| Net::parse(v)).collect();
                let via: Option<Vec<_>> = rows(via)
                    .iter()
                    .map(|v| v.split_once('@').and_then(|(n, s)| Some((Net::parse(n)?, s.parse().ok()?))))
                    .collect();
                let (provide, via) = provide.zip(via).ok_or_else(bad)?;
                self.rt()?.set_subnets(&provide, &via);
                String::new()
            }
            // The server for other questions, then a name and its addresses in turn.
            ("NAMES", ["0"]) => {
                self.names = None;
                self.resolve();
                String::new()
            }
            ("NAMES", ["1", server, rows @ ..]) => {
                let devices: Vec<_> = rows
                    .chunks_exact(2)
                    .map(|r| (r[0].to_owned(), r[1].split(',').filter_map(|v| v.parse().ok()).collect()))
                    .collect();
                let whole = self.offers.as_ref().map(Offers::names).unwrap_or_default();
                self.names = Some((Names::new(&devices).with_whole(whole), server.parse().ok()));
                self.resolve();
                String::new()
            }
            // The answer to a CALL of directory(): "1" and JSON, or "0" and why not.
            ("ANSWER", [link, good, text]) if number::<i32>(link)? == self.serial => {
                let (_, to) = self.ordered.take().ok_or_else(bad)?;
                let answer = if *good == "1" { serde_json::from_str(text).map_err(|e| e.to_string()) } else { Err((*text).to_owned()) };
                let _ = to.try_send(answer);
                String::new()
            }
            // The routes or the name server of the interface changed.
            ("REBUILD", _) if self.started => {
                self.stale = true;
                String::new()
            }
            ("SHARED", _) => flag(self.share && self.rt()?.available()),
            ("PATH", [peer]) => self.path(number(peer)?).into(),
            ("EXITPATH", [peer]) => self.exit_path(number(peer)?).into(),
            ("SLOTS", [kind]) => {
                let kind = number(kind)?;
                list(&self.rt()?.paths(kind))
            }
            ("STATE", _) => {
                let users = self.rt().map_or(0, |rt| rt.users());
                format!(
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{users}",
                    self.selected,
                    self.applied,
                    u8::from(self.online),
                    u8::from(self.full),
                    u8::from(self.always),
                    u8::from(self.failed),
                    u8::from(self.ended)
                )
            }
            ("BYTES", _) => {
                let (tx, rx) = self.rt().map_or((0, 0), |rt| rt.provided());
                format!("{}\t{}", self.tx + tx, self.rx + rx)
            }
            ("FIND", [reset, peers]) => {
                let peers: Vec<u16> = peers
                    .split(',')
                    .filter(|p| !p.is_empty())
                    .map(number)
                    .collect::<io::Result<_>>()?;
                let rt = self.rt()?;
                if *reset == "1" {
                    rt.discover(&peers);
                } else {
                    rt.discover_more(&peers);
                }
                String::new()
            }
            ("OFFERED", [peer]) => {
                let peer = number(peer)?;
                flag(self.rt()?.offers().contains(&peer))
            }
            ("CHECK", _) => {
                let (_, _, record) = self.propose(args).ok_or_else(bad)?;
                record.unwrap_or_else(|| "-".into())
            }
            ("RECORD", _) => {
                let record = self.record.take().ok_or_else(bad)?;
                record.unwrap_or_else(|| "-".into())
            }
            ("SELECT", [own, rest @ ..]) => {
                let (peer, chosen, record) = self.propose(rest).ok_or_else(bad)?;
                self.record = None;
                if peer == -1 {
                    let own: Vec<_> = own.split(',').filter(|v| !v.is_empty()).take(64).collect();
                    let slot = self.slot;
                    self.auth.replace(&own, slot, at)?;
                }
                self.selected = peer;
                self.choice = chosen;
                self.serial_choice += 1;
                self.always = record.is_some();
                self.failed = false;
                self.ended = false;
                self.refresh |= peer != 0;
                String::new()
            }
            ("REMEMBER", [on]) if self.selected != 0 && !self.ended => {
                if *on == "1" {
                    choice::encode(&self.scope, &self.device, self.choice.as_ref())
                        .ok_or_else(bad)?
                } else {
                    "-".into()
                }
            }
            ("ALWAYS", [on]) if self.selected != 0 && !self.ended => {
                self.always = *on == "1";
                self.record = None;
                String::new()
            }
            ("RESET", _) => {
                self.record = None;
                self.selected = 0;
                self.choice = None;
                self.serial_choice += 1;
                self.always = false;
                self.failed = false;
                self.ended = false;
                self.auth = Directory::default();
                let (own, at) = self.own.clone();
                if let Ok(rt) = self.rt() {
                    rt.update_authorized(&[], &[]);
                    rt.set_own(&own, at);
                }
                String::new()
            }
            ("SCAN", _) => {
                self.scan = true;
                String::new()
            }
            ("PEERS", [link, rows @ ..]) => return self.peers(link, rows),
            ("GRANTS", [link, rows @ ..]) if number::<i32>(link)? == self.serial => {
                // An empty set also withdraws every guest and shared exit.
                let own = self.slot;
                let since = self.fetched.0;
                self.auth.update(&["BEGIN"], own, since)?;
                let result = if rows.is_empty() {
                    Ok(())
                } else {
                    self.auth.update(rows, own, since)
                };
                if result.is_err() {
                    self.auth.update(&["BEGIN"], own, since)?;
                }
                self.auth.update(&["END"], own, since)?;
                result?;
                String::new()
            }
            // A shared exit is tested under its grant, other shares on a verified direct path.
            ("MAYPING", [peer, exit]) => {
                let peer = number(peer)?;
                let known = if *exit == "1" {
                    self.wanted = at + 20000;
                    self.auth.host(peer, at, wall()).is_some()
                } else {
                    matches!(&self.link, Link::Live(rt) if rt.shared_probe(peer).is_some())
                };
                flag(self.started && known)
            }
            ("PING" | "SHAREPING", [peer, count]) => {
                let peer = number(peer)?;
                if !self.started || !(1..65534).contains(&peer) || peer == self.slot {
                    return Err(bad());
                }
                let mut ping = echo::Ping::new(peer, count, None, at)?;
                let shared = op == "SHAREPING";
                if shared {
                    ping.shared(self.auth.host(peer, at, wall()).cloned());
                }
                self.tests += 1;
                self.test = Some(Test {
                    id: self.tests,
                    ping,
                    shared,
                    recent: [0; 3],
                    running: true,
                    stopped: false,
                });
                self.tests.to_string()
            }
            ("PONG", [id, stop]) => {
                let id = number::<u64>(id)?;
                let test = self
                    .test
                    .as_mut()
                    .filter(|t| t.id == id && !t.stopped)
                    .ok_or_else(bad)?;
                if test.shared && test.running {
                    self.wanted = at + 20000;
                }
                let mut out = String::new();
                for n in test.ping.totals() {
                    let _ = write!(out, "{n}\t");
                }
                for n in test.recent {
                    let _ = write!(out, "{n}\t");
                }
                out += &flag(!test.running);
                if *stop == "1" {
                    test.running = false;
                    test.stopped = true;
                }
                out
            }
            #[cfg(not(unix))]
            ("INJECT", [hex]) => {
                let bytes = (0..hex.len() / 2)
                    .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| bad()))
                    .collect::<io::Result<_>>()?;
                self.tun.as_mut().ok_or_else(bad)?.outgoing.push_back(bytes);
                String::new()
            }
            #[cfg(not(unix))]
            ("EXTRACT", _) => {
                let tun = self.tun.as_mut().ok_or_else(bad)?;
                let packet = tun.incoming.pop_front().unwrap_or_default();
                packet.iter().map(|b| format!("{b:02x}")).collect()
            }
            #[cfg(not(unix))]
            ("BLOCKUDP", _) => {
                self.rt()?.disable_direct();
                String::new()
            }
            _ => return Err(bad()),
        })
    }
    /// `ip,id,online` for each permitted device of this account.
    fn peers(&mut self, link: &str, rows: &[&str]) -> io::Result<String> {
        let (since, serial) = self.fetched;
        if number::<i32>(link)? != self.serial || serial != self.serial_choice {
            return Ok(String::new());
        }
        let mut own = Vec::new();
        let wanted = self.choice.as_ref().map(|c| c.slot);
        let mut found = Vec::new();
        for row in rows {
            let fields: Vec<_> = row.split(',').collect();
            let [ip, id, online] = fields[..] else {
                return Err(bad());
            };
            let peer = slot(ip)?;
            if peer == self.slot {
                continue;
            }
            own.push(ip);
            if wanted == Some(peer) {
                found.push((id, online == "1"));
            }
        }
        if self.selected == -1 {
            own.truncate(64);
            let slot = self.slot;
            self.auth.replace(&own, slot, since)?;
        }
        let one = if found.len() == 1 { found.pop() } else { None };
        if self
            .choice
            .as_mut()
            .is_some_and(|c| !c.verify_own(one, since))
        {
            self.end_exit();
        }
        Ok(String::new())
    }
}

pub struct Engine {
    core: Arc<Mutex<Core>>,
    wake: Wake,
    written: Condvar,
    fetch: Arc<Condvar>,
}
impl Engine {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            core: Arc::new(Mutex::new(Core {
                closed: false,
                offers: None,
                orders: VecDeque::new(),
                ordered: None,
                own: (Vec::new(), 0),
                serial: 0,
                link: Link::None,
                links: None,
                identity: None,
                keys: BTreeMap::new(),
                greeted: false,
                started: false,
                opened: 0,
                slot: 0,
                lan: None,
                v6: None,
                tun: None,
                full: false,
                tun_family: 0,
                stale: false,
                share: false,
                shields: false,
                names: None,
                scope: String::new(),
                device: String::new(),
                selected: 0,
                choice: None,
                serial_choice: 0,
                always: false,
                failed: false,
                ended: false,
                applied: 0,
                online: false,
                auth: Directory::default(),
                refresh: false,
                scan: false,
                fetched: (0, 0),
                wanted: 0,
                granted: None,
                test: None,
                tests: 0,
                next_ping: 0,
                tx: 0,
                rx: 0,
                record: None,
                events: VecDeque::new(),
                report: String::new(),
                next_report: 0,
                next_tick: 0,
            })),
            wake: Wake::new()?,
            written: Condvar::new(),
            fetch: Arc::default(),
        })
    }
    fn lock(&self) -> MutexGuard<'_, Core> {
        self.core.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn notify(&self) {
        self.wake.signal();
        self.written.notify_all();
        self.fetch.notify_all();
    }
    pub fn close(&self) {
        let mut core = self.lock();
        core.closed = true;
        // It holds this engine as well.
        core.offers = None;
        core.full = false;
        core.disconnect();
        drop(core);
        self.notify();
    }
    pub fn call(&self, line: &str) -> Option<String> {
        let mut fields = line.split('\t');
        let op = fields.next()?;
        let args: Vec<_> = fields.collect();
        // These may wait for the server, so the packets must not wait for them.
        if let ("STATION", [folder, shared]) = (op, &args[..]) {
            let offers = Offers::open(folder, shared, &self.core, &self.fetch);
            self.lock().offers.clone_from(&offers);
            return offers.map(|_| String::new());
        }
        let offers = self.lock().offers.clone();
        if let Some(answer) = offers.and_then(|o| o.command(op, &args)) {
            return answer;
        }
        let mut core = self.lock();
        if core.closed {
            return None;
        }
        let result = core.command(op, &args).ok();
        drop(core);
        // Status queries come from the UI many times a second.
        if !matches!(
            op,
            "PATH" | "EXITPATH" | "SLOTS" | "STATE" | "BYTES" | "OFFERED" | "SHARED" | "PONG" | "SAFETY"
        ) {
            self.notify();
        }
        result
    }
    /// Received TLS bytes. Blocks while the engine is far behind.
    pub fn feed(&self, serial: i32, bytes: &[u8]) -> bool {
        let mut core = self.lock();
        loop {
            if core.closed || core.serial != serial {
                return false;
            }
            let Some(wire) = core.wire() else {
                return false;
            };
            if !wire.full() {
                wire.feed(bytes);
                break;
            }
            core = self
                .written
                .wait_timeout(core, Duration::from_millis(20))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        drop(core);
        self.wake.signal();
        true
    }
    /// Blocks until bytes can be written to the TLS stream. Zero is the end.
    pub fn output(&self, serial: i32, out: &mut [u8]) -> usize {
        let mut core = self.lock();
        loop {
            if core.closed || core.serial != serial {
                return 0;
            }
            let Some(wire) = core.wire() else {
                return 0;
            };
            if wire.pending() > 0 {
                let blocked = !wire.can_send_packet();
                let data = wire.take(out.len());
                out[..data.len()].copy_from_slice(&data);
                let resume = blocked && wire.can_send_packet();
                drop(core);
                if resume {
                    self.wake.signal();
                }
                return data.len();
            }
            core = self.written.wait(core).unwrap_or_else(|e| e.into_inner());
        }
    }
    /// Moves packets until the service has something to do.
    pub fn run(&self) -> Option<String> {
        loop {
            let mut core = self.lock();
            if core.closed {
                return None;
            }
            if core.events.is_empty() {
                if matches!(core.link, Link::None) {
                    return None;
                }
                if core.step().is_err() {
                    core.disconnect();
                    drop(core);
                    self.notify();
                    continue;
                }
                if core.wire().is_some_and(|w| w.pending() > 0) {
                    self.written.notify_all();
                }
            }
            if let Some(event) = core.events.pop_front() {
                return Some(event);
            }
            let (fds, ms) = core.idle();
            drop(core);
            if ms > 0 {
                self.wake.wait(fds, ms);
            }
        }
    }
    /// Blocks until a directory is due: `peers grants scan` as three digits.
    /// A fourth one asks for the token of the public links instead. "CALL", a
    /// path and a body ask for any other request, answered with ANSWER.
    pub fn directory(&self, serial: i32) -> Option<String> {
        let mut core = self.lock();
        let mut waited = None;
        loop {
            if core.closed || core.serial != serial || matches!(core.link, Link::None) {
                return None;
            }
            if let Some(order) = core.orders.pop_front() {
                let text = order.0.clone();
                core.ordered = Some(order);
                return Some(text);
            }
            if core.links.as_mut().is_some_and(Agent::due) {
                return Some("0001".into());
            }
            let at = now();
            let since = *waited.get_or_insert(at);
            let due = if core.selected > 0 && !core.valid_choice() {
                since + 5000
            } else {
                since + 15000
            };
            let wanted = core.wanted > at;
            let probe = core.granted.map_or(0, |t| t + 15000);
            if core.started
                && (core.refresh
                    || core.scan
                    || core.selected != 0 && at >= due
                    || wanted && at >= probe)
            {
                break;
            }
            let ms = if wanted {
                probe.saturating_sub(at).clamp(1, 5000)
            } else if core.selected != 0 {
                due.saturating_sub(at).clamp(1, 5000)
            } else {
                60000
            };
            core = self
                .fetch
                .wait_timeout(core, Duration::from_millis(ms))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        let scan = std::mem::take(&mut core.scan);
        core.refresh = false;
        core.fetched = (now(), core.serial_choice);
        let own = matches!(
            core.choice,
            Some(Choice {
                target: Target::Own(_),
                ..
            })
        );
        let peers = core.selected == -1 || own;
        let grants = scan
            || core.selected == -1
            || core.selected > 0 && !own
            || core.wanted > core.fetched.0;
        if grants {
            core.granted = Some(core.fetched.0);
        }
        Some(format!(
            "{}{}{}",
            u8::from(peers),
            u8::from(grants),
            u8::from(scan)
        ))
    }
}
