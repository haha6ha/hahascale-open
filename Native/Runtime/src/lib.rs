//! Authenticated Rust client runtime for the desktop and server shells.
#[cfg(feature = "desktop")]
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    io,
};
#[cfg(not(target_os = "android"))]
use std::{sync::OnceLock, time::Instant};

/// Grants must expire while a phone sleeps. Instant stops during suspend.
#[cfg(target_os = "android")]
pub fn now() -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: the kernel only fills this stack-owned timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t) };
    t.tv_sec as u64 * 1000 + t.tv_nsec as u64 / 1_000_000
}
#[cfg(not(target_os = "android"))]
pub fn now() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
/// The peer number of a canonical mesh address.
pub fn slot(value: &str) -> io::Result<u16> {
    let [a, b, c, d] = value
        .parse::<std::net::Ipv4Addr>()
        .map_err(|_| invalid())?
        .octets();
    let peer = u16::from_be_bytes([c, d]);
    if a != 10 || b != 203 || !(1..65534).contains(&peer) {
        return Err(invalid());
    }
    Ok(peer)
}
pub fn hex(value: &str, n: usize) -> bool {
    value.len() == n
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub slot: u16,
    pub id: String,
    pub version: u64,
    pub until: u64,
}
#[cfg(feature = "desktop")]
pub struct Response {
    pub status: u16,
    pub data: Value,
    pub cookie: Option<String>,
}

#[cfg(any(feature = "desktop", windows))]
pub mod dial;
pub mod doors;
mod identity;
pub use identity::Identity;
pub mod echo;
pub mod grants;
#[cfg(feature = "hosted")]
pub mod hosted;
#[cfg(feature = "desktop")]
mod net;
pub mod names;
mod provider;
mod shields;
pub mod subnet;
#[cfg(all(windows, target_arch = "x86_64"))]
mod uplink;
#[cfg(target_os = "linux")]
#[path = "uplink_linux.rs"]
mod uplink;
use hahascale_core::{
    mesh_peer,
    secure::{Id, Key},
    transport::{decode_exit, encode_exit, ExitKind, Transport},
    DIAGNOSTIC,
};
#[cfg(all(feature = "hosted", not(feature = "desktop")))]
use hosted::Channel;
#[cfg(feature = "desktop")]
pub use net::request;
#[cfg(feature = "desktop")]
use net::Channel;
use provider::Gateway;
type Token = [u8; 16];
// The Android picker waits 12 ms for each candidate.
const FIND_GAP: u64 = if cfg!(target_os = "android") { 10 } else { 25 };
struct ExitProbe {
    peer: u16,
    nonce: Token,
    until: u64,
    answered: bool,
}
struct Discovery {
    queue: VecDeque<u16>,
    waiting: BTreeMap<u16, (Token, u64)>,
    offers: BTreeMap<u16, u64>,
    probe: Option<ExitProbe>,
    next: u64,
}
impl Discovery {
    fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            waiting: BTreeMap::new(),
            offers: BTreeMap::new(),
            probe: None,
            next: 0,
        }
    }
    fn tick(&mut self, wire: &mut Channel, mesh: &mut Transport, at: u64) -> io::Result<()> {
        self.waiting.retain(|_, v| v.1 > at);
        self.offers.retain(|_, v| *v > at);
        if at >= self.next {
            if let Some(peer) = self.queue.pop_front() {
                // The relay holds only one outstanding FIND nonce per pair.
                // A refreshed discovery list must not displace an active Ping.
                if self
                    .probe
                    .as_ref()
                    .is_some_and(|p| p.peer == peer && !p.answered && at < p.until)
                {
                    self.queue.push_back(peer);
                    self.next = at + FIND_GAP;
                    return Ok(());
                }
                let mut t = [0; 16];
                getrandom::getrandom(&mut t).map_err(|_| io::ErrorKind::Other)?;
                if let Some(msg) = encode_exit(wire.slot, peer, ExitKind::Find, &t, &[]) {
                    if let Some(msg) = mesh.relay_only(msg, at) {
                        wire.send(msg)?;
                    }
                    self.waiting.insert(peer, (t, at + 30000));
                }
                self.next = at + FIND_GAP;
            }
        }
        Ok(())
    }
    fn start_probe(&mut self, peer: u16, nonce: Token, at: u64) {
        // If an explicit discovery is in flight, let it finish on this newer
        // request. A standalone Ping never creates or renews an exit offer.
        if let Some((token, end)) = self.waiting.get_mut(&peer) {
            if *end > at {
                *token = nonce;
            }
        }
        self.probe = Some(ExitProbe {
            peer,
            nonce,
            until: at + 2000,
            answered: false,
        });
    }
    fn answer(&mut self, peer: u16, t: Token, at: u64) {
        if let Some(probe) = &mut self.probe {
            if probe.peer == peer && probe.nonce == t && probe.until > at {
                probe.answered = true;
            }
        }
        if self
            .waiting
            .get(&peer)
            .is_some_and(|&(token, until)| token == t && until > at)
        {
            self.waiting.remove(&peer);
            self.offers.insert(peer, at + 30000);
        }
    }
}
struct Lease {
    token: Token,
    until: u64,
    io: Gateway,
    direct_up: bool,
    last: Option<(bool, u64)>,
    active_until: u64,
    pending: VecDeque<Vec<u8>>,
}
const ACTIVE_MS: u64 = 64;

// Keep at most one bounded Gateway batch. A frame accepted by tungstenite
// belongs to it even on WouldBlock. Retry only the untouched tail.
fn drain_packets(
    pending: &mut VecDeque<Vec<u8>>,
    mut send: impl FnMut(&[u8]) -> io::Result<bool>,
) -> io::Result<()> {
    while let Some(body) = pending.front() {
        if !send(body)? {
            break;
        }
        pending.pop_front();
    }
    Ok(())
}
#[derive(Default)]
struct Provider {
    enabled: bool,
    fresh_until: u64,
    grants: BTreeMap<u16, Option<Grant>>,
    leases: HashMap<u16, Lease>,
    // Bytes sent to and received from the guests of this exit.
    traffic: (u64, u64),
}
impl Provider {
    fn active(&self, at: u64) -> bool {
        self.leases.iter().any(|(&peer, lease)| {
            at < lease.active_until && at < lease.until && self.permitted(peer, at)
        })
    }
    fn permitted(&self, slot: u16, at: u64) -> bool {
        self.enabled
            && at < self.fresh_until
            && match self.grants.get(&slot) {
                Some(Some(g)) => g.until == 0 || g.until > at,
                Some(None) => true,
                None => false,
            }
    }
    fn prune(&mut self, at: u64) {
        if at >= self.fresh_until || !self.enabled {
            self.leases.clear();
            return;
        }
        self.leases.retain(|s, v| {
            v.until > at
                && match self.grants.get(s) {
                    Some(Some(g)) => g.until == 0 || g.until > at,
                    Some(None) => true,
                    None => false,
                }
        });
    }
    fn update(&mut self, own: &[u16], guests: &[Grant], local: u16, at: u64) {
        let mut next = BTreeMap::new();
        for &slot in own
            .iter()
            .filter(|&&s| s != local && (1..DIAGNOSTIC).contains(&s))
        {
            next.insert(slot, None);
        }
        for g in guests {
            if !(1..DIAGNOSTIC).contains(&g.slot)
                || g.slot == local
                || g.id.len() != 24
                || !g.id.bytes().all(|c| c.is_ascii_hexdigit())
                || g.version == 0
                || next.insert(g.slot, Some(g.clone())).is_some()
            {
                self.leases.clear();
                self.grants.clear();
                return;
            }
        }
        self.prune(at);
        self.leases
            .retain(|s, _| match (self.grants.get(s), next.get(s)) {
                (Some(None), Some(None)) => true,
                (Some(Some(a)), Some(Some(b))) => a.id == b.id && a.version == b.version,
                _ => false,
            });
        self.grants = next;
        self.fresh_until = at + 90000;
        self.prune(at);
    }
    fn hello(&mut self, peer: u16, t: Token, at: u64) -> bool {
        if !self.permitted(peer, at) {
            return false;
        }
        self.prune(at);
        if self.leases.get(&peer).is_some_and(|l| l.token != t) {
            self.leases.remove(&peer);
        }
        if self.leases.len() >= 4 && !self.leases.contains_key(&peer) {
            return false;
        }
        self.leases
            .entry(peer)
            .or_insert_with(|| Lease {
                token: t,
                until: at,
                io: Gateway::new(),
                direct_up: false,
                last: None,
                active_until: 0,
                pending: VecDeque::new(),
            })
            .until = at + 12000;
        true
    }
    fn up(&mut self, peer: u16, t: Token, p: &[u8], direct: bool, at: u64) {
        if !self.permitted(peer, at) {
            return;
        }
        if let Some(lease) = self
            .leases
            .get_mut(&peer)
            .filter(|l| l.until > at && t == l.token)
        {
            // A Windows guest can disable public UDP when applying exit routes.
            // Our last UDP challenge can still look live for several seconds.
            // Follow the guest's authenticated uplink, even during that window.
            lease.direct_up = direct;
            lease.active_until = at + ACTIVE_MS;
            lease.io.deliver(p, peer, at);
            self.traffic.1 += p.len() as u64;
        }
    }
    fn poll(&mut self, wire: &mut Channel, transport: &mut Transport, at: u64) -> io::Result<()> {
        self.prune(at);
        for (&peer, lease) in &mut self.leases {
            // Leave relay-only upstream data in its socket until WSS drains.
            // Verified direct paths can keep forwarding independently.
            if !lease.direct_up && !wire.can_send_packet() {
                continue;
            }
            if lease.pending.is_empty() {
                lease.pending = lease.io.poll(at).into();
            }
            drain_packets(&mut lease.pending, |body| {
                if let Some(reply) =
                    encode_exit(wire.slot, peer, ExitKind::Down, &lease.token, body)
                {
                    let (direct, relay) = transport.send_down_sealed(&reply, lease.direct_up, at);
                    if let Some(frame) = relay {
                        if !wire.send_packet(frame)? {
                            return Ok(false);
                        }
                    }
                    lease.last = Some((direct, at + 15000));
                    self.traffic.0 += body.len() as u64;
                    lease.active_until = at + ACTIVE_MS;
                }
                Ok(true)
            })?;
        }
        Ok(())
    }
}

pub struct Runtime {
    wire: Channel,
    mesh: Transport,
    discovery: Discovery,
    service: Provider,
    next_tick: u64,
    selected: Option<u16>,
    controlled: Option<u64>,
    shields: shields::Shields,
    subnets: subnet::Subnets,
    doors: doors::Doors,
    /// Answers for our own system that wait for the next poll.
    ready: Vec<Vec<u8>>,
}
// Only advertise IPv6 on the interface carrying the authenticated control
// connection. A missing or unusable second address must never block the relay.
#[cfg(any(feature = "desktop", windows))]
fn try_ipv6(mesh: &mut Transport, local: std::net::IpAddr) {
    use std::net::IpAddr;
    if local.is_unspecified()
        || local.is_loopback()
        || matches!(local, IpAddr::V4(ip) if ip.octets().starts_with(&[10, 203]))
    {
        return;
    }
    let Ok(nics) = if_addrs::get_if_addrs() else {
        return;
    };
    let Some(nic) = nics.iter().find(|n| n.ip() == local) else {
        return;
    };
    let name = nic.name.to_lowercase();
    if [
        "tun", "tap", "utun", "wg", "veth", "docker", "virbr", "hlink", "zt", "ppp", "vmnet",
        "pdp_ip", "rmnet", "wwan",
    ]
    .iter()
    .any(|p| name.starts_with(p))
        || [
            "vmware",
            "hyper-v",
            "virtualbox",
            "wintun",
            "hahascale",
            "vethernet",
            "vpn",
        ]
        .iter()
        .any(|p| name.contains(p))
    {
        return;
    }
    if let IpAddr::V6(ip) = local {
        let _ = mesh.enable_v6_only(ip);
        return;
    }
    for item in nics
        .iter()
        .filter(|n| n.name == nic.name && n.index == nic.index)
    {
        if let IpAddr::V6(ip) = item.ip() {
            if mesh.enable_v6(ip).is_ok() {
                break;
            }
        }
    }
}
impl Runtime {
    #[cfg(unix)]
    pub fn descriptors(&self) -> (i32, i32, i32) {
        (self.wire.fd(), self.mesh.fd(), self.mesh.fd6())
    }
    #[cfg(feature = "desktop")]
    pub fn connect(
        origin: &str,
        token: &str,
        id: &str,
        ip: &str,
        identity: Identity,
    ) -> io::Result<Self> {
        Self::new(Channel::open(origin, None, token, id, ip)?, identity)
    }
    #[cfg(all(feature = "desktop", debug_assertions))]
    pub fn loopback(
        addr: std::net::SocketAddr,
        token: &str,
        id: &str,
        ip: &str,
        identity: Identity,
    ) -> io::Result<Self> {
        let wire = Channel::open("https://tunnel.example.test", Some(addr), token, id, ip)?;
        Self::new(wire, identity)
    }
    /// Nothing leaves before the first poll. The host can still protect both
    /// UDP sockets, or build the session again with fewer of them.
    #[cfg(all(feature = "hosted", not(feature = "desktop")))]
    pub fn hosted(
        wire: Channel,
        lan: std::net::Ipv4Addr,
        v6: Option<std::net::Ipv6Addr>,
        identity: Identity,
    ) -> io::Result<Self> {
        let mut mesh = Transport::new(wire.slot, wire.remote, lan, false, None)?;
        if let Some(ip) = v6 {
            // A missing or unusable second address must never block the relay.
            let _ = if mesh.available() {
                mesh.enable_v6(ip)
            } else {
                mesh.enable_v6_only(ip)
            };
        }
        Ok(Self::with(wire, mesh, identity))
    }
    #[cfg(all(feature = "hosted", not(feature = "desktop")))]
    pub fn into_wire(self) -> Channel {
        self.wire
    }
    #[cfg(all(feature = "hosted", not(feature = "desktop")))]
    pub fn wire(&mut self) -> &mut Channel {
        &mut self.wire
    }
    /// A greeted connection whose `local`, `local6` and `remote` are set.
    #[cfg(all(feature = "hosted", not(feature = "desktop"), windows))]
    pub fn attached(wire: Channel, identity: Identity) -> io::Result<Self> {
        Self::new(wire, identity)
    }
    #[cfg(any(feature = "desktop", windows))]
    fn new(wire: Channel, identity: Identity) -> io::Result<Self> {
        let mut mesh = Transport::new(wire.slot, wire.remote, wire.local, false, None)?;
        if let Some(ip) = wire.local6 {
            try_ipv6(&mut mesh, ip.into());
        } else if mesh.available() {
            try_ipv6(&mut mesh, wire.local.into());
        }
        Ok(Self::with(wire, mesh, identity))
    }
    fn with(wire: Channel, mut mesh: Transport, identity: Identity) -> Self {
        mesh.protect(identity.secret, identity.known);
        Self {
            wire,
            mesh,
            discovery: Discovery::new(),
            service: Provider::default(),
            next_tick: 0,
            selected: None,
            controlled: None,
            shields: Default::default(),
            subnets: subnet::Subnets::new(),
            doors: Default::default(),
            ready: Vec::new(),
        }
    }
    /// The next first key of a device. The host stores it with its own secret.
    pub fn learned(&mut self) -> Option<(Id, Key)> {
        self.mesh.secure()?.learned()
    }
    /// The devices with a key, and whether it changed. Nothing is exchanged with
    /// a changed one until the person trusts it.
    pub fn protected(&mut self) -> std::collections::BTreeMap<u16, (bool, String)> {
        let Some(s) = self.mesh.secure() else {
            return Default::default();
        };
        let refused = s.refused().into_iter().map(|p| (p, true));
        let peers: Vec<_> = refused.chain(s.ready().into_iter().map(|p| (p, false))).collect();
        peers
            .into_iter()
            .filter_map(|(p, changed)| Some((p, (changed, s.code(p)?))))
            .collect()
    }
    /// Only after the person accepted the new key.
    pub fn trust(&mut self, peer: u16) {
        if let Some(s) = self.mesh.secure() {
            s.trust(peer);
        }
    }
    /// Only these devices with these keys from now on, or all of them.
    pub fn lock(&mut self, signed: Option<HashMap<Id, Key>>) {
        if let Some(s) = self.mesh.secure() {
            s.lock(signed);
        }
    }
    /// Devices that wait for a signature.
    pub fn unsigned(&mut self) -> Vec<u16> {
        self.mesh.secure().map_or(Vec::new(), |s| s.unsigned())
    }
    /// When the controller last answered a UDP registration or sent a grant.
    pub fn controlled(&self) -> Option<u64> {
        self.controlled
    }
    pub fn update_authorized(&mut self, own: &[u16], guests: &[Grant]) {
        self.service.update(own, guests, self.wire.slot, now());
        self.set_own(own, now());
    }
    /// Who may use shared subnets and ports, as of a time. A client whose exit list has only guests calls it after each update.
    pub fn set_own(&mut self, own: &[u16], at: u64) {
        self.subnets.members(own, at);
        self.doors.members(own, at);
    }
    /// Refuse connections that other devices open.
    pub fn set_shields(&mut self, up: bool) {
        self.shields.set(up);
    }
    /// Subnets behind this device, and those behind own devices with their number.
    pub fn set_subnets(&mut self, provide: &[subnet::Net], via: &[(subnet::Net, u16)]) {
        self.subnets.set(provide, via);
    }
    /// Whether this packet of our system, or for it, belongs to a network behind an own device.
    pub fn carries(&self, p: &[u8], outbound: bool) -> bool {
        self.subnets.carries(p, self.wire.slot, outbound)
    }
    /// Answer questions about names at `names::RESOLVER`. The others go to `upstream`.
    pub fn set_names(&mut self, names: Option<names::Names>, upstream: subnet::Upstream) {
        self.subnets.set_names(names, upstream);
    }
    /// Answer these TCP ports here, for the own devices only.
    pub fn set_doors(&mut self, ports: &[u16], serve: doors::Serve) {
        self.doors.set(ports, serve);
    }
    pub fn provide_exit(&mut self, value: bool) {
        self.service.enabled = value && self.selected.is_none();
        self.service.prune(now());
    }
    pub fn users(&self) -> usize {
        self.service.leases.len()
    }
    /// Whether something here answers for other computers.
    pub fn serving(&self) -> bool {
        self.users() > 0 || self.subnets.guests() > 0 || self.doors.guests() > 0
    }
    pub fn provided(&self) -> (u64, u64) {
        self.service.traffic
    }
    pub fn provider_active(&self) -> bool {
        let at = now();
        self.service.active(at) || self.subnets.active(at) || self.doors.active(at)
    }
    pub fn available(&self) -> bool {
        self.mesh.available()
    }
    pub fn set_direct_share(&mut self, value: bool) -> bool {
        self.next_tick = 0;
        self.mesh.set_direct_share(value)
    }
    pub fn disable_direct(&mut self) {
        self.mesh.disable_direct()
    }
    pub fn restrict_public_ipv4(&mut self) {
        self.mesh.restrict_public_ipv4()
    }
    pub fn prepare_desktop_exit(&mut self) {
        #[cfg(any(all(windows, target_arch = "x86_64"), target_os = "linux"))]
        {
            let local = self.wire.local;
            self.mesh
                .prepare_windows_exit(|udp| uplink::pin(udp, local), |udp| uplink::pin(udp, local));
        }
        #[cfg(not(any(all(windows, target_arch = "x86_64"), target_os = "linux")))]
        self.restrict_public_ipv4();
    }
    pub fn exit_status(&self) -> Option<[u8; 3]> {
        self.mesh.exit_status(now())
    }
    /// Keep both public routes on the adapter even in single-family mode.
    /// 0 selects dual stack. 4 or 6 drop the other family's Internet traffic.
    pub fn set_exit_family(&mut self, family: u8) -> io::Result<()> {
        self.mesh.set_exit_family(family)?;
        self.next_tick = 0;
        Ok(())
    }
    pub fn select_exit(&mut self, target: Option<u16>) -> io::Result<()> {
        if target.is_some() && self.service.enabled {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.mesh.select_exit(target)?;
        self.selected = target;
        self.next_tick = 0;
        Ok(())
    }
    pub fn discover(&mut self, targets: &[u16]) {
        self.discovery = Discovery {
            probe: self.discovery.probe.take(),
            ..Discovery::new()
        };
        self.discover_more(targets);
    }
    pub fn searching(&self) -> bool {
        !self.discovery.queue.is_empty()
    }
    /// Add candidates without losing offers that already arrived.
    pub fn discover_more(&mut self, targets: &[u16]) {
        for &peer in targets.iter().take(1024) {
            if peer != self.wire.slot
                && (1..DIAGNOSTIC).contains(&peer)
                && !self.discovery.queue.contains(&peer)
                && !self.discovery.waiting.contains_key(&peer)
                && !self.discovery.offers.contains_key(&peer)
            {
                self.discovery.queue.push_back(peer);
            }
        }
    }
    /// FIND uses a separate nonce and never negotiates a HELLO/READY lease.
    pub fn probe_exit(&mut self, peer: u16) -> io::Result<()> {
        let mut nonce = [0; 16];
        getrandom::getrandom(&mut nonce).map_err(|_| io::ErrorKind::Other)?;
        let frame = encode_exit(self.wire.slot, peer, ExitKind::Find, &nonce, &[])
            .ok_or(io::ErrorKind::InvalidInput)?;
        if let Some(frame) = self.mesh.relay_only(frame, now()) {
            self.wire.send(frame)?;
        }
        self.discovery.start_probe(peer, nonce, now());
        Ok(())
    }
    pub fn exit_probe_answered(&self, peer: u16) -> bool {
        self.discovery
            .probe
            .as_ref()
            .is_some_and(|p| p.peer == peer && p.answered && now() < p.until)
    }
    pub fn shared_probe(&self, peer: u16) -> Option<(u64, u64)> {
        self.mesh.shared_probe(peer, now())
    }
    pub fn offers(&self) -> Vec<u16> {
        let time = now();
        self.discovery
            .offers
            .iter()
            .filter_map(|(&p, &end)| (time < end).then_some(p))
            .collect()
    }
    pub fn paths(&self, kind: u8) -> Vec<u16> {
        let time = now();
        match kind {
            4 => self.mesh.active_exits(time),
            5 | 6 => {
                let active = self.mesh.active_exits(time);
                let mut routes: Vec<_> = self
                    .service
                    .leases
                    .iter()
                    .filter_map(|(&s, l)| {
                        (time < l.until
                            && (kind != 6 || active.contains(&s))
                            && l.last
                                .is_some_and(|(direct, end)| end > time && (kind == 6) == direct))
                        .then_some(s)
                    })
                    .collect();
                routes.sort_unstable();
                routes
            }
            _ => self.mesh.routes(time, kind),
        }
    }
    pub fn submit_tun(&mut self, p: &[u8]) -> io::Result<bool> {
        let at = now();
        match self.subnets.outgoing(p, self.wire.slot, &mut self.shields, at) {
            subnet::Out::Other => self.submit(p, at),
            subnet::Out::There(p) => self.submit(&p, at),
            subnet::Out::Here(p) => {
                self.ready.extend(Some(p).filter(|p| !p.is_empty()));
                Ok(false)
            }
        }
    }
    fn submit(&mut self, p: &[u8], at: u64) -> io::Result<bool> {
        self.shields.sent(p, self.wire.slot, at);
        if let Some((true, data)) = self.mesh.outgoing(p, at) {
            self.wire.send_packet(data)?;
            return Ok(false);
        }
        if let Some(peer) = mesh_peer(p, self.wire.slot, true) {
            return Ok(self.mesh.sent_direct(peer));
        }
        Ok(self.exit_status().is_some_and(|s| s[2] == 2)
            && self.mesh.allows_exit_family(p)
            && hahascale_core::transport::valid_inner(p, self.wire.slot, true))
    }
    fn relay(&mut self, p: &[u8], at: u64, out: &mut Vec<Vec<u8>>) -> io::Result<()> {
        if let Some((peer, kind, t)) = decode_exit(p, self.wire.slot) {
            match kind {
                ExitKind::Offer => {
                    self.discovery.answer(peer, t, at);
                    return Ok(());
                }
                ExitKind::Find | ExitKind::Hello => {
                    if !self.service.permitted(peer, at) {
                        return Ok(());
                    }
                    let answer = if kind == ExitKind::Hello {
                        if !self.service.hello(peer, t, at) {
                            return Ok(());
                        }
                        self.mesh.observe_exit(p, false, at);
                        ExitKind::Ready
                    } else {
                        ExitKind::Offer
                    };
                    if let Some(msg) = encode_exit(self.wire.slot, peer, answer, &t, &[]) {
                        self.mesh.observe_exit(&msg, true, at);
                        if let Some(msg) = self.mesh.relay_only(msg, at) {
                            self.wire.send(msg)?;
                        }
                    }
                    return Ok(());
                }
                ExitKind::Up => {
                    self.service.up(peer, t, &p[48..], false, at);
                    return Ok(());
                }
                _ => (),
            }
        }
        if let Some((false, packet)) = self.mesh.incoming(p, at) {
            out.push(packet);
        }
        Ok(())
    }
    pub fn poll(&mut self) -> io::Result<Vec<Vec<u8>>> {
        let at = now();
        let mut out = Vec::new();
        for frame in self.wire.read(at)? {
            if frame.starts_with(b"HDP1") && matches!(frame.get(4), Some(2 | 6 | 12)) {
                self.controlled = Some(at);
            }
            let mut replies = Vec::new();
            let packet = self.mesh.unseal(frame, at, &mut replies);
            for reply in replies {
                self.wire.send(reply)?;
            }
            if let Some(packet) = packet {
                self.relay(&packet, at, &mut out)?;
            }
        }
        if at >= self.next_tick {
            for (_, data) in self.mesh.tick(at) {
                self.wire.send(data)?;
            }
            self.next_tick = at + 100;
        }
        self.discovery.tick(&mut self.wire, &mut self.mesh, at)?;
        for (control, data) in self.mesh.poll_with_provider(at) {
            if control {
                self.wire.send(data)?;
            } else if let Some((peer, ExitKind::Up, t)) = decode_exit(&data, self.wire.slot) {
                self.service.up(peer, t, &data[48..], true, at);
            } else {
                out.push(data);
            }
        }
        self.service.poll(&mut self.wire, &mut self.mesh, at)?;
        let slot = self.wire.slot;
        out.retain(|p| self.shields.pass(p, slot, at));
        out.retain(|p| !self.doors.incoming(p, slot, at));
        for p in &mut out {
            match self.subnets.incoming(p, slot, &self.shields, at) {
                subnet::Out::Here(inner) => *p = inner,
                _ => self.subnets.answered(p, at),
            }
        }
        out.retain(|p| !p.is_empty());
        out.append(&mut self.ready);
        // Otherwise the data waits in the sockets of the shared computers.
        if self.wire.can_send_packet() {
            let (here, there) = self.subnets.poll(slot, at);
            out.extend(here);
            for p in there.into_iter().chain(self.doors.poll(at)) {
                self.submit(&p, at)?;
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blocked_batch_retries_only_the_unaccepted_tail() {
        let mut pending = VecDeque::from([vec![1], vec![2], vec![3]]);
        let mut accepted = Vec::new();
        drain_packets(&mut pending, |packet| {
            if !accepted.is_empty() {
                return Ok(false);
            }
            accepted.push(packet[0]);
            Ok(true)
        })
        .unwrap();
        assert_eq!(pending.len(), 2);
        drain_packets(&mut pending, |packet| {
            accepted.push(packet[0]);
            Ok(true)
        })
        .unwrap();
        assert_eq!(accepted, [1, 2, 3]);
        assert!(pending.is_empty());
    }
    #[test]
    fn active_polling_and_pending_packets_are_scoped_to_live_leases() {
        let mut service = Provider {
            enabled: true,
            ..Provider::default()
        };
        service.update(&[4], &[], 3, 0);
        let token = [7; 16];
        assert!(service.hello(4, token, 1));
        assert!(!service.active(1));
        service.up(4, [8; 16], &[], false, 2);
        assert!(!service.active(2));
        service.up(4, token, &[], false, 3);
        assert!(service.active(3));
        assert!(!service.active(3 + ACTIVE_MS));
        service
            .leases
            .get_mut(&4)
            .unwrap()
            .pending
            .push_back(vec![1]);
        assert!(service.hello(4, [9; 16], 100));
        assert!(service.leases[&4].pending.is_empty());
        service.up(4, [9; 16], &[], true, 101);
        assert!(service.active(101));
        service.update(&[], &[], 3, 102);
        assert!(!service.active(102));
        assert!(service.leases.is_empty());
    }
    #[test]
    fn exit_requires_explicit_consent_fresh_directory_and_live_version() {
        let mut v = Provider::default();
        let mut g = Grant {
            slot: 4,
            id: "a".repeat(24),
            version: 1,
            until: 30000,
        };
        v.update(&[1, 2], std::slice::from_ref(&g), 1, 0);
        assert!(!v.hello(2, [1; 16], 100));
        v.enabled = true;
        assert!(!v.hello(1, [1; 16], 100));
        assert!(v.hello(2, [1; 16], 100));
        assert!(v.hello(4, [2; 16], 100));
        g.version = 2;
        v.update(&[1, 2], std::slice::from_ref(&g), 1, 300);
        assert!(!v.leases.contains_key(&4));
        assert!(v.leases.contains_key(&2));
        v.prune(12100);
        assert!(v.leases.is_empty());
        assert!(!v.hello(4, [2; 16], 30000));
        assert!(!v.hello(2, [1; 16], 90400));
    }
    #[test]
    fn exit_return_path_follows_authenticated_uplink_not_stale_local_udp() {
        let mut service = Provider {
            enabled: true,
            ..Provider::default()
        };
        service.update(&[4], &[], 3, 0);
        let token = [7; 16];
        assert!(service.hello(4, token, 1));
        assert!(!service.leases[&4].direct_up);
        // Delivery receives the body after ExitWire validation. An empty body
        // keeps this route-selection test independent of OS network sockets.
        service.up(4, token, &[], true, 2);
        assert!(service.leases[&4].direct_up);
        service.up(4, token, &[], false, 3);
        assert!(!service.leases[&4].direct_up);
        service.up(4, [8; 16], &[], true, 4);
        assert!(!service.leases[&4].direct_up);
        assert!(service.hello(4, token, 5));
        assert!(!service.leases[&4].direct_up);
        service.up(4, token, &[], true, 6);
        assert!(service.leases[&4].direct_up);
        assert!(service.hello(4, [9; 16], 7));
        assert!(!service.leases[&4].direct_up);
    }
    #[test]
    fn exit_ping_is_nonce_bound_and_cannot_add_or_extend_offers() {
        let mut d = Discovery::new();
        d.start_probe(7, [1; 16], 0);
        d.answer(8, [1; 16], 20);
        d.answer(7, [2; 16], 30);
        assert!(!d.probe.as_ref().unwrap().answered);
        d.answer(7, [1; 16], 40);
        assert!(d.probe.as_ref().unwrap().answered && d.offers.is_empty());
        d.waiting.insert(7, ([3; 16], 10000));
        d.start_probe(7, [4; 16], 50);
        d.answer(7, [3; 16], 60);
        assert!(!d.probe.as_ref().unwrap().answered && d.offers.is_empty());
        d.answer(7, [4; 16], 70);
        assert!(d.probe.as_ref().unwrap().answered);
        assert_eq!(d.offers.get(&7), Some(&30070));
        d.start_probe(7, [5; 16], 80);
        d.answer(7, [5; 16], 90);
        assert_eq!(d.offers.get(&7), Some(&30070));
        d.start_probe(7, [6; 16], 100);
        d.answer(7, [6; 16], 2100);
        assert!(!d.probe.as_ref().unwrap().answered);
    }
    #[test]
    fn discovery_offer_must_match_peer_nonce_and_window() {
        let mut d = Discovery::new();
        d.waiting.insert(7, ([9; 16], 500));
        d.answer(7, [0; 16], 5);
        d.answer(8, [9; 16], 6);
        assert!(d.offers.is_empty());
        d.answer(7, [9; 16], 12);
        d.answer(7, [9; 16], 13);
        assert_eq!(d.offers.get(&7), Some(&30012));
        assert!(d.waiting.is_empty());
    }
}
