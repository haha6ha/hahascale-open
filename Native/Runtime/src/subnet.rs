//! Reaches subnets behind other devices, and lets them reach those behind this one.
//!
//! The mesh carries only traffic between its own addresses, so each packet for a
//! subnet travels inside a UDP packet between two devices. The Linux client does the
//! same with an adapter of its own (Linux/app/src/route.rs). Here the shared side
//! opens the connections itself, so the system needs no forwarding and no rules.
use crate::{
    names::{Names, RESOLVER},
    provider::{checksum, reset, Gateway},
    shields::Shields,
};
use hahascale_core::mesh_peer;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::{IpAddr, Ipv4Addr},
};

pub const PORT: u16 = 39993;
/// Leaves room for the outer headers in the MTU of the mesh.
const LARGEST: usize = hahascale_core::MTU - 28;
const FRESH_MS: u64 = 90_000;
const ACTIVE_MS: u64 = 64;
/// Connections of a device that asked for nothing this long are closed.
const QUIET_MS: u64 = 330_000;
const GUESTS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Net {
    start: u32,
    bits: u8,
}
impl Net {
    /// A private IPv4 network, written with its first address.
    pub fn parse(value: &str) -> Option<Self> {
        let (ip, bits) = value.split_once('/')?;
        Self::new(ip.parse().ok()?, bits.parse().ok()?)
    }
    pub fn new(ip: Ipv4Addr, bits: u8) -> Option<Self> {
        let net = Self { start: ip.into(), bits };
        ((1..=32).contains(&bits) && net.start & net.mask() == net.start && private(ip, bits)).then_some(net)
    }
    /// One address on the Internet, for an app connector.
    pub fn host(ip: Ipv4Addr) -> Option<Self> {
        public(ip).then_some(Self { start: ip.into(), bits: 32 })
    }
    fn mask(self) -> u32 {
        u32::MAX << (32 - self.bits)
    }
    pub fn has(self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask() == self.start
    }
    pub fn address(self) -> Ipv4Addr {
        self.start.into()
    }
    pub fn bits(self) -> u8 {
        self.bits
    }
}
impl std::fmt::Display for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}/{}", self.address(), self.bits)
    }
}
/// Inside the private ranges, and apart from the mesh.
fn private(ip: Ipv4Addr, bits: u8) -> bool {
    let v = u32::from(ip);
    let inside = |pool: u32, n: u8| bits >= n && v >> (32 - n) == pool >> (32 - n);
    let shorter = u32::from(bits.min(16));
    let mesh = v >> (32 - shorter) == 0x0acb0000 >> (32 - shorter);
    !mesh && (inside(0x0a000000, 8) || inside(0xac100000, 12) || inside(0xc0a80000, 16))
}
/// Reachable on the Internet, so nothing special (RFC 6890).
pub fn public(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_documentation() || a == 0 || a >= 224
        || a == 100 && b & 0xc0 == 64 || a == 192 && b == 0 && c == 0 || a == 192 && b == 88 && c == 99 || a == 198 && b & 0xfe == 18)
}

/// A complete IPv4 packet without fragments: from, to, protocol.
fn ends(p: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr, u8)> {
    if !(28..=hahascale_core::MTU).contains(&p.len()) || p[0] != 0x45 || word(p, 2) as usize != p.len() || word(p, 6) & 0xbfff != 0 {
        return None;
    }
    let whole = match p[9] {
        6 => p.len() >= 40 && p[32] >> 4 >= 5 && 20 + usize::from(p[32] >> 4) * 4 <= p.len(),
        17 => usize::from(word(p, 24)) == p.len() - 20,
        1 => true,
        _ => false,
    };
    let ip = |at: usize| Ipv4Addr::new(p[at], p[at + 1], p[at + 2], p[at + 3]);
    whole.then(|| (ip(12), ip(16), p[9]))
}
fn word(p: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([p[at], p[at + 1]])
}
fn mesh(slot: u16) -> Ipv4Addr {
    Ipv4Addr::from(0x0acb0000 | u32::from(slot))
}
/// Whether an adapter may carry this besides the mesh: this device and a private
/// address, or questions about names. The tunnel checks the rest.
pub fn local_traffic(p: &[u8], slot: u16, outbound: bool) -> bool {
    ends(p).is_some_and(|(from, to, _)| {
        let (me, other) = if outbound { (from, to) } else { (to, from) };
        me == mesh(slot) && (other == RESOLVER || private(other, 32))
    })
}
/// The same for single networks, which may be on the Internet.
pub fn carried(p: &[u8], slot: u16, outbound: bool, mut nets: impl Iterator<Item = Net>) -> bool {
    ends(p).is_some_and(|(from, to, _)| {
        let (me, other) = if outbound { (from, to) } else { (to, from) };
        me == mesh(slot) && nets.any(|n| n.has(other))
    })
}
/// Puts the checksums of a changed IPv4 packet right.
fn seal(p: &mut [u8]) {
    p[10..12].fill(0);
    let sum = checksum(&p[..20], 0);
    p[10..12].copy_from_slice(&sum);
    let at = if p[9] == 6 { 36 } else { 26 };
    p[at..at + 2].fill(0);
    let sum = checksum(&p[12..], u32::from(p[9]) + p.len() as u32 - 20);
    let sum = if p[9] == 17 && sum == [0, 0] { [255, 255] } else { sum };
    p[at..at + 2].copy_from_slice(&sum);
}
fn datagram(from: Ipv4Addr, to: Ipv4Addr, ports: (u16, u16), body: &[u8]) -> Vec<u8> {
    let mut p = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0];
    p.extend(from.octets());
    p.extend(to.octets());
    p.extend(ports.0.to_be_bytes());
    p.extend(ports.1.to_be_bytes());
    p.extend((body.len() as u16 + 8).to_be_bytes());
    p.extend([0, 0]);
    p.extend(body);
    let size = (p.len() as u16).to_be_bytes();
    p[2..4].copy_from_slice(&size);
    seal(&mut p);
    p
}
/// An opening of a connection must not promise segments that do not fit.
fn clamp(p: &mut [u8]) {
    let end = 20 + usize::from(p[32] >> 4) * 4;
    if p[33] & 2 == 0 {
        return;
    }
    let mut at = 40;
    while at + 1 < end && p[at] != 0 {
        if p[at] == 1 {
            at += 1;
            continue;
        }
        if p[at] == 2 && p[at + 1] == 4 && at + 4 <= end {
            if usize::from(word(p, at + 2)) > LARGEST - 40 {
                p[at + 2..at + 4].copy_from_slice(&(LARGEST as u16 - 40).to_be_bytes());
                seal(p);
            }
            return;
        }
        at += usize::from(p[at + 1]).max(2);
    }
}

/// Where questions about other names go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Upstream {
    /// Refused. The system asks us only about our own.
    None,
    /// A server that this device reaches itself.
    Server(IpAddr),
    /// The same through the exit in use.
    Exit(Ipv4Addr),
}
struct Guest {
    io: Gateway,
    until: u64,
}
pub(crate) enum Out {
    /// For the system of this device.
    Here(Vec<u8>),
    /// To send into the mesh, or to the exit.
    There(Vec<u8>),
    /// Not ours.
    Other,
}
pub(crate) struct Subnets {
    /// The own devices. Nobody else reaches a subnet.
    own: BTreeSet<u16>,
    fresh_until: u64,
    provide: Vec<Net>,
    via: Vec<(Net, u16)>,
    guests: BTreeMap<u16, Guest>,
    names: Option<Names>,
    upstream: Upstream,
    dns: Gateway,
    /// Source ports whose questions went to the exit.
    asked: HashMap<(u8, u16), u64>,
    active_until: u64,
}
impl Subnets {
    pub fn new() -> Self {
        Self {
            own: BTreeSet::new(),
            fresh_until: 0,
            provide: Vec::new(),
            via: Vec::new(),
            guests: BTreeMap::new(),
            names: None,
            upstream: Upstream::None,
            dns: Gateway::default(),
            asked: HashMap::new(),
            active_until: 0,
        }
    }
    pub fn members(&mut self, own: &[u16], at: u64) {
        self.own = own.iter().copied().collect();
        self.fresh_until = at + FRESH_MS;
        self.prune(at);
    }
    /// Changing what is shared closes the connections into it.
    pub fn set(&mut self, provide: &[Net], via: &[(Net, u16)]) {
        if self.provide != provide {
            self.guests.clear();
            self.provide = provide.to_vec();
        }
        self.via = via.to_vec();
    }
    pub fn set_names(&mut self, names: Option<Names>, upstream: Upstream) {
        if self.upstream != upstream {
            self.dns = Gateway::default();
            self.asked.clear();
        }
        (self.names, self.upstream) = (names, upstream);
    }
    pub fn carries(&self, p: &[u8], slot: u16, outbound: bool) -> bool {
        carried(p, slot, outbound, self.via.iter().map(|v| v.0))
    }
    pub fn active(&self, at: u64) -> bool {
        at < self.active_until
    }
    pub fn guests(&self) -> usize {
        self.guests.len()
    }
    fn knows(&self, peer: u16, at: u64) -> bool {
        at < self.fresh_until && self.own.contains(&peer)
    }
    fn prune(&mut self, at: u64) {
        let (own, fresh) = (&self.own, at < self.fresh_until);
        self.guests.retain(|peer, g| fresh && own.contains(peer) && at < g.until);
    }
    /// A packet of our system.
    pub fn outgoing(&mut self, p: &[u8], slot: u16, shields: &mut Shields, at: u64) -> Out {
        let Some((from, to, proto)) = ends(p).filter(|v| v.0 == mesh(slot)) else { return Out::Other };
        if to == RESOLVER {
            return self.resolve(p, from, proto, at);
        }
        let known = self.via.iter().filter(|(n, peer)| n.has(to) && self.knows(*peer, at));
        let Some((_, peer)) = known.max_by_key(|(n, _)| n.bits) else { return Out::Other };
        if p.len() > LARGEST {
            return Out::Here(too_big(p, slot));
        }
        shields.sent_to(to.into(), p, at);
        self.active_until = at + ACTIVE_MS;
        let mut inner = p.to_vec();
        if proto == 6 {
            clamp(&mut inner);
        }
        Out::There(datagram(from, mesh(*peer), (PORT, PORT), &inner))
    }
    fn resolve(&mut self, p: &[u8], from: Ipv4Addr, proto: u8, at: u64) -> Out {
        let Some(names) = &self.names else { return Out::Other };
        if proto == 1 {
            return Out::Other;
        }
        if word(p, 22) != 53 {
            return if proto == 6 { reset(p).map_or(Out::Other, Out::Here) } else { Out::Other };
        }
        if proto == 17 {
            if let Some(body) = names.answer(&p[28..]) {
                return Out::Here(datagram(RESOLVER, from, (53, word(p, 20)), &body));
            }
        }
        self.active_until = at + ACTIVE_MS;
        match self.upstream {
            Upstream::None => {
                if proto == 6 {
                    return reset(p).map_or(Out::Other, Out::Here);
                }
                let mut body = p[28..].to_vec();
                if body.len() < 12 {
                    return Out::Other;
                }
                (body[2], body[3]) = (body[2] | 0x80, body[3] & 0xf0 | 5);
                Out::Here(datagram(RESOLVER, from, (53, word(p, 20)), &body))
            }
            Upstream::Server(server) => {
                self.dns.carry(p, Some(server), at);
                Out::Here(Vec::new())
            }
            Upstream::Exit(server) => {
                if self.asked.len() >= 4096 {
                    self.asked.retain(|_, until| at < *until);
                }
                if self.asked.len() < 4096 {
                    self.asked.insert((proto, word(p, 20)), at + 60_000);
                }
                let mut p = p.to_vec();
                p[16..20].copy_from_slice(&server.octets());
                seal(&mut p);
                Out::There(p)
            }
        }
    }
    /// A public answer that belongs to a question for our resolver.
    pub fn answered(&self, p: &mut [u8], at: u64) {
        let (Upstream::Exit(server), Some((from, _, proto @ (6 | 17)))) = (self.upstream, ends(p)) else { return };
        if from == server && word(p, 20) == 53 && self.asked.get(&(proto, word(p, 22))).is_some_and(|until| at < *until) {
            p[12..16].copy_from_slice(&RESOLVER.octets());
            seal(p);
        }
    }
    /// A packet from the mesh. A device may only speak for itself, or for its own subnet to us.
    pub fn incoming(&mut self, p: &[u8], slot: u16, shields: &Shields, at: u64) -> Out {
        let Some(peer) = mesh_peer(p, slot, false).filter(|_| p[0] >> 4 == 4 && p[9] == 17) else { return Out::Other };
        // The Linux client opens these packets itself.
        if (word(p, 20), word(p, 22)) != (PORT, PORT) || self.provide.is_empty() && self.via.is_empty() {
            return Out::Other;
        }
        let inner = &p[28..];
        let Some((from, to, proto)) = ends(inner).filter(|_| self.knows(peer, at)) else { return Out::Here(Vec::new()) };
        self.active_until = at + ACTIVE_MS;
        if from == mesh(peer) && proto != 1 && !shields.up() && self.provide.iter().any(|n| n.has(to)) {
            if self.guests.len() < GUESTS || self.guests.contains_key(&peer) {
                let guest = self.guests.entry(peer).or_insert_with(|| Guest { io: Gateway::new(), until: 0 });
                guest.until = at + QUIET_MS;
                guest.io.carry(inner, None, at);
            }
        } else if to == mesh(slot) && self.via.iter().any(|(n, who)| *who == peer && n.has(from)) && shields.pass_from(from.into(), inner, at) {
            let mut inner = inner.to_vec();
            if proto == 6 {
                clamp(&mut inner);
            }
            return Out::Here(inner);
        }
        Out::Here(Vec::new())
    }
    /// What the shared computers and the DNS server answered: for us, and for others.
    pub fn poll(&mut self, slot: u16, at: u64) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        self.prune(at);
        let mut there = Vec::new();
        for (peer, guest) in &mut self.guests {
            for p in guest.io.poll(at) {
                there.push(datagram(mesh(slot), mesh(*peer), (PORT, PORT), &p));
            }
        }
        let here = self.dns.poll(at);
        if !here.is_empty() || !there.is_empty() {
            self.active_until = at + ACTIVE_MS;
        }
        (here, there)
    }
}
/// Tells the sender which size arrives (RFC 1191).
fn too_big(p: &[u8], slot: u16) -> Vec<u8> {
    let mut out = vec![0x45, 0, 0, 56, 0, 0, 0, 0, 64, 1, 0, 0];
    out.extend(&p[16..20]);
    out.extend(mesh(slot).octets());
    out.extend([3, 4, 0, 0, 0, 0]);
    out.extend((LARGEST as u16).to_be_bytes());
    out.extend(&p[..28]);
    let sum = checksum(&out[20..], 0);
    out[22..24].copy_from_slice(&sum);
    let sum = checksum(&out[..20], 0);
    out[10..12].copy_from_slice(&sum);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::names::tests::ask;
    use std::{io::{Read, Write}, net::{TcpListener, UdpSocket}, thread::sleep, time::Duration};

    fn net(value: &str) -> Net {
        Net::parse(value).unwrap()
    }
    fn syn(from: Ipv4Addr, to: Ipv4Addr, mss: u16) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 44, 0, 0, 0x40, 0, 64, 6, 0, 0];
        p.extend(from.octets());
        p.extend(to.octets());
        p.extend([200, 0, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x60, 2, 255, 255, 0, 0, 0, 0, 2, 4]);
        p.extend(mss.to_be_bytes());
        seal(&mut p);
        p
    }
    fn good(p: &[u8]) -> bool {
        checksum(&p[..20], 0) == [0, 0] && checksum(&p[12..], u32::from(p[9]) + p.len() as u32 - 20) == [0, 0]
    }
    fn there(out: Out) -> Vec<u8> {
        if let Out::There(p) = out { p } else { panic!("not for the mesh") }
    }
    fn here(out: Out) -> Vec<u8> {
        if let Out::Here(p) = out { p } else { panic!("not for us") }
    }
    #[test]
    fn networks() {
        for good in ["192.168.1.0/24", "10.0.0.0/9", "172.16.0.0/12", "192.168.1.7/32", "10.204.0.0/16"] {
            assert_eq!(net(good).to_string(), good);
        }
        for bad in ["192.168.1.1/24", "0.0.0.0/0", "8.8.8.0/24", "10.0.0.0/8", "10.203.4.0/24", "10.202.0.0/15", "192.168.1.0", "fd00::/8", "172.0.0.0/8", "10.0.0.0/33"] {
            assert!(Net::parse(bad).is_none(), "{bad}");
        }
    }
    #[test]
    fn packets_travel_between_own_devices_only() {
        let (me, other, host) = (mesh(3), mesh(4), Ipv4Addr::new(192, 168, 1, 9));
        let mut s = Shields::default();
        let mut a = Subnets::new();
        a.set(&[], &[(net("192.168.0.0/16"), 5), (net("192.168.1.0/24"), 4)]);
        assert!(matches!(a.outgoing(&syn(me, host, 1460), 3, &mut s, 0), Out::Other), "no members yet");
        a.members(&[4, 5], 0);
        let out = there(a.outgoing(&syn(me, host, 1460), 3, &mut s, 0));
        assert_eq!(mesh_peer(&out, 3, true), Some(4));
        assert!(good(&out) && good(&out[28..]));
        assert_eq!(word(&out[28..], 42), 1212, "segments must fit");
        assert_eq!(mesh_peer(&there(a.outgoing(&syn(me, Ipv4Addr::new(192, 168, 2, 9), 900), 3, &mut s, 0)), 3, true), Some(5));
        for p in [syn(me, Ipv4Addr::new(8, 8, 8, 8), 900), syn(host, host, 900), syn(me, other, 900)] {
            assert!(matches!(a.outgoing(&p, 3, &mut s, 0), Out::Other));
        }
        let long = datagram(me, host, (9, 9), &[0; 1240]);
        let icmp = here(a.outgoing(&long, 3, &mut s, 0));
        assert_eq!((&icmp[20..22], word(&icmp, 26), checksum(&icmp[20..], 0)), (&[3, 4][..], 1252, [0, 0]));
        assert!(matches!(a.outgoing(&syn(me, host, 900), 3, &mut s, FRESH_MS), Out::Other), "an old list");

        // The way back.
        let wrap = |inner: &[u8], from: u16| datagram(mesh(from), me, (PORT, PORT), inner);
        let answer = |a: &mut Subnets, s: &Shields, inner: &[u8], from| here(a.incoming(&wrap(inner, from), 3, s, 1));
        let reply = datagram(host, me, (53, 700), b"hi");
        assert_eq!(answer(&mut a, &s, &reply, 4), reply);
        assert!(answer(&mut a, &s, &reply, 6).is_empty(), "a stranger");
        assert!(answer(&mut a, &s, &datagram(Ipv4Addr::new(10, 1, 1, 1), me, (53, 700), b"hi"), 4).is_empty(), "not its subnet");
        assert!(answer(&mut a, &s, &datagram(host, other, (53, 700), b"hi"), 4).is_empty(), "not for us");
        s.set(true);
        assert!(answer(&mut a, &s, &reply, 4).is_empty() && answer(&mut a, &s, &syn(host, me, 900), 4).is_empty());
        a.outgoing(&datagram(me, host, (700, 53), b"q"), 3, &mut s, 1);
        assert_eq!(answer(&mut a, &s, &reply, 4), reply);
        assert!(matches!(a.incoming(&datagram(other, me, (PORT, 80), &reply), 3, &s, 1), Out::Other));
        for n in 0..60 {
            a.incoming(&datagram(other, me, (PORT, PORT), &vec![0x45; n]), 3, &s, 1);
        }
        assert!(local_traffic(&reply, 3, false) && !local_traffic(&reply, 3, true) && !local_traffic(&reply, 4, false));
        assert!(!local_traffic(&datagram(Ipv4Addr::new(8, 8, 8, 8), me, (1, 1), b""), 3, false));
    }
    /// The shared side reaches a real server. It must not be an address of this
    /// computer, so the test names the target and lets it lead to loopback.
    #[test]
    fn a_shared_subnet_carries_tcp_and_udp() {
        let (guest, me) = (mesh(4), mesh(3));
        let mut b = Subnets::new();
        b.members(&[4], 0);
        b.set(&[net("192.168.1.0/24")], &[]);
        let s = Shields::default();
        let wrap = |inner: &[u8]| datagram(guest, me, (PORT, PORT), inner);
        // Addresses that are not shared open nothing.
        here(b.incoming(&wrap(&syn(guest, Ipv4Addr::new(192, 168, 2, 9), 900)), 3, &s, 0));
        here(b.incoming(&wrap(&syn(mesh(5), Ipv4Addr::new(192, 168, 1, 9), 900)), 3, &s, 0));
        assert_eq!(b.guests(), 0);
        let mut raised = Shields::default();
        raised.set(true);
        here(b.incoming(&wrap(&syn(guest, Ipv4Addr::new(192, 168, 1, 9), 900)), 3, &raised, 0));
        assert_eq!(b.guests(), 0);

        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let to = Ipv4Addr::new(192, 168, 1, 9);
        let mut gate = Gateway::default();
        let mut p = syn(guest, to, 900);
        p[22..24].copy_from_slice(&server.local_addr().unwrap().port().to_be_bytes());
        seal(&mut p);
        gate.carry(&p, Some("127.0.0.1".parse().unwrap()), 0);
        let mut q = datagram(guest, to, (700, udp.local_addr().unwrap().port()), b"ping");
        gate.carry(&q, Some("127.0.0.1".parse().unwrap()), 0);
        let mut data = [0; 64];
        let (n, from) = udp.recv_from(&mut data).unwrap();
        udp.send_to(&data[..n], from).unwrap();
        let (mut stream, _) = server.accept().unwrap();
        let mut got = Vec::new();
        for at in 0..200 {
            got.extend(gate.poll(at));
            if got.len() > 1 {
                break;
            }
            sleep(Duration::from_millis(5));
        }
        let echoed = got.iter().find(|p| p[9] == 17).unwrap();
        assert!(good(echoed) && echoed[12..16] == to.octets() && echoed.ends_with(b"ping"));
        let ack = got.iter().find(|p| p[9] == 6).unwrap();
        assert!(ack[33] == 0x12 && good(ack) && ends(ack) == Some((to, guest, 6)));
        // Finish the handshake with data.
        q = p[..40].to_vec();
        q[2..4].copy_from_slice(&45u16.to_be_bytes());
        q[24..28].copy_from_slice(&2u32.to_be_bytes());
        q[28..32].copy_from_slice(&(u32::from_be_bytes(ack[24..28].try_into().unwrap()) + 1).to_be_bytes());
        (q[32], q[33]) = (0x50, 0x18);
        q.extend(b"hello");
        seal(&mut q);
        gate.carry(&q, Some("127.0.0.1".parse().unwrap()), 210);
        for at in 210..220 {
            gate.poll(at);
        }
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        stream.read_exact(&mut data[..5]).unwrap();
        assert_eq!(&data[..5], b"hello");
        stream.write_all(b"bye").unwrap();
    }
    #[test]
    fn names_are_answered_here_and_others_elsewhere() {
        let me = mesh(3);
        let mut s = Shields::default();
        let mut a = Subnets::new();
        let q = |name: &str| datagram(me, RESOLVER, (700, 53), &ask(name, 1));
        assert!(matches!(a.outgoing(&q("nas.haha.internal"), 3, &mut s, 0), Out::Other));
        let names = Names::new(&[("nas".into(), vec![mesh(4).into()])]);
        a.set_names(Some(names.clone()), Upstream::None);
        let r = here(a.outgoing(&q("nas.haha.internal"), 3, &mut s, 0));
        assert!(good(&r) && r.ends_with(&mesh(4).octets()) && (word(&r, 20), word(&r, 22)) == (53, 700));
        assert_eq!(here(a.outgoing(&q("example.com"), 3, &mut s, 0))[31] & 15, 5);
        // DNS over TLS is refused at once.
        assert_eq!(here(a.outgoing(&syn(me, RESOLVER, 900), 3, &mut s, 0))[33] & 4, 4);
        a.set_names(Some(names), Upstream::Exit(Ipv4Addr::new(1, 1, 1, 1)));
        let p = there(a.outgoing(&q("example.com"), 3, &mut s, 0));
        assert!(good(&p) && p[16..20] == [1, 1, 1, 1]);
        let mut back = datagram(Ipv4Addr::new(1, 1, 1, 1), me, (53, 700), b"answer");
        a.answered(&mut back, 1);
        assert!(good(&back) && back[12..16] == RESOLVER.octets());
        let mut own = datagram(Ipv4Addr::new(1, 1, 1, 1), me, (53, 701), b"answer");
        a.answered(&mut own, 1);
        assert_eq!(own[12..16], [1, 1, 1, 1]);
    }
}
