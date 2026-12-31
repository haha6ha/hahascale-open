//! HDP1 data plane. The caller passes control frames only from the authenticated WSS.
use crate::{
    mesh_peer,
    policy::{Flows, Scope},
    word, DIAGNOSTIC,
};
use aes_gcm::{
    aead::{Aead, Payload},
    Aes128Gcm, KeyInit, Nonce,
};
use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
};
const MAGIC: &[u8; 4] = b"HDP1";
const MAX_PEERS: usize = 64;
// The UI distinguishes first contact from retrying. Data takes the relay
// immediately in either state, and neither state blocks further probes.
const PROBE_WINDOW_MS: u64 = 5000;
const PROBE_INTERVAL_MS: u64 = 1100;
const ROUTE_LIFETIME_MS: u64 = 3600;
// Only the authenticated exit envelope may carry a complete 1280-byte IPv6
// packet plus its 48-byte HX header. mesh_peer keeps the normal TUN limit.
#[cfg(feature = "modern")]
const WIRE_MTU: usize = crate::transport::EXIT_FRAME_MAX;
#[cfg(not(feature = "modern"))]
const WIRE_MTU: usize = crate::MTU;
/// Type 19: sender, WireGuard message.
#[cfg(feature = "modern")]
pub(crate) const SEALED: u8 = 19;
#[cfg(feature = "modern")]
pub(crate) const SEALED_HEAD: usize = 7;
fn header(kind: u8) -> Vec<u8> {
    let mut v = MAGIC.to_vec();
    v.push(kind);
    v
}
pub(crate) fn public(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && a > 0
        && a < 224
        && !(a == 100 && (64..=127).contains(&b))
        && !(a == 198 && (18..=19).contains(&b))
        && !matches!((a, b, c), (192, 0, 0) | (192, 88, 99))
        && ip.octets() != [168, 63, 129, 16]
}
#[derive(Default)]
struct Window {
    top: u64,
    bits: u64,
}
impl Window {
    fn accept(&mut self, n: u64) -> bool {
        if n == 0 || n > i64::MAX as u64 {
            return false;
        }
        if n > self.top {
            let delta = n - self.top;
            self.bits = if delta >= 64 {
                1
            } else {
                self.bits << delta | 1
            };
            self.top = n;
            true
        } else {
            let delta = self.top - n;
            if delta >= 64 || self.bits & (1 << delta) != 0 {
                return false;
            }
            self.bits |= 1 << delta;
            true
        }
    }
}
struct Route {
    addr: SocketAddr,
    until: u64,
    next: u64,
    challenge: Option<[u8; 16]>,
    score: Option<u64>,
    #[cfg(feature = "modern")]
    last_probe: Option<(u64, u64)>, // sent at, round-trip milliseconds
}
impl Route {
    fn invalidate(&mut self) {
        self.until = 0;
        self.challenge = None;
        self.score = None;
        #[cfg(feature = "modern")]
        {
            self.last_probe = None;
        }
    }
}
struct Peer {
    #[cfg(feature = "modern")]
    exit: super::transport::Permission,
    #[cfg(feature = "modern")]
    supply: super::transport::Permission,
    keys: [u8; 32],
    scope: Scope,
    until: u64,
    routes: Vec<Route>,
    preferred: Option<SocketAddr>,
    fallback_at: Option<u64>,
    window: Window,
    flows: Flows,
    bytes: u32,
}
impl Peer {
    // Average consecutive authenticated RTTs, penalize a missed probe and
    // keep the selected route when differences are within scheduling jitter.
    fn best(&self, now: u64) -> Option<&Route> {
        self.routes
            .iter()
            .filter(|r| r.until > now)
            .min_by_key(|r| {
                r.score.unwrap_or(PROBE_INTERVAL_MS)
                    + if Some(r.addr) == self.preferred { 0 } else { 5 }
            })
    }
    fn active(&self, now: u64) -> bool {
        self.until > now && self.routes.iter().any(|r| r.until > now)
    }
    fn fall_back(&mut self, now: u64) {
        for route in &mut self.routes {
            // A local send error invalidates outstanding challenges. Retain
            // the authorized addresses and probe again on the next tick.
            route.invalidate();
            route.next = now;
        }
        self.fallback_at = Some(now);
    }
}
pub struct Direct {
    #[cfg(feature = "modern")]
    lan_only: bool,
    socket: UdpSocket,
    ipv6: Option<UdpSocket>,
    server: Ipv4Addr,
    local: Ipv4Addr,
    slot: u16,
    consent: bool,
    peers: HashMap<u16, Peer>,
    /// This device and the peer, as the peer numbers them. By default as here.
    names: HashMap<u16, (u16, u16)>,
    seq: u64,
    hello_at: u64,
    challenge: Option<(SocketAddrV4, u64)>,
    #[cfg(feature = "modern")]
    proof6: modern_direct::Proof6,
}
fn dispatch(
    v4: &UdpSocket,
    v6: Option<&UdpSocket>,
    packet: &[u8],
    addr: SocketAddr,
) -> io::Result<usize> {
    let sock = match addr {
        SocketAddr::V4(_) => v4,
        SocketAddr::V6(_) => v6.ok_or(io::ErrorKind::AddrNotAvailable)?,
    };
    sock.send_to(packet, addr)
}
fn seal(
    slot: u16,
    target: u16,
    seq: &mut u64,
    key: &[u8],
    kind: u8,
    payload: &[u8],
) -> Option<Vec<u8>> {
    if *seq >= i64::MAX as u64 {
        return None;
    }
    *seq += 1;
    let mut h = header(kind);
    h.extend(slot.to_be_bytes());
    h.extend(target.to_be_bytes());
    h.extend(seq.to_be_bytes());
    let data = Aes128Gcm::new_from_slice(key)
        .ok()?
        .encrypt(
            Nonce::from_slice(&h[5..17]),
            Payload {
                msg: payload,
                aad: &h,
            },
        )
        .ok()?;
    h.extend(data);
    Some(h)
}
impl Direct {
    /// Borrowed for readiness observation. Keep the engine alive while watching it.
    #[cfg(unix)]
    pub fn fd(&self) -> std::os::fd::RawFd {
        std::os::fd::AsRawFd::as_raw_fd(&self.socket)
    }

    pub fn new(slot: u16, server: Ipv4Addr, local: Ipv4Addr, consent: bool) -> io::Result<Self> {
        Self::bind(slot, server, local, consent, Ipv4Addr::UNSPECIFIED)
    }

    pub(crate) fn bind(
        slot: u16,
        server: Ipv4Addr,
        local: Ipv4Addr,
        consent: bool,
        source: Ipv4Addr,
    ) -> io::Result<Self> {
        if !(1..DIAGNOSTIC).contains(&slot) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let socket = UdpSocket::bind((
            if server.is_loopback() {
                Ipv4Addr::LOCALHOST
            } else {
                source
            },
            0,
        ))?;
        socket.set_nonblocking(true)?;
        let local = if local.is_private() && !local.octets().starts_with(&[10, 203]) {
            local
        } else {
            Ipv4Addr::UNSPECIFIED
        };
        Ok(Self {
            #[cfg(feature = "modern")]
            lan_only: false,
            slot,
            server,
            local,
            socket,
            ipv6: None,
            consent,
            peers: HashMap::new(),
            names: HashMap::new(),
            seq: 0,
            hello_at: 0,
            challenge: None,
            #[cfg(feature = "modern")]
            proof6: Default::default(),
        })
    }
    fn deliver(&self, frame: &[u8], addr: SocketAddrV4) -> bool {
        self.socket.send_to(frame, addr).ok() == Some(frame.len())
    }
    pub fn control(&mut self, p: &[u8], now: u64) {
        if p.len() < 5 || !p.starts_with(MAGIC) {
            return;
        }
        match p[4] {
            #[cfg(feature = "modern")]
            15 if p.len() == 39 => self.register_v6(p, now),
            2 if !self.server.is_unspecified() && p.len() == 23 && word(p, 5) >= 1024 => {
                let dst = SocketAddrV4::new(self.server, word(p, 5));
                let mut register = header(3);
                register.extend(&p[7..]);
                if self.deliver(&register, dst) {
                    self.challenge = Some((dst, now + 4000));
                }
            }
            7 if p.len() == 7 => {
                self.peers.remove(&word(p, 5));
            }
            6 if p.len() == 67 => self.grant(p, Scope::Own, now, 12000),
            12 if (73..=370).contains(&p.len()) => {
                let ms = word(p, 68);
                #[cfg(feature = "modern")]
                if matches!(p[67], 4 | 6)
                    && &p[70..] == b"none"
                    && self.consent
                    && (1..=12000).contains(&ms)
                {
                    // Exit-only never opens the ordinary mesh service ACL.
                    return self.grant(
                        p,
                        Scope::Shared {
                            provider: p[67] == 6,
                            ports: Some(Default::default()),
                        },
                        now,
                        ms.into(),
                    );
                }
                if let Some(scope) = Scope::parse(p[67], &p[70..], self.consent) {
                    if (1..=12000).contains(&ms) {
                        return self.grant(p, scope, now, ms.into());
                    }
                }
                self.peers.remove(&word(p, 5));
            }
            _ => {}
        }
    }
    fn grant(&mut self, p: &[u8], scope: Scope, now: u64, lease: u64) {
        let slot = word(p, 5);
        if !(1..DIAGNOSTIC).contains(&slot) || slot == self.slot || p[35..51] == p[51..67] {
            return;
        }
        let keys: [u8; 32] = p[35..67].try_into().unwrap();
        let ipv4 = |i| Ipv4Addr::new(p[i], p[i + 1], p[i + 2], p[i + 3]);
        let mut candidates: Vec<SocketAddr> = Vec::new();
        let lan = ipv4(13);
        if !self.server.is_loopback()
            && !self.server.is_unspecified()
            && lan != self.local
            && lan.is_private()
            && lan.octets()[..2] == self.local.octets()[..2]
            && !matches!(lan.octets()[3], 0 | 255)
            && word(p, 17) >= 1024
        {
            candidates.push(SocketAddrV4::new(lan, word(p, 17)).into());
        }
        #[cfg(feature = "modern")]
        if let Some(remote) = self.peer_v6(&scope, p, now) {
            candidates.push(remote);
        }
        let wan = ipv4(7);
        #[cfg(feature = "modern")]
        let allow_wan = !self.lan_only;
        #[cfg(not(feature = "modern"))]
        let allow_wan = true;
        if allow_wan
            && !self.server.is_unspecified()
            && word(p, 11) >= 1024
            && (if self.server.is_loopback() {
                wan == Ipv4Addr::LOCALHOST
            } else {
                public(wan)
            })
        {
            candidates.push(SocketAddrV4::new(wan, word(p, 11)).into());
        }
        if let Some(old) = self.peers.get(&slot) {
            if (old.keys[..16] == keys[..16] || old.keys[16..] == keys[16..])
                && (old.keys != keys || old.scope != scope)
            {
                self.peers.remove(&slot);
                return;
            }
            if old.keys != keys {
                self.peers.remove(&slot);
            }
        }
        if !self.peers.contains_key(&slot) && self.peers.len() >= MAX_PEERS {
            return;
        }
        let peer = self.peers.entry(slot).or_insert_with(|| Peer {
            #[cfg(feature = "modern")]
            exit: Default::default(),
            #[cfg(feature = "modern")]
            supply: Default::default(),
            scope,
            keys,
            bytes: 0,
            until: 0,
            routes: Vec::new(),
            preferred: None,
            fallback_at: None,
            flows: Flows::default(),
            window: Window::default(),
        });
        #[cfg(feature = "modern")]
        peer.exit
            .grant(p[4] == 12 && matches!(p[67], 4 | 5), peer.until > now);
        #[cfg(feature = "modern")]
        peer.supply
            .grant(p[4] == 12 && matches!(p[67], 5 | 6), peer.until > now);
        if peer.until <= now {
            peer.routes.clear();
            peer.preferred = None;
            peer.fallback_at = None;
            peer.flows = Flows::default();
        }
        peer.until = now + lease;
        let was_direct = peer.active(now);
        peer.routes = candidates
            .into_iter()
            .map(|addr| {
                if let Some(i) = peer.routes.iter().position(|r| r.addr == addr) {
                    peer.routes.swap_remove(i)
                } else {
                    Route {
                        addr,
                        until: 0,
                        next: 0,
                        challenge: None,
                        score: None,
                        #[cfg(feature = "modern")]
                        last_probe: None,
                    }
                }
            })
            .collect();
        if peer.routes.is_empty() {
            peer.fallback_at = None;
        } else if was_direct && !peer.active(now) {
            peer.fallback_at = Some(now);
        }
    }
    pub fn tick(&mut self, now: u64) -> Vec<Vec<u8>> {
        let mut result = Vec::new();
        self.peers.retain(|_, peer| peer.until > now);
        if now >= self.hello_at {
            self.hello_at = now + 5000;
            result.push(header(if self.consent { 11 } else { 10 }));
            let mut hello = header(1);
            hello.extend(
                self.socket
                    .local_addr()
                    .map(|a| a.port())
                    .unwrap_or(0)
                    .to_be_bytes(),
            );
            hello.extend(self.local.octets());
            hello.resize(27, 0);
            if let Some(SocketAddr::V6(me)) = self.ipv6.as_ref().and_then(|s| s.local_addr().ok()) {
                hello[11..].copy_from_slice(&me.ip().octets());
            }
            result.push(hello);
            #[cfg(feature = "modern")]
            if self.consent && self.ipv6.is_some() {
                self.proof6.request(now);
                result.push(header(14));
            }
            for (&slot, p) in &mut self.peers {
                if p.bytes == 0 {
                    continue;
                }
                let mut stats = header(13);
                stats.extend(slot.to_be_bytes());
                stats.extend(p.bytes.to_be_bytes());
                result.push(stats);
                p.bytes = 0;
            }
        }
        for (&slot, p) in &mut self.peers {
            for route in &mut p.routes {
                if now < route.next {
                    continue;
                }
                route.next = now + PROBE_INTERVAL_MS;
                if route.until <= now {
                    route.score = None;
                } else if route.challenge.is_some() {
                    route.score = route.score.map(|old| (3 * old + PROBE_INTERVAL_MS) / 4);
                }
                route.challenge = None;
                p.fallback_at.get_or_insert(now + PROBE_WINDOW_MS);
                let mut nonce = [0; 16];
                if getrandom::getrandom(&mut nonce).is_err() {
                    continue;
                }
                let (own, peer) = self.names.get(&slot).copied().unwrap_or((self.slot, slot));
                if let Some(msg) = seal(own, peer, &mut self.seq, &p.keys[..16], 8, &nonce) {
                    if dispatch(&self.socket, self.ipv6.as_ref(), &msg, route.addr).ok()
                        == Some(msg.len())
                    {
                        route.challenge = Some(nonce);
                    } else {
                        route.invalidate();
                        p.fallback_at = Some(now);
                    }
                }
            }
        }
        result
    }
    /// A false result must fall back to the authenticated relay.
    pub fn send(&mut self, data: &[u8], now: u64) -> bool {
        let Some(slot) = mesh_peer(data, self.slot, true) else {
            return false;
        };
        if self.send_if(slot, data, now, |p| {
            p.flows.permit(&p.scope, data, true, false, now)
        }) {
            return true;
        }
        if let Some(peer) = self.peers.get_mut(&slot).filter(|p| now < p.until) {
            peer.flows.permit(&peer.scope, data, true, true, now);
        }
        false
    }
    // Mesh and exit packets have distinct authorization rules, but share a
    // single path decision. Policy-mandated relay never demotes a healthy path.
    fn send_if(
        &mut self,
        slot: u16,
        data: &[u8],
        now: u64,
        allowed: impl FnOnce(&mut Peer) -> bool,
    ) -> bool {
        let Some(peer) = self.peers.get_mut(&slot).filter(|p| now < p.until) else {
            return false;
        };
        let Some(addr) = peer.best(now).map(|r| r.addr) else {
            return false;
        };
        if !allowed(peer) {
            return false;
        }
        let sent =
            seal(self.slot, slot, &mut self.seq, &peer.keys[..16], 10, data).is_some_and(|frame| {
                dispatch(&self.socket, self.ipv6.as_ref(), &frame, addr).ok() == Some(frame.len())
            });
        if sent {
            peer.bytes = peer
                .bytes
                .saturating_add(data.len() as u32)
                .min(i32::MAX as u32);
        } else {
            peer.fall_back(now);
        }
        sent
    }
    pub fn relay_in(&mut self, packet: &[u8], now: u64) {
        if let Some(peer) = mesh_peer(packet, self.slot, false).and_then(|s| self.peers.get_mut(&s))
        {
            if peer.until > now {
                peer.flows.permit(&peer.scope, packet, false, true, now);
            }
        }
    }
    pub fn active(&self, now: u64) -> Vec<u16> {
        let mut ids: Vec<_> = self
            .peers
            .iter()
            .filter(|(_, p)| p.active(now))
            .map(|(&k, _)| k)
            .collect();
        ids.sort_unstable();
        ids
    }
    /// Observe the existing authenticated reachability check. Only a recipient
    /// with live service access may use this as a shared-device latency sample.
    #[cfg(feature = "modern")]
    pub(crate) fn shared_probe(&self, slot: u16, now: u64) -> Option<(u64, u64)> {
        let peer = self.peers.get(&slot).filter(|p| now < p.until)?;
        let Scope::Shared {
            provider: false,
            ports,
        } = &peer.scope
        else {
            return None;
        };
        if ports.as_ref().is_some_and(|v| v.is_empty()) {
            return None;
        }
        peer.best(now)?.last_probe
    }
    fn receive(&mut self, p: &[u8], from: SocketAddr, now: u64) -> Option<(bool, Vec<u8>)> {
        if p.len() < 5 || !p.starts_with(MAGIC) {
            return None;
        }
        #[cfg(feature = "modern")]
        if p[4] == 17 && p.len() == 21 {
            return self.proof6.confirm(p, from, now);
        }
        if p.len() == 21
            && p[4] == 4
            && self
                .challenge
                .is_some_and(|(addr, until)| SocketAddr::V4(addr) == from && now < until)
        {
            self.challenge = None;
            let mut frame = p.to_vec();
            frame[4] = 5;
            return Some((true, frame));
        }
        // End-to-end protected data. The keys of this path only prove that the
        // peer is reachable. The caller authenticates the content.
        #[cfg(feature = "modern")]
        if p[4] == SEALED && p.len() > SEALED_HEAD {
            let peer = self.peers.get(&word(p, 5)).filter(|p| now < p.until)?;
            peer.routes
                .iter()
                .find(|r| r.addr == from && now < r.until)?;
            return Some((false, p.to_vec()));
        }
        if !(33..=WIRE_MTU + 33).contains(&p.len())
            || !matches!(p[4], 8..=10)
            || word(p, 7) != self.slot
        {
            return None;
        }
        let slot = word(p, 5);
        let peer = self.peers.get_mut(&slot)?;
        if peer.until <= now {
            return None;
        }
        let route = peer.routes.iter_mut().find(|r| r.addr == from)?;
        let payload = Aes128Gcm::new_from_slice(&peer.keys[16..])
            .ok()?
            .decrypt(
                Nonce::from_slice(&p[5..17]),
                Payload {
                    msg: &p[17..],
                    aad: &p[..17],
                },
            )
            .ok()?;
        if !peer
            .window
            .accept(u64::from_be_bytes(p[9..17].try_into().ok()?))
        {
            return None;
        }
        match p[4] {
            8 if payload.len() == 16 => {
                let (own, peer_own) = self.names.get(&slot).copied().unwrap_or((self.slot, slot));
                let msg = seal(
                    own,
                    peer_own,
                    &mut self.seq,
                    &peer.keys[..16],
                    9,
                    &payload,
                )?;
                let _ = dispatch(&self.socket, self.ipv6.as_ref(), &msg, route.addr);
            }
            9 if now < route.next
                && route
                    .challenge
                    .is_some_and(|nonce| nonce.as_slice() == payload) =>
            {
                route.challenge = None;
                let sent = route.next.saturating_sub(PROBE_INTERVAL_MS);
                let rtt = now.saturating_sub(sent);
                route.score = Some(route.score.map_or(rtt, |old| (3 * old + rtt + 2) / 4));
                #[cfg(feature = "modern")]
                {
                    route.last_probe = Some((sent, rtt));
                }
                route.until = now + ROUTE_LIFETIME_MS;
                peer.fallback_at = Some(route.until);
                peer.preferred = peer.best(now).map(|r| r.addr);
            }
            #[cfg(feature = "modern")]
            10 if now < route.until
                && (peer.exit.allows(&payload, slot, self.slot, false, now)
                    || peer.supply.allows(&payload, slot, self.slot, true, now)) =>
            {
                // Still an envelope. The authenticated exit session checks
                // its nonce, transport checksum and live return flow.
                return Some((false, payload));
            }
            10 if now < route.until
                && mesh_peer(&payload, self.slot, false) == Some(slot)
                && peer.flows.permit(&peer.scope, &payload, false, false, now) =>
            {
                return Some((false, payload))
            }
            _ => {}
        }
        None
    }
    pub fn poll(&mut self, now: u64) -> Vec<(bool, Vec<u8>)> {
        let mut bytes = [0; WIRE_MTU + 48];
        let mut result = Vec::new();
        for v6 in [false, true] {
            for _ in 0..64 {
                let Some(sock) = (if v6 {
                    self.ipv6.as_ref()
                } else {
                    Some(&self.socket)
                }) else {
                    break;
                };
                let Ok((n, from)) = sock.recv_from(&mut bytes) else {
                    break;
                };
                if v6 == from.is_ipv6() {
                    if let Some(item) = self.receive(&bytes[..n], from, now) {
                        result.push(item);
                    }
                }
            }
        }
        result
    }
}

#[cfg(feature = "modern")]
#[path = "modern_direct.rs"]
mod modern_direct;

#[cfg(feature = "android")]
#[path = "android_direct.rs"]
mod android_direct;
#[cfg(feature = "android")]
pub use android_direct::{accepts as android_accepts, AndroidLink};

#[cfg(test)]
mod tests {
    use super::*;

    fn client() -> Direct {
        Direct::new(1, Ipv4Addr::LOCALHOST, Ipv4Addr::UNSPECIFIED, true).unwrap()
    }

    fn grant(slot: u8, port: u16) -> Vec<u8> {
        let mut frame = header(6);
        frame.extend([0, slot, 127, 0, 0, 1]);
        frame.extend(port.to_be_bytes());
        frame.resize(35, 0);
        frame.extend([1; 16]);
        frame.extend([2; 16]);
        frame
    }

    fn ack(d: &Direct, slot: u16) -> (Vec<u8>, SocketAddr) {
        let p = &d.peers[&slot];
        let r = &p.routes[0];
        let mut seq = p.window.top;
        let msg = seal(
            slot,
            d.slot,
            &mut seq,
            &p.keys[16..],
            9,
            &r.challenge.unwrap(),
        )
        .unwrap();
        (msg, r.addr)
    }

    #[test]
    fn no_probe_timeout_or_grant_refresh_pins_a_peer_to_relay() {
        let listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut g = grant(2, listener.local_addr().unwrap().port());
        let mut d = client();
        d.control(&grant(2, 0), 0);
        d.tick(6000);
        assert!(d.peers[&2].fallback_at.is_none());
        d.control(&g, 6100);
        d.tick(6200);
        let (expired, addr) = ack(&d, 2);
        d.receive(&expired, addr, 7300);
        assert!(d.active(7300).is_empty());
        d.control(&g, 10500);
        d.tick(10600);
        assert_eq!(d.peers[&2].fallback_at, Some(11200));
        // The initial window elapsed, but a fresh matching reply still
        // confirms the route without requiring a new WSS connection.
        assert!(d.active(11200).is_empty());
        #[cfg(feature = "modern")]
        assert_eq!(d.diagnostics(11200, 10), vec![2]);
        let (late, from) = ack(&d, 2);
        d.receive(&late, from, 11201);
        assert_eq!(d.active(11201), vec![2]);
        #[cfg(feature = "modern")]
        assert!(d.diagnostics(11201, 10).is_empty());
        d.control(b"HDP1\x07\0\x02", 11300);
        let seq = d.seq;
        d.tick(11301);
        assert_eq!(d.seq, seq);
        assert!(d.active(11301).is_empty());
        g[35..51].fill(3);
        g[51..].fill(4);
        d.control(&g, 11400);
        d.tick(11500);
        d.receive(&late, from, 11501);
        assert!(d.active(11501).is_empty());
        let (reply, addr) = ack(&d, 2);
        d.receive(&reply, addr, 11520);
        assert_eq!(d.active(11520), vec![2]);
        let seq = d.seq;
        d.tick(24000);
        assert_eq!(d.seq, seq);
        assert!(d.active(24000).is_empty());
    }

    #[test]
    #[cfg(feature = "modern")]
    fn shared_probe_requires_authenticated_reply_and_live_recipient_service_grant() {
        let listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        for (flags, acl, expected) in [
            (0, "tcp:443", Some((100, 43))),
            (0, "all", Some((100, 43))),
            (2, "tcp:443", None),
            (4, "none", None),
            (5, "all", None),
        ] {
            let mut d = client();
            let mut g = grant(2, port);
            g[4] = 12;
            g.extend([flags, 0x2e, 0xe0]);
            g.extend_from_slice(acl.as_bytes());
            d.control(&g, 50);
            d.tick(100);
            let (reply, addr) = ack(&d, 2);
            let mut invalid = reply.clone();
            invalid[20] ^= 1;
            d.receive(&invalid, addr, 120);
            assert_eq!(d.shared_probe(2, 121), None);
            d.receive(&reply, addr, 143);
            d.receive(&reply, addr, 150);
            assert_eq!(d.shared_probe(2, 151), expected);
            assert_eq!(d.shared_probe(2, 3743), None);
            d.control(b"HDP1\x07\0\x02", 152);
            assert_eq!(d.shared_probe(2, 153), None);
        }
    }

    #[test]
    #[cfg(all(windows, target_arch = "x86_64", feature = "modern"))]
    fn desktop_exit_requires_a_pinned_socket_and_fresh_public_proof() {
        let listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let g = grant(2, listener.local_addr().unwrap().port());
        let mut d = client();
        d.control(&g, 1);
        d.tick(2);
        let (reply, addr) = ack(&d, 2);
        d.receive(&reply, addr, 3);
        assert_eq!(d.active(3), vec![2]);
        d.prepare_windows_exit(|_| true, |_| true);
        assert!(d.active(4).is_empty());
        d.tick(5);
        let (reply, addr) = ack(&d, 2);
        d.receive(&reply, addr, 6);
        assert_eq!(d.active(6), vec![2]);
        // An unverified interface must suppress WAN candidates on renewals,
        // but a later verified selection can attempt direct UDP again.
        d.prepare_windows_exit(|_| false, |_| false);
        d.control(&g, 7);
        assert_eq!(d.diagnostics(8, 9), vec![2]);
        assert!(d.active(8).is_empty());
        d.prepare_windows_exit(|_| true, |_| true);
        d.control(&g, 9);
        d.tick(10);
        let (reply, addr) = ack(&d, 2);
        d.receive(&reply, addr, 11);
        assert_eq!(d.active(11), vec![2]);
    }

    #[test]
    fn data_send_failure_and_route_expiry_only_stop_the_affected_peer() {
        let listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut d = client();
        for slot in [2, 3] {
            d.control(&grant(slot, port), 5);
        }
        d.tick(10);
        for slot in [2, 3] {
            let (reply, addr) = ack(&d, slot);
            d.receive(&reply, addr, 20);
        }
        assert_eq!(d.active(21), vec![2, 3]);
        // A lost IPv6 socket causes dispatch to fail before sending anything.
        d.peers.get_mut(&2).unwrap().routes[0].addr = "[::1]:1234".parse().unwrap();
        let mut packet = [0_u8; 28];
        packet[..4].copy_from_slice(&[0x45, 0, 0, 28]);
        packet[8..10].copy_from_slice(&[64, 17]);
        packet[12..20].copy_from_slice(&[10, 203, 0, 1, 10, 203, 0, 2]);
        packet[25] = 8;
        assert!(!d.send(&packet, 30));
        d.control(&grant(2, port), 31);
        assert_eq!(d.active(31), vec![3]);
        packet[19] = 3;
        assert!(d.send(&packet, 32));
        // The send error immediately falls back. Only a fresh response
        // permits sending direct again.
        d.tick(33);
        let (reply, addr) = ack(&d, 2);
        d.receive(&reply, addr, 40);
        packet[19] = 2;
        assert!(d.send(&packet, 41));
        assert_eq!(d.active(41), vec![2, 3]);
        // No intervening tick. Renewal alone must not revive an expired path.
        d.control(&grant(3, port), 3620);
        d.tick(3621);
        assert_eq!(d.active(3621), vec![2]);
        packet[19] = 3;
        assert!(!d.send(&packet, 3621));
        let (reply, addr) = ack(&d, 3);
        d.receive(&reply, addr, 3630);
        assert_eq!(d.active(3631), vec![2, 3]);
        assert!(d.send(&packet, 3632));
    }
}
