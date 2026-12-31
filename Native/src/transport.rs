//! Session-owned dual-stack mesh and optional selected exit. Only the authenticated
//! WSS connection may negotiate a lease. Never forward a raw public frame to WSS.
use crate::{
    direct::{public, Direct, SEALED, SEALED_HEAD},
    mesh_peer,
    secure::{relayed, Id, Key, Sealed, Secure}, word, DIAGNOSTIC, EXIT_PORT, MTU,
};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

#[path = "endpoint.rs"]
mod endpoint;
pub use endpoint::{decode_exit, encode_exit, valid_inner, ExitKind};

const HELLO: u8 = 3;
const READY: u8 = 4;
const UP: u8 = 5;
const DOWN: u8 = 6;
pub(crate) const HEADER: usize = 48;
/// IPv6 requires a 1280-byte link MTU in addition to the HX envelope.
pub const EXIT_FRAME_MAX: usize = MTU + HEADER;
type Token = [u8; 16];
type Flow = (u8, IpAddr, u16, u16);
pub type Frame = (bool, Vec<u8>); // true -> control connection, false -> virtual adapter

fn checksum(b: &[u8], mut sum: u32) -> u16 {
    let mut words = b.chunks_exact(2);
    for pair in &mut words {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u32
    }
    if let [odd] = words.remainder() {
        sum += (*odd as u32) << 8
    }
    while sum > 65535 {
        sum = (sum & 65535) + (sum >> 16)
    }
    !(sum as u16)
}
fn put(p: &mut [u8], index: usize, n: u16) {
    p[index..index + 2].copy_from_slice(&n.to_be_bytes())
}
fn address(p: &[u8], i: usize) -> Ipv4Addr {
    Ipv4Addr::new(p[i], p[i + 1], p[i + 2], p[i + 3])
}
pub(crate) fn wrap(from: u16, to: u16, kind: u8, token: &Token, payload: &[u8]) -> Vec<u8> {
    let len = (HEADER + payload.len()) as u16;
    let mut frame = vec![0; len as usize];
    frame[0] = 0x45;
    put(&mut frame, 2, len);
    frame[6] = 0x40;
    frame[8] = 64;
    frame[9] = 17;
    put(&mut frame, 12, 0x0acb);
    put(&mut frame, 14, from);
    put(&mut frame, 16, 0x0acb);
    put(&mut frame, 18, to);
    let ip = checksum(&frame[..20], 0);
    put(&mut frame, 10, ip);
    put(&mut frame, 20, EXIT_PORT);
    put(&mut frame, 22, EXIT_PORT);
    put(&mut frame, 24, len - 20);
    frame[28..32].copy_from_slice(&[b'H', b'X', 1, kind]);
    frame[32..48].copy_from_slice(token);
    frame[48..].copy_from_slice(payload);
    let udp = checksum(&frame[12..], 17 + len as u32 - 20);
    put(&mut frame, 26, if udp == 0 { 65535 } else { udp });
    frame
}
fn envelope(p: &[u8], from: u16, to: u16, token: &Token) -> Option<u8> {
    if !(HEADER..=EXIT_FRAME_MAX).contains(&p.len())
        || p[0] != 0x45
        || p[9] != 17
        || p[8] == 0
        || word(p, 2) as usize != p.len()
        || word(p, 6) & 0xbfff != 0
        || word(p, 12) != 0x0acb
        || word(p, 14) != from
        || word(p, 16) != 0x0acb
        || word(p, 18) != to
        || word(p, 20) != EXIT_PORT
        || word(p, 22) != EXIT_PORT
        || word(p, 24) as usize != p.len() - 20
        || word(p, 26) == 0
        || p[28..31] != [b'H', b'X', 1]
        || &p[32..48] != token
        || checksum(&p[..20], 0) != 0
        || checksum(&p[12..], 17 + p.len() as u32 - 20) != 0
    {
        return None;
    }
    match (p[31], p.len() == HEADER) {
        (1 | 2 | HELLO | READY, true) | (UP | DOWN, false) => Some(p[31]),
        _ => None,
    }
}
// Match the server. Reject transition ranges (including embedded
// IPv4), local/ULA destinations, special assignments and documentation.
fn public6(ip: Ipv6Addr) -> bool {
    let [a, b, _, _, e, f, _, _] = ip.segments();
    a >> 13 == 1
        && !(a == 0x2001 && (b < 0x0200 || b == 0xdb8))
        && !matches!(a, 0x2002 | 0x3ffe)
        && !(a == 0x3fff && b < 0x1000)
        && !(matches!(e, 0 | 0x0200) && f == 0x5efe)
}
fn flow6(p: &[u8], slot: u16, outbound: bool) -> Option<Flow> {
    if !(48..=MTU).contains(&p.len())
        || p[7] == 0
        || word(p, 4) as usize != p.len() - 40
        || word(p, 40) == 0
        || word(p, 42) == 0
    {
        return None;
    }
    let (own, remote, local_port, remote_port) = if outbound {
        (8, 24, 40, 42)
    } else {
        (24, 8, 42, 40)
    };
    let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&p[remote..remote + 16]).ok()?);
    if p[own..own + 16] != crate::mesh_ipv6(slot).octets() || !public6(ip) {
        return None;
    }
    match p[6] {
        6 if p.len() >= 60 && p[52] >> 4 >= 5 && 40 + 4 * (p[52] >> 4) as usize <= p.len() => (),
        17 if word(p, 44) as usize == p.len() - 40 && word(p, 46) != 0 => (),
        _ => return None, // no extension / fragment headers
    }
    if checksum(&p[8..], p[6] as u32 + p.len() as u32 - 40) != 0 {
        return None;
    }
    Some((p[6], ip.into(), word(p, local_port), word(p, remote_port)))
}
fn flow(p: &[u8], slot: u16, outbound: bool) -> Option<Flow> {
    if p.first()? >> 4 == 6 {
        return flow6(p, slot, outbound);
    }
    let (own, remote, local_port, remote_port) = if outbound {
        (12, 16, 20, 22)
    } else {
        (16, 12, 22, 20)
    };
    if !(28..=MTU).contains(&p.len())
        || p[0] != 0x45
        || word(p, 2) as usize != p.len()
        || word(p, 6) & 0xbfff != 0
        || p[8] == 0
        || word(p, own) != 0x0acb
        || word(p, own + 2) != slot
        || word(p, 20) == 0
        || word(p, 22) == 0
        || checksum(&p[..20], 0) != 0
    {
        return None;
    }
    let ip = address(p, remote);
    if !public(ip) {
        return None;
    }
    match p[9] {
        6 if p.len() >= 40 && p[32] >> 4 >= 5 && 20 + 4 * (p[32] >> 4) as usize <= p.len() => (),
        17 if word(p, 24) as usize == p.len() - 20 => (),
        _ => return None,
    }
    if !(p[9] == 17 && word(p, 26) == 0)
        && checksum(&p[12..], p[9] as u32 + p.len() as u32 - 20) != 0
    {
        return None;
    }
    Some((p[9], ip.into(), word(p, local_port), word(p, remote_port)))
}

#[derive(Default)]
pub(crate) struct Permission {
    enabled: bool,
    awaiting: Option<Token>,
    lease: Option<(Token, u64)>,
}
impl Permission {
    pub(crate) fn grant(&mut self, enabled: bool, renewal: bool) {
        if !enabled || !renewal || !self.enabled {
            *self = Self {
                enabled,
                ..Default::default()
            }
        }
    }
    pub(crate) fn hello(&mut self, t: Token) {
        if self.enabled {
            if self.lease.is_some_and(|(old, _)| old != t) {
                self.lease = None
            }
            self.awaiting = Some(t)
        }
    }
    pub(crate) fn confirm(&mut self, t: Token, now: u64) {
        if self.enabled && self.awaiting.take() == Some(t) {
            self.lease = Some((t, now + 12000))
        }
    }
    pub(crate) fn ready(&self, now: u64) -> bool {
        self.enabled && self.lease.is_some_and(|(_, end)| now < end)
    }
    pub(crate) fn allows(&self, p: &[u8], from: u16, to: u16, up: bool, now: u64) -> bool {
        self.enabled
            && self.lease.is_some_and(|(t, end)| {
                now < end
                    && envelope(p, from, to, &t) == Some(if up { UP } else { DOWN })
                    && flow(&p[HEADER..], if up { from } else { to }, up).is_some()
            })
    }
}

pub(crate) fn negotiation(p: &[u8], from: u16, to: u16) -> Option<(Token, bool)> {
    if p.len() != HEADER {
        return None;
    }
    let t: Token = p[32..48].try_into().ok()?;
    match envelope(p, from, to, &t)? {
        HELLO => Some((t, true)),
        READY => Some((t, false)),
        _ => None,
    }
}

struct Exit {
    slot: u16,
    token: Token,
    next: u64,
    pending: Option<u64>,
    valid: u64,
    started: Option<u64>,
    // Reserve independent capacities so short-lived TCP connections cannot
    // starve UDP, in particular DNS. Per-protocol expiry order is LRU order.
    flows: [HashMap<Flow, u64>; 2],
}
impl Exit {
    fn new(slot: u16) -> io::Result<Self> {
        let mut token = [0; 16];
        getrandom::getrandom(&mut token).map_err(|_| io::ErrorKind::Other)?;
        Ok(Self {
            slot,
            token,
            next: 0,
            pending: None,
            valid: 0,
            started: None,
            flows: Default::default(),
        })
    }
    fn request(&mut self, local: u16, p: &[u8], now: u64) -> Option<Vec<u8>> {
        if now >= self.valid {
            return None;
        }
        let key = flow(p, local, true)?;
        let flows = &mut self.flows[usize::from(key.0 == 17)];
        if flows.len() >= 512 && !flows.contains_key(&key) {
            flows.retain(|_, end| *end > now);
            if flows.len() >= 512 {
                let oldest = *flows.iter().min_by_key(|(_, end)| **end)?.0;
                flows.remove(&oldest);
            }
        }
        flows.insert(key, now + if key.0 == 6 { 300000 } else { 35000 });
        Some(wrap(local, self.slot, UP, &self.token, p))
    }
    fn receive(&mut self, local: u16, p: &[u8], now: u64) -> Option<Vec<u8>> {
        if now >= self.valid {
            return None;
        }
        let key = flow(p, local, false)?;
        let end = self.flows[usize::from(key.0 == 17)].get_mut(&key)?;
        if *end <= now {
            return None;
        }
        *end = now + if key.0 == 6 { 300000 } else { 35000 };
        Some(p.to_vec())
    }
}

pub struct Transport {
    slot: u16,
    // The runtime always sets this. Without it frames keep their old form.
    secure: Option<Secure>,
    direct: Option<Direct>,
    exit: Option<Exit>,
    exit_family: u8,
    relay: HashMap<u16, u64>,
    sent: HashMap<u16, u64>,
}
impl Transport {
    pub fn new(
        slot: u16,
        server: Option<Ipv4Addr>,
        local: Ipv4Addr,
        shared: bool,
        selected: Option<u16>,
    ) -> io::Result<Self> {
        if !(1..DIAGNOSTIC).contains(&slot)
            || selected.is_some_and(|s| s == slot || !(1..DIAGNOSTIC).contains(&s))
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let source = if selected.is_some() {
            local
        } else {
            Ipv4Addr::UNSPECIFIED
        };
        let direct = server
            .filter(|v| !v.is_unspecified())
            .and_then(|s| Direct::bind(slot, s, local, shared, source).ok());
        Ok(Self {
            slot,
            secure: None,
            direct,
            exit: selected.map(Exit::new).transpose()?,
            exit_family: 0,
            relay: HashMap::new(),
            sent: HashMap::new(),
        })
    }
    #[cfg(unix)]
    pub fn fd(&self) -> i32 {
        self.direct.as_ref().map_or(-1, Direct::fd)
    }
    pub fn enable_v6(&mut self, ip: std::net::Ipv6Addr) -> std::io::Result<()> {
        self.direct
            .as_mut()
            .ok_or(std::io::ErrorKind::NotConnected)?
            .enable_v6(ip)
    }
    /// For an authenticated IPv6 control connection there is no trusted
    /// IPv4 registration endpoint. Keep IPv4 disabled, including LAN probes.
    pub fn enable_v6_only(&mut self, ip: Ipv6Addr) -> io::Result<()> {
        if self.direct.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let mut direct = Direct::new(
            self.slot,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED,
            false,
        )?;
        direct.enable_v6(ip)?;
        self.direct = Some(direct);
        Ok(())
    }
    #[cfg(unix)]
    pub fn fd6(&self) -> i32 {
        self.direct.as_ref().map_or(-1, Direct::fd6)
    }
    pub fn routes(&self, now: u64, kind: u8) -> Vec<u16> {
        match kind {
            0 => self
                .direct
                .as_ref()
                .map_or_else(Vec::new, |d| d.service_paths(now)),
            1 => self
                .direct
                .as_ref()
                .map_or_else(Vec::new, |d| d.lan_paths(now)),
            7..=10 => self
                .direct
                .as_ref()
                .map_or_else(Vec::new, |d| d.diagnostics(now, kind)),
            2 | 3 => {
                let items = if kind == 2 { &self.relay } else { &self.sent };
                let mut slots: Vec<_> = items
                    .iter()
                    .filter_map(|(&s, &when)| {
                        (now.saturating_sub(when) < 15000
                            && (kind == 2
                                || self.direct.as_ref().is_some_and(|d| d.active_peer(s, now))))
                        .then_some(s)
                    })
                    .collect();
                slots.sort_unstable();
                slots
            }
            _ => vec![],
        }
    }
    pub fn exit_status(&self, now: u64) -> Option<[u8; 3]> {
        let e = self.exit.as_ref()?;
        let state = if e.valid > now {
            if self
                .direct
                .as_ref()
                .is_some_and(|d| d.requester_active(e.slot, now))
            {
                2
            } else {
                1
            }
        } else if e.started.is_some_and(|v| now.saturating_sub(v) >= 6000) {
            3
        } else {
            0
        };
        let [a, b] = e.slot.to_be_bytes();
        Some([a, b, state])
    }
    pub fn shared_probe(&self, slot: u16, now: u64) -> Option<(u64, u64)> {
        self.direct.as_ref()?.shared_probe(slot, now)
    }
    pub fn tick(&mut self, now: u64) -> Vec<Frame> {
        self.sent.retain(|_, v| now.saturating_sub(*v) < 15000);
        self.relay.retain(|_, v| now.saturating_sub(*v) < 15000);
        let mut frames: Vec<_> = self
            .direct
            .as_mut()
            .map(|d| d.tick(now))
            .unwrap_or_default()
            .into_iter()
            .map(|v| (true, v))
            .collect();
        if let Some(e) = &mut self.exit {
            if e.valid <= now {
                e.flows.iter_mut().for_each(HashMap::clear)
            }
            if now >= e.next {
                e.started.get_or_insert(now);
                e.next = now + if e.valid > now { 4000 } else { 2000 };
                e.pending = Some(now + 6000);
                if let Some(g) = self.direct.as_mut().and_then(|d| d.permission(e.slot, now)) {
                    g.hello(e.token)
                }
                let hello = wrap(self.slot, e.slot, HELLO, &e.token, &[]);
                frames.extend(self.relay_only(hello, now).map(|v| (true, v)))
            }
        }
        for message in self.secure.as_mut().map_or_else(Vec::new, |s| s.tick(now)) {
            frames.extend(self.carry(message, now).map(|v| (true, v)))
        }
        frames
    }
    fn record(&mut self, peer: u16, direct: bool, now: u64) {
        if peer == DIAGNOSTIC {
            return;
        }
        let (map, other) = if direct {
            (&mut self.sent, &mut self.relay)
        } else {
            (&mut self.relay, &mut self.sent)
        };
        other.remove(&peer);
        if map.len() < 64 || map.contains_key(&peer) {
            map.insert(peer, now);
        }
    }
    pub fn outgoing(&mut self, data: &[u8], now: u64) -> Option<Frame> {
        if self.secure.is_some() {
            return self.outgoing_sealed(data, now).map(|v| (true, v));
        }
        if let Some(slot) = mesh_peer(data, self.slot, true) {
            let sent = self.direct.as_mut().is_some_and(|d| d.send(data, now));
            self.record(slot, sent, now);
            if !sent {
                return Some((true, data.to_vec()));
            }
        } else if self.allows_exit_family(data) {
            let e = self.exit.as_mut()?;
            let bytes = e.request(self.slot, data, now)?;
            if !self
                .direct
                .as_mut()
                .is_some_and(|d| d.send_exit(e.slot, &bytes, now))
            {
                return Some((true, bytes));
            }
        }
        None
    }
    pub fn incoming(&mut self, frame: &[u8], now: u64) -> Option<Frame> {
        if frame.starts_with(b"HDP1") {
            if frame.len() == 7 && frame[4] == 7 {
                let peer = word(frame, 5);
                self.sent.remove(&peer);
                self.relay.remove(&peer);
                if let Some(e) = self.exit.as_mut().filter(|e| e.slot == peer) {
                    // Policy changes also invalidate the server's relay flow.
                    // Require a new WSS handshake before forwarding any data.
                    e.valid = 0;
                    e.pending = None;
                    e.next = now;
                    e.started = None;
                    e.flows.iter_mut().for_each(HashMap::clear);
                    if getrandom::getrandom(&mut e.token).is_err() {
                        e.next = u64::MAX;
                        e.started = Some(now);
                    }
                }
            }
            if let Some(d) = &mut self.direct {
                d.control(frame, now)
            }
            return None;
        }
        if mesh_peer(frame, self.slot, false).is_some() {
            if let Some(d) = &mut self.direct {
                d.relay_in(frame, now)
            }
            return Some((false, frame.to_vec()));
        }
        self.exit_in(frame, true, now)
    }
    fn exit_in(&mut self, frame: &[u8], relayed: bool, now: u64) -> Option<Frame> {
        let e = self.exit.as_mut()?;
        match envelope(frame, e.slot, self.slot, &e.token)? {
            READY if relayed && e.pending.take().is_some_and(|until| now < until) => {
                if now >= e.valid {
                    e.flows.iter_mut().for_each(HashMap::clear)
                }
                e.valid = now + 12000;
                if let Some(g) = self.direct.as_mut().and_then(|d| d.permission(e.slot, now)) {
                    g.confirm(e.token, now)
                }
                None
            }
            DOWN => e
                .receive(self.slot, &frame[HEADER..], now)
                .map(|p| (false, p)),
            _ => None,
        }
    }
    pub fn poll(&mut self, now: u64) -> Vec<Frame> {
        self.drain(now, false)
    }
    fn drain(&mut self, now: u64, serve: bool) -> Vec<Frame> {
        let Some(d) = &mut self.direct else {
            return vec![];
        };
        let mut out = vec![];
        for (control, mut data) in d.poll(now) {
            if !control && self.secure.is_some() {
                // Nothing else on this path is authentic.
                if data[..5] != [b'H', b'D', b'P', b'1', SEALED] {
                    continue;
                }
                let mut replies = vec![];
                let packet = self.open(word(&data, 5), &data[SEALED_HEAD..], now, &mut replies);
                out.extend(replies.into_iter().map(|v| (true, v)));
                match packet {
                    Some(packet) => data = packet,
                    None => continue,
                }
            }
            if control
                || mesh_peer(&data, self.slot, false).is_some()
                || (serve && data.get(31) == Some(&UP))
            {
                out.push((control, data))
            } else if let Some(packet) = self.exit_in(&data, false, now) {
                out.push(packet)
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const LOCAL: [u8; 4] = [10, 203, 0, 1];
    const REMOTE: [u8; 4] = [8, 8, 8, 8];

    fn packet(tcp: bool, from: [u8; 4], to: [u8; 4], src: u16, dst: u16) -> Vec<u8> {
        let len = if tcp { 41 } else { 29 };
        let mut p = vec![0; len];
        p[0] = 0x45;
        put(&mut p, 2, len as u16);
        p[8] = 56;
        p[9] = if tcp { 6 } else { 17 };
        p[12..16].copy_from_slice(&from);
        p[16..20].copy_from_slice(&to);
        let ip = checksum(&p[..20], 0);
        put(&mut p, 10, ip);
        put(&mut p, 20, src);
        put(&mut p, 22, dst);
        if tcp {
            p[32] = 0x50;
            p[33] = 2
        } else {
            put(&mut p, 24, 9)
        }
        p[len - 1] = 1;
        let check = checksum(&p[12..], p[9] as u32 + len as u32 - 20);
        put(&mut p, if tcp { 36 } else { 26 }, check);
        p
    }
    fn udp6(remote: &str, up: bool) -> Vec<u8> {
        let mut p = vec![0u8; MTU];
        p[0] = 0x60;
        put(&mut p, 4, (MTU - 40) as u16);
        p[6] = 17;
        p[7] = 64;
        let (local, internet) = if up { (8, 24) } else { (24, 8) };
        p[local..local + 16].copy_from_slice(&crate::mesh_ipv6(1).octets());
        p[internet..internet + 16].copy_from_slice(&remote.parse::<Ipv6Addr>().unwrap().octets());
        put(&mut p, 40, if up { 31000 } else { 9000 });
        put(&mut p, 42, if up { 9000 } else { 31000 });
        put(&mut p, 44, (MTU - 40) as u16);
        let sum = checksum(&p[8..], 17 + MTU as u32 - 40);
        put(&mut p, 46, if sum == 0 { 65535 } else { sum });
        p
    }
    #[test]
    fn exit_ipv6_requires_native_global_addresses_and_strict_checksums() {
        for ip in [
            "::",
            "::1",
            "fe80::1",
            "ff02::1",
            "fd00::1",
            "::ffff:8.8.8.8",
            "64:ff9b::1",
            "2001::1",
            "2001:1ff::1",
            "2001:db8::1",
            "2002:0808:0808::1",
            "3ffe::1",
            "3fff:fff::1",
            "2606:4700::5efe:0808:0808",
            "2606:4700::200:5efe:0808:0808",
        ] {
            for up in [true, false] {
                assert!(!valid_inner(&udp6(ip, up), 1, up), "{ip}");
            }
        }
        for ip in [
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
            "2400:3200::1",
        ] {
            let p = udp6(ip, true);
            assert!(valid_inner(&p, 1, true));
            assert!(!valid_inner(&p, 1, false));
            assert!(!valid_inner(&p, 2, true));
            for len in 0..MTU {
                assert!(!valid_inner(&p[..len], 1, true));
            }
            for (i, v) in [(6, 44), (7, 0), (44, 0), (8, 0), (MTU - 1, 1)] {
                let mut bad = p.clone();
                bad[i] = v;
                assert!(!valid_inner(&bad, 1, true));
            }
            let mut bad = p;
            put(&mut bad, 46, 0);
            assert!(!valid_inner(&bad, 1, true));
        }
    }
    #[test]
    fn exit_family_switch_resets_old_leases_and_cannot_leak_across_families() {
        let mut e = engine();
        let up = udp6("2606:4700:4700::1111", true);
        let down = udp6("2606:4700:4700::1111", false);
        let v4 = packet(false, LOCAL, REMOTE, 31000, 9000);
        assert!(e.set_exit_family(9).is_err());
        let token = hello(&mut e, 0);
        e.incoming(&wrap(2, 1, READY, &token, &[]), 1);
        let response = wrap(2, 1, DOWN, &token, &down);
        assert!(e.incoming(&response, 2).is_none());
        assert!(e.outgoing(&v4, 3).is_some());
        // Same ports, different family. No matching IPv6 request yet.
        assert!(e.incoming(&response, 4).is_none());
        assert_eq!(
            e.outgoing(&up, 5),
            Some((true, wrap(1, 2, UP, &token, &up)))
        );
        assert_eq!(e.incoming(&response, 6), Some((false, down)));
        e.set_exit_family(4).unwrap();
        let t = hello(&mut e, 7);
        assert_ne!(t, token);
        e.incoming(&wrap(2, 1, READY, &t, &[]), 8);
        assert!(e.incoming(&response, 9).is_none());
        assert!(e.outgoing(&up, 10).is_none());
        assert!(e.outgoing(&v4, 11).is_some());
        e.set_exit_family(6).unwrap();
        let t = hello(&mut e, 12);
        e.incoming(&wrap(2, 1, READY, &t, &[]), 13);
        assert!(e.outgoing(&v4, 14).is_none());
        assert!(e.outgoing(&up, 15).is_some());
        assert!(e.outgoing(&up, 12013).is_none());
    }
    fn engine() -> Transport {
        Transport::new(1, None, Ipv4Addr::UNSPECIFIED, false, Some(2)).unwrap()
    }
    fn hello(engine: &mut Transport, now: u64) -> Token {
        let mut frames = engine.tick(now);
        assert_eq!(frames.len(), 1);
        let (control, bytes) = frames.pop().unwrap();
        assert!(control);
        assert_eq!(bytes[31], HELLO);
        bytes[32..48].try_into().unwrap()
    }
    #[test]
    fn exit_requires_matching_fresh_relay_handshake_and_new_session_after_policy_change() {
        for slot in [0, 1, 65534, 65535] {
            assert!(Transport::new(1, None, Ipv4Addr::UNSPECIFIED, false, Some(slot)).is_err());
        }
        let mut e = engine();
        let p = packet(false, LOCAL, REMOTE, 4000, 9000);
        let token = hello(&mut e, 10);
        let ack = wrap(2, 1, READY, &token, &[]);
        e.exit_in(&ack, false, 100);
        e.incoming(&wrap(3, 1, READY, &token, &[]), 110);
        e.incoming(&wrap(2, 1, READY, &[1; 16], &[]), 120);
        assert!(e.outgoing(&p, 121).is_none());
        assert_eq!(e.exit_status(6010), Some([0, 2, 3]));
        e.incoming(&ack, 6010);
        assert!(e.outgoing(&p, 6011).is_none());
        assert_eq!(hello(&mut e, 6020), token);
        e.incoming(&ack, 6030);
        assert_eq!(e.exit_status(6031), Some([0, 2, 1]));
        e.incoming(b"HDP1\x07\0\x02", 6040);
        assert!(e.outgoing(&p, 6041).is_none());
        let next = hello(&mut e, 6050);
        assert_ne!(next, token);
        e.incoming(&ack, 6060);
        assert!(e.outgoing(&p, 6061).is_none());
        e.incoming(&wrap(2, 1, READY, &next, &[]), 6070);
        assert!(e.outgoing(&p, 6071).is_some());
        assert!(e.outgoing(&p, 18070).is_none());
    }
    #[test]
    fn only_valid_replies_to_live_tcp_and_udp_flows_leave_the_tunnel() {
        for tcp in [false, true] {
            let mut e = engine();
            let token = hello(&mut e, 0);
            e.incoming(&wrap(2, 1, READY, &token, &[]), 10);
            let send = packet(tcp, LOCAL, REMOTE, 31000, 8000);
            let recv = packet(tcp, REMOTE, LOCAL, 8000, 31000);
            let wrapped = wrap(2, 1, DOWN, &token, &recv);
            assert!(e.incoming(&wrapped, 11).is_none());
            assert!(e.incoming(&recv, 12).is_none());
            let (control, out) = e.outgoing(&send, 13).unwrap();
            assert!(control);
            assert_eq!(out, wrap(1, 2, UP, &token, &send));
            let wrong = packet(tcp, REMOTE, LOCAL, 7999, 31000);
            assert!(e.incoming(&wrap(2, 1, DOWN, &token, &wrong), 14).is_none());
            let mut bad = recv.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert!(e.incoming(&wrap(2, 1, DOWN, &token, &bad), 15).is_none());
            assert_eq!(e.incoming(&wrapped, 16), Some((false, recv)));
            assert!(e.incoming(&wrapped, 12010).is_none());
        }
    }
    #[test]
    fn public_packets_never_fall_through_to_unwrapped_mesh() {
        let mut disabled = Transport::new(1, None, Ipv4Addr::UNSPECIFIED, false, None).unwrap();
        assert!(disabled
            .outgoing(&packet(false, LOCAL, REMOTE, 4000, 53), 0)
            .is_none());
        let mut e = engine();
        let token = hello(&mut e, 0);
        e.incoming(&wrap(2, 1, READY, &token, &[]), 10);
        for ip in [
            [127, 0, 0, 1],
            [192, 168, 1, 1],
            [10, 1, 1, 1],
            [169, 254, 169, 254],
            [224, 1, 1, 1],
            [100, 64, 1, 1],
        ] {
            assert!(e
                .outgoing(&packet(false, LOCAL, ip, 4000, 53), 11)
                .is_none());
        }
        assert!(e
            .outgoing(&packet(false, [10, 203, 0, 2], REMOTE, 4000, 53), 12)
            .is_none());
        let raw = packet(false, LOCAL, [10, 203, 0, 3], 4000, 40124);
        assert_eq!(e.outgoing(&raw, 13), Some((true, raw)));
        assert_eq!(e.routes(14, 2), vec![3]);
        assert!(e.routes(15013, 2).is_empty());
        assert!(e.outgoing(&wrap(1, 2, UP, &token, &[1]), 20).is_none());
    }
    #[test]
    fn tcp_churn_does_not_block_new_requests_or_expire_dns() {
        let mut e = engine();
        let token = hello(&mut e, 0);
        e.incoming(&wrap(2, 1, READY, &token, &[]), 1);
        e.outgoing(&packet(false, LOCAL, REMOTE, 5000, 53), 2)
            .unwrap();
        for port in 3000..3600 {
            e.outgoing(&packet(true, LOCAL, REMOTE, port, 443), port as u64)
                .unwrap();
        }
        for (tcp, port, dst, expected) in [
            (false, 5000, 53, true),
            (true, 3000, 443, false),
            (true, 3599, 443, true),
        ] {
            let reply = packet(tcp, REMOTE, LOCAL, dst, port);
            assert_eq!(
                e.incoming(&wrap(2, 1, DOWN, &token, &reply), 4000)
                    .is_some(),
                expected
            );
        }
    }
    #[test]
    fn direct_permission_needs_consent_and_cannot_outlive_a_lease() {
        let mut p = Permission::default();
        p.hello([1; 16]);
        p.confirm([1; 16], 1);
        assert!(!p.ready(2));
        p.grant(true, false);
        p.confirm([1; 16], 3);
        assert!(!p.ready(4));
        p.hello([1; 16]);
        p.confirm([1; 16], 5);
        p.grant(true, true);
        assert!(p.ready(6));
        assert!(!p.ready(12005));
        p.grant(false, true);
        assert!(!p.ready(7));
    }

    #[test]
    fn shared_exit_starts_relay_promotes_falls_back_and_recovers_in_both_directions() {
        use std::time::{Duration, Instant};
        let local = Ipv4Addr::LOCALHOST;
        let mut guest = Transport::new(1, Some(local), local, true, None).unwrap();
        let mut host = Transport::new(2, Some(local), local, true, None).unwrap();
        let port = |t: &mut Transport| {
            let frames = t.tick(0);
            word(&frames.iter().find(|(_, p)| p[4] == 1).unwrap().1, 5)
        };
        let grant = |slot, port: u16, flags, a, b| {
            let mut frame = b"HDP1\x0c".to_vec();
            frame.extend([0, slot, 127, 0, 0, 1]);
            frame.extend(port.to_be_bytes());
            frame.resize(35, 0);
            frame.extend([a; 16]);
            frame.extend([b; 16]);
            frame.extend([flags, 0x2e, 0xe0]);
            frame.extend(b"none");
            frame
        };
        let g = grant(2, port(&mut host), 4, 1, 2);
        let h = grant(1, port(&mut guest), 6, 2, 1);
        guest.incoming(&g, 1);
        host.incoming(&h, 1);
        guest.select_exit(Some(2)).unwrap();
        let token = hello(&mut guest, 2);
        host.tick(2);
        host.observe_exit(&wrap(1, 2, HELLO, &token, &[]), false, 3);
        let ready = wrap(2, 1, READY, &token, &[]);
        host.observe_exit(&ready, true, 4);
        guest.incoming(&ready, 4);
        assert_eq!(guest.exit_status(4), Some([0, 2, 1]));
        let up = packet(false, LOCAL, REMOTE, 31000, 9000);
        let down = packet(false, REMOTE, LOCAL, 9000, 31000);
        let reply = wrap(2, 1, DOWN, &token, &down);
        assert_eq!(
            guest.outgoing(&up, 5),
            Some((true, wrap(1, 2, UP, &token, &up)))
        );
        assert!(!host.send_down(&reply, 6));
        assert_eq!(guest.incoming(&reply, 7), Some((false, down.clone())));

        let end = Instant::now() + Duration::from_secs(2);
        while guest.active_exits(10) != [2] || host.active_exits(10) != [1] {
            assert!(Instant::now() < end);
            guest.poll(10);
            host.poll_with_provider(10);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(guest.exit_status(10), Some([0, 2, 2]));
        assert!(guest.routes(10, 0).is_empty());
        // Exit-only cannot authorize service traffic. Policy relay for an
        // unrelated packet must not demote the healthy exit.
        let mesh = packet(false, LOCAL, [10, 203, 0, 2], 31000, 9000);
        assert_eq!(guest.outgoing(&mesh, 11), Some((true, mesh)));
        assert!(guest.outgoing(&up, 12).is_none());
        assert!(host.send_down(&reply, 12));
        assert_eq!(guest.exit_status(3609), Some([0, 2, 2]));

        // Jump past the final verification. No queued UDP data may escape
        // through a fresh grant, and the WSS lease stays usable.
        guest.incoming(&g, 3611);
        host.incoming(&h, 3611);
        assert!(host.poll_with_provider(3612).is_empty());
        assert!(guest.poll(3612).is_empty());
        assert_eq!(guest.routes(3612, 10), vec![2]);
        assert_eq!(host.routes(3612, 10), vec![1]);
        assert!(guest.routes(3612, 8).is_empty());
        assert!(guest.routes(3612, 9).is_empty());
        assert_eq!(guest.exit_status(3612), Some([0, 2, 1]));
        assert_eq!(
            guest.outgoing(&up, 3613),
            Some((true, wrap(1, 2, UP, &token, &up)))
        );
        assert!(!host.send_down(&reply, 3614));
        assert_eq!(guest.incoming(&reply, 3615), Some((false, down.clone())));

        // The next round can re-establish direct UDP while keeping the
        // authorized WSS exit session and its existing flows.
        guest.tick(3616);
        host.tick(3616);
        let end = Instant::now() + Duration::from_secs(2);
        while guest.active_exits(3620) != [2] || host.active_exits(3620) != [1] {
            assert!(Instant::now() < end);
            assert!(guest.poll(3620).is_empty());
            assert!(host.poll_with_provider(3620).is_empty());
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(guest.routes(3621, 10).is_empty());
        assert!(host.routes(3621, 10).is_empty());
        assert_eq!(guest.exit_status(3621), Some([0, 2, 2]));
        assert!(guest.outgoing(&up, 3622).is_none());
        assert!(host.send_down(&reply, 3622));
        let end = Instant::now() + Duration::from_secs(2);
        let mut received = Vec::new();
        let mut returned = Vec::new();
        while received.is_empty() || returned.is_empty() {
            assert!(Instant::now() < end);
            received.extend(host.poll_with_provider(3623));
            returned.extend(guest.poll(3623));
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(received, vec![(false, wrap(1, 2, UP, &token, &up))]);
        assert_eq!(returned, vec![(false, down)]);
        // A full-size IPv6 packet also fits over the authenticated direct path.
        let up6 = udp6("2001:4860:4860::8888", true);
        let down6 = udp6("2001:4860:4860::8888", false);
        assert!(guest.outgoing(&up6, 3623).is_none());
        assert!(host.send_down(&wrap(2, 1, DOWN, &token, &down6), 3623));
        let end = Instant::now() + Duration::from_secs(2);
        let mut received = Vec::new();
        let mut returned = Vec::new();
        while received.is_empty() || returned.is_empty() {
            assert!(Instant::now() < end);
            received.extend(host.poll_with_provider(3623));
            returned.extend(guest.poll(3623));
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(received, vec![(false, wrap(1, 2, UP, &token, &up6))]);
        assert_eq!(returned, vec![(false, down6)]);
        guest.incoming(b"HDP1\x07\0\x02", 3624);
        assert!(guest.outgoing(&up, 3625).is_none());
        assert!(guest.incoming(&reply, 3625).is_none());
    }
}
