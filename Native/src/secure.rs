//! End-to-end protection between two devices. WireGuard (boringtun) carries every
//! packet, over the relay and over a direct path. The controller distributes public
//! keys and rules. It never holds a private or session key.
use crate::{word, DIAGNOSTIC, EXIT_PORT};
use boringtun::{
    noise::{Tunn, TunnResult},
    x25519::{PublicKey, StaticSecret},
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    io,
};

/// Relay frame: version, kind, peer number, WireGuard message. The first nibble is
/// neither 4 nor 6, and "HDP1" starts with 4. The peer is the recipient on the way
/// to the relay, which replaces it with the authenticated sender.
pub const RELAY: u8 = 0x10;
const PEER: u8 = 1;
// Kind 2 is reserved for visitors who reach a published service through the relay.
// Nothing sends or accepts it yet.
const HEAD: usize = 4;
/// WireGuard header and tag around the largest exit frame.
pub const RELAY_FRAME_MAX: usize = crate::transport::EXIT_FRAME_MAX + 32 + HEAD;
const DATA: u8 = 4;
const MAX_PEERS: usize = 1024;
const MAX_FLOWS: usize = 2048;

pub type Key = [u8; 32];
pub type Id = [u8; 12];
type Flow = (bool, u8, u16, u16); // IPv6, protocol, own port, peer port

pub fn new_secret() -> io::Result<Key> {
    let mut secret = [0; 32];
    getrandom::getrandom(&mut secret).map_err(|_| io::ErrorKind::Other)?;
    Ok(secret)
}
pub fn public_key(secret: &Key) -> Key {
    PublicKey::from(&StaticSecret::from(*secret)).to_bytes()
}
/// Both devices show the same digits, unless someone replaced a key on the way.
pub fn safety_code(a: &Key, b: &Key) -> String {
    use blake2::{Blake2s256, Digest};
    let (a, b) = if a <= b { (a, b) } else { (b, a) };
    let hash = Blake2s256::new()
        .chain_update(b"hahascale safety code v1")
        .chain_update(a)
        .chain_update(b)
        .finalize();
    hash.chunks_exact(4)
        .map(|c| format!("{:05}", u32::from_be_bytes([c[0], c[1], c[2], c[3]]) % 100_000))
        .collect::<Vec<_>>()
        .join(" ")
}

/// What the peer may start here. Answers to this device need no rule.
#[derive(Default, Clone, PartialEq, Eq, Debug)]
struct Rules {
    all: bool,
    ping: bool,
    exit: bool,
    ports: HashSet<(u8, u16)>,
}
struct Link {
    id: Id,
    key: Key,
    tunnel: Tunn,
    grant: Vec<u8>,
    rules: Rules,
    flows: HashMap<Flow, u64>,
}
impl Link {
    fn flow(p: &[u8], outbound: bool) -> Option<(Flow, bool)> {
        let v6 = p[0] >> 4 == 6;
        let (proto, at) = if v6 { (p[6], 40) } else { (p[9], 20) };
        let (from, to) = (word(p, at), word(p, at + 2));
        let (own, peer) = if outbound { (from, to) } else { (to, from) };
        let starts = proto != 6 || p[at + 13] & 0x12 == 2;
        matches!(proto, 6 | 17).then_some(((v6, proto, own, peer), starts))
    }
    // The caller checked the complete headers with mesh_peer.
    fn inbound(&mut self, p: &[u8], now: u64) -> bool {
        let Some((flow, _)) = Self::flow(p, false) else {
            let request = if p[0] >> 4 == 6 {
                p[40] == 128
            } else {
                p[20] == 8
            };
            return !request || self.rules.ping;
        };
        if self.rules.all || self.rules.ports.contains(&(flow.1, flow.2)) {
            return true;
        }
        let Some(end) = self.flows.get_mut(&flow).filter(|end| now < **end) else {
            return false;
        };
        // A UDP answer cannot hold its own window open.
        if flow.1 == 6 {
            *end = now + 7_200_000;
        }
        true
    }
    fn outbound(&mut self, p: &[u8], now: u64) {
        if self.rules.all {
            return;
        }
        let Some((flow, starts)) = Self::flow(p, true) else {
            return;
        };
        // An answer to a permitted request must not open a port for later.
        if self.rules.ports.contains(&(flow.1, flow.2)) {
            return;
        }
        let end = now + if flow.1 == 6 { 7_200_000 } else { 35_000 };
        if let Some(old) = self.flows.get_mut(&flow).filter(|old| now < **old) {
            *old = end;
            return;
        }
        if !starts {
            return;
        }
        if self.flows.len() >= MAX_FLOWS {
            self.flows.retain(|_, end| *end > now);
            if self.flows.len() >= MAX_FLOWS {
                if let Some(oldest) = self.flows.iter().min_by_key(|(_, e)| **e).map(|(k, _)| *k) {
                    self.flows.remove(&oldest);
                }
            }
        }
        self.flows.insert(flow, end);
    }
}

/// A WireGuard message for a peer. Only data may take a direct path. Handshakes
/// use the relay, where both devices are known to be connected.
pub(crate) struct Sealed {
    pub slot: u16,
    pub bytes: Vec<u8>,
}
impl Sealed {
    pub fn data(&self) -> bool {
        self.bytes[0] == DATA
    }
    pub fn relayed(&self) -> Vec<u8> {
        let mut frame = vec![RELAY, PEER];
        frame.extend(self.slot.to_be_bytes());
        frame.extend(&self.bytes);
        frame
    }
}

pub struct Secure {
    secret: StaticSecret,
    own: Key,
    local: u16,
    links: HashMap<u16, Link>,
    /// The first key of every device. The controller never replaces one.
    known: HashMap<Id, Key>,
    fresh: VecDeque<(Id, Key)>,
    refused: HashMap<u16, Vec<u8>>, // the grant with the new key
    /// The devices that a signing device of the account signed, once the account has a lock.
    signed: Option<HashMap<Id, Key>>,
    unsigned: HashMap<u16, Vec<u8>>, // the grant without a signature
    index: u32,
    next: u64,
}
impl Secure {
    pub(crate) fn new(local: u16, secret: Key, known: impl IntoIterator<Item = (Id, Key)>) -> Self {
        Self {
            own: public_key(&secret),
            secret: secret.into(),
            local,
            links: HashMap::new(),
            known: known.into_iter().collect(),
            fresh: VecDeque::new(),
            refused: HashMap::new(),
            signed: None,
            unsigned: HashMap::new(),
            index: 0,
            next: 0,
        }
    }
    pub fn learned(&mut self) -> Option<(Id, Key)> {
        self.fresh.pop_front()
    }
    /// Devices whose key differs from the first one. Nothing is exchanged with them.
    pub fn refused(&self) -> Vec<u16> {
        self.refused.keys().copied().collect()
    }
    /// The person compared the new key, or knows why it changed.
    pub fn trust(&mut self, slot: u16) {
        if let Some(grant) = self.refused.remove(&slot) {
            self.known.remove(&grant[11..23]);
            self.control(&grant);
        }
    }
    /// Only these devices from now on, or all of them. Nothing is exchanged with the others,
    /// whatever the controller says.
    pub fn lock(&mut self, signed: Option<HashMap<Id, Key>>) {
        self.signed = signed;
        let mut again: Vec<_> = std::mem::take(&mut self.unsigned).into_values().collect();
        again.extend(self.links.values().map(|l| l.grant.clone()));
        for grant in again {
            self.control(&grant);
        }
    }
    /// Devices without a signature that count as absent.
    pub fn unsigned(&self) -> Vec<u16> {
        self.unsigned.keys().copied().collect()
    }
    pub fn ready(&self) -> Vec<u16> {
        self.links.keys().copied().collect()
    }
    /// Also for a refused key, so that a person can compare it first.
    pub fn code(&self, slot: u16) -> Option<String> {
        let refused = || self.refused.get(&slot).map(|p| p[23..55].try_into().unwrap());
        let key = self.links.get(&slot).map(|l| l.key).or_else(refused)?;
        Some(safety_code(&self.own, &key))
    }
    /// HDP1 30: slot, this device and the peer as the peer numbers them, device id, public key, flags, count, (protocol, port)...
    /// HDP1 31: the peer is gone or no longer permitted.
    pub(crate) fn control(&mut self, p: &[u8]) {
        if p.len() == 7 && p[4] == 31 {
            let slot = word(p, 5);
            self.links.remove(&slot);
            self.refused.remove(&slot);
            self.unsigned.remove(&slot);
            return;
        }
        if p.len() < 58 || p[4] != 30 {
            return;
        }
        let slot = word(p, 5);
        let id: Id = p[11..23].try_into().unwrap();
        let key: Key = p[23..55].try_into().unwrap();
        let ports: HashSet<_> = p[58..]
            .chunks_exact(3)
            .map(|c| (c[0], word(c, 1)))
            .collect();
        let valid = (1..DIAGNOSTIC).contains(&slot)
            && slot != self.local
            && key != self.own
            && p.len() == 58 + 3 * usize::from(word(p, 56))
            && ports
                .iter()
                .all(|&(proto, port)| matches!(proto, 6 | 17) && port != 0 && (proto, port) != (17, EXIT_PORT));
        if !valid {
            self.links.remove(&slot);
            return;
        }
        self.unsigned.remove(&slot);
        if self.signed.as_ref().is_some_and(|s| s.get(&id) != Some(&key)) {
            self.links.remove(&slot);
            self.refused.remove(&slot);
            self.unsigned.insert(slot, p.to_vec());
            return;
        }
        if self.known.get(&id).is_some_and(|k| *k != key) {
            self.links.remove(&slot);
            self.refused.insert(slot, p.to_vec());
            return;
        }
        self.refused.remove(&slot);
        let flags = p[55];
        let rules = Rules {
            all: flags & 1 != 0,
            ping: flags & 2 != 0,
            exit: flags & 4 != 0,
            ports,
        };
        if let Some(link) = self.links.get_mut(&slot).filter(|l| l.id == id && l.key == key) {
            link.rules = rules;
            link.grant = p.to_vec();
            return;
        }
        if self.links.len() >= MAX_PEERS && !self.links.contains_key(&slot) {
            return;
        }
        if self.known.insert(id, key).is_none() {
            self.fresh.push_back((id, key));
        }
        self.index = self.index.wrapping_add(1) & 0xff_ffff;
        let tunnel = Tunn::new(self.secret.clone(), key.into(), None, None, self.index, None);
        self.links.insert(
            slot,
            Link {
                id,
                key,
                tunnel,
                rules,
                grant: p.to_vec(),
                flows: HashMap::new(),
            },
        );
    }
    /// None while the first handshake runs, which keeps the packet, or for an
    /// unknown peer. There is no way to send it unprotected.
    pub(crate) fn seal(&mut self, slot: u16, p: &[u8], mesh: bool, now: u64) -> Option<Sealed> {
        let link = self.links.get_mut(&slot)?;
        if mesh {
            link.outbound(p, now);
        }
        let mut out = [0; crate::transport::EXIT_FRAME_MAX + 148];
        match link.tunnel.encapsulate(p, &mut out) {
            TunnResult::WriteToNetwork(b) => Some(Sealed {
                slot,
                bytes: b.to_vec(),
            }),
            _ => None,
        }
    }
    /// The authenticated packet of this peer, if its rules permit it. Answers of
    /// the protocol and packets that waited for the handshake go to `reply`.
    pub(crate) fn open(&mut self, slot: u16, p: &[u8], now: u64, reply: &mut Vec<Sealed>) -> Option<Vec<u8>> {
        let link = self.links.get_mut(&slot)?;
        let mut out = [0; crate::transport::EXIT_FRAME_MAX + 148];
        if p.is_empty() || p.len() > RELAY_FRAME_MAX - HEAD {
            return None;
        }
        let mut packet = None;
        let mut first = true;
        loop {
            match link.tunnel.decapsulate(None, if first { p } else { &[] }, &mut out) {
                TunnResult::WriteToNetwork(b) => reply.push(Sealed {
                    slot,
                    bytes: b.to_vec(),
                }),
                TunnResult::WriteToTunnelV4(b, _) | TunnResult::WriteToTunnelV6(b, _) => {
                    packet = Some(b.to_vec())
                }
                TunnResult::Err(_) => return None,
                TunnResult::Done if !first => break,
                TunnResult::Done => (),
            }
            first = false;
        }
        // A peer can only speak for its own address. Every account may number the
        // devices differently, so the authenticated link decides, not the packet.
        let packet = readdress(packet?, slot, self.local);
        let allowed = if crate::mesh_peer(&packet, self.local, false) == Some(slot) {
            link.inbound(&packet, now)
        } else {
            match crate::transport::decode_exit(&packet, self.local) {
                Some((from, kind, _)) if from == slot => {
                    use crate::transport::ExitKind::*;
                    link.rules.exit || matches!(kind, Offer | Ready | Down)
                }
                _ => false,
            }
        };
        allowed.then_some(packet)
    }
    pub(crate) fn tick(&mut self, now: u64) -> Vec<Sealed> {
        let mut out = vec![];
        if now < self.next {
            return out;
        }
        self.next = now + 250;
        let mut bytes = [0; 256];
        for (&slot, link) in &mut self.links {
            if let TunnResult::WriteToNetwork(b) = link.tunnel.update_timers(&mut bytes) {
                out.push(Sealed {
                    slot,
                    bytes: b.to_vec(),
                });
            }
        }
        out
    }
}
/// Replace a word and correct the checksums that cover it. A wrong one stays wrong.
fn replace(p: &mut [u8], at: usize, value: u16, sums: &[usize]) {
    let old = word(p, at);
    if old == value {
        return;
    }
    p[at..at + 2].copy_from_slice(&value.to_be_bytes());
    for &i in sums {
        let sum = u32::from(!word(p, i)) + u32::from(!old) + u32::from(value);
        let sum = (sum & 0xffff) + (sum >> 16);
        let sum = !((sum & 0xffff) + (sum >> 16)) as u16;
        p[i..i + 2].copy_from_slice(&sum.to_be_bytes());
    }
}
fn number(p: &mut [u8], from: Option<u16>, to: Option<u16>) {
    let v6 = p.first().is_some_and(|b| b >> 4 == 6);
    if p.len() < if v6 { 48 } else { 28 } || (!v6 && p[0] != 0x45) {
        return;
    }
    let (proto, body) = if v6 { (p[6], 40) } else { (p[9], 20) };
    let sum = body + match proto {
        6 => 16,
        17 => 6,
        58 if v6 => 2,
        _ => 0,
    };
    let mut sums = vec![];
    if !v6 {
        sums.push(10);
    }
    // IPv4 allows UDP without a checksum.
    if sum > body && sum + 2 <= p.len() && !(!v6 && proto == 17 && word(p, sum) == 0) {
        sums.push(sum);
    }
    for (value, start) in [(from, if v6 { 8 } else { 12 }), (to, if v6 { 24 } else { 16 })] {
        let Some(value) = value else { continue };
        let at = if v6 { start + 14 } else { start + 2 };
        let ours = if v6 {
            p[start..at] == crate::MESH_V6_PREFIX
        } else {
            word(p, start) == 0x0acb
        };
        if ours {
            replace(p, at, value, &sums);
        }
    }
    if proto == 17 && sum + 2 <= p.len() && sums.contains(&sum) && word(p, sum) == 0 {
        p[sum..sum + 2].fill(255);
    }
}
fn readdress(mut p: Vec<u8>, from: u16, to: u16) -> Vec<u8> {
    use crate::transport::{wrap, HEADER};
    let exit = p.len() >= HEADER
        && p[0] == 0x45
        && p[9] == 17
        && word(&p, 20) == EXIT_PORT
        && word(&p, 22) == EXIT_PORT
        && p[28..31] == *b"HX\x01";
    if !exit {
        number(&mut p, Some(from), Some(to));
        return p;
    }
    // Internet traffic of the peer, or an answer from the internet for this device.
    match p[31] {
        5 => number(&mut p[HEADER..], Some(from), None),
        6 => number(&mut p[HEADER..], None, Some(to)),
        _ => (),
    }
    wrap(from, to, p[31], &p[32..48].try_into().unwrap(), &p[HEADER..])
}
/// The sender and its WireGuard message.
pub(crate) fn relayed(p: &[u8]) -> Option<(u16, &[u8])> {
    (p.len() > HEAD && p[..2] == [RELAY, PEER]).then(|| (word(p, 2), &p[HEAD..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn grant(slot: u16, id: u8, key: &Key, flags: u8, ports: &[(u8, u16)]) -> Vec<u8> {
        let mut p = b"HDP1\x1e".to_vec();
        p.extend(slot.to_be_bytes());
        p.extend([0, 0, 0, 0]);
        p.extend([id; 12]);
        p.extend(key);
        p.push(flags);
        p.extend((ports.len() as u16).to_be_bytes());
        for (proto, port) in ports {
            p.push(*proto);
            p.extend(port.to_be_bytes());
        }
        p
    }
    fn packet(from: u16, to: u16, proto: u8, src: u16, dst: u16, flags: u8) -> Vec<u8> {
        let mut p = vec![0; if proto == 6 { 60 } else { 48 }];
        let n = p.len() as u16;
        p[0] = 0x45;
        p[2..4].copy_from_slice(&n.to_be_bytes());
        p[8] = 64;
        p[9] = proto;
        p[12..14].copy_from_slice(&[10, 203]);
        p[14..16].copy_from_slice(&from.to_be_bytes());
        p[16..18].copy_from_slice(&[10, 203]);
        p[18..20].copy_from_slice(&to.to_be_bytes());
        p[20..22].copy_from_slice(&src.to_be_bytes());
        p[22..24].copy_from_slice(&dst.to_be_bytes());
        match proto {
            6 => {
                p[32] = 0x50;
                p[33] = flags;
            }
            17 => p[24..26].copy_from_slice(&(n - 20).to_be_bytes()),
            _ => p[20..24].copy_from_slice(&[flags, 0, 0, 0]),
        }
        let end = p.len();
        p[end - 8..].copy_from_slice(b"SECRETS!");
        p
    }
    fn pair(flags: u8, ports: &[(u8, u16)]) -> (Secure, Secure) {
        let (a, b) = ([1; 32], [2; 32]);
        let mut one = Secure::new(1, a, []);
        let mut two = Secure::new(2, b, []);
        one.control(&grant(2, 2, &public_key(&b), 0, &[]));
        two.control(&grant(1, 1, &public_key(&a), flags, ports));
        (one, two)
    }
    /// Carries everything both ways, and checks that no message shows the content.
    fn pass(from: &mut Secure, to: &mut Secure, p: &[u8], now: u64) -> Vec<Vec<u8>> {
        let (mut got, mut queue) = (vec![], VecDeque::new());
        queue.extend(from.seal(to.local, p, true, now));
        while let Some(s) = queue.pop_front() {
            assert!(!s.bytes.windows(7).any(|w| w == b"SECRETS"));
            let mut reply = vec![];
            let (target, source) = if s.slot == to.local {
                (&mut *to, from.local)
            } else {
                (&mut *from, to.local)
            };
            got.extend(target.open(source, &s.bytes, now, &mut reply));
            queue.extend(reply);
        }
        got
    }
    #[test]
    fn first_packet_survives_the_handshake_and_both_sides_agree_on_the_code() {
        let (mut a, mut b) = pair(3, &[]);
        let p = packet(1, 2, 17, 4000, 53, 0);
        assert_eq!(pass(&mut a, &mut b, &p, 0), vec![p.clone()]);
        assert_eq!(pass(&mut a, &mut b, &p, 1), vec![p]);
        assert_eq!(a.code(2).unwrap(), b.code(1).unwrap());
        assert_eq!(a.code(2).unwrap().len(), 47);
    }
    #[test]
    fn a_lock_shuts_out_devices_without_a_signature() {
        let (mut a, mut b) = pair(3, &[]);
        let p = packet(1, 2, 17, 4000, 53, 0);
        assert_eq!(pass(&mut a, &mut b, &p, 0).len(), 1);
        let (id, key) = ([1; 12], public_key(&[1; 32]));
        b.lock(Some(HashMap::from([(id, public_key(&[3; 32]))])));
        assert!(b.ready().is_empty() && b.unsigned() == [1]);
        assert!(pass(&mut a, &mut b, &p, 1).is_empty() && b.seal(1, &packet(2, 1, 17, 1, 2, 0), true, 1).is_none());
        // Whatever the controller sends again.
        b.control(&grant(1, 1, &key, 7, &[]));
        assert!(b.ready().is_empty());
        b.lock(Some(HashMap::from([(id, key)])));
        assert!(b.ready() == [1] && b.unsigned().is_empty());
        b.lock(Some(HashMap::from([(id, key)])));
        b.lock(Some(HashMap::new()));
        b.lock(None);
        assert_eq!(b.ready(), [1]);
        b.lock(Some(HashMap::new()));
        b.control(&[b"HDP1\x1f".as_slice(), &[0, 1]].concat());
        b.lock(None);
        assert!(b.ready().is_empty());
    }
    #[test]
    fn altered_repeated_and_foreign_messages_are_refused() {
        let (mut a, mut b) = pair(3, &[]);
        let p = packet(1, 2, 17, 4000, 53, 0);
        pass(&mut a, &mut b, &p, 0);
        let sealed = a.seal(2, &p, true, 1).unwrap();
        assert!(sealed.data());
        let mut none = vec![];
        for i in 0..sealed.bytes.len() {
            let mut bad = sealed.bytes.clone();
            bad[i] ^= 1;
            assert!(b.open(1, &bad, 1, &mut none).is_none(), "{i}");
        }
        // The relay names the wrong sender.
        assert!(b.open(3, &sealed.bytes, 1, &mut none).is_none());
        assert_eq!(b.open(1, &sealed.bytes, 1, &mut none), Some(p.clone()));
        assert!(b.open(1, &sealed.bytes, 1, &mut none).is_none());
        // A permitted peer cannot use the address of another device. It gets its own.
        let forged = a.seal(2, &packet(3, 2, 17, 1, 53, 0), true, 1).unwrap();
        assert_eq!(word(&b.open(1, &forged.bytes, 1, &mut none).unwrap(), 14), 1);
        // No plain packet and no unknown peer.
        assert!(b.open(1, &p, 1, &mut none).is_none());
        assert!(a.seal(9, &p, true, 1).is_none());
    }
    #[test]
    fn a_replaced_key_is_refused_and_the_first_one_stays() {
        let (mut a, mut b) = pair(3, &[]);
        assert_eq!(a.learned(), Some(([2; 12], public_key(&[2; 32]))));
        assert!(a.learned().is_none());
        a.control(&grant(2, 2, &public_key(&[7; 32]), 3, &[]));
        assert_eq!(a.refused(), vec![2]);
        assert!(a.seal(2, &packet(1, 2, 17, 1, 53, 0), true, 0).is_none());
        // Also after a restart.
        let mut again = Secure::new(1, [1; 32], [([2; 12], public_key(&[2; 32]))]);
        again.control(&grant(2, 2, &public_key(&[7; 32]), 3, &[]));
        assert_eq!((again.refused(), again.ready()), (vec![2], vec![]));
        a.control(&grant(2, 2, &public_key(&[2; 32]), 3, &[]));
        assert!(a.refused().is_empty());
        // Only the person replaces it.
        again.trust(2);
        assert_eq!((again.refused(), again.ready()), (vec![], vec![2]));
        assert_eq!(again.learned(), Some(([2; 12], public_key(&[7; 32]))));
        // The restarted side starts a new handshake with a peer that kept its session.
        let p = packet(2, 1, 17, 1, 53, 0);
        assert_eq!(pass(&mut b, &mut a, &p, 5), vec![p]);
    }
    #[test]
    fn the_receiver_enforces_ports_direction_and_ping() {
        let (mut a, mut b) = pair(0, &[(6, 22), (17, 53)]);
        let ok = |a: &mut Secure, b: &mut Secure, p: Vec<u8>, now| pass(a, b, &p, now) == vec![p];
        assert!(ok(&mut a, &mut b, packet(1, 2, 6, 4000, 22, 2), 0));
        assert!(ok(&mut a, &mut b, packet(1, 2, 17, 4000, 53, 0), 0));
        assert!(!ok(&mut a, &mut b, packet(1, 2, 6, 4000, 80, 2), 0));
        assert!(!ok(&mut a, &mut b, packet(1, 2, 17, 4000, 22, 0), 0));
        assert!(!ok(&mut a, &mut b, packet(1, 2, 1, 0, 0, 8), 0));
        // Answers pass. The other device may not start anything here.
        assert!(ok(&mut b, &mut a, packet(2, 1, 6, 22, 4000, 0x12), 1));
        assert!(ok(&mut b, &mut a, packet(2, 1, 17, 53, 4000, 0), 1));
        assert!(!ok(&mut b, &mut a, packet(2, 1, 6, 5000, 22, 2), 1));
        assert!(!ok(&mut b, &mut a, packet(2, 1, 17, 53, 4001, 0), 1));
        assert!(!ok(&mut b, &mut a, packet(2, 1, 17, 53, 4000, 0), 35_001));
        // Its answer to a permitted request opened nothing for a revoked rule.
        b.control(&grant(1, 1, &public_key(&[1; 32]), 0, &[]));
        assert!(!ok(&mut a, &mut b, packet(1, 2, 6, 4000, 22, 0x10), 2));
        b.control(b"HDP1\x1f\0\x01");
        assert!(!ok(&mut a, &mut b, packet(1, 2, 6, 4000, 22, 2), 3));
    }
    #[test]
    fn only_a_permitted_peer_reaches_the_exit() {
        use crate::transport::{encode_exit, ExitKind};
        for (flags, passes) in [(3, false), (4, true)] {
            let (mut a, mut b) = pair(flags, &[]);
            let find = encode_exit(1, 2, ExitKind::Find, &[9; 16], &[]).unwrap();
            assert_eq!(!pass(&mut a, &mut b, &find, 0).is_empty(), passes);
            let offer = encode_exit(2, 1, ExitKind::Offer, &[9; 16], &[]).unwrap();
            assert_eq!(pass(&mut b, &mut a, &offer, 0), vec![offer]);
        }
    }
    #[test]
    fn packets_take_the_numbers_of_the_receiving_account() {
        use crate::{mesh_ipv6, transport::*};
        let sum = |p: &[u8], extra: u32| {
            let mut n = extra + p.chunks(2).map(|c| u32::from(word(&[c[0], *c.get(1).unwrap_or(&0)], 0))).sum::<u32>();
            while n > 0xffff {
                n = (n & 0xffff) + (n >> 16);
            }
            n
        };
        let mut p = packet(1, 2, 6, 4000, 22, 2);
        let ip = !sum(&p[..20], 0) as u16;
        p[10..12].copy_from_slice(&ip.to_be_bytes());
        let tcp = !sum(&p[12..], 6 + 40) as u16;
        p[36..38].copy_from_slice(&tcp.to_be_bytes());
        let q = readdress(p, 900, 7);
        assert_eq!(crate::mesh_peer(&q, 7, false), Some(900));
        assert_eq!((sum(&q[..20], 0), sum(&q[12..], 6 + 40)), (0xffff, 0xffff));

        let mut six = vec![0; 56];
        six[0] = 0x60;
        six[4..8].copy_from_slice(&[0, 16, 17, 64]);
        six[8..24].copy_from_slice(&mesh_ipv6(1).octets());
        six[24..40].copy_from_slice(&mesh_ipv6(2).octets());
        six[40..46].copy_from_slice(&[1, 0, 2, 0, 0, 16]);
        let udp = !sum(&six[8..], 17 + 16) as u16;
        six[46..48].copy_from_slice(&udp.to_be_bytes());
        assert_eq!(crate::mesh_peer(&six, 2, false), Some(1));
        assert_eq!(crate::mesh_peer(&readdress(six, 900, 7), 7, false), Some(900));

        // Internet traffic names only the client. The website stays.
        let mut up = packet(1, 2, 17, 4000, 443, 0);
        up[16..20].copy_from_slice(&[1, 1, 1, 1]);
        let ip = !sum(&up[..20], 0) as u16;
        up[10..12].copy_from_slice(&ip.to_be_bytes());
        let frame = encode_exit(1, 2, ExitKind::Up, &[9; 16], &up).unwrap();
        let q = readdress(frame, 900, 7);
        assert_eq!(decode_exit(&q, 7).unwrap().0, 900);
        assert_eq!(q[HEADER + 16..HEADER + 20], [1, 1, 1, 1]);
        for n in 0..80 {
            readdress(vec![0x45; n], 1, 2);
            readdress(vec![0x60; n], 1, 2);
        }
    }
    #[test]
    fn reserved_and_malformed_frames_are_ignored() {
        assert!(relayed(&[RELAY, 2, 0, 1, 4]).is_none());
        assert!(relayed(&[RELAY, PEER, 0, 1]).is_none());
        assert_eq!(relayed(&[RELAY, PEER, 0, 1, 4]), Some((1, &[4][..])));
        let mut a = Secure::new(1, [1; 32], []);
        let good = grant(2, 2, &[5; 32], 0, &[(6, 22)]);
        for n in 0..good.len() {
            a.control(&good[..n]);
        }
        a.control(&grant(1, 2, &[5; 32], 1, &[]));
        a.control(&grant(2, 2, &public_key(&[1; 32]), 1, &[]));
        a.control(&grant(2, 2, &[5; 32], 1, &[(17, EXIT_PORT)]));
        assert!(a.ready().is_empty() && a.learned().is_none());
    }
}
