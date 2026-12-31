//! Refuses connections that other devices open. Answers to own connections still pass.
use hahascale_core::{mesh_ipv6, mesh_peer};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
};

const KEPT: usize = 4096;
/// A quiet UDP exchange stays open this long.
const QUIET: u64 = 180_000;

#[derive(Default)]
pub(crate) struct Shields {
    up: bool,
    /// (their address, own port, their port) until this time.
    asked: HashMap<(IpAddr, u16, u16), u64>,
}
impl Shields {
    pub(crate) fn set(&mut self, up: bool) {
        self.up = up;
    }
    pub(crate) fn up(&self) -> bool {
        self.up
    }
    /// An own packet. Noted also while the shields are down, so that raising
    /// them does not end an exchange.
    pub(crate) fn sent(&mut self, p: &[u8], own: u16, at: u64) {
        if let Some(peer) = mesh_peer(p, own, true) {
            self.sent_to(device(p, peer), p, at);
        }
    }
    pub(crate) fn sent_to(&mut self, to: IpAddr, p: &[u8], at: u64) {
        let (17, offset) = transport(p) else { return };
        if self.asked.len() >= KEPT {
            self.asked.retain(|_, until| at < *until);
        }
        let key = (to, word(p, offset), word(p, offset + 2));
        if self.asked.len() < KEPT || self.asked.contains_key(&key) {
            self.asked.insert(key, at + QUIET);
        }
    }
    /// False for a packet that would open something on this device.
    pub(crate) fn pass(&self, p: &[u8], own: u16, at: u64) -> bool {
        // Internet answers of an exit are not from a member.
        mesh_peer(p, own, false).is_none_or(|peer| self.pass_from(device(p, peer), p, at))
    }
    pub(crate) fn pass_from(&self, from: IpAddr, p: &[u8], at: u64) -> bool {
        if !self.up {
            return true;
        }
        match transport(p) {
            // Without a connection the system itself refuses anything but an opening.
            (6, offset) => p.get(offset + 13).is_some_and(|flags| flags & 0x12 != 2),
            (17, offset) => {
                let key = (from, word(p, offset + 2), word(p, offset));
                self.asked.get(&key).is_some_and(|until| at < *until)
            }
            (1 | 58, _) => true,
            _ => false,
        }
    }
}
fn word(p: &[u8], at: usize) -> u16 {
    p.get(at..at + 2).map_or(0, |v| u16::from_be_bytes([v[0], v[1]]))
}
/// The protocol and where its header starts.
fn transport(p: &[u8]) -> (u8, usize) {
    if p[0] >> 4 == 6 { (p[6], 40) } else { (p[9], usize::from(p[0] & 15) * 4) }
}
fn device(p: &[u8], peer: u16) -> IpAddr {
    if p[0] >> 4 == 6 { mesh_ipv6(peer).into() } else { Ipv4Addr::from(0x0acb0000 | u32::from(peer)).into() }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sum(data: &[u8]) -> u16 {
        let mut s: u32 = data.chunks(2).map(|c| u32::from(c[0]) << 8 | u32::from(*c.get(1).unwrap_or(&0))).sum();
        while s > 0xffff {
            s = (s & 0xffff) + (s >> 16);
        }
        !(s as u16)
    }
    fn packet(from: u8, to: u8, proto: u8, ports: (u16, u16), flags: u8) -> Vec<u8> {
        let mut body = [ports.0.to_be_bytes(), ports.1.to_be_bytes()].concat();
        if proto == 6 {
            body.extend([0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags, 4, 0, 0, 0, 0, 0]);
        } else {
            body.extend([0, 8, 0, 0]);
        }
        let mut p = vec![0x45, 0, 0, 20 + body.len() as u8, 0, 0, 0, 0, 64, proto, 0, 0, 10, 203, 0, from, 10, 203, 0, to];
        let mut pseudo = [&p[12..20], &[0, proto, 0, body.len() as u8], &body].concat();
        if pseudo.len() % 2 == 1 {
            pseudo.push(0);
        }
        let c = sum(&pseudo).to_be_bytes();
        let at = if proto == 6 { 16 } else { 6 };
        body[at..at + 2].copy_from_slice(&c);
        let c = sum(&p).to_be_bytes();
        p[10..12].copy_from_slice(&c);
        p.extend(body);
        p
    }
    #[test]
    fn only_answers_pass_raised_shields() {
        let mut s = Shields::default();
        let (syn, ack, reply) = (packet(4, 3, 6, (5000, 22), 2), packet(4, 3, 6, (22, 5000), 0x12), packet(4, 3, 17, (53, 6000), 0));
        assert_eq!(mesh_peer(&syn, 3, false), Some(4));
        assert_eq!(mesh_peer(&reply, 3, false), Some(4));
        assert!(s.pass(&syn, 3, 0) && s.pass(&reply, 3, 0));
        s.set(true);
        assert!(!s.pass(&syn, 3, 0) && s.pass(&ack, 3, 0));
        assert!(!s.pass(&reply, 3, 0));
        s.sent(&packet(3, 4, 17, (6000, 53), 0), 3, 0);
        assert!(s.pass(&reply, 3, 1) && !s.pass(&reply, 3, QUIET));
        assert!(!s.pass(&packet(5, 3, 17, (53, 6000), 0), 3, 1), "another device");
        assert!(!s.pass(&packet(4, 3, 17, (53, 6001), 0), 3, 1), "another port");
        s.set(false);
        assert!(s.pass(&syn, 3, 0));
    }
}
