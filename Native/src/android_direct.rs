//! Direct-path adapter for Android's VpnService. The Java side retains the TLS
//! connection, tunnel descriptor and device UI. Exit consumer state is kept in
//! Native/Android/src/exit.rs, independently of whether UDP is available.
use super::{Direct, WIRE_MTU};
use crate::{mesh_peer, word, DIAGNOSTIC, EXIT_PORT};
use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, Ipv6Addr, UdpSocket},
};

pub struct AndroidLink {
    path: Direct,
    epochs: HashMap<u16, u64>,
    serial: u64,
}

impl AndroidLink {
    pub fn new(slot: u16, server: Ipv4Addr, local: Ipv4Addr) -> io::Result<Self> {
        Ok(Self {
            path: Direct::new(slot, server, local, false)?,
            epochs: HashMap::new(),
            serial: 0,
        })
    }
    #[cfg(unix)]
    pub fn fd(&self, v6: bool) -> i32 {
        if v6 {
            self.path.fd6()
        } else {
            self.path.fd()
        }
    }
    pub fn enable_v6(&mut self, addr: Ipv6Addr) -> bool {
        self.path.enable_v6(addr).is_ok()
    }
    pub fn readers(&self) -> io::Result<(UdpSocket, Option<UdpSocket>)> {
        Ok((
            self.path.socket.try_clone()?,
            self.path
                .ipv6
                .as_ref()
                .map(UdpSocket::try_clone)
                .transpose()?,
        ))
    }

    pub fn consent(&mut self, enabled: bool) {
        self.path.set_consent(enabled);
        self.epochs.retain(|s, _| self.path.peers.contains_key(s));
    }

    pub fn control(&mut self, bytes: &[u8], now: u64) {
        // A queued packet received before a revocation must never be delivered
        // under a renewed grant. Expose only a local serial, never session keys.
        let slot =
            (bytes.len() >= 7 && bytes.starts_with(b"HDP1") && matches!(bytes[4], 6 | 7 | 12))
                .then(|| word(bytes, 5));
        let old = slot
            .and_then(|s| self.path.peers.get(&s))
            .filter(|p| now < p.until)
            .map(|p| p.keys);
        self.path.control(bytes, now);
        if let Some(s) = slot {
            match self.path.peers.get(&s) {
                Some(p) if Some(p.keys) != old => {
                    self.serial += 1;
                    self.epochs.insert(s, self.serial);
                }
                None => {
                    self.epochs.remove(&s);
                }
                _ => {}
            }
        }
    }
    pub fn outgoing(&mut self, bytes: &[u8], now: u64) -> bool {
        if mesh_peer(bytes, self.path.slot, true).is_some() {
            self.path.send(bytes, now)
        } else if exit_frame(bytes, self.path.slot, true) && matches!(bytes[31], 5 | 6) {
            self.path.send_exit(word(bytes, 18), bytes, now)
        } else {
            false
        }
    }
    pub fn relay(&mut self, bytes: &[u8], outgoing: bool, now: u64) {
        if exit_frame(bytes, self.path.slot, outgoing) {
            self.path.observe_exit(bytes, outgoing, now)
        } else if !outgoing {
            self.path.relay_in(bytes, now)
        }
    }
    pub fn epochs(&self, bytes: &[u8], now: u64) -> u64 {
        let exit = exit_frame(bytes, self.path.slot, false);
        let slot = if exit {
            word(bytes, 14)
        } else if let Some(slot) = mesh_peer(bytes, self.path.slot, false) {
            slot
        } else {
            return 0;
        };
        let live = self.path.active_peer(slot, now);
        if !live || (exit && !self.path.exit_active(slot, now)) {
            return 0;
        }
        self.epochs.get(&slot).copied().unwrap_or(0)
    }
    pub fn slots(&self, kind: u8, now: u64) -> Vec<u16> {
        match kind {
            0 => self.path.service_paths(now),
            1 => self
                .path
                .active(now)
                .into_iter()
                .filter(|s| self.path.exit_active(*s, now))
                .collect(),
            2 => self.path.lan_paths(now),
            7..=10 => self.path.diagnostics(now, kind),
            _ => vec![],
        }
    }
    pub fn tick(&mut self, now: u64) -> Vec<Vec<u8>> {
        let frames = self.path.tick(now);
        self.epochs.retain(|s, _| self.path.peers.contains_key(s));
        frames
    }
    pub fn poll(&mut self, now: u64) -> Vec<(bool, Vec<u8>)> {
        self.path.poll(now)
    }
}

// This checks the frame carried by WSS, not permission to forward an exit.
// The exit consumer or provider checks the token, inner packet and flow.
fn exit_frame(p: &[u8], local: u16, out: bool) -> bool {
    if !(48..=WIRE_MTU).contains(&p.len())
        || p[0] != 0x45
        || word(p, 2) as usize != p.len()
        || word(p, 6) & 0xbfff != 0
        || p[8] == 0
        || p[9] != 17
        || word(p, 12) != 0x0acb
        || word(p, 16) != 0x0acb
        || word(p, 20) != EXIT_PORT
        || word(p, 22) != EXIT_PORT
        || word(p, 24) as usize != p.len() - 20
        || p[28..31] != [b'H', b'X', 1]
        || !matches!((p[31], p.len() == 48), (1..=4, true) | (5..=6, false))
    {
        return false;
    }
    let (mine, other) = if out { (14, 18) } else { (18, 14) };
    let peer = word(p, other);
    (1..DIAGNOSTIC).contains(&local)
        && word(p, mine) == local
        && peer != local
        && (1..DIAGNOSTIC).contains(&peer)
}
pub fn accepts(p: &[u8], local: u16, out: bool) -> bool {
    mesh_peer(p, local, out).is_some() || exit_frame(p, local, out)
}
