//! Direct-path hooks used exclusively by the standard clients.
use super::{word, Direct, Scope};
use std::{
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr, UdpSocket},
};

fn global_v6(ip: Ipv6Addr) -> bool {
    let b = ip.octets();
    let prefix = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    b[0] & 0xe0 == 0x20
        && prefix != 0x20010db8
        && prefix >> 9 != 0x20010000 >> 9
        && prefix >> 16 != 0x2002
        && prefix >> 12 != 0x3fff0000 >> 12
}
fn lan(addr: SocketAddr) -> bool {
    matches!(addr.ip(),IpAddr::V4(ip) if ip.is_private())
}

use crate::transport::Permission;

/// A UDP challenge proves reachability of this socket to the controller.
/// Only the subsequent authenticated WSS grant can introduce a peer.
#[derive(Default)]
pub(super) struct Proof6 {
    request_until: u64,
    challenge: Option<(SocketAddr, u64)>,
    returned_until: u64,
}
impl Proof6 {
    pub(super) fn request(&mut self, now: u64) {
        self.challenge = None;
        self.request_until = now + 4000;
    }
    pub(super) fn confirm(
        &mut self,
        p: &[u8],
        from: SocketAddr,
        now: u64,
    ) -> Option<(bool, Vec<u8>)> {
        let (addr, deadline) = self.challenge?;
        if from != addr || now >= deadline {
            return None;
        }
        self.challenge = None;
        self.returned_until = now + 15000;
        let mut frame = p.to_vec();
        frame[4] = 18;
        Some((true, frame))
    }
}

impl Direct {
    /// Both address families share one announced local port. IPv6 registration
    /// and its proof lifetime are independent of IPv4 NAT discovery.
    pub fn enable_v6(&mut self, ip: Ipv6Addr) -> io::Result<()> {
        if !self.valid_v6(ip) || self.ipv6.is_some() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let sock = UdpSocket::bind((ip, self.socket.local_addr()?.port()))?;
        sock.set_nonblocking(true)?;
        self.ipv6 = Some(sock);
        self.hello_at = 0;
        Ok(())
    }
    fn valid_v6(&self, ip: Ipv6Addr) -> bool {
        if self.server.is_loopback() {
            ip.is_loopback()
        } else {
            global_v6(ip)
        }
    }
    #[cfg(unix)]
    pub(crate) fn fd6(&self) -> i32 {
        self.ipv6
            .as_ref()
            .map_or(-1, std::os::fd::AsRawFd::as_raw_fd)
    }
    pub(super) fn register_v6(&mut self, frame: &[u8], now: u64) {
        if !self.consent || now >= self.proof6.request_until {
            return;
        }
        let Some(socket) = &self.ipv6 else {
            return;
        };
        let port = word(frame, 5);
        let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&frame[7..23]).unwrap());
        if port < 1024 || !self.valid_v6(ip) {
            return;
        }
        self.proof6.request_until = 0;
        let addr = SocketAddr::new(ip.into(), port);
        let mut request = super::header(16);
        request.extend_from_slice(&frame[23..39]);
        if socket.send_to(&request, addr).ok() == Some(request.len()) {
            self.proof6.challenge = Some((addr, now + 4000));
        }
    }
    pub(super) fn peer_v6(&self, scope: &Scope, frame: &[u8], now: u64) -> Option<SocketAddr> {
        if !matches!(scope, Scope::Own) && now >= self.proof6.returned_until {
            return None;
        }
        let local = self.ipv6.as_ref()?.local_addr().ok()?;
        let port = word(frame, 17);
        let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&frame[19..35]).ok()?);
        let remote = SocketAddr::new(ip.into(), port);
        (port >= 1024 && self.valid_v6(ip) && remote != local).then_some(remote)
    }
    pub(crate) fn diagnostics(&self, now: u64, kind: u8) -> Vec<u16> {
        let mut slots: Vec<_> = self
            .peers
            .iter()
            .filter_map(|(&slot, peer)| {
                if peer.until <= now {
                    return None;
                }
                let live = peer.best(now);
                let retrying = live.is_none()
                    && !peer.routes.is_empty()
                    && peer.fallback_at.is_some_and(|end| now >= end);
                let include = match kind {
                    7 => live.is_some_and(|r| r.addr.is_ipv6()),
                    8 => !peer.routes.is_empty() && live.is_none() && !retrying,
                    9 => peer.routes.is_empty(),
                    10 => retrying,
                    _ => false,
                };
                include.then_some(slot)
            })
            .collect();
        slots.sort_unstable();
        slots
    }
    pub(crate) fn has_peer(&self, slot: u16) -> bool {
        self.peers.contains_key(&slot)
    }
    pub(crate) fn active_peer(&self, slot: u16, now: u64) -> bool {
        self.peers.get(&slot).is_some_and(|p| p.active(now))
    }
    pub fn set_consent(&mut self, value: bool) {
        if self.consent != value {
            self.peers
                .retain(|_, p| matches!(p.scope, super::Scope::Own));
            self.hello_at = 0;
            self.consent = value;
            self.proof6 = Proof6::default();
        }
    }

    pub fn restrict_public_ipv4(&mut self) {
        self.lan_only = true;
        for peer in self.peers.values_mut() {
            peer.routes.retain(|r| r.addr.is_ipv6() || lan(r.addr));
            if peer.routes.is_empty() {
                peer.fallback_at = None;
            }
        }
    }

    #[cfg(any(all(windows, target_arch = "x86_64"), target_os = "linux"))]
    pub(crate) fn prepare_windows_exit(
        &mut self,
        pin4: impl FnOnce(&UdpSocket) -> bool,
        pin6: impl FnOnce(&UdpSocket) -> bool,
    ) {
        if !pin4(&self.socket) {
            self.restrict_public_ipv4();
        } else {
            self.lan_only = false;
        }
        if self.ipv6.as_ref().is_some_and(|udp| !pin6(udp)) {
            self.ipv6 = None;
            self.proof6 = Proof6::default();
            self.hello_at = 0;
            for peer in self.peers.values_mut() {
                peer.routes.retain(|r| r.addr.is_ipv4());
            }
        }
        // Changing interfaces invalidates any previous public path proof.
        // Keep the authorized endpoint but require a fresh round trip.
        for peer in self.peers.values_mut() {
            for route in &mut peer.routes {
                if !lan(route.addr) {
                    route.invalidate();
                    route.next = 0;
                }
            }
        }
    }

    pub fn observe_exit(&mut self, data: &[u8], outgoing: bool, now: u64) {
        if data.len() != 48 {
            return;
        }
        let slot = crate::word(data, if outgoing { 18 } else { 14 });
        let (from, to) = if outgoing {
            (self.slot, slot)
        } else {
            (slot, self.slot)
        };
        let Some((t, hello)) = crate::transport::negotiation(data, from, to) else {
            return;
        };
        let Some(peer) = self.peers.get_mut(&slot).filter(|p| p.until > now) else {
            return;
        };
        let session = if hello == outgoing {
            &mut peer.exit
        } else {
            &mut peer.supply
        };
        if hello {
            session.hello(t)
        } else {
            session.confirm(t, now)
        }
    }
    pub(crate) fn service_paths(&self, now: u64) -> Vec<u16> {
        self.active(now).into_iter().filter(|slot| {
            !matches!(&self.peers[slot].scope, super::Scope::Shared {ports: Some(ports), ..} if ports.is_empty())
        }).collect()
    }
    pub(crate) fn permission(&mut self, slot: u16, now: u64) -> Option<&mut Permission> {
        self.peers
            .get_mut(&slot)
            .filter(|p| now < p.until)
            .map(|p| &mut p.exit)
    }
    pub(crate) fn exit_active(&self, slot: u16, now: u64) -> bool {
        self.peers
            .get(&slot)
            .is_some_and(|p| p.active(now) && (p.exit.ready(now) || p.supply.ready(now)))
    }
    pub(crate) fn requester_active(&self, slot: u16, now: u64) -> bool {
        self.peers.get(&slot).is_some_and(|p| p.exit.ready(now)) && self.exit_active(slot, now)
    }
    /// The peer enforces its own rules after it opened the message.
    /// Another account may know both devices by other addresses.
    pub(crate) fn rename(&mut self, slot: u16, own: u16, peer: u16) {
        self.names.insert(slot, (own, peer));
    }
    pub(crate) fn send_sealed(&mut self, slot: u16, data: &[u8], now: u64) -> bool {
        let Some(peer) = self.peers.get_mut(&slot).filter(|p| now < p.until) else {
            return false;
        };
        let Some(addr) = peer.best(now).map(|r| r.addr) else {
            return false;
        };
        let mut frame = super::header(super::SEALED);
        let own = self.names.get(&slot).map_or(self.slot, |n| n.0);
        frame.extend(own.to_be_bytes());
        frame.extend(data);
        let sent = super::dispatch(&self.socket, self.ipv6.as_ref(), &frame, addr).ok()
            == Some(frame.len());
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
    pub(crate) fn exit_allowed(&self, slot: u16, data: &[u8], now: u64) -> bool {
        let local = self.slot;
        self.peers.get(&slot).is_some_and(|peer| {
            peer.exit.allows(data, local, slot, true, now)
                || peer.supply.allows(data, local, slot, false, now)
        })
    }
    pub(crate) fn send_exit(&mut self, slot: u16, data: &[u8], now: u64) -> bool {
        let local = self.slot;
        self.send_if(slot, data, now, |peer| {
            peer.exit.allows(data, local, slot, true, now)
                || peer.supply.allows(data, local, slot, false, now)
        })
    }
    pub(crate) fn lan_paths(&self, now: u64) -> Vec<u16> {
        let mut peers: Vec<_> = self
            .peers
            .iter()
            .filter(|(_, p)| now < p.until && p.best(now).is_some_and(|r| lan(r.addr)))
            .map(|(&s, _)| s)
            .collect();
        peers.sort_unstable();
        peers
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn verified(slot: u16, listener: &UdpSocket) -> Direct {
        let mut client = Direct::new(slot, Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, true).unwrap();
        client.enable_v6(Ipv6Addr::LOCALHOST).unwrap();
        let messages = client.tick(1);
        assert!(messages.iter().any(|m| m == b"HDP1\x0e"));
        let mut init = b"HDP1\x0f".to_vec();
        init.extend(listener.local_addr().unwrap().port().to_be_bytes());
        init.extend(Ipv6Addr::LOCALHOST.octets());
        init.extend([42u8; 16]);
        client.control(&init, 2);
        let mut bytes = [0; 64];
        let (n, source) = listener.recv_from(&mut bytes).unwrap();
        assert_eq!(n, 21);
        assert_eq!(source.port(), client.socket.local_addr().unwrap().port());
        assert_eq!(&bytes[..5], b"HDP1\x10");
        assert_eq!(&bytes[5..21], &[42; 16]);
        bytes[4] = 17;
        bytes[5..21].fill(64);
        // Neither an arbitrary peer nor a repeated reply can confirm the route.
        assert!(client.receive(&bytes[..21], source, 3).is_none());
        let server = listener.local_addr().unwrap();
        listener.send_to(&bytes[..21], source).unwrap();
        let socket = client.ipv6.as_ref().unwrap();
        socket.set_nonblocking(false).unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let (n, addr) = socket.recv_from(&mut bytes).unwrap();
        socket.set_nonblocking(true).unwrap();
        assert_eq!(addr, server);
        let (control, frame) = client.receive(&bytes[..n], addr, 4).unwrap();
        assert!(control);
        assert_eq!(&frame[..5], b"HDP1\x12");
        assert_eq!(&frame[5..], &[64; 16]);
        assert!(client.receive(&bytes[..21], server, 5).is_none());
        client
    }

    fn scoped(peer: &Direct, provider: bool) -> Vec<u8> {
        let mut g = vec![0; 67];
        g[..5].copy_from_slice(b"HDP1\x0c");
        g[5..7].copy_from_slice(&peer.slot.to_be_bytes());
        g[17..19].copy_from_slice(&peer.socket.local_addr().unwrap().port().to_be_bytes());
        g[19..35].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        g[35..51].fill(if provider { 1 } else { 2 });
        g[51..67].fill(if provider { 2 } else { 1 });
        g.extend([if provider { 2 } else { 0 }, 0x2e, 0xe0]);
        g.extend_from_slice(b"udp:1234");
        g
    }
    #[test]
    fn scoped_ipv6_requires_proof_consent_and_peer_ack_and_expires() {
        let listener = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        listener
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let mut a = verified(1, &listener);
        let mut b = verified(2, &listener);
        let grant = scoped(&b, false);
        a.control(&grant, 10);
        b.control(&scoped(&a, true), 10);
        assert!(a.active(10).is_empty());
        a.tick(11);
        b.tick(11);
        for t in 12..200 {
            a.poll(t);
            b.poll(t);
            if !a.active(t).is_empty() && !b.active(t).is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert_eq!(a.diagnostics(200, 7), vec![2]);
        assert_eq!(b.diagnostics(200, 7), vec![1]);
        assert!(a.shared_probe(2, 200).is_some());
        assert_eq!(b.shared_probe(1, 200), None);
        assert!(a.active(3800).is_empty());
        a.control(&grant, 15004);
        assert_eq!(a.diagnostics(15004, 9), vec![2]);
        b.set_consent(false);
        assert!(b.active(201).is_empty());
        assert_eq!(b.proof6.returned_until, 0);
    }

    #[test]
    fn faster_confirmed_route_wins_with_jitter_margin_and_renewal_preserves_it() {
        let mut d = Direct::new(1, Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, true).unwrap();
        d.enable_v6(Ipv6Addr::LOCALHOST).unwrap();
        let peer = Direct::new(2, Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, true).unwrap();
        let mut grant = scoped(&peer, false);
        grant[67] = 5;
        grant.truncate(70);
        grant.extend_from_slice(b"all");
        grant[7..11].copy_from_slice(&Ipv4Addr::LOCALHOST.octets());
        grant[11..13].copy_from_slice(&peer.socket.local_addr().unwrap().port().to_be_bytes());
        d.control(&grant, 1);
        let p = d.peers.get_mut(&2).unwrap();
        assert_eq!(p.routes.len(), 2);
        let v6 = p.routes[0].addr;
        let v4 = p.routes[1].addr;
        assert!(v6.is_ipv6() && v4.is_ipv4());
        assert!(p.best(1).is_none());
        p.routes[0].until = 200;
        p.routes[1].until = 180;
        p.routes[0].score = Some(45);
        p.routes[1].score = Some(8);
        assert_eq!(p.best(2).unwrap().addr, v4);
        p.preferred = Some(v4);
        p.routes[0].score = Some(6);
        d.control(&grant, 4);
        assert!(d.diagnostics(4, 7).is_empty());
        let p = d.peers.get_mut(&2).unwrap();
        assert_eq!(p.best(5).unwrap().addr, v4);
        p.routes[1].score = Some(30);
        assert_eq!(d.diagnostics(6, 7), vec![2]);
        assert_eq!(d.diagnostics(180, 7), vec![2]);
        assert!(d.active(200).is_empty());
    }

    #[test]
    #[cfg(all(windows, target_arch = "x86_64"))]
    fn refusing_ipv6_pin_drops_only_ipv6_candidates_and_registration() {
        let mut d = Direct::new(1, Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, true).unwrap();
        d.enable_v6(Ipv6Addr::LOCALHOST).unwrap();
        let peer = Direct::new(2, Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, true).unwrap();
        let mut grant = scoped(&peer, false);
        grant[4] = 6;
        grant.truncate(67);
        grant[7..11].copy_from_slice(&Ipv4Addr::LOCALHOST.octets());
        grant[11..13].copy_from_slice(&peer.socket.local_addr().unwrap().port().to_be_bytes());
        d.control(&grant, 1);
        assert_eq!(d.peers[&2].routes.len(), 2);
        d.prepare_windows_exit(|_| true, |_| false);
        d.control(&grant, 2);
        assert_eq!(d.peers[&2].routes.len(), 1);
        assert!(d.peers[&2].routes[0].addr.is_ipv4());
        let messages = d.tick(3);
        assert!(!messages.iter().any(|m| m[4] == 14));
        let hello = messages.iter().find(|m| m[4] == 1).unwrap();
        assert_eq!(&hello[11..], &[0; 16]);
    }

    #[test]
    fn v6_only_skips_ipv4_registration_and_unrelated_candidates() {
        let mut d = Direct::new(1, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED, true).unwrap();
        let mut init = vec![0; 23];
        init[..5].copy_from_slice(b"HDP1\x02");
        init[5..7].copy_from_slice(&3478u16.to_be_bytes());
        d.control(&init, 1);
        assert!(d.challenge.is_none());
        let mut grant = vec![0u8; 67];
        grant[..5].copy_from_slice(b"HDP1\x06");
        grant[6] = 2;
        grant[7..11].copy_from_slice(&[1, 1, 1, 1]);
        grant[11..13].copy_from_slice(&24000u16.to_be_bytes());
        grant[35..51].fill(3);
        grant[51..].fill(4);
        d.control(&grant, 2);
        assert!(d.peers[&2].routes.is_empty());
    }
    #[test]
    fn dual_stack_probes_without_ipv6_proof_are_owner_only() {
        assert!(global_v6("2606:4700::1".parse().unwrap()));
        for ip in [
            "2001:db8::2",
            "2001::1",
            "2002:7f00:1::",
            "3fff:abc::1",
            "::1",
            "::",
            "fe80::10",
            "fc00::9",
            "::ffff:127.0.0.1",
        ] {
            assert!(!global_v6(ip.parse().unwrap()));
        }
        let mut client = Direct::new(1, Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, true).unwrap();
        client.enable_v6(Ipv6Addr::LOCALHOST).unwrap();
        let socket = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let mut grant = vec![0u8; 67];
        grant[..5].copy_from_slice(b"HDP1\x06");
        grant[6] = 2;
        grant[17..19].copy_from_slice(&socket.local_addr().unwrap().port().to_be_bytes());
        grant[19..35].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        grant[35..51].fill(3);
        grant[51..].fill(4);
        client.control(&grant, 1);
        assert_eq!(client.diagnostics(1, 8), vec![2]);
        let hello = client.tick(2).into_iter().find(|m| m[4] == 1).unwrap();
        assert_eq!(&hello[11..], &Ipv6Addr::LOCALHOST.octets());
        let mut buf = [0; 80];
        let (n, source) = socket.recv_from(&mut buf).unwrap();
        assert_eq!(source.port(), word(&hello, 5));
        assert_eq!(n, 49);
        assert_eq!(&buf[..5], b"HDP1\x08");
        client.control(b"HDP1\x07\x00\x02", 3);
        grant[4] = 12;
        grant.extend([0, 0x20, 0x00, b'a', b'l', b'l']);
        client.control(&grant, 4);
        assert_eq!(client.diagnostics(4, 9), vec![2]);
        assert!(client.diagnostics(4, 8).is_empty());
        assert!(client.diagnostics(8200, 9).is_empty());
    }
}
