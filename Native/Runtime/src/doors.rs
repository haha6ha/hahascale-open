//! Connections of the own devices to ports that this program answers itself.
//!
//! The system never sees them. So nothing listens on this device, its firewall
//! needs no opening, and programs on this device cannot pretend to be another one.
use crate::provider::Gateway;
use hahascale_core::mesh_peer;
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::TcpStream,
    sync::Arc,
};

const FRESH_MS: u64 = 90_000;
const ACTIVE_MS: u64 = 64;
const QUIET_MS: u64 = 330_000;
const GUESTS: usize = 64;

/// Gets each connection, the port and the number of the device. Must not block.
pub type Serve = Arc<dyn Fn(TcpStream, u16, u16) + Send + Sync>;

struct Guest {
    io: Gateway,
    until: u64,
}
#[derive(Default)]
pub(crate) struct Doors {
    ports: BTreeSet<u16>,
    serve: Option<Serve>,
    own: BTreeSet<u16>,
    fresh_until: u64,
    guests: BTreeMap<u16, Guest>,
    active_until: u64,
}
impl Doors {
    pub fn members(&mut self, own: &[u16], at: u64) {
        self.own = own.iter().copied().collect();
        self.fresh_until = at + FRESH_MS;
        self.prune(at);
    }
    /// Closing a port ends its connections.
    pub fn set(&mut self, ports: &[u16], serve: Serve) {
        self.ports = ports.iter().copied().collect();
        self.serve = Some(serve);
        for guest in self.guests.values_mut() {
            guest.io.keep_ports(&self.ports);
        }
    }
    pub fn active(&self, at: u64) -> bool {
        at < self.active_until
    }
    pub fn guests(&self) -> usize {
        self.guests.len()
    }
    fn prune(&mut self, at: u64) {
        let (own, fresh) = (&self.own, at < self.fresh_until);
        self.guests.retain(|peer, g| fresh && own.contains(peer) && at < g.until);
    }
    /// Whether a packet from the mesh was for one of the ports.
    pub fn incoming(&mut self, p: &[u8], slot: u16, at: u64) -> bool {
        // This also checks the lengths.
        let Some(peer) = mesh_peer(p, slot, false) else { return false };
        let (proto, h) = if p[0] >> 4 == 6 { (p[6], 40) } else { (p[9], 20) };
        let port = u16::from_be_bytes([p[h + 2], p[h + 3]]);
        if proto != 6 || !self.ports.contains(&port) || at >= self.fresh_until || !self.own.contains(&peer) {
            return false;
        }
        let Some(serve) = self.serve.clone() else { return false };
        if self.guests.len() >= GUESTS && !self.guests.contains_key(&peer) {
            return true;
        }
        self.active_until = at + ACTIVE_MS;
        let guest = self.guests.entry(peer).or_insert_with(|| Guest { io: Gateway::new(), until: 0 });
        guest.until = at + QUIET_MS;
        guest.io.answer(p, at, || {
            let (here, there) = pair()?;
            serve(there, port, peer);
            Ok(here)
        });
        true
    }
    pub fn poll(&mut self, at: u64) -> Vec<Vec<u8>> {
        self.prune(at);
        let out: Vec<_> = self.guests.values_mut().flat_map(|g| g.io.poll(at)).collect();
        if !out.is_empty() {
            self.active_until = at + ACTIVE_MS;
        }
        out
    }
}

/// Two ends of one connection inside this program.
#[cfg(unix)]
pub fn pair() -> io::Result<(TcpStream, TcpStream)> {
    use std::os::{fd::OwnedFd, unix::net::UnixStream};
    let (a, b) = UnixStream::pair()?;
    // Only calls that both kinds of sockets have are used on them.
    Ok((OwnedFd::from(a).into(), OwnedFd::from(b).into()))
}
#[cfg(not(unix))]
pub fn pair() -> io::Result<(TcpStream, TcpStream)> {
    let door = std::net::TcpListener::bind("127.0.0.1:0")?;
    let a = TcpStream::connect(door.local_addr()?)?;
    let own = a.local_addr()?;
    // Another program may have found the port in the meantime.
    for _ in 0..16 {
        let (b, from) = door.accept()?;
        if from == own {
            a.set_nodelay(true)?;
            b.set_nodelay(true)?;
            return Ok((a, b));
        }
    }
    Err(io::ErrorKind::ConnectionAborted.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        thread,
        time::Duration,
    };
    /// A device that connects through its own gateway, as a subnet would.
    #[test]
    fn a_connection_reaches_the_program_and_names_its_device() {
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = calls.clone();
        let serve: Serve = Arc::new(move |mut link, port, peer| {
            seen.lock().unwrap().push((port, peer));
            thread::spawn(move || {
                let mut data = [0; 5];
                link.read_exact(&mut data).unwrap();
                link.write_all(b"well ").unwrap();
                link.write_all(&data).unwrap();
            });
        });
        let mut d = Doors::default();
        d.set(&[80], serve);
        let syn = segment(80, 1, 0, 2, b"");
        assert!(!d.incoming(&syn, 3, 0), "no members yet");
        d.members(&[5], 0);
        assert!(!d.incoming(&syn, 3, 0), "a stranger");
        d.members(&[4], 0);
        assert!(!d.incoming(&segment(81, 1, 0, 2, b""), 3, 0) && d.incoming(&syn, 3, 0));
        let ack = d.poll(1).into_iter().find(|p| p[33] == 0x12).unwrap();
        assert_eq!((mesh_peer(&ack, 3, true), calls.lock().unwrap().as_slice()), (Some(4), &[(80, 4)][..]));
        let next = u32::from_be_bytes(ack[24..28].try_into().unwrap()).wrapping_add(1);
        d.incoming(&segment(80, 2, next, 0x18, b"hello"), 3, 2);
        let mut got = Vec::new();
        for at in 3..400 {
            got.extend(d.poll(at).into_iter().flat_map(|p| p[40..].to_vec()));
            if got.len() >= 10 {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(got, b"well hello");
        d.set(&[], Arc::new(|_, _, _| ()));
        assert!(!d.incoming(&syn, 3, 400));
        assert!(d.poll(401).iter().any(|p| p[33] & 4 != 0), "told that it is over");
    }
    fn segment(port: u16, seq: u32, ack: u32, flags: u8, data: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 40 + data.len() as u8, 0, 0, 0x40, 0, 64, 6, 0, 0, 10, 203, 0, 4, 10, 203, 0, 3, 200, 0];
        p.extend(port.to_be_bytes());
        p.extend(seq.to_be_bytes());
        p.extend(ack.to_be_bytes());
        p.extend([0x50, flags, 255, 255, 0, 0, 0, 0]);
        p.extend(data);
        let sum = crate::provider::checksum(&p[..20], 0);
        p[10..12].copy_from_slice(&sum);
        let sum = crate::provider::checksum(&p[12..], 6 + 20 + data.len() as u32);
        p[36..38].copy_from_slice(&sum);
        p
    }
}
