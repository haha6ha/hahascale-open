//! One outstanding probe per validated, same-account selection.
use super::{icmp, invalid};
use serde_json::{json, Value};
use std::io;

pub struct Ping {
    local: u16,
    pub peer: u16,
    serial: u64,
    limit: u64,
    sent: u64,
    received: u64,
    sum: u64,
    id: [u8; 2],
    sent_at: u64,
    pending: Option<Vec<u8>>,
}
impl Ping {
    pub fn new(local: u16, peer: u16, serial: u64, limit: u64) -> io::Result<Self> {
        if !matches!(limit, 0 | 10 | 30 | 100) || local == peer || !(1..65534).contains(&peer) {
            return Err(invalid());
        }
        let mut id = [0; 2];
        getrandom::getrandom(&mut id).map_err(|_| invalid())?;
        Ok(Self {
            local,
            peer,
            serial,
            limit,
            sent: 0,
            received: 0,
            sum: 0,
            id,
            sent_at: 0,
            pending: None,
        })
    }
    pub fn done(&self) -> bool {
        self.limit > 0 && self.sent >= self.limit && self.pending.is_none()
    }
    pub fn next(&mut self, now: u64) -> io::Result<Option<Vec<u8>>> {
        if self.pending.is_some()
            || self.done()
            || (self.sent > 0 && now.saturating_sub(self.sent_at) < 1000)
        {
            return Ok(None);
        }
        let mut p = vec![0; 60];
        p[0] = 0x45;
        p[3] = 60;
        p[6] = 0x40;
        p[8] = 64;
        p[9] = 1;
        p[12..14].copy_from_slice(&[10, 203]);
        p[14..16].copy_from_slice(&self.local.to_be_bytes());
        p[16..18].copy_from_slice(&[10, 203]);
        p[18..20].copy_from_slice(&self.peer.to_be_bytes());
        p[20] = 8;
        p[24..26].copy_from_slice(&self.id);
        self.sent += 1;
        p[26..28].copy_from_slice(&(self.sent as u16).to_be_bytes());
        getrandom::getrandom(&mut p[28..]).map_err(|_| invalid())?;
        icmp::finish(&mut p);
        self.sent_at = now;
        self.pending = Some(p.clone());
        Ok(Some(p))
    }
    fn record(&mut self, delay: Option<u64>) -> Value {
        self.pending = None;
        if let Some(ms) = delay {
            self.received += 1;
            self.sum += ms;
        }
        json!({"event":"ping","serial":self.serial,"sent":self.sent,"received":self.received,"delay":delay,"sum":self.sum,"done":self.done()})
    }
    pub fn timeout(&mut self, now: u64) -> Option<Value> {
        if self.pending.is_some() && now.saturating_sub(self.sent_at) >= 2000 {
            Some(self.record(None))
        } else {
            None
        }
    }
    pub fn receive(&mut self, p: &[u8], now: u64) -> Option<Value> {
        let elapsed = now.saturating_sub(self.sent_at);
        let request = self.pending.as_ref()?;
        if elapsed > 2000
            || icmp::echo_peer(p, self.local) != Some(self.peer)
            || p[20] != 0
            || p[24..] != request[24..]
        {
            return None;
        }
        Some(self.record(Some(elapsed)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ping_binds_peer_payload_sequence_and_deadline() {
        let mut ping = Ping::new(1, 2, 17, 10).unwrap();
        let p = ping.next(0).unwrap().unwrap();
        assert_eq!(p.len(), 60);
        let reply = icmp::reply(&p);
        assert_eq!(icmp::echo_peer(&reply, 1), Some(2));
        let mut wrong = reply.clone();
        wrong[59] ^= 1;
        icmp::finish(&mut wrong);
        assert!(ping.receive(&wrong, 1).is_none());
        assert_eq!(ping.receive(&reply, 10).unwrap()["delay"], 10);
        assert!(ping.receive(&reply, 11).is_none());
        assert!(ping.next(900).unwrap().is_none());
        for seq in 2..=10 {
            let start = seq * 2500;
            ping.next(start).unwrap().unwrap();
            assert!(ping.timeout(start + 1999).is_none());
            assert!(ping.timeout(start + 2000).unwrap()["delay"].is_null());
        }
        assert!(ping.done());
        assert!(ping.next(50000).unwrap().is_none());
    }
}
