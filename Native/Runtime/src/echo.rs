//! Own devices use ICMP. Shared devices use only their existing authorized
//! handshake or authenticated UDP reachability checks, independent of Wintun.
use super::{
    grants::{Directory, Identity},
    invalid, Runtime,
};
use std::io;

fn sum(data: &[u8]) -> u16 {
    let mut n = 0u32;
    for chunk in data.chunks(2) {
        n += u16::from_be_bytes([chunk[0], *chunk.get(1).unwrap_or(&0)]) as u32;
    }
    while n > 65535 {
        n = (n >> 16) + (n & 65535)
    }
    !(n as u16)
}

fn seal(p: &mut [u8]) {
    p[8] = 64;
    for (start, end, index) in [(0, 20, 10), (20, p.len(), 22)] {
        p[index..index + 2].fill(0);
        let value = sum(&p[start..end]);
        p[index..index + 2].copy_from_slice(&value.to_be_bytes());
    }
}

fn valid(p: &[u8], kind: u8) -> bool {
    (28..=1280).contains(&p.len())
        && p[0] == 0x45
        && p[9] == 1
        && p[20] == kind
        && p[21] == 0
        && sum(&p[..20]) == 0
        && sum(&p[20..]) == 0
}

pub fn reply(p: &[u8]) -> Option<Vec<u8>> {
    if !valid(p, 8) {
        return None;
    }
    let mut answer = p.to_vec();
    answer[12..20].rotate_left(4);
    answer[20] = 0;
    seal(&mut answer);
    Some(answer)
}

enum Mode {
    Own,
    Exit(Identity),
    Service,
}
#[derive(Clone)]
pub enum Probe {
    Echo(Vec<u8>),
    Exit(u16),
    Service,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Reply(u64),
    Timeout,
    Stop,
}

pub struct Ping {
    pub peer: u16,
    mode: Mode,
    limit: u64,
    suffix: String,
    count: u64,
    received: u64,
    total: u64,
    min: u64,
    max: u64,
    start: u64,
    pending: Option<Probe>,
}
impl Ping {
    pub fn new(peer: u16, count: &str, seq: Option<&&str>, at: u64) -> io::Result<Self> {
        if !matches!(count, "0" | "10" | "30" | "100") {
            return Err(invalid());
        }
        let suffix = match seq {
            Some(s) if (1..=19).contains(&s.len()) && s.bytes().all(|v| v.is_ascii_digit()) => {
                format!("\t{s}")
            }
            Some(_) => return Err(invalid()),
            None => String::new(),
        };
        Ok(Self {
            peer,
            mode: Mode::Own,
            limit: count.parse().map_err(|_| invalid())?,
            suffix,
            count: 0,
            received: 0,
            total: 0,
            min: 0,
            max: 0,
            start: at,
            pending: None,
        })
    }
    pub fn shared(&mut self, grant: Option<Identity>) {
        self.mode = grant.map_or(Mode::Service, Mode::Exit);
    }
    pub fn authorized(&self, auth: &Directory, rt: &Runtime, at: u64, wall: u64) -> bool {
        match &self.mode {
            Mode::Own => auth.own(self.peer, at),
            Mode::Exit(grant) => auth.host(self.peer, at, wall) == Some(grant),
            Mode::Service => rt.shared_probe(self.peer).is_some(),
        }
    }
    pub fn poll(&mut self, own: u16, at: u64, next: &mut u64) -> io::Result<Option<Probe>> {
        if at < *next || self.pending.is_some() {
            return Ok(None);
        }
        let probe = match self.mode {
            Mode::Own => Probe::Echo(self.echo(own)?),
            Mode::Exit(_) => Probe::Exit(self.peer),
            Mode::Service => Probe::Service,
        };
        self.start = at;
        *next = at + 500;
        self.pending = Some(probe.clone());
        Ok(Some(probe))
    }
    fn echo(&self, own: u16) -> io::Result<Vec<u8>> {
        let mut packet = vec![0u8; 60];
        packet[0] = 0x45;
        packet[3] = 60;
        packet[6] = 0x40;
        packet[9] = 1;
        packet[12..14].copy_from_slice(&[10, 203]);
        packet[14..16].copy_from_slice(&own.to_be_bytes());
        packet[16..18].copy_from_slice(&[10, 203]);
        packet[18..20].copy_from_slice(&self.peer.to_be_bytes());
        packet[20] = 8;
        getrandom::getrandom(&mut packet[24..]).map_err(|_| invalid())?;
        packet[26..28].copy_from_slice(&((self.count + 1) as u16).to_be_bytes());
        seal(&mut packet);
        Ok(packet)
    }
    /// Attempts, replies, average, shortest and longest round trip.
    pub fn totals(&self) -> [u64; 5] {
        let avg = (self.total + self.received / 2)
            .checked_div(self.received)
            .unwrap_or(0);
        [self.count, self.received, avg, self.min, self.max]
    }
    pub fn stalled(&self, at: u64) -> bool {
        at.saturating_sub(self.start) > 7000
    }
    pub fn timeout(&self, at: u64) -> bool {
        self.pending.is_some() && at.saturating_sub(self.start) >= 2000
    }
    pub fn result(&self, rt: &Runtime, at: u64) -> Option<Outcome> {
        if self.timeout(at) {
            return Some(Outcome::Timeout);
        }
        match self.pending.as_ref()? {
            Probe::Exit(peer) if rt.exit_probe_answered(*peer) => {
                Some(Outcome::Reply(at.saturating_sub(self.start)))
            }
            Probe::Service => self.direct_result(rt.shared_probe(self.peer)?),
            _ => None,
        }
    }
    fn direct_result(&self, (sent, elapsed): (u64, u64)) -> Option<Outcome> {
        // Never reuse an earlier periodic ACK, or count waiting for the next
        // periodic transmission as network latency.
        (sent >= self.start).then_some(Outcome::Reply(elapsed))
    }
    pub fn echo_result(&self, p: &[u8], at: u64) -> Option<Outcome> {
        let Probe::Echo(request) = self.pending.as_ref()? else {
            return None;
        };
        (valid(p, 0)
            && p[12..16] == request[16..20]
            && p[16..20] == request[12..16]
            && p[24..] == request[24..])
            .then_some(Outcome::Reply(at.saturating_sub(self.start)))
    }
    pub fn complete(&mut self, outcome: Outcome) -> (String, bool) {
        let mut last = -1;
        let stop = outcome == Outcome::Stop;
        if !stop {
            if let Outcome::Reply(elapsed) = outcome {
                let d = elapsed.max(1);
                self.received += 1;
                self.total += d;
                self.max = self.max.max(d);
                self.min = if self.min == 0 { d } else { self.min.min(d) };
                last = d as i64;
            }
            self.count += 1;
            self.pending = None;
        }
        let avg = (self.total + self.received / 2)
            .checked_div(self.received)
            .unwrap_or(0);
        let end = stop || self.limit == self.count;
        let path = match self.mode {
            Mode::Own => "",
            Mode::Exit(_) => "\tRELAY",
            Mode::Service => "\tDIRECT",
        };
        (
            format!(
                "PING\t{}\t{}\t{}\t{}\t{}\t{}\t{}{}{path}",
                self.count,
                self.received,
                avg,
                self.min,
                self.max,
                last,
                u8::from(end),
                self.suffix
            ),
            end,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ping_echo_and_timeout() {
        let mut p = Ping::new(2, "10", Some(&"123"), 0).unwrap();
        let mut next = 0;
        let Some(Probe::Echo(request)) = p.poll(1, 0, &mut next).unwrap() else {
            panic!()
        };
        assert_eq!(request.len() - 28, 32);
        let answer = reply(&request).unwrap();
        let outcome = p.echo_result(&answer, 42).unwrap();
        let mut stale = answer.clone();
        stale[28] ^= 1;
        seal(&mut stale);
        assert!(p.echo_result(&stale, 42).is_none());
        assert_eq!(
            p.complete(outcome),
            ("PING\t1\t1\t42\t42\t42\t42\t0\t123".into(), false)
        );
        assert!(p.poll(1, 100, &mut next).unwrap().is_none());
        p.poll(1, 501, &mut next).unwrap().unwrap();
        assert!(p.timeout(2501));
        assert_eq!(
            p.complete(Outcome::Timeout).0,
            "PING\t2\t1\t42\t42\t42\t-1\t0\t123"
        );
        assert_eq!(
            p.complete(Outcome::Stop).0,
            "PING\t2\t1\t42\t42\t42\t-1\t1\t123"
        );
    }
    #[test]
    fn shared_probes_never_construct_icmp_or_count_old_udp_replies() {
        let mut p = Ping::new(2, "10", Some(&"456"), 100).unwrap();
        p.shared(None);
        let mut next = 0;
        assert!(matches!(
            p.poll(1, 100, &mut next).unwrap(),
            Some(Probe::Service)
        ));
        assert!(p.direct_result((99, 33)).is_none());
        let received = p.direct_result((1100, 17)).unwrap();
        assert_eq!(
            p.complete(received).0,
            "PING\t1\t1\t17\t17\t17\t17\t0\t456\tDIRECT"
        );
        let mut d = Directory::default();
        d.update(&["BEGIN"], 1, 100).unwrap();
        d.update(&["E,10.203.0.2,0123456789abcdef01234567,1,-"], 1, 100)
            .unwrap();
        d.update(&["END"], 1, 100).unwrap();
        let mut p = Ping::new(2, "10", Some(&"789"), 200).unwrap();
        p.shared(d.host(2, 200, 200).cloned());
        assert!(matches!(
            p.poll(1, 200, &mut 0).unwrap(),
            Some(Probe::Exit(2))
        ));
        assert_eq!(
            p.complete(Outcome::Timeout).0,
            "PING\t1\t0\t0\t0\t0\t-1\t0\t789\tRELAY"
        );
    }
}
