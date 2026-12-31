//! RFC 6455 client framing over a byte stream that the host owns. The host
//! connects, checks the certificate and moves opaque bytes in both directions.
//! No socket, name lookup or TLS state exists here.
use sha1::{Digest, Sha1};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
};

const LIMIT: usize = 2048;
/// Leave further datagrams in the adapter until the writer catches up.
const BUSY: usize = 64 * 1024;
const MAX_QUEUE: usize = 512 * 1024;
const MAX_BATCH: usize = 64;

fn bad() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::getrandom(&mut bytes).map_err(|_| io::ErrorKind::Other)?;
    Ok(bytes)
}
fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for part in bytes.chunks(3) {
        let at = |i: usize| u32::from(part.get(i).copied().unwrap_or(0));
        let n = at(0) << 16 | at(1) << 8 | at(2);
        for i in 0..4 {
            out.push(if i <= part.len() {
                TABLE[(n >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    out
}
fn answer(key: &str) -> String {
    let mut hash = Sha1::new();
    hash.update(key.as_bytes());
    hash.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64(&hash.finalize())
}

/// Accept only the exact upgrade that was requested, without extensions.
fn upgraded(head: &str, expected: &str) -> bool {
    let mut lines = head.split("\r\n");
    if !lines.next().is_some_and(|v| v.starts_with("HTTP/1.1 101 ")) {
        return false;
    }
    let (mut upgrade, mut connection, mut accept) = (0, false, 0);
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return false;
        };
        let value = value.trim();
        if name.is_empty()
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+.^_|~-".contains(&c))
        {
            return false;
        }
        match name.to_ascii_lowercase().as_str() {
            "upgrade" if value.eq_ignore_ascii_case("websocket") => upgrade += 1,
            "connection" => {
                connection |= value
                    .split(',')
                    .any(|v| v.trim().eq_ignore_ascii_case("upgrade"))
            }
            "sec-websocket-accept" if value == expected => accept += 1,
            "upgrade"
            | "sec-websocket-accept"
            | "sec-websocket-extensions"
            | "sec-websocket-protocol"
            | "transfer-encoding" => return false,
            _ => (),
        }
    }
    upgrade == 1 && connection && accept == 1
}

pub struct Channel {
    pub slot: u16,
    pub local: Ipv4Addr,
    pub local6: Option<Ipv6Addr>,
    pub remote: Option<Ipv4Addr>,
    expected: Option<String>,
    inbox: Vec<u8>,
    outbox: Vec<u8>,
    partial: Option<Vec<u8>>,
    more: bool,
}

impl Channel {
    /// Queues the upgrade request. The host has already verified the peer.
    pub fn new(authority: &str, token: &str, slot: u16) -> io::Result<Self> {
        if !super::hex(token, 64)
            || !(1..65534).contains(&slot)
            || !(1..=280).contains(&authority.len())
            || !authority.bytes().all(|c| c.is_ascii_graphic())
        {
            return Err(bad());
        }
        let key = base64(&random::<16>()?);
        let request = format!(
            "GET /api/tunnel/socket HTTP/1.1\r\nHost: {authority}\r\nConnection: Upgrade\r\n\
             Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\
             Authorization: Bearer {token}\r\n\r\n"
        );
        Ok(Self {
            slot,
            local: Ipv4Addr::UNSPECIFIED,
            local6: None,
            remote: None,
            expected: Some(answer(&key)),
            inbox: Vec::new(),
            outbox: request.into_bytes(),
            partial: None,
            more: false,
        })
    }
    #[cfg(unix)]
    pub(crate) fn fd(&self) -> i32 {
        -1
    }
    pub fn feed(&mut self, bytes: &[u8]) {
        self.inbox.extend_from_slice(bytes);
    }
    /// The reader must wait while this many undecoded bytes are held.
    pub fn full(&self) -> bool {
        self.inbox.len() >= 256 * 1024
    }
    /// The last batch ended before the received data did.
    pub fn more(&self) -> bool {
        self.more
    }
    pub fn take(&mut self, max: usize) -> Vec<u8> {
        let n = max.min(self.outbox.len());
        self.outbox.drain(..n).collect()
    }
    pub fn pending(&self) -> usize {
        self.outbox.len()
    }

    fn frame(&mut self, opcode: u8, data: &[u8]) -> io::Result<()> {
        if data.len() > LIMIT || self.outbox.len() > MAX_QUEUE {
            return Err(bad());
        }
        let mask = random::<4>()?;
        self.outbox.push(0x80 | opcode);
        if data.len() < 126 {
            self.outbox.push(0x80 | data.len() as u8);
        } else {
            self.outbox.push(0x80 | 126);
            self.outbox
                .extend_from_slice(&(data.len() as u16).to_be_bytes());
        }
        self.outbox.extend_from_slice(&mask);
        self.outbox
            .extend(data.iter().zip(mask.iter().cycle()).map(|(a, b)| a ^ b));
        Ok(())
    }
    pub fn can_send_packet(&self) -> bool {
        self.outbox.len() < BUSY
    }
    pub fn send_packet(&mut self, data: Vec<u8>) -> io::Result<bool> {
        if !self.can_send_packet() {
            return Ok(false);
        }
        self.send(data)?;
        Ok(true)
    }
    pub fn send(&mut self, data: Vec<u8>) -> io::Result<()> {
        if !(1..=hahascale_core::secure::RELAY_FRAME_MAX).contains(&data.len()) {
            return Err(bad());
        }
        self.frame(2, &data)
    }

    fn upgrade(&mut self) -> io::Result<bool> {
        let Some(expected) = &self.expected else {
            return Ok(true);
        };
        let end = self.inbox.windows(4).position(|v| v == b"\r\n\r\n");
        let Some(end) = end.filter(|n| *n <= 8192) else {
            return if self.inbox.len() > 8192 {
                Err(bad())
            } else {
                Ok(false)
            };
        };
        let head = std::str::from_utf8(&self.inbox[..end]).map_err(|_| bad())?;
        if !upgraded(head, expected) {
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
        self.inbox.drain(..end + 4);
        self.expected = None;
        Ok(true)
    }

    /// One complete frame at `at`, or None until more bytes arrive.
    fn next(&self, at: usize) -> io::Result<Option<(u8, bool, usize, usize)>> {
        let p = &self.inbox[at..];
        if p.len() < 2 {
            return Ok(None);
        }
        let (fin, opcode, size) = (p[0] & 0x80 != 0, p[0] & 15, usize::from(p[1]));
        // No reserved bits, server masks or 64-bit lengths.
        if p[0] & 0x70 != 0 || size >= 127 {
            return Err(bad());
        }
        if opcode >= 8 && (!fin || opcode > 10 || size > 125) {
            return Err(bad());
        }
        let (start, size) = if size == 126 {
            if p.len() < 4 {
                return Ok(None);
            }
            let size = usize::from(u16::from_be_bytes([p[2], p[3]]));
            if !(126..=LIMIT).contains(&size) {
                return Err(bad());
            }
            (4, size)
        } else {
            (2, size)
        };
        Ok((p.len() >= start + size).then_some((opcode, fin, at + start, at + start + size)))
    }
    fn messages(&mut self, limit: usize) -> io::Result<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        self.more = false;
        if !self.upgrade()? {
            return Ok(out);
        }
        let mut at = 0;
        while let Some((opcode, fin, from, to)) = self.next(at)? {
            if out.len() == limit {
                self.more = true;
                break;
            }
            at = to;
            let data = self.inbox[from..to].to_vec();
            match opcode {
                8 => {
                    let _ = self.frame(8, &data);
                    return Err(if data.starts_with(&1008u16.to_be_bytes()) {
                        io::ErrorKind::PermissionDenied.into()
                    } else {
                        io::ErrorKind::ConnectionAborted.into()
                    });
                }
                9 => self.frame(10, &data)?,
                10 => (),
                _ => {
                    let first = self.partial.is_none();
                    if opcode != if first { 2 } else { 0 } {
                        return Err(bad());
                    }
                    let mut whole = self.partial.take().unwrap_or_default();
                    whole.extend_from_slice(&data);
                    if whole.len() > LIMIT {
                        return Err(bad());
                    }
                    if fin {
                        out.push(whole);
                    } else {
                        self.partial = Some(whole);
                    }
                }
            }
        }
        self.inbox.drain(..at);
        Ok(out)
    }
    /// The first message identifies the tunnel. Later frames stay queued.
    pub fn greeting(&mut self) -> io::Result<Option<Vec<u8>>> {
        Ok(self.messages(1)?.pop())
    }
    /// The controller probes this connection. The host enforces its read timeout.
    pub fn read(&mut self, _: u64) -> io::Result<Vec<Vec<u8>>> {
        let frames = self.messages(MAX_BATCH)?;
        if frames
            .iter()
            .any(|p| !(1..=hahascale_core::secure::RELAY_FRAME_MAX).contains(&p.len()))
        {
            return Err(bad());
        }
        Ok(frames)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn open() -> Channel {
        let mut c = Channel::new("example.test", &"a".repeat(64), 7).unwrap();
        let request = String::from_utf8(c.take(4096)).unwrap();
        let key = request
            .split("Sec-WebSocket-Key: ")
            .nth(1)
            .unwrap()
            .split("\r\n")
            .next()
            .unwrap();
        c.feed(
            format!(
                "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\n\
                 Connection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                answer(key)
            )
            .as_bytes(),
        );
        c
    }
    #[test]
    fn handshake_matches_the_rfc_vector_and_rejects_changes() {
        let accept = answer("dGhlIHNhbXBsZSBub25jZQ==");
        assert_eq!(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        let good = format!(
            "HTTP/1.1 101 OK\r\nUpgrade: WebSocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}"
        );
        assert!(upgraded(&good, &accept));
        for bad in [
            good.replace("101", "200"),
            good.replace("s3p", "S3p"),
            good.replace("Upgrade: WebSocket\r\n", ""),
            format!("{good}\r\nSec-WebSocket-Extensions: x"),
            format!("{good}\r\nUpgrade: websocket"),
            format!("{good}\r\nbroken"),
        ] {
            assert!(!upgraded(&bad, &accept), "{bad}");
        }
        assert!(Channel::new("a b", &"a".repeat(64), 7).is_err());
        assert!(Channel::new("a\r\n", &"a".repeat(64), 7).is_err());
        assert!(Channel::new("a", "token", 7).is_err());
        let mut endless = Channel::new("a", &"a".repeat(64), 7).unwrap();
        endless.feed(&[b'x'; 9000]);
        assert!(endless.greeting().is_err());
    }
    #[test]
    fn frames_survive_any_split_and_keep_order() {
        let mut stream = vec![
            0x82, 2, b'h', b'i', 0x02, 1, b'a', 0x89, 1, b'p', 0x80, 1, b'b',
        ];
        stream.extend([0x82, 126, 1, 0]);
        stream.extend([9; 256]);
        let mut c = open();
        assert_eq!(c.greeting().unwrap(), None);
        let mut got = vec![];
        for b in stream {
            c.feed(&[b]);
            got.extend(c.read(0).unwrap());
        }
        assert_eq!(got, [b"hi".to_vec(), b"ab".to_vec(), vec![9; 256]]);
        let pong = c.take(100);
        assert_eq!(pong[..2], [0x8a, 0x81]);
        assert_eq!(pong[6] ^ pong[2], b'p');
        c.send(vec![5; 200]).unwrap();
        let sent = c.take(1000);
        assert_eq!(sent[..4], [0x82, 0xfe, 0, 200]);
        assert!((0..200).all(|i| sent[8 + i] ^ sent[4 + i % 4] == 5));
    }
    #[test]
    fn malformed_frames_and_closure_end_the_connection() {
        for bytes in [
            &[0xc2, 1, 0][..],
            &[0x82, 0x81, 0, 0, 0, 0, 0],
            &[0x82, 127],
            &[0x82, 126, 0, 5],
            &[0x82, 126, 9, 0],
            &[0x81, 1, 0],
            &[0x80, 1, 0],
            &[0x09, 0],
            &[0x8b, 0],
        ] {
            let mut c = open();
            c.feed(bytes);
            assert!(c.read(0).is_err(), "{bytes:?}");
        }
        for (code, kind) in [
            (1000u16, io::ErrorKind::ConnectionAborted),
            (1008, io::ErrorKind::PermissionDenied),
        ] {
            let mut c = open();
            c.feed(&[0x88, 2]);
            c.feed(&code.to_be_bytes());
            assert_eq!(c.read(0).unwrap_err().kind(), kind);
            assert_eq!(c.take(9)[..2], [0x88, 0x82]);
        }
    }
    #[test]
    fn a_slow_writer_sheds_packets_but_not_protocol_messages() {
        let mut c = open();
        while c.send_packet(vec![1; 1328]).unwrap() {}
        let held = c.pending();
        assert!((BUSY..BUSY + 2048).contains(&held));
        c.send(vec![1; 48]).unwrap();
        assert!(c.pending() > held);
        c.take(held);
        assert!(c.send_packet(vec![1]).unwrap());
        for _ in 0..70 {
            c.feed(&[0x82, 1, 1]);
        }
        assert_eq!(c.read(0).unwrap().len(), 64);
        assert!(c.more());
        assert_eq!(c.read(0).unwrap().len(), 6);
        assert!(!c.more());
    }
}
