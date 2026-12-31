//! The few rtnetlink requests this helper needs. Every change is acknowledged.
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

const RTM_NEWLINK: u16 = 16;
const RTM_NEWADDR: u16 = 20;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const RTM_GETRULE: u16 = 34;
const REQUEST: u16 = 1;
const ACK: u16 = 4;
const DUMP: u16 = 0x300;
const CREATE: u16 = 0x400;
const EXCL: u16 = 0x200;
const STATIC: u8 = 4;
const UNICAST: u8 = 1;
const THROW: u8 = 9;
const NOWHERE: u8 = 255;
const LINK: u8 = 253;
pub const MAIN: u32 = 254;

pub struct Netlink {
    socket: OwnedFd,
    serial: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Prefix {
    pub net: IpAddr,
    pub len: u8,
}
impl Prefix {
    pub const fn new(net: IpAddr, len: u8) -> Self {
        Self { net, len }
    }
    fn bits(ip: IpAddr) -> (u8, u128) {
        match ip {
            IpAddr::V4(v) => (32, u32::from(v) as u128),
            IpAddr::V6(v) => (128, u128::from(v)),
        }
    }
    pub fn overlaps(&self, other: &Self) -> bool {
        let ((width, a), (other_width, b)) = (Self::bits(self.net), Self::bits(other.net));
        let shared = self.len.min(other.len);
        width == other_width && (shared == 0 || (a ^ b) >> (width - shared) == 0)
    }
}
fn family(v6: bool) -> u8 {
    (if v6 { libc::AF_INET6 } else { libc::AF_INET }) as u8
}
fn octets(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v) => v.octets().to_vec(),
        IpAddr::V6(v) => v.octets().to_vec(),
    }
}
fn ip(data: &[u8]) -> Option<IpAddr> {
    match data.len() {
        4 => <[u8; 4]>::try_from(data).ok().map(IpAddr::from),
        16 => <[u8; 16]>::try_from(data).ok().map(IpAddr::from),
        _ => None,
    }
}
fn word(data: &[u8]) -> Option<u32> {
    data.try_into().ok().map(u32::from_ne_bytes)
}
fn attribute(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    out.extend(((data.len() + 4) as u16).to_ne_bytes());
    out.extend(kind.to_ne_bytes());
    out.extend(data);
    out.resize(out.len().next_multiple_of(4), 0);
}
fn number(out: &mut Vec<u8>, kind: u16, value: u32) {
    attribute(out, kind, &value.to_ne_bytes());
}
fn attributes(mut data: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while data.len() >= 4 {
        let len = u16::from_ne_bytes([data[0], data[1]]) as usize;
        if len < 4 || len > data.len() {
            break;
        }
        let kind = u16::from_ne_bytes([data[2], data[3]]) & 0x3fff;
        out.push((kind, &data[4..len]));
        data = &data[len.next_multiple_of(4).min(data.len())..];
    }
    out
}

pub struct Route {
    pub to: Prefix,
    pub table: u32,
    /// Interface, source and MTU. None is a "throw" route: continue with the
    /// next policy rule.
    pub via: Option<(u32, IpAddr, u32)>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub v6: bool,
    pub priority: u32,
    pub table: u32,
    pub from: Option<IpAddr>,
    /// Ignore a default route in this table and continue.
    pub skip_default: bool,
}
pub struct Seen {
    pub to: Prefix,
    pub table: u32,
    pub link: u32,
}

impl Netlink {
    pub fn open() -> io::Result<Self> {
        // SAFETY: a new descriptor, immediately owned. A receive timeout keeps
        // an unexpected kernel reply from blocking cleanup forever.
        unsafe {
            let fd = libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            );
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let socket = OwnedFd::from_raw_fd(fd);
            let limit = libc::timeval {
                tv_sec: 5,
                tv_usec: 0,
            };
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&limit as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as _,
            );
            Ok(Self { socket, serial: 0 })
        }
    }

    fn exchange(&mut self, kind: u16, flags: u16, body: &[u8]) -> io::Result<Vec<(u16, Vec<u8>)>> {
        self.serial += 1;
        let mut msg = Vec::with_capacity(16 + body.len());
        msg.extend(((16 + body.len()) as u32).to_ne_bytes());
        msg.extend(kind.to_ne_bytes());
        msg.extend((REQUEST | flags).to_ne_bytes());
        msg.extend(self.serial.to_ne_bytes());
        msg.extend(0u32.to_ne_bytes());
        msg.extend(body);
        let fd = self.socket.as_raw_fd();
        // SAFETY: the buffer outlives the call. Unconnected netlink sockets
        // send to the kernel.
        if unsafe { libc::send(fd, msg.as_ptr().cast(), msg.len(), 0) } != msg.len() as isize {
            return Err(io::Error::last_os_error());
        }
        let mut rows = Vec::new();
        let mut buf = vec![0u8; 65536];
        loop {
            // SAFETY: a writable buffer with its exact length.
            let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            let mut data = &buf[..n as usize];
            while data.len() >= 16 {
                let len = word(&data[..4]).unwrap_or(0) as usize;
                if len < 16 || len > data.len() {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let kind = u16::from_ne_bytes([data[4], data[5]]);
                let body = &data[16..len];
                if word(&data[8..12]) == Some(self.serial) {
                    match kind {
                        2 => {
                            let code = body.get(..4).and_then(word).unwrap_or(0) as i32;
                            return if body.len() >= 4 && code == 0 {
                                Ok(rows)
                            } else {
                                Err(io::Error::from_raw_os_error(-code))
                            };
                        }
                        3 => return Ok(rows),
                        _ => rows.push((kind, body.to_vec())),
                    }
                }
                data = &data[len.next_multiple_of(4).min(data.len())..];
            }
        }
    }
    fn change(&mut self, kind: u16, flags: u16, body: &[u8]) -> io::Result<()> {
        self.exchange(kind, ACK | flags, body).map(|_| ())
    }

    pub fn up(&mut self, link: u32, mtu: u32) -> io::Result<()> {
        let mut body = vec![0u8; 4];
        body.extend(link.to_ne_bytes());
        body.extend((libc::IFF_UP as u32).to_ne_bytes());
        body.extend((libc::IFF_UP as u32).to_ne_bytes());
        number(&mut body, 4, mtu);
        self.change(RTM_NEWLINK, 0, &body)
    }
    pub fn address(&mut self, link: u32, ip: IpAddr) -> io::Result<()> {
        let raw = octets(ip);
        // IFA_F_NODAD: a point-to-point TUN has no neighbours to ask.
        let flags = if ip.is_ipv6() { 2 } else { 0 };
        let mut body = vec![family(ip.is_ipv6()), raw.len() as u8 * 8, flags, 0];
        body.extend(link.to_ne_bytes());
        attribute(&mut body, 1, &raw);
        attribute(&mut body, 2, &raw);
        self.change(RTM_NEWADDR, CREATE | EXCL, &body)
    }
    fn target(to: &Prefix, table: u32, protocol: u8, scope: u8, kind: u8) -> Vec<u8> {
        // The table is an attribute because it can exceed one byte.
        let v6 = to.net.is_ipv6();
        let mut body = vec![family(v6), to.len, 0, 0, 0, protocol, scope, kind];
        body.extend(0u32.to_ne_bytes());
        if to.len > 0 {
            attribute(&mut body, 1, &octets(to.net));
        }
        number(&mut body, 15, table);
        body
    }
    pub fn route(&mut self, r: &Route) -> io::Result<()> {
        let body = match r.via {
            None => Self::target(&r.to, r.table, STATIC, 0, THROW),
            Some((link, source, mtu)) => {
                let scope = if source.is_ipv4() { LINK } else { 0 };
                let mut body = Self::target(&r.to, r.table, STATIC, scope, UNICAST);
                number(&mut body, 4, link);
                attribute(&mut body, 7, &octets(source));
                let mut metrics = Vec::new();
                number(&mut metrics, 2, mtu);
                attribute(&mut body, 8, &metrics);
                body
            }
        };
        self.change(RTM_NEWROUTE, CREATE | EXCL, &body)
    }
    /// Remove a route to this prefix from one table, whatever its type.
    pub fn forget(&mut self, r: &Seen) -> io::Result<()> {
        let mut body = Self::target(&r.to, r.table, 0, NOWHERE, 0);
        // An IPv6 throw route reports the loopback device.
        if r.link > 1 {
            number(&mut body, 4, r.link);
        }
        self.change(RTM_DELROUTE, 0, &body)
    }
    pub fn rule(&mut self, r: &Rule, add: bool) -> io::Result<()> {
        let source = r.from.map_or(0, |ip| if ip.is_ipv4() { 32 } else { 128 });
        // The last byte is FR_ACT_TO_TBL.
        let mut body = vec![family(r.v6), 0, source, 0, 0, 0, 0, 1];
        body.extend(0u32.to_ne_bytes());
        if let Some(ip) = r.from {
            attribute(&mut body, 2, &octets(ip));
        }
        number(&mut body, 6, r.priority);
        number(&mut body, 15, r.table);
        if r.skip_default {
            number(&mut body, 14, 0);
        }
        if add {
            self.change(RTM_NEWRULE, CREATE | EXCL, &body)
        } else {
            self.change(RTM_DELRULE, 0, &body)
        }
    }
    pub fn routes(&mut self, v6: bool) -> io::Result<Vec<Seen>> {
        let mut body = vec![0u8; 12];
        body[0] = family(v6);
        let rows = self.exchange(RTM_GETROUTE, DUMP, &body)?;
        let mut out = Vec::new();
        for (kind, row) in &rows {
            // Skip cached entries (RTM_F_CLONED). They are not configuration.
            if *kind != RTM_NEWROUTE
                || row.len() < 12
                || word(&row[8..12]).unwrap_or(0) & 0x200 != 0
            {
                continue;
            }
            let any: IpAddr = if v6 {
                Ipv6Addr::UNSPECIFIED.into()
            } else {
                Ipv4Addr::UNSPECIFIED.into()
            };
            let mut seen = Seen {
                to: Prefix::new(any, row[1]),
                table: row[4] as u32,
                link: 0,
            };
            for (kind, data) in attributes(&row[12..]) {
                match kind {
                    1 => seen.to.net = ip(data).unwrap_or(any),
                    4 => seen.link = word(data).unwrap_or(0),
                    15 => seen.table = word(data).unwrap_or(seen.table),
                    _ => (),
                }
            }
            out.push(seen);
        }
        Ok(out)
    }
    pub fn rules(&mut self, v6: bool) -> io::Result<Vec<Rule>> {
        let mut body = vec![0u8; 12];
        body[0] = family(v6);
        let rows = self.exchange(RTM_GETRULE, DUMP, &body)?;
        let mut out = Vec::new();
        for (kind, row) in &rows {
            if *kind != RTM_NEWRULE || row.len() < 12 {
                continue;
            }
            let mut rule = Rule {
                v6,
                priority: 0,
                table: row[4] as u32,
                from: None,
                skip_default: false,
            };
            for (kind, data) in attributes(&row[12..]) {
                match kind {
                    2 => rule.from = ip(data),
                    6 => rule.priority = word(data).unwrap_or(0),
                    14 => rule.skip_default = word(data) == Some(0),
                    15 => rule.table = word(data).unwrap_or(rule.table),
                    _ => (),
                }
            }
            out.push(rule);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn prefix(text: &str, len: u8) -> Prefix {
        Prefix::new(text.parse().unwrap(), len)
    }
    #[test]
    fn overlap_checks_both_directions_and_the_family() {
        let mesh = prefix("10.203.0.0", 16);
        for (net, len, expected) in [
            ("10.203.4.0", 24, true),
            ("10.0.0.0", 8, true),
            ("0.0.0.0", 0, true),
            ("10.204.0.0", 16, false),
            ("192.168.1.0", 24, false),
            ("::", 0, false),
        ] {
            assert_eq!(mesh.overlaps(&prefix(net, len)), expected, "{net}");
            assert_eq!(prefix(net, len).overlaps(&mesh), expected, "{net}");
        }
    }
    #[test]
    fn attributes_are_padded_and_bounded() {
        let mut out = Vec::new();
        attribute(&mut out, 7, &[1, 2, 3]);
        number(&mut out, 9, 5);
        assert_eq!(out.len(), 16);
        let rows = attributes(&out);
        assert_eq!(rows[0], (7, &[1u8, 2, 3][..]));
        assert_eq!(rows[1].0, 9);
        assert!(attributes(&[255, 0, 1, 0]).is_empty());
    }
}
