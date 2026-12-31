//! A lease owns its own socket table. Dropping the lease closes all external
//! sockets. No system routing changes and no TCP/UDP listener are required.
use hahascale_core::transport::valid_inner;
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{self, Device, DeviceCapabilities, Medium},
    socket::tcp::{Socket as VirtualTcp, SocketBuffer, State},
    time::{Duration, Instant},
    wire::{HardwareAddress, IpCidr, TcpOption, TcpPacket},
};
use socket2::{Domain, Socket, Type};
use std::{
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpStream, UdpSocket},
};

#[derive(Hash, PartialEq, Eq, Clone, Copy)]
struct Target {
    host: IpAddr,
    port: u16,
    source: u16,
}
impl Target {
    fn parse(p: &[u8]) -> Self {
        // Only called after valid_inner checked the exact IP + L4 lengths.
        let (host, offset) = if p[0] >> 4 == 6 {
            (
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&p[24..40]).unwrap())),
                40,
            )
        } else {
            (IpAddr::V4(Ipv4Addr::new(p[16], p[17], p[18], p[19])), 20)
        };
        Self {
            host,
            port: u16::from_be_bytes([p[offset + 2], p[offset + 3]]),
            source: u16::from_be_bytes([p[offset], p[offset + 1]]),
        }
    }
    fn address(self) -> SocketAddr {
        SocketAddr::new(self.host, self.port)
    }
}
pub(crate) fn checksum(bytes: &[u8], mut s: u32) -> [u8; 2] {
    for pair in bytes.chunks(2) {
        s += u16::from_be_bytes([pair[0], pair.get(1).copied().unwrap_or(0)]) as u32;
    }
    while s > 65535 {
        s = (s >> 16) + (s & 65535);
    }
    (!(s as u16)).to_be_bytes()
}
// DNS resolvers commonly choose a new source port for every question. Keep
// their slots separate from QUIC and only recycle a completed, single-query
// exchange under pressure. Ambiguous or multiplexed sockets age out normally.
const UDP_SLOTS: usize = 32;
// Keep IPv4 TCP segments and DNS replies compatible with legacy 1232-byte
// adapters. IPv6 uses the full minimum 1280-byte MTU.
const INNER_MTU: usize = hahascale_core::MTU - 48;

// Preserve the transaction and a single complete question, setting TC so
// the resolver can retry over TCP. Never relay a partial resource record.
fn truncate_dns_reply(data: &mut [u8]) -> Option<usize> {
    if data.len() < 12 || data[2] & 0xf8 != 0x80 || data[4..6] != [0, 1] {
        return None;
    }
    let mut end = 12;
    loop {
        let len = *data.get(end)? as usize;
        end += 1 + len;
        // The first name has no earlier labels to reference.
        if len > 63 || end > 12 + 255 {
            return None;
        }
        if len == 0 {
            break;
        }
    }
    end += 4; // QTYPE and QCLASS
    if end > data.len() {
        return None;
    }
    data[2] |= 0x02;
    data[3] &= !0x20; // No authenticated answers remain.
    data[6..12].fill(0);
    Some(end)
}

#[derive(Default, PartialEq, Eq, Debug, Clone, Copy)]
enum DnsExchange {
    #[default]
    Empty,
    Pending(u16),
    Answered,
    Multiplexed,
}
impl DnsExchange {
    fn sent(&mut self, data: &[u8]) {
        *self = match *self {
            Self::Empty | Self::Answered
                if data.len() >= 12 && data[2] & 0xf8 == 0 && data[4..6] == [0, 1] =>
            {
                Self::Pending(u16::from_be_bytes([data[0], data[1]]))
            }
            _ => Self::Multiplexed,
        };
    }
    fn received(&mut self, data: &[u8]) {
        if let Self::Pending(id) = *self {
            if data.len() >= 12 && data[2] & 0xf8 == 0x80 && data[..2] == id.to_be_bytes() {
                *self = Self::Answered;
            }
        }
    }
}
struct Udp {
    socket: UdpSocket,
    until: u64,
    header: Vec<u8>,
    dns: DnsExchange,
}
impl Udp {
    fn open(dst: SocketAddr, packet: &[u8], at: u64) -> io::Result<Self> {
        let socket = if dst.is_ipv6() {
            UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))?
        } else {
            UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?
        };
        socket.connect(dst)?;
        socket.set_nonblocking(true)?;
        let h = if packet[0] >> 4 == 6 { 40 } else { 20 };
        let mut header = vec![0u8; h + 8];
        if h == 40 {
            header[0] = 0x60;
            header[6] = 17;
            header[7] = 64;
            header[8..24].copy_from_slice(&packet[24..40]);
            header[24..40].copy_from_slice(&packet[8..24]);
        } else {
            header[0] = 0x45;
            header[6] = 0x40;
            header[8] = 64;
            header[9] = 17;
            header[12..16].copy_from_slice(&packet[16..20]);
            header[16..20].copy_from_slice(&packet[12..16]);
        }
        header[h..h + 2].copy_from_slice(&packet[h + 2..h + 4]);
        header[h + 2..h + 4].copy_from_slice(&packet[h..h + 2]);
        Ok(Self {
            socket,
            until: at + 30000,
            header,
            dns: DnsExchange::Empty,
        })
    }
    fn poll(&mut self, out: &mut Vec<Vec<u8>>, at: u64, payload: &mut [u8], burst: usize) -> bool {
        if self.until <= at {
            return false;
        }
        for _ in 0..burst {
            match self.socket.recv(payload) {
                Ok(mut n) => {
                    let h = self.header.len() - 8;
                    let dns = self.header[h..h + 2] == 53u16.to_be_bytes();
                    let mtu = if dns && h == 20 {
                        INNER_MTU
                    } else {
                        hahascale_core::MTU
                    };
                    if n + self.header.len() > mtu {
                        if !dns {
                            continue;
                        }
                        let Some(end) = truncate_dns_reply(&mut payload[..n]) else {
                            continue;
                        };
                        n = end;
                    }
                    self.dns.received(&payload[..n]);
                    let mut p = self.header.to_vec();
                    p.extend_from_slice(&payload[..n]);
                    let length = ((n + 8) as u16).to_be_bytes();
                    if h == 40 {
                        p[4..6].copy_from_slice(&length);
                    } else {
                        p[2..4].copy_from_slice(&((n + 28) as u16).to_be_bytes());
                        let ip = checksum(&p[..20], 0);
                        p[10..12].copy_from_slice(&ip);
                    }
                    p[h + 4..h + 6].copy_from_slice(&length);
                    let udp = checksum(&p[if h == 40 { 8 } else { 12 }..], 25 + n as u32);
                    p[h + 6..h + 8].copy_from_slice(if udp == [0, 0] { &[255, 255] } else { &udp });
                    out.push(p);
                    self.until = at + 30000;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => return false,
            }
        }
        true
    }
}

// A computer that sends all its traffic here easily holds more than 64
// connections, most of them idle. The first 64 flows get full buffers, whose
// send sides share another 8 MiB per lease, and the others 32 KiB each way.
// That caps TCP buffers at 36 MiB per lease and 144 MiB for 4 leases.
const TCP_SLOTS: usize = 256;
const TCP_FULL: usize = 64;
const TCP_SMALL: usize = 32 * 1024;
const TCP_LIFE: u64 = 300_000;
// When every slot is taken, a flow without data for this long makes room.
const TCP_IDLE: u64 = 10_000;
const TCP_WINDOW: usize = 128 * 1024;
const EXTRA_SEND_BYTES: usize = 8 * 1024 * 1024;
const MAX_BURST: usize = 16;
const MSS: usize = INNER_MTU - 40;
const INPUT_LIMIT: usize = 16;
const OUTPUT_LIMIT: usize = 32;

fn packet_budget(flows: usize) -> usize {
    (64 / flows.max(1)).clamp(4, MAX_BURST)
}

// A scaled TCP window can be much larger than the Wi-Fi queue. smoltcp
// 0.12 rewinds the entire outstanding flight on retransmission. Bound both
// the amount we read ahead and the packet rate by actual ACK progress.
#[derive(Default)]
struct Pacer {
    syn_ack_at: u64,
    rtt_ms: u64,
    last_at: u64,
    credit: i64,
    queued: usize,
    delivered: usize,
    sample_at: Option<u64>,
    flight: usize,
    bytes_per_ms: usize,
}
impl Pacer {
    fn connected(&mut self, at: u64) {
        self.rtt_ms = at.saturating_sub(self.syn_ack_at).clamp(1, 500);
        self.flight = 10 * MSS;
        self.bytes_per_ms = 2 * MSS;
    }
    fn room(&mut self, queue: usize, at: u64) -> usize {
        // Only bytes dequeued by smoltcp count. Duplicate, stale and
        // out-of-window ACKs cannot grow this allowance.
        let acked = self.queued.saturating_sub(queue);
        self.queued = queue;
        if acked != 0 {
            let rtt = self.rtt_ms as usize;
            let start = self.sample_at.get_or_insert(at);
            if *start != at || self.delivered != 0 {
                self.delivered += acked;
            }
            let elapsed = at.saturating_sub(*start);
            if elapsed >= rtt.clamp(12, 20) as u64 {
                let rate = (self.delivered as u64 / elapsed) as usize;
                // Leave a little headroom to probe for bandwidth. Smooth
                // ACK gaps, but react quickly to sustained sub-Mbit links.
                self.bytes_per_ms = if rate < 100 && elapsed <= 80 {
                    rate.max(20)
                } else {
                    (rate * 9 / 8 + 4)
                        .max(self.bytes_per_ms * 3 / 4)
                        .min(18 * MSS)
                };
                self.delivered = 0;
                *start = at;
            }
            let slack = if self.bytes_per_ms <= 100 { 2 } else { 6 };
            let limit = (rtt + 4) * self.bytes_per_ms + slack * MSS;
            self.flight = (self.flight + acked).min(limit);
        }
        self.flight.saturating_sub(queue)
    }
    fn cost(&self) -> i64 {
        (self.rtt_ms.max(1) * INNER_MTU as u64) as i64
    }
    fn allowance(&mut self, at: u64, capacity: usize, burst: usize) -> usize {
        // Count in byte-milliseconds to preserve fractional segments without
        // floats. Ingress replies may borrow credit.
        let capacity = capacity.min(self.bytes_per_ms.max(24) * self.rtt_ms.max(1) as usize);
        let cost = self.cost();
        let elapsed = at.saturating_sub(self.last_at).min(50) as i64;
        self.last_at = at;
        self.credit = (self.credit + elapsed * capacity as i64).min(burst as i64 * cost);
        (self.credit.max(0) / cost) as usize
    }
    fn sent(&mut self, count: usize) {
        let cost = self.cost();
        self.credit = (self.credit - count as i64 * cost).max(-3 * cost);
    }
}

fn window_scale(packet: &[u8]) -> Option<u8> {
    let h = if packet.first()? >> 4 == 6 { 40 } else { 20 };
    let mut options = TcpPacket::new_checked(packet.get(h..)?).ok()?.options();
    while !options.is_empty() {
        let (rest, option) = TcpOption::parse(options).ok()?;
        match option {
            TcpOption::WindowScale(shift) => return Some(shift),
            TcpOption::EndOfList => break,
            _ => options = rest,
        }
    }
    None
}

/// The answer to a segment that has no connection here, so that the program
/// behind it learns at once instead of waiting. Never answers a reset.
pub(crate) fn reset(p: &[u8]) -> Option<Vec<u8>> {
    let v6 = p[0] >> 4 == 6;
    let (h, addresses) = if v6 { (40, 8) } else { (20, 12) };
    let size = (h - addresses) / 2;
    let flags = p[h + 13];
    if flags & 4 != 0 {
        return None;
    }
    let mut out = vec![0u8; h + 20];
    if v6 {
        out[0] = 0x60;
        out[5] = 20;
        out[6] = 6;
        out[7] = 64;
    } else {
        out[0] = 0x45;
        out[3] = 40;
        out[6] = 0x40;
        out[8] = 64;
        out[9] = 6;
    }
    out[addresses..addresses + size].copy_from_slice(&p[addresses + size..h]);
    out[addresses + size..h].copy_from_slice(&p[addresses..addresses + size]);
    out[h..h + 2].copy_from_slice(&p[h + 2..h + 4]);
    out[h + 2..h + 4].copy_from_slice(&p[h..h + 2]);
    out[h + 12] = 0x50;
    if flags & 16 != 0 {
        out[h + 4..h + 8].copy_from_slice(&p[h + 8..h + 12]);
        out[h + 13] = 4;
    } else {
        let data = p.len() - h - usize::from(p[h + 12] >> 4) * 4;
        let end = u32::from_be_bytes(p[h + 4..h + 8].try_into().unwrap())
            .wrapping_add(data as u32)
            .wrapping_add(u32::from(flags & 2 != 0) + u32::from(flags & 1));
        out[h + 8..h + 12].copy_from_slice(&end.to_be_bytes());
        out[h + 13] = 4 | 16;
    }
    let sum = checksum(&out[addresses..], 6 + 20);
    out[h + 16..h + 18].copy_from_slice(&sum);
    if !v6 {
        let sum = checksum(&out[..20], 0);
        out[10..12].copy_from_slice(&sum);
    }
    Some(out)
}

// Virtual interface for one exact tuple. It can only see validated IP
// packets for that client and destination. The kernel owns the public stream.
#[derive(Default)]
struct Link {
    ipv6: bool,
    input: VecDeque<Vec<u8>>,
    output: Vec<Vec<u8>>,
    tx_limit: usize,
}
struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut Vec<Vec<u8>>);
impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, n: usize, f: F) -> R {
        let mut p = vec![0; n];
        let answer = f(&mut p);
        self.0.push(p);
        answer
    }
}
impl Device for Link {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        if self.output.len() >= OUTPUT_LIMIT {
            return None;
        }
        let data = self.input.pop_front()?;
        Some((Rx(data), Tx(&mut self.output)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        (self.output.len() < self.tx_limit).then_some(Tx(&mut self.output))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut cap = DeviceCapabilities::default();
        cap.medium = Medium::Ip;
        cap.max_transmission_unit = if self.ipv6 {
            hahascale_core::MTU
        } else {
            INNER_MTU
        };
        cap
    }
}
struct Tcp {
    stream: TcpStream,
    link: Link,
    iface: Interface,
    channels: SocketSet<'static>,
    id: SocketHandle,
    pacer: Pacer,
    connected: bool,
    established: bool,
    read_end: bool,
    write_end: bool,
    deadline: u64,
}
fn instant(at: u64) -> Instant {
    Instant::from_millis(at as i64)
}
impl Tcp {
    fn new(
        target: Target,
        addr: SocketAddr,
        at: u64,
        receive_bytes: usize,
        send_bytes: usize,
    ) -> io::Result<Self> {
        let socket = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
        // Winsock can reject setsockopt with WSAEINVAL while a nonblocking
        // connect is in progress. Losing the stream here also loses the SYN.
        socket.set_tcp_nodelay(true)?;
        socket.set_nonblocking(true)?;
        if let Err(e) = socket.connect(&addr.into()) {
            #[cfg(unix)]
            let pending = e.raw_os_error() == Some(libc::EINPROGRESS);
            #[cfg(not(unix))]
            let pending = e.kind() == io::ErrorKind::WouldBlock;
            if !pending {
                return Err(e);
            }
        }
        Self::with(target, socket.into(), at, receive_bytes, send_bytes)
    }
    fn with(
        target: Target,
        stream: TcpStream,
        at: u64,
        receive_bytes: usize,
        send_bytes: usize,
    ) -> io::Result<Self> {
        let mut config = Config::new(HardwareAddress::Ip);
        let mut seed = [0; 8];
        getrandom::getrandom(&mut seed).map_err(|_| io::ErrorKind::Other)?;
        config.random_seed = u64::from_ne_bytes(seed);
        let mut link = Link {
            ipv6: target.host.is_ipv6(),
            ..Link::default()
        };
        let mut iface = Interface::new(config, &mut link, instant(at));
        iface.update_ip_addrs(|v| {
            let _ = v.push(IpCidr::new(
                target.host.into(),
                if target.host.is_ipv6() { 128 } else { 32 },
            ));
        });
        let mut channels = SocketSet::new(vec![]);
        let mut client = VirtualTcp::new(
            SocketBuffer::new(vec![0u8; receive_bytes]),
            SocketBuffer::new(vec![0u8; send_bytes]),
        );
        client.set_timeout(Some(Duration::from_millis(TCP_LIFE)));
        client.set_nagle_enabled(false);
        client
            .listen((target.host, target.port))
            .map_err(|_| io::ErrorKind::InvalidData)?;
        let id = channels.add(client);
        Ok(Self {
            stream,
            link,
            iface,
            channels,
            id,
            pacer: Pacer::default(),
            connected: false,
            established: false,
            read_end: false,
            write_end: false,
            deadline: at + 12000,
        })
    }
    fn enqueue(&mut self, p: &[u8], at: u64) {
        // One WSS/UDP read can deliver a burst larger than the frame queue.
        // Make room in the established socket without growing either queue.
        if self.established && self.link.input.len() == INPUT_LIMIT {
            self.iface
                .poll_ingress_single(instant(at), &mut self.link, &mut self.channels);
        }
        if self.link.input.len() < INPUT_LIMIT {
            self.link.input.push_back(p.to_vec());
        }
    }
    /// Close both ends and return what tells the client.
    fn abort(mut self, at: u64) -> Vec<Vec<u8>> {
        self.channels.get_mut::<VirtualTcp>(self.id).abort();
        self.link.tx_limit = OUTPUT_LIMIT;
        self.iface
            .poll_egress(instant(at), &mut self.link, &mut self.channels);
        self.link.output
    }
    /// The upstream connection failed. The first segment is still queued.
    fn refuse(&self, out: &mut Vec<Vec<u8>>) -> bool {
        out.extend(self.link.input.front().and_then(|p| reset(p)));
        false
    }
    fn poll(&mut self, out: &mut Vec<Vec<u8>>, at: u64, burst: usize) -> bool {
        if at >= self.deadline {
            return !self.connected && self.refuse(out);
        }
        if !self.connected {
            if !matches!(self.stream.take_error(), Ok(None)) {
                return self.refuse(out);
            }
            if self.stream.peer_addr().is_err() {
                return true;
            }
            // Winsock can report a peer and no SO_ERROR while connect is
            // still pending. A non-consuming read then returns WSAENOTCONN.
            // Wait before sending a SYN-ACK or the first write could reset
            // the client's connection. Preserve any upstream greeting.
            #[cfg(windows)]
            if let Err(e) = self.stream.peek(&mut [0]) {
                match e.kind() {
                    io::ErrorKind::NotConnected | io::ErrorKind::Interrupted => return true,
                    io::ErrorKind::WouldBlock => (),
                    _ => return self.refuse(out),
                }
            }
            self.connected = true;
            self.pacer.syn_ack_at = at;
        }
        let client = self.channels.get::<VirtualTcp>(self.id);
        let burst = self.pacer.allowance(at, client.send_capacity(), burst);
        // Enforce the rate even on the first two polls. Always allow
        // handshakes and replies to ingress independently of data credit.
        self.link.tx_limit = if self.established && client.send_queue() > 0 {
            burst
        } else {
            OUTPUT_LIMIT
        };
        self.iface
            .poll(instant(at), &mut self.link, &mut self.channels);
        let client = self.channels.get_mut::<VirtualTcp>(self.id);
        if matches!(
            client.state(),
            State::Established
                | State::CloseWait
                | State::FinWait1
                | State::FinWait2
                | State::Closing
                | State::LastAck
        ) {
            if !self.established {
                self.deadline = at + TCP_LIFE;
                self.established = true;
                self.pacer.connected(at);
            }
            if client.can_recv() && !self.write_end {
                let _ = client.recv(|buf| {
                    let n = match self.stream.write(buf) {
                        Ok(n) => n,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => 0,
                        Err(_) => {
                            self.deadline = 0;
                            0
                        }
                    };
                    if n > 0 {
                        self.deadline = at + TCP_LIFE;
                    }
                    (n, ())
                });
            }
            if !client.may_recv() && !self.write_end {
                self.write_end = true;
                let _ = self.stream.shutdown(Shutdown::Write);
            }
            let room = self.pacer.room(client.send_queue(), at);
            if room > 0 && client.can_send() && !self.read_end {
                let _ = client.send(|buf| {
                    let limit = room.min(buf.len());
                    let n = match self.stream.read(&mut buf[..limit]) {
                        Ok(0) => {
                            self.read_end = true;
                            0
                        }
                        Ok(n) => n,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => 0,
                        Err(_) => {
                            self.deadline = 0;
                            0
                        }
                    };
                    if n > 0 {
                        self.deadline = at + TCP_LIFE;
                        self.pacer.queued += n;
                    }
                    (n, ())
                });
                if self.read_end {
                    client.close();
                }
            }
        }
        if self.deadline == 0 {
            client.abort();
        }
        self.iface
            .poll(instant(at), &mut self.link, &mut self.channels);
        // smoltcp dispatches one segment per socket per poll. Let busy
        // downloads fill the path, but stop as soon as egress stalls.
        while !self.link.output.is_empty() && self.link.output.len() < burst {
            let before = self.link.output.len();
            self.iface
                .poll_egress(instant(at), &mut self.link, &mut self.channels);
            if self.link.output.len() == before {
                break;
            }
        }
        self.pacer.sent(self.link.output.len());
        out.append(&mut self.link.output);
        !matches!(
            self.channels.get::<VirtualTcp>(self.id).state(),
            State::Closed | State::TimeWait | State::Listen
        )
    }
}

#[derive(Default)]
pub(crate) struct Gateway {
    udp: HashMap<Target, Udp>,
    dns: HashMap<Target, Udp>,
    udp_buffer: Vec<u8>,
    tcp: HashMap<Target, Tcp>,
    // Resets that wait for the next poll.
    refused: Vec<Vec<u8>>,
    local: HashSet<IpAddr>,
    next_check: u64,
}
/// Services often start with 1024 file handles, fewer than 4 leases can use.
/// Without spare handles even the controller connection could not come back.
#[cfg(unix)]
fn raise_file_limit() {
    // SAFETY: Both calls only access this value.
    unsafe {
        let mut limit: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 && limit.rlim_cur < 4096 {
            limit.rlim_cur = limit.rlim_max.min(4096);
            libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
        }
    }
}

impl Gateway {
    pub fn new() -> Self {
        #[cfg(unix)]
        raise_file_limit();
        Self::default()
    }
    pub fn deliver(&mut self, p: &[u8], peer: u16, at: u64) {
        if !valid_inner(p, peer, true) {
            return;
        }
        if !self.look(at) {
            return;
        }
        let target = Target::parse(p);
        if self.local.contains(&target.host) {
            return;
        }
        self.route(p, target, target.address(), at);
    }
    /// Learns the addresses of this device. False if that is not possible.
    fn look(&mut self, at: u64) -> bool {
        if at >= self.next_check {
            let Ok(interfaces) = if_addrs::get_if_addrs() else {
                return false;
            };
            self.local = interfaces.into_iter().map(|i| i.ip()).collect();
            self.next_check = at + 1000;
        }
        true
    }
    /// A checked TCP or UDP packet for a shared subnet, or for `server` instead
    /// of the address in it. Never for this device itself.
    pub fn carry(&mut self, p: &[u8], server: Option<IpAddr>, at: u64) {
        let target = Target::parse(p);
        let host = server.unwrap_or(target.host);
        if server.is_none() && (!self.look(at) || self.local.contains(&host)) {
            self.refused.extend(if p[9] == 6 { reset(p) } else { None });
            return;
        }
        self.route(p, target, SocketAddr::new(host, target.port), at);
    }
    /// A checked TCP packet for this device. `open` gives the program's end of a
    /// new connection, already connected.
    pub fn answer(&mut self, p: &[u8], at: u64, open: impl FnOnce() -> io::Result<TcpStream>) {
        self.segment(p, Target::parse(p), at, |target, receive, send| {
            let stream = open()?;
            stream.set_nonblocking(true)?;
            let mut flow = Tcp::with(target, stream, at, receive, send)?;
            (flow.connected, flow.pacer.syn_ack_at) = (true, at);
            Ok(flow)
        });
    }
    /// Ends the connections to all other ports.
    pub fn keep_ports(&mut self, ports: &BTreeSet<u16>) {
        let gone: Vec<_> = self.tcp.keys().filter(|t| !ports.contains(&t.port)).copied().collect();
        for flow in gone.iter().filter_map(|t| self.tcp.remove(t)).collect::<Vec<_>>() {
            self.refused.extend(flow.abort(0));
        }
    }
    fn udp_flow(
        &mut self,
        target: Target,
        at: u64,
        open: impl FnOnce() -> io::Result<Udp>,
    ) -> Option<&mut Udp> {
        let table = if target.port == 53 {
            &mut self.dns
        } else {
            &mut self.udp
        };
        if !table.contains_key(&target) {
            // Bound each table independently, for at most 64 sockets per lease.
            if table.len() >= UDP_SLOTS {
                let victim = table
                    .iter()
                    .filter(|(_, f)| f.until <= at || f.dns == DnsExchange::Answered)
                    .min_by_key(|(_, f)| f.until)
                    .map(|(&k, _)| k)?;
                table.remove(&victim);
            }
            table.insert(target, open().ok()?);
        }
        table.get_mut(&target)
    }
    /// A free TCP slot, if necessary from the flow that was idle for longest.
    fn tcp_slot(&mut self, at: u64) -> bool {
        if self.tcp.len() < TCP_SLOTS {
            return true;
        }
        let idle = self
            .tcp
            .iter()
            .filter(|(_, f)| f.established && f.deadline + TCP_IDLE <= at + TCP_LIFE)
            .min_by_key(|(_, f)| f.deadline)
            .map(|(&k, _)| k);
        let Some(flow) = idle.and_then(|k| self.tcp.remove(&k)) else {
            return false;
        };
        self.refused.extend(flow.abort(at));
        true
    }
    fn send_window(&self, syn: &[u8]) -> usize {
        // A peer without scaling cannot advertise more than 65535 bytes.
        let requested = (64 * 1024) << window_scale(syn).unwrap_or(0).min(4);
        let extra: usize = self
            .tcp
            .values()
            .map(|flow| {
                flow.channels
                    .get::<VirtualTcp>(flow.id)
                    .send_capacity()
                    .saturating_sub(TCP_WINDOW)
            })
            .sum();
        requested.min(TCP_WINDOW + EXTRA_SEND_BYTES.saturating_sub(extra))
    }
    fn route(&mut self, p: &[u8], target: Target, addr: SocketAddr, at: u64) {
        let (proto, h) = if target.host.is_ipv6() {
            (p[6], 40)
        } else {
            (p[9], 20)
        };
        if proto == 17 {
            if let Some(flow) = self.udp_flow(target, at, || Udp::open(addr, p, at)) {
                if flow.socket.send(&p[h + 8..]).is_ok() {
                    if target.port == 53 {
                        flow.dns.sent(&p[h + 8..]);
                    }
                    flow.until = at + 30000;
                }
            }
        } else {
            self.segment(p, target, at, |target, receive, send| Tcp::new(target, addr, at, receive, send));
        }
    }
    fn segment(&mut self, p: &[u8], target: Target, at: u64, open: impl FnOnce(Target, usize, usize) -> io::Result<Tcp>) {
        let h = if target.host.is_ipv6() { 40 } else { 20 };
        if let Some(flow) = self.tcp.get_mut(&target) {
            flow.enqueue(p, at);
            return;
        }
        if p[h + 13] & 0x17 == 2 && self.tcp_slot(at) {
            let (receive, send) = if self.tcp.len() < TCP_FULL {
                (TCP_WINDOW, self.send_window(p))
            } else {
                (TCP_SMALL, TCP_SMALL)
            };
            if let Ok(mut flow) = open(target, receive, send) {
                flow.enqueue(p, at);
                self.tcp.insert(target, flow);
                return;
            }
        }
        if self.refused.len() < TCP_SLOTS {
            self.refused.extend(reset(p));
        }
    }
    pub fn poll(&mut self, at: u64) -> Vec<Vec<u8>> {
        let mut out = std::mem::take(&mut self.refused);
        // Winsock returns WSAEMSGSIZE instead of the prefix when the receive
        // buffer is too small. One full datagram buffer suffices per lease.
        if !self.dns.is_empty() || !self.udp.is_empty() {
            self.udp_buffer.resize(u16::MAX as usize, 0);
            for table in [&mut self.dns, &mut self.udp] {
                let burst = packet_budget(table.len());
                table.retain(|_, flow| flow.poll(&mut out, at, &mut self.udp_buffer, burst));
            }
        }
        // Reduce per-flow bursts when sharing the uplink. Preserve at least
        // the old four-segment allowance even at full occupancy.
        let sending = self
            .tcp
            .values()
            .filter(|f| f.channels.get::<VirtualTcp>(f.id).send_queue() > 0)
            .count();
        let burst = packet_budget(sending);
        let start = out.len();
        self.tcp.retain(|_, flow| {
            let budget = if out.len() - start >= 64 { 4 } else { burst };
            flow.poll(&mut out, at, budget)
        });
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpListener, thread, time::Duration as Wait};
    const PEER: u16 = 21;
    fn request(seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        frame(seq, ack, flags, &[], payload)
    }
    fn request6(seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        let v4 = request(seq, ack, flags, payload);
        p[0] = 0x60;
        p[4..6].copy_from_slice(&((v4.len() - 20) as u16).to_be_bytes());
        p[6] = v4[9];
        p[7] = 64;
        p[8..24].copy_from_slice(&hahascale_core::mesh_ipv6(PEER).octets());
        p[24..40].copy_from_slice(&"2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap().octets());
        p.extend_from_slice(&v4[20..]);
        let off = if flags == 0 { 46 } else { 56 };
        p[off..off + 2].fill(0);
        let sum = checksum(&p[8..], u32::from(p[6]) + p.len() as u32 - 40);
        p[off..off + 2].copy_from_slice(if sum == [0, 0] { &[255, 255] } else { &sum });
        assert!(valid_inner(&p, PEER, true));
        p
    }
    #[test]
    fn ipv6_udp_maximum_payload_round_trip_and_local_destination_guard() {
        let sock = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        sock.set_read_timeout(Some(Wait::from_secs(2))).unwrap();
        let packet = request6(0, 0, 0, &[7; 1232]);
        let target = Target::parse(&packet);
        let mut g = Gateway::new();
        // Supply a synthetic local address. The production path must
        // refuse it before any attempt to open a socket.
        g.local.insert(target.host);
        g.next_check = 500;
        g.deliver(&packet, PEER, 10);
        assert!(g.udp.is_empty());
        // Use loopback only in place of an upstream network.
        g.route(&packet, target, sock.local_addr().unwrap(), 10);
        let mut buf = [0u8; 2048];
        let (n, client) = sock.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], &[7; 1232]);
        sock.send_to(&[8; 1232], client).unwrap();
        let response = wait(&mut g, &mut 10, |_| true);
        assert_eq!(response.len(), 1280);
        assert_eq!(&response[8..24], &packet[24..40]);
        assert_eq!(&response[24..40], &packet[8..24]);
        assert_eq!(&response[48..], &[8; 1232]);
    }
    #[test]
    fn ipv6_tcp_echo_uses_upstream_ip6_stream_and_validated_virtual_client() {
        let listener = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let host = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Wait::from_secs(6))).unwrap();
            let mut bytes = [0; 5];
            s.read_exact(&mut bytes).unwrap();
            assert_eq!(&bytes, b"hello");
            s.write_all(b"world").unwrap();
        });
        let mut g = Gateway::new();
        let mut time = 100;
        let syn = request6(50, 0, 2, b"");
        let target = Target::parse(&syn);
        g.route(&syn, target, addr, time);
        let answer = wait(&mut g, &mut time, |p| p[53] & 18 == 18);
        assert_eq!(&answer[48..52], &51u32.to_be_bytes());
        let ack = u32::from_be_bytes(answer[44..48].try_into().unwrap()).wrapping_add(1);
        g.route(&request6(51, ack, 16, b""), target, addr, time);
        g.poll(time);
        g.route(&request6(51, ack, 24, b"hello"), target, addr, time);
        let answer = wait(&mut g, &mut time, |p| p.ends_with(b"world"));
        assert_eq!(&answer[48..52], &56u32.to_be_bytes());
        host.join().unwrap();
    }
    fn frame(seq: u32, ack: u32, flags: u8, options: &[u8], payload: &[u8]) -> Vec<u8> {
        let tcp = flags != 0;
        let mut p = vec![0; if tcp { 40 } else { 28 }];
        p.extend_from_slice(options);
        p.extend_from_slice(payload);
        let n = p.len() as u16;
        p[0] = 0x45;
        p[2..4].copy_from_slice(&n.to_be_bytes());
        p[8] = 64;
        p[9] = if tcp { 6 } else { 17 };
        p[12..20].copy_from_slice(&[10, 203, 0, 21, 8, 8, 8, 8]);
        let ip = checksum(&p[..20], 0);
        p[10..12].copy_from_slice(&ip);
        if tcp {
            p[24..28].copy_from_slice(&seq.to_be_bytes());
            p[28..32].copy_from_slice(&ack.to_be_bytes());
            p[32..36].copy_from_slice(&[0x50 + options.len() as u8 * 4, flags, 0x7f, 0xff]);
        } else {
            p[24..26].copy_from_slice(&(n - 20).to_be_bytes());
        }
        ports(&mut p, 0x4123, 443);
        p
    }
    fn ports(p: &mut [u8], src: u16, dst: u16) {
        p[20..22].copy_from_slice(&src.to_be_bytes());
        p[22..24].copy_from_slice(&dst.to_be_bytes());
        let off = if p[9] == 6 { 36 } else { 26 };
        p[off..off + 2].fill(0);
        let sum = checksum(&p[12..], u32::from(p[9]) + p.len() as u32 - 20);
        p[off..off + 2].copy_from_slice(&sum);
        assert!(valid_inner(p, PEER, true));
    }
    #[track_caller]
    fn wait(g: &mut Gateway, at: &mut u64, test: impl Fn(&[u8]) -> bool) -> Vec<u8> {
        let started = std::time::Instant::now();
        while started.elapsed() < Wait::from_secs(5) {
            *at += 2;
            for p in g.poll(*at) {
                assert!(valid_inner(&p, PEER, false));
                if test(&p) {
                    return p;
                }
            }
            thread::sleep(Wait::from_millis(2));
        }
        panic!(
            "no reply at {at} ms, TCP flows {}, UDP flows {}",
            g.tcp.len(),
            g.udp.len()
        );
    }
    #[test]
    #[cfg(windows)]
    fn winsock_pending_connection_keeps_the_syn_queued() {
        // Delay the upstream handshake without an external host. Once the
        // accept queue fills, getpeername can succeed before reads are legal.
        let listener = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        listener.bind(&bind.into()).unwrap();
        listener.listen(1).unwrap();
        let addr = listener.local_addr().unwrap().as_socket().unwrap();
        let syn = request(50, 0, 2, &[]);
        let mut flows = Vec::new();
        for _ in 0..8 {
            let mut flow = Tcp::new(Target::parse(&syn), addr, 0, TCP_WINDOW, TCP_WINDOW).unwrap();
            flow.enqueue(&syn, 0);
            flows.push(flow);
        }
        let mut pending = 0;
        thread::sleep(Wait::from_millis(50));
        for flow in &mut flows {
            let mut out = Vec::new();
            assert!(flow.poll(&mut out, 50, MAX_BURST));
            if let Err(e) = flow.stream.peek(&mut [0]) {
                if e.kind() == io::ErrorKind::NotConnected {
                    pending += 1;
                    assert!(!flow.connected && out.is_empty());
                    assert_eq!(flow.link.input.front(), Some(&syn));
                }
            }
        }
        assert!(pending > 0, "loopback accept queue did not fill");
    }
    #[test]
    fn ack_progress_bounds_wifi_read_ahead_and_slow_link_bursts() {
        let mut p = Pacer::default();
        p.connected(5);
        assert_eq!(p.room(0, 5), 10 * MSS);
        p.queued = 10 * MSS;
        for now in 6..=50 {
            assert_eq!(p.room(10 * MSS, now), 0);
        }
        // Drain three segments per millisecond, then stop all ACKs.
        for now in 51..=120 {
            let queue = p.queued - 3 * MSS;
            let room = p.room(queue, now);
            p.queued += room;
        }
        assert!((25 * MSS..=48 * MSS).contains(&p.queued));
        assert_eq!(p.room(p.queued, 300), 0);
        let mut slow = Pacer::default();
        slow.connected(200);
        slow.queued = 10 * MSS;
        for now in [401, 435, 469] {
            slow.room(slow.queued - MSS, now);
        }
        assert_eq!(slow.bytes_per_ms, MSS / 34);
        let mut count = 0;
        for now in 470..1470 {
            let allowance = slow.allowance(now, 1024 * 1024, MAX_BURST);
            count += allowance;
            slow.sent(allowance);
        }
        assert!((27..=31).contains(&count));
    }
    #[test]
    fn long_rtt_spreads_one_buffer_without_accumulating_idle_bursts() {
        let mut pacer = Pacer {
            syn_ack_at: 100,
            last_at: 300,
            ..Pacer::default()
        };
        pacer.connected(300);
        let capacity = 1024 * 1024;
        pacer.bytes_per_ms = 8 * MSS;
        let mut packets = 0;
        for at in 301..=500 {
            let count = pacer.allowance(at, capacity, MAX_BURST);
            assert!((4..=5).contains(&count));
            packets += count;
            pacer.sent(count);
        }
        assert_eq!(packets, capacity / INNER_MTU);
        assert_eq!(pacer.allowance(5000, capacity, MAX_BURST), MAX_BURST);
        pacer.sent(MAX_BURST);
        assert_eq!(pacer.allowance(5000, capacity, MAX_BURST), 0);
        assert_eq!(packet_budget(1), MAX_BURST);
        assert_eq!(packet_budget(8), 8);
        assert_eq!(packet_budget(TCP_SLOTS), 4);
    }
    #[test]
    fn parallel_browser_connections_reach_the_upstream_without_syn_retries() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut g = Gateway::new();
        let mut time = 100;
        const COUNT: usize = 16;
        const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";
        const REPLY: &[u8] = b"HTTP/1.1 204 No Content\r\n\r\n";
        // MSS 1192, window scale 8, SACK permitted.
        let mut syn = frame(50, 0, 2, &[2, 4, 4, 168, 1, 3, 3, 8, 1, 1, 4, 2], &[]);
        assert_eq!(g.send_window(&request(50, 0, 2, &[])), 64 * 1024);
        assert_eq!(
            g.send_window(&frame(50, 0, 2, &[3, 3, 3, 0], &[])),
            512 * 1024
        );
        assert_eq!(g.send_window(&syn), 1024 * 1024);
        for source in 50000..50000 + COUNT as u16 {
            ports(&mut syn, source, 80);
            let target = Target::parse(&syn);
            g.route(&syn, target, addr, time);
            assert!(g.tcp.contains_key(&target), "lost first SYN on {source}");
        }
        let allocated: usize = g
            .tcp
            .values()
            .map(|f| f.channels.get::<VirtualTcp>(f.id).send_capacity())
            .sum();
        assert_eq!(allocated, COUNT * TCP_WINDOW + EXTRA_SEND_BYTES);
        assert_eq!(g.send_window(&syn), TCP_WINDOW);
        let host = thread::spawn(move || {
            for _ in 0..COUNT {
                let (mut s, _) = listener.accept().unwrap();
                s.set_read_timeout(Some(Wait::from_secs(5))).unwrap();
                let mut get = [0; GET.len()];
                s.read_exact(&mut get).unwrap();
                assert_eq!(get, GET);
                s.write_all(REPLY).unwrap();
            }
        });
        let mut replies = HashSet::new();
        let start = std::time::Instant::now();
        while replies.len() < COUNT {
            assert!(start.elapsed() < Wait::from_secs(5));
            time += 2;
            for p in g.poll(time) {
                assert!(valid_inner(&p, PEER, false));
                let src = u16::from_be_bytes([p[22], p[23]]);
                if p[33] & 18 == 18 {
                    let ack = u32::from_be_bytes(p[24..28].try_into().unwrap()).wrapping_add(1);
                    let mut get = request(51, ack, 24, GET);
                    ports(&mut get, src, 80);
                    let target = Target::parse(&get);
                    assert!(g.tcp[&target].stream.nodelay().unwrap());
                    g.route(&get, target, addr, time);
                } else if p.ends_with(REPLY) {
                    assert_eq!(&p[28..32], &(51 + GET.len() as u32).to_be_bytes());
                    replies.insert(src);
                }
            }
            thread::sleep(Wait::from_millis(2));
        }
        host.join().unwrap();
    }
    #[test]
    fn tcp_echo_uses_kernel_stream_and_virtual_client_sequence() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let host = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Wait::from_secs(6))).unwrap();
            let mut bytes = [0; 5];
            s.read_exact(&mut bytes).unwrap();
            assert_eq!(&bytes, b"hello");
            s.write_all(b"world").unwrap();
        });
        let mut gateway = Gateway::new();
        let mut time = 100;
        let syn = request(50, 0, 2, b"");
        let target = Target::parse(&syn);
        gateway.route(&syn, target, addr, time);
        let answer = wait(&mut gateway, &mut time, |p| p[33] & 18 == 18);
        assert_eq!(window_scale(&answer), None);
        assert_eq!(&answer[28..32], &51u32.to_be_bytes());
        let ack = u32::from_be_bytes(answer[24..28].try_into().unwrap()).wrapping_add(1);
        gateway.route(&request(51, ack, 16, b""), target, addr, time);
        // An established quiet connection must outlive the SYN timeout.
        gateway.poll(time);
        assert!(gateway.tcp[&target].established);
        time += 13000;
        gateway.poll(time);
        assert!(gateway.tcp.contains_key(&target));
        gateway.route(&request(51, ack, 24, b"hello"), target, addr, time);
        let payload = wait(&mut gateway, &mut time, |p| p.ends_with(b"world"));
        assert_eq!(&payload[28..32], &56u32.to_be_bytes());
        host.join().unwrap();
    }
    #[test]
    fn scaled_tcp_handles_bursts_and_fills_a_long_rtt_without_early_acks() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut gateway = Gateway::new();
        let mut time = 100;
        // MSS 1152, window scale 3. SYN window fields are never scaled.
        let syn = frame(50, 0, 2, &[2, 4, 4, 128, 3, 3, 3, 0], &[]);
        let target = Target::parse(&syn);
        gateway.route(&syn, target, addr, time);
        let answer = wait(&mut gateway, &mut time, |p| p[33] & 18 == 18);
        let scale = window_scale(&answer).unwrap();
        assert_eq!(u16::from_be_bytes([answer[34], answer[35]]), u16::MAX);
        let ack = u32::from_be_bytes(answer[24..28].try_into().unwrap()).wrapping_add(1);
        let (mut host, _) = listener.accept().unwrap();
        host.set_read_timeout(Some(Wait::from_secs(2))).unwrap();
        gateway.route(&request(51, ack, 16, &[]), target, addr, time);
        gateway.poll(time);

        // More than one queue of upstream segments in a single read.
        let upload = vec![0x42; 48 * 1024];
        for (i, chunk) in upload.chunks(1024).enumerate() {
            let packet = request(51 + i as u32 * 1024, ack, 16, chunk);
            gateway.route(&packet, target, addr, time);
            let link = &gateway.tcp[&target].link;
            assert!(link.input.len() <= INPUT_LIMIT && link.output.len() <= OUTPUT_LIMIT);
        }
        for _ in 0..4 {
            time += 5;
            assert!(gateway.poll(time).len() <= OUTPUT_LIMIT);
        }
        let mut received = vec![0; upload.len()];
        host.read_exact(&mut received).unwrap();
        assert!(received == upload);

        // Preload the virtual sender so the host scheduler and the kernel's
        // own TCP buffers do not affect the simulated 200 ms flight.
        let flow = gateway.tcp.get_mut(&target).unwrap();
        let client = flow.channels.get_mut::<VirtualTcp>(flow.id);
        let download = vec![0x73; 128 * 1024];
        assert_eq!(client.send_slice(&download).unwrap(), download.len());
        let mut bytes = 0;
        for _ in 0..40 {
            time += 5;
            let batch = gateway.poll(time);
            assert!(batch.len() <= MAX_BURST);
            for p in batch {
                assert!(valid_inner(&p, PEER, false));
                let segment = TcpPacket::new_checked(&p[20..]).unwrap();
                assert!((usize::from(segment.window_len()) << scale) >= 128 * 1024);
                let seq = u32::from_be_bytes(p[24..28].try_into().unwrap());
                assert_eq!(seq.wrapping_sub(ack) as usize, bytes);
                bytes += segment.payload().len();
            }
        }
        assert_eq!(bytes, download.len());
    }
    #[test]
    fn oversized_dns_reply_requests_tcp_retry_and_preserves_the_question() {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        sock.set_read_timeout(Some(Wait::from_secs(2))).unwrap();
        let query = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x07example\x04test\0\0\x01\0\x01";
        let mut packet = request(0, 0, 0, query);
        ports(&mut packet, 50000, 53);
        let target = Target::parse(&packet);
        let mut g = Gateway::new();
        g.route(&packet, target, sock.local_addr().unwrap(), 10);
        let mut buf = [0; 64];
        let (n, client) = sock.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], query);
        let mut reply = query.to_vec();
        reply[2..4].copy_from_slice(&[0x81, 0xa0]);
        reply[7] = 1;
        reply.resize(1232, 0);
        sock.send_to(&reply, client).unwrap();
        let response = wait(&mut g, &mut 10, |_| true);
        let mut expected = query.to_vec();
        expected[2..4].copy_from_slice(&[0x83, 0x80]);
        assert_eq!(&response[28..], expected);
        assert_eq!(g.dns[&target].dns, DnsExchange::Answered);
        reply[12] = 0xc0;
        assert_eq!(truncate_dns_reply(&mut reply), None);
        reply[12] = 7;
        reply[2] = 1;
        assert_eq!(truncate_dns_reply(&mut reply), None);
    }
    /// An upstream that accepts everything and stays silent.
    fn silent() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept() {
                held.push(stream);
            }
        });
        addr
    }
    fn from(mut p: Vec<u8>, source: u16) -> Vec<u8> {
        ports(&mut p, source, 443);
        p
    }
    fn to(p: &[u8]) -> u16 {
        u16::from_be_bytes([p[22], p[23]])
    }
    fn send(g: &mut Gateway, p: &[u8], addr: SocketAddr, at: u64) {
        g.route(p, Target::parse(p), addr, at);
    }
    /// Connections from the ports 1.., with the next expected sequence number.
    fn fill(g: &mut Gateway, addr: SocketAddr, at: &mut u64) -> Vec<u32> {
        (1..=TCP_SLOTS as u16)
            .map(|source| {
                send(g, &from(request(50, 0, 2, &[]), source), addr, *at);
                let p = wait(g, at, |p| to(p) == source && p[33] == 18);
                let ack = u32::from_be_bytes(p[24..28].try_into().unwrap()) + 1;
                send(g, &from(request(51, ack, 16, &[]), source), addr, *at);
                g.poll(*at);
                ack
            })
            .collect()
    }
    #[test]
    fn a_full_table_drops_the_longest_idle_connection_first() {
        let (addr, mut g, mut at) = (silent(), Gateway::new(), 10);
        let acks = fill(&mut g, addr, &mut at);
        assert_eq!(g.tcp.len(), TCP_SLOTS);
        // Nothing is idle for long enough yet, so a new connection is refused.
        // Its own reset is the only sign, and it comes with the next poll.
        let syn = from(request(70, 0, 2, &[]), 1000);
        send(&mut g, &syn, addr, at);
        let p = wait(&mut g, &mut at, |p| to(p) == 1000);
        assert_eq!((p[33], &p[28..32]), (20, &71u32.to_be_bytes()[..]));
        assert_eq!(g.tcp.len(), TCP_SLOTS);

        // The first connection carries data again, so the second is the oldest.
        at += TCP_IDLE + 1;
        send(&mut g, &from(request(51, acks[0], 24, b"x"), 1), addr, at);
        g.poll(at);
        send(&mut g, &syn, addr, at);
        let p = wait(&mut g, &mut at, |p| p[33] & 4 != 0);
        assert_eq!((to(&p), &p[24..28]), (2, &acks[1].to_be_bytes()[..]));
        wait(&mut g, &mut at, |p| to(p) == 1000 && p[33] == 18);
        assert_eq!(g.tcp.len(), TCP_SLOTS);

        // The dropped connection stays closed for a client that missed the reset.
        send(&mut g, &from(request(51, acks[1], 24, b"late"), 2), addr, at);
        let p = wait(&mut g, &mut at, |p| to(p) == 2);
        assert_eq!((p[33], &p[24..28]), (4, &acks[1].to_be_bytes()[..]));
    }
    #[test]
    fn a_refused_upstream_connection_is_reported() {
        let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let (mut g, mut at) = (Gateway::new(), 10);
        for syn in [request(50, 0, 2, &[]), request6(50, 0, 2, &[])] {
            send(&mut g, &syn, closed, at);
            let h = if syn[0] >> 4 == 6 { 40 } else { 20 };
            let p = wait(&mut g, &mut at, |p| p[0] == syn[0]);
            assert_eq!((p[h + 13], &p[h + 8..h + 12]), (20, &51u32.to_be_bytes()[..]));
        }
        assert!(g.tcp.is_empty());
        // Never answer a reset with a reset.
        send(&mut g, &request(50, 1, 4, &[]), closed, at);
        send(&mut g, &request(50, 1, 20, &[]), closed, at);
        assert!(g.poll(at).is_empty());
    }
    /// cargo test --release -- --ignored --nocapture cost_of_a_full_table
    #[test]
    #[ignore]
    fn cost_of_a_full_table() {
        let (addr, mut g, mut at) = (silent(), Gateway::new(), 10);
        fill(&mut g, addr, &mut at);
        for keep in [TCP_SLOTS, 64] {
            let drop: Vec<_> = g.tcp.keys().skip(keep).copied().collect();
            drop.iter().for_each(|k| {
                g.tcp.remove(k);
            });
            let start = std::time::Instant::now();
            for _ in 0..2000 {
                at += 1;
                g.poll(at);
            }
            println!("{keep} idle flows: {:?} per poll", start.elapsed() / 2000);
        }
    }
    #[test]
    fn dns_pressure_preserves_udp_and_pending_queries() {
        // Bind only, without connecting or sending to a real resolver.
        let open = || -> io::Result<Udp> {
            Ok(Udp {
                socket: UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?,
                until: 30000,
                header: vec![0; 28],
                dns: DnsExchange::Empty,
            })
        };
        let target = |port, source| Target {
            host: Ipv4Addr::new(8, 8, 8, 8).into(),
            port,
            source,
        };
        let query = [0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        let reply = [0, 7, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        let mut g = Gateway::new();
        for i in 1..=32 {
            g.udp_flow(target(443, i), 0, open).unwrap();
        }
        assert!(g.udp_flow(target(443, 33), 0, open).is_none());
        for i in 1..=32 {
            g.udp_flow(target(53, i), 1, open).unwrap().dns.sent(&query);
        }
        assert!(g.udp_flow(target(53, 33), 2, open).is_none());
        g.udp_flow(target(53, 1), 2, open)
            .unwrap()
            .dns
            .received(&reply);
        for i in 33..=72 {
            let flow = g.udp_flow(target(53, i), 3, open).unwrap();
            flow.dns.sent(&query);
            flow.dns.received(&reply);
        }
        assert_eq!((g.udp.len(), g.dns.len()), (32, 32));
        for i in 2..=32 {
            assert_eq!(g.dns[&target(53, i)].dns, DnsExchange::Pending(7));
            assert!(g.udp.contains_key(&target(443, i)));
        }
        assert!(g.udp_flow(target(443, 33), 30001, open).is_some());
    }
    #[test]
    fn dns_unmatched_replies_and_concurrent_queries_do_not_free_slots() {
        let mut state = DnsExchange::Empty;
        let query = [0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        let mut reply = [0, 2, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        state.sent(&query);
        state.received(&reply);
        state.received(&query);
        state.received(&[0, 1, 0x81]);
        assert_eq!(state, DnsExchange::Pending(1));
        reply[1] = 1;
        state.received(&reply);
        assert_eq!(state, DnsExchange::Answered);
        state.sent(&query);
        assert_eq!(state, DnsExchange::Pending(1));
        state.sent(&query);
        state.received(&reply);
        assert_eq!(state, DnsExchange::Multiplexed);
    }
    #[test]
    fn udp_reply_uses_only_associated_endpoint_and_expires() {
        let sock = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        sock.set_read_timeout(Some(Wait::from_secs(2))).unwrap();
        let packet = request(0, 0, 0, b"bytes");
        let mut g = Gateway::new();
        g.route(
            &packet,
            Target::parse(&packet),
            sock.local_addr().unwrap(),
            10,
        );
        let mut buf = [0; 32];
        let (n, client) = sock.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"bytes");
        sock.send_to(b"return!", client).unwrap();
        let response = wait(&mut g, &mut 10, |p| p.ends_with(b"return!"));
        assert_eq!(&response[12..16], &packet[16..20]);
        g.poll(40001);
        assert!(g.udp.is_empty());
    }
    #[test]
    fn rejected_frames_never_open_public_sockets() {
        let mut g = Gateway::new();
        let p = request(0, 0, 0, b"data");
        g.deliver(&p, PEER + 1, 0);
        for n in 0..p.len() {
            g.deliver(&p[..n], PEER, 0);
        }
        let mut tampered = p;
        tampered[18] = 0;
        g.deliver(&tampered, PEER, 0);
        assert!(g.udp.is_empty() && g.tcp.is_empty());
    }
}
