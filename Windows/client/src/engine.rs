//! The tunnel runs on one thread in this process. The window sends commands
//! and receives events; packets go straight to the adapter channel.
use crate::{json::Json, sys, tls::Tls};
use hahascale_core::{mesh_peer, MTU};
use hahascale_runtime::{dial, doors, echo, grants, hosted::Channel, names::Names, now, slot, subnet::{local_traffic, Net, Upstream}, Identity, Runtime};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io,
    net::{Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs},
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        mpsc, Arc,
    },
    time::{Duration, Instant},
};

use crate::store::CONNECT as HOST;
use hahascale_serve::station::Signed;
const START: Duration = Duration::from_secs(15);
/// The controller probes a quiet connection well within this time.
const SILENCE: Duration = Duration::from_secs(35);

fn bad() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
#[cfg(debug_assertions)]
fn gone() -> io::Error {
    io::ErrorKind::ConnectionAborted.into()
}
pub fn ip(peer: u16) -> String {
    format!("10.203.{}.{}", peer >> 8, peer & 255)
}

#[derive(Clone)]
pub struct Ticket {
    pub token: String,
    pub id: String,
    pub ip: String,
    pub keys: Identity,
    /// The lock of the account, known before the first packet.
    pub signed: Signed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    None,
    Share,
    Peer(u16),
}
pub type Sink = Arc<dyn Fn(&[u8]) -> bool + Send + Sync>;
pub enum Command {
    DirectShare(bool),
    /// Refuse connections that other devices open.
    Shields(bool),
    /// Subnets behind this device, and those behind own devices.
    Subnets(Vec<Net>, Vec<(Net, u16)>),
    /// Answer questions about these devices.
    Names(Option<Names>),
    /// Ports of this device that are answered here.
    Doors(Vec<u16>, doors::Serve),
    /// Only these devices with these keys, or all of them.
    Lock(Signed),
    /// This account's other devices.
    Peers(Vec<String>),
    /// A complete set of grants between accounts, see `exit::Directory::rows`.
    Grants(Vec<String>),
    /// Look for exits: one own peer, or every granted one when empty.
    Discover(Vec<String>),
    Exit(Choice, u8),
    Ping { peer: u16, count: u32, id: u64, shared: bool },
    StopPing,
    /// The person accepted the new key of this device.
    Trust(u16),
    Adapter(Option<Sink>),
    Packet(Vec<u8>),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    None,
    Share,
    Failed,
    Paused,
    Peer(u16),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Probe,
    NoAddress,
    Fallback,
    V6,
    Lan,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Ping {
    pub id: u64,
    pub count: u64,
    pub received: u64,
    pub average: u64,
    pub min: u64,
    pub max: u64,
    /// None is a lost reply.
    pub last: Option<u64>,
    pub end: bool,
    /// The way a check of a shared device took; own devices have none.
    pub direct: Option<bool>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Ready,
    DirectShare(bool),
    Offer(u16),
    Exit(Exit),
    ExitPath(u16, bool),
    /// The way the last packet to a peer took.
    Sent(u16, bool),
    Direct(Vec<u16>),
    DirectExit(Vec<u16>),
    Paths { udp: bool, peers: Vec<(u16, Reason)> },
    Ping(Ping),
    /// The first key of a device, to be stored.
    Learned([u8; 12], [u8; 32]),
    /// The devices with a key: whether it changed, and the safety code.
    Keys(BTreeMap<u16, (bool, String)>),
    /// The last event. True when the controller refused this session.
    Closed(bool),
}

struct Selected {
    slot: u16,
    grant: Option<grants::Identity>,
    connected: bool,
    paused: bool,
    path: Option<u8>,
}
impl Selected {
    // Report only a live exit lease. Discovery and regular service probes
    // have their own routes and do not imply that this exit is direct.
    fn path(&mut self, state: u8) -> Option<Event> {
        if !matches!(state, 1 | 2) {
            self.path = None;
            return None;
        }
        (self.path.replace(state) != Some(state)).then_some(Event::ExitPath(self.slot, state == 2))
    }
}

type Out<'a> = &'a mut dyn FnMut(Event);
#[derive(Default)]
struct State {
    own: u16,
    auth: grants::Directory,
    candidates: BTreeMap<u16, Option<grants::Identity>>,
    offered: BTreeSet<u16>,
    selected: Option<Selected>,
    provider: bool,
    ping: Option<(echo::Ping, u64, Option<bool>)>,
    next_ping: u64,
    next_paths: u64,
    previous: Vec<Event>,
    recent: HashMap<u16, (bool, u64)>,
    adapter: Option<Sink>,
}

impl State {
    fn refresh(&mut self, rt: &mut Runtime, at: u64, wall: u64, out: Out) -> io::Result<()> {
        if let Some((peers, guests)) = self.auth.refresh(at, wall) {
            rt.update_authorized(&peers, &guests);
        }
        if self.selected.as_ref().is_some_and(|e| !self.auth.authorized(e.slot, &e.grant, at, wall)) {
            rt.select_exit(None)?;
            self.selected = None;
            out(Event::Exit(Exit::Failed));
        }
        if self.ping.as_ref().is_some_and(|(p, ..)| !p.authorized(&self.auth, rt, at, wall) || p.stalled(at)) {
            self.report(echo::Outcome::Stop, out);
        }
        Ok(())
    }
    fn report(&mut self, outcome: echo::Outcome, out: Out) {
        if let Some((p, id, direct)) = self.ping.as_mut() {
            let last = match outcome {
                echo::Outcome::Reply(v) => Some(v.max(1)),
                _ => None,
            };
            let (_, end) = p.complete(outcome);
            let [count, received, average, min, max] = p.totals();
            out(Event::Ping(Ping { id: *id, count, received, average, min, max, last, end, direct: *direct }));
            if end {
                self.ping = None;
            }
        }
    }
    fn send(&mut self, rt: &mut Runtime, p: &[u8], at: u64, out: Out) -> io::Result<()> {
        let peer = mesh_peer(p, self.own, true);
        if let Some(peer) = peer {
            if (p[9] == 1 || (p[0] >> 4 == 6 && p[6] == 58)) && !self.auth.own(peer, at) {
                return Ok(());
            }
        } else if self.selected.is_none() && !local_traffic(p, self.own, true) && !rt.carries(p, true) {
            return Ok(());
        }
        let direct = rt.submit_tun(p)?;
        if let Some(peer) = peer.filter(|v| *v < 65534) {
            if self.recent.get(&peer).is_some_and(|&(mode, until)| mode == direct && at < until) {
                return Ok(());
            }
            if self.recent.len() >= 128 {
                self.recent.retain(|_, (_, until)| at < *until);
            }
            if self.recent.len() < 128 {
                self.recent.insert(peer, (direct, at + 5000));
            }
            out(Event::Sent(peer, direct));
        }
        Ok(())
    }
    fn choose(&mut self, rt: &mut Runtime, choice: Choice, family: u8, at: u64, wall: u64, out: Out) -> io::Result<()> {
        rt.provide_exit(false);
        self.provider = false;
        self.selected = None;
        rt.select_exit(None)?;
        rt.set_exit_family(family)?;
        match choice {
            Choice::Share => {
                rt.provide_exit(true);
                self.provider = true;
                out(Event::Exit(Exit::Share));
            }
            Choice::None => out(Event::Exit(Exit::None)),
            Choice::Peer(peer) => {
                let grant = self.candidates.get(&peer).filter(|g| self.auth.authorized(peer, g, at, wall));
                let Some(grant) = grant.filter(|_| {
                    peer != self.own && self.offered.contains(&peer) && rt.offers().contains(&peer)
                }) else {
                    out(Event::Exit(Exit::Failed));
                    return Ok(());
                };
                rt.prepare_desktop_exit();
                rt.select_exit(Some(peer))?;
                self.selected =
                    Some(Selected { slot: peer, grant: grant.clone(), connected: false, paused: false, path: None });
            }
        }
        Ok(())
    }
    fn command(&mut self, rt: &mut Runtime, command: Command, out: Out) -> io::Result<()> {
        fn refs(v: &[String]) -> Vec<&str> {
            v.iter().map(String::as_str).collect()
        }
        let (at, wall) = (now(), sys::wall() as u64);
        self.refresh(rt, at, wall, out)?;
        match command {
            Command::DirectShare(on) => {
                let on = rt.set_direct_share(on);
                self.next_paths = 0;
                out(Event::DirectShare(on));
            }
            Command::Shields(up) => rt.set_shields(up),
            Command::Subnets(provide, via) => rt.set_subnets(&provide, &via),
            Command::Doors(ports, serve) => rt.set_doors(&ports, serve),
            Command::Lock(signed) => rt.lock(signed),
            Command::Names(names) => rt.set_names(names, Upstream::None),
            Command::Peers(peers) => self.auth.replace(&refs(&peers), self.own, at)?,
            Command::Grants(rows) => {
                self.auth.update(&["BEGIN"], self.own, at)?;
                if !rows.is_empty() {
                    self.auth.update(&refs(&rows), self.own, at)?;
                }
                self.auth.update(&["END"], self.own, at)?;
            }
            Command::Discover(peers) => {
                self.candidates = self.auth.candidates(&refs(&peers), at, wall)?;
                self.offered.clear();
                rt.discover(&self.candidates.keys().copied().collect::<Vec<_>>());
            }
            Command::Exit(choice, family) => self.choose(rt, choice, family, at, wall, out)?,
            Command::Ping { peer, count, id, shared } => {
                if peer == self.own {
                    return Err(bad());
                }
                let mut ping = echo::Ping::new(peer, &count.to_string(), None, at)?;
                let mut direct = None;
                if shared {
                    let grant = self.auth.host(peer, at, wall).cloned();
                    direct = Some(grant.is_none());
                    ping.shared(grant);
                }
                self.ping = Some((ping, id, direct));
            }
            Command::Trust(peer) => {
                rt.trust(peer);
                self.next_paths = 0;
            }
            Command::StopPing => self.report(echo::Outcome::Stop, out),
            Command::Adapter(sink) => self.adapter = sink,
            Command::Packet(p) if p.len() <= MTU => self.send(rt, &p, at, out)?,
            Command::Packet(_) => (),
        }
        self.refresh(rt, at, wall, out)
    }
    fn paths(&mut self, rt: &mut Runtime, out: Out) {
        let active: BTreeSet<_> = rt.paths(0).into_iter().collect();
        let idle = |kind| rt.paths(kind).into_iter().filter(|p| !active.contains(p));
        let live = |kind| rt.paths(kind).into_iter().filter(|p| active.contains(p));
        let mut peers = BTreeMap::new();
        peers.extend(idle(9).map(|p| (p, Reason::NoAddress)));
        peers.extend(idle(8).map(|p| (p, Reason::Probe)));
        peers.extend(rt.paths(10).into_iter().map(|p| (p, Reason::Fallback)));
        peers.extend(live(7).map(|p| (p, Reason::V6)));
        peers.extend(live(1).map(|p| (p, Reason::Lan)));
        let reports = vec![
            Event::Keys(rt.protected()),
            Event::Direct(active.iter().copied().take(64).collect()),
            Event::DirectExit(rt.paths(4).into_iter().take(64).collect()),
            Event::Paths { udp: rt.available(), peers: peers.into_iter().take(64).collect() },
        ];
        for (i, report) in reports.iter().enumerate() {
            if self.previous.get(i) != Some(report) {
                out(report.clone());
            }
        }
        self.previous = reports;
    }
    fn exit(&mut self, rt: &mut Runtime, out: Out) -> io::Result<()> {
        let Some(e) = self.selected.as_mut() else {
            return Ok(());
        };
        let [a, b, status] = rt.exit_status().ok_or_else(bad)?;
        if u16::from_be_bytes([a, b]) != e.slot {
            return Err(bad());
        }
        if status == 1 || status == 2 {
            if !e.connected || e.paused {
                out(Event::Exit(Exit::Peer(e.slot)));
            }
            e.connected = true;
            e.paused = false;
            e.path(status).map(out);
        } else if e.connected {
            e.path(status);
            if !e.paused {
                out(Event::Exit(Exit::Paused));
            }
            e.paused = true;
        } else if status == 3 {
            rt.select_exit(None)?;
            self.selected = None;
            out(Event::Exit(Exit::Failed));
        }
        Ok(())
    }
    /// Packets answered here never reach the adapter.
    fn answered(&mut self, rt: &mut Runtime, packet: &[u8], at: u64, out: Out) -> io::Result<bool> {
        let Some(peer) = mesh_peer(packet, self.own, false) else {
            // The runtime has checked who may speak for a subnet.
            return Ok(!local_traffic(packet, self.own, false) && !rt.carries(packet, false) && !self.selected.as_ref().is_some_and(|e| e.connected && !e.paused));
        };
        let v6 = packet[0] >> 4 == 6;
        if v6 && packet[6] != 58 || !v6 && packet[9] != 1 {
            return Ok(false);
        }
        if !self.auth.own(peer, at) {
            return Ok(true);
        }
        if v6 {
            if let Some(reply) = hahascale_core::mesh_echo6(packet, self.own) {
                self.send(rt, &reply, at, out)?;
                return Ok(true);
            }
        } else if packet[20] == 8 {
            if let Some(reply) = echo::reply(packet) {
                self.send(rt, &reply, at, out)?;
            }
            return Ok(true);
        } else if let Some(outcome) = self.ping.as_ref().and_then(|(p, ..)| p.echo_result(packet, at)) {
            self.report(outcome, out);
            return Ok(true);
        }
        Ok(false)
    }
    fn tick(&mut self, rt: &mut Runtime, out: Out) -> io::Result<()> {
        self.refresh(rt, now(), sys::wall() as u64, out)?;
        let frames = rt.poll()?;
        while let Some((id, key)) = rt.learned() {
            out(Event::Learned(id, key));
        }
        let (at, wall) = (now(), sys::wall() as u64);
        self.refresh(rt, at, wall, out)?;
        self.exit(rt, out)?;
        if !self.provider && !self.candidates.is_empty() {
            for peer in rt.offers() {
                if self.candidates.get(&peer).is_some_and(|g| self.auth.authorized(peer, g, at, wall))
                    && self.offered.insert(peer)
                {
                    out(Event::Offer(peer));
                }
            }
        }
        if let Some(outcome) = self.ping.as_ref().and_then(|(p, ..)| p.result(rt, at)) {
            self.report(outcome, out);
        }
        for packet in frames {
            if !self.answered(rt, &packet, at, out)? {
                if let Some(sink) = &self.adapter {
                    sink(&packet);
                }
            }
        }
        if let Some((p, ..)) = &mut self.ping {
            match p.poll(self.own, at, &mut self.next_ping)? {
                Some(echo::Probe::Echo(request)) => self.send(rt, &request, at, out)?,
                Some(echo::Probe::Exit(peer)) => rt.probe_exit(peer)?,
                Some(echo::Probe::Service) | None => (),
            }
        }
        if at >= self.next_paths {
            self.paths(rt, out);
            self.next_paths = at + 1000;
        }
        Ok(())
    }
}

/// The byte stream below the tunnel. Tests use a plain loopback socket.
enum Link {
    Tls(Box<Tls>),
    #[cfg(debug_assertions)]
    Plain(TcpStream, Vec<u8>),
}
impl Link {
    fn socket(&self) -> &TcpStream {
        match self {
            Link::Tls(t) => t.socket(),
            #[cfg(debug_assertions)]
            Link::Plain(s, _) => s,
        }
    }
    fn pump(&mut self, wire: &mut Channel) -> io::Result<bool> {
        let mut active = false;
        match self {
            Link::Tls(t) => {
                if !wire.full() {
                    let data = t.read(128 * 1024)?;
                    active = !data.is_empty();
                    wire.feed(&data);
                }
                t.flush()?;
                while wire.pending() > 0 && t.pending() < 64 * 1024 {
                    t.write(&wire.take(16 * 1024))?;
                }
            }
            #[cfg(debug_assertions)]
            Link::Plain(s, out) => {
                use std::io::{Read, Write};
                let mut part = [0; 65536];
                match s.read(&mut part) {
                    Ok(0) => return Err(gone()),
                    Ok(n) => {
                        active = true;
                        wire.feed(&part[..n]);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                    Err(e) => return Err(e),
                }
                out.extend(wire.take(usize::MAX));
                match s.write(out) {
                    Ok(n) => drop(out.drain(..n)),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(active)
    }
}

fn greeted(text: &[u8], ticket: &Ticket) -> bool {
    text.len() <= 512
        && std::str::from_utf8(text).ok().and_then(Json::parse).is_some_and(|v| {
            v.str("id") == ticket.id
                && v.str("ip") == ticket.ip
                && v.get("v").int() == Some(1)
                && v.get("mtu").int() == Some(1280)
                && !v.has("error")
        })
}
fn open(ticket: &Ticket, fixture: Option<SocketAddr>) -> io::Result<(Runtime, Link)> {
    let end = Instant::now() + START;
    let own = slot(&ticket.ip)?;
    let mut wire = Channel::new(if fixture.is_some() { "tunnel.example.test" } else { HOST }, &ticket.token, own)?;
    let mut link = match fixture {
        #[cfg(debug_assertions)]
        Some(address) if address.ip().is_loopback() => {
            let s = TcpStream::connect_timeout(&address, START)?;
            s.set_nonblocking(true)?;
            Link::Plain(s, Vec::new())
        }
        Some(_) => return Err(bad()),
        None => {
            let s = dial::connect_controller(&dial::controller_addresses((HOST, 443).to_socket_addrs()?))?;
            Link::Tls(Box::new(Tls::connect(s, HOST, end.saturating_duration_since(Instant::now()))?))
        }
    };
    link.socket().set_nodelay(true)?;
    (wire.local, wire.local6) = match link.socket().local_addr()? {
        SocketAddr::V4(v) => (*v.ip(), None),
        SocketAddr::V6(v) => (Ipv4Addr::UNSPECIFIED, Some(*v.ip())),
    };
    if let SocketAddr::V4(v) = link.socket().peer_addr()? {
        wire.remote = Some(*v.ip());
    }
    loop {
        link.pump(&mut wire)?;
        if let Some(text) = wire.greeting()? {
            if !greeted(&text, ticket) {
                return Err(bad());
            }
            let mut rt = Runtime::attached(wire, ticket.keys.clone())?;
            rt.lock(ticket.signed.clone());
            return Ok((rt, link));
        }
        if Instant::now() > end {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn wait(rx: &mpsc::Receiver<Command>, active: bool) -> Result<Command, mpsc::RecvTimeoutError> {
    if !active {
        return rx.recv_timeout(Duration::from_millis(5));
    }
    // A short channel timeout can take an entire 15.6 ms clock tick. The
    // standard sleep uses a high-resolution timer without changing the system.
    match rx.try_recv() {
        Ok(command) => Ok(command),
        Err(mpsc::TryRecvError::Disconnected) => Err(mpsc::RecvTimeoutError::Disconnected),
        Err(mpsc::TryRecvError::Empty) => {
            std::thread::sleep(Duration::from_micros(500));
            Err(mpsc::RecvTimeoutError::Timeout)
        }
    }
}
fn run(ticket: Ticket, fixture: Option<SocketAddr>, rx: &mpsc::Receiver<Command>, stop: &AtomicBool, out: Out) -> io::Result<()> {
    let (mut rt, mut link) = open(&ticket, fixture)?;
    let mut state = State { own: slot(&ticket.ip)?, ..Default::default() };
    drop(ticket);
    if !stop.load(Relaxed) {
        out(Event::Ready);
    }
    let mut heard = Instant::now();
    let mut busy = Instant::now();
    loop {
        if link.pump(rt.wire())? {
            heard = Instant::now();
            busy = heard;
        } else if heard.elapsed() > SILENCE {
            return Err(io::ErrorKind::TimedOut.into());
        }
        state.tick(&mut rt, out)?;
        if rt.wire().pending() > 0 {
            link.pump(rt.wire())?;
        }
        if rt.wire().more() {
            continue;
        }
        // Traffic in either direction keeps the short interval for a moment.
        let active = rt.provider_active() || busy.elapsed() < Duration::from_millis(200);
        match wait(rx, active) {
            Ok(first) => {
                for command in std::iter::once(first).chain(rx.try_iter().take(63)) {
                    if matches!(command, Command::Packet(_)) {
                        busy = Instant::now();
                    }
                    state.command(&mut rt, command, out)?;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => (),
            Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
        }
        if stop.load(Relaxed) {
            return Ok(());
        }
    }
}

/// Dropping the last copy ends the tunnel.
#[derive(Clone)]
pub struct Engine {
    tx: mpsc::SyncSender<Command>,
    stop: Arc<AtomicBool>,
}
impl Engine {
    pub fn start(ticket: Ticket, fixture: Option<SocketAddr>, events: impl Fn(Event) + Send + 'static) -> io::Result<Engine> {
        let (tx, rx) = mpsc::sync_channel(512);
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        std::thread::Builder::new().name("tunnel".into()).spawn(move || {
            let result = run(ticket, fixture, &rx, &flag, &mut |e| events(e));
            // No command is accepted once the end is known.
            drop(rx);
            events(Event::Closed(result.is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied)));
        })?;
        Ok(Engine { tx, stop })
    }
    pub fn stop(&self) {
        self.stop.store(true, Relaxed);
    }
    /// False when the tunnel has ended or does not keep up.
    pub fn send(&self, command: Command) -> bool {
        self.tx.try_send(command).is_ok()
    }
    /// The adapter waits for room instead of dropping a burst.
    pub fn packet(&self, data: Vec<u8>) -> bool {
        self.tx.send(Command::Packet(data)).is_ok()
    }
}

/// The text protocol of the earlier tunnel process, so that its end-to-end
/// tests (with a local control server, not included) run against this engine. Loopback only.
#[cfg(debug_assertions)]
pub fn fixture(address: &str) -> io::Result<()> {
    use std::io::Write;
    fn text(e: Event) -> Option<String> {
        let path = |d| if d { "DIRECT" } else { "RELAY" };
        let list = |name: &str, v: Vec<u16>| v.iter().fold(name.to_owned(), |s, p| s + "\t" + &ip(*p));
        Some(match e {
            Event::Ready => "READY\nCAPABILITY\tDIRECTSHARE".into(),
            Event::DirectShare(on) => format!("DIRECTSHARE\t{}", u8::from(on)),
            Event::Offer(p) => format!("OFFER\t{}", ip(p)),
            Event::Exit(Exit::None) => "EXIT\tnone".into(),
            Event::Exit(Exit::Share) => "EXIT\tshare".into(),
            Event::Exit(Exit::Failed) => "EXIT\tfailed".into(),
            Event::Exit(Exit::Paused) => "EXIT\tpaused".into(),
            Event::Exit(Exit::Peer(p)) => format!("EXIT\t{}", ip(p)),
            Event::ExitPath(p, d) => format!("EXITPATH\t{}\t{}", ip(p), path(d)),
            Event::Sent(p, d) => format!("SENT\t{}\t{}", ip(p), path(d)),
            Event::Direct(v) => list("DIRECT", v),
            Event::DirectExit(v) => list("DIRECTEXIT", v),
            Event::Paths { udp, peers } => {
                peers.iter().fold(format!("PATHS\t{}", if udp { "WAIT" } else { "NOUDP" }), |s, (p, r)| {
                    let r = match r {
                        Reason::Probe => "PROBE",
                        Reason::NoAddress => "NOADDR",
                        Reason::Fallback => "FALLBACK",
                        Reason::V6 => "V6",
                        Reason::Lan => "LAN",
                    };
                    format!("{s}\t{}={r}", ip(*p))
                })
            }
            Event::Ping(p) => {
                let last = p.last.map_or(-1, |v| v as i64);
                let id = if p.id == 0 { String::new() } else { format!("\t{}", p.id) };
                let way = p.direct.map_or(String::new(), |d| format!("\t{}", path(d)));
                let end = u8::from(p.end);
                format!("PING\t{}\t{}\t{}\t{}\t{}\t{last}\t{end}{id}{way}", p.count, p.received, p.average, p.min, p.max)
            }
            Event::Learned(id, key) => format!("KEY\t{}\t{}", sys::hex(&id), sys::hex(&key)),
            Event::Keys(all) => {
                let rows = all.iter().map(|(p, (changed, code))| format!("CODE\t{}\t{}\t{code}", ip(*p), if *changed { "CHANGED" } else { "OK" }));
                rows.collect::<Vec<_>>().join("\n")
            }
            Event::Closed(_) => return None,
        })
    }
    fn parse(line: &str, rows: &mut Vec<String>) -> io::Result<Option<Command>> {
        let f: Vec<_> = line.split('\t').collect();
        let list = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        Ok(Some(match f[..] {
            ["DIRECTSHARE", v] => Command::DirectShare(v == "1"),
            ["SHIELDS", v] => Command::Shields(v == "1"),
            ["PEERS", ref v @ ..] => Command::Peers(list(v)),
            ["GRANTS", "BEGIN"] => {
                rows.clear();
                return Ok(None);
            }
            ["GRANTS", "END"] => Command::Grants(std::mem::take(rows)),
            ["GRANTS", ref v @ ..] => {
                for row in v {
                    let (head, end) = row.rsplit_once(',').ok_or_else(bad)?;
                    let end = if end == "-" { end.into() } else { crate::exit::date(end).ok_or_else(bad)?.to_string() };
                    rows.push(format!("{head},{end}"));
                }
                return Ok(None);
            }
            ["DISCOVER", ref v @ ..] => Command::Discover(list(v)),
            ["EXIT", choice, ref family @ ..] => Command::Exit(
                match choice {
                    "none" => Choice::None,
                    "share" => Choice::Share,
                    v => Choice::Peer(slot(v)?),
                },
                family.first().map_or(Ok(0), |v| v.parse()).map_err(|_| bad())?,
            ),
            [mode @ ("PING" | "SHAREPING"), peer, count, ref id @ ..] => Command::Ping {
                peer: slot(peer)?,
                count: count.parse().map_err(|_| bad())?,
                id: id.first().map_or(Ok(0), |v| v.parse()).map_err(|_| bad())?,
                shared: mode == "SHAREPING",
            },
            ["TRUST", peer] => Command::Trust(slot(peer)?),
            ["STOPPING"] => Command::StopPing,
            ["TUN", v] => Command::Packet(sys::unbase64(v).ok_or_else(bad)?),
            _ => return Err(bad()),
        }))
    }
    let mut lines = io::stdin().lines();
    let mut keys = String::new();
    let first = loop {
        let line = lines.next().ok_or_else(bad)??;
        match line.split('\t').collect::<Vec<_>>()[..] {
            ["IDENTITY", secret] => keys = secret.into(),
            ["KNOWN", id, key] => keys += &format!("\n{id} {key}"),
            _ => break line,
        }
    };
    let ["OPEN", token, id, own] = first.split('\t').collect::<Vec<_>>()[..] else {
        return Err(bad());
    };
    let ticket = Ticket { token: token.into(), id: id.into(), ip: own.into(), keys: Identity::parse(&keys).ok_or_else(bad)?, signed: None };
    let print = |s: String| {
        let mut out = io::stdout().lock();
        let _ = writeln!(out, "{s}").and_then(|_| out.flush());
    };
    let engine = Engine::start(ticket, Some(address.parse().map_err(|_| bad())?), move |e| {
        if e == Event::Closed(false) || e == Event::Closed(true) {
            print("ERROR".into());
            std::process::exit(1);
        }
        text(e).map(print);
    })?;
    engine.send(Command::Adapter(Some(Arc::new(move |p| {
        print(format!("TUN\t{}", sys::base64(p)));
        true
    }))));
    let mut rows = Vec::new();
    for line in lines {
        let line = line?;
        if line == "CLOSE" {
            std::process::exit(0);
        }
        if let Some(command) = parse(&line, &mut rows)? {
            engine.send(command);
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exit_path_changes_and_lease_resumption() {
        let mut exit = Selected { slot: 5, grant: None, connected: true, paused: false, path: None };
        let seen: Vec<_> = [0, 1, 1, 2, 2, 3, 2, 1].into_iter().filter_map(|s| exit.path(s)).collect();
        assert_eq!(seen, [false, true, true, false].map(|d| Event::ExitPath(5, d)));
    }
    #[test]
    fn greeting_must_match_the_ticket() {
        let t = Ticket { token: "a".repeat(64), id: "b".repeat(24), ip: "10.203.0.7".into(), keys: Identity::generate().unwrap(), signed: None };
        let good = format!(r#"{{"v":1,"id":"{}","ip":"10.203.0.7","mtu":1280}}"#, t.id);
        assert!(greeted(good.as_bytes(), &t));
        for bad in [good.replace("0.7", "0.8"), good.replace("1280", "1500"), good.replace("{", "{\"error\":1,"), " ".repeat(600)] {
            assert!(!greeted(bad.as_bytes(), &t));
        }
    }
    #[test]
    fn a_dead_controller_closes_without_a_ready_event() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || drop(listener.accept()));
        let (tx, rx) = mpsc::channel();
        let t = Ticket { token: "a".repeat(64), id: "b".repeat(24), ip: "10.203.0.7".into(), keys: Identity::generate().unwrap(), signed: None };
        let e = Engine::start(t, Some(address), move |e| tx.send(e).unwrap()).unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), Event::Closed(false));
        assert!(!e.send(Command::StopPing));
    }
}
