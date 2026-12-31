//! Reaches subnets behind other devices, and lets them reach those behind this one.
//!
//! The mesh carries only traffic between its own addresses. So each packet for a subnet
//! travels inside a UDP packet between two devices, through an adapter of its own.
use crate::{
    api::lock,
    firewall::{self, run},
    peer::Friends,
};
use std::{
    collections::HashSet,
    fs::{self, File},
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, UdpSocket},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    process::Command,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

pub const PORT: u16 = 39993;
/// Leaves room for the outer headers in the MTU of the mesh, which is 1280.
pub const MTU: u32 = 1252;
const LINK: &str = "hroute0";
/// Before the rules of an exit, which begin at 5180.
const TABLE: &str = "5170";
const MESH: &str = "10.203.0.0/16";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Net {
    start: u32,
    bits: u8,
}
impl Net {
    /// A private IPv4 network, written with its first address.
    pub fn parse(value: &str) -> Option<Self> {
        let (ip, bits) = value.split_once('/')?;
        let (start, bits) = (u32::from(ip.parse::<Ipv4Addr>().ok()?), bits.parse::<u8>().ok().filter(|b| (1..=32).contains(b))?);
        let net = Self { start, bits };
        let inside = |pool: &str, n: u8| bits >= n && Self { start: u32::from(pool.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED)), bits: n }.has(start.into());
        let private = inside("10.0.0.0", 8) || inside("172.16.0.0", 12) || inside("192.168.0.0", 16);
        let mesh = Self { start: u32::from(Ipv4Addr::new(10, 203, 0, 0)), bits: 16 };
        let apart = !mesh.has(start.into()) && !net.has(mesh.start.into());
        (start & net.mask() == start && private && apart).then_some(net)
    }
    /// One address of the internet, for a site behind an app connector.
    pub fn site(net: hahascale_runtime::subnet::Net) -> Option<Self> {
        let ip = net.to_string().strip_suffix("/32")?.parse().ok()?;
        hahascale_runtime::subnet::public(ip).then_some(Self { start: ip.into(), bits: 32 })
    }
    fn mask(self) -> u32 {
        u32::MAX << (32 - self.bits)
    }
    pub fn has(self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask() == self.start
    }
}
impl std::fmt::Display for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.start), self.bits)
    }
}

/// What the packets are checked against.
#[derive(Clone, PartialEq)]
pub struct Plan {
    pub me: Ipv4Addr,
    /// Subnets behind this device, approved in the user center.
    pub provide: Vec<Net>,
    /// Subnets behind other devices.
    pub via: Vec<(Net, Ipv4Addr)>,
    /// Other computers of the subnet see this device instead of the real sender.
    pub hide: bool,
    /// Computers of the shared subnet cannot begin a connection to the devices.
    pub stateful: bool,
}
fn ends(packet: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let ip = |at: usize| Ipv4Addr::new(packet[at], packet[at + 1], packet[at + 2], packet[at + 3]);
    Some((ip(12), ip(16)))
}
impl Plan {
    /// The device that this packet of our system goes to.
    fn outward(&self, packet: &[u8], friends: &HashSet<IpAddr>) -> Option<Ipv4Addr> {
        let (from, to) = ends(packet)?;
        if friends.contains(&to.into()) {
            return self.provide.iter().any(|n| n.has(from)).then_some(to);
        }
        if from != self.me {
            return None;
        }
        let known = self.via.iter().filter(|(n, ip)| n.has(to) && friends.contains(&(*ip).into()));
        known.max_by_key(|(n, _)| n.bits).map(|v| v.1)
    }
    /// A device may only speak for itself, or for its own subnet to us.
    fn inward(&self, packet: &[u8], sender: Ipv4Addr, friends: &HashSet<IpAddr>) -> bool {
        let Some((from, to)) = ends(packet) else { return false };
        friends.contains(&sender.into())
            && (from == sender && self.provide.iter().any(|n| n.has(to))
                || to == self.me && self.via.iter().any(|(n, ip)| *ip == sender && n.has(from)))
    }
}

pub struct Router {
    stop: Arc<AtomicBool>,
    plan: Arc<Mutex<Plan>>,
    loops: Vec<JoinHandle<()>>,
    routes: HashSet<Net>,
    /// Interfaces that did not forward before.
    forwarding: Vec<String>,
}
fn ip(line: &str) -> bool {
    run("ip", &line.split(' ').collect::<Vec<_>>(), "")
}
fn tun() -> io::Result<File> {
    let file = File::options().read(true).write(true).custom_flags(libc::O_CLOEXEC).open("/dev/net/tun")?;
    // SAFETY: a zeroed request with a short, NUL-terminated name. The kernel only reads it.
    let done = unsafe {
        let mut request: libc::ifreq = std::mem::zeroed();
        for (to, from) in request.ifr_name.iter_mut().zip(LINK.bytes()) {
            *to = from as _;
        }
        request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as _;
        libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF as _, &mut request)
    };
    if done == 0 { Ok(file) } else { Err(io::Error::last_os_error()) }
}
/// False once the wait is over without data.
fn ready(fd: i32) -> bool {
    let mut one = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    // SAFETY: one valid structure.
    unsafe { libc::poll(&mut one, 1, 500) > 0 }
}
fn forwards(name: &str) -> String {
    format!("/proc/sys/net/ipv4/conf/{name}/forwarding")
}
fn is_one(path: &str) -> bool {
    fs::read_to_string(path).is_ok_and(|v| v.trim() == "1")
}

impl Router {
    pub fn open(plan: Plan, friends: Friends) -> io::Result<Self> {
        let socket = UdpSocket::bind((plan.me, PORT))?;
        socket.set_read_timeout(Some(Duration::from_millis(500)))?;
        let file = tun()?;
        if !ip(&format!("link set {LINK} mtu {MTU} up")) {
            return Err(io::Error::new(io::ErrorKind::NotFound, "iproute2"));
        }
        let (stop, me) = (Arc::new(AtomicBool::new(false)), plan.me);
        let shared = Arc::new(Mutex::new(plan.clone()));
        let (mut reader, mut writer, sender) = (file.try_clone()?, file, socket.try_clone()?);
        let (stop1, plan1, friends1) = (stop.clone(), shared.clone(), friends.clone());
        let out = thread::spawn(move || {
            let mut data = [0; 2048];
            while !stop1.load(Ordering::Acquire) {
                if !ready(reader.as_raw_fd()) {
                    continue;
                }
                let Ok(n) = reader.read(&mut data) else { break };
                let to = lock(&plan1).outward(&data[..n], &lock(&friends1));
                if let Some(to) = to {
                    let _ = sender.send_to(&data[..n], (to, PORT));
                }
            }
        });
        let (stop2, plan2) = (stop.clone(), shared.clone());
        let back = thread::spawn(move || {
            let mut data = [0; 2048];
            while !stop2.load(Ordering::Acquire) {
                let Ok((n, from)) = socket.recv_from(&mut data) else { continue };
                let IpAddr::V4(sender) = from.ip() else { continue };
                if from.port() == PORT && lock(&plan2).inward(&data[..n], sender, &lock(&friends)) {
                    let _ = writer.write_all(&data[..n]);
                }
            }
        });
        let empty = Plan { me, provide: Vec::new(), via: Vec::new(), hide: true, stateful: true };
        let mut router = Self { stop, plan: Arc::new(Mutex::new(empty)), loops: vec![out, back], routes: HashSet::new(), forwarding: Vec::new() };
        let done = router.system(&plan);
        router.plan = shared;
        if done { Ok(router) } else { Err(io::Error::other("firewall")) }
    }
    pub fn me(&self) -> Ipv4Addr {
        lock(&self.plan).me
    }
    /// False if the system does not accept the routes or rules.
    pub fn change(&mut self, plan: &Plan) -> bool {
        if *lock(&self.plan) == *plan {
            return true;
        }
        let done = self.system(plan);
        *lock(&self.plan) = plan.clone();
        done
    }
    fn system(&mut self, plan: &Plan) -> bool {
        let wanted: HashSet<_> = plan.via.iter().map(|v| v.0).collect();
        for net in self.routes.difference(&wanted) {
            ip(&format!("route del {net} dev {LINK} metric 5000"));
        }
        let mut good = true;
        for net in wanted.difference(&self.routes) {
            // A network that this computer is in itself has a lower metric and stays first.
            good &= ip(&format!("route replace {net} dev {LINK} src {} metric 5000", plan.me));
        }
        self.routes = wanted;
        let before = lock(&self.plan).clone();
        if (&before.provide, before.hide, before.stateful) == (&plan.provide, plan.hide, plan.stateful) {
            return good;
        }
        self.unshare(!before.provide.is_empty());
        if plan.provide.is_empty() {
            return good;
        }
        let subnets: Vec<_> = plan.provide.iter().map(Net::to_string).collect();
        good &= ip(&format!("route replace {MESH} dev {LINK} table {TABLE}"));
        for net in &subnets {
            good &= ip(&format!("rule add from {net} to {MESH} lookup {TABLE} priority {TABLE}"));
        }
        self.forward(&plan.provide);
        // The answers of a site come back only if it saw this computer.
        let hidden: Vec<_> = plan.provide.iter().filter(|n| plan.hide || hahascale_runtime::subnet::public(n.start.into())).map(Net::to_string).collect();
        good && firewall::share_subnets(LINK, &subnets, &hidden, plan.stateful)
    }
    /// Only the interfaces that need it, and only while the system does not forward anyway.
    fn forward(&mut self, provide: &[Net]) {
        if is_one("/proc/sys/net/ipv4/ip_forward") {
            return;
        }
        let mut names = HashSet::from([LINK.to_string()]);
        for net in provide {
            // Some of these may be this computer itself, which answers with "lo".
            let last = net.start | !net.mask();
            for host in [net.start.saturating_add(1), net.start.saturating_add(2), last.saturating_sub(1)] {
                let host = Ipv4Addr::from(host.clamp(net.start, last)).to_string();
                let found = Command::new("ip").args(["-o", "route", "get", &host]).output();
                let found = found.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
                let mut words = found.split_whitespace().skip_while(|w| *w != "dev");
                names.extend(words.nth(1).filter(|n| *n != "lo").map(Into::into));
            }
        }
        for name in names {
            if !is_one(&forwards(&name)) && fs::write(forwards(&name), "1").is_ok() {
                self.forwarding.push(name);
            }
        }
    }
    fn unshare(&mut self, used: bool) {
        for name in self.forwarding.drain(..) {
            if !is_one("/proc/sys/net/ipv4/ip_forward") {
                let _ = fs::write(forwards(&name), "0");
            }
        }
        if used {
            clean();
        }
    }
}
/// Also removes what a killed service left.
pub fn clean() {
    while ip(&format!("rule del priority {TABLE}")) {}
    firewall::stop_sharing();
}
impl Drop for Router {
    fn drop(&mut self) {
        let used = !lock(&self.plan).provide.is_empty();
        self.unshare(used);
        self.stop.store(true, Ordering::Release);
        for one in self.loops.drain(..) {
            let _ = one.join(); // The adapter and its routes end with the last copy.
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn net(value: &str) -> Net {
        Net::parse(value).unwrap()
    }
    fn packet(from: [u8; 4], to: [u8; 4]) -> Vec<u8> {
        let mut data = vec![0x45; 28];
        data[12..16].copy_from_slice(&from);
        data[16..20].copy_from_slice(&to);
        data
    }
    #[test]
    fn networks() {
        assert_eq!(net("192.168.1.0/24").to_string(), "192.168.1.0/24");
        for bad in ["192.168.1.1/24", "0.0.0.0/0", "8.8.8.0/24", "10.0.0.0/8", "10.203.4.0/24", "10.202.0.0/15", "192.168.1.0", "fd00::/8", "172.0.0.0/8", "10.0.0.0/33"] {
            assert!(Net::parse(bad).is_none(), "{bad}");
        }
    }
    #[test]
    fn packets() {
        let (me, router, other) = ([10, 203, 0, 1], [10, 203, 0, 5], [10, 203, 0, 6]);
        let friends: HashSet<IpAddr> = [IpAddr::from(router), other.into()].into();
        let plan = Plan { me: me.into(), provide: vec![net("10.1.0.0/16")], via: vec![(net("192.168.0.0/16"), other.into()), (net("192.168.1.0/24"), router.into())], hide: true, stateful: true };
        let out = |from, to| plan.outward(&packet(from, to), &friends);
        assert_eq!(out(me, [192, 168, 1, 9]), Some(router.into()));
        assert_eq!(out(me, [192, 168, 2, 9]), Some(other.into()));
        assert_eq!((out(me, [8, 8, 8, 8]), out([1, 1, 1, 1], [192, 168, 1, 9])), (None, None));
        assert_eq!((out([10, 1, 2, 3], router), out([10, 2, 2, 3], router)), (Some(router.into()), None));
        let back = |from, to, sender: [u8; 4]| plan.inward(&packet(from, to), sender.into(), &friends);
        assert!(back(router, [10, 1, 2, 3], router) && back([192, 168, 1, 9], me, router));
        // Another sender, another subnet, a stranger, and a target that is not shared.
        assert!(!back(other, [10, 1, 2, 3], router) && !back([192, 168, 2, 9], me, router));
        assert!(!back([10, 203, 0, 9], [10, 1, 2, 3], [10, 203, 0, 9]) && !back(router, [10, 9, 2, 3], router) && !back(router, me, router));
        assert!(!plan.inward(&[0x45; 8], router.into(), &friends) && plan.outward(&[0x60; 40], &friends).is_none());
    }
}
