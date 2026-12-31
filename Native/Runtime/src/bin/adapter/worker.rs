//! Lifetime of one adapter. "EXIT\t<0|4|6>\t<controller addresses>" routes the
//! whole machine through it, "NONE" restores local routes. "PAUSE" and "RESUME"
//! remove and recreate the interface. EOF ends everything.
use super::{
    dns,
    netlink::{Netlink, Prefix, Route, Rule, MAIN},
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{fs::OpenOptionsExt, net::UnixStream},
    },
    path::Path,
    process::{Command, Stdio},
};

const MESH4: Prefix = Prefix::new(IpAddr::V4(Ipv4Addr::new(10, 203, 0, 0)), 16);
const MESH6: Prefix = Prefix::new(
    IpAddr::V6(Ipv6Addr::new(0xfd73, 0x6861, 0x6861, 0, 0, 0, 0, 0)),
    112,
);
const TABLE: u32 = 51203;
const PRIORITY: u32 = 5180; // Before other VPN clients' catch-all rules.
const LOCK: &str = "/run/hahascale-adapter.lock";

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Failure {
    Busy,
    Conflict,
    Device,
    System,
}
impl Failure {
    fn code(self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::Conflict => "route",
            Self::Device => "tun",
            Self::System => "system",
        }
    }
}
impl From<io::Error> for Failure {
    fn from(_: io::Error) -> Self {
        Self::System
    }
}

fn mesh(text: &str) -> Option<Ipv4Addr> {
    let ip: Ipv4Addr = text.parse().ok()?;
    let [a, b, c, d] = ip.octets();
    let slot = u16::from_be_bytes([c, d]);
    (a == 10 && b == 203 && (1..65534).contains(&slot) && ip.to_string() == text).then_some(ip)
}
fn mesh6(ip: Ipv4Addr) -> Ipv6Addr {
    let [_, _, c, d] = ip.octets();
    let slot = u16::from_be_bytes([c, d]);
    Ipv6Addr::new(0xfd73, 0x6861, 0x6861, 0, 0, 0, 0, slot)
}

#[derive(Debug, PartialEq, Eq)]
struct Request {
    family: u8,
    controller: Vec<IpAddr>,
}
fn request(line: &str) -> Option<Option<Request>> {
    if line == "NONE" {
        return Some(None);
    }
    let (family, list) = line.strip_prefix("EXIT\t")?.split_once('\t')?;
    let family = match family {
        "0" => 0,
        "4" => 4,
        "6" => 6,
        _ => return None,
    };
    let controller: Vec<IpAddr> = list
        .split(',')
        .map(|v| v.parse().ok())
        .collect::<Option<_>>()?;
    // A controller inside the mesh would make the tunnel carry itself.
    let bad = |ip: &IpAddr| {
        let one = Prefix::new(*ip, if ip.is_ipv4() { 32 } else { 128 });
        one.overlaps(&MESH4) || one.overlaps(&MESH6) || ip.is_unspecified() || ip.is_loopback()
    };
    if controller.is_empty() || controller.len() > 16 || controller.iter().any(bad) {
        return None;
    }
    Some(Some(Request { family, controller }))
}

/// Connections made while no source is chosen yet, or already using the mesh
/// address, follow the exit. Sockets bound to another interface keep it, as on
/// Windows, so incoming connections from the LAN and Internet still work.
fn plan(link: u32, own: IpAddr, controller: &[IpAddr]) -> (Vec<Route>, Vec<Rule>) {
    let v6 = own.is_ipv6();
    let throw = |net, len| Route {
        to: Prefix::new(net, len),
        table: TABLE,
        via: None,
    };
    let mut routes: Vec<_> = controller
        .iter()
        .filter(|ip| ip.is_ipv6() == v6)
        .map(|ip| throw(*ip, if v6 { 128 } else { 32 }))
        .collect();
    let (any, default, mtu): (IpAddr, _, _) = if v6 {
        let public = Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0);
        let any = Ipv6Addr::UNSPECIFIED.into();
        (any, Prefix::new(public.into(), 3), 1280)
    } else {
        // Multicast and broadcast discovery stays on the LAN.
        routes.push(throw(Ipv4Addr::new(224, 0, 0, 0).into(), 3));
        let any = Ipv4Addr::UNSPECIFIED.into();
        (any, Prefix::new(any, 0), 1232)
    };
    routes.push(Route {
        to: default,
        table: TABLE,
        via: Some((link, own, mtu)),
    });
    let rule = |n, table, from, skip_default| Rule {
        v6,
        priority: PRIORITY + n,
        table,
        from,
        skip_default,
    };
    let rules = vec![
        rule(0, MAIN, None, true),
        rule(1, TABLE, Some(any), false),
        rule(2, TABLE, Some(own), false),
    ];
    (routes, rules)
}

struct Adapter {
    net: Netlink,
    name: String,
    link: u32,
    own: Ipv4Addr,
    v6: bool,
    exit: Option<u8>,
    dns: Option<dns::Active>,
}

/// A wider existing route is harmless, ours is more specific. One inside the
/// mesh would silently take over some devices.
fn conflict(net: &mut Netlink, ours: Prefix) -> io::Result<bool> {
    let rows = net.routes(ours.net.is_ipv6())?;
    Ok(rows
        .iter()
        .any(|r| r.to.len >= ours.len && r.to.overlaps(&ours)))
}

impl Adapter {
    fn open(own: Ipv4Addr) -> Result<(Self, File), Failure> {
        let mut net = Netlink::open()?;
        clean(&mut net);
        dns::recover();
        if conflict(&mut net, MESH4)? {
            return Err(Failure::Conflict);
        }
        let (tun, name) = tun().map_err(|_| Failure::Device)?;
        let link = fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .ok_or(Failure::Device)?;
        let mesh = |to, source: IpAddr| Route {
            to,
            table: MAIN,
            via: Some((link, source, 1280)),
        };
        net.address(link, own.into())?;
        net.up(link, 1280)?;
        net.route(&mesh(MESH4, own.into()))?;
        let own6: IpAddr = mesh6(own).into();
        // IPv6 is optional. The device stays reachable over IPv4 without it.
        let v6 = fs::read_to_string(format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6"))
            .is_ok_and(|v| v.trim() == "0")
            && !conflict(&mut net, MESH6)?
            && net.address(link, own6).is_ok()
            && net.route(&mesh(MESH6, own6)).is_ok();
        let adapter = Self {
            net,
            name,
            link,
            own,
            v6,
            exit: None,
            dns: None,
        };
        Ok((adapter, tun))
    }

    fn change(&mut self, request: Option<Request>) -> Result<(), Failure> {
        let Some(wanted) = request else {
            self.restore();
            return Ok(());
        };
        if self.exit == Some(wanted.family) {
            return Ok(());
        }
        if !self.v6 {
            // Never leave public IPv6 on the local route without saying so.
            let rows = self.net.routes(true)?;
            if wanted.family == 6
                || rows
                    .iter()
                    .any(|r| r.to.len <= 3 && r.link > 1 && r.table == MAIN)
            {
                return Err(Failure::System);
            }
        }
        let result = self.apply(&wanted);
        if result.is_err() {
            self.restore();
        }
        result
    }
    fn apply(&mut self, wanted: &Request) -> Result<(), Failure> {
        if self.exit.is_none() {
            let mut sources: Vec<IpAddr> = vec![self.own.into()];
            if self.v6 {
                sources.push(mesh6(self.own).into());
            }
            for own in sources {
                let (routes, rules) = plan(self.link, own, &wanted.controller);
                for route in &routes {
                    self.net.route(route)?;
                }
                for rule in &rules {
                    self.net.rule(rule, true)?;
                }
            }
        }
        if let Some(active) = self.dns.take() {
            dns::disable(active);
        }
        self.dns = Some(dns::enable(&self.name, wanted.family == 6)?);
        self.exit = Some(wanted.family);
        Ok(())
    }
    fn restore(&mut self) {
        if let Some(active) = self.dns.take() {
            dns::disable(active);
        }
        clean(&mut self.net);
        self.exit = None;
    }
}
impl Drop for Adapter {
    fn drop(&mut self) {
        self.restore();
    }
}

/// Also removes what a killed helper left. The lock excludes a live one.
fn clean(net: &mut Netlink) {
    for v6 in [false, true] {
        for rule in net.rules(v6).unwrap_or_default() {
            if (PRIORITY..PRIORITY + 3).contains(&rule.priority)
                && (rule.table == TABLE || rule.table == MAIN && rule.skip_default)
            {
                let _ = net.rule(&rule, false);
            }
        }
        for route in net.routes(v6).unwrap_or_default() {
            if route.table == TABLE {
                let _ = net.forget(&route);
            }
        }
    }
}

fn device() -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open("/dev/net/tun")
}
fn tun() -> io::Result<(File, String)> {
    let tun = device().or_else(|_| {
        // Load the module on systems that do not create the node early.
        for tool in ["/usr/sbin/modprobe", "/sbin/modprobe"] {
            if Path::new(tool).is_file() {
                let _ = Command::new(tool)
                    .arg("tun")
                    .env_clear()
                    .stdin(Stdio::null())
                    .status();
                break;
            }
        }
        device()
    })?;
    // SAFETY: a zeroed ifreq with a NUL-terminated name pattern. The kernel
    // writes the chosen name back into the same field.
    let request = unsafe {
        let mut request: libc::ifreq = std::mem::zeroed();
        for (to, from) in request.ifr_name.iter_mut().zip(b"hlink%d") {
            *to = *from as libc::c_char;
        }
        request.ifr_ifru.ifru_flags =
            (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL) as libc::c_short;
        if libc::ioctl(tun.as_raw_fd(), libc::TUNSETIFF as _, &mut request) != 0 {
            return Err(io::Error::last_os_error());
        }
        request
    };
    let name: String = request
        .ifr_name
        .iter()
        .take_while(|c| **c != 0)
        .map(|c| *c as u8 as char)
        .collect();
    match name.strip_prefix("hlink") {
        Some(n) if n.bytes().all(|c| c.is_ascii_digit()) => Ok((tun, name)),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

fn pass(socket: &UnixStream, file: &File) -> io::Result<()> {
    // SAFETY: one byte and one descriptor in aligned, stack-owned storage.
    unsafe {
        let mut byte = *b"+";
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: 1,
        };
        let mut control = [0usize; 8];
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(4) as _;
        let cm = libc::CMSG_FIRSTHDR(&msg);
        (*cm).cmsg_level = libc::SOL_SOCKET;
        (*cm).cmsg_type = libc::SCM_RIGHTS;
        (*cm).cmsg_len = libc::CMSG_LEN(4) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(cm).cast::<i32>(), file.as_raw_fd());
        if libc::sendmsg(socket.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) != 1 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn lock() -> Result<File, Failure> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(LOCK)?;
    // SAFETY: a borrowed live descriptor.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(Failure::Busy);
    }
    Ok(file)
}

fn serve(mut socket: &UnixStream, own: Ipv4Addr) -> Result<(), Failure> {
    let _lock = lock()?;
    // A tuple drops its fields in order: routes go before the interface.
    let mut active = Some(Adapter::open(own)?);
    if let Some((_, tun)) = &active {
        pass(socket, tun)?;
    }
    let mut input = BufReader::new(socket);
    let mut line = String::new();
    loop {
        line.clear();
        let n = io::Read::take(&mut input, 1024).read_line(&mut line);
        if !n.is_ok_and(|n| n > 0) || !line.ends_with('\n') {
            break;
        }
        let answer = match line.trim_end_matches('\n') {
            // A lost connection closes the interface. The approved helper stays
            // so that a reconnect does not ask for permission again.
            "PAUSE" => {
                active = None;
                Ok(())
            }
            "RESUME" if active.is_none() => match Adapter::open(own) {
                Ok(opened) => {
                    pass(socket, &opened.1)?;
                    active = Some(opened);
                    continue;
                }
                Err(e) => Err(e),
            },
            text => match (request(text), active.as_mut()) {
                (Some(wanted), Some((adapter, _))) => adapter.change(wanted),
                _ => break,
            },
        };
        let sent = match answer {
            Ok(()) => writeln!(socket, "OK"),
            Err(e) => writeln!(socket, "-{}", e.code()),
        };
        if sent.is_err() {
            break;
        }
    }
    Ok(())
}

pub fn main(address: &str) -> i32 {
    // SAFETY: standard calls before any thread exists. An interrupted desktop
    // session closes the socket, which cleans up in order.
    let socket = unsafe {
        if libc::geteuid() != 0 {
            return 3;
        }
        for signal in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT, libc::SIGPIPE] {
            libc::signal(signal, libc::SIG_IGN);
        }
        libc::umask(0o022);
        let mut kind = 0i32;
        let mut size = 4;
        let status = libc::getsockopt(
            0,
            libc::SOL_SOCKET,
            libc::SO_DOMAIN,
            (&mut kind as *mut i32).cast(),
            &mut size,
        );
        if status != 0 || kind != libc::AF_UNIX {
            return 2;
        }
        UnixStream::from_raw_fd(0)
    };
    let Some(own) = mesh(address) else {
        return 2;
    };
    match serve(&socket, own) {
        Ok(()) => 0,
        Err(e) => {
            let _ = writeln!(&socket, "-{}", e.code());
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn addresses_are_canonical_mesh_slots() {
        let ip = Ipv4Addr::new(10, 203, 1, 2);
        assert_eq!(mesh("10.203.1.2"), Some(ip));
        assert_eq!(mesh6(ip).to_string(), "fd73:6861:6861::102");
        for bad in [
            "10.203.0.0",
            "10.203.255.254",
            "10.203.255.255",
            "10.204.0.1",
            "10.203.01.1",
            "x",
            "",
        ] {
            assert_eq!(mesh(bad), None, "{bad}");
        }
    }
    #[test]
    fn requests_never_route_the_controller_into_the_tunnel() {
        assert_eq!(request("NONE"), Some(None));
        let good = request("EXIT\t4\t203.0.113.5,2001:db8::1");
        assert_eq!(good.unwrap().unwrap().family, 4);
        for bad in [
            "",
            "EXIT",
            "EXIT\t0\t",
            "EXIT\t5\t203.0.113.5",
            "EXIT\t0\t10.203.0.9",
            "EXIT\t0\t127.0.0.1",
            "EXIT\t0\t0.0.0.0",
            "EXIT\t0\thost",
        ] {
            assert_eq!(request(bad), None, "{bad}");
        }
    }
    #[test]
    fn exit_plan_keeps_lan_controller_and_bound_sockets_local() {
        let own = Ipv4Addr::new(10, 203, 0, 7).into();
        let hosts = [
            "203.0.113.5".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ];
        let (routes, rules) = plan(9, own, &hosts);
        assert_eq!(routes.len(), 3);
        assert!(routes[0].via.is_none() && routes[0].to.net == hosts[0]);
        assert_eq!(routes[2].via, Some((9, own, 1232)));
        assert!(rules[0].skip_default && rules[0].table == MAIN);
        assert_eq!(rules[2].from, Some(own));
        assert!(rules[1..]
            .iter()
            .all(|r| r.table == TABLE && r.from.is_some()));
    }
}
