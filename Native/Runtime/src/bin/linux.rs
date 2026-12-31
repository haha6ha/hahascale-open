//! Single connection Linux network process. The parent owns the user interface,
//! account authentication and optional adapter approval. WSS, direct paths,
//! ping, exit framing and TUN I/O stay here, outside the privileged helper.
#[path = "linux/icmp.rs"]
mod icmp;
#[path = "linux/ping.rs"]
mod ping;
#[path = "linux/tun.rs"]
mod tun;
use hahascale_runtime::{now, Runtime};
use icmp::{address, hex, invalid, slot};
use ping::Ping;
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    fs::File,
    io::{self, BufRead, IsTerminal, Read, Write},
    sync::mpsc::{self, TryRecvError},
    thread,
    time::Duration,
};

fn number(v: &Value) -> io::Result<u64> {
    v.as_u64().ok_or_else(invalid)
}
fn peer(v: &Value, local: u16) -> io::Result<u16> {
    let p = u16::try_from(number(v)?).map_err(|_| invalid())?;
    if !(1..65534).contains(&p) || p == local {
        return Err(invalid());
    }
    Ok(p)
}
fn line(reader: &mut impl BufRead) -> io::Result<Value> {
    let mut buf = Vec::new();
    let n = reader.take(8193).read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    if n > 8192 || buf.last() != Some(&b'\n') {
        return Err(invalid());
    }
    serde_json::from_slice(&buf).map_err(|_| invalid())
}
fn send(event: Value) -> io::Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "{event}")?;
    out.flush()
}
struct Access {
    own: BTreeSet<u16>,
    expires: u64,
}
impl Access {
    fn parse(v: &Value, local: u16, at: u64) -> io::Result<Self> {
        let entries = v["own"].as_array().ok_or_else(invalid)?;
        let lifetime = number(&v["ms"])?;
        if entries.len() > 1024 || !(1..=15000).contains(&lifetime) {
            return Err(invalid());
        }
        let mut own = BTreeSet::new();
        for s in entries {
            if !own.insert(peer(s, local)?) {
                return Err(invalid());
            }
        }
        Ok(Self {
            own,
            expires: at + lifetime,
        })
    }
}
struct Session {
    local: u16,
    current: Option<Access>,
    adapter: Option<File>,
    ping: Option<Ping>,
    routes: [Vec<u16>; 5],
    exit_status: Option<[u8; 3]>,
    fd_socket: i32,
}
impl Session {
    fn new(local: u16, fd_socket: i32) -> Self {
        Self {
            local,
            current: None,
            adapter: None,
            ping: None,
            routes: Default::default(),
            exit_status: None,
            fd_socket,
        }
    }
    fn command(&mut self, v: Value, at: u64) -> io::Result<()> {
        match v["action"].as_str() {
            Some("lease") => {
                let access = Access::parse(&v, self.local, at)?;
                if self
                    .ping
                    .as_ref()
                    .is_some_and(|p| !access.own.contains(&p.peer))
                {
                    self.ping = None;
                }
                self.current = Some(access);
            }
            Some("adapter") if self.adapter.is_none() && self.current.is_some() => {
                self.adapter = Some(tun::receive(self.fd_socket)?);
                send(json!({"event":"adapter"}))?;
            }
            Some("ping") => {
                let p = peer(&v["slot"], self.local)?;
                let serial = number(&v["serial"])?;
                if self.current.as_ref().is_some_and(|c| c.own.contains(&p)) {
                    self.ping = Some(Ping::new(self.local, p, serial, number(&v["count"])?)?);
                } else {
                    send(json!({"event":"cancelled","serial":serial}))?;
                }
            }
            Some("cancel") => self.ping = None,
            _ => return Err(invalid()),
        }
        Ok(())
    }
    fn display(&mut self, r: &Runtime) -> io::Result<()> {
        for (idx, old) in self.routes.iter_mut().enumerate() {
            let paths = r.paths([0, 1, 2, 3, 10][idx]);
            if *old != paths {
                let ips: Vec<_> = paths.iter().map(|n| address(*n)).collect();
                send(json!({"event":"paths","kind":([3,5,6,7,10][idx]),"paths":ips}))?;
                *old = paths;
            }
        }
        let state = r.exit_status();
        if state != self.exit_status {
            if let Some([hi, lo, value]) = state {
                send(json!({"event":"exit","slot":u16::from_be_bytes([hi,lo]),"state":value}))?;
            }
            self.exit_status = state;
        }
        Ok(())
    }
    fn step(&mut self, r: &mut Runtime, at: u64) -> io::Result<()> {
        let access = self.current.as_ref().ok_or_else(invalid)?;
        if at >= access.expires {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if let Some(ping) = self.ping.as_mut() {
            if let Some(msg) = ping.timeout(at) {
                send(msg)?;
            }
            if let Some(p) = ping.next(at)? {
                r.submit_tun(&p)?;
            }
            if ping.done() {
                self.ping = None;
            }
        }
        for data in r.poll()? {
            if data.first().is_some_and(|v| v >> 4 == 6) && data.get(6) == Some(&58) {
                if !hahascale_core::mesh_peer(&data, self.local, false)
                    .is_some_and(|peer| access.own.contains(&peer))
                {
                    continue;
                }
                if let Some(reply) = hahascale_core::mesh_echo6(&data, self.local) {
                    r.submit_tun(&reply)?;
                    continue;
                }
            } else if data.first() == Some(&0x45) && data.get(9) == Some(&1) {
                let Some(other) = icmp::echo_peer(&data, self.local) else {
                    continue;
                };
                if !access.own.contains(&other) {
                    continue;
                }
                if data[20] == 8 {
                    r.submit_tun(&icmp::reply(&data))?;
                    continue;
                }
                if let Some(ping) = self.ping.as_mut() {
                    if let Some(msg) = ping.receive(&data, now()) {
                        send(msg)?;
                        if ping.done() {
                            self.ping = None;
                        }
                        continue;
                    }
                }
            }
            if let Some(f) = self.adapter.as_mut() {
                match f.write(&data) {
                    Ok(n) if n == data.len() => {}
                    Ok(_) => return Err(io::ErrorKind::WriteZero.into()),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
        }
        if let Some(f) = self.adapter.as_mut() {
            let mut buf = [0u8; 1281];
            for _ in 0..64 {
                match f.read(&mut buf) {
                    Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                    Ok(n) if (28..=1280).contains(&n) => {
                        if ((buf[0] == 0x45 && buf[9] == 1) || (buf[0] >> 4 == 6 && buf[6] == 58))
                            && !hahascale_core::mesh_peer(&buf[..n], self.local, true)
                                .is_some_and(|peer| access.own.contains(&peer))
                        {
                            continue;
                        }
                        r.submit_tun(&buf[..n])?;
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    }
}
fn run(fd: i32) -> io::Result<()> {
    if io::stdin().is_terminal() {
        return Err(invalid());
    }
    let hello = line(&mut io::stdin().lock())?;
    let text = |key: &str| hello[key].as_str().ok_or_else(invalid);
    let ip = text("ip")?;
    let local = slot(ip)?;
    let id = text("id")?;
    let token = text("token")?;
    let site = text("site")?;
    if !hex(id, 24) || !hex(token, 64) {
        return Err(invalid());
    }
    let entry = if hello["exit"].is_null() {
        None
    } else {
        Some(peer(&hello["exit"], local)?)
    };
    // The caller stores it. The text after the first line lists the known keys.
    let identity = hello["identity"]
        .as_str()
        .and_then(hahascale_runtime::Identity::parse)
        .ok_or_else(invalid)?;
    let direct = hello["direct"].as_bool().ok_or_else(invalid)?;
    let shared = hello["shared"].as_bool().ok_or_else(invalid)?;
    let family = match &hello["exitFamily"] {
        serde_json::Value::Null => 0,
        value => match value.as_u64() {
            Some(v @ (0 | 4 | 6)) => v as u8,
            _ => return Err(invalid()),
        },
    };
    #[cfg(debug_assertions)]
    let mut r = if let Some(test) = site.strip_prefix("loopback://") {
        let addr = test
            .parse::<std::net::SocketAddr>()
            .map_err(|_| invalid())?;
        if !addr.ip().is_loopback() {
            return Err(invalid());
        }
        Runtime::loopback(addr, token, id, ip, identity)?
    } else {
        Runtime::connect(site, token, id, ip, identity)?
    };
    #[cfg(not(debug_assertions))]
    let mut r = Runtime::connect(site, token, id, ip, identity)?;
    drop(hello);
    if !direct {
        r.disable_direct();
    }
    send(json!({"event":"ready","available":r.available()}))?;
    let (tx, rx) = mpsc::sync_channel(16);
    thread::spawn(move || {
        let mut input = io::stdin().lock();
        while let Ok(v) = line(&mut input) {
            if tx.send((v, now())).is_err() {
                return;
            }
        }
    });
    let mut session = Session::new(local, fd);
    let mut next = 0;
    let deadline = now() + 30_000;
    loop {
        for _ in 0..16 {
            match rx.try_recv() {
                Ok((v, at)) => {
                    let starting = session.current.is_none();
                    session.command(v, at)?;
                    if starting {
                        if session.current.is_none() {
                            return Err(invalid());
                        }
                        if direct {
                            r.set_direct_share(shared);
                        }
                        r.select_exit(entry)?;
                        if entry.is_some() {
                            r.set_exit_family(family)?;
                        }
                    }
                }
                Err(TryRecvError::Disconnected) => return Ok(()),
                Err(TryRecvError::Empty) => break,
            }
        }
        let time = now();
        if session.current.is_some() {
            session.step(&mut r, time)?;
            if time >= next {
                session.display(&r)?;
                next = time + 100;
            }
        } else if time >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(Duration::from_millis(4));
    }
}
fn main() {
    let args: Vec<_> = std::env::args().collect();
    if args.len() == 2 && args[1] == "--version" {
        println!("hahascale-linux {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let socket = args
        .get(2)
        .and_then(|s| s.parse::<i32>().ok())
        .filter(|fd| *fd >= 3);
    if args.len() != 3 || args[1] != "--session" || socket.is_none() {
        eprintln!("Use the hahascale Linux client or hahascale-server.");
        std::process::exit(2);
    }
    if let Err(e) = run(socket.unwrap()) {
        let terminal = matches!(
            e.kind(),
            io::ErrorKind::PermissionDenied
                | io::ErrorKind::InvalidData
                | io::ErrorKind::InvalidInput
        );
        let _ = send(json!({"event":"error","terminal":terminal}));
        std::process::exit(1);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lease_is_bounded_and_ping_is_limited_to_own_devices() {
        let mut session = Session::new(1, -1);
        for bad in [
            json!({"own":[1],"ms":100}),
            json!({"own":[2,2],"ms":100}),
            json!({"own":[],"ms":15001}),
            json!({"own":[65534],"ms":600}),
        ] {
            assert!(Access::parse(&bad, 1, 0).is_err())
        }
        session
            .command(json!({"action":"lease","own":[2],"ms":5000}), 1)
            .unwrap();
        session
            .command(json!({"action":"ping","count":10,"slot":2,"serial":15}), 30)
            .unwrap();
        assert!(session.ping.is_some());
        session
            .command(json!({"action":"lease","own":[],"ms":5000}), 300)
            .unwrap();
        assert!(session.ping.is_none());
    }
    #[test]
    fn ipc_rejects_partial_and_oversized_messages() {
        assert!(line(&mut &b"{}"[..]).is_err());
        assert!(line(&mut &vec![b' '; 8193][..]).is_err());
        assert!(line(&mut &b"{}\n"[..]).is_ok());
    }
}
