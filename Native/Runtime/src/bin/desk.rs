//! Windows WPF bridge. The control ticket travels only on the inherited pipe.
//! The child is unprivileged and never opens a profile, adapter or log.
#[cfg(target_os = "linux")]
#[path = "desk/adapter.rs"]
mod adapter;

use base64::{engine::general_purpose::STANDARD, Engine};
use hahascale_core::{mesh_peer, MTU};
use hahascale_runtime::{echo, grants, hex, now, slot, Identity, Runtime};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::{self, BufRead, IsTerminal, Read, Write},
    sync::mpsc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const SITE: &str = "https://v2.haha2.cc.cd";
const MAX_LINE: usize = 2048;
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn wall() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |d| d.as_millis() as u64)
}
fn ip(peer: u16) -> String {
    format!("10.203.{}.{}", peer >> 8, peer & 255)
}
fn exit_family(choice: &str, optional: &[&str]) -> io::Result<u8> {
    match optional {
        [] => Ok(0),
        ["4"] if slot(choice).is_ok() => Ok(4),
        ["6"] if slot(choice).is_ok() => Ok(6),
        _ => Err(invalid()),
    }
}
fn line(input: &mut impl BufRead) -> io::Result<Option<String>> {
    let mut bytes = Vec::with_capacity(128);
    if input
        .take((MAX_LINE + 2) as u64)
        .read_until(b'\n', &mut bytes)?
        == 0
    {
        return Ok(None);
    }
    if bytes.pop() != Some(b'\n') {
        return Err(invalid());
    }
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    if bytes.len() > MAX_LINE || bytes.iter().any(|b| *b != b'\t' && !(32..=126).contains(b)) {
        return Err(invalid());
    }
    Ok(Some(String::from_utf8(bytes).map_err(|_| invalid())?))
}
fn ticket(row: &str) -> io::Result<(&str, &str, &str)> {
    let fields: Vec<_> = row.split('\t').collect();
    match fields[..] {
        ["OPEN", token, id, addr] if hex(token, 64) && hex(id, 24) && slot(addr).is_ok() => {
            Ok((token, id, addr))
        }
        _ => Err(invalid()),
    }
}

/// The devices that a lock allows. They arrive in several lines.
type Signed = HashMap<[u8; 12], [u8; 32]>;
#[derive(Default)]
struct Locking(Signed);
impl Locking {
    /// The answer of the last line: these devices only, or all of them.
    fn take(&mut self, rows: &[&str]) -> io::Result<Option<Option<Signed>>> {
        fn bytes<const N: usize>(text: &str) -> io::Result<[u8; N]> {
            let mut out = [0; N];
            if !hex(text, 2 * N) {
                return Err(invalid());
            }
            for (i, b) in out.iter_mut().enumerate() {
                *b = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|_| invalid())?;
            }
            Ok(out)
        }
        match rows {
            ["OFF"] => return Ok(Some(None)),
            ["BEGIN"] => self.0.clear(),
            ["END"] => return Ok(Some(Some(std::mem::take(&mut self.0)))),
            rows => {
                for row in rows {
                    let (id, key) = row.split_once(':').ok_or_else(invalid)?;
                    self.0.insert(bytes(id)?, bytes(key)?);
                }
                if self.0.len() > 2048 {
                    return Err(invalid());
                }
            }
        }
        Ok(None)
    }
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
    fn report_path(&mut self, state: u8, out: &mut impl Write) -> io::Result<()> {
        let route = match state {
            1 => "RELAY",
            2 => "DIRECT",
            _ => {
                self.path = None;
                return Ok(());
            }
        };
        if self.path != Some(state) {
            writeln!(out, "EXITPATH\t{}\t{}", ip(self.slot), route)?;
            self.path = Some(state);
        }
        Ok(())
    }
}

#[derive(Default)]
struct State {
    own: u16,
    auth: grants::Directory,
    candidates: BTreeMap<u16, Option<grants::Identity>>,
    offered: BTreeSet<u16>,
    selected: Option<Selected>,
    provider: bool,
    ping: Option<echo::Ping>,
    next_ping: u64,
    next_paths: u64,
    previous: Vec<String>,
    codes: BTreeMap<u16, (bool, String)>,
    recent: HashMap<u16, (bool, u64)>,
    locking: Locking,
    // The desktop shell passes a live TUN descriptor on its private socket.
    // Packets then never cross the text pipe.
    #[cfg(target_os = "linux")]
    adapter: Option<adapter::Adapter>,
}

impl State {
    fn refresh(
        &mut self,
        rt: &mut Runtime,
        at: u64,
        wall: u64,
        out: &mut impl Write,
    ) -> io::Result<()> {
        if let Some((peers, guests)) = self.auth.refresh(at, wall) {
            rt.update_authorized(&peers, &guests);
        }
        if self
            .selected
            .as_ref()
            .is_some_and(|e| !self.auth.authorized(e.slot, &e.grant, at, wall))
        {
            rt.select_exit(None)?;
            self.selected = None;
            writeln!(out, "EXIT\tfailed")?;
        }
        if self
            .ping
            .as_ref()
            .is_some_and(|p| !p.authorized(&self.auth, rt, at, wall) || p.stalled(at))
        {
            self.report(echo::Outcome::Stop, out)?;
        }
        Ok(())
    }

    fn report(&mut self, outcome: echo::Outcome, out: &mut impl Write) -> io::Result<()> {
        if let Some(p) = self.ping.as_mut() {
            let (event, end) = p.complete(outcome);
            writeln!(out, "{event}")?;
            if end {
                self.ping = None
            }
        }
        Ok(())
    }

    fn send(
        &mut self,
        rt: &mut Runtime,
        p: &[u8],
        at: u64,
        out: &mut impl Write,
    ) -> io::Result<()> {
        let peer = mesh_peer(p, self.own, true);
        if let Some(peer) = peer {
            if (p[9] == 1 || (p[0] >> 4 == 6 && p[6] == 58)) && !self.auth.own(peer, at) {
                return Ok(());
            }
        } else if self.selected.is_none() {
            return Ok(());
        }
        let direct = rt.submit_tun(p)?;
        if let Some(peer) = peer.filter(|v| *v < 65534) {
            if self
                .recent
                .get(&peer)
                .is_some_and(|&(mode, until)| mode == direct && at < until)
            {
                return Ok(());
            }
            if self.recent.len() >= 128 {
                self.recent.retain(|_, (_, until)| at < *until);
            }
            if self.recent.len() < 128 {
                self.recent.insert(peer, (direct, at + 5000));
            }
            writeln!(
                out,
                "SENT\t{}\t{}",
                ip(peer),
                if direct { "DIRECT" } else { "RELAY" }
            )?;
        }
        Ok(())
    }

    fn choose(
        &mut self,
        rt: &mut Runtime,
        choice: &str,
        family: u8,
        at: u64,
        wall: u64,
        out: &mut impl Write,
    ) -> io::Result<()> {
        rt.provide_exit(false);
        self.provider = false;
        self.selected = None;
        rt.select_exit(None)?;
        rt.set_exit_family(family)?;
        match choice {
            "share" => {
                rt.provide_exit(true);
                self.provider = true;
                writeln!(out, "EXIT\tshare")?;
            }
            "none" => writeln!(out, "EXIT\tnone")?,
            addr => {
                let peer = slot(addr)?;
                let Some(grant) = self
                    .candidates
                    .get(&peer)
                    .filter(|g| self.auth.authorized(peer, g, at, wall))
                else {
                    return writeln!(out, "EXIT\tfailed");
                };
                if peer == self.own || !self.offered.contains(&peer) || !rt.offers().contains(&peer)
                {
                    return writeln!(out, "EXIT\tfailed");
                }
                rt.prepare_desktop_exit();
                rt.select_exit(Some(peer))?;
                self.selected = Some(Selected {
                    slot: peer,
                    grant: grant.clone(),
                    connected: false,
                    paused: false,
                    path: None,
                });
            }
        }
        Ok(())
    }

    fn command(&mut self, rt: &mut Runtime, text: &str, out: &mut impl Write) -> io::Result<()> {
        let at = now();
        let date = wall();
        self.refresh(rt, at, date, out)?;
        let fields: Vec<_> = text.split('\t').collect();
        match fields[..] {
            ["DIRECTSHARE", arg @ ("1" | "0")] => {
                let enabled = rt.set_direct_share(arg == "1");
                self.next_paths = 0;
                writeln!(out, "DIRECTSHARE\t{}", u8::from(enabled))?;
            }
            ["TRUST", peer] => {
                rt.trust(slot(peer)?);
                self.next_paths = 0;
            }
            ["LOCK", ref rows @ ..] => {
                if let Some(signed) = self.locking.take(rows)? {
                    rt.lock(signed);
                    self.next_paths = 0;
                }
            }
            ["PEERS", ref peers @ ..] => self.auth.replace(peers, self.own, at)?,
            ["GRANTS", ref rows @ ..] => self.auth.update(rows, self.own, at)?,
            ["DISCOVER", ref candidates @ ..] => {
                self.candidates = self.auth.candidates(candidates, at, date)?;
                self.offered.clear();
                rt.discover(&self.candidates.keys().copied().collect::<Vec<_>>());
            }
            ["EXIT", choice, ref optional @ ..] => {
                let family = exit_family(choice, optional)?;
                self.choose(rt, choice, family, at, date, out)?;
            }
            [mode @ ("PING" | "SHAREPING"), addr, count, ref optional @ ..]
                if optional.len() <= 1 =>
            {
                let peer = slot(addr)?;
                if peer == self.own {
                    return Err(invalid());
                }
                let mut ping = echo::Ping::new(peer, count, optional.first(), at)?;
                if mode == "SHAREPING" {
                    ping.shared(self.auth.host(peer, at, date).cloned());
                }
                self.ping = Some(ping);
            }
            #[cfg(target_os = "linux")]
            ["ADAPTER", arg @ ("1" | "0")] => {
                let adapter = self.adapter.as_mut().ok_or_else(invalid)?;
                let open = adapter.change(arg == "1");
                writeln!(out, "ADAPTER\t{}", u8::from(open))?;
            }
            ["STOPPING"] => self.report(echo::Outcome::Stop, out)?,
            ["TUN", data] if data.len() <= MTU.div_ceil(3) * 4 => {
                let packet = STANDARD.decode(data).map_err(|_| invalid())?;
                if packet.len() <= MTU {
                    self.send(rt, &packet, at, out)?;
                }
            }
            _ => return Err(invalid()),
        }
        self.refresh(rt, at, date, out)
    }

    #[cfg(target_os = "linux")]
    fn outbound(&mut self, rt: &mut Runtime, at: u64, out: &mut impl Write) -> io::Result<()> {
        let mut data = [0u8; MTU + 1];
        for _ in 0..256 {
            let Some(adapter) = self.adapter.as_mut() else {
                break;
            };
            match adapter.read(&mut data) {
                adapter::Read::Packet(n) if n <= MTU => self.send(rt, &data[..n], at, out)?,
                adapter::Read::Packet(_) => (),
                adapter::Read::Empty => break,
                adapter::Read::Closed => {
                    writeln!(out, "ADAPTER\t0")?;
                    break;
                }
            }
        }
        Ok(())
    }

    // The host keeps the first key of every device, and shows the codes.
    fn keys(&mut self, rt: &mut Runtime, out: &mut impl Write) -> io::Result<()> {
        let text = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        while let Some((id, key)) = rt.learned() {
            writeln!(out, "KEY\t{}\t{}", text(&id), text(&key))?;
        }
        let codes = rt.protected();
        for peer in self.codes.keys().filter(|p| !codes.contains_key(p)) {
            writeln!(out, "CODE\t{}\tNONE", ip(*peer))?;
        }
        for (peer, entry) in codes.iter().filter(|(p, e)| self.codes.get(p) != Some(e)) {
            let state = if entry.0 { "CHANGED" } else { "OK" };
            writeln!(out, "CODE\t{}\t{state}\t{}", ip(*peer), entry.1)?;
        }
        self.codes = codes;
        Ok(())
    }

    fn paths(&mut self, rt: &Runtime, out: &mut impl Write) -> io::Result<()> {
        let mut reports = vec![
            String::from("DIRECT"),
            String::from("DIRECTEXIT"),
            String::from(if rt.available() {
                "PATHS\tWAIT"
            } else {
                "PATHS\tNOUDP"
            }),
        ];
        let active: BTreeSet<_> = rt.paths(0).into_iter().collect();
        for (index, routes) in [active.iter().copied().collect::<Vec<_>>(), rt.paths(4)]
            .into_iter()
            .enumerate()
        {
            for peer in routes.into_iter().take(64) {
                reports[index].push('\t');
                reports[index].push_str(&ip(peer));
            }
        }
        let mut reasons = BTreeMap::new();
        for peer in rt.paths(9).into_iter().filter(|p| !active.contains(p)) {
            reasons.insert(peer, "NOADDR");
        }
        for peer in rt.paths(8).into_iter().filter(|p| !active.contains(p)) {
            reasons.insert(peer, "PROBE");
        }
        for peer in rt.paths(10) {
            reasons.insert(peer, "FALLBACK");
        }
        for peer in rt.paths(7).into_iter().filter(|p| active.contains(p)) {
            reasons.insert(peer, "V6");
        }
        for peer in rt.paths(1).into_iter().filter(|p| active.contains(p)) {
            reasons.insert(peer, "LAN");
        }
        for (peer, reason) in reasons.into_iter().take(64) {
            reports[2].push_str(&format!("\t{}={reason}", ip(peer)));
        }
        for (i, report) in reports.iter().enumerate() {
            if self.previous.get(i) != Some(report) {
                writeln!(out, "{report}")?;
            }
        }
        self.previous = reports;
        Ok(())
    }

    fn tick(&mut self, rt: &mut Runtime, out: &mut impl Write) -> io::Result<()> {
        self.refresh(rt, now(), wall(), out)?;
        let frames = rt.poll()?;
        let at = now();
        let date = wall();
        self.refresh(rt, at, date, out)?;
        if let Some(e) = self.selected.as_mut() {
            let Some([a, b, status]) = rt.exit_status() else {
                return Err(invalid());
            };
            if u16::from_be_bytes([a, b]) != e.slot {
                return Err(invalid());
            }
            if status == 1 || status == 2 {
                if !e.connected || e.paused {
                    writeln!(out, "EXIT\t{}", ip(e.slot))?;
                }
                e.connected = true;
                e.paused = false;
                e.report_path(status, out)?;
            } else if e.connected {
                e.report_path(status, out)?;
                if !e.paused {
                    writeln!(out, "EXIT\tpaused")?;
                }
                e.paused = true;
            } else if status == 3 {
                rt.select_exit(None)?;
                self.selected = None;
                writeln!(out, "EXIT\tfailed")?;
            }
        }
        if !self.provider && !self.candidates.is_empty() {
            for peer in rt.offers() {
                if self
                    .candidates
                    .get(&peer)
                    .is_some_and(|g| self.auth.authorized(peer, g, at, date))
                    && self.offered.insert(peer)
                {
                    writeln!(out, "OFFER\t{}", ip(peer))?;
                }
            }
        }
        if let Some(outcome) = self.ping.as_ref().and_then(|p| p.result(rt, at)) {
            self.report(outcome, out)?;
        }
        for packet in frames {
            if let Some(peer) = mesh_peer(&packet, self.own, false) {
                if packet[0] >> 4 == 6 && packet[6] == 58 {
                    if !self.auth.own(peer, at) {
                        continue;
                    }
                    if let Some(reply) = hahascale_core::mesh_echo6(&packet, self.own) {
                        self.send(rt, &reply, at, out)?;
                        continue;
                    }
                } else if packet[9] == 1 {
                    if !self.auth.own(peer, at) {
                        continue;
                    }
                    if packet[20] == 8 {
                        if let Some(reply) = echo::reply(&packet) {
                            self.send(rt, &reply, at, out)?;
                        }
                        continue;
                    }
                    if let Some(outcome) =
                        self.ping.as_ref().and_then(|p| p.echo_result(&packet, at))
                    {
                        self.report(outcome, out)?;
                        continue;
                    }
                }
            } else if !self
                .selected
                .as_ref()
                .is_some_and(|e| e.connected && !e.paused)
            {
                continue;
            }
            #[cfg(target_os = "linux")]
            if let Some(adapter) = self.adapter.as_mut() {
                if !adapter.write(&packet) {
                    writeln!(out, "ADAPTER\t0")?;
                }
                continue;
            }
            writeln!(out, "TUN\t{}", STANDARD.encode(packet))?;
        }
        #[cfg(target_os = "linux")]
        self.outbound(rt, at, out)?;
        if let Some(p) = &mut self.ping {
            match p.poll(self.own, at, &mut self.next_ping)? {
                Some(echo::Probe::Echo(req)) => self.send(rt, &req, at, out)?,
                Some(echo::Probe::Exit(peer)) => rt.probe_exit(peer)?,
                Some(echo::Probe::Service) | None => (),
            }
        }
        if at >= self.next_paths {
            self.keys(rt, out)?;
            self.paths(rt, out)?;
            self.next_paths = at + 1000;
        }
        out.flush()
    }
}

/// The secret and the known keys come first, one line each, then a lock if there is one, and the ticket.
fn identity(input: &mut impl BufRead) -> io::Result<(Identity, Option<Signed>, String)> {
    let mut text = String::new();
    let (mut locking, mut signed) = (Locking::default(), None);
    loop {
        let row = line(input)?.ok_or_else(invalid)?;
        let fields: Vec<_> = row.split('\t').collect();
        match fields[..] {
            ["IDENTITY", secret] if text.is_empty() => text = secret.into(),
            ["KNOWN", id, key] if !text.is_empty() && text.len() < Identity::LIMIT => {
                text.push_str(&format!("\n{id} {key}"))
            }
            ["LOCK", ref rows @ ..] => signed = locking.take(rows)?.unwrap_or(signed),
            ["OPEN", ..] => return Ok((Identity::parse(&text).ok_or_else(invalid)?, signed, row)),
            _ => return Err(invalid()),
        }
    }
}

fn open(ticket_line: &str, identity: Identity) -> io::Result<(Runtime, u16)> {
    let (token, id, addr) = ticket(ticket_line)?;
    let own = slot(addr)?;
    #[cfg(target_os = "linux")]
    let args = adapter::arguments();
    #[cfg(not(target_os = "linux"))]
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    #[cfg(debug_assertions)]
    if let [mode, address] = args.as_slice() {
        if mode == "--fixture" {
            let address: std::net::SocketAddr = address
                .to_str()
                .ok_or_else(invalid)?
                .parse()
                .map_err(|_| invalid())?;
            if !address.ip().is_loopback() {
                return Err(invalid());
            }
            return Ok((Runtime::loopback(address, token, id, addr, identity)?, own));
        }
    }
    if !args.is_empty() {
        return Err(invalid());
    }
    Ok((Runtime::connect(SITE, token, id, addr, identity)?, own))
}

fn wait_command(
    rx: &mpsc::Receiver<String>,
    active: bool,
) -> Result<String, mpsc::RecvTimeoutError> {
    if !active {
        return rx.recv_timeout(Duration::from_millis(5));
    }
    // On Windows a 1-5 ms channel timeout can take an entire 15.6 ms clock
    // tick. Rust's thread::sleep uses a high-resolution waitable timer on
    // supported systems without changing the system-wide timer resolution.
    match rx.try_recv() {
        Ok(command) => Ok(command),
        Err(mpsc::TryRecvError::Disconnected) => Err(mpsc::RecvTimeoutError::Disconnected),
        Err(mpsc::TryRecvError::Empty) => {
            std::thread::sleep(Duration::from_micros(500));
            Err(mpsc::RecvTimeoutError::Timeout)
        }
    }
}

fn run() -> io::Result<()> {
    if std::io::stdin().is_terminal() || std::io::stdout().is_terminal() {
        return Err(invalid());
    }
    let mut input = io::BufReader::new(io::stdin());
    let (identity, signed, request) = identity(&mut input)?;
    let (mut runtime, own) = open(&request, identity)?;
    runtime.lock(signed);
    drop(request);
    let mut session = State {
        own,
        #[cfg(target_os = "linux")]
        adapter: adapter::Adapter::from_arguments(),
        ..Default::default()
    };
    let mut output = io::BufWriter::new(io::stdout().lock());
    writeln!(output, "READY\nCAPABILITY\tDIRECTSHARE")?;
    output.flush()?;
    let (tx, rx) = mpsc::sync_channel(128);
    std::thread::spawn(move || {
        while let Ok(Some(row)) = line(&mut input) {
            if tx.send(row).is_err() {
                break;
            }
        }
    });
    loop {
        session.tick(&mut runtime, &mut output)?;
        #[cfg(target_os = "linux")]
        let ready = match session.adapter.as_ref().and_then(|a| a.descriptor()) {
            // Wake on the first packet in either direction.
            Some(tun) if !runtime.provider_active() => {
                adapter::wait(tun, runtime.descriptors());
                rx.try_recv().map_err(|e| match e {
                    mpsc::TryRecvError::Empty => mpsc::RecvTimeoutError::Timeout,
                    mpsc::TryRecvError::Disconnected => mpsc::RecvTimeoutError::Disconnected,
                })
            }
            _ => wait_command(&rx, runtime.provider_active()),
        };
        #[cfg(not(target_os = "linux"))]
        let ready = wait_command(&rx, runtime.provider_active());
        match ready {
            Ok(first) => {
                for cmd in std::iter::once(first).chain(rx.try_iter().take(31)) {
                    if cmd == "CLOSE" {
                        return Ok(());
                    }
                    session.command(&mut runtime, &cmd, &mut output)?;
                }
                output.flush()?;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => (),
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err(invalid()),
        }
    }
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    if run().is_err() {
        let _ = writeln!(io::stdout(), "ERROR");
        std::process::exit(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn active_wait_preserves_commands_and_disconnects() {
        let (tx, rx) = mpsc::sync_channel(2);
        assert_eq!(
            wait_command(&rx, true),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        tx.send("CLOSE".to_owned()).unwrap();
        drop(tx);
        assert_eq!(wait_command(&rx, true).unwrap(), "CLOSE");
        assert_eq!(
            wait_command(&rx, true),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );
    }
    #[test]
    fn exit_path_changes_and_lease_resumption() {
        let mut exit = Selected {
            slot: 5,
            grant: None,
            connected: true,
            paused: false,
            path: None,
        };
        let mut out = Vec::new();
        for state in [0, 1, 1, 2, 2, 3, 2, 1] {
            exit.report_path(state, &mut out).unwrap();
        }
        assert_eq!(
            out,
            b"EXITPATH\t10.203.0.5\tRELAY\nEXITPATH\t10.203.0.5\tDIRECT\nEXITPATH\t10.203.0.5\tDIRECT\nEXITPATH\t10.203.0.5\tRELAY\n"
        );
    }

    #[test]
    fn the_identity_precedes_the_ticket() {
        let (secret, id) = ("ab".repeat(32), "c".repeat(24));
        let good = format!("IDENTITY\t{secret}\nKNOWN\t{id}\t{secret}\nOPEN\tx\n");
        let (found, signed, row) = identity(&mut good.as_bytes()).unwrap();
        assert_eq!(found.to_text(), format!("{secret}\n{id} {secret}"));
        assert_eq!((row.as_str(), signed), ("OPEN\tx", None));
        let locked = format!("IDENTITY\t{secret}\nLOCK\tBEGIN\nLOCK\t{id}:{secret}\nLOCK\tEND\nOPEN\tx\n");
        let signed = identity(&mut locked.as_bytes()).unwrap().1.unwrap();
        assert_eq!(signed, HashMap::from([([0xcc; 12], [0xab; 32])]));
        for bad in ["IDENTITY\tab\nLOCK\tab\nOPEN\tx\n", "OPEN\tx\n", "KNOWN\ta\tb\n", "IDENTITY\tab\nOPEN\tx\n"] {
            assert!(identity(&mut bad.as_bytes()).is_err());
        }
    }

    #[test]
    fn lines_are_bounded_and_ascii() {
        assert_eq!(
            line(&mut &b"PING\tX\r\n"[..]).unwrap().as_deref(),
            Some("PING\tX")
        );
        for value in ["bad\rX\n", "OPEN\t☃\n", "hello\0\n", "bad", "hello\r\r\n"] {
            assert!(line(&mut value.as_bytes()).is_err());
        }
        assert!(line(&mut format!("{}\n", "x".repeat(2049)).as_bytes()).is_err());
        assert!(line(&mut format!("{}\n", "x".repeat(2048)).as_bytes()).is_ok());
    }
    #[test]
    fn exit_family_only_on_an_explicit_mesh_peer() {
        for value in ["none", "share", "10.203.0.1"] {
            assert_eq!(exit_family(value, &[]).unwrap(), 0);
        }
        for value in ["none", "share", "10.203.255.254", "10.203.0.0", "127.0.0.1"] {
            assert!(exit_family(value, &["6"]).is_err());
        }
        assert_eq!(exit_family("10.203.1.1", &["4"]).unwrap(), 4);
        assert_eq!(exit_family("10.203.1.1", &["6"]).unwrap(), 6);
        assert!(exit_family("10.203.1.1", &["0"]).is_err());
        assert!(exit_family("10.203.1.1", &["6", "4"]).is_err());
    }
    #[test]
    fn only_canonical_tickets() {
        let valid = format!("OPEN\t{}\t{}\t10.203.0.1", "a".repeat(64), "c".repeat(24));
        assert!(ticket(&valid).is_ok());
        assert!(ticket(&valid.to_uppercase()).is_err());
        assert!(ticket(&(valid + "\tinvalid")).is_err());
        for adr in ["10.203.0.0", "10.203.255.254", "10.203.01.1", "127.0.0.1"] {
            assert!(slot(adr).is_err());
        }
    }
}
