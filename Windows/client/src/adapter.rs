//! Connects the tunnel with the virtual adapter. The window never runs
//! elevated: a helper copy of this program owns the adapter, for one address
//! and one app process.
use crate::{
    grant,
    pipe::{channel, Frame, Op, Pipe, Receiver, Sender},
    process::{self, image, same_path, session, stamp, user_sid},
    sys::{bad, last, wide, Handle},
    tun::{self, Adapter, Tun},
};
use hahascale_core::{mesh_peer, transport::valid_inner};
use hahascale_runtime::{
    slot,
    subnet::{carried, local_traffic, Net},
};
use std::{
    io,
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        mpsc, Arc, Mutex,
    },
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::*,
    System::Threading::*,
    UI::{Shell::*, WindowsAndMessaging::SW_HIDE},
};

const PREFIX: &str = "hahascale-adapter-";

pub fn elevated() -> bool {
    process::elevated().unwrap_or(false)
}
pub fn own_stamp() -> io::Result<u64> {
    // SAFETY: a constant pseudo handle.
    stamp(unsafe { GetCurrentProcess() })
}

/// The app that asked. It stays open so that its number cannot be reused.
struct Parent(Handle, u32);
impl Parent {
    // A granted task is bound to one user. That user's app may live in any
    // folder and session, and the task offers only this adapter protocol.
    fn open(id: u32, started: u64, granted: Option<&str>) -> io::Result<Parent> {
        let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
        // SAFETY: no pointers are passed.
        let handle = Handle::new(unsafe { OpenProcess(access, 0, id) })?;
        let user = user_sid(Some(handle.0))?;
        let parent = Parent(handle, id);
        let trusted = match granted {
            Some(v) => v == user,
            None => {
                user == user_sid(None)?
                    && session(id) == session(std::process::id())
                    && same_path(&image(parent.0 .0)?, &std::env::current_exe()?)
            }
        };
        if trusted && stamp(parent.0 .0)? == started && parent.alive() { Ok(parent) } else { Err(io::ErrorKind::PermissionDenied.into()) }
    }
    fn alive(&self) -> bool {
        // SAFETY: the handle is open.
        unsafe { WaitForSingleObject(self.0 .0, 0) == WAIT_TIMEOUT }
    }
}

fn number<T: std::str::FromStr + Default + PartialOrd>(text: &str) -> Option<T> {
    text.bytes().all(|c| c.is_ascii_digit()).then(|| text.parse().ok()).flatten().filter(|v| *v > T::default())
}
/// `<nonce> <app> <started> <ip>`
fn parse<'a>(args: &[&'a str]) -> Option<(&'a str, u32, u64, u16)> {
    let [nonce, id, started, ip] = args else {
        return None;
    };
    let ip = Some(ip).filter(|v| crate::exit::address(v))?;
    hahascale_runtime::hex(nonce, 32).then_some((*nonce, number(id)?, number(started)?, slot(ip).ok()?))
}
/// Whether the command line asks for the helper. Everything else is the app.
pub fn is_helper(args: &[&str]) -> bool {
    args.first().is_some_and(|v| *v == grant::TASK || *v == grant::INSTALL) || parse(args).is_some()
}
pub fn helper(args: &[&str]) -> i32 {
    let run = || -> io::Result<i32> {
        if !elevated() || tun::windows_build() < 10240 {
            return Ok(2);
        }
        if let [grant::INSTALL, id, started] = args {
            let (Some(id), Some(started)) = (number(id), number(started)) else {
                return Ok(2);
            };
            let _parent = Parent::open(id, started, None)?;
            return grant::create().map(|_| 0);
        }
        let (granted, args) = match args {
            [grant::TASK, user, rest @ ..] => {
                if user_sid(None)? != "S-1-5-18" {
                    return Ok(2);
                }
                if rest.first().is_some_and(|v| grant::is_remove(v)) {
                    return grant::remove(user).map(|_| 0);
                }
                (Some(*user), rest)
            }
            _ => (None, args),
        };
        let Some((nonce, id, started, slot)) = parse(args) else {
            return Ok(2);
        };
        let parent = Parent::open(id, started, granted)?;
        let pipe = Pipe::connect(&format!("{PREFIX}{nonce}"))?;
        if pipe.server() != Some(parent.1) || !parent.alive() {
            return Ok(4);
        }
        serve(pipe, slot, |deliver, failed| Tun::open(slot, deliver, failed).map(|t| Box::new(t) as _));
        Ok(0)
    };
    run().unwrap_or(1)
}

/// What the adapter carries beside the mesh: questions about names, and subnets behind own devices.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Setup {
    pub names: bool,
    /// Private subnets, and single addresses of sites behind own devices.
    pub nets: Vec<Net>,
    /// Whole names that are answered like those of the devices.
    pub whole: Vec<String>,
}
/// Names in one request to the helper.
const WHOLE: usize = 256;
impl Setup {
    fn encode(&self) -> Vec<u8> {
        let mut names = String::new();
        for name in self.whole.iter().take(WHOLE).filter(|n| hahascale_serve::apps::good(n)) {
            if names.len() + name.len() < crate::pipe::SETUP_MAX / 2 {
                names += &format!("{name}\n");
            }
        }
        let nets: Vec<_> = self.nets.iter().take((crate::pipe::SETUP_MAX - 3 - names.len()) / 5).collect();
        let mut out = vec![u8::from(self.names)];
        out.extend((nets.len() as u16).to_be_bytes());
        nets.iter().for_each(|n| out.extend(n.address().octets().into_iter().chain([n.bits()])));
        out.extend(names.as_bytes());
        out
    }
    /// The app is not trusted here: only private subnets apart from the mesh, single public addresses, and plain names.
    fn decode(data: &[u8]) -> Option<Setup> {
        let (flag, rest) = data.split_first()?;
        let (count, rest) = rest.split_first_chunk::<2>()?;
        let (nets, names) = rest.split_at_checked(5 * usize::from(u16::from_be_bytes(*count)))?;
        let net = |c: &[u8]| {
            let [a, b, c, d, n] = <[u8; 5]>::try_from(c).ok()?;
            Net::new([a, b, c, d].into(), n).or_else(|| Net::host([a, b, c, d].into()).filter(|_| n == 32))
        };
        let whole: Vec<String> = std::str::from_utf8(names).ok()?.lines().map(Into::into).collect();
        let good = whole.len() <= WHOLE && whole.iter().all(|n| hahascale_serve::apps::good(n));
        good.then_some(Setup { names: *flag == 1, nets: nets.chunks(5).map(net).collect::<Option<_>>()?, whole })
    }
    fn any(&self) -> bool {
        self.names || !self.nets.is_empty()
    }
}
/// What passes beside the mesh.
#[derive(Clone, Default)]
struct Beside {
    /// Private addresses, for subnets and names.
    local: bool,
    /// Single addresses of sites, which are public.
    sites: Vec<Net>,
}
/// The mesh always, public addresses only while an exit is in use, private ones only for subnets and names.
fn accept(p: &[u8], slot: u16, outbound: bool, internet: bool, beside: &Beside) -> bool {
    mesh_peer(p, slot, outbound).is_some() || internet && valid_inner(p, slot, outbound) || beside.local && local_traffic(p, slot, outbound)
        || !beside.sites.is_empty() && carried(p, slot, outbound, beside.sites.iter().copied())
}
/// The app has checked its own side already.
const ANY: Beside = Beside { local: true, sites: Vec::new() };
type Deliver = Box<dyn Fn(&[u8]) + Send>;
type Failed = Box<dyn FnOnce() + Send>;
fn serve(pipe: Pipe, slot: u16, open: impl Fn(Deliver, Failed) -> io::Result<Box<dyn Adapter>>) {
    let (tx, mut rx) = channel(pipe);
    let result = serve_until_closed(&tx, &mut rx, slot, open);
    let last = match &result {
        Ok(()) => Some(Op::Ok),
        Err(e) if e.kind() == io::ErrorKind::AddrInUse => Some(Op::Conflict),
        // The app sees the closed pipe.
        Err(_) => None,
    };
    if let Some(op) = last {
        // Let the app read the answer, but never outlive it for long.
        tx.send(op);
        let _ = rx.next(Some(Duration::from_secs(3)));
    }
    tx.close();
}
fn serve_until_closed(
    tx: &Sender,
    rx: &mut Receiver,
    slot: u16,
    open: impl Fn(Deliver, Failed) -> io::Result<Box<dyn Adapter>>,
) -> io::Result<()> {
    let mut adapter: Option<Box<dyn Adapter>> = None;
    let internet = Arc::new(AtomicBool::new(false));
    let beside = Arc::new(Mutex::new(Beside::default()));
    let mut first = Some(Duration::from_secs(20));
    loop {
        let op = match rx.next(first)? {
            Frame::Packet(p) => {
                let to = adapter.as_mut().ok_or_else(bad)?;
                if accept(p, slot, false, internet.load(Relaxed), &crate::sys::lock(&beside)) {
                    to.write(p)?;
                }
                continue;
            }
            Frame::Setup(data) => {
                let to = adapter.as_mut().ok_or_else(bad)?;
                let setup = Setup::decode(data).ok_or_else(bad)?;
                let local = setup.any();
                // The mesh goes on without them.
                let done = to.setup(&setup);
                let sites = setup.nets.into_iter().filter(|n| Net::new(n.address(), n.bits()).is_none()).collect();
                *crate::sys::lock(&beside) = Beside { local, sites };
                tx.send(if done.is_ok() { Op::Ok } else { Op::Error });
                continue;
            }
            Frame::Op(op) => op,
        };
        match (op, &mut adapter) {
            (Op::Close, _) => return Ok(()),
            (Op::Open, None) => {
                first = None;
                let (out, broken, public, private) = (tx.clone(), tx.clone(), internet.clone(), beside.clone());
                adapter = Some(open(
                    Box::new(move |p| {
                        if accept(p, slot, true, public.load(Relaxed), &crate::sys::lock(&private)) {
                            out.packet(p);
                        }
                    }),
                    Box::new(move || broken.close()),
                )?);
            }
            (Op::Pause, Some(_)) => {
                internet.store(false, Relaxed);
                *crate::sys::lock(&beside) = Beside::default();
                adapter = None;
            }
            (Op::ExitOff, Some(a)) => {
                a.exit(false, 0)?;
                internet.store(false, Relaxed);
            }
            (Op::ExitOn | Op::Exit4 | Op::Exit6, Some(a)) => {
                a.exit(true, match op {
                    Op::Exit4 => 4,
                    Op::Exit6 => 6,
                    _ => 0,
                })?;
                internet.store(true, Relaxed);
            }
            _ => return Err(bad()),
        }
        tx.send(Op::Ok);
    }
}

/// The app's side: authorised for one address. Pausing removes the adapter
/// with all of its routes and keeps the approval for this run.
pub struct Broker {
    pub slot: u16,
    tx: Sender,
    active: Arc<AtomicBool>,
    ended: Arc<AtomicBool>,
    replies: Mutex<mpsc::Receiver<Op>>,
}
impl Broker {
    pub fn new(pipe: Pipe, slot: u16, deliver: impl Fn(&[u8]) + Send + 'static, failed: impl FnOnce() + Send + 'static) -> Arc<Broker> {
        let (tx, mut rx) = channel(pipe);
        let (answer, replies) = mpsc::channel();
        let broker = Arc::new(Broker { slot, tx, active: Arc::default(), ended: Arc::default(), replies: Mutex::new(replies) });
        let (active, ended, tx) = (broker.active.clone(), broker.ended.clone(), broker.tx.clone());
        std::thread::spawn(move || {
            while let Ok(frame) = rx.next(None) {
                match frame {
                    Frame::Packet(p) if active.load(Relaxed) && accept(p, slot, true, true, &ANY) => deliver(p),
                    Frame::Packet(_) => (),
                    Frame::Op(op) => drop(answer.send(op)),
                    Frame::Setup(_) => (),
                }
            }
            tx.close();
            drop(answer);
            active.store(false, Relaxed);
            // Closing on purpose sets this first.
            if !ended.swap(true, Relaxed) {
                failed();
            }
        });
        broker
    }
    pub fn available(&self) -> bool {
        !self.ended.load(Relaxed)
    }
    pub fn active(&self) -> bool {
        self.active.load(Relaxed)
    }
    fn request(&self, op: Op, seconds: u64) -> io::Result<()> {
        self.ask(seconds, || self.tx.send(op))
    }
    fn ask(&self, seconds: u64, send: impl FnOnce() -> bool) -> io::Result<()> {
        let replies = crate::sys::lock(&self.replies);
        while replies.try_recv().is_ok() {}
        if !send() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        match replies.recv_timeout(Duration::from_secs(seconds)) {
            Ok(Op::Ok) => Ok(()),
            Ok(Op::Conflict) => Err(tun::conflict()),
            Ok(Op::Error) => Err(io::ErrorKind::Unsupported.into()),
            _ => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }
    /// A new adapter starts without any. The adapter stays in use if this fails.
    pub fn setup(&self, setup: &Setup) -> io::Result<()> {
        self.ask(10, || self.tx.setup(&setup.encode()))
    }
    pub fn resume(&self) -> io::Result<()> {
        self.request(Op::Open, 20)?;
        self.active.store(true, Relaxed);
        Ok(())
    }
    pub fn pause(&self) -> io::Result<()> {
        self.active.store(false, Relaxed);
        self.request(Op::Pause, 20)
    }
    /// None turns the exit off; 4 or 6 limits it to one family.
    pub fn exit(&self, family: Option<u8>) -> io::Result<()> {
        self.request(
            match family {
                None => Op::ExitOff,
                Some(4) => Op::Exit4,
                Some(6) => Op::Exit6,
                _ => Op::ExitOn,
            },
            20,
        )
    }
    /// A packet from the tunnel. False once the helper is gone.
    pub fn write(&self, p: &[u8]) -> bool {
        if self.active() && accept(p, self.slot, false, true, &ANY) { self.tx.packet(p) } else { self.available() }
    }
    pub fn close(&self) {
        self.active.store(false, Relaxed);
        if !self.ended.swap(true, Relaxed) {
            let _ = self.request(Op::Close, 3);
        }
        self.tx.close();
    }
}

/// Starts this program elevated, after the user agreed. The file cannot be
/// replaced while Windows asks.
fn elevate(args: &str, owner: isize) -> io::Result<Handle> {
    use std::os::windows::fs::OpenOptionsExt;
    let exe = std::env::current_exe()?;
    if !tun::local_file(&exe) {
        return Err(bad());
    }
    let _held = std::fs::OpenOptions::new().read(true).share_mode(1).open(&exe)?;
    let (verb, file, args) = (wide("runas"), wide(&exe), wide(args));
    let folder = wide(exe.parent().ok_or_else(bad)?);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        hwnd: owner as HWND,
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: args.as_ptr(),
        lpDirectory: folder.as_ptr(),
        nShow: SW_HIDE,
        ..Default::default()
    };
    // SAFETY: terminated strings that live through the call.
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        let e = last();
        return Err(if e.raw_os_error() == Some(ERROR_CANCELLED as i32) { canceled() } else { e });
    }
    Handle::new(info.hProcess)
}
/// The user declined the Windows prompt.
fn canceled() -> io::Error {
    io::ErrorKind::Interrupted.into()
}
fn exited(process: &Handle, ms: u32) -> Option<u32> {
    let mut code = 0;
    // SAFETY: the handle is open.
    unsafe {
        (WaitForSingleObject(process.0, ms) == WAIT_OBJECT_0 && GetExitCodeProcess(process.0, &mut code) != 0).then_some(code)
    }
}
fn listen() -> io::Result<(String, Pipe)> {
    let nonce = crate::sys::nonce()?;
    let pipe = Pipe::listen(&format!("{PREFIX}{nonce}"), &user_sid(None)?)?;
    Ok((nonce, pipe))
}
/// Uses the stored approval, without a prompt.
pub fn run_granted(slot: u16) -> io::Result<Pipe> {
    let (nonce, pipe) = listen()?;
    grant::run([&nonce, &std::process::id().to_string(), &own_stamp()?.to_string(), &crate::engine::ip(slot)])?;
    pipe.accept(20_000)?;
    // Session 0 holds only services and system tasks.
    if pipe.client_session() == Some(0) { Ok(pipe) } else { Err(bad()) }
}
/// Asks once and stores the approval. False when Windows could not store it.
pub fn authorize(owner: isize) -> io::Result<bool> {
    let child = elevate(&format!("{} {} {}", grant::INSTALL, std::process::id(), own_stamp()?), owner)?;
    Ok(exited(&child, 30_000) == Some(0) && grant::exists())
}
/// Prompts at most once, plus one fallback if the approval cannot be stored.
/// `Interrupted` means that the user declined.
pub fn request_access(slot: u16, owner: isize, remember: bool) -> io::Result<Pipe> {
    let me = format!("{} {}", std::process::id(), own_stamp()?);
    let granted = grant::exists() || remember && authorize(owner)?;
    if granted {
        if let Ok(pipe) = run_granted(slot) {
            return Ok(pipe);
        }
    }
    let (nonce, pipe) = listen()?;
    let child = elevate(&format!("{nonce} {me} {}", crate::engine::ip(slot)), owner)?;
    for _ in 0..30 {
        match pipe.accept(500) {
            Err(e) if e.kind() == io::ErrorKind::TimedOut && exited(&child, 0).is_none() => (),
            Err(e) => return Err(e),
            Ok(()) => {
                // SAFETY: the handle is open.
                let id = unsafe { GetProcessId(child.0) };
                return if pipe.client() == Some(id) { Ok(pipe) } else { Err(io::ErrorKind::PermissionDenied.into()) };
            }
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{sys::lock, pipe::tests::pair};
    type Log = Arc<Mutex<Vec<String>>>;
    #[allow(dead_code)] // The second part only keeps the callback alive.
    struct Fake(Log, Arc<Mutex<Option<Deliver>>>);
    impl Adapter for Fake {
        fn write(&mut self, p: &[u8]) -> io::Result<()> {
            lock(&self.0).push(format!("write {}", p.len()));
            Ok(())
        }
        fn exit(&mut self, on: bool, family: u8) -> io::Result<()> {
            lock(&self.0).push(format!("exit {on} {family}"));
            if family == 6 { Err(bad()) } else { Ok(()) }
        }
        fn setup(&mut self, setup: &Setup) -> io::Result<()> {
            lock(&self.0).push(format!("setup {} {}", setup.names, setup.nets.iter().map(Net::to_string).collect::<Vec<_>>().join(" ")));
            if setup.nets.len() == 1 { Ok(()) } else { Err(bad()) }
        }
    }
    impl Drop for Fake {
        fn drop(&mut self) {
            lock(&self.0).push("removed".into());
        }
    }
    fn echo(from: u16, to: [u8; 4], len: usize) -> Vec<u8> {
        let mut p = vec![0; len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        (p[8], p[9]) = (64, 1);
        p[12..14].copy_from_slice(&[10, 203]);
        p[14..16].copy_from_slice(&from.to_be_bytes());
        p[16..20].copy_from_slice(&to);
        p[20] = 8;
        let sum = |p: &[u8]| {
            let mut s: u32 = p.chunks(2).map(|c| (c[0] as u32) << 8 | *c.get(1).unwrap_or(&0) as u32).sum();
            while s > 65535 {
                s = (s & 65535) + (s >> 16);
            }
            (!(s as u16)).to_be_bytes()
        };
        let head = sum(&p[..20]);
        p[10..12].copy_from_slice(&head);
        let body = sum(&p[20..]);
        p[22..24].copy_from_slice(&body);
        p
    }
    /// From a computer of a subnet to this device.
    fn private(len: usize) -> Vec<u8> {
        let mut p = echo(7, [10, 203, 0, 7], len);
        p[12..16].copy_from_slice(&[192, 168, 1, 9]);
        p
    }
    #[test]
    fn only_private_subnets_reach_the_helper() {
        for bad in [&[][..], &[1, 0, 1, 10, 0, 0], &[1, 0, 1, 8, 8, 8, 0, 24], &[0, 0, 1, 10, 203, 0, 0, 16], &[0, 0, 1, 10, 203, 0, 4, 32], &[0, 0, 1, 0, 0, 0, 0, 0], &[0, 0, 1, 192, 168, 1, 1, 24], b"\x01\0\0nas", b"\x01\0\0a.b\\c.com\n"] {
            assert!(Setup::decode(bad).is_none(), "{bad:?}");
        }
        let all = Setup { names: true, nets: vec![Net::parse("192.168.1.0/24").unwrap(), Net::host([8, 8, 8, 8].into()).unwrap()], whole: vec!["example.com".into(), "nas.v2.example.com".into()] };
        assert_eq!(Setup::decode(&all.encode()), Some(all.clone()));
        let many = Setup { names: true, nets: vec![all.nets[1]; 5000], whole: vec![format!("{}.com", "a".repeat(60)); 5000] };
        let sent = many.encode();
        assert!(sent.len() <= crate::pipe::SETUP_MAX && Setup::decode(&sent).is_some());
    }
    #[test]
    fn the_helper_serves_one_app_and_cleans_up() {
        for conflict in [false, true] {
            let (server, client) = pair();
            let log = Log::default();
            let deliver: Arc<Mutex<Option<Deliver>>> = Arc::default();
            let (l, d) = (log.clone(), deliver.clone());
            let helper = std::thread::spawn(move || {
                serve(client, 7, |f, _| {
                    if conflict {
                        return Err(tun::conflict());
                    }
                    *lock(&d) = Some(f);
                    Ok(Box::new(Fake(l.clone(), d.clone())))
                })
            });
            let (got, packets) = mpsc::channel();
            let (fail, failures) = mpsc::channel();
            let b = Broker::new(server, 7, move |p| got.send(p.to_vec()).unwrap(), move || fail.send(()).unwrap());
            if conflict {
                assert_eq!(b.resume().unwrap_err().kind(), io::ErrorKind::AddrInUse);
                b.close();
                helper.join().unwrap();
                continue;
            }
            let (peer, public) = (echo(9, [10, 203, 0, 7], 60), echo(7, [1, 1, 1, 1], 60));
            assert!(b.write(&peer));
            b.resume().unwrap();
            assert!(b.write(&peer) && b.write(&echo(9, [10, 203, 0, 8], 60)));
            let out = echo(7, [10, 203, 0, 9], 80);
            for p in [&public, &peer, &out] {
                lock(&deliver).as_ref().unwrap()(p);
            }
            assert_eq!(packets.recv().unwrap(), out);
            // Subnets pass only while they are in use.
            let (into, back) = (echo(7, [192, 168, 1, 9], 60), private(60));
            lock(&deliver).as_ref().unwrap()(&into);
            let one = Setup { names: true, nets: vec![Net::parse("192.168.1.0/24").unwrap()], ..Default::default() };
            b.setup(&one).unwrap();
            assert_eq!(Setup::decode(&one.encode()), Some(one));
            lock(&deliver).as_ref().unwrap()(&into);
            assert_eq!(packets.recv().unwrap(), into);
            assert!(b.write(&back));
            assert!(b.setup(&Setup::default()).is_err() && b.available());
            assert!(b.write(&back));
            b.exit(Some(0)).unwrap();
            b.exit(None).unwrap();
            b.pause().unwrap();
            assert!(b.available() && !b.active());
            b.resume().unwrap();
            b.close();
            helper.join().unwrap();
            assert!(!b.available() && failures.try_recv().is_err() && packets.try_recv().is_err());
            assert_eq!(lock(&log).join(","), "write 60,setup true 192.168.1.0/24,write 60,setup false ,exit true 0,exit false 0,removed,removed");
        }
    }
    #[test]
    fn a_failed_adapter_is_reported_once() {
        let (server, client) = pair();
        let log = Log::default();
        let l = log.clone();
        let helper = std::thread::spawn(move || serve(client, 7, |_, _| Ok(Box::new(Fake(l.clone(), Arc::default())))));
        let (fail, failures) = mpsc::channel();
        let b = Broker::new(server, 7, |_| (), move || fail.send(()).unwrap());
        b.resume().unwrap();
        assert!(b.exit(Some(6)).is_err());
        helper.join().unwrap();
        failures.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(!b.available() && b.resume().is_err() && !b.write(&[0; 28]));
        assert_eq!(lock(&log).join(","), "exit true 6,removed");
    }
    #[test]
    fn helper_arguments_name_one_living_app() {
        let nonce = "a".repeat(32);
        let good = [nonce.as_str(), "12", "34", "10.203.0.7"];
        assert_eq!(parse(&good), Some((nonce.as_str(), 12, 34, 7)));
        assert!(is_helper(&good) && is_helper(&["install"]) && !is_helper(&["--background"]) && !is_helper(&[]));
        for (i, bad) in [(0, "A"), (1, "0"), (1, "-1"), (2, "x"), (3, "10.203.0.0"), (3, "10.204.0.1"), (3, "10.203.0.07")] {
            let mut args = good;
            args[i] = bad;
            assert!(parse(&args).is_none(), "{bad}");
        }
        let (id, at, me) = (std::process::id(), own_stamp().unwrap(), user_sid(None).unwrap());
        assert!(me.starts_with("S-1-5-21-"));
        assert!(Parent::open(id, at, None).is_ok() && Parent::open(id, at, Some(&me)).is_ok());
        assert!(Parent::open(id, at + 1, None).is_err() && Parent::open(id, at, Some("S-1-5-18")).is_err());
        if !elevated() {
            assert_eq!(helper(&good), 2);
        }
    }
}
