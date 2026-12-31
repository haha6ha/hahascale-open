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
use hahascale_runtime::slot;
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

/// The mesh always, public addresses only while an exit is in use.
fn accept(p: &[u8], slot: u16, outbound: bool, internet: bool) -> bool {
    mesh_peer(p, slot, outbound).is_some() || internet && valid_inner(p, slot, outbound)
}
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
    let mut first = Some(Duration::from_secs(20));
    loop {
        let op = match rx.next(first)? {
            Frame::Packet(p) => {
                let to = adapter.as_mut().ok_or_else(bad)?;
                if accept(p, slot, false, internet.load(Relaxed)) {
                    to.write(p)?;
                }
                continue;
            }
            Frame::Op(op) => op,
        };
        match (op, &mut adapter) {
            (Op::Close, _) => return Ok(()),
            (Op::Open, None) => {
                first = None;
                let (out, broken, public) = (tx.clone(), tx.clone(), internet.clone());
                adapter = Some(open(
                    Box::new(move |p| {
                        if accept(p, slot, true, public.load(Relaxed)) {
                            out.packet(p);
                        }
                    }),
                    Box::new(move || broken.close()),
                )?);
            }
            (Op::Pause, Some(_)) => {
                internet.store(false, Relaxed);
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
                    Frame::Packet(p) if active.load(Relaxed) && accept(p, slot, true, true) => deliver(p),
                    Frame::Packet(_) => (),
                    Frame::Op(op) => drop(answer.send(op)),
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
        let replies = crate::api::lock(&self.replies);
        while replies.try_recv().is_ok() {}
        if !self.tx.send(op) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        match replies.recv_timeout(Duration::from_secs(seconds)) {
            Ok(Op::Ok) => Ok(()),
            Ok(Op::Conflict) => Err(tun::conflict()),
            _ => Err(io::ErrorKind::BrokenPipe.into()),
        }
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
        if self.active() && accept(p, self.slot, false, true) { self.tx.packet(p) } else { self.available() }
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
    use crate::{api::lock, pipe::tests::pair};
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
            b.exit(Some(0)).unwrap();
            b.exit(None).unwrap();
            b.pause().unwrap();
            assert!(b.available() && !b.active());
            b.resume().unwrap();
            b.close();
            helper.join().unwrap();
            assert!(!b.available() && failures.try_recv().is_err() && packets.try_recv().is_err());
            assert_eq!(lock(&log).join(","), "write 60,exit true 0,exit false 0,removed,removed");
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
