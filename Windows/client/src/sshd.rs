//! Lets the devices of this account sign in as the user of this program, without a password.
//!
//! The tunnel hands the connections over, so nothing listens on this PC. Each one has a process
//! of its own, so that a mistake there cannot end the tunnel.
use crate::sys::{wide, Handle};
use hahascale_runtime::doors::pair;
use russh::{
    keys::{ssh_key::private::Ed25519Keypair, PrivateKey},
    server::{Auth, ChannelOpenHandle, Handler, Msg, Session},
    Channel, ChannelId, ChannelWriteHalf, MethodKind, MethodSet, Pty, Sig,
};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    ffi::c_void,
    fs::File,
    io::{self, Read, Write},
    net::{Shutdown, TcpStream},
    os::windows::{io::{AsRawHandle, FromRawHandle, OwnedHandle}, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    ptr::{null, null_mut},
    sync::{
        atomic::{AtomicUsize, Ordering::{Acquire, AcqRel}},
        mpsc::{channel, Sender},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{HMODULE, WAIT_OBJECT_0},
    System::{Console::*, LibraryLoader::{GetModuleHandleW, GetProcAddress}, Threading::*},
};

pub const PORT: u16 = 22;
pub const HELPER: &str = "__ssh";
/// Input that a program has not read yet.
const FULL: usize = 8 << 20;

/// Whether the rules of the user center let this address sign in with this name.
/// Null: the account has no rules. Anything but a list: they are not known, so nobody may.
/// The star does not include an administrator, so that nobody opens that by accident.
fn allowed(rules: &Value, from: &str, name: &str, own: &str, raised: bool) -> bool {
    let same = |a: &str| a.to_lowercase() == own.to_lowercase();
    // The client of Windows puts the computer or domain in front.
    if !same(name.rsplit('\\').next().unwrap_or_default()) {
        return false;
    }
    match rules {
        Value::Null => !raised,
        Value::Array(rows) => rows.iter().any(|r| {
            let has = |key: &str, good: &dyn Fn(&str) -> bool| r[key].as_array().into_iter().flatten().filter_map(Value::as_str).any(good);
            has("ips", &|ip| ip == from) && has("users", &|n| same(n) || n == "*" && !raised)
        }),
        _ => false,
    }
}
/// One connection from the device with this address. Returns when it ends.
pub fn door(link: TcpStream, from: &str, seed: &str, rules: &Value) {
    let work = json!({"seed": seed, "rules": rules, "from": from});
    let mut command = Command::new(std::env::current_exe().unwrap_or_default());
    command.arg(HELPER).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    let Ok(mut child) = command.spawn() else { return };
    let (Some(mut to), Some(mut out), Ok(mut input)) = (child.stdin.take(), child.stdout.take(), link.try_clone()) else { return };
    thread::spawn(move || {
        // The key must not be in the command line, which others can see.
        if to.write_all(format!("{work}\n").as_bytes()).is_ok() {
            let _ = io::copy(&mut input, &mut to);
        }
    });
    let _ = io::copy(&mut out, &mut &link);
    let _ = link.shutdown(Shutdown::Both);
    let _ = child.wait();
}
fn standard(kind: u32) -> Option<File> {
    // SAFETY: nothing else here uses the standard handles.
    let raw = unsafe { GetStdHandle(kind) };
    (!raw.is_null() && raw as isize != -1).then(|| unsafe { File::from_raw_handle(raw) })
}
fn line(from: &mut File) -> Option<Value> {
    let (mut all, mut one) = (Vec::new(), [0]);
    while all.len() < 1 << 20 {
        from.read_exact(&mut one).ok()?;
        if one[0] == b'\n' {
            return serde_json::from_slice(&all).ok();
        }
        all.push(one[0]);
    }
    None
}
pub fn helper() -> i32 {
    run().map_or(1, |_| 0)
}
fn run() -> Option<()> {
    let (mut input, mut output) = (standard(STD_INPUT_HANDLE)?, standard(STD_OUTPUT_HANDLE)?);
    let work = line(&mut input)?;
    let seed: Option<Vec<u8>> = work["seed"].as_str().and_then(|s| (0..32).map(|i| u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()).collect());
    let key = PrivateKey::from(Ed25519Keypair::from_seed(&<[u8; 32]>::try_from(seed?).ok()?));
    let from = work["from"].as_str()?.to_owned();
    std::env::set_var("SSH_CLIENT", format!("{from} 0 {PORT}"));
    let (here, there) = pair().ok()?;
    let mut to = here.try_clone().ok()?;
    thread::spawn(move || {
        let _ = io::copy(&mut input, &mut to);
        let _ = to.shutdown(Shutdown::Write);
    });
    let (sent, all_sent) = channel();
    thread::spawn(move || {
        let _ = io::copy(&mut &here, &mut output);
        let _ = sent.send(());
    });
    there.set_nonblocking(true).ok()?;
    serve(there, key, from, work["rules"].clone());
    let _ = all_sent.recv_timeout(Duration::from_secs(2));
    Some(())
}
fn serve(link: TcpStream, key: PrivateKey, from: String, rules: Value) {
    let mut config = russh::server::Config::default();
    config.methods = MethodSet::from(&[MethodKind::None][..]);
    config.auth_rejection_time_initial = Some(Duration::ZERO);
    config.keys = vec![key];
    config.inactivity_timeout = None;
    config.keepalive_interval = Some(Duration::from_secs(60));
    config.max_channels = 32;
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() else { return };
    runtime.block_on(async {
        let visitor = Visitor { slots: HashMap::new(), from, rules };
        if let Ok(link) = tokio::net::TcpStream::from_std(link) {
            if let Ok(session) = russh::server::run_stream(Arc::new(config), link, visitor).await {
                let _ = session.await;
            }
        }
    });
    // Threads may still wait for programs.
    runtime.shutdown_background();
}

// ---- a terminal without a window ----

type Create = unsafe extern "system" fn(COORD, *mut c_void, *mut c_void, u32, *mut HPCON) -> i32;
type Resize = unsafe extern "system" fn(HPCON, COORD) -> i32;
type Close = unsafe extern "system" fn(HPCON);
/// Windows has these since version 1809.
fn system<T: Copy>(name: &std::ffi::CStr) -> Option<T> {
    // SAFETY: terminated names. The callers give the types of these functions.
    unsafe {
        let kernel: HMODULE = GetModuleHandleW(wide("kernel32.dll").as_ptr());
        let found = GetProcAddress(kernel, name.as_ptr().cast())?;
        Some(std::mem::transmute_copy(&found))
    }
}
fn size(columns: u32, rows: u32) -> COORD {
    let small = |n: u32, standard| if n == 0 { standard } else { n.min(9999) as i16 };
    COORD { X: small(columns, 80), Y: small(rows, 24) }
}
struct Screen {
    console: Arc<Mutex<Option<HPCON>>>,
    input: File,
    output: File,
}
impl Screen {
    fn new(size: COORD) -> Option<Screen> {
        let create: Create = system(c"CreatePseudoConsole")?;
        let (input, to) = io::pipe().ok()?;
        let (from, output) = io::pipe().ok()?;
        let mut console = 0;
        // SAFETY: open pipes, which the console copies.
        let done = unsafe { create(size, input.as_raw_handle(), output.as_raw_handle(), 0, &mut console) };
        (done >= 0).then(|| Screen {
            console: Arc::new(Mutex::new(Some(console))),
            input: OwnedHandle::from(to).into(),
            output: OwnedHandle::from(from).into(),
        })
    }
    fn resize(&self, size: COORD) {
        if let (Some(console), Some(resize)) = (*crate::sys::lock(&self.console), system::<Resize>(c"ResizePseudoConsole")) {
            // SAFETY: the lock keeps it open.
            unsafe { resize(console, size) };
        }
    }
}
/// Ends its programs. May wait until somebody has read the rest.
fn close(console: &Mutex<Option<HPCON>>) {
    let taken = crate::sys::lock(console).take();
    if let (Some(console), Some(close)) = (taken, system::<Close>(c"ClosePseudoConsole")) {
        // SAFETY: it is closed once.
        unsafe { close(console) };
    }
}
/// A program in this terminal.
fn start_in(console: HPCON, line: &str, folder: &Path) -> io::Result<Handle> {
    let (mut line, folder) = (wide(line), wide(folder));
    let mut p = PROCESS_INFORMATION::default();
    // SAFETY: the list and all strings live through the call. The list has the size that the system asked for.
    unsafe {
        let mut n = 0;
        InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut n);
        let mut room = vec![0usize; n.div_ceil(size_of::<usize>())];
        let list = room.as_mut_ptr().cast();
        if InitializeProcThreadAttributeList(list, 1, 0, &mut n) == 0 {
            return Err(crate::sys::last());
        }
        let mut info = STARTUPINFOEXW::default();
        info.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        // Otherwise the program may get the pipes of this process.
        info.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        info.lpAttributeList = list;
        let done = UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize, console as *const c_void, size_of::<HPCON>(), null_mut(), null()) != 0
            && CreateProcessW(null(), line.as_mut_ptr(), null(), null(), 0, EXTENDED_STARTUPINFO_PRESENT, null(), folder.as_ptr(), &info.StartupInfo, &mut p) != 0;
        let problem = crate::sys::last();
        DeleteProcThreadAttributeList(list);
        if !done {
            return Err(problem);
        }
    }
    drop(Handle::new(p.hThread));
    Handle::new(p.hProcess)
}

// ---- one visitor ----

struct Input {
    to: Sender<Option<Vec<u8>>>,
    waiting: Arc<AtomicUsize>,
    process: Arc<Handle>,
}
struct Slot {
    write: Arc<ChannelWriteHalf<Msg>>,
    screen: Option<Screen>,
    input: Option<Input>,
}
struct Visitor {
    slots: HashMap<ChannelId, Slot>,
    from: String,
    rules: Value,
}
/// The user of this program is the only one here.
fn user() -> String {
    std::env::var("USERNAME").unwrap_or_default()
}
fn shell(task: Option<&str>) -> String {
    let program = std::env::var("COMSPEC").unwrap_or_else(|_| r"C:\Windows\System32\cmd.exe".into());
    task.map_or_else(|| format!("\"{program}\""), |line| format!("\"{program}\" /d /s /c \"{line}\""))
}
impl Visitor {
    fn start(&mut self, id: ChannelId, line: Option<String>, session: &mut Session) -> Result<(), russh::Error> {
        let done = (|| {
            let slot = self.slots.get_mut(&id).filter(|s| s.input.is_none())?;
            slot.input = Some(open(slot, &line?)?);
            Some(())
        })();
        if done.is_some() { session.channel_success(id) } else { session.channel_failure(id) }
    }
}
/// Starts a program, with threads between it and its channel.
fn open(slot: &Slot, line: &str) -> Option<Input> {
    let home = std::env::var_os("USERPROFILE").map(PathBuf::from).filter(|p| p.is_dir()).unwrap_or_else(|| r"C:\".into());
    let runtime = tokio::runtime::Handle::current();
    let mut outputs: Vec<(Box<dyn Read + Send>, Option<u32>)> = Vec::new();
    let process: Arc<Handle>;
    let mut into: Option<Box<dyn Write + Send>>;
    let mut console = None;
    if let Some(screen) = &slot.screen {
        outputs.push((Box::new(screen.output.try_clone().ok()?), None));
        into = Some(Box::new(screen.input.try_clone().ok()?));
        let held = (*crate::sys::lock(&screen.console))?;
        process = Arc::new(start_in(held, line, &home).ok()?);
        console = Some(screen.console.clone());
    } else {
        let mut words = Command::new(line.split('"').nth(1)?);
        words.raw_arg(line.splitn(3, '"').nth(2)?).current_dir(home).creation_flags(CREATE_NO_WINDOW);
        let mut child = words.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().ok()?;
        outputs.push((Box::new(child.stdout.take()?), None));
        outputs.push((Box::new(child.stderr.take()?), Some(1)));
        into = Some(Box::new(child.stdin.take()?));
        use std::os::windows::io::IntoRawHandle;
        process = Arc::new(Handle(child.into_raw_handle()));
    }
    let terminal = console.is_some();
    let (to, from) = channel::<Option<Vec<u8>>>();
    let waiting = Arc::new(AtomicUsize::new(0));
    let count = waiting.clone();
    thread::spawn(move || {
        for data in from {
            match data {
                Some(data) => {
                    if into.as_mut().is_some_and(|to| to.write_all(&data).is_err()) {
                        into = None;
                    }
                    count.fetch_sub(data.len(), AcqRel);
                }
                // The end of the input. A terminal goes on.
                None if terminal => {}
                None => into = None,
            }
        }
    });
    let (ended, wait) = channel::<()>();
    let count = outputs.len();
    for (mut output, kind) in outputs {
        let (write, runtime, ended) = (slot.write.clone(), runtime.clone(), ended.clone());
        thread::spawn(move || {
            let (mut data, mut open) = (vec![0; 32768], true);
            // The terminal cannot close before everything is read.
            while let Some(n) = output.read(&mut data).ok().filter(|n| *n > 0) {
                let part = data[..n].to_vec();
                open = open && match kind {
                    None => runtime.block_on(write.data_bytes(part)).is_ok(),
                    Some(kind) => runtime.block_on(write.extended_data_bytes(kind, part)).is_ok(),
                };
                if !open && !terminal {
                    break;
                }
            }
            let _ = ended.send(());
        });
    }
    let (write, held) = (slot.write.clone(), process.clone());
    thread::spawn(move || {
        let mut code = 255;
        // SAFETY: an open process and a writable number.
        unsafe {
            if WaitForSingleObject(held.0, INFINITE) == WAIT_OBJECT_0 {
                GetExitCodeProcess(held.0, &mut code);
            }
        }
        if let Some(console) = console {
            close(&console);
        }
        // A program in the background may keep the output open.
        let end = Instant::now() + Duration::from_secs(3);
        for _ in 0..count {
            let _ = wait.recv_timeout(end.saturating_duration_since(Instant::now()));
        }
        runtime.block_on(async {
            let _ = write.exit_status(code).await;
            let _ = write.eof().await;
            let _ = write.close().await;
        });
    });
    Some(Input { to, waiting, process })
}
fn end(process: &Handle) {
    // SAFETY: an open process that this program started.
    unsafe { TerminateProcess(process.0, 1) };
}

impl Handler for Visitor {
    type Error = russh::Error;
    /// The tunnel lets only devices of the same account reach this point.
    async fn auth_none(&mut self, name: &str) -> Result<Auth, Self::Error> {
        Ok(if allowed(&self.rules, &self.from, name, &user(), crate::process::raised()) { Auth::Accept } else { Auth::reject() })
    }
    async fn channel_open_session(&mut self, channel: Channel<Msg>, reply: ChannelOpenHandle, _: &mut Session) -> Result<(), Self::Error> {
        // The reading half is not used. The input comes to data below.
        let (_, write) = channel.split();
        self.slots.insert(write.id(), Slot { write: Arc::new(write), screen: None, input: None });
        reply.accept().await;
        Ok(())
    }
    /// ssh -L and -D.
    async fn channel_open_direct_tcpip(&mut self, channel: Channel<Msg>, host: &str, port: u32, _: &str, _: u32, reply: ChannelOpenHandle, _: &mut Session) -> Result<(), Self::Error> {
        let (host, port) = (host.to_string(), port as u16);
        tokio::spawn(async move {
            let dial = tokio::time::timeout(Duration::from_secs(10), tokio::net::TcpStream::connect((host.as_str(), port)));
            if let Ok(Ok(mut link)) = dial.await {
                reply.accept().await;
                let _ = tokio::io::copy_bidirectional(&mut channel.into_stream(), &mut link).await;
            } else {
                reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
            }
        });
        Ok(())
    }
    async fn pty_request(&mut self, id: ChannelId, _: &str, columns: u32, rows: u32, _: u32, _: u32, _: &[(Pty, u32)], session: &mut Session) -> Result<(), Self::Error> {
        if let Some(slot) = self.slots.get_mut(&id).filter(|s| s.input.is_none()) {
            slot.screen = Screen::new(size(columns, rows));
            if slot.screen.is_some() {
                return session.channel_success(id);
            }
        }
        session.channel_failure(id)
    }
    async fn window_change_request(&mut self, id: ChannelId, columns: u32, rows: u32, _: u32, _: u32, _: &mut Session) -> Result<(), Self::Error> {
        if let Some(screen) = self.slots.get(&id).and_then(|s| s.screen.as_ref()) {
            screen.resize(size(columns, rows));
        }
        Ok(())
    }
    async fn shell_request(&mut self, id: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        self.start(id, Some(shell(None)), session)
    }
    async fn exec_request(&mut self, id: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        let line = std::str::from_utf8(data).ok().filter(|l| !l.contains('\0') && l.len() < 8000).map(|l| shell(Some(l)));
        self.start(id, line, session)
    }
    /// The server for files is a part of Windows that not every PC has.
    async fn subsystem_request(&mut self, id: ChannelId, name: &str, session: &mut Session) -> Result<(), Self::Error> {
        let server = std::env::var_os("SystemRoot").map(|p| PathBuf::from(p).join(r"System32\OpenSSH\sftp-server.exe")).filter(|p| name == "sftp" && p.is_file());
        self.start(id, server.map(|p| format!("\"{}\"", p.display())), session)
    }
    async fn data(&mut self, id: ChannelId, data: &[u8], _: &mut Session) -> Result<(), Self::Error> {
        let Some(input) = self.slots.get(&id).and_then(|s| s.input.as_ref()) else { return Ok(()) };
        input.waiting.fetch_add(data.len(), AcqRel);
        let _ = input.to.send(Some(data.to_vec()));
        // Slows a sender down. It must not stop for good, or the output of the same program would too.
        for _ in 0..100 {
            if input.waiting.load(Acquire) < FULL {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Ok(())
    }
    async fn channel_eof(&mut self, id: ChannelId, _: &mut Session) -> Result<(), Self::Error> {
        if let Some(input) = self.slots.get(&id).and_then(|s| s.input.as_ref()) {
            let _ = input.to.send(None);
        }
        Ok(())
    }
    async fn channel_close(&mut self, id: ChannelId, _: &mut Session) -> Result<(), Self::Error> {
        if let Some(Slot { screen: Some(screen), .. }) = self.slots.remove(&id) {
            thread::spawn(move || close(&screen.console));
        }
        Ok(())
    }
    async fn signal(&mut self, id: ChannelId, signal: Sig, _: &mut Session) -> Result<(), Self::Error> {
        let Some((slot, input)) = self.slots.get(&id).and_then(|s| Some((s, s.input.as_ref()?))) else { return Ok(()) };
        match signal {
            // The key, where there is one.
            Sig::INT if slot.screen.is_some() => drop(input.to.send(Some(vec![3]))),
            Sig::INT | Sig::TERM | Sig::KILL | Sig::HUP | Sig::QUIT => end(&input.process),
            _ => {}
        }
        Ok(())
    }
}
impl Drop for Visitor {
    fn drop(&mut self) {
        // The connection has ended, and with it the terminals. This process ends soon.
        for screen in self.slots.drain().filter_map(|s| s.1.screen) {
            let (done, wait) = channel();
            thread::spawn(move || {
                close(&screen.console);
                let _ = done.send(());
            });
            let _ = wait.recv_timeout(Duration::from_secs(1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn who_may_sign_in() {
        let ok = |rules: &Value, from: &str, name: &str, raised| allowed(rules, from, name, "Ann Lee", raised);
        assert!(ok(&Value::Null, "10.203.0.2", "ann lee", false) && ok(&Value::Null, "a", r"home\Ann Lee", false));
        assert!(!ok(&Value::Null, "a", "bob", false) && !ok(&Value::Null, "a", "Ann Lee", true));
        for unknown in [json!(false), json!([]), json!({}), json!("*")] {
            assert!(!ok(&unknown, "a", "Ann Lee", false), "{unknown}");
        }
        let rules = json!([{"users": ["*"], "ips": ["a"]}, {"users": ["ann lee"], "ips": ["b"]}, {"users": ["root"], "ips": ["c"]}]);
        assert!(ok(&rules, "a", "Ann Lee", false) && !ok(&rules, "a", "Ann Lee", true) && ok(&rules, "b", "Ann Lee", true));
        assert!(!ok(&rules, "c", "Ann Lee", false) && !ok(&rules, "d", "Ann Lee", false));
    }
    /// With the ssh of Windows, if this PC has it.
    #[test]
    fn a_command_and_a_terminal() {
        let program = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\OpenSSH\ssh.exe");
        if !program.is_file() {
            return;
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        thread::spawn(move || {
            for link in listener.incoming().flatten() {
                thread::spawn(move || {
                    link.set_nonblocking(true).unwrap();
                    serve(link, PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32])), "a".into(), json!([{"users": [user()], "ips": ["a"]}]));
                });
            }
        });
        let ssh = |name: &str, more: &[&str], input: &str| {
            let mut c = Command::new(&program);
            c.args(["-F", "NUL", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=NUL", "-o", "BatchMode=yes", "-p", &port, "-l", name]).args(more);
            let mut c = c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
            c.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
            let out = c.wait_with_output().unwrap();
            (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
        };
        let (code, out, e) = ssh(&user(), &["127.0.0.1", "echo \"a b\"&exit 7"], "");
        assert_eq!((code, out.trim()), (Some(7), "\"a b\""), "{e}");
        let (code, out, e) = ssh(&user(), &["127.0.0.1", "findstr x"], "axb\r\nno\r\n");
        assert_eq!((code, out.trim()), (Some(0), "axb"), "{e}");
        let (code, out, e) = ssh(&user(), &["-tt", "127.0.0.1"], "echo %USERNAME%-%OS%\r\nexit 5\r\n");
        assert!(code == Some(5) && out.contains(&format!("{}-Windows_NT", user())), "{code:?} {out:?} {e}");
        assert_eq!(ssh("nobody-here", &["127.0.0.1", "ver"], "").0, Some(255));
    }
}
