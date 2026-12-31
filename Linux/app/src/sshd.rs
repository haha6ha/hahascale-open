//! Lets the devices of this account sign in without a password, in place of the ssh server of the system.
//!
//! Each connection has a process of its own, so that a mistake there cannot end the service.
use crate::{
    text,
    users::{self, User},
};
use russh::{
    keys::{ssh_key::private::Ed25519Keypair, PrivateKey},
    server::{Auth, ChannelOpenHandle, Handler, Msg, Session},
    Channel, ChannelId, ChannelWriteHalf, MethodKind, MethodSet, Pty, Sig,
};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    fs::File,
    io::{self, Read, Write},
    net::{IpAddr, TcpStream},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::process::{CommandExt, ExitStatusExt},
    },
    path::Path,
    process::{Child, Command, ExitCode, Stdio},
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc::{channel, Sender},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

/// Used when another server has port 22.
pub const PORT: u16 = 39994;
pub const HELPER: &str = "__ssh";
const WORK: &str = "HAHASCALE_WORK";
/// Input that a program has not read yet.
const FULL: usize = 8 << 20;
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Whether the rules of the user center let this address sign in as this user.
/// Null: the account has no rules. Anything but a list: they are not known, so nobody may.
fn allowed(rules: &Value, from: IpAddr, user: &User) -> bool {
    // The star does not include root, so that nobody opens it by accident.
    let named = |names: &Value| names.as_array().into_iter().flatten().any(|n| *n == user.name.as_str() || *n == "*" && user.uid != 0);
    match rules {
        Value::Null => user.uid != 0,
        Value::Array(rows) => rows.iter().any(|r| {
            let mut ips = r["ips"].as_array().into_iter().flatten().filter_map(|v| v.as_str()?.parse::<IpAddr>().ok());
            ips.any(|ip| ip == from) && named(&r["users"])
        }),
        _ => false,
    }
}
/// One connection from the service. Returns when it ends.
pub fn door(link: TcpStream, folder: &Path, rules: &Value) {
    let work = json!({"folder": folder.to_string_lossy(), "rules": rules});
    let mut command = Command::new(std::env::current_exe().unwrap_or_default());
    command.arg(HELPER).env_clear().env(WORK, work.to_string()).stdin(OwnedFd::from(link)).stdout(Stdio::null()).stderr(Stdio::null()).current_dir("/");
    if let Ok(mut child) = command.spawn() {
        drop(command); // It still holds the connection.
        let _ = child.wait();
    }
}
/// The key of the system, so that both servers look the same, or one of our own.
fn host_key(folder: &Path) -> Option<PrivateKey> {
    if let Ok(key) = russh::keys::load_secret_key("/etc/ssh/ssh_host_ed25519_key", None) {
        return Some(key);
    }
    let read = || {
        let raw = text::read(folder, "ssh-host-key", 64)?;
        let bytes: Option<Vec<u8>> = (0..32).map(|i| u8::from_str_radix(raw.get(i * 2..i * 2 + 2)?, 16).ok()).collect();
        <[u8; 32]>::try_from(bytes?).ok()
    };
    let seed = read().or_else(|| {
        let seed = text::random::<32>()?;
        text::write(folder, "ssh-host-key", Some(&text::hex(&seed))).then_some(seed)
    })?;
    Some(PrivateKey::from(Ed25519Keypair::from_seed(&seed)))
}

pub fn helper() -> ExitCode {
    let work = std::env::var(WORK).ok().and_then(|w| serde_json::from_str::<Value>(&w).ok()).unwrap_or_default();
    std::env::remove_var(WORK);
    let Some(key) = work["folder"].as_str().and_then(|f| host_key(Path::new(f))) else { return ExitCode::FAILURE };
    // SAFETY: the standard input is the connection, and nothing else here uses it.
    let link = unsafe { TcpStream::from_raw_fd(0) };
    let ends = link.peer_addr().ok().zip(link.local_addr().ok());
    let Some((from, to)) = ends.filter(|_| link.set_nonblocking(true).is_ok()) else { return ExitCode::FAILURE };
    // SAFETY: programs of the user need the usual action for a closed pipe, and this one does not.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
    let mut config = russh::server::Config::default();
    config.methods = MethodSet::from(&[MethodKind::None][..]);
    config.auth_rejection_time_initial = Some(Duration::ZERO);
    config.keys = vec![key];
    config.inactivity_timeout = None;
    config.keepalive_interval = Some(Duration::from_secs(60));
    config.max_channels = 32;
    config.nodelay = true;
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() else { return ExitCode::FAILURE };
    runtime.block_on(async {
        let visitor = Visitor { user: None, slots: HashMap::new(), ip: from.ip(), rules: work["rules"].clone(), from: from.to_string(), to: to.to_string() };
        if let Ok(link) = tokio::net::TcpStream::from_std(link) {
            if let Ok(session) = russh::server::run_stream(Arc::new(config), link, visitor).await {
                let _ = session.await;
            }
        }
    });
    // Closes the terminals, which tells their programs. Threads may still wait for others.
    std::process::exit(0)
}

struct Screen {
    main: File,
    other: File,
    name: String,
    term: String,
}
struct Input {
    to: Sender<Option<Vec<u8>>>,
    waiting: Arc<AtomicUsize>,
    pid: i32,
}
struct Slot {
    write: Arc<ChannelWriteHalf<Msg>>,
    words: Vec<(String, String)>,
    screen: Option<Screen>,
    input: Option<Input>,
}
struct Visitor {
    user: Option<User>,
    slots: HashMap<ChannelId, Slot>,
    ip: IpAddr,
    rules: Value,
    from: String,
    to: String,
}
enum Task<'a> {
    Shell,
    Run(&'a str),
    Files,
}

fn window(columns: u32, rows: u32) -> libc::winsize {
    let small = |n: u32| n.min(9999) as u16;
    libc::winsize { ws_row: small(rows), ws_col: small(columns), ws_xpixel: 0, ws_ypixel: 0 }
}
fn screen(user: &User, term: &str, size: libc::winsize) -> io::Result<Screen> {
    let (mut main, mut other) = (-1, -1);
    let mut name = [0; 64];
    // SAFETY: the descriptors are owned at once, and the name is longer than any that the kernel gives.
    unsafe {
        if libc::openpty(&mut main, &mut other, name.as_mut_ptr(), std::ptr::null(), &size) != 0 {
            return Err(io::Error::last_os_error());
        }
        let (main, other) = (File::from_raw_fd(main), File::from_raw_fd(other));
        for file in [&main, &other] {
            libc::fcntl(file.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
        }
        // The group "tty" is 5 almost everywhere. Without it nobody else can write here.
        libc::fchown(other.as_raw_fd(), user.uid, 5);
        libc::fchmod(other.as_raw_fd(), 0o620);
        let name = std::ffi::CStr::from_ptr(name.as_ptr()).to_string_lossy().into_owned();
        Ok(Screen { main, other, name, term: term.into() })
    }
}
fn first(names: &[&'static str]) -> Option<&'static str> {
    names.iter().find(|p| Path::new(p).is_file()).copied()
}

impl Visitor {
    fn command(&self, user: &User, slot: &Slot, task: &Task) -> io::Result<Command> {
        let shell = Path::new(&user.shell);
        // The login program opens a session of the system, which outlives an update of this service.
        let login = first(&["/bin/login", "/usr/bin/login"]).filter(|_| matches!(task, Task::Shell) && slot.screen.is_some() && text::uid() == 0);
        let mut command = match (task, login) {
            (_, Some(login)) => {
                let mut command = Command::new(login);
                command.args(["-p", "-h", &self.ip.to_string(), "-f", &user.name]);
                command
            }
            (Task::Shell, None) => {
                let mut command = Command::new(shell);
                command.arg0(format!("-{}", shell.file_name().unwrap_or_default().to_string_lossy()));
                command
            }
            (Task::Run(line), _) => {
                let mut command = Command::new(shell);
                command.arg("-c").arg(line);
                command
            }
            (Task::Files, _) => {
                let server = first(&["/usr/lib/openssh/sftp-server", "/usr/libexec/openssh/sftp-server", "/usr/lib/ssh/sftp-server", "/usr/libexec/sftp-server", "/usr/libexec/ssh/sftp-server"]);
                Command::new(server.ok_or(io::ErrorKind::NotFound)?)
            }
        };
        // Address and port, without the brackets of IPv6.
        let split = |v: &str| v.rsplit_once(':').map_or(String::new(), |(ip, port)| format!("{} {port}", ip.trim_matches(['[', ']'])));
        let (from, to) = (split(&self.from), split(&self.to));
        let port = to.rsplit(' ').next().unwrap_or_default();
        command.env_clear().envs(slot.words.iter().map(|(k, v)| (k, v)))
            .envs([("HOME", user.home.as_str()), ("USER", &user.name), ("LOGNAME", &user.name), ("SHELL", &user.shell), ("PATH", PATH)])
            .env("SSH_CLIENT", format!("{from} {port}")).env("SSH_CONNECTION", format!("{from} {to}"));
        let home = if Path::new(&user.home).is_dir() { user.home.as_str() } else { "/" };
        if login.is_none() {
            command.env("PWD", home);
        }
        let own = slot.screen.is_some();
        if let Some(screen) = &slot.screen {
            command.env("TERM", &screen.term).env("SSH_TTY", &screen.name);
            command.stdin(screen.other.try_clone()?).stdout(screen.other.try_clone()?).stderr(screen.other.try_clone()?);
        } else {
            command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        }
        // SAFETY: only system calls between fork and exec.
        unsafe {
            command.pre_exec(move || {
                libc::signal(libc::SIGPIPE, libc::SIG_DFL);
                if libc::setsid() < 0 || own && libc::ioctl(0, libc::TIOCSCTTY as _, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        if login.is_none() {
            users::become_user(&mut command, user)?;
            let home = std::ffi::CString::new(home)?;
            // SAFETY: as above. Only the user itself may be able to open its home.
            unsafe {
                command.pre_exec(move || {
                    if libc::chdir(home.as_ptr()) != 0 {
                        libc::chdir(c"/".as_ptr());
                    }
                    Ok(())
                });
            }
        }
        Ok(command)
    }
    fn start(&mut self, id: ChannelId, task: Task, session: &mut Session) -> Result<(), russh::Error> {
        let done = (|| {
            let user = self.user.as_ref()?;
            let slot = self.slots.get(&id).filter(|s| s.input.is_none())?;
            let mut command = self.command(user, slot, &task).ok()?;
            let child = command.spawn().ok()?;
            drop(command); // It still holds the terminal.
            let slot = self.slots.get_mut(&id)?;
            slot.input = Some(connect(child, slot)?);
            Some(())
        })();
        if done.is_some() { session.channel_success(id) } else { session.channel_failure(id) }
    }
}
/// Threads between a program and its channel.
fn connect(mut child: Child, slot: &mut Slot) -> Option<Input> {
    let runtime = tokio::runtime::Handle::current();
    let pid = child.id() as i32;
    let (to, from) = channel::<Option<Vec<u8>>>();
    let waiting = Arc::new(AtomicUsize::new(0));
    let (ended, wait) = channel::<()>();
    let mut outputs: Vec<(Box<dyn Read + Send>, Option<u32>)> = Vec::new();
    let mut into: Option<Box<dyn Write + Send>>;
    let terminal = slot.screen.is_some();
    if let Some(screen) = &slot.screen {
        outputs.push((Box::new(screen.main.try_clone().ok()?), None));
        into = Some(Box::new(screen.main.try_clone().ok()?));
    } else {
        outputs.push((Box::new(child.stdout.take()?), None));
        outputs.push((Box::new(child.stderr.take()?), Some(1)));
        into = Some(Box::new(child.stdin.take()?));
    }
    let count = waiting.clone();
    thread::spawn(move || {
        for data in from {
            match data {
                Some(data) => {
                    if let Some(to) = &mut into {
                        if to.write_all(&data).is_err() && !terminal {
                            into = None;
                        }
                    }
                    count.fetch_sub(data.len(), Ordering::AcqRel);
                }
                // The end of the input. On a terminal it is a key.
                None if terminal => drop(into.as_mut().map(|to| to.write_all(&[4]))),
                None => into = None,
            }
        }
    });
    let gone = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let count = outputs.len();
    for (mut output, kind) in outputs {
        let (write, runtime, ended, gone) = (slot.write.clone(), runtime.clone(), ended.clone(), gone.clone());
        thread::spawn(move || {
            let mut data = vec![0; 32768];
            loop {
                match output.read(&mut data) {
                    Ok(0) => break,
                    Ok(n) => {
                        let part = data[..n].to_vec();
                        let sent = match kind {
                            None => runtime.block_on(write.data_bytes(part)),
                            Some(kind) => runtime.block_on(write.extended_data_bytes(kind, part)),
                        };
                        if sent.is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    // The login program closes the terminal for a moment.
                    Err(_) if terminal && !gone.load(Ordering::Acquire) => thread::sleep(Duration::from_millis(20)),
                    Err(_) => break,
                }
            }
            let _ = ended.send(());
        });
    }
    let write = slot.write.clone();
    if let Some(screen) = &mut slot.screen {
        // The end of the last program must end the terminal.
        if let Ok(none) = File::open("/dev/null") {
            screen.other = none;
        }
    }
    thread::spawn(move || {
        let status = child.wait();
        gone.store(true, Ordering::Release);
        // A program in the background may keep the output open.
        let end = Instant::now() + Duration::from_secs(3);
        for _ in 0..count {
            let _ = wait.recv_timeout(end.saturating_duration_since(Instant::now()));
        }
        let code = status.map_or(255, |s| s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(127)));
        runtime.block_on(async {
            let _ = write.exit_status(code as u32).await;
            let _ = write.eof().await;
            let _ = write.close().await;
        });
    });
    Some(Input { to, waiting, pid })
}

impl Handler for Visitor {
    type Error = russh::Error;
    /// The service let only devices of the same account reach this point.
    async fn auth_none(&mut self, name: &str) -> Result<Auth, Self::Error> {
        self.user = users::find(name).filter(|u| u.name == name && allowed(&self.rules, self.ip, u));
        Ok(if self.user.is_some() { Auth::Accept } else { Auth::reject() })
    }
    async fn channel_open_session(&mut self, channel: Channel<Msg>, reply: ChannelOpenHandle, _: &mut Session) -> Result<(), Self::Error> {
        // The reading half is not used. The input comes to data below.
        let (_, write) = channel.split();
        self.slots.insert(write.id(), Slot { write: Arc::new(write), words: Vec::new(), screen: None, input: None });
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
    async fn env_request(&mut self, id: ChannelId, name: &str, value: &str, session: &mut Session) -> Result<(), Self::Error> {
        // Others, such as LD_PRELOAD, would reach the login program.
        let known = name == "LANG" || name == "COLORTERM" || name.starts_with("LC_") && name.bytes().all(|b| b.is_ascii_uppercase() || b == b'_');
        match self.slots.get_mut(&id) {
            Some(slot) if known && slot.words.len() < 32 && value.len() < 256 && !value.contains(['\0', '/']) => {
                slot.words.push((name.into(), value.into()));
                session.channel_success(id)
            }
            _ => session.channel_failure(id),
        }
    }
    async fn pty_request(&mut self, id: ChannelId, term: &str, columns: u32, rows: u32, _: u32, _: u32, _: &[(Pty, u32)], session: &mut Session) -> Result<(), Self::Error> {
        let good = term.len() < 64 && term.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.+".contains(&b));
        let term = if good && !term.is_empty() { term } else { "xterm" };
        if let (Some(user), Some(slot)) = (&self.user, self.slots.get_mut(&id)) {
            slot.screen = screen(user, term, window(columns, rows)).ok();
            if slot.screen.is_some() {
                return session.channel_success(id);
            }
        }
        session.channel_failure(id)
    }
    async fn window_change_request(&mut self, id: ChannelId, columns: u32, rows: u32, _: u32, _: u32, _: &mut Session) -> Result<(), Self::Error> {
        if let Some(screen) = self.slots.get(&id).and_then(|s| s.screen.as_ref()) {
            // SAFETY: an open terminal and a valid structure.
            unsafe { libc::ioctl(screen.main.as_raw_fd(), libc::TIOCSWINSZ as _, &window(columns, rows)) };
        }
        Ok(())
    }
    async fn shell_request(&mut self, id: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        self.start(id, Task::Shell, session)
    }
    async fn exec_request(&mut self, id: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        match std::str::from_utf8(data) {
            Ok(line) if !line.contains('\0') => self.start(id, Task::Run(line), session),
            _ => session.channel_failure(id),
        }
    }
    async fn subsystem_request(&mut self, id: ChannelId, name: &str, session: &mut Session) -> Result<(), Self::Error> {
        if name == "sftp" { self.start(id, Task::Files, session) } else { session.channel_failure(id) }
    }
    async fn data(&mut self, id: ChannelId, data: &[u8], _: &mut Session) -> Result<(), Self::Error> {
        let Some(input) = self.slots.get(&id).and_then(|s| s.input.as_ref()) else { return Ok(()) };
        input.waiting.fetch_add(data.len(), Ordering::AcqRel);
        let _ = input.to.send(Some(data.to_vec()));
        // Slows a sender down. It must not stop for good, or the output of the same program would too.
        for _ in 0..100 {
            if input.waiting.load(Ordering::Acquire) < FULL {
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
        if let Some(Slot { screen: Some(_), input: Some(input), .. }) = self.slots.remove(&id) {
            // SAFETY: the group of the program that this channel started.
            unsafe { libc::kill(-input.pid, libc::SIGHUP) };
        }
        Ok(())
    }
    async fn signal(&mut self, id: ChannelId, signal: Sig, _: &mut Session) -> Result<(), Self::Error> {
        let number = match signal {
            Sig::INT => libc::SIGINT,
            Sig::TERM => libc::SIGTERM,
            Sig::KILL => libc::SIGKILL,
            Sig::HUP => libc::SIGHUP,
            Sig::QUIT => libc::SIGQUIT,
            _ => return Ok(()),
        };
        if let Some(input) = self.slots.get(&id).and_then(|s| s.input.as_ref()) {
            // SAFETY: as above.
            unsafe { libc::kill(-input.pid, number) };
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn who_may_sign_in() {
        let user = |name: &str, uid| User { name: name.into(), uid, gid: uid, home: "/".into(), shell: "/bin/sh".into() };
        let (root, me, toor) = (user("root", 0), user("me", 1000), user("toor", 0));
        let ip = |v: &str| v.parse::<IpAddr>().unwrap();
        let (a, b) = (ip("10.203.0.2"), ip("10.203.0.3"));
        assert!(allowed(&Value::Null, a, &me) && !allowed(&Value::Null, a, &root) && !allowed(&Value::Null, a, &toor));
        for unknown in [json!(false), json!([]), json!({}), json!("*")] {
            assert!(!allowed(&unknown, a, &me), "{unknown}");
        }
        let rules = json!([{"users": ["*"], "ips": ["10.203.0.2", "fd73::2"]}, {"users": ["root"], "ips": ["10.203.0.3"]}]);
        assert!(allowed(&rules, a, &me) && allowed(&rules, ip("fd73:0::2"), &me) && !allowed(&rules, a, &root) && !allowed(&rules, a, &toor));
        assert!(allowed(&rules, b, &root) && !allowed(&rules, b, &me) && !allowed(&rules, ip("10.203.0.4"), &me));
    }
}
