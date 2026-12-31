//! Receives files that other devices of the same account send over the private network.
use crate::{
    api::lock,
    text::{self, hex},
};
use std::{
    collections::HashSet,
    fs,
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream},
    os::unix::{ffi::OsStrExt, fs::{DirBuilderExt, OpenOptionsExt}},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};

pub const PORT: u16 = 39992;
const HEADER: usize = 8192;
/// Stays free on the disk.
const RESERVE: u64 = 512 << 20;
/// Also the longest pause within a transfer.
const LIMIT: Duration = Duration::from_secs(60);
const MOST: usize = 16;
/// Names of unfinished files. A sender cannot use this start.
const PART: &str = ".part-";

/// The addresses of the other devices of this account.
pub type Friends = Arc<Mutex<HashSet<IpAddr>>>;

/// Listens until it is dropped.
pub struct Inbox(Arc<AtomicBool>);
impl Inbox {
    pub fn open(ip: &str, folder: PathBuf, friends: Friends) -> Option<Self> {
        let ip: IpAddr = ip.parse().ok()?;
        let server = TcpListener::bind((ip, PORT)).ok()?;
        server.set_nonblocking(true).ok()?;
        // Left over from a transfer that a restart ended.
        for name in names(&folder, true) {
            let _ = fs::remove_file(folder.join(name));
        }
        let stop = Arc::new(AtomicBool::new(false));
        let (stopped, busy) = (stop.clone(), Arc::new(AtomicUsize::new(0)));
        thread::spawn(move || {
            while !stopped.load(Ordering::Acquire) {
                let Ok((link, from)) = server.accept() else {
                    thread::sleep(Duration::from_millis(200));
                    continue;
                };
                if !lock(&friends).contains(&from.ip()) || busy.fetch_add(1, Ordering::AcqRel) >= MOST {
                    // Only the second condition has counted.
                    if lock(&friends).contains(&from.ip()) {
                        busy.fetch_sub(1, Ordering::AcqRel);
                    }
                    continue;
                }
                let (busy, folder) = (busy.clone(), folder.clone());
                thread::spawn(move || {
                    let _ = serve(link, &folder);
                    busy.fetch_sub(1, Ordering::AcqRel);
                });
            }
        });
        Some(Self(stop))
    }
}
impl Drop for Inbox {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

fn serve(mut link: TcpStream, folder: &Path) -> io::Result<()> {
    link.set_nonblocking(false)?;
    link.set_read_timeout(Some(LIMIT))?;
    link.set_write_timeout(Some(LIMIT))?;
    let answer = match receive(&mut link, folder) {
        Ok(()) => "200 OK",
        Err(status) => status,
    };
    link.write_all(format!("HTTP/1.1 {answer}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes())
}
fn receive(link: &mut TcpStream, folder: &Path) -> Result<(), &'static str> {
    const BAD: &str = "400 Bad Request";
    let head = header(link).ok_or(BAD)?;
    let mut lines = head.split("\r\n");
    let name = lines.next()
        .and_then(|l| l.strip_prefix("PUT /v0/put/")?.strip_suffix(" HTTP/1.1"))
        .and_then(decode)
        .filter(|n| good(n))
        .ok_or(BAD)?;
    let size: u64 = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse().ok())
        .ok_or("411 Length Required")?;
    const FAILED: &str = "500 Internal Server Error";
    fs::DirBuilder::new().recursive(true).mode(0o700).create(folder).map_err(|_| FAILED)?;
    if free(folder).is_none_or(|n| n < size.saturating_add(RESERVE)) {
        return Err("507 Insufficient Storage");
    }
    let temp = folder.join(format!("{PART}{}", hex(&text::random::<8>().ok_or(FAILED)?)));
    let mut store = || -> io::Result<()> {
        let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temp)?;
        if io::copy(&mut link.take(size), &mut file)? != size {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        file.sync_all()?;
        place(&temp, folder, &name)
    };
    store().map_err(|_| {
        let _ = fs::remove_file(&temp);
        FAILED
    })
}
/// Never replaces a file that waits already.
fn place(temp: &Path, folder: &Path, name: &str) -> io::Result<()> {
    for number in 0..1000 {
        match fs::hard_link(temp, folder.join(numbered(name, number))) {
            Ok(()) => return fs::remove_file(temp),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::ErrorKind::AlreadyExists.into())
}
/// "a.txt", then "a (1).txt".
pub fn numbered(name: &str, number: u32) -> String {
    if number == 0 {
        return name.into();
    }
    let (stem, end) = name.rfind('.').filter(|at| *at > 0).map_or((name, ""), |at| name.split_at(at));
    format!("{stem} ({number}){end}")
}
/// One byte at a time, so that nothing of the file is taken.
fn header(link: &mut TcpStream) -> Option<String> {
    let (mut head, mut byte) = (Vec::new(), [0]);
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > HEADER || link.read(&mut byte).ok()? == 0 {
            return None;
        }
        head.push(byte[0]);
    }
    String::from_utf8(head).ok()
}
fn good(name: &str) -> bool {
    // Room for a number.
    (1..=240).contains(&name.len()) && !name.starts_with(PART) && !matches!(name, "." | "..") && !name.chars().any(|c| c == '/' || c.is_control())
}
fn encode(name: &str) -> String {
    name.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.".contains(&b) { char::from(b).to_string() } else { format!("%{b:02X}") }).collect()
}
fn decode(value: &str) -> Option<String> {
    let mut bytes = value.bytes();
    let mut all = Vec::new();
    while let Some(b) = bytes.next() {
        all.push(if b != b'%' { b } else {
            let mut digit = || char::from(bytes.next()?).to_digit(16);
            (digit()? * 16 + digit()?) as u8
        });
    }
    String::from_utf8(all).ok()
}
fn free(folder: &Path) -> Option<u64> {
    let path = std::ffi::CString::new(folder.as_os_str().as_bytes()).ok()?;
    // SAFETY: the path ends in a zero byte, and the kernel fills the local structure.
    unsafe {
        let mut found: libc::statvfs = std::mem::zeroed();
        (libc::statvfs(path.as_ptr(), &mut found) == 0).then(|| found.f_bavail as u64 * found.f_frsize as u64)
    }
}
fn names(folder: &Path, unfinished: bool) -> Vec<String> {
    let found = fs::read_dir(folder).into_iter().flatten().filter_map(|e| e.ok()?.file_name().into_string().ok());
    let mut found: Vec<_> = found.filter(|n| n.starts_with(PART) == unfinished).collect();
    found.sort();
    found
}
/// The files that wait for "hahascale file get".
pub fn waiting(folder: &Path) -> Vec<String> {
    names(folder, false)
}
/// The path of a waiting file, never one outside the folder.
pub fn find(folder: &Path, name: &str) -> Option<PathBuf> {
    good(name).then(|| folder.join(name)).filter(|p| p.symlink_metadata().is_ok_and(|m| m.is_file()))
}

/// Why a file did not arrive.
pub enum Refused {
    /// Nobody listens there.
    Closed,
    Full,
    Failed(String),
}
pub fn send(ip: IpAddr, name: &str, file: &mut (impl Read + ?Sized), size: u64, progress: &mut dyn FnMut(u64)) -> Result<(), Refused> {
    let failed = |e: io::Error| Refused::Failed(e.to_string());
    let mut link = TcpStream::connect_timeout(&SocketAddr::new(ip, PORT), Duration::from_secs(10)).map_err(|_| Refused::Closed)?;
    link.set_read_timeout(Some(LIMIT)).map_err(failed)?;
    link.set_write_timeout(Some(LIMIT)).map_err(failed)?;
    link.write_all(format!("PUT /v0/put/{} HTTP/1.1\r\nHost: {ip}\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n", encode(name)).as_bytes()).map_err(failed)?;
    let (mut data, mut sent) = ([0; 65536], 0);
    let mut broken = None;
    while sent < size {
        let most = (size - sent).min(data.len() as u64) as usize;
        let n = file.read(&mut data[..most]).map_err(failed)?;
        if n == 0 {
            return Err(Refused::Failed("the file became shorter".into()));
        }
        if let Err(e) = link.write_all(&data[..n]) {
            broken = Some(e); // The answer says why.
            break;
        }
        sent += n as u64;
        progress(sent);
    }
    let answer = header(&mut link).unwrap_or_default();
    match answer.split(' ').nth(1) {
        Some("200") => Ok(()),
        Some("507") => Err(Refused::Full),
        Some(code) => Err(Refused::Failed(code.into())),
        None if sent == 0 && size > 0 => Err(Refused::Closed),
        None => Err(Refused::Failed(broken.map_or("no answer".into(), |e| e.to_string()))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn file_names() {
        for name in ["a.txt", "报告 1.pdf", "100%.zip", ".profile"] {
            assert_eq!(decode(&encode(name)).as_deref(), Some(name));
            assert!(good(name));
        }
        for name in ["", ".", "..", "../a", "a/b", "a\nb", ".part-1"] {
            assert!(!good(name), "{name}");
        }
        assert!(decode("%4").is_none() && decode("%ff").is_none() && decode("%zz").is_none());
        assert_eq!([numbered("a.tar.gz", 2), numbered(".rc", 1), numbered("a", 0)], ["a.tar (2).gz", ".rc (1)", "a"]);
    }
    #[test]
    fn transfer() {
        let folder = std::env::temp_dir().join(format!("haha-inbox-{}", hex(&text::random::<8>().unwrap())));
        let me: IpAddr = "127.0.0.1".parse().unwrap();
        let friends = Friends::default();
        let inbox = Inbox::open("127.0.0.1", folder.clone(), friends.clone()).unwrap();
        let put = |name: &str, data: &[u8]| send(me, name, &mut &data[..], data.len() as u64, &mut |_| ());
        assert!(put("a", b"x").is_err());
        lock(&friends).insert(me);
        let big = vec![7; 3 << 20];
        assert!(put("文 件.bin", &big).is_ok() && put("文 件.bin", b"").is_ok() && put("..", b"x").is_err());
        assert_eq!(waiting(&folder), ["文 件 (1).bin", "文 件.bin"]);
        assert!(fs::read(find(&folder, "文 件.bin").unwrap()).unwrap() == big && find(&folder, "../x").is_none());
        drop(inbox);
        fs::remove_dir_all(folder).unwrap();
    }
}
