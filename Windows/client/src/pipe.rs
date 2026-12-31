//! A local pipe between this program and its elevated adapter helper. Only
//! mesh datagrams, a few fixed operations and private subnets cross it. No paths.
use crate::sys::{bad, last, wide, Handle};
use std::{
    io,
    ptr::{null, null_mut},
    sync::{Arc, Condvar, Mutex},
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES},
    Storage::FileSystem::*,
    System::{Pipes::*, Threading::*, IO::*},
};

pub const MTU: usize = 1280;
/// Datagrams waiting for a slow reader are dropped beyond this many bytes.
const BACKLOG: usize = 256 * 1024;
const SETUP: u16 = 16384;
pub const SETUP_MAX: usize = 16000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Op {
    Open = 32768,
    Pause,
    ExitOn,
    ExitOff,
    Exit4,
    Exit6,
    Close,
    Ok,
    Conflict,
    Error,
}
const OPS: [Op; 10] =
    [Op::Open, Op::Pause, Op::ExitOn, Op::ExitOff, Op::Exit4, Op::Exit6, Op::Close, Op::Ok, Op::Conflict, Op::Error];

#[derive(Debug, PartialEq)]
pub enum Frame<'a> {
    Op(Op),
    Packet(&'a [u8]),
    /// Names and subnets for the adapter, see `adapter::Setup`.
    Setup(&'a [u8]),
}

fn event(manual: bool) -> io::Result<Handle> {
    // SAFETY: no pointers are passed.
    Handle::new(unsafe { CreateEventW(null(), manual as i32, 0, null()) })
}
fn wait(handles: &[HANDLE], ms: u32) -> io::Result<usize> {
    // SAFETY: every handle is open for the whole wait.
    match unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, ms) } {
        WAIT_TIMEOUT => Err(io::ErrorKind::TimedOut.into()),
        n if (n as usize) < handles.len() => Ok(n as usize),
        _ => Err(last()),
    }
}

pub struct Pipe {
    pipe: Handle,
    closed: Handle,
}
impl Pipe {
    pub fn listen(name: &str, user: &str) -> io::Result<Pipe> {
        // The helper of a stored approval runs as SYSTEM.
        Self::create(name, &format!("D:P(D;;GA;;;NU)(A;;GA;;;{user})(A;;GRGW;;;SY)"), FILE_FLAG_FIRST_PIPE_INSTANCE, 1)
    }
    /// For the command line: one of several, only for programs of this user.
    pub fn serve(name: &str, user: &str, first: bool) -> io::Result<Pipe> {
        let first = if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
        Self::create(name, &format!("D:P(D;;GA;;;NU)(A;;GA;;;{user})"), first, 8)
    }
    fn create(name: &str, access: &str, first: u32, most: u32) -> io::Result<Pipe> {
        let access = wide(access);
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: terminated strings; the descriptor is freed after its only use.
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(access.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) == 0 {
                return Err(last());
            }
            let rights = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            let pipe = Handle::new(CreateNamedPipeW(
                wide(format!(r"\\.\pipe\{name}")).as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | first,
                PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
                most,
                65536,
                65536,
                0,
                &rights,
            ));
            LocalFree(sd);
            Ok(Pipe { pipe: pipe?, closed: event(true)? })
        }
    }
    pub fn connect(name: &str) -> io::Result<Pipe> {
        // SAFETY: a terminated name. The server may only identify this process.
        let pipe = Handle::new(unsafe {
            CreateFileW(
                wide(format!(r"\\.\pipe\{name}")).as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                null_mut(),
            )
        })?;
        Ok(Pipe { pipe, closed: event(true)? })
    }
    fn run(&self, ms: u32, start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> i32) -> io::Result<usize> {
        let done = event(true)?;
        let mut state = OVERLAPPED { hEvent: done.0, ..Default::default() };
        // SAFETY: state and the caller's buffer outlive the operation, which
        // is finished or cancelled before this returns.
        unsafe {
            if start(self.pipe.0, &mut state) == 0 {
                match GetLastError() {
                    ERROR_IO_PENDING => (),
                    ERROR_PIPE_CONNECTED => return Ok(0),
                    e => return Err(io::Error::from_raw_os_error(e as i32)),
                }
            }
            let ready = wait(&[done.0, self.closed.0], ms);
            if !matches!(ready, Ok(0)) {
                CancelIoEx(self.pipe.0, &state);
            }
            let mut n = 0;
            let ok = GetOverlappedResult(self.pipe.0, &state, &mut n, 1);
            match ready {
                Ok(0) if ok != 0 => Ok(n as usize),
                Ok(0) => Err(last()),
                Ok(_) => Err(io::ErrorKind::BrokenPipe.into()),
                // It finished just before it was cancelled.
                Err(_) if ok != 0 => Ok(n as usize),
                Err(e) => Err(e),
            }
        }
    }
    pub fn accept(&self, ms: u32) -> io::Result<()> {
        // SAFETY: see run.
        self.run(ms, |h, o| unsafe { ConnectNamedPipe(h, o) }).map(|_| ())
    }
    pub fn read(&self, to: &mut [u8], ms: u32) -> io::Result<usize> {
        // SAFETY: see run.
        self.run(ms, |h, o| unsafe { ReadFile(h, to.as_mut_ptr(), to.len() as u32, null_mut(), o) })
    }
    pub fn write(&self, mut data: &[u8], ms: u32) -> io::Result<()> {
        while !data.is_empty() {
            // SAFETY: see run.
            let n = self.run(ms, |h, o| unsafe { WriteFile(h, data.as_ptr(), data.len() as u32, null_mut(), o) })?;
            data = data.get(n..).filter(|_| n > 0).ok_or_else(bad)?;
        }
        Ok(())
    }
    pub fn client(&self) -> Option<u32> {
        let mut id = 0;
        // SAFETY: the pipe is open and id is writable.
        (unsafe { GetNamedPipeClientProcessId(self.pipe.0, &mut id) } != 0).then_some(id)
    }
    pub fn server(&self) -> Option<u32> {
        let mut id = 0;
        // SAFETY: as above.
        (unsafe { GetNamedPipeServerProcessId(self.pipe.0, &mut id) } != 0).then_some(id)
    }
    pub fn client_session(&self) -> Option<u32> {
        let mut id = 0;
        // SAFETY: as above.
        (unsafe { GetNamedPipeClientSessionId(self.pipe.0, &mut id) } != 0).then_some(id)
    }
    /// Ends every current and later operation.
    fn close(&self) {
        // SAFETY: the event is open.
        unsafe { SetEvent(self.closed.0) };
    }
}

#[derive(Default)]
struct Queue {
    data: Vec<u8>,
    closed: bool,
}
struct Shared {
    pipe: Pipe,
    queue: Mutex<Queue>,
    filled: Condvar,
}
/// The sending side. Writes never block the caller.
#[derive(Clone)]
pub struct Sender(Arc<Shared>);
/// The receiving side.
pub struct Receiver {
    shared: Arc<Shared>,
    data: Vec<u8>,
    at: usize,
    end: usize,
}
pub fn channel(pipe: Pipe) -> (Sender, Receiver) {
    let shared = Arc::new(Shared { pipe, queue: Mutex::default(), filled: Condvar::new() });
    let pump = shared.clone();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        loop {
            out.clear();
            {
                let guard = crate::sys::lock(&pump.queue);
                let mut q = pump.filled.wait_while(guard, |q| q.data.is_empty() && !q.closed).unwrap_or_else(|e| e.into_inner());
                if q.closed {
                    break;
                }
                // Whatever has gathered goes out in one write.
                std::mem::swap(&mut out, &mut q.data);
            }
            if pump.pipe.write(&out, 5000).is_err() {
                break;
            }
        }
        Sender(pump).close();
    });
    (Sender(shared.clone()), Receiver { shared, data: vec![0; 65536], at: 0, end: 0 })
}
impl Sender {
    fn push(&self, head: u16, body: &[u8]) -> bool {
        let mut q = crate::sys::lock(&self.0.queue);
        if q.closed {
            return false;
        }
        // Control traffic always fits.
        if body.is_empty() || head >= SETUP || q.data.len() < BACKLOG {
            q.data.extend(head.to_be_bytes());
            q.data.extend(body);
            self.0.filled.notify_one();
        }
        true
    }
    /// False once the channel has closed.
    pub fn send(&self, op: Op) -> bool {
        self.push(op as u16, &[])
    }
    pub fn setup(&self, body: &[u8]) -> bool {
        body.len() <= SETUP_MAX && self.push(SETUP + body.len() as u16, body)
    }
    pub fn packet(&self, p: &[u8]) -> bool {
        !(28..=MTU).contains(&p.len()) || self.push(p.len() as u16, p)
    }
    pub fn close(&self) {
        crate::sys::lock(&self.0.queue).closed = true;
        self.0.filled.notify_all();
        self.0.pipe.close();
    }
}
impl Receiver {
    fn fill(&mut self, need: usize, time: Option<Duration>) -> io::Result<()> {
        while self.end - self.at < need {
            if self.at > 0 {
                self.data.copy_within(self.at..self.end, 0);
                self.end -= self.at;
                self.at = 0;
            }
            let ms = time.map_or(INFINITE, |t| t.as_millis() as u32);
            let n = self.shared.pipe.read(&mut self.data[self.end..], ms)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.end += n;
        }
        Ok(())
    }
    pub fn next(&mut self, time: Option<Duration>) -> io::Result<Frame<'_>> {
        self.fill(2, time)?;
        let head = u16::from_be_bytes([self.data[self.at], self.data[self.at + 1]]);
        let size = head as usize;
        if let Some(op) = OPS.iter().find(|v| **v as u16 == head) {
            self.at += 2;
            return Ok(Frame::Op(*op));
        }
        if (SETUP as usize..=SETUP as usize + SETUP_MAX).contains(&size) {
            let size = size - SETUP as usize;
            self.fill(2 + size, time)?;
            let from = self.at + 2;
            self.at = from + size;
            return Ok(Frame::Setup(&self.data[from..self.at]));
        }
        if !(28..=MTU).contains(&size) {
            return Err(bad());
        }
        self.fill(2 + size, time)?;
        let from = self.at + 2;
        self.at = from + size;
        Ok(Frame::Packet(&self.data[from..self.at]))
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    pub fn pair() -> (Pipe, Pipe) {
        let name = format!("hahascale-test-{}", crate::sys::nonce().unwrap());
        let server = Pipe::listen(&name, &crate::process::user_sid(None).unwrap()).unwrap();
        let client = Pipe::connect(&name).unwrap();
        server.accept(1000).unwrap();
        let me = Some(std::process::id());
        assert!(server.client() == me && client.server() == me && server.client_session().is_some());
        assert!(Pipe::connect(&name).is_err() && Pipe::listen(&name, "S-1-1-0").is_err());
        (server, client)
    }
    #[test]
    fn frames_cross_in_order_and_closing_ends_a_read() {
        let (a, b) = pair();
        let ((sa, mut ra), (sb, mut rb)) = (channel(a), channel(b));
        assert!(sa.send(Op::Open));
        for i in 0..100 {
            assert!(sa.packet(&[i; 1280]) && sb.packet(&[i; 28]));
        }
        assert!(sa.packet(&[1; 20]) && sa.send(Op::Close));
        assert_eq!(rb.next(None).unwrap(), Frame::Op(Op::Open));
        for i in 0..100 {
            assert_eq!(rb.next(None).unwrap(), Frame::Packet(&[i; 1280]));
            assert_eq!(ra.next(None).unwrap(), Frame::Packet(&[i; 28]));
        }
        assert_eq!(rb.next(None).unwrap(), Frame::Op(Op::Close));
        let quiet = rb.next(Some(Duration::from_millis(30))).unwrap_err();
        assert_eq!(quiet.kind(), io::ErrorKind::TimedOut);
        let wait = std::thread::spawn(move || rb.next(None).is_err());
        std::thread::sleep(Duration::from_millis(50));
        sb.close();
        assert!(wait.join().unwrap() && !sb.send(Op::Ok));
        drop((sa, ra));
    }
    #[test]
    fn a_vanished_peer_is_noticed_and_odd_sizes_are_refused() {
        let (a, b) = pair();
        let (_s, mut r) = channel(a);
        b.write(&[0, 5, 1, 2], 1000).unwrap();
        assert!(r.next(None).is_err());
        let (a, b) = pair();
        let (_s, mut r) = channel(a);
        drop(b);
        assert!(r.next(None).is_err());
    }
}
