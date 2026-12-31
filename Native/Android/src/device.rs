//! What the engine waits for: the VPN descriptor, both UDP sockets and a wake
//! signal from the threads that move TLS bytes.
use std::io;

#[cfg(unix)]
mod system {
    use super::*;
    use std::{
        fs::File,
        io::{Read, Write},
        os::fd::{AsRawFd, FromRawFd},
    };
    pub struct Tun(File);
    impl Tun {
        /// Keeps a second descriptor. The service still closes its own.
        pub fn adopt(fd: i32) -> io::Result<Self> {
            // SAFETY: the kernel checks fd. The copy belongs only to File.
            unsafe {
                let copy = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3);
                if copy < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(Self(File::from_raw_fd(copy)))
            }
        }
        pub fn fd(&self) -> i32 {
            self.0.as_raw_fd()
        }
        pub fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
            match self.0.read(data) {
                Ok(0) => Err(io::ErrorKind::UnexpectedEof.into()),
                Err(e) if temporary(&e) => Ok(0),
                result => result,
            }
        }
        /// A full queue drops one datagram, as any interface would.
        pub fn write(&mut self, packet: &[u8]) -> io::Result<()> {
            match self.0.write(packet) {
                Err(e) if !temporary(&e) => Err(e),
                _ => Ok(()),
            }
        }
    }
    fn temporary(e: &io::Error) -> bool {
        // The kernel rejects a malformed injected packet with EINVAL.
        matches!(
            e.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted | io::ErrorKind::InvalidInput
        )
    }

    pub struct Wake {
        read: File,
        write: File,
    }
    impl Wake {
        pub fn new() -> io::Result<Self> {
            let mut fds = [0; 2];
            // SAFETY: the kernel fills two descriptors that only Wake owns.
            unsafe {
                if libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(Self {
                    read: File::from_raw_fd(fds[0]),
                    write: File::from_raw_fd(fds[1]),
                })
            }
        }
        pub fn signal(&self) {
            let _ = (&self.write).write(&[1]);
        }
        /// Only the engine thread replaces or closes the watched descriptors.
        pub fn wait(&self, watched: [i32; 3], ms: u64) {
            let mut fds = [self.read.as_raw_fd(), watched[0], watched[1], watched[2]].map(|fd| {
                libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                }
            });
            // SAFETY: an initialized array with its exact length. Negative
            // descriptors are ignored.
            unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, ms as i32) };
            if fds[0].revents != 0 {
                let _ = (&self.read).read(&mut [0; 64]);
            }
        }
    }
    /// A best-effort hint on our own UDP socket. Larger defaults are kept.
    pub fn buffer_burst(fd: i32) {
        const TARGET: libc::c_int = 512 * 1024;
        let mut current: libc::c_int = 0;
        let mut len = std::mem::size_of_val(&current) as libc::socklen_t;
        // SAFETY: the caller keeps fd open. Both options use a c_int buffer.
        unsafe {
            if fd >= 0
                && libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    std::ptr::addr_of_mut!(current).cast(),
                    &mut len,
                ) == 0
                && current < TARGET
            {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&TARGET as *const libc::c_int).cast(),
                    std::mem::size_of_val(&TARGET) as libc::socklen_t,
                );
            }
        }
    }
}

/// The JNI tests run on Windows, where packets stay in memory.
#[cfg(not(unix))]
mod system {
    use super::*;
    use std::{
        collections::VecDeque,
        sync::{Condvar, Mutex},
        time::Duration,
    };
    #[derive(Default)]
    pub struct Tun {
        pub outgoing: VecDeque<Vec<u8>>,
        pub incoming: VecDeque<Vec<u8>>,
    }
    impl Tun {
        pub fn adopt(_: i32) -> io::Result<Self> {
            Ok(Self::default())
        }
        pub fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
            Ok(self.outgoing.pop_front().map_or(0, |p| {
                data[..p.len()].copy_from_slice(&p);
                p.len()
            }))
        }
        pub fn write(&mut self, packet: &[u8]) -> io::Result<()> {
            self.incoming.push_back(packet.to_vec());
            Ok(())
        }
    }
    #[derive(Default)]
    pub struct Wake(Mutex<bool>, Condvar);
    impl Wake {
        pub fn new() -> io::Result<Self> {
            Ok(Self::default())
        }
        pub fn signal(&self) {
            *self.0.lock().unwrap() = true;
            self.1.notify_one();
        }
        pub fn wait(&self, _: [i32; 3], ms: u64) {
            let mut set = self.0.lock().unwrap();
            if !*set {
                set = self
                    .1
                    .wait_timeout(set, Duration::from_millis(ms.min(3)))
                    .unwrap()
                    .0;
            }
            *set = false;
        }
    }
}
pub use system::*;
