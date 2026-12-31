//! Linux TUN I/O for the desktop bridge. The shell only relays a descriptor
//! that the authorized helper opened. This process stays unprivileged.
#[path = "../linux/tun.rs"]
mod tun;
use std::{
    ffi::OsString,
    fs::File,
    io::{self, Read as _, Write as _},
    os::fd::AsRawFd,
};

const FLAG: &str = "--adapter-socket";

pub(super) use super::invalid;

fn split(mut args: Vec<OsString>) -> (Option<i32>, Vec<OsString>) {
    if args.len() >= 2 && args[0] == FLAG {
        let socket = args[1].to_str().and_then(|v| v.parse().ok());
        if let Some(socket) = socket.filter(|v| *v > 2) {
            args.drain(..2);
            return (Some(socket), args);
        }
    }
    (None, args)
}
pub fn arguments() -> Vec<OsString> {
    split(std::env::args_os().skip(1).collect()).1
}

pub enum Read {
    Packet(usize),
    Empty,
    Closed,
}
pub struct Adapter {
    socket: i32,
    file: Option<File>,
}
impl Adapter {
    pub fn from_arguments() -> Option<Self> {
        let socket = split(std::env::args_os().skip(1).collect()).0?;
        Some(Self { socket, file: None })
    }
    pub fn descriptor(&self) -> Option<i32> {
        self.file.as_ref().map(|f| f.as_raw_fd())
    }
    pub fn change(&mut self, open: bool) -> bool {
        self.file = if open {
            tun::receive(self.socket).ok()
        } else {
            None
        };
        self.file.is_some()
    }
    /// False once the interface has gone away. A full queue drops a datagram.
    pub fn write(&mut self, packet: &[u8]) -> bool {
        let Some(file) = self.file.as_mut() else {
            return true;
        };
        match file.write(packet) {
            Ok(_) => true,
            Err(e) if temporary(&e) => true,
            Err(_) => {
                self.file = None;
                false
            }
        }
    }
    pub fn read(&mut self, data: &mut [u8]) -> Read {
        let Some(file) = self.file.as_mut() else {
            return Read::Empty;
        };
        match file.read(data) {
            Ok(n) if n > 0 => Read::Packet(n),
            Err(e) if temporary(&e) => Read::Empty,
            _ => {
                self.file = None;
                Read::Closed
            }
        }
    }
}
fn temporary(e: &io::Error) -> bool {
    // The kernel rejects malformed or oversized injected packets with EINVAL.
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted | io::ErrorKind::InvalidInput
    )
}
pub fn wait(tun: i32, (wire, udp, udp6): (i32, i32, i32)) {
    // poll(2) ignores negative descriptors.
    let mut fds = [tun, wire, udp, udp6].map(|fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    });
    // SAFETY: an array of initialized entries with its exact length.
    unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, 5) };
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_an_inherited_socket_is_consumed() {
        let args = |v: &[&str]| v.iter().map(OsString::from).collect::<Vec<_>>();
        assert_eq!(split(args(&[FLAG, "7", "x"])), (Some(7), args(&["x"])));
        assert_eq!(split(args(&[FLAG, "2"])).0, None);
        assert_eq!(split(args(&[FLAG, "2"])).1.len(), 2);
    }
}
