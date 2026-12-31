//! Child processes and descriptors over private sockets.
use crate::text;
use std::{
    io,
    mem::{size_of, zeroed},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{net::UnixStream, process::CommandExt},
    },
    path::Path,
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};

/// The bridge never needs root.
pub fn unprivileged(program: &Path, socket: &UnixStream) -> Command {
    let mut command = Command::new(program);
    let fd = socket.as_raw_fd();
    command.arg("--adapter-socket").arg(fd.to_string());
    let root = text::uid() == 0;
    // SAFETY: only async-signal-safe system calls run between fork and exec.
    unsafe {
        command.pre_exec(move || {
            let kept = libc::fcntl(fd, libc::F_SETFD, 0) == 0;
            let dropped = !root
                || libc::setgroups(0, std::ptr::null()) == 0
                    && libc::setgid(65534) == 0
                    && libc::setuid(65534) == 0;
            if kept && dropped {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        });
    }
    command
}

/// Wait for a child that was told to stop, then end it.
pub fn end(child: &mut Child, limit: Duration) {
    let end = Instant::now() + limit;
    while let Ok(None) = child.try_wait() {
        if Instant::now() >= end {
            let _ = child.kill();
            let _ = child.wait();
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

const SPACE: usize = 64;
#[repr(align(8))]
struct Control([u8; SPACE]);

pub fn send_descriptor(link: &UnixStream, fd: i32) -> io::Result<()> {
    let mut byte = *b"+";
    let mut control = Control([0; SPACE]);
    let mut part = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // SAFETY: the header describes live local buffers, and SPACE holds one descriptor.
    let sent = unsafe {
        let mut header: libc::msghdr = zeroed();
        header.msg_iov = &mut part;
        header.msg_iovlen = 1;
        header.msg_control = control.0.as_mut_ptr().cast();
        header.msg_controllen = libc::CMSG_SPACE(size_of::<i32>() as u32) as _;
        let item = libc::CMSG_FIRSTHDR(&header);
        (*item).cmsg_level = libc::SOL_SOCKET;
        (*item).cmsg_type = libc::SCM_RIGHTS;
        (*item).cmsg_len = libc::CMSG_LEN(size_of::<i32>() as u32) as _;
        libc::CMSG_DATA(item).cast::<i32>().write_unaligned(fd);
        libc::sendmsg(link.as_raw_fd(), &header, libc::MSG_NOSIGNAL)
    };
    if sent == 1 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// One byte and the descriptor that came with it. None once the other end is closed.
pub fn receive_descriptor(link: &UnixStream) -> io::Result<Option<(u8, Option<OwnedFd>)>> {
    let mut byte = [0u8];
    let mut control = Control([0; SPACE]);
    let mut part = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // SAFETY: as above. Every received descriptor is owned exactly once.
    unsafe {
        let mut header: libc::msghdr = zeroed();
        header.msg_iov = &mut part;
        header.msg_iovlen = 1;
        header.msg_control = control.0.as_mut_ptr().cast();
        header.msg_controllen = libc::CMSG_SPACE(size_of::<i32>() as u32) as _;
        let n = loop {
            let n = libc::recvmsg(link.as_raw_fd(), &mut header, libc::MSG_CMSG_CLOEXEC);
            if n >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                break n;
            }
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let item = libc::CMSG_FIRSTHDR(&header);
        let found = (!item.is_null()
            && (*item).cmsg_level == libc::SOL_SOCKET
            && (*item).cmsg_type == libc::SCM_RIGHTS
            && (*item).cmsg_len as usize == libc::CMSG_LEN(size_of::<i32>() as u32) as usize)
            .then(|| OwnedFd::from_raw_fd(libc::CMSG_DATA(item).cast::<i32>().read_unaligned()));
        Ok((n == 1).then_some((byte[0], found)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    #[test]
    fn descriptors_arrive_as_copies() {
        let (a, b) = UnixStream::pair().unwrap();
        let (mut x, y) = UnixStream::pair().unwrap();
        send_descriptor(&a, y.as_raw_fd()).unwrap();
        drop(y);
        let (byte, fd) = receive_descriptor(&b).unwrap().unwrap();
        assert_eq!(byte, b'+');
        x.write_all(b"hi").unwrap();
        let mut data = [0; 2];
        UnixStream::from(fd.unwrap()).read_exact(&mut data).unwrap();
        assert_eq!(&data, b"hi");
        (&a).write_all(b"-").unwrap();
        assert!(matches!(receive_descriptor(&b), Ok(Some((b'-', None)))));
        drop(a);
        assert!(matches!(receive_descriptor(&b), Ok(None)));
    }
}
