//! The authorized helper stays in the UI process. Only a live TUN descriptor
//! crosses this private AF_UNIX socket, never a filesystem path or a shell command.
#[cfg(target_os = "linux")]
use super::invalid;
use std::{fs::File, io};

#[cfg(target_os = "linux")]
pub fn receive(socket: i32) -> io::Result<File> {
    use std::{
        mem::{self, size_of},
        os::fd::FromRawFd,
        ptr,
    };
    if socket < 3 {
        return Err(invalid());
    }
    // SAFETY: receive into aligned, stack-owned storage. Read one descriptor
    // only after checking cmsg bounds and ownership. File closes it on error.
    unsafe {
        let mut byte = [0u8; 1];
        let mut control = [0usize; 16];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: 1,
        };
        let mut msg: libc::msghdr = mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = mem::size_of_val(&control) as _;
        let n = libc::recvmsg(
            socket,
            &mut msg,
            libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC,
        );
        let cm = libc::CMSG_FIRSTHDR(&msg);
        if n != 1
            || byte[0] != b'+'
            || msg.msg_flags & libc::MSG_CTRUNC != 0
            || cm.is_null()
            || (*cm).cmsg_level != libc::SOL_SOCKET
            || (*cm).cmsg_type != libc::SCM_RIGHTS
            || (*cm).cmsg_len as usize != libc::CMSG_LEN(size_of::<i32>() as u32) as usize
            || !libc::CMSG_NXTHDR(&msg, cm).is_null()
        {
            return Err(invalid());
        }
        let fd = ptr::read_unaligned(libc::CMSG_DATA(cm).cast::<i32>());
        let file = File::from_raw_fd(fd);
        let status = libc::fcntl(fd, libc::F_GETFL);
        let mut ifr: libc::ifreq = mem::zeroed();
        if status < 0
            || status & libc::O_NONBLOCK == 0
            || libc::ioctl(fd, libc::TUNGETIFF as _, &mut ifr) != 0
            || ifr.ifr_ifru.ifru_flags as i32 & (libc::IFF_TUN | libc::IFF_NO_PI)
                != (libc::IFF_TUN | libc::IFF_NO_PI)
        {
            return Err(invalid());
        }
        Ok(file)
    }
}

#[cfg(not(target_os = "linux"))]
pub fn receive(_: i32) -> io::Result<File> {
    Err(io::ErrorKind::Unsupported.into())
}
