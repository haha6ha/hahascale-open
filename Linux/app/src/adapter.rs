//! The adapter helper. Closing its socket removes the interface, routes and DNS.
use crate::{api::HOST, system, text::L};
use std::{
    io::{Read, Write},
    net::ToSocketAddrs,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    os::unix::net::UnixStream,
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};

/// busy, route, tun or system.
#[derive(Debug)]
pub struct AdapterError(String);
fn system_error<E>(_: E) -> AdapterError {
    AdapterError("system".into())
}
impl AdapterError {
    pub fn message(&self) -> &'static str {
        match self.0.as_str() {
            "busy" => L(
                "另一个 hahascale 正在使用虚拟网卡，请先关闭它。",
                "Another hahascale is using the adapter. Close it first.",
            ),
            "route" => L(
                "现有网络路由与 10.203.0.0/16 冲突。未更改现有路由。",
                "An existing route overlaps 10.203.0.0/16. Existing routes were left unchanged.",
            ),
            "tun" => L(
                "系统未提供 /dev/net/tun，请启用内核的 TUN 模块。",
                "/dev/net/tun is unavailable. Enable the TUN module of the kernel.",
            ),
            _ => L(
                "无法启用网卡。请检查系统网络服务和管理员权限。",
                "Could not enable the adapter. Check the system network service and administrator access.",
            ),
        }
    }
}

pub struct Adapter {
    socket: Option<UnixStream>,
    tun: OwnedFd,
    child: Child,
}

/// Addresses that must keep using the local network while an exit is active.
fn controller() -> Result<String, AdapterError> {
    #[cfg(feature = "fixture")]
    if let Ok(fixed) = std::env::var("HAHA_CONTROLLER") {
        return Ok(fixed);
    }
    let mut found: Vec<_> = (HOST, 443)
        .to_socket_addrs()
        .map_err(system_error)?
        .map(|a| a.ip().to_string())
        .collect();
    found.sort();
    found.dedup();
    found.truncate(16);
    Ok(found.join(","))
}

fn line(mut socket: &UnixStream) -> std::io::Result<String> {
    let mut value = String::new();
    let mut byte = [0];
    while value.len() < 32 && socket.read(&mut byte)? == 1 && byte[0] != b'\n' {
        value.push(byte[0] as char);
    }
    Ok(value)
}

/// The system still has an adapter of hahascale.
pub fn present() -> bool {
    let names = std::fs::read_dir("/sys/class/net").into_iter().flatten().flatten();
    names.map(|n| n.file_name()).any(|n| n.to_string_lossy().starts_with("hlink"))
}

impl Adapter {
    pub fn open(helper: &Path, ip: &str) -> Result<Self, AdapterError> {
        let (socket, theirs) = UnixStream::pair().map_err(system_error)?;
        let mut child = Command::new(helper)
            .arg(ip)
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(system_error)?;
        let answer = match system::receive_descriptor(&socket) {
            Ok(Some((b'+', Some(tun)))) => Ok(tun),
            Ok(Some((b'-', _))) => Err(AdapterError(line(&socket).unwrap_or_default())),
            _ => Err(AdapterError("system".into())),
        };
        match answer {
            Ok(tun) => Ok(Self {
                socket: Some(socket),
                tun,
                child,
            }),
            Err(e) => {
                drop(socket);
                system::end(&mut child, Duration::from_secs(10));
                Err(e)
            }
        }
    }
    pub fn tun(&self) -> BorrowedFd<'_> {
        self.tun.as_fd()
    }
    /// Send all public traffic to the adapter. None restores the system's own routes.
    pub fn set_exit(&self, family: Option<u8>) -> Result<(), AdapterError> {
        let command = match family {
            Some(family) => format!("EXIT\t{family}\t{}\n", controller()?),
            None => "NONE\n".into(),
        };
        let mut socket = self.socket.as_ref().ok_or(()).map_err(system_error)?;
        let limit = Some(Duration::from_secs(20));
        socket.set_read_timeout(limit).map_err(system_error)?;
        socket.set_write_timeout(limit).map_err(system_error)?;
        socket.write_all(command.as_bytes()).map_err(system_error)?;
        let answer = line(socket).map_err(system_error)?;
        if answer == "OK" {
            Ok(())
        } else {
            Err(AdapterError(answer.trim_start_matches('-').into()))
        }
    }
}
impl Drop for Adapter {
    fn drop(&mut self) {
        // The helper restores routes and DNS before it ends.
        self.socket = None;
        system::end(&mut self.child, Duration::from_secs(10));
    }
}
