//! While an exit is active, resolve names through it. systemd-resolved gets
//! per-link servers. Elsewhere a temporary file covers /etc/resolv.conf, so the
//! original is never rewritten and a reboot always restores it.
use std::{
    ffi::CString,
    fs, io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const CONFIG: &str = "/etc/resolv.conf";
const OURS: &str = "/run/hahascale-resolv.conf";

pub enum Active {
    Resolved(PathBuf, String),
    Covered(PathBuf),
}

fn servers(v6: bool) -> [&'static str; 2] {
    if v6 {
        ["2606:4700:4700::1111", "2620:fe::fe"]
    } else {
        ["1.1.1.1", "9.9.9.9"]
    }
}
fn run(tool: &Path, args: &[&str]) -> bool {
    Command::new(tool)
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}
fn resolvectl() -> Option<PathBuf> {
    ["/usr/bin", "/bin", "/run/current-system/sw/bin"]
        .iter()
        .map(|dir| Path::new(dir).join("resolvectl"))
        .find(|p| p.is_file())
}
/// Lookups reach resolved only if its stub is the configured server.
fn uses_resolved(config: &str) -> bool {
    let servers: Vec<_> = config
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix("nameserver"))
        .map(str::trim)
        .collect();
    matches!(servers.as_slice(), ["127.0.0.53" | "127.0.0.54"])
}
fn path(p: &Path) -> io::Result<CString> {
    use std::os::unix::ffi::OsStrExt;
    CString::new(p.as_os_str().as_bytes()).map_err(|_| io::ErrorKind::InvalidInput.into())
}
fn uncover(target: &Path) -> io::Result<()> {
    // SAFETY: a NUL-terminated path.
    if unsafe { libc::umount2(path(target)?.as_ptr(), libc::MNT_DETACH) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let _ = fs::remove_file(OURS);
    Ok(())
}
/// A killed helper may leave its temporary file mounted.
pub fn recover() {
    let Ok(mounts) = fs::read_to_string("/proc/self/mountinfo") else {
        return;
    };
    for line in mounts.lines() {
        let fields: Vec<_> = line.split(' ').collect();
        if fields.len() > 4 && fields[3].ends_with("/hahascale-resolv.conf") {
            let _ = uncover(Path::new(fields[4]));
        }
    }
}

pub fn enable(link: &str, v6: bool) -> io::Result<Active> {
    let current = fs::read_to_string(CONFIG).unwrap_or_default();
    if uses_resolved(&current) {
        if let Some(tool) = resolvectl() {
            let [a, b] = servers(v6);
            if run(&tool, &["dns", link, a, b]) && run(&tool, &["domain", link, "~."]) {
                // Not available before systemd 240.
                run(&tool, &["default-route", link, "true"]);
                run(&tool, &["flush-caches"]);
                return Ok(Active::Resolved(tool, link.to_owned()));
            }
            run(&tool, &["revert", link]);
        }
    }
    let target = fs::canonicalize(CONFIG)?;
    let mut text = String::from("# Temporary, while a hahascale exit node is active.\n");
    for server in servers(v6) {
        text += &format!("nameserver {server}\n");
    }
    let _ = fs::remove_file(OURS);
    fs::write(OURS, text)?;
    fs::set_permissions(OURS, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
    let (from, to) = (path(Path::new(OURS))?, path(&target)?);
    // SAFETY: NUL-terminated paths. A bind mount takes no filesystem or data.
    let failed = unsafe {
        libc::mount(
            from.as_ptr(),
            to.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        )
    } != 0;
    if failed {
        let e = io::Error::last_os_error();
        let _ = fs::remove_file(OURS);
        return Err(e);
    }
    Ok(Active::Covered(target))
}
pub fn disable(active: Active) {
    match active {
        Active::Resolved(tool, link) => {
            run(&tool, &["revert", &link]);
            run(&tool, &["flush-caches"]);
        }
        Active::Covered(target) => {
            let _ = uncover(&target);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_stub_configuration_uses_resolved() {
        assert!(uses_resolved("# x\nnameserver 127.0.0.53\noptions edns0\n"));
        for text in [
            "",
            "nameserver 192.168.1.1\n",
            "nameserver 127.0.0.53\nnameserver 8.8.8.8\n",
            "#nameserver 127.0.0.53\n",
        ] {
            assert!(!uses_resolved(text), "{text}");
        }
    }
}
