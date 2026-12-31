//! Users of this system, and programs that run as one of them.
use std::{
    fs, io,
    os::unix::process::CommandExt,
    process::{Command, Stdio},
};

#[derive(Debug, Clone, PartialEq)]
pub struct User {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
}
fn line(row: &str) -> Option<User> {
    let f: Vec<_> = row.trim_end().split(':').collect();
    let [name, _, uid, gid, _, home, shell] = f[..] else { return None };
    Some(User {
        name: name.into(),
        uid: uid.parse().ok()?,
        gid: gid.parse().ok()?,
        home: if home.is_empty() { "/" } else { home }.into(),
        shell: if shell.is_empty() { "/bin/sh" } else { shell }.into(),
    })
}
fn output(program: &str, args: &[&str]) -> Option<String> {
    let o = Command::new(program).args(args).stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
    o.status.success().then(|| String::from_utf8(o.stdout).ok()).flatten()
}
/// By name or number.
pub fn find(key: &str) -> Option<User> {
    if key.is_empty() || key.starts_with('-') || key.contains([':', '\n', '\0']) {
        return None;
    }
    let number = key.parse::<u32>().ok();
    let same = |u: &User| u.name == key || Some(u.uid) == number;
    let local = fs::read_to_string("/etc/passwd").unwrap_or_default();
    // getent also knows the users of a directory server.
    local.lines().filter_map(line).find(same)
        .or_else(|| output("getent", &["passwd", key])?.lines().filter_map(line).find(same))
}
/// Let the program run as this user. Without root it stays the current one.
pub fn become_user(command: &mut Command, user: &User) -> io::Result<()> {
    if crate::text::uid() != 0 {
        return if crate::text::uid() == user.uid { Ok(()) } else { Err(io::ErrorKind::PermissionDenied.into()) };
    }
    let groups = output("id", &["-G", &user.name]).ok_or(io::ErrorKind::NotFound)?;
    let groups: Vec<libc::gid_t> = groups.split_whitespace().filter_map(|g| g.parse().ok()).collect();
    let (uid, gid) = (user.uid, user.gid);
    // SAFETY: only system calls between fork and exec, on memory that was allocated before.
    unsafe {
        command.pre_exec(move || {
            if libc::setgroups(groups.len() as _, groups.as_ptr()) != 0 || libc::setgid(gid) != 0 || libc::setuid(uid) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rows() {
        let user = line("a:x:1000:1001:A,,:/home/a:/bin/bash\n").unwrap();
        assert_eq!((user.uid, user.gid, user.home.as_str(), user.shell.as_str()), (1000, 1001, "/home/a", "/bin/bash"));
        assert!(line("a:x:1000").is_none() && line("a:x:b:1:::").is_none() && find("-G").is_none() && find("").is_none());
        assert_eq!(find("root").map(|u| u.uid), Some(0));
        assert_eq!(find("0").map(|u| u.name), Some("root".into()));
    }
}
