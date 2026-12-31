//! Shared folders. Each request gets a process of its own that runs as the user who shared the folder.
use crate::{http::{plain, Head}, text, users};
pub use hahascale_serve::drive::{good_name, PORT};
use hahascale_serve::drive::{self, answer_here, Shares};
use serde_json::{json, Value};
use std::{
    net::TcpStream,
    os::fd::{FromRawFd, OwnedFd},
    path::Path,
    process::{Command, ExitCode, Stdio},
};

/// Not a command for people. The work is in the environment, which other users cannot read.
pub const HELPER: &str = "__folder";
const WORK: &str = "HAHASCALE_WORK";
const FAILED: &str = "500 Internal Server Error";

/// Answer one request about a folder. base is the path that leads to it.
pub fn hand_over(link: TcpStream, head: &Head, row: &Value, root: &str, base: &str, web: bool) {
    let uid = row["uid"].as_u64().and_then(|u| u32::try_from(u).ok()).unwrap_or(u32::MAX);
    let refuse = |mut link: &TcpStream| drop(plain(&mut link, FAILED));
    let Some(user) = users::find(&uid.to_string()) else { return refuse(&link) };
    let work = json!({"head": head.json(), "root": root, "base": base, "web": web});
    let mut command = Command::new(std::env::current_exe().unwrap_or_default());
    command.arg(HELPER).env_clear().env(WORK, work.to_string()).env("HOME", &user.home).current_dir("/").stdout(Stdio::null()).stderr(Stdio::null());
    if let Ok(copy) = link.try_clone() {
        command.stdin(OwnedFd::from(copy));
    }
    match users::become_user(&mut command, &user).and_then(|()| command.spawn()) {
        Ok(mut child) => drop(child.wait()),
        Err(_) => refuse(&link),
    }
}
pub fn helper() -> ExitCode {
    let Some(work) = std::env::var(WORK).ok().and_then(|w| serde_json::from_str::<Value>(&w).ok()) else { return ExitCode::FAILURE };
    let (Some(head), Some(root), Some(base)) = (Head::from_json(&work["head"]), work["root"].as_str(), work["base"].as_str()) else {
        return ExitCode::FAILURE;
    };
    // SAFETY: the standard input is the connection, and nothing else here uses it.
    answer_here(unsafe { TcpStream::from_raw_fd(0) }, &head, root, base, work["web"] == true);
    ExitCode::SUCCESS
}
/// The shares of this computer: name to folder and user.
pub fn shares(folder: &Path) -> Shares {
    text::read(folder, "drive", 65536).and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default()
}
pub fn door(link: TcpStream, store: &Path) {
    drive::door(link, &shares(store), |link, head, row, base| hand_over(link, head, row, row["path"].as_str().unwrap_or_default(), base, false));
}
