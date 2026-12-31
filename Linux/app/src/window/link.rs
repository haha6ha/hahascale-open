//! The window is a client of the background service, like the commands. These calls block.
use hahascale::{
    api::{problem, Control, Fail, Login},
    core,
    service::{socket_path, Lines},
    text::{self, L},
};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    env, io,
    io::Write,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

fn stopped() -> Fail {
    Fail::Problem(L("后台服务已停止。", "The background service stopped.").into())
}
/// Send one request. show gets every answer before the last.
pub fn follow(link: &UnixStream, request: &Value, show: &mut dyn FnMut(&Value)) -> Result<Value, Fail> {
    let mut to = link;
    to.write_all(format!("{request}\n").as_bytes()).map_err(|_| stopped())?;
    let mut lines = Lines::new(link, usize::MAX);
    loop {
        let reply = lines.next().ok().flatten().ok_or_else(stopped)?;
        if let Some(error) = reply["error"].as_str() {
            return problem(error);
        }
        if reply["done"] == true {
            return Ok(reply);
        }
        show(&reply);
    }
}
pub fn connect() -> io::Result<UnixStream> {
    UnixStream::connect(socket_path())
}
pub fn ask(request: Value) -> Result<Value, Fail> {
    let link = connect().map_err(|_| stopped())?;
    let _ = link.set_read_timeout(Some(Duration::from_secs(90))); // The service may be waiting for the server.
    follow(&link, &request, &mut |_| ())
}

#[derive(Clone, Default, Debug, PartialEq)]
pub struct Peer {
    pub path: String,
    pub direct: bool,
    pub relayed: bool,
    pub online: bool,
    pub ping: bool,
    /// Why the path is what it is.
    pub hint: String,
    /// The controller lets this device use the exit there.
    pub grant: bool,
    pub exit_path: String,
    pub safety: String,
    pub key_changed: bool,
}
#[derive(Clone, Default, Debug, PartialEq)]
pub struct Status {
    pub version: String,
    pub updating: bool,
    /// "none" without a service, then as in the service.
    pub state: String,
    pub user: String,
    pub ip: String,
    pub note: String,
    /// Changes with every note.
    pub notes: u64,
    pub adapter: bool,
    pub adapter_always: bool,
    pub retry: bool,
    pub retry_after: u64,
    /// Signed in with the wish to be connected.
    pub wants: bool,
    pub share: String,
    pub operator: Option<u32>,
    pub exit: String,
    pub exit_ip: String,
    pub exit_name: String,
    pub exit_family: u8,
    pub exit_path: String,
    pub exit_keep: bool,
    pub exit_awaiting: bool,
    pub blocked: bool,
    pub peers: HashMap<String, Peer>,
}
impl Status {
    pub fn on(&self) -> bool {
        self.state == "on"
    }
    pub fn signed(&self) -> bool {
        matches!(self.state.as_str(), "on" | "waiting" | "connecting" | "down")
    }
    pub fn mine(&self) -> bool {
        text::uid() == 0 || self.operator == Some(text::uid())
    }
    pub fn peer(&self, ip: &str) -> Peer {
        self.peers.get(ip).cloned().unwrap_or_default()
    }
    fn parse(v: &Value) -> Self {
        let word = |v: &Value, k: &str| v[k].as_str().unwrap_or_default().to_string();
        let flag = |v: &Value, k: &str| v[k] == true;
        let exit = &v["exit"];
        let peers = v["devices"].as_array().into_iter().flatten().map(|d| {
            let peer = Peer {
                path: word(d, "path"),
                direct: flag(d, "direct"),
                relayed: flag(d, "relayed"),
                online: flag(d, "online"),
                ping: flag(d, "ping"),
                hint: word(d, "hint"),
                grant: flag(d, "grant"),
                exit_path: word(d, "exit_path"),
                safety: word(d, "safety"),
                key_changed: flag(d, "key_changed"),
            };
            (word(d, "ip"), peer)
        });
        Self {
            version: word(v, "version"),
            updating: flag(v, "updating"),
            state: word(v, "state"),
            user: word(v, "user"),
            ip: word(v, "ip"),
            note: word(v, "note"),
            notes: v["notes"].as_u64().unwrap_or(0),
            adapter: flag(v, "adapter"),
            adapter_always: flag(v, "adapter_always"),
            retry: flag(&v["reconnect"], "on"),
            retry_after: v["reconnect"]["seconds"].as_u64().unwrap_or(5),
            wants: flag(v, "wants"),
            share: word(v, "share"),
            operator: v["operator"].as_u64().and_then(|n| u32::try_from(n).ok()),
            exit: word(exit, "state"),
            exit_ip: word(exit, "ip"),
            exit_name: word(exit, "name"),
            exit_family: exit["family"].as_u64().unwrap_or(0) as u8,
            exit_path: word(exit, "path"),
            exit_keep: flag(exit, "keep"),
            exit_awaiting: flag(exit, "awaiting"),
            blocked: flag(exit, "blocked"),
            peers: peers.collect(),
        }
    }
}
pub fn status() -> Status {
    ask(json!({"do": "status"})).map_or_else(
        |_| Status { state: "none".into(), ..Status::default() },
        |v| Status::parse(&v),
    )
}
/// The sign-in of the service, for the account pages.
pub fn login() -> Option<Login> {
    Login::parse(&ask(json!({"do": "login"})).ok()?["login"])
}

/// The hahascale command that belongs to this window.
pub fn program() -> PathBuf {
    let own = env::current_exe().unwrap_or_default();
    own.parent().unwrap_or(Path::new("/")).join("hahascale")
}
/// Start the service and let this user control it. Asks for an administrator once.
pub fn authorise() -> Result<(), Fail> {
    let now = status();
    if now.state != "none" && now.mine() {
        return Ok(());
    }
    let mut command = if text::uid() == 0 {
        Command::new(program())
    } else {
        let mut command = Command::new("pkexec");
        command.arg(program());
        command
    };
    let result = command.args(["service", "--enable"]).stdin(Stdio::null()).output();
    let result = match result {
        Ok(result) => result,
        Err(_) => {
            return problem(L(
                "此系统没有授权程序 pkexec。请在终端运行 sudo hahascale up。",
                "This system has no pkexec to ask for permission. Run sudo hahascale up in a terminal.",
            ))
        }
    };
    match result.status.code() {
        Some(0) => Ok(()),
        Some(126 | 127) => problem(L(
            "需要管理员授权才能启用后台连接。",
            "An administrator must allow the background connection.",
        )),
        _ => {
            let why = String::from_utf8_lossy(&result.stderr).trim().to_string();
            problem(if why.is_empty() { L("无法启动后台服务。", "Could not start the background service.").into() } else { why })
        }
    }
}

/// Hand a sign-in to the service, which connects with it.
pub fn adopt(login: &Login) -> Result<Status, Fail> {
    let request = json!({"do": "adopt", "lang": text::language(), "login": login.json(),
                         "installation": core::installation(&login.account)?});
    ask(request).map(|v| Status::parse(&v))
}
pub fn sign_in(user: &str, password: &str, code: Option<&str>) -> Result<Status, Fail> {
    authorise()?;
    let api = Control::new();
    api.login(user, password, code)?;
    let login = api.snapshot(true).ok_or_else(hahascale::api::invalid)?;
    adopt(&login).inspect_err(|_| drop(api.logout()))
}
/// Ends when somebody approves the code, or when the caller shuts the link down.
pub fn browser(link: &UnixStream, show: &mut dyn FnMut(&Value)) -> Result<Status, Fail> {
    let request = json!({"do": "up", "lang": text::language()});
    follow(link, &request, show).map(|v| Status::parse(&v))
}
