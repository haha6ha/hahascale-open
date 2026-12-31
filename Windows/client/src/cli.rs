//! `hahascale` in a command prompt, with the names, options and words of the
//! Linux command. It asks the running program and starts it when needed.
#![allow(dead_code)]
mod cli_offers;
mod http;
mod json;
mod lang;
mod pipe;
mod process;
mod sys;
mod tls;
#[path = "update.rs"]
mod updates;

use cli_offers as offers;
use hahascale_serve::release::{self, Source};
use json::{object, Json};
use lang::{english, l};
use pipe::Pipe;
use std::{
    io::{self, BufRead, Write},
    net::{TcpStream, ToSocketAddrs},
    path::PathBuf,
    process::exit,
    ptr::{null, null_mut},
    sync::atomic::{AtomicBool, Ordering::Relaxed},
    time::{Duration, Instant},
};
use sys::{last, wide, Handle};
use windows_sys::Win32::{
    Foundation::HANDLE,
    Globalization::WideCharToMultiByte,
    System::{Console::*, LibraryLoader::{SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32}, Threading::*},
};

/// These must match the program: store.rs and console.rs.
const HOST: &str = "v2.haha2.cc.cd";
const FOLDER: &str = "P2PLink";
fn pipe_name(user: &str) -> String {
    format!("hahascale-cli-{user}")
}
const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Known on Linux or from Tailscale. Refused by name, so that no script believes they worked.
const OTHERS: [&str; 15] = [
    "bugreport", "completion", "dns", "file", "funnel", "licenses", "metrics", "nc", "netns", "service", "syspolicy", "systray", "trust",
    "web", "debug",
];
const REFUSED: [&str; 18] = [
    "advertise-tags", "auth-key", "authkey", "exit-node-allow-lan-access", "icmp", "login-server", "netfilter-mode", "nickname",
    "operator", "peerapi", "qr", "relay-server-port", "size", "snat-subnet-routes", "stateful-filtering", "tsmp", "unattended", "webclient",
];

macro_rules! say {
    ($zh:literal, $en:literal $(, $v:expr)*) => {
        if english() { format!($en $(, $v)*) } else { format!($zh $(, $v)*) }
    };
}

// ---- output ----

/// A console shows Unicode. Everything else gets the code page of the console.
fn emit(kind: u32, text: &str) {
    let units: Vec<u16> = text.encode_utf16().collect();
    // SAFETY: the buffers live through the calls and have the given sizes.
    unsafe {
        let to = GetStdHandle(kind);
        if terminal(to) {
            for part in units.chunks(8000) {
                let mut n = 0;
                WriteConsoleW(to, part.as_ptr(), part.len() as u32, &mut n, null());
            }
            return;
        }
        let page = GetConsoleOutputCP();
        let mut data = text.as_bytes().to_vec();
        if page != 0 && page != 65001 {
            let size = WideCharToMultiByte(page, 0, units.as_ptr(), units.len() as i32, null_mut(), 0, null(), null_mut());
            if size > 0 {
                data = vec![0; size as usize];
                WideCharToMultiByte(page, 0, units.as_ptr(), units.len() as i32, data.as_mut_ptr(), size, null(), null_mut());
            }
        }
        // The reader may have gone.
        let _ = if kind == STD_ERROR_HANDLE { io::stderr().write_all(&data) } else { io::stdout().write_all(&data).and_then(|_| io::stdout().flush()) };
    }
}
fn terminal(to: HANDLE) -> bool {
    let mut mode = 0;
    // SAFETY: mode is writable.
    unsafe { GetConsoleMode(to, &mut mode) != 0 }
}
fn put(text: impl AsRef<str>) {
    emit(STD_OUTPUT_HANDLE, &format!("{}\r\n", text.as_ref().replace('\n', "\r\n")));
}
fn stop(text: impl AsRef<str>) -> ! {
    emit(STD_ERROR_HANDLE, &format!("{}\r\n", text.as_ref()));
    exit(1)
}
fn pretty(value: &Json, deep: usize, out: &mut String) {
    let line = |out: &mut String, deep: usize| *out += &format!("\n{}", "  ".repeat(deep));
    match value {
        Json::List(v) if !v.is_empty() => {
            out.push('[');
            for (i, v) in v.iter().enumerate() {
                out.push_str(if i > 0 { "," } else { "" });
                line(out, deep + 1);
                pretty(v, deep + 1, out);
            }
            line(out, deep);
            out.push(']');
        }
        Json::Object(v) if !v.is_empty() => {
            out.push('{');
            for (i, (name, v)) in v.iter().enumerate() {
                out.push_str(if i > 0 { "," } else { "" });
                line(out, deep + 1);
                *out += &format!("{}: ", Json::from(name.as_str()));
                pretty(v, deep + 1, out);
            }
            line(out, deep);
            out.push('}');
        }
        v => *out += &v.to_string(),
    }
}
/// Only ASCII, so that no code page can damage it on its way to a script.
fn ascii(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            c.encode_utf16(&mut [0; 2]).iter().for_each(|u| out += &format!("\\u{u:04x}"));
        }
    }
    out
}
fn put_json(value: &Json) {
    let mut out = String::new();
    pretty(value, 0, &mut out);
    // SAFETY: a constant.
    put(if terminal(unsafe { GetStdHandle(STD_OUTPUT_HANDLE) }) { out } else { ascii(&out) });
}

// ---- options ----

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// Present or absent.
    Flag,
    /// true if named alone, or --name=false.
    Switch,
    /// Any text. The description of the value is shown in the help.
    Text(&'static str, &'static str),
    One(&'static [&'static str]),
}
use Kind::{Flag, One, Switch, Text};
/// Name, other names, kind, and the help in Chinese and English.
struct Opt(&'static str, &'static str, Kind, &'static str, &'static str);
struct Entry {
    name: &'static str,
    zh: &'static str,
    en: &'static str,
    /// Shown after the name, in Chinese and English.
    items: (&'static str, &'static str),
    /// Fewest and most plain arguments.
    count: (usize, usize),
    options: &'static [&'static [Opt]],
    run: fn(&Args) -> bool,
}
const SETTINGS: &[Opt] = &[
    Opt("exit-node", "", Text("设备", "DEVICE"), "整机使用这台设备的公网出口，填 IP 或名称，留空停用", "send internet traffic through this device, by IP or name. Empty stops it"),
    Opt("advertise-exit-node", "", Switch, "把本机用作出口节点", "offer this device as an exit node"),
    Opt("hostname", "", Text("名称", "NAME"), "本机在设备列表中的名称", "the name of this device in the device list"),
    Opt("exit-node-protocol", "", One(&["auto", "ipv4", "ipv6"]), "出口使用的协议", "protocols for the exit"),
    Opt("direct-sharing", "", One(&["off", "once", "always"]), "与其他账号的设备直连", "direct connections with devices of other accounts"),
    Opt("adapter", "", Switch, "虚拟网卡，关闭后其他应用不能访问私人网络。Windows 会弹窗询问", "the virtual adapter. Without it, other apps cannot reach the network. Windows asks for approval"),
    Opt("shields-up", "", Switch, "拒绝其他设备主动连入本机", "refuse connections that other devices open to this one"),
    Opt("update-check", "", Switch, "启动时检查新版本，默认开启", "look for a new version at the start, on by default"),
    Opt("auto-update", "", Switch, "自动下载并安装新版本", "download and install new versions by itself"),
    Opt("accept-dns", "", Switch, "用设备名访问其他设备，默认开启", "reach other devices by name, on by default"),
    Opt("accept-routes", "", Switch, "访问其他设备共享的子网", "reach the subnets that other devices share"),
    Opt("advertise-routes", "", Text("网段", "SUBNETS"), "共享本机所在的局域网，多个用逗号隔开，留空停用。需要在用户中心批准", "share local networks, separated by commas. Empty stops it. They need approval in the user center"),
    Opt("advertise-connector", "", Text("域名", "DOMAINS"), "让其他设备经本机访问这些网站，用逗号分隔，例如 example.com。对方需开启 --accept-routes，留空停止", "let the other devices reach these sites through this one, separated by commas, for example example.com. They need --accept-routes. Empty stops it"),
    Opt("report-posture", "", Switch, "向用户中心上报本机序列号", "show the serial number of this computer in the user center"),
    Opt("ssh", "", Switch, "同账号的设备可免密码登录本机，身份是当前 Windows 用户。谁能登录在用户中心的访问控制中设置", "let the devices of this account sign in here without a password, as the current Windows user. Set who may under Access control in the user center"),
    Opt("accept-risk", "", One(&["lose-ssh", "all"]), "Windows 上不需要，可以照写", "not needed on Windows, accepted for scripts"),
    Opt("yes", "", Flag, "同上", "same"),
];
const JSON: &[Opt] = &[Opt("json", "", Flag, "输出 JSON", "print JSON")];
const TIMEOUT: &[Opt] = &[Opt("timeout", "", Text("时长", "DURATION"), "最长等待时间，例如 30s，默认不限", "longest wait, for example 30s. No limit by default")];
const NONE: (&str, &str) = ("", "");
const ENTRIES: &[Entry] = &[
    Entry { name: "up", zh: "登录并连接，之后在后台保持连接", en: "sign in, connect and stay connected in the background", items: NONE, count: (0, 0),
        options: &[SETTINGS, TIMEOUT, &[Opt("force-reauth", "", Flag, "重新登录", "sign in again"),
            Opt("reset", "", Flag, "没有写出的设置恢复默认", "return settings that are not named to their defaults")]], run: |a| up(a, false) },
    Entry { name: "down", zh: "断开连接，保留登录", en: "disconnect and stay signed in", items: NONE, count: (0, 0), options: &[], run: |_| { ask("down"); true } },
    Entry { name: "login", zh: "登录另一个账号，原账号可用 switch 切回", en: "sign in to another account. switch returns to the first", items: NONE, count: (0, 0),
        options: &[SETTINGS, TIMEOUT], run: |a| up(a, true) },
    Entry { name: "logout", zh: "断开并退出登录", en: "disconnect and sign out", items: NONE, count: (0, 0), options: &[], run: |_| { ask("logout"); true } },
    Entry { name: "switch", zh: "切换已登录的账号", en: "change to another signed-in account", items: ("[账号 | remove 账号]", "[ACCOUNT | remove ACCOUNT]"), count: (0, 2),
        options: &[&[Opt("list", "", Flag, "列出账号", "list the accounts")]], run: accounts },
    Entry { name: "set", zh: "更改设置", en: "change settings", items: NONE, count: (0, 0), options: &[SETTINGS], run: change },
    Entry { name: "get", zh: "查看当前设置", en: "show the current settings", items: ("[设置]", "[SETTING]"), count: (0, 1),
        options: &[JSON, &[Opt("set-flags", "", Flag, "输出成 set 命令的选项", "print them as options for set")]], run: get },
    Entry { name: "status", zh: "查看连接和设备", en: "show the connection and devices", items: NONE, count: (0, 0),
        options: &[JSON, &[Opt("active", "", Flag, "只显示在线设备", "show online devices only"),
            Opt("peers", "", Switch, "显示其他设备", "show other devices"), Opt("self", "", Switch, "显示本机", "show this device")]], run: status },
    Entry { name: "ping", zh: "测试到一台设备的延迟和路径", en: "measure the delay and path to a device", items: ("设备", "DEVICE"), count: (1, 1),
        options: &[&[Opt("c", "count", Text("N", "N"), "最多次数，默认 10，0 表示持续", "most attempts, 10 by default, 0 for no limit"),
            Opt("until-direct", "", Switch, "建立直连后停止，默认开启", "stop once the connection is direct, on by default")]], run: ping },
    Entry { name: "ip", zh: "显示私网 IP", en: "print private IP addresses", items: ("[设备]", "[DEVICE]"), count: (0, 1),
        options: &[&[Opt("4", "", Flag, "只显示 IPv4", "IPv4 only"), Opt("6", "", Flag, "只显示 IPv6", "IPv6 only"),
            Opt("1", "", Flag, "只显示一个", "one address only"),
            Opt("assert", "", Text("IP", "IP"), "与此 IP 不同时返回错误", "fail unless this is the address")]], run: show_ip },
    Entry { name: "exit-node", zh: "列出可用的出口节点", en: "list the available exit nodes", items: ("[list | suggest]", "[list | suggest]"), count: (0, 1),
        options: &[&[Opt("filter", "", Text("文字", "TEXT"), "list：只列出名称、地址或系统含有这些文字的设备", "list: only devices with this text in the name, address or system")]], run: exit_nodes },
    Entry { name: "serve", zh: "把本机的端口、网页或文件夹给同账号的设备访问", en: "offer a port, page or folder of this computer to the devices of this account",
        items: ("[目标 [off] | status | reset]", "[TARGET [off] | status | reset]"), count: (0, 2),
        options: &[&[Opt("bg", "", Flag, "在后台一直提供，重启后仍有效", "keep it after this command and after a restart"),
            Opt("http", "", Text("端口", "PORT"), "其他设备访问的端口，默认 80", "the port for the other devices, 80 by default"),
            Opt("tcp", "", Text("端口", "PORT"), "原样转发 TCP，例如 --tcp=5432 5432", "forward plain TCP, for example --tcp=5432 5432"),
            Opt("set-path", "", Text("路径", "PATH"), "放在这个路径下，默认 /", "serve under this path, / by default"),
            Opt("https", "", Text("端口", "PORT"), "用 HTTPS 提供，例如 --https=443。证书由本机生成，浏览器会提示。用 hahascale cert 可申请受信任的证书", "serve with HTTPS, for example --https=443. This device makes the certificate, so a browser warns. hahascale cert gets one that browsers trust"),
            Opt("tls-terminated-tcp", "", Text("端口", "PORT"), "对外是 TLS，转给本机的是普通 TCP", "TLS on the outside, plain TCP to this computer"),
            Opt("yes", "", Flag, "不再询问", "do not ask")], JSON], run: offers::serve },
    Entry { name: "drive", zh: "把文件夹共享给同账号的设备，可在文件管理器中打开", en: "share folders with the devices of this account, for their file managers",
        items: ("[list | share 名称 路径 | rename 旧名称 新名称 | unshare 名称]", "[list | share NAME PATH | rename OLD NEW | unshare NAME]"), count: (0, 3), options: &[JSON], run: offers::drive },
    Entry { name: "cert", zh: "为本机申请公开信任的 HTTPS 证书", en: "get a publicly trusted HTTPS certificate for this device", items: ("[名称 | off]", "[NAME | off]"), count: (0, 1),
        options: &[&[Opt("cert-file", "", Text("文件", "FILE"), "证书保存到这个文件，- 表示输出", "write the certificate to this file, - prints it"),
            Opt("key-file", "", Text("文件", "FILE"), "私钥保存到这个文件，- 表示输出", "write the private key to this file, - prints it")]], run: offers::cert },
    Entry { name: "lock", zh: "设备锁：只有你签过名的设备才能互访", en: "the lock: only devices that you signed can connect",
        items: ("[status | init 密钥… | sign 设备 | add 密钥… | remove 密钥… | disable 解除密钥]", "[status | init KEY… | sign DEVICE | add KEY… | remove KEY… | disable SECRET]"), count: (0, 17),
        options: &[JSON, &[Opt("yes", "", Flag, "不再询问", "do not ask")]], run: offers::lock },
    Entry { name: "approve", zh: "查看并批准用户中心的请求", en: "look at and approve what the user center asks for", items: NONE, count: (0, 0),
        options: &[&[Opt("yes", "", Flag, "全部批准，不再询问", "approve everything without a question"), Opt("deny", "", Flag, "全部拒绝", "refuse everything")]], run: offers::approve },
    Entry { name: "appc-routes", zh: "查看经其他设备访问的网站及其地址", en: "show the sites reached through other devices, with their addresses", items: NONE, count: (0, 0), options: &[JSON], run: offers::sites },
    Entry { name: "configure", zh: "为 kubectl 写配置", en: "write a configuration for kubectl", items: ("kubeconfig 设备", "kubeconfig DEVICE"), count: (2, 2),
        options: &[&[Opt("from", "", Text("文件", "FILE"), "从集群设备复制来的配置文件", "the file that you copied from the device of the cluster")]], run: offers::configure },
    Entry { name: "ssh", zh: "用系统的 ssh 登录一台设备", en: "sign in to a device with the ssh of this system", items: ("[用户@]设备 [ssh 的参数]", "[USER@]DEVICE [ARGUMENTS FOR SSH]"), count: (0, usize::MAX), options: &[], run: |_| false },
    Entry { name: "whois", zh: "查看一个私网 IP 属于谁", en: "show who a private IP belongs to", items: ("IP", "IP"), count: (1, 1), options: &[JSON], run: whois },
    Entry { name: "whoami", zh: "查看本机的账号和地址", en: "show the account and address of this device", items: NONE, count: (0, 0), options: &[JSON], run: whoami },
    Entry { name: "wait", zh: "等到连接就绪，供脚本使用", en: "wait until connected, for scripts", items: NONE, count: (0, 0), options: &[TIMEOUT], run: wait },
    Entry { name: "netcheck", zh: "检查本机网络", en: "check the network of this computer", items: NONE, count: (0, 0),
        options: &[&[Opt("format", "", One(&["json"]), "输出 JSON", "print JSON"),
            Opt("every", "", Text("时长", "DURATION"), "每隔这段时间再检查一次，例如 30s，按 Ctrl+C 停止", "check again after this time, for example 30s, until Ctrl+C")]], run: netcheck },
    Entry { name: "version", zh: "显示版本", en: "print the version", items: NONE, count: (0, 0),
        options: &[JSON, &[Opt("daemon", "", Flag, "同时显示正在运行的客户端的版本", "include the running client"),
            Opt("upstream", "", Flag, "同时显示最新版本", "include the newest version")]], run: version },
    Entry { name: "update", zh: "更新 hahascale，或换成指定的版本", en: "update hahascale, or change to a given version", items: NONE, count: (0, 0),
        options: &[&[Opt("version", "", Text("版本", "VERSION"), "安装这个版本，例如 2.3.0，可以是旧版", "install this version, for example 2.3.0, also an older one"),
            Opt("source", "", One(&["site", "github"]), "下载来源：官网或 GitHub，默认使用设置中的选择", "where to download: the official website or GitHub, by default as chosen in the settings"),
            Opt("dry-run", "", Flag, "只检查，不更新", "check only"), Opt("yes", "", Flag, "不再询问", "do not ask")]], run: update },
];

#[derive(Debug, Default, PartialEq)]
struct Args {
    values: Vec<(&'static str, String)>,
    items: Vec<String>,
}
impl Args {
    fn text(&self, name: &str) -> Option<&str> {
        self.values.iter().rev().find(|v| v.0 == name).map(|v| v.1.as_str())
    }
    fn on(&self, name: &str) -> bool {
        self.text(name) == Some("true")
    }
    fn unless_off(&self, name: &str) -> bool {
        self.text(name) != Some("false")
    }
    fn item(&self, n: usize) -> Option<&str> {
        self.items.get(n).map(String::as_str)
    }
}
fn boolean(value: &str) -> Option<bool> {
    match value.to_lowercase().as_str() {
        "true" | "1" | "t" => Some(true),
        "false" | "0" | "f" => Some(false),
        _ => None,
    }
}
/// None asks for the help. As in Tailscale, one dash and two mean the same.
fn parse(entry: &Entry, argv: &[String]) -> Result<Option<Args>, String> {
    let mut args = Args::default();
    let mut rest = argv.iter().peekable();
    let mut plain = false;
    while let Some(word) = rest.next() {
        let name = word.strip_prefix("--").or_else(|| word.strip_prefix('-'));
        let Some(name) = name.filter(|_| !plain && word != "-") else {
            args.items.push(word.clone());
            continue;
        };
        if name.is_empty() {
            plain = true;
            continue;
        }
        let (name, value) = name.split_once('=').map_or((name, None), |(n, v)| (n, Some(v.to_string())));
        if matches!(name, "h" | "help") {
            return Ok(None);
        }
        let mut known = entry.options.iter().copied().flatten();
        let Some(option) = known.find(|o| o.0 == name || !name.is_empty() && o.1 == name) else {
            return Err(if REFUSED.contains(&name) {
                say!("Windows 版暂不支持 --{}，未更改任何设置。", "--{} is not supported on Windows yet. Nothing was changed.", name)
            } else {
                say!("没有这个选项：{}", "Unknown option: {}", word)
            });
        };
        let value = match option.2 {
            Flag | Switch => {
                let next = || rest.next_if(|v| option.2 == Switch && boolean(v).is_some()).cloned();
                let value = value.or_else(next).unwrap_or_else(|| "true".into());
                boolean(&value).map(|v| v.to_string())
            }
            Text(..) => value.or_else(|| rest.next().cloned()),
            One(choices) => value.or_else(|| rest.next().cloned()).filter(|v| choices.contains(&v.as_str())),
        };
        let Some(value) = value else {
            return Err(say!("--{} 的值无效。见 hahascale {} --help。", "Invalid value for --{}. See hahascale {} --help.", option.0, entry.name));
        };
        args.values.push((option.0, value));
    }
    if !(entry.count.0..=entry.count.1).contains(&args.items.len()) {
        return Err(say!("用法：hahascale {} {}", "Usage: hahascale {} {}", entry.name, l(entry.items.0, entry.items.1)));
    }
    Ok(Some(args))
}
fn help(entry: Option<&Entry>) {
    let Some(entry) = entry else {
        put(format!("hahascale {VERSION}\n\n{}\n", l("用法：hahascale 命令 [选项]", "Usage: hahascale COMMAND [OPTIONS]")));
        for e in ENTRIES {
            put(format!("  {:<11}{}", e.name, l(e.zh, e.en)));
        }
        return put(format!("\n{}", l("不带命令时打开窗口。查看命令的选项：hahascale 命令 --help",
            "Without a command, the window opens. For the options of a command: hahascale COMMAND --help")));
    };
    put(format!("{}\n", l(entry.zh, entry.en)));
    put(format!("{}hahascale {} {}", l("用法：", "Usage: "), entry.name, l(entry.items.0, entry.items.1)));
    for o in entry.options.iter().copied().flatten() {
        let dashes = |name: &str| if name.len() == 1 { format!("-{name}") } else { format!("--{name}") };
        let mut names = dashes(o.0);
        if !o.1.is_empty() {
            names += &format!(", {}", dashes(o.1));
        }
        names += &match o.2 {
            Flag => String::new(),
            Switch => "[=true|false]".into(),
            Text(zh, en) => format!(" {}", l(zh, en)),
            One(choices) => format!(" {}", choices.join("|")),
        };
        put(format!("  {names}\n        {}", l(o.3, o.4)));
    }
}
/// 90, 90s, 2m or 1h. None for no limit, which is 0.
fn duration(value: &str) -> Option<Duration> {
    let at = value.find(|c: char| !c.is_ascii_digit()).unwrap_or(value.len());
    let unit = match &value[at..] {
        "" | "s" => Some(1),
        "m" => Some(60),
        "h" => Some(3600),
        _ => None,
    };
    let seconds = value[..at].parse().ok().and_then(|n: u64| n.checked_mul(unit?)).filter(|n| *n < 1 << 31);
    let Some(seconds) = seconds else {
        stop(say!("时长无效：{}。例如 30s、2m。", "Invalid duration: {}. Use for example 30s or 2m.", value));
    };
    (seconds > 0).then(|| Duration::from_secs(seconds))
}

// ---- the running program ----

static INTERRUPTED: AtomicBool = AtomicBool::new(false);
/// Ctrl+C sets a flag, so that the program hears that the command has ended.
unsafe extern "system" fn on_interrupt(kind: u32) -> i32 {
    INTERRUPTED.store(true, Relaxed);
    i32::from(kind == CTRL_C_EVENT || kind == CTRL_BREAK_EVENT)
}
fn interrupted() -> bool {
    INTERRUPTED.load(Relaxed)
}
/// The pipe, once its other side is known to be a program of the same user.
fn connect() -> io::Result<Pipe> {
    let user = process::user_sid(None)?;
    let end = Instant::now() + Duration::from_secs(5);
    let pipe = loop {
        match Pipe::connect(&pipe_name(&user)) {
            // All instances are taken for a moment.
            Err(e) if e.raw_os_error() == Some(231) && Instant::now() < end => std::thread::sleep(Duration::from_millis(50)),
            r => break r?,
        }
    };
    let id = pipe.server().ok_or_else(last)?;
    // SAFETY: no pointers are passed.
    let server = Handle::new(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, id) })?;
    if process::user_sid(Some(server.0))? != user {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(pipe)
}
fn program() -> PathBuf {
    let own = std::env::current_exe().unwrap_or_default();
    own.parent().and_then(|p| p.parent()).unwrap_or(&own).join("hahascale.exe")
}
fn launch(argument: &str) {
    let app = program();
    if process::session(std::process::id()) == Some(0) {
        stop(l("hahascale 没有运行，而这里没有桌面。请先在桌面上打开 hahascale。", "hahascale is not running, and there is no desktop here. Open hahascale on the desktop first."));
    }
    // The window must not run as administrator.
    if process::raised() {
        stop(l("hahascale 没有运行。请先打开它，或在不是管理员的命令行窗口中运行。", "hahascale is not running. Open it first, or use a command prompt that is not an administrator."));
    }
    let mut line = wide(format!("\"{}\" {argument}", app.display()));
    let info = STARTUPINFOW { cb: size_of::<STARTUPINFOW>() as u32, ..Default::default() };
    let mut p = PROCESS_INFORMATION::default();
    // It inherits no handles. Otherwise a pipe from this command would never end.
    // SAFETY: terminated strings; the command line is writable.
    let done = unsafe {
        CreateProcessW(wide(&app).as_ptr(), line.as_mut_ptr(), null(), null(), 0, 0, null(), wide(app.parent().unwrap_or(&app)).as_ptr(), &info, &mut p)
    };
    if done == 0 {
        stop(say!("无法启动 {}：{}", "Could not start {}: {}", app.display(), last()));
    }
    let _ = (Handle::new(p.hThread), Handle::new(p.hProcess));
}
/// The name is that of start.rs.
fn running() -> bool {
    // SAFETY: a terminated name; the handle is closed at once.
    Handle::new(unsafe { OpenMutexW(PROCESS_SYNCHRONIZE, 0, wide(r"Local\P2PLink-Desktop-731bfa89").as_ptr()) }).is_ok()
}
fn open() -> Pipe {
    match connect() {
        Ok(p) => return p,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            stop(l("无法确认 hahascale 正在由当前用户运行。", "Could not make sure that hahascale runs as this user."))
        }
        Err(_) => (),
    }
    // Just started by the user, or a version without the command.
    let running = running();
    if !running {
        launch("--background");
    }
    let end = Instant::now() + Duration::from_secs(if running { 5 } else { 20 });
    while Instant::now() < end && !interrupted() {
        std::thread::sleep(Duration::from_millis(200));
        if connect().is_err() {
            continue;
        }
        // It connects by itself if it was connected before.
        while Instant::now() < end && !interrupted() {
            let state = connect().ok().and_then(|p| talk_until(&p, object([("do", "status".into())]), &mut |_| ()));
            if state.is_some_and(|r| r.str("state") != "connecting") {
                break;
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        if let Ok(p) = connect() {
            return p;
        }
    }
    if interrupted() {
        exit(130);
    }
    stop(l("hahascale 没有响应。如果正在运行旧版本，请退出后重新打开。", "hahascale does not answer. If an older version is running, quit it and open it again."))
}
/// Sends one request. `show` gets every message before the last. None after Ctrl+C.
fn talk_until(pipe: &Pipe, request: Json, show: &mut dyn FnMut(&Json)) -> Option<Json> {
    let stopped = || stop(l("hahascale 已退出。", "hahascale has quit."));
    if pipe.write(format!("{request}\n").as_bytes(), 5000).is_err() {
        stopped();
    }
    let (mut data, mut part) = (Vec::new(), vec![0; 65536]);
    loop {
        if interrupted() {
            return None;
        }
        match pipe.read(&mut part, 200) {
            Ok(n) if n > 0 => data.extend(&part[..n]),
            Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
            _ => stopped(),
        }
        while let Some(end) = data.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = data.drain(..=end).collect();
            let reply = std::str::from_utf8(&line).ok().and_then(Json::parse).unwrap_or_default();
            if let Some(error) = reply.get("error").text() {
                stop(error);
            }
            if reply.yes("done") {
                return Some(match reply {
                    Json::Object(v) => Json::Object(v.into_iter().filter(|v| v.0 != "done").collect()),
                    v => v,
                });
            }
            if let Some(note) = reply.get("note").text() {
                emit(STD_ERROR_HANDLE, &format!("{note}\r\n"));
            } else if !reply.yes("wait") {
                show(&reply);
            }
        }
    }
}
fn talk(request: Json) -> Json {
    talk_until(&open(), request, &mut |_| ()).unwrap_or_else(|| exit(130))
}
fn ask(name: &str) -> Json {
    talk(object([("do", name.into())]))
}

// ---- words ----

fn exit_line(reply: &Json) -> String {
    let chosen = reply.get("exit");
    let (name, ip) = (chosen.str("name"), chosen.str("ip"));
    let name = if name.is_empty() || name == ip { ip.into() } else { format!("{name} ({ip})") };
    let blocked = if chosen.yes("blocked") { l("，公网流量已暂停", ". Internet traffic is paused") } else { "" };
    match chosen.str("state") {
        "none" => l("未使用", "None").into(),
        "on" => name,
        "share" => l("本机正在提供出口", "This device is an exit node").into(),
        "changed" | "revoked" => l("设备或授权已变更，请重新选择", "The device or its grant changed. Choose again").to_string() + blocked,
        _ if ip == "share" => l("本机出口，等待启用", "This device, waiting").into(),
        _ => name + l("，等待对方", ", waiting for the device") + blocked,
    }
}
fn device_line(d: &Json, what: &str) {
    let owner = d.str("owner");
    let owner = if owner.is_empty() { String::new() } else { l("  共享自 ", "  shared by ").to_string() + owner };
    put(format!("{:<15}  {:<24}  {:<8}  {what}{owner}", d.str("ip"), d.str("name"), d.str("os")));
}
fn show_status(reply: &Json) {
    let (state, user) = (reply.str("state"), reply.str("user"));
    let title = match state {
        "on" => l("已连接", "Connected"),
        "down" => l("已断开。运行 hahascale up 重新连接。", "Disconnected. Run hahascale up to reconnect."),
        "login" => l("正在等待浏览器确认登录", "Waiting for browser approval"),
        "waiting" | "connecting" => l("正在重连…", "Reconnecting…"),
        _ => l("未登录。运行 hahascale up 登录。", "Signed out. Run hahascale up to sign in."),
    };
    put(format!("{title}{}{user}", if user.is_empty() { "" } else { "  ·  " }));
    if state != "on" {
        return;
    }
    let adapter = if reply.yes("adapter") { "" } else { l("  （虚拟网卡未启用）", "  (adapter off)") };
    put(format!("IP        {}{adapter}", reply.str("ip")));
    put(format!("{}{}", l("出口节点  ", "Exit node "), exit_line(reply)));
    if reply.yes("shields") {
        put(l("拒绝连入  已开启", "Shields   up"));
    }
    let network = reply.get("network");
    let nets = |name: &str| network.items(name).iter().filter_map(Json::text).collect::<Vec<_>>().join(", ");
    let waiting: Vec<_> = network.items("offered").iter().filter(|v| !network.items("shared").contains(v)).filter_map(Json::text).collect();
    for (title, value) in [
        (l("共享子网  ", "Sharing   "), nets("shared")),
        (l("等待批准  ", "Waiting   "), waiting.join(", ")),
        (l("可用子网  ", "Subnets   "), nets("used")),
    ] {
        if !value.is_empty() {
            put(format!("{title}{value}"));
        }
    }
    if network.yes("failed") {
        put(l("设备名或子网未能完全启用，请重新开启虚拟网卡。", "Device names or subnets are not fully on. Turn the adapter off and on."));
    }
    offers::show_status(reply);
    put("");
    let mut rows = reply.items("devices").to_vec();
    rows.sort_by_key(|d| (!d.yes("me"), !d.str("owner").is_empty(), !d.yes("online"), d.str("name").to_lowercase()));
    for d in &rows {
        device_line(d, if d.yes("me") { l("本机", "this device") } else if d.yes("online") { d.str("path") } else { l("离线", "offline") });
    }
}
fn show_code(reply: &Json) {
    put(format!("{}\n\n    {}\n", l("请在任意设备的浏览器打开：", "Open this page in a browser on any device:"), reply.str("url")));
    put(format!("{}\n\n    {}\n", l("登录后输入这个登录码并允许：", "Sign in, enter this code and approve:"), reply.str("code")));
    put(l("登录码 5 分钟内有效，请勿发给他人。正在等待…", "The code expires in 5 minutes. Keep it private. Waiting…"));
}

// ---- commands ----

/// The settings that up, login and set have in common.
fn settings(args: &Args) -> Vec<(String, Json)> {
    let share = args.text("advertise-exit-node") == Some("true");
    if share && args.text("exit-node").is_some_and(|v| !v.is_empty()) {
        stop(l("本机不能同时使用出口节点和提供出口节点。", "This device cannot use an exit node and be one at the same time."));
    }
    if args.text("hostname").is_some_and(|v| v.chars().count() > 48) {
        stop(l("设备名最多 48 个字符。", "Use up to 48 characters for the device name."));
    }
    let mut out = Vec::new();
    for Opt(name, _, kind, ..) in SETTINGS {
        // An exit in use ends anyway when this device becomes one.
        if matches!(*name, "accept-risk" | "yes") || *name == "exit-node" && share {
            continue;
        }
        if let Some(v) = args.text(name) {
            out.push((name.to_string(), if *kind == Switch { (v == "true").into() } else { v.into() }));
        }
    }
    out
}
fn chosen(set: &[(String, Json)]) -> bool {
    set.iter().any(|(n, v)| n == "exit-node" && v.text() != Some("") || n == "advertise-exit-node" && *v == Json::Bool(true))
}
/// An exit needs a moment to answer.
fn finish(mut reply: Json, chosen: bool) -> bool {
    let end = Instant::now() + Duration::from_secs(12);
    while chosen && matches!(reply.get("exit").str("state"), "wait" | "pending") && Instant::now() < end && !interrupted() {
        std::thread::sleep(Duration::from_millis(500));
        reply = ask("status");
    }
    show_status(&reply);
    true
}
fn up(args: &Args, login: bool) -> bool {
    let mut set = settings(args);
    if args.on("reset") {
        let exit = chosen(&set);
        let mut defaults: Vec<(&str, Json)> = vec![("exit-node-protocol", "auto".into()), ("direct-sharing", "off".into()), ("shields-up", false.into()), ("update-check", true.into()), ("auto-update", false.into()),
            ("accept-dns", true.into()), ("accept-routes", false.into()), ("advertise-routes", "".into()), ("advertise-connector", "".into()), ("report-posture", false.into()), ("ssh", false.into())];
        if !exit {
            defaults.extend([("exit-node", "".into()), ("advertise-exit-node", false.into()), ("adapter", false.into())]);
        }
        for (name, value) in defaults {
            if !set.iter().any(|v| v.0 == name) {
                set.push((name.into(), value));
            }
        }
    }
    if let Some(limit) = args.text("timeout").and_then(duration) {
        std::thread::spawn(move || {
            std::thread::sleep(limit);
            stop(l("等待超时。", "Timed out."));
        });
    }
    let chosen = chosen(&set);
    let request = object([("do", "up".into()), ("login", (login || args.on("force-reauth")).into()), ("set", Json::Object(set))]);
    let reply = talk_until(&open(), request, &mut show_code).unwrap_or_else(|| exit(130));
    finish(reply, chosen)
}
fn change(args: &Args) -> bool {
    let set = settings(args);
    if set.is_empty() {
        stop(l("请指定要更改的设置，见 hahascale set --help。", "Name a setting to change. See hahascale set --help."));
    }
    let chosen = chosen(&set);
    finish(talk(object([("do", "set".into()), ("set", Json::Object(set))])), chosen)
}
fn accounts(args: &Args) -> bool {
    let (what, target) = match (args.item(0), args.item(1)) {
        (Some("remove"), Some(account)) => ("forget", account),
        (Some("remove"), None) => stop(l("请指定账号。", "Name an account.")),
        (Some(target), None) if !args.on("list") => ("switch", target),
        _ => ("switch", ""),
    };
    let reply = talk(object([("do", what.into()), ("target", target.into())]));
    let rows = reply.items("accounts");
    if rows.is_empty() {
        put(l("没有已登录的账号。", "No accounts are signed in."));
    }
    for a in rows {
        put(format!("{}  {}{}", a.str("id"), a.str("name"), if a.yes("current") { " *" } else { "" }));
    }
    true
}
fn own(reply: &Json) -> Json {
    reply.items("devices").iter().find(|d| d.yes("me")).cloned().unwrap_or_default()
}
fn get(args: &Args) -> bool {
    let reply = ask("status");
    let chosen = reply.get("exit");
    let share = chosen.str("ip") == "share";
    let family = match chosen.get("family").int() {
        Some(4) => "ipv4",
        Some(6) => "ipv6",
        _ => "auto",
    };
    let network = reply.get("settings");
    let nets: Vec<_> = network.items("advertise-routes").iter().filter_map(Json::text).collect();
    let sites: Vec<_> = reply.get("extra").get("apps").items("own").iter().map(|v| v.str("domain")).collect();
    let rows: [(&str, Json); 15] = [
        ("accept-dns", network.get("accept-dns").clone()),
        ("accept-routes", network.get("accept-routes").clone()),
        ("adapter", reply.get("adapter_always").clone()),
        ("advertise-connector", sites.join(",").into()),
        ("advertise-exit-node", share.into()),
        ("advertise-routes", nets.join(",").into()),
        ("direct-sharing", reply.get("share").clone()),
        ("exit-node", if share { "" } else { chosen.str("ip") }.into()),
        ("exit-node-protocol", family.into()),
        ("hostname", own(&reply).str("name").into()),
        ("report-posture", network.get("report-posture").clone()),
        ("shields-up", reply.get("shields").clone()),
        ("ssh", network.get("ssh").clone()),
        ("update-check", reply.get("update_check").clone()),
        ("auto-update", reply.get("auto_update").clone()),
    ];
    let plain = |v: &Json| v.text().map_or_else(|| v.to_string(), Into::into);
    if let Some(name) = args.item(0).filter(|n| *n != "all") {
        let Some((_, value)) = rows.iter().find(|r| r.0 == name) else {
            stop(say!("没有这个设置：{}", "No such setting: {}", name));
        };
        if args.on("json") {
            put_json(value);
        } else {
            put(plain(value));
        }
    } else if args.on("json") {
        put_json(&object(rows));
    } else if args.on("set-flags") {
        put(rows.iter().map(|(k, v)| format!("--{k}={}", quoted(&plain(v)))).collect::<Vec<_>>().join(" "));
    } else {
        for (name, value) in &rows {
            put(format!("{name:<20} {}", plain(value)));
        }
    }
    true
}
/// One word for cmd and PowerShell. A device name has no double quotes worth keeping.
fn quoted(value: &str) -> String {
    if value.chars().all(|c| c.is_ascii_alphanumeric() || "-_.:/".contains(c)) {
        return value.into();
    }
    format!("\"{}\"", value.replace('"', ""))
}
fn status(args: &Args) -> bool {
    let mut reply = ask("status");
    if let Json::Object(fields) = &mut reply {
        for (_, rows) in fields.iter_mut().filter(|f| f.0 == "devices") {
            if let Json::List(rows) = rows {
                rows.retain(|d| if d.yes("me") { args.unless_off("self") } else { args.unless_off("peers") && (d.yes("online") || !args.on("active")) });
            }
        }
    }
    if args.on("json") {
        put_json(&reply);
    } else {
        show_status(&reply);
    }
    reply.str("state") == "on"
}
/// One row of the status by address or name.
fn device(reply: &Json, target: &str) -> Json {
    let target = target.to_lowercase();
    let found: Vec<_> = reply.items("devices").iter().filter(|d| ["ip", "ipv6", "name"].iter().any(|k| d.str(k).to_lowercase() == target)).collect();
    match found[..] {
        [one] => one.clone(),
        [] if reply.str("state") == "on" => stop(say!("没有找到设备：{}", "No such device: {}", target)),
        [] => stop(l("尚未连接。", "Not connected.")),
        _ => stop(l("有多台同名设备，请改用 IP。", "Several devices have this name. Use the IP address.")),
    }
}
fn ping(args: &Args) -> bool {
    let Ok(count) = args.text("c").unwrap_or("10").parse::<u32>() else {
        stop(l("次数无效。", "Invalid count."));
    };
    let until = args.unless_off("until-direct");
    let mut seen = object([]);
    let mut show = |reply: &Json| {
        let value = reply.get("ping");
        // The last answer may repeat the one before.
        if value.is_null() || value.get("sent") == seen.get("sent") {
            return;
        }
        let time = value.get("last").int().map_or(l("超时", "timeout").into(), |ms| format!("{ms} ms"));
        put(format!("{}  #{}  {time}  {}", value.str("ip"), value.get("sent"), value.str("path")));
        seen = value.clone();
    };
    let request = object([("do", "ping".into()), ("target", args.items[0].as_str().into()), ("count", i64::from(count).into()), ("until_direct", until.into())]);
    if let Some(reply) = talk_until(&open(), request, &mut show) {
        show(&reply);
    }
    let number = |key: &str| seen.get(key).int().unwrap_or(0);
    let (sent, received) = (number("sent"), number("received"));
    if sent == 0 {
        if !interrupted() {
            stop(l("没有收到结果，请重试。", "No result. Try again."));
        }
        return false;
    }
    let average = if received > 0 { say!("，平均 {} ms", ", average {} ms", number("average")) } else { String::new() };
    put(say!("成功 {} / {}", "{} of {} received", received, sent) + &average);
    if seen.yes("key_changed") {
        put(l("加密密钥已变化，互访已停止。请在 hahascale 窗口的设备详情中核对安全码。", "The encryption key changed, so the connection is stopped. Compare the safety code in the device details of the hahascale window."));
    } else if until && !seen.yes("direct") {
        put(l("未建立直连，正在使用中继。", "No direct connection. The relay is in use."));
    }
    received > 0
}
fn show_ip(args: &Args) -> bool {
    let reply = ask("status");
    if reply.str("ip").is_empty() {
        stop(l("尚未连接。", "Not connected."));
    }
    let row = device(&reply, args.item(0).unwrap_or(reply.str("ip")));
    let (v4, v6) = (row.str("ip"), row.str("ipv6"));
    if let Some(expected) = args.text("assert") {
        if expected != v4 && expected != v6 {
            stop(say!("IP 不一致：{}", "Different address: {}", v4));
        }
        return true;
    }
    let mut found: Vec<_> = [(v4, !args.on("6")), (v6, !args.on("4"))].into_iter().filter(|(ip, on)| *on && !ip.is_empty()).collect();
    if found.is_empty() {
        stop(l("没有这种地址。", "No such address."));
    }
    if args.on("1") {
        found.truncate(1);
    }
    found.iter().for_each(|(ip, _)| put(ip));
    true
}
fn whois(args: &Args) -> bool {
    let target = &args.items[0];
    let target = match target.rsplit_once(':') {
        Some((ip, _)) if !ip.contains(':') => ip,
        _ => target.trim_matches(['[', ']']),
    };
    let row = device(&ask("status"), target);
    if args.on("json") {
        put_json(&row);
        return true;
    }
    put(format!("{}{}", l("设备  ", "Device  "), row.str("name")));
    put(format!("IP    {}", format!("{}  {}", row.str("ip"), row.str("ipv6")).trim()));
    put(format!("{}{}", l("系统  ", "System  "), row.str("os")));
    let owner = row.str("owner");
    put(format!("{}{}", l("所有者  ", "Owner  "), if owner.is_empty() { l("当前账号", "this account") } else { owner }));
    if !row.str("safety").is_empty() {
        put(format!("{}{}", l("安全码  ", "Safety code  "), row.str("safety")));
        put(if row.yes("key_changed") {
            l("加密密钥已变化，互访已停止。请在 hahascale 窗口的设备详情中核对安全码。", "Its encryption key changed, so the connection is stopped. Compare the safety code in the device details of the hahascale window.")
        } else {
            l("端到端加密。另一台设备显示相同的安全码，就说明没有人冒充。", "End-to-end encrypted. If the other device shows the same code, nobody is impersonating it.")
        });
    }
    true
}
fn whoami(args: &Args) -> bool {
    let reply = ask("status");
    if reply.str("state") != "on" {
        stop(l("尚未连接。", "Not connected."));
    }
    let me = own(&reply);
    if args.on("json") {
        put_json(&object([("user", reply.get("user").clone()), ("id", me.get("id").clone()), ("name", me.get("name").clone()),
            ("ip", me.get("ip").clone()), ("ipv6", me.get("ipv6").clone()), ("os", me.get("os").clone())]));
        return true;
    }
    put(format!("{}{}", l("设备  ", "Device   "), me.str("name")));
    put(format!("{}{}", l("账号  ", "Account  "), reply.str("user")));
    put(format!("IP{}{}", l("    ", "       "), format!("{}  {}", reply.str("ip"), me.str("ipv6")).trim()));
    true
}
/// Until the connection and, if it is always on, the adapter are ready. Never starts the program.
fn wait(args: &Args) -> bool {
    let end = args.text("timeout").and_then(duration).map(|d| Instant::now() + d);
    loop {
        let reply = connect().ok().and_then(|p| talk_until(&p, object([("do", "status".into())]), &mut |_| ())).unwrap_or_default();
        if reply.str("state") == "on" && (reply.yes("adapter") || !reply.yes("adapter_always")) {
            return true;
        }
        if interrupted() {
            exit(130);
        }
        if end.is_some_and(|at| Instant::now() >= at) {
            stop(l("等待超时。", "Timed out."));
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}
fn exit_nodes(args: &Args) -> bool {
    let suggest = match args.item(0) {
        None | Some("list") => false,
        Some("suggest") => true,
        Some(_) => stop(l("用法：hahascale exit-node [list | suggest]", "Usage: hahascale exit-node [list | suggest]")),
    };
    let status = ask("status");
    let now = status.get("exit");
    if now.str("ip") == "share" {
        put(l("本机正在提供出口，此时不能查询其他出口。", "This device is an exit node, so it cannot look for others."));
        return true;
    }
    let reply = ask("exits");
    let rows = reply.items("exits");
    if suggest {
        // A direct path first, then a verified relay.
        let Some(best) = rows.iter().min_by_key(|d| (!d.yes("exit_direct"), !d.yes("direct"), !d.yes("relayed"))) else {
            stop(l("没有可用的出口节点。", "No exit nodes found."));
        };
        put(format!("{}{} ({})  {}", l("建议：", "Suggested: "), best.str("name"), best.str("ip"), best.str("path")));
        put(format!("{}{}", l("使用：hahascale set --exit-node=", "To use it: hahascale set --exit-node="), best.str("ip")));
        return true;
    }
    if rows.is_empty() {
        put(l("没有可用的出口节点。请在另一台设备上开启“本机出口”，或运行 hahascale set --advertise-exit-node。",
            "No exit nodes found. Turn on the exit on another device, or run hahascale set --advertise-exit-node there."));
        return true;
    }
    let filter = args.text("filter").unwrap_or_default().to_lowercase();
    let rows: Vec<_> = rows.iter().filter(|d| ["name", "ip", "os"].iter().any(|k| d.str(k).to_lowercase().contains(&filter))).collect();
    if rows.is_empty() {
        put(l("没有符合条件的出口节点。", "No exit node matches."));
        return true;
    }
    for d in rows {
        let used = d.str("ip") == now.str("ip") && now.str("state") == "on";
        device_line(d, if used { l("使用中", "in use") } else { d.str("path") });
    }
    put(format!("\n{}", l("使用：hahascale set --exit-node=设备", "To use one: hahascale set --exit-node=DEVICE")));
    true
}
fn netcheck(args: &Args) -> bool {
    let Some(every) = args.text("every").map(|v| duration(v).unwrap_or(Duration::from_secs(1))) else {
        return check_network(args);
    };
    loop {
        let good = check_network(args);
        let next = Instant::now() + every;
        while Instant::now() < next && !interrupted() {
            std::thread::sleep(Duration::from_millis(100));
        }
        if interrupted() {
            return good;
        }
        if args.text("format").is_none() {
            put("");
        }
    }
}
/// Milliseconds to an encrypted connection with the server over one protocol.
fn reach(v6: bool) -> Option<i64> {
    let to = (HOST, 443).to_socket_addrs().ok()?.find(|a| a.is_ipv6() == v6)?;
    let started = Instant::now();
    let limit = Duration::from_secs(5);
    tls::Tls::connect(TcpStream::connect_timeout(&to, limit).ok()?, HOST, limit).ok()?;
    Some(started.elapsed().as_millis() as i64)
}
fn check_network(args: &Args) -> bool {
    let six = std::thread::spawn(|| reach(true));
    let (four, six) = (reach(false), six.join().unwrap_or(None));
    // Works without the program too.
    let reply = connect().ok().and_then(|p| talk_until(&p, object([("do", "status".into())]), &mut |_| ())).unwrap_or_default();
    let count = |key: &str| reply.items("devices").iter().filter(|d| d.yes(key)).count() as i64;
    let udp = reply.get("udp");
    if args.text("format").is_some() {
        let number = |v: Option<i64>| v.map_or(Json::Null, Json::from);
        put_json(&object([("ipv4", number(four)), ("ipv6", number(six)), ("udp", udp.clone()), ("direct", count("direct").into()), ("relay", count("relayed").into())]));
        return true;
    }
    let show = |ms: Option<i64>| ms.map_or(l("不可用", "no").into(), |ms| format!("{ms} ms"));
    put(format!("{}{}", l("控制端 IPv4  ", "Server IPv4  "), show(four)));
    put(format!("{}{}", l("控制端 IPv6  ", "Server IPv6  "), show(six)));
    put(format!("UDP  {}", match udp {
        Json::Bool(true) => l("可用", "yes"),
        Json::Bool(false) => l("不可用，只能使用中继", "no, only the relay works"),
        _ => l("连接后才能检测", "known once connected"),
    }));
    if reply.str("state") == "on" {
        put(say!("直连设备 {} 台，中继设备 {} 台", "{} direct, {} relayed devices", count("direct"), count("relayed")));
    }
    four.is_some() || six.is_some()
}
fn data() -> PathBuf {
    std::env::var_os("LOCALAPPDATA").map(|p| PathBuf::from(p).join(FOLDER)).unwrap_or_default()
}
/// The choice of the window. See store.rs.
fn source() -> Source {
    Source::parse(&std::fs::read_to_string(data().join("update-source.txt")).unwrap_or_default())
}
fn confirm(question: &str) -> bool {
    emit(STD_OUTPUT_HANDLE, question);
    let mut answer = String::new();
    let _ = io::stdin().lock().read_line(&mut answer);
    matches!(answer.trim().to_lowercase().as_str(), "y" | "yes")
}
fn unavailable() -> ! {
    stop(l("暂时无法检查更新，请检查网络。", "Could not check for updates. Check your connection."))
}
fn update(args: &Args) -> bool {
    let source = args.text("source").map_or_else(source, Source::parse);
    let wanted = args.text("version").map(|v| v.trim_start_matches('v'));
    if wanted.is_some_and(|v| release::numbers(v).is_none()) {
        stop(l("版本号应为三个数字，例如 2.3.0。", "A version has three numbers, for example 2.3.0."));
    }
    let found = updates::look(source, wanted).unwrap_or_else(|| match wanted {
        Some(v) => stop(say!("找不到版本 {}，或暂时无法连接。只有 2.2.0 起的版本可以指定。", "Version {} was not found, or there is no connection. Versions from 2.2.0 on are available.", v)),
        None => unavailable(),
    });
    let (new, own) = (release::numbers(&found.version), release::numbers(VERSION));
    if new == own || wanted.is_none() && new < own {
        put(format!("{}{VERSION}", if wanted.is_some() { l("已经是版本 ", "Already installed: ") } else { l("已是最新版本 ", "Up to date: ") }));
        return true;
    }
    put(format!("{}{VERSION} → {}", if new < own { l("换回旧版：", "Older version: ") } else { l("可更新：", "Update: ") }, found.version));
    if args.on("dry-run") {
        return true;
    }
    if process::raised() || process::session(std::process::id()) == Some(0) {
        stop(l("请在桌面上的普通命令行窗口中更新，不要用管理员窗口。", "Update from a normal command prompt on the desktop, not as administrator."));
    }
    if !args.on("yes") && !confirm(l("更新会重启 hahascale，网络会短暂中断。继续？[y/N] ", "Updating restarts hahascale and briefly disconnects. Continue? [y/N] ")) {
        return false;
    }
    let root = program();
    put(l("正在下载…", "Downloading…"));
    match updates::install(&found, root.parent().unwrap_or(&root), &data(), |_| ()) {
        Ok(updates::Outcome::Started) => put(l("安装程序已打开，完成后 hahascale 会自动重启。", "The installer is open. hahascale restarts when it is done.")),
        Ok(updates::Outcome::Saved(path)) => put(say!("免安装版已保存，请退出 hahascale 后解压使用：{}", "The portable version was saved. Quit hahascale, then extract it: {}", path.display())),
        Err(e) => stop(e),
    }
    true
}
fn version(args: &Args) -> bool {
    let running = args.on("daemon").then(|| ask("status").str("version").to_owned());
    let latest = args.on("upstream").then(|| updates::look(source(), None).unwrap_or_else(|| unavailable()).version);
    if args.on("json") {
        let rows = [("version", Some(VERSION.to_owned())), ("upstream", latest), ("daemon", running)];
        put_json(&Json::Object(rows.into_iter().filter_map(|(k, v)| Some((k.to_owned(), v?.into()))).collect()));
        return true;
    }
    put(running.map_or(VERSION.into(), |v| format!("Client: {VERSION}\nDaemon: {v}")));
    if let Some(latest) = latest {
        put(format!("{}{latest}", l("最新版本  ", "Newest  ")));
    }
    true
}

fn wrong(text: String) -> i32 {
    emit(STD_ERROR_HANDLE, &format!("{text}\r\n"));
    2
}
fn run(argv: &[String]) -> i32 {
    let Some(name) = argv.first().map(String::as_str) else {
        launch("");
        return 0;
    };
    let find = |name: &str| ENTRIES.iter().find(|e| e.name == name);
    let name = match name {
        "help" | "-h" | "--help" | "-help" | "/?" => {
            help(argv.get(1).and_then(|n| find(n)));
            return 0;
        }
        "--version" | "-version" => "version",
        n => n,
    };
    let Some(entry) = find(name) else {
        return wrong(if OTHERS.contains(&name) {
            say!("Windows 版暂不支持 hahascale {}，未更改任何设置。", "hahascale {} is not supported on Windows yet. Nothing was changed.", name)
        } else {
            say!("没有这个命令：{}。见 hahascale help。", "Unknown command: {}. See hahascale help.", name)
        });
    };
    if name == "ssh" && !argv.get(1).is_some_and(|a| matches!(a.as_str(), "-h" | "--help")) {
        return offers::ssh(&argv[1..]); // The other words are for ssh.
    }
    match parse(entry, &argv[1..]) {
        Err(text) => wrong(text),
        Ok(None) => {
            help(Some(entry));
            0
        }
        Ok(Some(args)) => {
            let good = (entry.run)(&args);
            if interrupted() { 130 } else { i32::from(!good) }
        }
    }
}
/// The shared code has its own texts.
fn language_changed(english: bool) {
    hahascale_serve::text::speak_chinese(!english);
}
fn main() {
    // SAFETY: a constant flag and a handler that only stores to an atomic.
    unsafe {
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
        SetConsoleCtrlHandler(Some(on_interrupt), 1);
    }
    let folder = std::env::var_os("LOCALAPPDATA").map(|p| PathBuf::from(p).join(FOLDER)).filter(|p| p.is_absolute());
    lang::load(folder.as_deref());
    let argv: Vec<String> = std::env::args_os().skip(1).map(|v| v.to_string_lossy().into_owned()).collect();
    exit(run(&argv));
}

#[cfg(test)]
mod tests {
    use super::*;
    fn read(line: &str) -> Result<Option<Args>, String> {
        let words: Vec<String> = line.split(' ').map(Into::into).collect();
        parse(ENTRIES.iter().find(|e| e.name == words[0]).unwrap(), &words[1..])
    }
    #[test]
    fn options_read_as_on_linux() {
        let a = read("up --exit-node nas -shields-up=false --advertise-exit-node false --adapter --yes").unwrap().unwrap();
        assert_eq!((a.text("exit-node"), a.text("shields-up"), a.text("advertise-exit-node")), (Some("nas"), Some("false"), Some("false")));
        assert!(a.on("adapter") && a.on("yes") && a.items.is_empty());
        let set = settings(&a);
        assert!(chosen(&set) && set.len() == 4 && set.iter().any(|v| *v == ("adapter".into(), true.into())), "{set:?}");
        let a = read("set --exit-node= --exit-node-protocol ipv4").unwrap().unwrap();
        assert!(a.text("exit-node") == Some("") && !chosen(&settings(&a)));
        let a = read("ping -c 3 nas").unwrap().unwrap();
        assert!(a.text("c") == Some("3") && a.items == ["nas"] && a.unless_off("until-direct"));
        assert_eq!(read("ip -4 -1").unwrap().unwrap().values.len(), 2);
        assert_eq!(read("set --help"), Ok(None));
        for bad in ["ping", "down now", "set --exit-node", "set --exit-node-protocol tcp", "set --adapter=perhaps", "status --nothing", "up --auth-key x", "set --operator me"] {
            assert!(read(bad).is_err(), "{bad}");
        }
        assert!(read("set --webclient").unwrap_err().contains("--webclient"));
    }
    #[test]
    fn mistakes_never_reach_the_program() {
        for (line, code) in [("funnel 80", 2), ("cert a b", 2), ("nothing", 2), ("set --what", 2), ("help", 0), ("up --help", 0), ("version", 0)] {
            assert_eq!(run(&line.split(' ').map(Into::into).collect::<Vec<_>>()), code, "{line}");
        }
    }
    #[test]
    fn names_are_known_once() {
        for (i, e) in ENTRIES.iter().enumerate() {
            assert!(!OTHERS.contains(&e.name) && ENTRIES[..i].iter().all(|o| o.name != e.name), "{}", e.name);
            let names: Vec<_> = e.options.iter().copied().flatten().map(|o| o.0).collect();
            assert!(names.iter().enumerate().all(|(i, n)| !names[..i].contains(n) && !REFUSED.contains(n)), "{}", e.name);
        }
    }
    #[test]
    fn json_survives_every_code_page() {
        let mut out = String::new();
        pretty(&Json::parse(r#"{"a":[1,"设备😀"],"b":{},"c":[]}"#).unwrap(), 0, &mut out);
        assert_eq!(out, "{\n  \"a\": [\n    1,\n    \"设备😀\"\n  ],\n  \"b\": {},\n  \"c\": []\n}");
        let text = ascii(&out);
        assert!(text.is_ascii() && Json::parse(&text) == Json::parse(&out));
        assert_eq!(quoted("办公室 pc"), "\"办公室 pc\"");
    }
}
