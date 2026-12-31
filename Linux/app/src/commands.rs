//! The command line, with the names and options that Tailscale uses. Talks to the background service.
use crate::{
    api::{self, Control, Fail, Flag, Pair, LARGEST, VERSION},
    core::Route,
    extras::SWITCHES,
    extra, offers,
    peer::{self, Refused},
    probe, say,
    service::{socket_path, Lines},
    session::site_device_page,
    system::receive_descriptor,
    text::{self, L},
};
use hahascale_core::pair::Pair as Sealed;
use hahascale_serve::release::{self, Source};
use serde_json::{json, Map, Value};
use std::{
    env, fs,
    io::{self, IsTerminal, Seek, Write},
    os::unix::{fs::OpenOptionsExt, net::UnixStream, process::CommandExt},
    path::{Path, PathBuf},
    process::{exit, Command, ExitCode, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

const UNIT: &str = "hahascaled.service";
/// Known from Tailscale, and refused by name so that no script believes it worked.
const REFUSED: [&str; 2] = ["login-server", "relay-server-port"];

pub(crate) fn stop(message: impl AsRef<str>) -> ! {
    eprintln!("{}", message.as_ref());
    exit(1)
}

// -- options -----------------------------------------------------------------
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Kind {
    /// Present or absent.
    Flag,
    /// true if named alone, or --name=false.
    Switch,
    /// One of these, or "true" if named alone.
    Maybe(&'static [&'static str]),
    /// Any text. The description of the value is shown in the help.
    Text(&'static str, &'static str),
    One(&'static [&'static str]),
}
/// Name, other names, kind, and the help in Chinese and English.
pub(crate) struct Opt(pub &'static str, pub &'static str, pub Kind, pub &'static str, pub &'static str);
pub(crate) struct Entry {
    pub name: &'static str,
    zh: &'static str,
    en: &'static str,
    /// Shown after the name, in Chinese and English.
    items: (&'static str, &'static str),
    /// Fewest and most plain arguments.
    count: (usize, usize),
    pub options: &'static [&'static [Opt]],
    /// Plain arguments with a fixed name, for the completion of a shell.
    pub words: &'static [&'static str],
}
use Kind::{One, Switch, Text};

const SETTINGS: &[Opt] = &[
    Opt("exit-node", "", Text("设备", "DEVICE"), "整机使用这台设备的公网出口，填 IP 或名称，留空停用", "send internet traffic through this device, by IP or name. Empty stops it"),
    Opt("advertise-exit-node", "", Switch, "把本机用作出口节点", "offer this device as an exit node"),
    Opt("hostname", "", Text("名称", "NAME"), "本机在设备列表中的名称", "the name of this device in the device list"),
    Opt("operator", "", Text("用户", "USER"), "允许这个系统用户免 sudo 操作", "let this system user run hahascale without sudo"),
    Opt("exit-node-protocol", "", One(&["auto", "ipv4", "ipv6"]), "出口使用的协议", "protocols for the exit"),
    Opt("direct-sharing", "", One(&["off", "once", "always"]), "与其他账号的设备直连", "direct connections with devices of other accounts"),
    Opt("adapter", "", Switch, "虚拟网卡，关闭后其他应用不能访问私人网络", "the virtual adapter. Without it, other apps cannot reach the network"),
    Opt("shields-up", "", Switch, "拒绝其他设备主动连入本机", "refuse connections that other devices open to this one"),
    Opt("auto-update", "", Switch, "每天检查并自动更新", "check every day and update by itself"),
    Opt("accept-dns", "", Switch, "让本机能用设备名访问其他设备，默认开启", "reach other devices by name on this computer, on by default"),
    Opt("accept-routes", "", Switch, "使用其他设备共享的子网，默认关闭", "use the subnets that other devices share, off by default"),
    Opt("advertise-routes", "", Text("网段", "SUBNETS"), "把本机所在的内网共享给其他设备，用逗号分隔，例如 192.168.1.0/24。需在用户中心批准，留空停止", "share local subnets with the other devices, separated by commas, for example 192.168.1.0/24. Approve them in the user center. Empty stops it"),
    Opt("advertise-connector", "", Text("域名", "DOMAINS"), "让其他设备经本机访问这些网站，用逗号分隔，例如 example.com。对方需开启 --accept-routes，留空停止", "let the other devices reach these sites through this one, separated by commas, for example example.com. They need --accept-routes. Empty stops it"),
    Opt("snat-subnet-routes", "", Switch, "访问共享的子网时显示为本机的地址，默认开启", "hide the devices behind this one in a shared subnet, on by default"),
    Opt("stateful-filtering", "", Switch, "共享的子网里的电脑不能主动连接其他设备，默认开启", "computers in a shared subnet cannot begin connections to the devices, on by default"),
    Opt("netfilter-mode", "", One(&["on", "nodivert", "off"]), "防火墙规则：on 自动管理，nodivert 只建立规则链、由你自己引用，off 完全不碰", "firewall rules: on manages them, nodivert only makes the chains for your own rules to use, off leaves the firewall alone"),
    Opt("report-posture", "", Switch, "把本机的序列号显示在用户中心，默认关闭", "show the serial number of this computer in the user center, off by default"),
    Opt("exit-node-allow-lan-access", "", Switch, "使用出口时仍可访问本地局域网，总是开启", "keep the local network reachable while an exit is in use. Always on"),
    Opt("ssh", "", Switch, "同账号的设备可免密码登录本机，默认不含 root。谁能登录哪些用户在用户中心的访问控制中设置。需要 sudo", "let the devices of this account sign in here without a password, except as root. Set who may sign in as whom under Access control in the user center. Needs sudo"),
    Opt("webclient", "", Switch, "其他设备可在浏览器查看本机状态，端口 5252", "show the state of this device to the others in a browser, on port 5252"),
    Opt("advertise-tags", "", Text("标签", "TAGS"), "本机的标签，用逗号分隔，例如 tag:server。留空清除", "tags of this device, separated by commas, for example tag:server. Empty removes them"),
    Opt("nickname", "", Text("昵称", "NAME"), "这个账号在 switch 中的昵称", "a name for this account in switch"),
    Opt("update-check", "", Switch, "每天检查新版本并在 status 中提示，默认开启", "look for a new version every day and mention it in status, on by default"),
    Opt("accept-risk", "", One(&["lose-ssh", "all"]), "同 --yes", "same as --yes"),
    Opt("yes", "", Kind::Flag, "不再提示 SSH 可能断开", "accept that SSH may disconnect"),
];
const JSON: &[Opt] = &[Opt("json", "", Kind::Flag, "输出 JSON", "print JSON")];
const TIMEOUT: &[Opt] = &[Opt("timeout", "", Text("时长", "DURATION"), "最长等待时间，例如 30s，默认不限", "longest wait, for example 30s. No limit by default")];
const LOGIN: &[Opt] = &[Opt("auth-key", "authkey", Text("密钥", "KEY"), "用用户中心的授权密钥登录，不需要浏览器。file:路径 表示从文件读取", "sign in with an auth key of the user center instead of a browser. file:PATH reads it from a file"),
    Opt("qr", "", Kind::Flag, "登录时显示网址的二维码", "show the address for the sign-in as a QR code")];
const NONE: (&str, &str) = ("", "");
pub(crate) const ENTRIES: &[Entry] = &[
    Entry { name: "up", zh: "登录并连接，之后在后台保持连接", en: "sign in, connect and stay connected in the background", items: NONE, count: (0, 0),
        options: &[SETTINGS, LOGIN, TIMEOUT, &[Opt("force-reauth", "", Kind::Flag, "重新登录", "sign in again"),
            Opt("reset", "", Kind::Flag, "没有写出的设置恢复默认", "return settings that are not named to their defaults")]], words: &[] },
    Entry { name: "down", zh: "断开连接，保留登录", en: "disconnect and stay signed in", items: NONE, count: (0, 0), options: &[], words: &[] },
    Entry { name: "login", zh: "登录另一个账号，原账号可用 switch 切回", en: "sign in to another account. switch returns to the first", items: NONE, count: (0, 0), options: &[SETTINGS, LOGIN, TIMEOUT], words: &[] },
    Entry { name: "logout", zh: "断开并退出登录", en: "disconnect and sign out", items: NONE, count: (0, 0), options: &[], words: &[] },
    Entry { name: "switch", zh: "切换已登录的账号", en: "change to another signed-in account", items: ("[账号 | remove 账号]", "[ACCOUNT | remove ACCOUNT]"), count: (0, 2),
        options: &[&[Opt("list", "", Kind::Flag, "列出账号", "list the accounts")]], words: &["remove"] },
    Entry { name: "set", zh: "更改设置", en: "change settings", items: NONE, count: (0, 0), options: &[SETTINGS], words: &[] },
    Entry { name: "status", zh: "查看连接和设备", en: "show the connection and devices", items: NONE, count: (0, 0),
        options: &[JSON, &[Opt("active", "", Kind::Flag, "只显示在线设备", "show online devices only"),
            Opt("peers", "", Switch, "显示其他设备", "show other devices"), Opt("self", "", Switch, "显示本机", "show this device")]], words: &[] },
    Entry { name: "ping", zh: "测试到一台设备的延迟和路径", en: "measure the delay and path to a device", items: ("设备", "DEVICE"), count: (1, 1),
        options: &[&[Opt("c", "count", Text("N", "N"), "最多次数，默认 10，0 表示持续", "most attempts, 10 by default, 0 for no limit"),
            Opt("until-direct", "", Switch, "建立直连后停止，默认开启", "stop once the connection is direct, on by default"),
            Opt("icmp", "", Kind::Flag, "改用 ICMP，与系统的 ping 相同", "use ICMP, like the ping of the system"),
            Opt("peerapi", "", Kind::Flag, "改为测试对方的收文件端口", "test the port for files of the device instead"),
            Opt("tsmp", "", Kind::Flag, "仅 Tailscale 有", "exists in Tailscale only"),
            Opt("size", "", Text("字节", "BYTES"), "与 --icmp 一起使用：数据大小，默认 56，最大 1232", "with --icmp: bytes of data, 56 by default, up to 1232"),
            Opt("timeout", "", Text("时长", "DURATION"), "与 --icmp 或 --peerapi 一起使用：每次最长等待时间，默认 5s", "with --icmp or --peerapi: longest wait for each attempt, 5s by default"),
            Opt("verbose", "", Kind::Flag, "先显示设备的名称、地址和版本", "first show the name, addresses and version of the device")]], words: &[] },
    Entry { name: "ip", zh: "显示私网 IP", en: "print private IP addresses", items: ("[设备]", "[DEVICE]"), count: (0, 1),
        options: &[&[Opt("4", "", Kind::Flag, "只显示 IPv4", "IPv4 only"), Opt("6", "", Kind::Flag, "只显示 IPv6", "IPv6 only"),
            Opt("1", "", Kind::Flag, "只显示一个", "one address only"),
            Opt("assert", "", Text("IP", "IP"), "与此 IP 不同时返回错误", "fail unless this is the address")]], words: &[] },
    Entry { name: "exit-node", zh: "列出可用的出口节点", en: "list the available exit nodes", items: ("[list | suggest]", "[list | suggest]"), count: (0, 1),
        options: &[&[Opt("filter", "", Text("文字", "TEXT"), "list：只列出名称、地址或系统含有这些文字的设备", "list: only devices with this text in the name, address or system")]], words: &["list", "suggest"] },
    Entry { name: "whois", zh: "查看一个私网 IP 属于谁", en: "show who a private IP belongs to", items: ("IP", "IP"), count: (1, 1), options: &[JSON], words: &[] },
    Entry { name: "trust", zh: "设备的加密密钥变化后，核对安全码并重新信任", en: "after the encryption key of a device changed, compare the safety code and trust it again", items: ("设备", "DEVICE"), count: (1, 1),
        options: &[&[Opt("yes", "", Kind::Flag, "不再询问", "do not ask")]], words: &[] },
    Entry { name: "netcheck", zh: "检查本机网络", en: "check the network of this computer", items: NONE, count: (0, 0),
        options: &[&[Opt("format", "", One(&["json"]), "输出 JSON", "print JSON"),
            Opt("every", "", Text("时长", "DURATION"), "每隔这段时间再检查一次，例如 30s，按 Ctrl+C 停止", "check again after this time, for example 30s, until Ctrl+C")]], words: &[] },
    Entry { name: "file", zh: "向设备直接发文件，或用配对码互传", en: "send files to a device, or with a pairing code",
        items: ("cp 文件… [设备:|配对码:] | get [配对码] 目录", "cp FILE… [DEVICE:|CODE:] | get [CODE] FOLDER"), count: (1, usize::MAX),
        options: &[&[Opt("targets", "", Kind::Flag, "cp：列出可接收的设备", "cp: list the devices that can receive"),
            Opt("name", "", Text("文件名", "NAME"), "cp：对方看到的文件名，用 - 发送标准输入时必填", "cp: name for the other device, needed to send - (standard input)"),
            Opt("pair", "", Kind::Flag, "get：显示配对码，等另一台设备发送", "get: show a pairing code and wait for the other device"),
            Opt("wait", "", Kind::Flag, "get：没有文件时等到收到为止", "get: wait for a file if there is none"),
            Opt("loop", "", Kind::Flag, "get：不断接收，按 Ctrl+C 停止", "get: keep receiving until Ctrl+C"),
            Opt("conflict", "", One(&["skip", "overwrite", "rename"]), "接收时同名文件的处理，默认跳过", "for existing files when receiving, skip by default")]], words: &["cp", "get"] },
    Entry { name: "version", zh: "显示版本", en: "print the version", items: NONE, count: (0, 0),
        options: &[JSON, &[Opt("daemon", "", Kind::Flag, "同时显示后台服务的版本", "include the background service"),
            Opt("upstream", "", Kind::Flag, "同时显示最新版本", "include the newest version")]], words: &[] },
    Entry { name: "update", zh: "更新 hahascale，或换成指定的版本", en: "update hahascale, or change to a given version", items: NONE, count: (0, 0),
        options: &[&[Opt("version", "", Text("版本", "VERSION"), "安装这个版本，例如 2.3.0，可以是旧版", "install this version, for example 2.3.0, also an older one"),
            Opt("source", "", One(&["site", "github"]), "下载来源：官网或 GitHub，默认官网", "where to download: the official website or GitHub, by default the website"),
            Opt("dry-run", "", Kind::Flag, "只检查，不更新", "check only"), Opt("yes", "", Kind::Flag, "不再询问", "do not ask")]], words: &[] },
    Entry { name: "service", zh: "在前台运行后台服务，供启动管理器使用", en: "run the service in the foreground, for init systems", items: NONE, count: (0, 0),
        options: &[&[Opt("enable", "", Kind::Flag, "在后台启动，并允许当前用户操作", "start it in the background and let the current user control it")]], words: &[] },
    Entry { name: "get", zh: "查看当前设置", en: "show the current settings", items: ("[设置]", "[SETTING]"), count: (0, 1),
        options: &[JSON, &[Opt("set-flags", "", Kind::Flag, "输出成 set 命令的选项", "print them as options for set")]], words: &[] },
    Entry { name: "whoami", zh: "查看本机的账号和地址", en: "show the account and address of this device", items: NONE, count: (0, 0), options: &[JSON], words: &[] },
    Entry { name: "wait", zh: "等到连接就绪，供脚本使用", en: "wait until connected, for scripts", items: NONE, count: (0, 0),
        options: &[TIMEOUT], words: &[] },
    Entry { name: "nc", zh: "连接一台设备的端口，用标准输入输出传数据", en: "connect the standard streams to a port of a device", items: ("设备 端口", "DEVICE PORT"), count: (2, 2), options: &[], words: &[] },
    Entry { name: "ssh", zh: "用系统的 ssh 登录一台设备", en: "sign in to a device with the ssh of this system", items: ("[用户@]设备 [ssh 的参数]", "[USER@]DEVICE [ARGUMENTS FOR SSH]"), count: (0, usize::MAX), options: &[], words: &[] },
    Entry { name: "serve", zh: "把本机的端口、网页或文件夹给同账号的设备访问", en: "offer a port, page or folder of this computer to the devices of this account",
        items: ("[目标 [off] | status | reset]", "[TARGET [off] | status | reset]"), count: (0, 2),
        options: &[&[Opt("bg", "", Kind::Flag, "在后台一直提供，重启后仍有效", "keep it after this command and after a restart"),
            Opt("http", "", Text("端口", "PORT"), "其他设备访问的端口，默认 80", "the port for the other devices, 80 by default"),
            Opt("tcp", "", Text("端口", "PORT"), "原样转发 TCP，例如 --tcp=5432 5432", "forward plain TCP, for example --tcp=5432 5432"),
            Opt("set-path", "", Text("路径", "PATH"), "放在这个路径下，默认 /", "serve under this path, / by default"),
            Opt("https", "", Text("端口", "PORT"), "用 HTTPS 提供，例如 --https=443。证书由本机生成，浏览器会提示。用 hahascale cert 可申请受信任的证书", "serve with HTTPS, for example --https=443. This device makes the certificate, so a browser warns. hahascale cert gets one that browsers trust"),
            Opt("tls-terminated-tcp", "", Text("端口", "PORT"), "对外是 TLS，转给本机的是普通 TCP", "TLS on the outside, plain TCP to this computer"),
            Opt("yes", "", Kind::Flag, "不再询问", "do not ask")], JSON], words: &["status", "reset", "off"] },
    Entry { name: "cert", zh: "为本机申请公开信任的 HTTPS 证书", en: "get a publicly trusted HTTPS certificate for this device", items: ("[名称 | off]", "[NAME | off]"), count: (0, 1),
        options: &[&[Opt("cert-file", "", Text("文件", "FILE"), "证书保存到这个文件，- 表示输出", "write the certificate to this file, - prints it"),
            Opt("key-file", "", Text("文件", "FILE"), "私钥保存到这个文件，- 表示输出", "write the private key to this file, - prints it")]], words: &["off"] },
    Entry { name: "funnel", zh: "给本机的一个端口一个公开地址，没有 hahascale 的人也能访问", en: "give a port of this computer a public address, for people without hahascale",
        items: ("[目标 | status | allow | deny | on 名称 | off 名称 | remove 名称 | rename 名称 新名称 | reset]", "[TARGET | status | allow | deny | on NAME | off NAME | remove NAME | rename NAME NEW | reset]"), count: (0, 3),
        options: &[&[Opt("bg", "", Kind::Flag, "在后台一直开放，重启后仍有效", "keep it after this command and after a restart"),
            Opt("tcp", "", Kind::Flag, "转发 TCP，例如 Minecraft Java 版：--tcp 25565", "forward TCP, for example Minecraft Java Edition: --tcp 25565"),
            Opt("udp", "", Kind::Flag, "转发 UDP，例如 Minecraft 基岩版：--udp 19132", "forward UDP, for example Minecraft Bedrock Edition: --udp 19132"),
            Opt("name", "", Text("名称", "NAME"), "地址开头的名称，默认随机", "the first part of the address, random by default"),
            Opt("yes", "", Kind::Flag, "不再询问", "do not ask")], JSON], words: &["status", "allow", "deny", "on", "off", "remove", "rename", "reset"] },
    Entry { name: "drive", zh: "把文件夹共享给同账号的设备，可在文件管理器中打开", en: "share folders with the devices of this account, for their file managers",
        items: ("[list | share 名称 路径 | rename 旧名称 新名称 | unshare 名称]", "[list | share NAME PATH | rename OLD NEW | unshare NAME]"), count: (0, 3), options: &[JSON], words: &["list", "share", "rename", "unshare"] },
    Entry { name: "appc-routes", zh: "查看经其他设备访问的网站及其地址", en: "show the sites reached through other devices, with their addresses", items: NONE, count: (0, 0), options: &[JSON], words: &[] },
    Entry { name: "lock", zh: "设备锁：只有你签过名的设备才能互访", en: "the lock: only devices that you signed can connect",
        items: ("[status | init 密钥… | sign 设备 | add 密钥… | remove 密钥… | disable 解除密钥]", "[status | init KEY… | sign DEVICE | add KEY… | remove KEY… | disable SECRET]"), count: (0, 17),
        options: &[JSON, &[Opt("yes", "", Kind::Flag, "不再询问", "do not ask")]], words: &["status", "init", "sign", "add", "remove", "disable"] },
    Entry { name: "approve", zh: "查看并批准用户中心的请求", en: "look at and approve what the user center asks for", items: NONE, count: (0, 0),
        options: &[&[Opt("yes", "", Kind::Flag, "全部批准，不再询问", "approve everything without a question"), Opt("deny", "", Kind::Flag, "全部拒绝", "refuse everything")]], words: &[] },
    Entry { name: "web", zh: "在本机浏览器中查看和控制 hahascale", en: "look at and control hahascale in a browser on this computer", items: NONE, count: (0, 0),
        options: &[&[Opt("listen", "", Text("地址", "ADDRESS"), "监听地址，默认 localhost:8088", "where to listen, localhost:8088 by default"),
            Opt("readonly", "", Kind::Flag, "只能查看", "only look")]], words: &[] },
    Entry { name: "dns", zh: "查看设备名解析，或查询一个名称", en: "show the names of the devices, or look one up", items: ("[status | query 名称 [类型]]", "[status | query NAME [TYPE]]"), count: (0, 3), options: &[JSON], words: &["status", "query"] },
    Entry { name: "syspolicy", zh: "查看或重新读取系统管理员固定的设置", en: "show or read again the settings that the administrator fixed", items: ("[list | reload]", "[list | reload]"), count: (0, 1), options: &[JSON], words: &["list", "reload"] },
    Entry { name: "metrics", zh: "输出连接和流量统计", en: "print counters of the connection", items: ("[print | write 文件]", "[print | write FILE]"), count: (0, 2), options: &[], words: &["print", "write"] },
    Entry { name: "bugreport", zh: "在当前目录生成诊断报告，不会上传", en: "write a report to this folder. Nothing is uploaded", items: NONE, count: (0, 0), options: &[], words: &[] },
    Entry { name: "systray", zh: "启动托盘图标", en: "start the tray icon", items: NONE, count: (0, 0), options: &[], words: &[] },
    Entry { name: "configure", zh: "设置托盘图标随桌面启动，或为 kubectl 写配置", en: "start the tray icon with the desktop, or write a configuration for kubectl", items: ("systray | kubeconfig 设备", "systray | kubeconfig DEVICE"), count: (1, 2),
        options: &[&[Opt("from", "", Text("文件", "FILE"), "kubeconfig：从集群设备复制来的配置文件", "kubeconfig: the file that you copied from the device of the cluster"),
            Opt("enable-startup", "", Kind::Maybe(&["true", "false", "freedesktop", "systemd"]), "登录桌面后自动启动", "start with the desktop")]], words: &["systray", "kubeconfig"] },
    Entry { name: "completion", zh: "输出命令补全脚本", en: "print a completion script", items: ("bash|zsh|fish|powershell", "bash|zsh|fish|powershell"), count: (1, 1), options: &[], words: &["bash", "zsh", "fish", "powershell"] },
    Entry { name: "licenses", zh: "查看第三方组件许可", en: "show the licenses of third-party components", items: NONE, count: (0, 0), options: &[], words: &[] },
];

#[derive(Debug, Default, PartialEq)]
pub(crate) struct Args {
    values: Vec<(&'static str, String)>,
    pub items: Vec<String>,
}
impl Args {
    pub fn text(&self, name: &str) -> Option<&str> {
        self.values.iter().rev().find(|v| v.0 == name).map(|v| v.1.as_str())
    }
    pub fn on(&self, name: &str) -> bool {
        self.text(name) == Some("true")
    }
    pub fn unless_off(&self, name: &str) -> bool {
        self.text(name) != Some("false")
    }
    pub fn item(&self, n: usize) -> Option<&str> {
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
        if REFUSED.contains(&name) {
            return Err(say!("--{}：暂不支持，未更改任何设置。", "--{} is not supported. Nothing was changed.", name));
        }
        let mut known = entry.options.iter().copied().flatten();
        let Some(option) = known.find(|o| o.0 == name || !name.is_empty() && o.1 == name) else {
            return Err(say!("没有这个选项：{}", "Unknown option: {}", word));
        };
        let value = match option.2 {
            Kind::Flag | Kind::Switch => {
                let next = || rest.next_if(|v| option.2 == Kind::Switch && boolean(v).is_some()).cloned();
                let value = value.or_else(next).unwrap_or_else(|| "true".into());
                boolean(&value).map(|v| v.to_string())
            }
            Kind::Maybe(choices) => {
                let next = || rest.next_if(|v| choices.contains(&v.as_str())).cloned();
                value.or_else(next).or_else(|| Some("true".into())).filter(|v| choices.contains(&v.as_str()))
            }
            Kind::Text(..) => value.or_else(|| rest.next().cloned()),
            Kind::One(choices) => value
                .or_else(|| rest.next().cloned())
                .filter(|v| choices.contains(&v.as_str())),
        };
        let Some(value) = value else {
            return Err(say!("--{} 的值无效。见 hahascale {} --help。", "Invalid value for --{}. See hahascale {} --help.", option.0, entry.name));
        };
        args.values.push((option.0, value));
    }
    if !(entry.count.0..=entry.count.1).contains(&args.items.len()) {
        return Err(say!("用法：hahascale {} {}", "Usage: hahascale {} {}", entry.name, L(entry.items.0, entry.items.1)));
    }
    Ok(Some(args))
}

fn help(entry: Option<&Entry>) {
    let Some(entry) = entry else {
        println!("hahascale {VERSION}\n\n{}\n", L("用法：hahascale 命令 [选项]", "Usage: hahascale COMMAND [OPTIONS]"));
        for e in ENTRIES {
            println!("  {:<11}{}", e.name, L(e.zh, e.en));
        }
        println!("\n{}", L("不带命令时打开桌面窗口。查看命令的选项：hahascale 命令 --help",
            "Without a command, the desktop window opens. For the options of a command: hahascale COMMAND --help"));
        return;
    };
    println!("{}\n", L(entry.zh, entry.en));
    println!("{}hahascale {} {}", L("用法：", "Usage: "), entry.name, L(entry.items.0, entry.items.1));
    for o in entry.options.iter().copied().flatten() {
        let dashes = |name: &str| if name.len() == 1 { format!("-{name}") } else { format!("--{name}") };
        let mut names = dashes(o.0);
        if !o.1.is_empty() {
            names += &format!(", {}", dashes(o.1));
        }
        names += &match o.2 {
            Kind::Flag => String::new(),
            Switch => "[=true|false]".into(),
            Kind::Maybe(choices) => format!("[={}]", choices.join("|")),
            Text(zh, en) => format!(" {}", L(zh, en)),
            One(choices) => format!(" {}", choices.join("|")),
        };
        println!("  {names}\n        {}", L(o.3, o.4));
    }
}

// -- service -----------------------------------------------------------------
pub fn connect() -> io::Result<UnixStream> {
    UnixStream::connect(socket_path())
}
fn quiet(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}
pub(crate) fn open_service(begin: bool) -> UnixStream {
    match connect() {
        Ok(link) => return link,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            stop(L("需要管理员权限，请在命令前加 sudo。", "Permission denied. Use sudo."))
        }
        Err(_) => {}
    }
    if !begin {
        stop(L("后台服务没有运行。先运行 sudo hahascale up。", "The background service is not running. Run sudo hahascale up first."));
    }
    if text::uid() != 0 {
        stop(L("需要管理员权限，请运行 sudo hahascale up。", "Permission denied. Run sudo hahascale up."));
    }
    start_service();
    for _ in 0..100 {
        if let Ok(link) = connect() {
            return link;
        }
        thread::sleep(Duration::from_millis(100));
    }
    stop(L("后台服务没有响应。运行 sudo hahascale service 可查看原因。", "The background service does not answer. Run sudo hahascale service to see why."))
}

/// Now and after every start of the system. Without a known init system it runs only until then.
fn start_service() {
    if Path::new("/run/systemd/system").is_dir() {
        if !quiet("systemctl", &["enable", "--now", UNIT]) {
            stop(L("无法启动后台服务。详情见 systemctl status hahascaled。",
                "Could not start the background service. See systemctl status hahascaled."));
        }
    } else if Path::new("/run/openrc").is_dir() && Path::new("/etc/init.d/hahascaled").exists() {
        quiet("rc-update", &["add", UNIT, "default"]);
        if !quiet("rc-service", &[UNIT, "start"]) {
            stop(L("无法启动后台服务。详情见 rc-service hahascaled status。",
                "Could not start the background service. See rc-service hahascaled status."));
        }
    } else {
        let mut service = Command::new(env::current_exe().unwrap_or_default());
        service.arg("service").current_dir("/").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        // SAFETY: setsid is safe between fork and exec. The service outlives this terminal.
        unsafe {
            service.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        if service.spawn().is_err() {
            stop(L("无法启动后台服务。", "Could not start the background service."));
        }
        eprintln!("{}", L("此系统没有 systemd 或 OpenRC，重启后需要再次运行 sudo hahascale up。要自动启动，请让启动管理器运行 hahascale service。",
            "This system has neither systemd nor OpenRC. Run sudo hahascale up again after a restart, or let the init system run hahascale service."));
    }
}

fn stopped() -> ! {
    stop(L("后台服务已停止。", "The background service stopped."))
}
/// Send one command. show gets every message before the last. None after Ctrl+C.
pub(crate) fn talk_until(link: &UnixStream, request: Value, show: &mut dyn FnMut(&Value)) -> Option<Value> {
    let mut to = link;
    if to.write_all(format!("{request}\n").as_bytes()).is_err() {
        stopped();
    }
    let mut lines = Lines::new(link, usize::MAX);
    loop {
        if interrupted() {
            return None;
        }
        match lines.next() {
            Ok(Some(reply)) => {
                if let Some(error) = reply["error"].as_str() {
                    stop(error);
                }
                if reply["done"] == true {
                    return Some(reply);
                }
                show(&reply);
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {}
            _ => stopped(),
        }
    }
}
pub(crate) fn talk(link: &UnixStream, request: Value) -> Value {
    talk_until(link, request, &mut |_| ()).unwrap_or_else(|| exit(130))
}
pub(crate) fn ask(name: &str) -> Value {
    talk(&open_service(false), json!({ "do": name }))
}

static INTERRUPTED: AtomicBool = AtomicBool::new(false);
extern "C" fn on_interrupt(_: libc::c_int) {
    INTERRUPTED.store(true, Ordering::Relaxed);
}
pub(crate) fn interrupted() -> bool {
    INTERRUPTED.load(Ordering::Relaxed)
}
/// Ctrl+C sets a flag, so that the command can finish properly.
pub(crate) fn catch_interrupt() {
    // SAFETY: the handler only stores to an atomic.
    unsafe { libc::signal(libc::SIGINT, on_interrupt as extern "C" fn(libc::c_int) as libc::sighandler_t) };
}

// -- output ------------------------------------------------------------------
pub(crate) fn words<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_default()
}
/// The service may use another language.
fn path(value: &Value) -> &'static str {
    if words(value, "path").is_empty() {
        return "";
    }
    Route::words(value["direct"] == true, value["relayed"] == true, words(value, "code"))
}
fn exit_line(reply: &Value) -> String {
    let chosen = &reply["exit"];
    let (name, ip) = (words(chosen, "name"), words(chosen, "ip"));
    let name = if name == ip { ip.into() } else { format!("{name} ({ip})") };
    let blocked = if chosen["blocked"] == true { L("，公网流量已暂停", ". Internet traffic is paused") } else { "" };
    match words(chosen, "state") {
        "none" => L("未使用", "None").into(),
        "on" => name,
        "share" => L("本机正在提供出口", "This device is an exit node").into(),
        "changed" | "revoked" => L("设备或授权已变更，请重新选择", "The device or its grant changed. Choose again").to_string() + blocked,
        _ if ip == "share" => L("本机出口，等待启用", "This device, waiting").into(),
        _ => name + L("，等待对方", ", waiting for the device") + blocked,
    }
}
fn device_line(d: &Value, what: &str) {
    let owner = words(d, "owner");
    let owner = if owner.is_empty() { String::new() } else { L("  共享自 ", "  shared by ").to_string() + owner };
    println!("{:<15}  {:<24}  {:<8}  {what}{owner}", words(d, "ip"), words(d, "name"), words(d, "os"));
}
pub(crate) fn devices(reply: &Value) -> Vec<Value> {
    reply["devices"].as_array().cloned().unwrap_or_default()
}
fn show_status(reply: &Value) {
    let state = words(reply, "state");
    let user = words(reply, "user");
    let title = match state {
        "on" => L("已连接", "Connected"),
        "down" => L("已断开。运行 hahascale up 重新连接。", "Disconnected. Run hahascale up to reconnect."),
        "login" => L("正在等待浏览器确认登录", "Waiting for browser approval"),
        "waiting" | "connecting" => L("正在重连…", "Reconnecting…"),
        _ => L("未登录。运行 sudo hahascale up 登录。", "Signed out. Run sudo hahascale up to sign in."),
    };
    println!("{title}{}{user}", if user.is_empty() { "" } else { "  ·  " });
    if !words(reply, "note").is_empty() {
        println!("{}", words(reply, "note"));
    }
    if let Some(count) = reply["files"].as_u64().filter(|n| *n > 0) {
        println!("{}", say!("收到 {} 个文件。运行 hahascale file get 目录 取出。", "{} files received. Run hahascale file get FOLDER.", count));
    }
    if state != "on" {
        return;
    }
    let adapter = if reply["adapter"] == true { "" } else { L("  （虚拟网卡未启用）", "  (adapter off)") };
    println!("IP        {}{adapter}", words(reply, "ip"));
    println!("{}{}", L("出口节点  ", "Exit node "), exit_line(reply));
    offers::show_status(&reply["extra"]);
    println!();
    let mut rows = devices(reply);
    let no = |d: &Value, key: &str| d[key] != true;
    rows.sort_by_key(|d| (no(d, "me"), !words(d, "owner").is_empty(), no(d, "online"), words(d, "name").to_lowercase()));
    for d in &rows {
        device_line(d, if d["me"] == true { L("本机", "this device") }
            else if d["online"] == true { path(d) }
            else { L("离线", "offline") });
    }
}
fn show_code(url: &str, code: &str) {
    println!("{}\n\n    {url}\n", L("请在任意设备的浏览器打开：", "Open this page in a browser on any device:"));
    println!("{}\n\n    {code}\n", L("登录后输入这个登录码并允许：", "Sign in, enter this code and approve:"));
    println!("{}", L("登录码 5 分钟内有效，请勿发给他人。正在等待…", "The code expires in 5 minutes. Keep it private. Waiting…"));
}
pub(crate) fn print_json(value: &Value) {
    println!("{value:#}");
}

// -- settings ----------------------------------------------------------------
fn public(address: std::net::IpAddr) -> bool {
    match address.to_canonical() {
        std::net::IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || a == 0 || a >= 224 || a == 100 && b & 0xc0 == 64)
        }
        std::net::IpAddr::V6(ip) => ip.segments()[0] & 0xe000 == 0x2000,
    }
}
/// An exit moves the answers of a public SSH connection to another address, which ends it.
fn public_ssh() -> bool {
    let mut pid = std::process::id();
    while pid > 1 {
        // sudo removes the variable from its own children.
        let Ok(data) = fs::read(format!("/proc/{pid}/environ")) else { return false };
        if let Some(found) = data.split(|b| *b == 0).find_map(|v| v.strip_prefix(b"SSH_CONNECTION=")) {
            let found = String::from_utf8_lossy(found);
            let ip = found.split(' ').next().unwrap_or("").split('%').next().unwrap_or("");
            return ip.parse().is_ok_and(public);
        }
        let parent = fs::read_to_string(format!("/proc/{pid}/stat")).ok().and_then(|s| {
            s.rsplit(')').next()?.split_whitespace().nth(1)?.parse().ok()
        });
        let Some(parent) = parent else { return false };
        pid = parent;
    }
    false
}
fn operator_id(name: &str) -> u32 {
    if let Ok(id) = name.parse() {
        return id;
    }
    // The id program also knows the users of a directory server.
    let found = Command::new("id").args(["-u", "--", name]).stderr(Stdio::null()).output().ok();
    found
        .and_then(|o| String::from_utf8(o.stdout).ok()?.trim().parse().ok())
        .unwrap_or_else(|| stop(say!("没有这个系统用户：{}", "No such system user: {}", name)))
}
/// The part of a request that up, login and set have in common.
fn settings(args: &Args) -> Map<String, Value> {
    let mut request = Map::new();
    let share = args.text("advertise-exit-node").map(|v| v == "true");
    if share == Some(true) {
        if args.text("exit-node").is_some_and(|v| !v.is_empty()) {
            stop(L("本机不能同时使用出口节点和提供出口节点。", "This device cannot use an exit node and be one at the same time."));
        }
        request.insert("exit".into(), "share".into());
    } else if let Some(target) = args.text("exit-node") {
        request.insert("exit".into(), target.into());
    } else if share == Some(false) && words(&ask("status")["exit"], "ip") == "share" {
        request.insert("exit".into(), "".into());
    }
    if let Some(value) = args.text("exit-node-protocol") {
        let family = match value { "ipv4" => 4, "ipv6" => 6, _ => 0 };
        request.insert("family".into(), family.into());
    }
    if let Some(value) = args.text("adapter") {
        request.insert("adapter".into(), if value == "true" { "always" } else { "off" }.into());
    }
    if let Some(value) = args.text("direct-sharing") {
        request.insert("share".into(), value.into());
    }
    if let Some(value) = args.text("hostname") {
        if value.chars().count() > 48 {
            stop(L("设备名最多 48 个字符。", "Use up to 48 characters for the device name."));
        }
        request.insert("hostname".into(), value.into());
    }
    if let Some(value) = args.text("operator") {
        request.insert("operator".into(), operator_id(value).into());
    }
    for (option, name) in [("shields-up", "shields"), ("auto-update", "auto_update")] {
        if let Some(value) = args.text(option) {
            request.insert(name.into(), (value == "true").into());
        }
    }
    if args.text("exit-node-allow-lan-access") == Some("false") {
        stop(L("使用出口时始终可以访问本地局域网，暂时不能关闭。", "The local network always stays reachable while an exit is in use. This cannot be turned off."));
    }
    let mut more = Map::new();
    for (name, _) in SWITCHES {
        if let Some(value) = args.text(name) {
            more.insert(name.into(), (value == "true").into());
        }
    }
    if let Some(value) = args.text("netfilter-mode") {
        more.insert("netfilter-mode".into(), value.into());
    }
    let list = |v: &str| v.split(',').map(str::trim).filter(|v| !v.is_empty()).map(Value::from).collect::<Vec<_>>();
    if let Some(value) = args.text("advertise-routes") {
        more.insert("advertise-routes".into(), list(value).into());
    }
    if let Some(value) = args.text("advertise-connector") {
        let sites = hahascale_serve::apps::parse(value).unwrap_or_else(|e| stop(e));
        more.insert("advertise-connector".into(), sites.into());
    }
    if !more.is_empty() {
        request.insert("extra".into(), more.into());
    }
    if let Some(value) = args.text("advertise-tags") {
        let tags = list(value);
        if tags.len() > 8 || !tags.iter().all(|t| t.as_str().is_some_and(good_tag)) {
            stop(L("标签最多 8 个，要写成 tag:名称，名称以英文字母开头，只含英文字母、数字和减号，总长不超过 24。",
                "Use up to 8 tags such as tag:server. The name begins with a letter, has only letters, digits and hyphens, and the whole tag has up to 24 characters."));
        }
        request.insert("tags".into(), tags.into());
    }
    if let Some(value) = args.text("nickname") {
        request.insert("nickname".into(), value.into());
    }
    if uses_exit(&request) && !args.on("yes") && args.text("accept-risk").is_none() && public_ssh() {
        stop(L("你正通过公网 SSH 连接这台机器。使用出口节点后，这个 SSH 很可能会断开。确定要继续请加 --yes。",
            "You are connected over public SSH. Using an exit node will probably end this connection. Add --yes to continue."));
    }
    request
}
fn good_tag(tag: &str) -> bool {
    let name = tag.strip_prefix("tag:").unwrap_or_default();
    tag.len() <= 24 && name.starts_with(|c: char| c.is_ascii_alphabetic()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}
/// The key itself, or the file that holds it. A file keeps it out of the list of processes.
fn auth_key(value: &str) -> String {
    let key = match value.strip_prefix("file:") {
        Some(path) => fs::read_to_string(path).unwrap_or_else(|e| stop(format!("{path}: {e}"))).trim().to_string(),
        None => value.to_string(),
    };
    if !key.starts_with("hskey-") || key.len() != 49 {
        stop(L("授权密钥格式不正确。请在用户中心的设置中生成，它以 hskey- 开头。", "This is not an auth key. Create one in the settings of the user center. It begins with hskey-."));
    }
    key
}
fn uses_exit(request: &Map<String, Value>) -> bool {
    request.get("exit").and_then(Value::as_str).is_some_and(|v| !v.is_empty() && v != "share")
}
/// An exit needs a moment to answer.
fn finish(mut reply: Value, chosen: bool) -> bool {
    let end = Instant::now() + Duration::from_secs(12);
    while chosen && matches!(words(&reply["exit"], "state"), "wait" | "pending") && Instant::now() < end {
        thread::sleep(Duration::from_millis(500));
        reply = ask("status");
    }
    show_status(&reply);
    reply["adapter"] == true || reply["adapter_wanted"] == false
}
/// The person behind sudo or pkexec.
pub(crate) fn caller() -> u32 {
    ["SUDO_UID", "PKEXEC_UID"]
        .iter()
        .find_map(|k| env::var(k).ok()?.parse().ok())
        // SAFETY: takes no arguments and cannot fail.
        .unwrap_or_else(|| unsafe { libc::getuid() })
}

fn up(args: &Args, login: bool) -> bool {
    let link = open_service(true);
    let mut request = settings(args);
    if args.on("reset") {
        for (name, value) in [("exit", json!("")), ("family", json!(0)), ("adapter", json!("always")), ("share", json!("off")),
            ("shields", json!(false)), ("auto_update", json!(false))] {
            request.entry(name).or_insert(value);
        }
        let more = request.entry("extra").or_insert(json!({}));
        for (name, value) in SWITCHES {
            if more[name].is_null() {
                more[name] = value.into();
            }
        }
        if more["netfilter-mode"].is_null() {
            more["netfilter-mode"] = "on".into();
        }
        for name in ["advertise-routes", "advertise-connector"] {
            if more[name].is_null() {
                more[name] = json!([]);
            }
        }
    }
    if let Some(limit) = args.text("timeout").and_then(extra::duration) {
        thread::spawn(move || {
            thread::sleep(limit);
            stop(L("等待超时。", "Timed out."));
        });
    }
    let chosen = request.contains_key("exit") && request["exit"] != "";
    request.insert("do".into(), "up".into());
    request.insert("lang".into(), text::language().into());
    if text::uid() == 0 && !request.contains_key("operator") {
        request.insert("operator".into(), caller().into());
    }
    if login || args.on("force-reauth") {
        request.insert("login".into(), true.into());
    }
    if let Some(value) = args.text("auth-key") {
        request.insert("key".into(), auth_key(value).into());
    }
    let mut show = |reply: &Value| {
        if args.on("qr") {
            print!("{}", offers::qr(words(reply, "url")));
        }
        show_code(words(reply, "url"), words(reply, "code"));
    };
    let reply = talk_until(&link, request.into(), &mut show).unwrap_or_else(|| exit(130));
    finish(reply, chosen)
}
fn change(args: &Args) -> bool {
    let mut request = settings(args);
    if request.is_empty() {
        stop(L("请指定要更改的设置，见 hahascale set --help。", "Name a setting to change. See hahascale set --help."));
    }
    let chosen = request.contains_key("exit") && request["exit"] != "";
    request.insert("do".into(), "set".into());
    finish(talk(&open_service(false), request.into()), chosen)
}

// -- information -------------------------------------------------------------
fn ping(args: &Args) -> bool {
    let Ok(count) = args.text("c").unwrap_or("10").parse::<u32>() else {
        stop(L("次数无效。", "Invalid count."));
    };
    if args.on("tsmp") {
        stop(L("--tsmp 是 Tailscale 内部的协议。hahascale 默认的 ping 已经走设备之间的加密通道。", "--tsmp is a protocol inside Tailscale. The usual ping of hahascale already takes the encrypted path between the devices."));
    }
    let (icmp, files) = (args.on("icmp"), args.on("peerapi"));
    if icmp && files {
        stop(L("--icmp 和 --peerapi 只能选一个。", "Use only one of --icmp and --peerapi."));
    }
    if !icmp && (args.text("size").is_some() || args.text("timeout").is_some() && !files) {
        stop(L("--size 需要 --icmp，--timeout 需要 --icmp 或 --peerapi。", "--size needs --icmp, and --timeout needs --icmp or --peerapi."));
    }
    if args.on("verbose") {
        let row = device(&ask("status"), &args.items[0]);
        let line = ["name", "ip", "ipv6", "os", "version"].map(|k| words(&row, k)).into_iter().filter(|v| !v.is_empty()).collect::<Vec<_>>();
        println!("{}", line.join("  "));
    }
    if icmp || files {
        let size = args.text("size").unwrap_or("56").parse().ok().filter(|n| *n <= 1232).unwrap_or_else(|| stop(L("大小无效。", "Invalid size.")));
        let wait = args.text("timeout").and_then(extra::duration).unwrap_or(Duration::from_secs(5));
        return probe::run(extra::target(&args.items[0]).0, files, &probe::Plan { count, wait, size });
    }
    let until = args.unless_off("until-direct");
    let link = open_service(false);
    let _ = link.set_read_timeout(Some(Duration::from_millis(200)));
    catch_interrupt();
    let mut last = Value::Null;
    let mut show = |reply: &Value| {
        let value = &reply["ping"];
        let ms = value["last"].as_i64().unwrap_or(-1);
        if value["sent"].as_u64() > Some(0) {
            let time = if ms >= 0 { format!("{ms} ms") } else { L("超时", "timeout").into() };
            println!("{}  #{}  {time}  {}", words(value, "ip"), value["sent"], path(value));
        }
        last = value.clone();
    };
    let request = json!({"do": "ping", "target": args.items[0], "count": count, "until_direct": until});
    match talk_until(&link, request, &mut show) {
        Some(reply) => show(&reply),
        None => println!(),
    }
    let (sent, received) = (last["sent"].as_u64().unwrap_or(0), last["received"].as_u64().unwrap_or(0));
    if sent == 0 {
        return false;
    }
    print!("{}", say!("成功 {} / {}", "{} of {} received", received, sent));
    println!("{}", if received > 0 { say!("，平均 {} ms", ", average {} ms", words(&last, "average")) } else { String::new() });
    if words(&last, "code") == "KEY" {
        println!("{}", say!("加密密钥已变化，互访已停止。运行 hahascale trust {} 查看。", "The encryption key changed, so the connection is stopped. Run hahascale trust {}.", args.items[0]));
    } else if until && last["direct"] != true {
        println!("{}", L("未建立直连，正在使用中继。", "No direct connection. The relay is in use."));
    }
    received > 0
}

fn status(args: &Args) -> bool {
    let mut reply = ask("status");
    let mut rows = devices(&reply);
    rows.retain(|d| if d["me"] == true { args.unless_off("self") }
        else { args.unless_off("peers") && (d["online"] == true || !args.on("active")) });
    reply["devices"] = rows.into();
    if args.on("json") {
        reply.as_object_mut().map(|r| r.remove("done"));
        print_json(&reply);
    } else {
        show_status(&reply);
    }
    reply["state"] == "on"
}

/// One row of the status by address or name.
pub(crate) fn device(reply: &Value, target: &str) -> Value {
    let target = target.to_lowercase();
    let mut found = devices(reply);
    found.retain(|d| ["ip", "ipv6", "name"].iter().any(|k| words(d, k).to_lowercase() == target));
    match found.len() {
        1 => found.remove(0),
        0 if reply["state"] == "on" => stop(say!("没有找到设备：{}", "No such device: {}", target)),
        0 => stop(L("尚未连接。", "Not connected.")),
        _ => stop(L("有多台同名设备，请改用 IP。", "Several devices have this name. Use the IP address.")),
    }
}
fn show_ip(args: &Args) -> bool {
    let reply = ask("status");
    if words(&reply, "ip").is_empty() {
        stop(L("尚未连接。", "Not connected."));
    }
    let row = device(&reply, args.item(0).unwrap_or(words(&reply, "ip")));
    let (v4, v6) = (words(&row, "ip"), words(&row, "ipv6"));
    if let Some(expected) = args.text("assert") {
        if expected != v4 && expected != v6 {
            stop(say!("IP 不一致：{}", "Different address: {}", v4));
        }
        return true;
    }
    let mut found: Vec<_> = [(v4, !args.on("6")), (v6, !args.on("4"))]
        .into_iter()
        .filter(|(ip, on)| *on && !ip.is_empty())
        .collect();
    if found.is_empty() {
        stop(L("没有这种地址。", "No such address."));
    }
    if args.on("1") {
        found.truncate(1);
    }
    for (ip, _) in found {
        println!("{ip}");
    }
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
        print_json(&row);
        return true;
    }
    println!("{}{}", L("设备  ", "Device  "), words(&row, "name"));
    println!("IP    {}", format!("{}  {}", words(&row, "ip"), words(&row, "ipv6")).trim());
    println!("{}{}", L("系统  ", "System  "), words(&row, "os"));
    let owner = words(&row, "owner");
    println!("{}{}", L("所有者  ", "Owner  "), if owner.is_empty() { L("当前账号", "this account") } else { owner });
    if !words(&row, "safety").is_empty() {
        println!("{}{}", L("安全码  ", "Safety code  "), words(&row, "safety"));
        println!("{}", if row["key_changed"] == true {
            L("加密密钥已变化，互访已停止。核对后运行 hahascale trust 设备。", "Its encryption key changed, so the connection is stopped. Compare the code, then run hahascale trust DEVICE.")
        } else {
            L("端到端加密。另一台设备显示相同的安全码，就说明没有人冒充。", "End-to-end encrypted. If the other device shows the same code, nobody is impersonating it.")
        });
    } else if row["online"] == true && row["me"] != true && row["e2ee"] != true {
        println!("{}", L("此设备需更新到 2.0.0 或更高版本才能互访。", "Update this device to 2.0.0 or later to connect."));
    }
    true
}
pub(crate) fn confirm(question: &str) -> bool {
    print!("{question}");
    let _ = io::stdout().flush();
    let mut answer = String::new();
    let _ = io::stdin().read_line(&mut answer);
    matches!(answer.trim().to_lowercase().as_str(), "y" | "yes")
}
fn trust(args: &Args) -> bool {
    let row = device(&ask("status"), &args.items[0]);
    if row["key_changed"] != true {
        println!("{}", L("这台设备的密钥没有变化，不需要操作。", "The key of this device has not changed. Nothing to do."));
        return true;
    }
    println!("{}  {}", words(&row, "name"), words(&row, "ip"));
    println!("{}{}", L("安全码  ", "Safety code  "), words(&row, "safety"));
    println!("{}", L("对方可能重装过系统或应用，也可能有人冒充。请通过电话等方式确认对方显示相同的安全码。",
        "The device may have been reinstalled, or someone may be impersonating it. Check, for example by phone, that it shows the same code."));
    if !args.on("yes") && !confirm(L("安全码一致，信任新密钥？[y/N] ", "Are the codes the same? Trust the new key? [y/N] ")) {
        return false;
    }
    talk(&open_service(false), json!({"do": "trust", "ip": row["ip"], "safety": row["safety"]}));
    println!("{}", L("已信任。", "Trusted."));
    true
}
fn exit_nodes(args: &Args) -> bool {
    match args.item(0) {
        None | Some("list") => {}
        Some("suggest") => {
            // A direct path first, then a verified relay.
            let rows = ask("exits")["exits"].as_array().cloned().unwrap_or_default();
            let Some(best) = rows.iter().min_by_key(|d| (d["exit_direct"] != true, d["direct"] != true, d["relayed"] != true)) else {
                stop(L("没有可用的出口节点。", "No exit nodes found."));
            };
            println!("{}{} ({})  {}", L("建议：", "Suggested: "), words(best, "name"), words(best, "ip"), path(best));
            println!("{}{}", L("使用：hahascale set --exit-node=", "To use it: hahascale set --exit-node="), words(best, "ip"));
            return true;
        }
        Some(_) => stop(L("用法：hahascale exit-node [list]", "Usage: hahascale exit-node [list]")),
    }
    let now = ask("status")["exit"].take();
    if now["ip"] == "share" {
        println!("{}", L("本机正在提供出口，此时不能查询其他出口。", "This device is an exit node, so it cannot look for others."));
        return true;
    }
    let rows = ask("exits")["exits"].as_array().cloned().unwrap_or_default();
    if rows.is_empty() {
        println!("{}", L("没有可用的出口节点。请在另一台设备上开启“本机出口”，Linux 可用 hahascale set --advertise-exit-node。",
            "No exit nodes found. Turn on the exit on another device. On Linux, use hahascale set --advertise-exit-node."));
        return true;
    }
    let filter = args.text("filter").unwrap_or_default().to_lowercase();
    let rows: Vec<_> = rows.iter().filter(|d| ["name", "ip", "os"].iter().any(|k| words(d, k).to_lowercase().contains(&filter))).collect();
    if rows.is_empty() {
        println!("{}", L("没有符合条件的出口节点。", "No exit node matches."));
        return true;
    }
    for d in rows {
        let used = d["ip"] == now["ip"] && now["state"] == "on";
        device_line(d, if used { L("使用中", "in use") } else { path(d) });
    }
    println!("\n{}", L("使用：hahascale set --exit-node=设备", "To use one: hahascale set --exit-node=DEVICE"));
    true
}
fn accounts(args: &Args) -> bool {
    let request = match (args.item(0), args.item(1)) {
        (Some("remove"), Some(account)) => json!({"do": "forget", "target": account}),
        (Some("remove"), None) => stop(L("请指定账号。", "Name an account.")),
        (Some(target), None) if !args.on("list") => json!({"do": "switch", "target": target}),
        _ => json!({"do": "switch"}),
    };
    let reply = talk(&open_service(false), request);
    let rows = reply["accounts"].as_array().cloned().unwrap_or_default();
    if rows.is_empty() {
        println!("{}", L("没有已登录的账号。", "No accounts are signed in."));
    }
    for a in &rows {
        let nickname = words(a, "nickname");
        let nickname = if nickname.is_empty() { String::new() } else { format!(" ({nickname})") };
        println!("{}  {}{nickname}{}", words(a, "id"), words(a, "name"), if a["current"] == true { " *" } else { "" });
    }
    true
}
fn netcheck(args: &Args) -> bool {
    let Some(every) = args.text("every").map(|v| extra::duration(v).unwrap_or(Duration::from_secs(1))) else {
        return check_network(args);
    };
    catch_interrupt();
    loop {
        let good = check_network(args);
        let next = Instant::now() + every;
        while Instant::now() < next && !interrupted() {
            thread::sleep(Duration::from_millis(100));
        }
        if interrupted() {
            return good;
        }
        if args.text("format").is_none() {
            println!();
        }
    }
}
fn check_network(args: &Args) -> bool {
    let six = thread::spawn(|| api::reach(true));
    let (four, six) = (api::reach(false), six.join().unwrap_or(None));
    let reply = connect().ok().map(|link| talk(&link, json!({"do": "status"})));
    let rows = reply.as_ref().map(devices).unwrap_or_default();
    let count = |key: &str| rows.iter().filter(|d| d[key] == true).count();
    let udp = reply.as_ref().map_or(Value::Null, |r| r["udp"].clone());
    if args.text("format").is_some() {
        print_json(&json!({"ipv4": four, "ipv6": six, "udp": udp, "direct": count("direct"), "relay": count("relayed")}));
        return true;
    }
    let show = |ms: Option<u64>| ms.map_or(L("不可用", "no").into(), |ms| format!("{ms} ms"));
    println!("{}{}", L("控制端 IPv4  ", "Server IPv4  "), show(four));
    println!("{}{}", L("控制端 IPv6  ", "Server IPv6  "), show(six));
    println!("UDP  {}", match udp.as_bool() {
        None => L("连接后才能检测", "known once connected"),
        Some(true) => L("可用", "yes"),
        Some(false) => L("不可用，只能使用中继", "no, only the relay works"),
    });
    if reply.is_some_and(|r| r["state"] == "on") {
        println!("{}", say!("直连设备 {} 台，中继设备 {} 台", "{} direct, {} relayed devices", count("direct"), count("relayed")));
    }
    four.is_some() || six.is_some()
}
fn version(args: &Args) -> bool {
    let running = args.on("daemon").then(|| ask("status")["version"].take());
    let latest = args.on("upstream").then(|| api::published(Source::Site, None).unwrap_or_else(|| no_answer()));
    if args.on("json") {
        let mut value = json!({ "version": VERSION });
        if let Some(latest) = &latest {
            value["upstream"] = latest.as_str().into();
        }
        if let Some(running) = running {
            value["daemon"] = running;
        }
        print_json(&value);
    } else if let Some(running) = running {
        println!("Client: {VERSION}\nDaemon: {}", running.as_str().unwrap_or_default());
    } else {
        println!("{VERSION}");
    }
    if let Some(latest) = latest.filter(|_| !args.on("json")) {
        println!("{}{latest}", L("最新版本  ", "Newest  "));
    }
    true
}

fn no_answer() -> ! {
    stop(L("暂时无法检查更新，请检查网络。", "Could not check for updates. Check your connection."))
}
fn update(args: &Args) -> bool {
    let source = args.text("source").map_or_else(Source::default, Source::parse);
    let wanted = args.text("version").map(|v| v.trim_start_matches('v'));
    if wanted.is_some_and(|v| release::numbers(v).is_none()) {
        stop(L("版本号应为三个数字，例如 2.3.0。", "A version has three numbers, for example 2.3.0."));
    }
    let latest = api::published(source, wanted).unwrap_or_else(|| match wanted {
        Some(v) => stop(say!("找不到版本 {}，或暂时无法连接。只有 2.2.0 起的版本可以指定。", "Version {} was not found, or there is no connection. Versions from 2.2.0 on are available.", v)),
        None => no_answer(),
    });
    let (new, own) = (release::numbers(&latest), release::numbers(VERSION));
    if new == own || wanted.is_none() && new < own {
        println!("{}{VERSION}", if wanted.is_some() { L("已经是版本 ", "Already installed: ") } else { L("已是最新版本 ", "Up to date: ") });
        return true;
    }
    println!("{}{VERSION} → {latest}", if new < own { L("换回旧版：", "Older version: ") } else { L("可更新：", "Update: ") });
    let words = if wanted.is_none() { api::release_words()[usize::from(!text::chinese())].clone() } else { String::new() };
    if !words.is_empty() {
        println!("{words}");
    }
    if args.on("dry-run") {
        return true;
    }
    if text::uid() != 0 {
        stop(L("更新需要管理员权限，请运行 sudo hahascale update。", "Updating needs sudo. Run sudo hahascale update."));
    }
    if !args.on("yes") {
        if !io::stdin().is_terminal() {
            stop(L("请加 --yes 确认更新。", "Add --yes to confirm."));
        }
        if !confirm(L("现在更新？[y/N] ", "Update now? [y/N] ")) {
            return false;
        }
    }
    fn failed() -> ! {
        stop(L("下载失败，请检查网络后重试。", "Download failed. Check your connection and try again."))
    }
    let script = api::install_script(source, &latest).unwrap_or_else(|| failed());
    // The update replaces the running program, so the shell takes over completely.
    let path = temporary(&env::temp_dir());
    let mut file = fs::OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&path).unwrap_or_else(|_| failed());
    let _ = fs::remove_file(&path);
    if file.write_all(&script).and_then(|()| file.rewind()).is_err() {
        failed();
    }
    let _ = Command::new("/bin/sh").env("HAHASCALE_SOURCE", source.word()).stdin(file).exec();
    failed()
}
fn temporary(folder: &Path) -> PathBuf {
    folder.join(format!(".hahascale-{}", text::hex(&text::random::<8>().unwrap_or_default())))
}

// -- files -------------------------------------------------------------------
/// The account of the service, or a browser sign-in for this one transfer.
fn sign_in(api: &Control) -> Result<bool, Fail> {
    let login = connect().ok().map(|link| talk(&link, json!({"do": "login"})));
    if let Some(login) = login.and_then(|l| api::Login::parse(&l["login"])) {
        api.restore(&login);
        return Ok(false);
    }
    // Ctrl+C sets the flag that the sign-in waits for.
    let cancel = std::sync::Arc::new(Flag::default());
    let watch = cancel.clone();
    thread::spawn(move || {
        while !interrupted() {
            thread::sleep(Duration::from_millis(100));
        }
        watch.set();
    });
    api.browser_login(&|code| show_code(&site_device_page(), code), &cancel)?;
    Ok(true)
}
fn pause(seconds: f32) -> Result<(), Fail> {
    let end = Instant::now() + Duration::from_secs_f32(seconds);
    while Instant::now() < end {
        if interrupted() {
            return Err(Fail::Canceled);
        }
        thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}
fn wait_for(pair: &mut Pair, ready: fn(&Pair) -> bool) -> Result<(), Fail> {
    while !ready(pair) {
        pause(1.5)?;
        for line in pair.poll()? {
            println!("{line}");
        }
    }
    Ok(())
}
/// The receiving command says this, because the server never tells the sender.
fn received(name: &str) -> String {
    format!("✓ {name}")
}

/// Straight to a device of the same account, through the adapter.
fn send_direct(args: &Args, target: &str, files: &[String]) -> bool {
    let (ip, row) = extra::target(target);
    if row["me"] == true {
        stop(L("这是本机。", "This is this device."));
    }
    if args.text("name").is_some() && files.len() != 1 {
        stop(L("--name 只能用于一个文件。", "--name works with one file only."));
    }
    let shown = io::stderr().is_terminal();
    for path in files {
        let mut file = if path == "-" {
            if args.text("name").is_none() {
                stop(L("发送标准输入时请加 --name=文件名。", "Add --name=NAME to send the standard input."));
            }
            spool().unwrap_or_else(|e| stop(e.to_string()))
        } else {
            fs::File::open(path).unwrap_or_else(|e| stop(format!("{path}: {e}")))
        };
        let size = file.metadata().ok().filter(|m| m.is_file()).map(|m| m.len());
        let Some(size) = size else {
            stop(path.clone() + L("：不是普通文件。", ": not a regular file."));
        };
        let own = Path::new(path).file_name().unwrap_or_default().to_string_lossy().into_owned();
        let name = args.text("name").unwrap_or(&own);
        let mut last = Instant::now();
        let result = peer::send(ip, name, &mut file, size, &mut |sent| {
            if shown && last.elapsed() > Duration::from_millis(200) {
                last = Instant::now();
                eprint!("\r{name}  {}%\x1b[K", sent * 100 / size);
            }
        });
        if shown {
            eprint!("\r\x1b[K");
        }
        match result {
            Ok(()) => println!("{}{name} → {}", L("已发送 ", "Sent "), words(&row, "name")),
            Err(Refused::Closed) => stop(L("对方没有开放直接接收。对方需要在线，两台设备都安装 2.0.0 或更新的 Linux 版。其他系统请用配对码：hahascale file cp 文件",
                "The other device does not accept files directly. It must be online, and both devices need version 2.0.0 or later for Linux. For other systems use a pairing code: hahascale file cp FILE")),
            Err(Refused::Full) => stop(L("对方磁盘空间不足。", "The disk of the other device is full.")),
            Err(Refused::Failed(why)) => stop(say!("未能送达：{}", "Not delivered: {}", why)),
        }
    }
    true
}
/// The size must be known before the first byte is sent.
fn spool() -> io::Result<fs::File> {
    let path = temporary(&env::temp_dir());
    let mut file = fs::OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&path)?;
    fs::remove_file(&path)?;
    io::copy(&mut io::stdin().lock(), &mut file)?;
    file.rewind()?;
    Ok(file)
}
/// Move the received files to a folder.
fn take_files(args: &Args, folder: &Path) -> bool {
    let conflict = args.text("conflict").unwrap_or("skip");
    let (mut told, mut all, mut kept) = (false, true, std::collections::HashSet::new());
    loop {
        let reply = ask("take");
        let mut names: Vec<_> = reply["files"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        names.retain(|n| !kept.contains(*n));
        for name in &names {
            let link = open_service(false);
            let _ = (&link).write_all(format!("{}\n", json!({"do": "take", "name": name})).as_bytes());
            let Ok(Some((_, Some(file)))) = receive_descriptor(&link) else { continue };
            match save(folder, name, &mut fs::File::from(file), conflict) {
                Ok(true) => {
                    talk(&open_service(false), json!({"do": "take", "name": name, "remove": true}));
                }
                Ok(false) => {
                    all = false;
                    kept.insert(name.to_string());
                }
                Err(Fail::Problem(why)) => stop(why),
                Err(_) => return false,
            }
        }
        if !args.on("loop") && (!names.is_empty() || !args.on("wait")) {
            if names.is_empty() {
                println!("{}", L("没有等待接收的文件。", "No files are waiting."));
            }
            return all;
        }
        if !told {
            told = true;
            eprintln!("{}", L("正在等待文件，按 Ctrl+C 停止。", "Waiting for files. Press Ctrl+C to stop."));
        }
        thread::sleep(Duration::from_secs(1));
    }
}

fn transfer(args: &Args) -> Result<bool, Fail> {
    let mut items: Vec<_> = args.items[1..].to_vec();
    let (mut code, mut files, mut folder) = (None, Vec::new(), PathBuf::new());
    let sending = match args.items[0].as_str() {
        "cp" if args.on("targets") => {
            for d in devices(&ask("status")).iter().filter(|d| d["me"] != true && d["online"] == true && words(d, "owner").is_empty() && words(d, "os").starts_with("Linux")) {
                println!("{:<15}  {}", words(d, "ip"), words(d, "name"));
            }
            return Ok(true);
        }
        "cp" => true,
        "get" => false,
        _ => stop(L("用法：hahascale file cp 文件… [配对码:]，或 hahascale file get [配对码] 目录", "Usage: hahascale file cp FILE… [CODE:], or hahascale file get [CODE] FOLDER")),
    };
    if items.is_empty() {
        stop(L("缺少参数。用 hahascale file --help 查看用法。", "Something is missing. See hahascale file --help."));
    }
    if sending {
        if items.len() > 1 && items[items.len() - 1].ends_with(':') {
            let value = items.pop().unwrap_or_default().trim_end_matches(':').to_lowercase();
            // As the other device shows it, so that no device name is taken for a code.
            if value.len() != 19 || value.matches('-').count() != 3 || Sealed::join(&value).is_none() {
                return Ok(send_direct(args, &value, &items));
            }
            code = Some(value);
        }
        for path in &items {
            let size = fs::metadata(path).unwrap_or_else(|e| stop(format!("{path}: {e}")));
            if !size.is_file() || !(1..=LARGEST).contains(&size.len()) {
                stop(path.clone() + L("：用配对码时每个文件须为 1 字节至 1 MiB。直接发到设备没有此限制：hahascale file cp 文件 设备:",
                    ": with a pairing code files must be between 1 byte and 1 MiB. Straight to a device there is no limit: hahascale file cp FILE DEVICE:"));
            }
            let data = fs::read(path).unwrap_or_else(|e| stop(format!("{path}: {e}")));
            let name = Path::new(path).file_name().unwrap_or_default().to_string_lossy().into_owned();
            files.push((name, data));
        }
    } else {
        if items.len() > 2 {
            stop(L("用法：hahascale file get [配对码] 目录", "Usage: hahascale file get [CODE] FOLDER"));
        }
        folder = items.pop().unwrap_or_default().into();
        code = items.pop().map(|c| c.to_lowercase().trim_end_matches(':').to_string());
        if !folder.is_dir() {
            stop(say!("没有这个目录：{}", "No such folder: {}", folder.display()));
        }
        if code.is_none() && !args.on("pair") {
            return Ok(take_files(args, &folder));
        }
    }
    catch_interrupt();
    let api = Control::new();
    let temporary = sign_in(&api)?;
    let result = api.pair(code.as_deref()).and_then(|mut pair| {
        let result = exchange(&mut pair, code.is_none(), sending, &files, &folder, args.text("conflict").unwrap_or("skip"));
        pair.close();
        result
    });
    if temporary {
        let _ = api.logout();
    }
    result.map(|()| true)
}
fn exchange(pair: &mut Pair, first: bool, sending: bool, files: &[(String, Vec<u8>)], folder: &Path, conflict: &str) -> Result<(), Fail> {
    if first {
        println!("{}\n\n    {}\n", L("在另一台设备的“互传”中输入配对码，2 分钟内有效：", "Enter this code under Transfers on your other device within 2 minutes:"), pair.code);
        println!("{}{}", L("另一台 Linux 可运行：", "On another Linux device: "),
            if sending { format!("hahascale file get {} .", pair.code) } else { format!("hahascale file cp {} {}:", L("文件", "FILE"), pair.code) });
    }
    wait_for(pair, |p| p.joined)?;
    if sending {
        send_files(pair, files)
    } else {
        get_files(pair, folder, conflict)
    }
}
fn send_files(pair: &mut Pair, files: &[(String, Vec<u8>)]) -> Result<(), Fail> {
    for (number, (name, data)) in files.iter().enumerate() {
        // The other side may not have taken the previous file yet.
        while let Err(e) = pair.upload(name, data) {
            if number == 0 {
                return Err(e);
            }
            pause(5.0)?;
            pair.poll()?;
        }
        println!("{}{name}", L("已发送 ", "Sent "));
        let (last, sent) = (number == files.len() - 1, Instant::now());
        let mut asked = false;
        while last || sent.elapsed() < Duration::from_secs(10) {
            pause(1.0)?;
            let lines = match pair.poll() {
                Err(Fail::Problem(_)) if last => {
                    println!("{}", L("对方已结束配对。", "The other device ended the pairing."));
                    return Ok(());
                }
                other => other?,
            };
            if lines.contains(&received(name)) {
                println!("{}", L("对方已保存。", "Saved on the other device."));
                break;
            }
            if last && !asked && sent.elapsed() > Duration::from_secs(10) {
                asked = true;
                println!("{}", L("正在等待对方保存。对方保存后，按 Ctrl+C 结束。", "Waiting for the other device. Press Ctrl+C once it has saved the file."));
            }
        }
    }
    Ok(())
}
fn get_files(pair: &mut Pair, folder: &Path, conflict: &str) -> Result<(), Fail> {
    println!("{}", L("已配对，正在等待文件。按 Ctrl+C 结束。", "Paired. Waiting for files. Press Ctrl+C to stop."));
    let mut count = 0;
    loop {
        match wait_for(pair, |p| p.pending.is_some()) {
            Err(Fail::Problem(_)) if count > 0 => {
                println!("{}", L("配对已结束。", "The pairing ended."));
                return Ok(());
            }
            other => other?,
        }
        let Some(file) = pair.pending.clone() else { continue };
        let data = pair.download(&file)?;
        save(folder, &file.name, &mut &data[..], conflict)?;
        count += 1;
        pair.discard(&file)?;
        pair.say(&received(&file.name))?;
    }
}
fn save(folder: &Path, name: &str, data: &mut dyn io::Read, conflict: &str) -> Result<bool, Fail> {
    let taken = |path: &Path| path.symlink_metadata().is_ok();
    let mut path = folder.join(name);
    if conflict == "rename" {
        let mut number = 1;
        while taken(&path) {
            path = folder.join(peer::numbered(name, number));
            number += 1;
        }
    }
    if conflict == "skip" && taken(&path) {
        println!("{}{}", L("已存在，未保存：", "Already exists, not saved: "), path.display());
        return Ok(false);
    }
    let temp = temporary(folder);
    let stored = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .and_then(|mut f| io::copy(data, &mut f))
        .and_then(|_| fs::rename(&temp, &path));
    if let Err(e) = stored {
        let _ = fs::remove_file(&temp);
        return api::problem(format!("{}: {e}", path.display()));
    }
    println!("{}{}", L("已保存 ", "Saved "), path.display());
    Ok(true)
}

// -- entry -------------------------------------------------------------------
pub fn known(name: &str) -> bool {
    ENTRIES.iter().any(|e| e.name == name) || matches!(name, "help" | "-h" | "--help")
}
pub fn main(argv: &[String], engine: PathBuf) -> ExitCode {
    text::load(&text::data_folder());
    let name = argv[0].as_str();
    let Some(entry) = ENTRIES.iter().find(|e| e.name == name) else {
        help(argv.get(1).and_then(|n| ENTRIES.iter().find(|e| e.name == n)));
        return ExitCode::SUCCESS;
    };
    if name == "ssh" && !argv.get(1).is_some_and(|a| matches!(a.as_str(), "-h" | "--help")) {
        extra::ssh(&argv[1..]); // The other words are for ssh.
    }
    let args = match parse(entry, &argv[1..]) {
        Ok(Some(args)) => args,
        Ok(None) => {
            help(Some(entry));
            return ExitCode::SUCCESS;
        }
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };
    let good = match name {
        "service" if args.on("enable") => {
            open_service(true);
            talk(&open_service(false), json!({"do": "set", "operator": caller()}));
            true
        }
        "service" => return crate::service::main(engine),
        "up" => up(&args, false),
        "login" => up(&args, true),
        "set" => change(&args),
        "down" => {
            ask("down");
            println!("{}", L("已断开。", "Disconnected."));
            true
        }
        "logout" => {
            ask("logout");
            println!("{}", L("已退出登录。", "Signed out."));
            true
        }
        "status" => status(&args),
        "ping" => ping(&args),
        "ip" => show_ip(&args),
        "whois" => whois(&args),
        "trust" => trust(&args),
        "exit-node" => exit_nodes(&args),
        "switch" => accounts(&args),
        "netcheck" => netcheck(&args),
        "version" => version(&args),
        "update" => update(&args),
        "get" => extra::get(&args),
        "whoami" => extra::whoami(&args),
        "wait" => extra::wait(&args),
        "nc" => extra::nc(&args),
        "metrics" => extra::metrics(&args),
        "bugreport" => extra::bugreport(),
        "configure" => extra::configure(&args),
        "completion" => extra::completion(&args),
        "licenses" => extra::licenses(),
        "serve" => offers::serve(&args),
        "funnel" => offers::funnel(&args),
        "drive" => offers::drive(&args),
        "cert" => offers::cert(&args),
        "lock" => offers::lock(&args),
        "approve" => offers::approve(&args),
        "appc-routes" => offers::sites(&args),
        "web" => offers::web(&args),
        "dns" => offers::dns(&args),
        "syspolicy" => offers::policy(&args),
        _ => match transfer(&args) {
            Ok(good) => good,
            Err(Fail::Problem(message)) => stop(message),
            Err(Fail::Canceled) => {
                println!();
                return ExitCode::from(130);
            }
        },
    };
    if good {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn read(line: &[&str]) -> Result<Option<Args>, String> {
        let argv: Vec<_> = line[1..].iter().map(|v| v.to_string()).collect();
        parse(ENTRIES.iter().find(|e| e.name == line[0]).unwrap(), &argv)
    }
    fn good(line: &[&str]) -> Args {
        read(line).unwrap().unwrap()
    }
    #[test]
    fn options() {
        let request = |line: &[&str]| Value::from(settings(&good(line)));
        assert_eq!(request(&["set", "--advertise-exit-node"]), json!({"exit": "share"}));
        assert_eq!(request(&["set", "--exit-node="]), json!({"exit": ""}));
        assert_eq!(request(&["set", "--exit-node", "pc", "--yes", "--exit-node-protocol=ipv4"]), json!({"exit": "pc", "family": 4}));
        assert_eq!(request(&["set", "-hostname=x", "--direct-sharing", "once"]), json!({"share": "once", "hostname": "x"}));
        assert_eq!(request(&["set", "--operator=1000"]), json!({"operator": 1000}));
        assert_eq!(request(&["set", "--ssh", "--accept-dns=false", "--advertise-routes=10.0.0.0/24, 10.1.0.0/24"]),
            json!({"extra": {"ssh": true, "accept-dns": false, "advertise-routes": ["10.0.0.0/24", "10.1.0.0/24"]}}));
        assert_eq!(request(&["set", "--advertise-routes=", "--advertise-tags=tag:a", "--nickname="]), json!({"extra": {"advertise-routes": []}, "tags": ["tag:a"], "nickname": ""}));
        assert_eq!(request(&["set", "--advertise-connector=Example.com, b.org"]), json!({"extra": {"advertise-connector": ["example.com", "b.org"]}}));
        assert!(good_tag("tag:Web-1") && !good_tag("tag:1") && !good_tag("web") && !good_tag("tag:") && !good_tag("tag:abcdefghijklmnopqrstu"));
    }
    #[test]
    fn switches_and_items() {
        let args = good(&["ping", "--until-direct=false", "-c", "3", "pc"]);
        assert_eq!((args.unless_off("until-direct"), args.text("c"), args.item(0)), (false, Some("3"), Some("pc")));
        let args = good(&["ping", "--until-direct", "pc", "--count=0"]);
        assert_eq!((args.unless_off("until-direct"), args.text("c"), args.item(0)), (true, Some("0"), Some("pc")));
        assert_eq!(good(&["status", "--peers", "false"]).unless_off("peers"), false);
        assert!(good(&["ip", "-4", "-1"]).on("1"));
        assert_eq!(good(&["file", "cp", "--", "-a", "b"]).items, ["cp", "-a", "b"]);
        assert_eq!(read(&["status", "-h"]), Ok(None));
        let args = good(&["configure", "--enable-startup", "systray"]);
        assert_eq!((args.text("enable-startup"), args.item(0)), (Some("true"), Some("systray")));
        assert_eq!(good(&["configure", "systray", "--enable-startup", "freedesktop"]).text("enable-startup"), Some("freedesktop"));
    }
    #[test]
    fn mistakes_change_nothing() {
        for line in [&["up", "--login-server=https://a"][..], &["set", "--netfilter-mode=x"], &["set", "--relay-server-port=1"], &["configure", "systray", "--enable-startup=x"], &["set", "--odd"], &["set", "pc"], &["ping"],
                     &["set", "--exit-node"], &["set", "--exit-node-protocol=ip"], &["set", "--advertise-exit-node=maybe"], &["file"]] {
            assert!(read(line).is_err(), "{line:?}");
        }
    }
    #[test]
    fn public_addresses() {
        for ip in ["8.8.8.8", "2606:4700::1", "::ffff:8.8.8.8"] {
            assert!(public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["10.1.1.1", "192.168.1.2", "100.64.0.1", "127.0.0.1", "::1", "fd73::1", "fe80::1", "::ffff:10.0.0.1"] {
            assert!(!public(ip.parse().unwrap()), "{ip}");
        }
    }
    #[test]
    fn saved_files() {
        let folder = temporary(&env::temp_dir());
        fs::create_dir(&folder).unwrap();
        let count = || fs::read_dir(&folder).unwrap().count();
        save(&folder, "a.txt", &mut &b"1"[..], "skip").unwrap();
        save(&folder, "a.txt", &mut &b"2"[..], "skip").unwrap();
        assert_eq!((fs::read(folder.join("a.txt")).unwrap(), count()), (b"1".to_vec(), 1));
        save(&folder, "a.txt", &mut &b"3"[..], "rename").unwrap();
        assert_eq!(fs::read(folder.join("a (1).txt")).unwrap(), b"3");
        save(&folder, "a.txt", &mut &b"4"[..], "overwrite").unwrap();
        assert_eq!((fs::read(folder.join("a.txt")).unwrap(), count()), (b"4".to_vec(), 2));
        fs::remove_dir_all(folder).unwrap();
    }
}
