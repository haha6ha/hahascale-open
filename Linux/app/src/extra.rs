//! Commands that only read the state of the service or start another program.
use crate::{
    api::VERSION,
    commands::{ask, device, devices, print_json, stop, words, Args, Entry, Kind, ENTRIES},
    say,
    text::{self, L},
};
use hahascale_serve::kube;
use serde_json::{json, Value};
use std::{
    env, fs,
    io::{self, Read, Write},
    net::{IpAddr, Shutdown, SocketAddr, TcpStream},
    os::unix::process::CommandExt,
    path::Path,
    process::{exit, Command},
    thread,
    time::{Duration, Instant},
};

/// 90, 90s, 2m or 1h. None for no limit, which is 0.
pub fn duration(value: &str) -> Option<Duration> {
    let at = value.find(|c: char| !c.is_ascii_digit()).unwrap_or(value.len());
    let unit = match &value[at..] {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        _ => u64::MAX,
    };
    let seconds = value[..at].parse().ok().filter(|_| unit != u64::MAX).and_then(|n: u64| n.checked_mul(unit));
    let Some(seconds) = seconds else {
        stop(say!("时长无效：{}。例如 30s、2m。", "Invalid duration: {}. Use for example 30s or 2m.", value));
    };
    (seconds > 0).then(|| Duration::from_secs(seconds))
}
fn connected() -> Value {
    let reply = ask("status");
    if reply["state"] != "on" {
        stop(L("尚未连接。", "Not connected."));
    }
    reply
}
fn own(reply: &Value) -> Value {
    devices(reply).into_iter().find(|d| d["me"] == true).unwrap_or(Value::Null)
}

// -- settings and identity ---------------------------------------------------
pub(crate) fn get(args: &Args) -> bool {
    let reply = ask("status");
    let chosen = &reply["exit"];
    let share = chosen["ip"] == "share";
    let family = match chosen["family"].as_u64() {
        Some(4) => "ipv4",
        Some(6) => "ipv6",
        _ => "auto",
    };
    let more = &reply["extra"];
    let joined = |v: &Value, key: Option<&str>| Value::from(v.as_array().into_iter().flatten().filter_map(|v| key.map_or(v, |k| &v[k]).as_str()).collect::<Vec<_>>().join(","));
    let rows = [
        ("accept-dns", more["accept-dns"].clone()),
        ("accept-routes", more["accept-routes"].clone()),
        ("adapter", reply["adapter_always"].clone()),
        ("advertise-connector", joined(&more["advertise-connector"], None)),
        ("advertise-exit-node", share.into()),
        ("advertise-routes", joined(&more["routes"], Some("cidr"))),
        ("advertise-tags", joined(&own(&reply)["tags"], None)),
        ("auto-update", reply["auto_update"].clone()),
        ("direct-sharing", reply["share"].clone()),
        ("exit-node", if share { "".into() } else { chosen["ip"].clone() }),
        ("exit-node-protocol", family.into()),
        ("hostname", words(&own(&reply), "name").into()),
        ("netfilter-mode", more["netfilter-mode"].clone()),
        ("nickname", words(&reply, "nickname").into()),
        ("operator", reply["operator"].clone()),
        ("report-posture", more["report-posture"].clone()),
        ("shields-up", reply["shields"].clone()),
        ("snat-subnet-routes", more["snat-subnet-routes"].clone()),
        ("ssh", more["ssh"].clone()),
        ("stateful-filtering", more["stateful-filtering"].clone()),
        ("update-check", more["update-check"].clone()),
        ("webclient", more["webclient"].clone()),
    ];
    let plain = |v: &Value| v.as_str().map_or_else(|| v.to_string(), Into::into);
    if let Some(name) = args.item(0).filter(|n| *n != "all") {
        let Some((_, value)) = rows.iter().find(|r| r.0 == name) else {
            stop(say!("没有这个设置：{}", "No such setting: {}", name));
        };
        if args.on("json") {
            print_json(value);
        } else {
            println!("{}", plain(value));
        }
    } else if args.on("json") {
        print_json(&rows.into_iter().map(|(k, v)| (k.to_string(), v)).collect::<serde_json::Map<_, _>>().into());
    } else if args.on("set-flags") {
        println!("{}", rows.iter().map(|(k, v)| format!("--{k}={}", quoted(&plain(v)))).collect::<Vec<_>>().join(" "));
    } else {
        for (name, value) in &rows {
            println!("{name:<20} {}", plain(value));
        }
    }
    true
}
/// One word for a shell.
fn quoted(value: &str) -> String {
    if value.chars().all(|c| c.is_ascii_alphanumeric() || "-_.:/,".contains(c)) {
        return value.into();
    }
    format!("'{}'", value.replace('\'', "'\\''"))
}
pub(crate) fn whoami(args: &Args) -> bool {
    let reply = connected();
    let me = own(&reply);
    if args.on("json") {
        print_json(&json!({"user": reply["user"], "id": me["id"], "name": me["name"], "ip": me["ip"], "ipv6": me["ipv6"], "os": me["os"]}));
        return true;
    }
    println!("{}{}", L("设备  ", "Device   "), words(&me, "name"));
    println!("{}{}", L("账号  ", "Account  "), words(&reply, "user"));
    println!("IP{}{}", L("    ", "       "), format!("{}  {}", words(&reply, "ip"), words(&me, "ipv6")).trim());
    true
}
/// Until the connection and, unless it is off, the adapter are ready.
pub(crate) fn wait(args: &Args) -> bool {
    let end = args.text("timeout").and_then(duration).map(|d| Instant::now() + d);
    loop {
        let ready = crate::commands::connect().is_ok() && {
            let reply = ask("status");
            reply["state"] == "on" && (reply["adapter"] == true || reply["adapter_wanted"] == false)
        };
        if ready {
            return true;
        }
        if end.is_some_and(|at| Instant::now() >= at) {
            eprintln!("{}", L("等待超时。", "Timed out."));
            return false;
        }
        thread::sleep(Duration::from_millis(500));
    }
}

// -- connections to a device -------------------------------------------------
/// The private address of a device, by name or IP.
pub(crate) fn target(name: &str) -> (IpAddr, Value) {
    let reply = connected();
    if reply["adapter"] != true {
        stop(L("虚拟网卡未启用。先运行 hahascale set --adapter。", "The adapter is off. Run hahascale set --adapter first."));
    }
    let row = device(&reply, name.trim_matches(['[', ']']));
    let ip = if name.contains(':') { words(&row, "ipv6") } else { words(&row, "ip") };
    match ip.parse() {
        Ok(ip) => (ip, row),
        Err(_) => stop(L("这台设备没有可用的地址。", "This device has no usable address.")),
    }
}
/// Connect the standard streams to a port.
pub(crate) fn nc(args: &Args) -> bool {
    let Some(port) = args.items[1].parse::<u16>().ok().filter(|p| *p > 0) else {
        stop(L("端口无效。", "Invalid port."));
    };
    let (ip, _) = target(&args.items[0]);
    let link = TcpStream::connect_timeout(&SocketAddr::new(ip, port), Duration::from_secs(15))
        .unwrap_or_else(|e| stop(format!("{}:{port}: {e}", args.items[0])));
    let _ = link.set_nodelay(true);
    let Ok(mut to) = link.try_clone() else { return false };
    thread::spawn(move || {
        let _ = pump(&mut io::stdin().lock(), &mut to);
        let _ = to.shutdown(Shutdown::Write);
    });
    pump(&mut &link, &mut io::stdout().lock()).is_ok()
}
/// Unlike io::copy, every piece is passed on at once.
fn pump(from: &mut impl Read, to: &mut impl Write) -> io::Result<()> {
    let mut data = [0; 16384];
    loop {
        match from.read(&mut data) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                to.write_all(&data[..n])?;
                to.flush()?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}
/// The ssh program of the system. Words after the device belong to it.
pub fn ssh(argv: &[String]) -> ! {
    let Some(at) = argv.first().filter(|a| !a.starts_with('-')) else {
        eprintln!("{}", L("用法：hahascale ssh [用户@]设备 [ssh 的参数或命令]", "Usage: hahascale ssh [USER@]DEVICE [ARGUMENTS OR COMMAND FOR SSH]"));
        exit(2)
    };
    let (user, name) = at.rsplit_once('@').map_or(("", at.as_str()), |(u, n)| (u, n));
    let (ip, row) = target(name);
    let mut command = Command::new("ssh");
    // The name in known_hosts stays the same when the address changes.
    command.arg("-o").arg(format!("HostKeyAlias=hahascale-{}", words(&row, "id")));
    if !user.is_empty() {
        command.arg("-l").arg(user);
    }
    let failed = command.arg(ip.to_string()).args(&argv[1..]).exec();
    if failed.kind() == io::ErrorKind::NotFound {
        stop(L("没有找到 ssh 程序，请先安装 openssh-client。", "The ssh program is missing. Install openssh-client first."));
    }
    stop(format!("ssh: {failed}"))
}

// -- reports -----------------------------------------------------------------
fn counters() -> (u64, u64) {
    let names = fs::read_dir("/sys/class/net").into_iter().flatten().flatten();
    let found = names.map(|n| n.path()).find(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("hlink")));
    let read = |name: &str| {
        let path = found.as_ref()?.join("statistics").join(name);
        fs::read_to_string(path).ok()?.trim().parse().ok()
    };
    (read("rx_bytes").unwrap_or(0), read("tx_bytes").unwrap_or(0))
}
/// In the text format of Prometheus.
fn metrics_text() -> String {
    let reply = ask("status");
    let rows = devices(&reply);
    let count = |key: &str| rows.iter().filter(|d| d["me"] != true && d[key] == true).count();
    let (inside, outside) = counters();
    let mut all = String::new();
    let mut add = |name: &str, kind: &str, help: &str, values: &[(&str, u64)]| {
        all += &format!("# HELP hahascale_{name} {help}\n# TYPE hahascale_{name} {kind}\n");
        for (label, value) in values {
            all += &format!("hahascale_{name}{label} {value}\n");
        }
    };
    add("info", "gauge", "The version of the client.", &[(&format!("{{version=\"{VERSION}\"}}"), 1)]);
    add("connected", "gauge", "1 while connected.", &[("", u64::from(reply["state"] == "on"))]);
    add("devices", "gauge", "Other devices by state.", &[
        ("{state=\"online\"}", count("online") as u64),
        ("{state=\"direct\"}", count("direct") as u64),
        ("{state=\"relayed\"}", count("relayed") as u64),
    ]);
    add("inbound_bytes_total", "counter", "Bytes received through the adapter since it opened.", &[("", inside)]);
    add("outbound_bytes_total", "counter", "Bytes sent through the adapter since it opened.", &[("", outside)]);
    all
}
pub(crate) fn metrics(args: &Args) -> bool {
    match (args.item(0), args.item(1)) {
        (None | Some("print"), None) => print!("{}", metrics_text()),
        (Some("write"), Some(path)) => {
            // A collector must never read half a file.
            let temp = format!("{path}.{}.tmp", std::process::id());
            if let Err(e) = fs::write(&temp, metrics_text()).and_then(|()| fs::rename(&temp, path)) {
                let _ = fs::remove_file(&temp);
                stop(format!("{path}: {e}"));
            }
        }
        _ => stop(L("用法：hahascale metrics [print | write 文件]", "Usage: hahascale metrics [print | write FILE]")),
    }
    true
}
fn output(program: &str, args: &[&str]) -> String {
    Command::new(program).args(args).output().map_or_else(|e| format!("{program}: {e}\n"), |o| {
        String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr)
    })
}
/// A file for the user to send. Nothing leaves this computer by itself.
pub fn bugreport() -> bool {
    let name = format!("hahascale-bugreport-{}.txt", text::hex(&text::random::<6>().unwrap_or_default()));
    let status = if crate::commands::connect().is_ok() {
        let mut reply = ask("status");
        reply.as_object_mut().map(|r| r.remove("done"));
        format!("{reply:#}\n")
    } else {
        "The service is not running.\n".into()
    };
    let program = env::current_exe().unwrap_or_default().to_string_lossy().into_owned();
    let parts = [
        ("version", format!("{VERSION} {}\n", env::consts::ARCH)),
        ("system", fs::read_to_string("/etc/os-release").unwrap_or_default() + &output("uname", &["-a"])),
        ("status", status),
        ("netcheck", output(&program, &["netcheck"])),
        ("addresses", output("ip", &["address"])),
        ("routes", output("ip", &["route", "show", "table", "all"])),
        ("log", output("journalctl", &["-u", "hahascaled", "-n", "300", "--no-pager"])),
    ];
    let body: String = parts.iter().map(|(title, text)| format!("== {title}\n{text}\n")).collect();
    let folder = env::current_dir().unwrap_or_default();
    if !text::write(&folder, &name, Some(&body)) {
        stop(say!("无法写入 {}", "Could not write {}", folder.join(&name).display()));
    }
    println!("{}", folder.join(&name).display());
    eprintln!("{}", L("报告只保存在本机，没有上传。其中有账号名、设备名、IP 和路由，不含密码和登录凭据。发给别人前请先查看。",
        "The report stays on this computer. It has your account name, device names, addresses and routes, but no passwords or sign-in. Read it before you send it."));
    true
}
pub fn licenses() -> bool {
    let folder = env::current_exe().unwrap_or_default().with_file_name("Licenses");
    let Ok(notice) = fs::read_to_string(folder.join("NOTICE.txt")) else {
        stop(say!("没有找到许可文件：{}", "The license files are missing: {}", folder.display()));
    };
    println!("{}\n\n{}{}", notice.trim_end(), L("许可全文：", "Full texts: "), folder.display());
    true
}

// -- a cluster ----------------------------------------------------------------
fn kubeconfig(args: &Args) -> bool {
    let (Some(name), Some(from)) = (args.item(1), args.text("from")) else {
        stop(L("用法：hahascale configure kubeconfig 设备 --from=文件", "Usage: hahascale configure kubeconfig DEVICE --from=FILE"));
    };
    let row = device(&ask("status"), name);
    let yaml = fs::read_to_string(from).unwrap_or_else(|e| stop(format!("{from}: {e}")));
    let new = kube::rewrite(&yaml, words(&row, "ip")).unwrap_or_else(|e| stop(e));
    let safe: String = words(&row, "name").chars().map(|c| if c.is_alphanumeric() { c } else { '-' }).collect();
    let (folder, file) = (text::home().join(".kube"), format!("hahascale-{safe}.yaml"));
    if !text::write(&folder, &file, Some(&new)) {
        stop(say!("无法写入 {}", "Could not write {}", folder.join(&file).display()));
    }
    print!("{}", kube::describe(words(&row, "name"), &folder.join(&file).to_string_lossy()));
    true
}

// -- the desktop -------------------------------------------------------------
pub(crate) fn configure(args: &Args) -> bool {
    match args.item(0) {
        Some("systray") => {}
        Some("kubeconfig") => return kubeconfig(args),
        Some("synology" | "synology-cert" | "jetkvm") => stop(L("hahascale 没有这类设备的安装包，不需要这项设置。", "hahascale has no package for these devices, so this does not apply.")),
        Some("mac-vpn" | "sysext") => stop(L("这项设置只用于 macOS。", "This is for macOS only.")),
        _ => stop(L("用法：hahascale configure systray --enable-startup，或 hahascale configure kubeconfig 设备 --from=文件", "Usage: hahascale configure systray --enable-startup, or hahascale configure kubeconfig DEVICE --from=FILE")),
    }
    let Some(value) = args.text("enable-startup") else {
        stop(L("请加 --enable-startup，关闭用 --enable-startup=false。", "Add --enable-startup, or --enable-startup=false to turn it off."));
    };
    if value == "systemd" {
        stop(L("托盘图标由桌面启动，不使用 systemd。请用 --enable-startup=freedesktop，各种桌面都适用。", "The desktop starts the tray icon, not systemd. Use --enable-startup=freedesktop, which works on every desktop."));
    }
    let on = value != "false";
    if text::uid() == 0 {
        stop(L("请不要加 sudo，这是当前桌面用户的设置。", "Run this without sudo. It is a setting of the desktop user."));
    }
    let program = env::current_exe().unwrap_or_default();
    if !set_autostart(&program, on) {
        stop(L("无法保存自启动设置。", "Could not save the startup setting."));
    }
    println!("{}", if on { L("登录桌面后会自动显示托盘图标。", "The tray icon will start with the desktop.") } else { L("已关闭自启动。", "It no longer starts with the desktop.") });
    true
}
pub fn autostart_file() -> std::path::PathBuf {
    let root = env::var_os("XDG_CONFIG_HOME").map(std::path::PathBuf::from).filter(|p| p.is_absolute());
    root.unwrap_or_else(|| text::home().join(".config")).join("autostart/hahascale.desktop")
}
/// The desktop starts this file at sign-in.
pub fn set_autostart(program: &Path, on: bool) -> bool {
    use std::os::unix::fs::DirBuilderExt;
    let path = autostart_file();
    if !on {
        return fs::remove_file(&path).is_ok() || !path.exists();
    }
    let mut quoted = String::new();
    for c in program.to_string_lossy().chars() {
        // Escaped once for the argument and once for the string value.
        match c {
            '\\' => quoted += "\\\\\\\\",
            '"' | '`' | '$' => quoted += &format!("\\\\{c}"),
            '%' => quoted += "%%",
            c => quoted.push(c),
        }
    }
    let body = format!("[Desktop Entry]\nType=Application\nName=hahascale\nIcon=hahascale\nTerminal=false\nExec=\"{quoted}\" --background\n");
    let folder = path.parent().map(|p| fs::DirBuilder::new().recursive(true).mode(0o700).create(p));
    folder.is_some_and(|r| r.is_ok()) && fs::write(&path, body).is_ok()
}

// -- completion --------------------------------------------------------------
fn options(entry: &Entry) -> String {
    let dashes = |n: &str| if n.len() == 1 { format!("-{n}") } else { format!("--{n}") };
    let mut all: Vec<_> = entry.options.iter().copied().flatten().map(|o| {
        dashes(o.0) + if matches!(o.2, Kind::Text(..) | Kind::One(_)) { "=" } else { "" }
    }).collect();
    all.extend(entry.words.iter().map(|w| w.to_string()));
    all.join(" ")
}
fn script(shell: &str) -> Option<String> {
    let names: Vec<_> = ENTRIES.iter().map(|e| e.name).collect();
    let names = names.join(" ");
    let cases = |line: fn(&str, &str) -> String| ENTRIES.iter().map(|e| line(e.name, &options(e))).collect::<String>();
    Some(match shell {
        "bash" | "zsh" => {
            let start = if shell == "zsh" { "autoload -Uz compinit bashcompinit\nwhence compdef >/dev/null || compinit\nbashcompinit\n" } else { "" };
            format!("{start}_hahascale() {{\n  local word=\"${{COMP_WORDS[COMP_CWORD]}}\" list=\n  if [ \"$COMP_CWORD\" = 1 ]; then list=\"{names}\"; else case \"${{COMP_WORDS[1]}}\" in\n{}  esac; fi\n  COMPREPLY=($(compgen -W \"$list\" -- \"$word\"))\n}}\ncomplete -o default -F _hahascale hahascale\n",
                cases(|n, o| format!("    {n}) list=\"{o}\" ;;\n")))
        }
        "fish" => format!("complete -c hahascale -n __fish_use_subcommand -f -a '{names}'\n{}",
            cases(|n, o| format!("complete -c hahascale -n '__fish_seen_subcommand_from {n}' -a '{o}'\n"))),
        "powershell" => format!("Register-ArgumentCompleter -Native -CommandName hahascale -ScriptBlock {{\n  param($word, $line, $at)\n  $words = $line.CommandElements | ForEach-Object {{ \"$_\" }}\n  $list = '{names}'\n  if ($words.Count -gt 2 -or ($words.Count -eq 2 -and -not $word)) {{ $list = switch ($words[1]) {{\n{}  }} }}\n  $list -split ' ' | Where-Object {{ $_ -like \"$word*\" }}\n}}\n",
            cases(|n, o| format!("    '{n}' {{ '{o}' }}\n"))),
        _ => return None,
    })
}
pub(crate) fn completion(args: &Args) -> bool {
    let Some(script) = script(&args.items[0]) else {
        stop(L("支持 bash、zsh、fish 和 powershell。", "Choose bash, zsh, fish or powershell."));
    };
    print!("{script}");
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn durations() {
        assert_eq!(duration("90"), Some(Duration::from_secs(90)));
        assert_eq!((duration("2m"), duration("0s")), (Some(Duration::from_secs(120)), None));
    }
    #[test]
    fn shell_words() {
        assert_eq!((quoted("a-1"), quoted("a b'c")), ("a-1".into(), "'a b'\\''c'".into()));
        for shell in ["bash", "zsh", "fish", "powershell"] {
            let text = script(shell).unwrap();
            assert!(ENTRIES.iter().all(|e| text.contains(e.name)) && text.contains("--exit-node="));
        }
        assert!(script("tcsh").is_none());
    }
}
