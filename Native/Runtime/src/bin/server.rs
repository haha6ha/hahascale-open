//! Foreground-only exit provider. No password, token or cookie arguments.
#[path = "server/account.rs"]
mod account;
#[path = "linux/icmp.rs"]
mod icmp;
#[path = "server/settings.rs"]
mod settings;
use account::{Account, Directory, Ticket, MAX_AGE};
use hahascale_runtime::{now, Identity, Runtime};
use icmp::{address, hex, invalid, slot};
use settings::{Keys, Mode, Settings};
use std::{
    collections::{BTreeMap, HashSet},
    env,
    io::{self, IsTerminal, Write},
    net::IpAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, TryRecvError},
        Arc,
    },
    thread,
    time::Duration,
};

const ORIGIN: &str = "https://haha2.cc.cd";
const OS: &str = if cfg!(windows) { "Windows" } else { "Linux" };
const VERSION: &str = env!("CARGO_PKG_VERSION");
static ZH: AtomicBool = AtomicBool::new(false);
static STOP: AtomicBool = AtomicBool::new(false);
fn text<'a>(zh: &'a str, en: &'a str) -> &'a str {
    if ZH.load(Ordering::Relaxed) {
        zh
    } else {
        en
    }
}
fn stopping() -> bool {
    STOP.load(Ordering::Acquire)
}
fn default_chinese() -> bool {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetUserDefaultUILanguage() -> u16;
        }
        // SAFETY: this Win32 query takes no arguments and only returns a LANGID.
        (unsafe { GetUserDefaultUILanguage() } & 0x03ff) == 4
    }
    #[cfg(not(windows))]
    {
        ["LC_ALL", "LC_MESSAGES", "LANG"]
            .iter()
            .find_map(|key| env::var(key).ok().filter(|v| !v.is_empty()))
            .is_some_and(|v| {
                v.split(['-', '_', '.', '@'])
                    .next()
                    .is_some_and(|s| s.eq_ignore_ascii_case("zh"))
            })
    }
}

#[derive(Default)]
struct Args {
    browser_login: bool,
    mode: Option<Mode>,
    retry: Option<u64>,
    login_days: Option<u16>,
    action: Option<String>,
}
impl Args {
    fn parse(args: impl IntoIterator<Item = String>) -> io::Result<Self> {
        let mut out = Self::default();
        let mut args = args.into_iter();
        let mut seen = HashSet::new();
        while let Some(key) = args.next() {
            if !seen.insert(key.clone()) {
                return Err(invalid());
            }
            match key.as_str() {
                "-h" | "--help" | "--version" | "--diagnose" if out.action.is_none() => {
                    out.action = Some(key)
                }
                "--direct-share" => out.mode = Some(args.next().ok_or_else(invalid)?.parse()?),
                "--browser-login" => out.browser_login = true,
                "--retry" => out.retry = Some(settings::retry(&args.next().ok_or_else(invalid)?)?),
                "--login-days" => {
                    let raw = args.next().ok_or_else(invalid)?;
                    let days = raw.parse::<u16>().map_err(|_| invalid())?;
                    if raw != days.to_string()
                        || !matches!(days, 1 | 3 | 7 | 14 | 30 | 90 | 180 | 365 | 730)
                    {
                        return Err(invalid());
                    }
                    out.login_days = Some(days);
                }
                "--lang" => ZH.store(
                    match args.next().as_deref() {
                        Some("zh") => true,
                        Some("en") => false,
                        _ => return Err(invalid()),
                    },
                    Ordering::Relaxed,
                ),
                _ => return Err(invalid()),
            }
        }
        if out.action.is_some()
            && (out.browser_login
                || out.mode.is_some()
                || out.retry.is_some()
                || out.login_days.is_some())
        {
            return Err(invalid());
        }
        Ok(out)
    }
}

fn ask(prompt: &str) -> io::Result<String> {
    print!("{prompt}  ");
    io::stdout().flush()?;
    let mut s = String::new();
    if io::stdin().read_line(&mut s)? == 0 {
        return Err(io::ErrorKind::Interrupted.into());
    }
    Ok(s.trim().to_owned())
}
fn candidate(name: &str, ip: IpAddr) -> Option<(String, bool)> {
    let normalized = name.to_ascii_lowercase();
    if name.is_empty()
        || [
            "tun",
            "tap",
            "veth",
            "br-",
            "docker",
            "wg",
            "virbr",
            "utun",
            "zt",
            "tailscale",
            "hahascale",
            "vethernet",
            "vmnet",
            "vmware network adapter",
            "virtualbox host-only",
        ]
        .iter()
        .any(|p| normalized.starts_with(p))
    {
        return None;
    }
    let v6 = match ip {
        IpAddr::V4(v) if v.is_private() && !v.octets().starts_with(&[10, 203]) => false,
        IpAddr::V6(v)
            if v.octets()[0] & 0xe0 == 0x20 && !v.octets().starts_with(&[0x20, 1, 0x0d, 0xb8]) =>
        {
            true
        }
        _ => return None,
    };
    let safe = name
        .chars()
        .take(64)
        .map(|c| {
            if c.is_alphanumeric() || " -_".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    Some((safe, v6))
}
fn diagnose() -> io::Result<()> {
    // Offline only. Report interface names and families, never IP addresses.
    let mut candidates = BTreeMap::<String, [bool; 2]>::new();
    for iface in if_addrs::get_if_addrs()? {
        if !iface.is_oper_up() || iface.is_loopback() || iface.is_link_local() {
            continue;
        }
        if let Some((name, v6)) = candidate(&iface.name, iface.ip()) {
            candidates.entry(name).or_default()[v6 as usize] = true;
        }
    }
    if candidates.is_empty() {
        println!("{}", text("未检测到候选网卡。", "No candidate adapter."));
    }
    for (name, [v4, v6]) in candidates {
        println!(
            "{} {name}{}{}",
            text("离线候选网卡", "Offline adapter candidate"),
            if v4 { "   LAN IPv4" } else { "" },
            if v6 { "   IPv6" } else { "" }
        );
    }
    println!(
        "{}",
        text(
            "连接时优先采用实际控制连接的网卡。未登录、未联网、未验证直连。",
            "The live control route takes priority. No login, network or direct-path test performed."
        )
    );
    Ok(())
}
#[derive(Default)]
struct Paths(BTreeMap<u16, &'static str>);
impl Paths {
    fn refresh(&mut self, mesh: &Runtime) {
        let mut current = BTreeMap::new();
        let lan = mesh.paths(1);
        for slot in mesh.paths(5) {
            current.insert(slot, text("近期 VPS 中继", "Recent VPS relay"));
        }
        for slot in mesh.paths(6) {
            current.insert(
                slot,
                if lan.contains(&slot) {
                    text("局域网直连", "LAN direct")
                } else {
                    text("P2P 直连", "P2P direct")
                },
            );
        }
        for (peer, path) in &current {
            if self.0.get(peer) != Some(path) {
                println!(
                    "{} {}   {}",
                    text("出口回程", "Exit return"),
                    address(*peer),
                    path
                )
            }
        }
        for peer in self.0.keys().filter(|p| !current.contains_key(p)) {
            println!(
                "{} {}   {}",
                text("出口回程", "Exit return"),
                address(*peer),
                text("路径待确认", "Path not confirmed")
            );
        }
        self.0 = current;
    }
}
fn authorize(mesh: &mut Runtime, dir: &Directory) -> io::Result<()> {
    if now().saturating_sub(dir.fetched) >= MAX_AGE {
        return Err(io::ErrorKind::TimedOut.into());
    }
    mesh.update_authorized(&dir.own, &dir.guests);
    Ok(())
}
fn serve(api: &Arc<Account>, ticket: Ticket, shared: bool, keys: &Keys) -> io::Result<()> {
    let mut identity = keys.load()?;
    let mut mesh = Runtime::connect(
        ORIGIN,
        &ticket.token,
        &ticket.id,
        &ticket.ip,
        identity.clone(),
    )?;
    if stopping() {
        return Ok(());
    }
    let mut dir = api.directory(&ticket)?;
    if stopping() {
        return Ok(());
    }
    authorize(&mut mesh, &dir)?;
    let consent = mesh.set_direct_share(shared);
    mesh.provide_exit(true);
    println!(
        "{} {}   {}",
        text("出口已开启", "Exit active"),
        ticket.ip,
        if shared && consent {
            text(
                "跨账号直连已获本机同意",
                "Local cross-account consent enabled",
            )
        } else {
            text("跨账号仅中继", "Other accounts via relay only")
        }
    );
    let mut next = now() + 20_000;
    let mut refresh = None;
    let mut show = 0;
    let mut paths = Paths::default();
    while !stopping() {
        let time = now();
        if time.saturating_sub(dir.fetched) >= MAX_AGE {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if refresh.is_none() && time >= next {
            let (tx, rx) = mpsc::sync_channel(1);
            let api = Arc::clone(api);
            let ticket = ticket.clone();
            thread::spawn(move || {
                let _ = tx.send(api.directory(&ticket));
            });
            refresh = Some(rx);
        }
        if let Some(rx) = &refresh {
            match rx.try_recv() {
                Ok(result) => {
                    dir = result?;
                    authorize(&mut mesh, &dir)?;
                    next = time + 20_000;
                    refresh = None;
                }
                Err(TryRecvError::Disconnected) => return Err(invalid()),
                Err(TryRecvError::Empty) => {}
            }
        }
        for p in mesh.poll()? {
            if p.first().is_some_and(|v| v >> 4 == 6) {
                if hahascale_core::mesh_peer(&p, ticket.slot, false)
                    .is_some_and(|peer| dir.own.contains(&peer))
                {
                    if let Some(reply) = hahascale_core::mesh_echo6(&p, ticket.slot) {
                        mesh.submit_tun(&reply)?;
                    }
                }
            } else if icmp::echo_peer(&p, ticket.slot).is_some_and(|peer| dir.own.contains(&peer))
                && p[20] == 8
            {
                mesh.submit_tun(&icmp::reply(&p))?;
            }
        }
        while let Some((id, key)) = mesh.learned() {
            identity.learn(id, key);
            keys.save(&identity)?;
        }
        if time >= show {
            paths.refresh(&mesh);
            show = time + 1000;
        }
        thread::sleep(Duration::from_millis(5));
    }
    mesh.provide_exit(false);
    Ok(())
}

fn retry_session(
    mode: Mode,
    seconds: u64,
    mut dial: impl FnMut(bool) -> io::Result<()>,
    mut wait: impl FnMut(u64) -> bool,
) -> io::Result<()> {
    let mut first = true;
    while !stopping() {
        match dial(mode.enabled(first)) {
            Ok(()) => return Ok(()),
            Err(_) if stopping() => return Ok(()),
            Err(e) if seconds != 0 && account::retryable(&e) => {
                if first && mode == Mode::Once {
                    println!(
                        "{}",
                        text(
                            "本次跨账号直连许可已结束。",
                            "One-connection sharing consent ended."
                        )
                    );
                }
                first = false;
                println!(
                    "{} {seconds}",
                    text(
                        "出口断开，重试等待秒数",
                        "Exit disconnected. Retry delay in seconds"
                    )
                );
                if wait(seconds) {
                    break;
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
fn offer(api: &Arc<Account>, args: Args) -> io::Result<()> {
    if let Some(days) = args.login_days {
        api.set_login_days(days)?;
    }
    let dir = env::home_dir()
        .ok_or_else(invalid)?
        .join(".haha-desktop-exit");
    settings::prepare(&dir)?;
    let installation = settings::installation(&dir, &api.id)?;
    let keys = Keys::open(&dir, &api.id)?;
    let public = keys.load()?.public();
    let current = api.ticket(&installation, &public)?;
    let prefs = Settings::open(&dir, &api.owner, &current)?;
    let mode = match args.mode {
        Some(v) => v,
        None => {
            let input = ask(&format!(
                "{} [{}]",
                text(
                    "跨账号直连 off 关闭 / once 仅本次 / always 始终开启，回车保留",
                    "Cross-account direct off / once / always, Enter keeps"
                ),
                prefs.mode.code()
            ))?;
            if input.is_empty() {
                prefs.mode
            } else {
                input.parse()?
            }
        }
    };
    if mode != Mode::Off && mode != prefs.mode {
        let question = if mode == Mode::Always {
            text(
                "同意以后登录和重连时交换地址？输入 YES 确认。",
                "Allow address exchange after future logins and reconnects? Type YES to confirm.",
            )
        } else {
            text(
                "仅允许本次连接交换地址？输入 YES 确认。",
                "Allow address exchange on this connection only? Type YES to confirm.",
            )
        };
        if ask(question)? != "YES" {
            return Ok(());
        }
    }
    let seconds = args.retry.unwrap_or(prefs.seconds);
    prefs.save(mode, seconds)?;
    println!(
        "{} {}   {} {}",
        text("跨账号直连", "Cross-account direct"),
        mode.code(),
        text("重试间隔（秒，0 为关闭）", "Retry seconds (0 disables)"),
        seconds
    );
    println!(
        "{}",
        text(
            "按回车或 Ctrl+C 停止并注销。",
            "Press Enter or Ctrl+C to stop and sign out."
        )
    );
    thread::spawn(|| {
        let _ = io::stdin().read_line(&mut String::new());
        STOP.store(true, Ordering::Release);
    });
    retry_session(
        mode,
        seconds,
        |shared| {
            let ticket = api.ticket(&installation, &public)?;
            current.verify(&ticket)?;
            if stopping() {
                return Ok(());
            }
            serve(api, ticket, shared, &keys)
        },
        |seconds| {
            for _ in 0..seconds * 10 {
                if stopping() {
                    return true;
                }
                thread::sleep(Duration::from_millis(100));
            }
            false
        },
    )
}
fn run(args: Args) -> io::Result<()> {
    println!("hahascale Server {VERSION}");
    match args.action.as_deref() {
        Some("--version") => return Ok(()),
        Some("--diagnose") => return diagnose(),
        Some(_) => {
            println!("hahascale-server [--lang en|zh] [--diagnose] [--direct-share off|once|always] [--retry 0|1|3|5|10|15|30|60]");
            println!("    [--browser-login] [--login-days 1|3|7|14|30|90|180|365|730]");
            println!(
                "{}",
                text(
                    "--browser-login 在另一台设备的浏览器输入登录码。",
                    "--browser-login shows a code to enter in your browser on any device."
                )
            );
            println!("{}",text("仅支持交互终端。跨账号直连默认关闭，默认 5 秒重连，0 表示关闭。","Interactive terminal only. Cross-account direct off by default. Retry after 5 seconds by default, 0 disables it."));
            return Ok(());
        }
        None => {}
    }
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() || !io::stderr().is_terminal() {
        eprintln!(
            "{}",
            text(
                "请使用交互式终端，无法通过文件或管道登录。",
                "Use an interactive terminal. Piped or redirected login is disabled."
            )
        );
        return Err(invalid());
    }
    println!("{OS}   {ORIGIN}");
    println!("{}",text("同账号及已授权的其他账号可借用本机公网 IPv4 和带宽，网站会看到本机公网 IP。只在可信网络使用。",
        "Authorized devices can use this public IPv4 and your bandwidth. Sites see this IP. Share only on a trusted network."));
    println!("{}",text("跨账号直连会向获授权的设备披露公网 IPv4，同一公网下也可能披露局域网地址。",
        "Cross-account direct discloses your public IPv4 to authorized devices and may disclose LAN addresses behind the same public IP."));
    if ask(text(
        "输入 YES 同意提供出口，按回车取消。",
        "Enter YES to offer this exit or press Enter to cancel.",
    ))? != "YES"
    {
        return Ok(());
    }
    let credentials = if args.browser_login {
        None
    } else {
        let name = rpassword::prompt_password(text("账号（隐藏输入）  ", "Account (hidden)  "))?;
        let password =
            rpassword::prompt_password(text("密码（隐藏输入）  ", "Password (hidden)  "))?;
        Some((name, password))
    };
    ctrlc::set_handler(|| STOP.store(true, Ordering::Release)).map_err(|_| invalid())?;
    let api = Arc::new(match credentials {
        Some((name, password)) => Account::login(&name, password)?,
        None => match Account::browser_login() {
            Ok(account) => account,
            Err(_) if stopping() => return Ok(()),
            Err(e) => return Err(e),
        },
    });
    let result = if stopping() {
        Ok(())
    } else {
        offer(&api, args)
    };
    if api.logout().is_err() {
        eprintln!(
            "{}",
            text(
                "未确认注销，请在用户中心检查登录会话。",
                "Sign-out not confirmed. Review your sessions in the web console."
            )
        );
    }
    result
}
fn main() {
    ZH.store(default_chinese(), Ordering::Relaxed);
    let args = match Args::parse(env::args().skip(1)) {
        Ok(args) => args,
        Err(_) => {
            eprintln!(
                "{}",
                text("参数无效，请查看 --help。", "Invalid options. See --help.")
            );
            std::process::exit(2)
        }
    };
    if let Err(e) = run(args) {
        eprintln!("{} ({:?})",text("出口已停止。请检查登录、网络、设备标识、权限或是否已有进程。","Exit stopped. Check sign-in, network, device identity, permissions or an existing process."),e.kind());
        std::process::exit(1)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn diagnosis_is_local_and_excludes_tunnels_and_unsuitable_addresses() {
        for (name, ip) in [
            ("eth0", "10.203.0.5"),
            ("eth0", "127.0.0.1"),
            ("eth0", "169.254.0.1"),
            ("eth0", "198.51.100.5"),
            ("wg0", "10.0.0.1"),
            ("tun0", "192.168.1.1"),
            ("VMware Network Adapter VMnet1", "192.168.1.1"),
            ("eth0", "::1"),
            ("eth0", "fe80::1"),
            ("eth0", "fd00::1"),
        ] {
            assert!(candidate(name, ip.parse().unwrap()).is_none());
        }
        assert_eq!(
            candidate("网卡\n1", "172.24.0.1".parse().unwrap()),
            Some(("网卡_1".into(), false))
        );
        assert_eq!(
            candidate("en0", "2001:800::2".parse().unwrap()),
            Some(("en0".into(), true))
        );
    }
    #[test]
    fn interactive_only_and_explicit_options() {
        let parse = |s: &str| Args::parse(s.split_whitespace().map(str::to_string));
        for s in [
            "--retry 2",
            "--login-days 24",
            "--login-days 01",
            "--login-days 731",
            "--login-days 3 --login-days 7",
            "--diagnose --login-days 1",
            "--browser-login --diagnose",
            "--browser-login --browser-login",
            "--retry 5 --retry 10",
            "--direct-share invalid",
            "--password foo",
            "--help --direct-share always",
            "--lang fr",
            "--token a",
        ] {
            assert!(parse(s).is_err())
        }
        let args = parse("--retry 60 --direct-share once").unwrap();
        assert_eq!(args.login_days, None);
        assert!(
            parse("--browser-login --login-days 7")
                .unwrap()
                .browser_login
        );
        for days in [1, 3, 7, 14, 30, 90, 180, 365, 730] {
            assert_eq!(
                parse(&format!("--login-days {days}")).unwrap().login_days,
                Some(days)
            );
        }
        assert_eq!(args.mode, Some(Mode::Once));
        assert_eq!(args.retry, Some(60));
    }
    #[test]
    fn only_transport_failures_reconnect_and_once_does_not_persist() {
        let mut states = Vec::new();
        let r = retry_session(
            Mode::Once,
            5,
            |enabled| {
                states.push(enabled);
                if states.len() == 1 {
                    Err(io::ErrorKind::ConnectionReset.into())
                } else {
                    Err(io::ErrorKind::PermissionDenied.into())
                }
            },
            |seconds| {
                assert_eq!(seconds, 5);
                false
            },
        );
        assert_eq!(states, [true, false]);
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }
}
