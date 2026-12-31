//! Rules for the services of this program and for a shared subnet. Each part has chains or a table of its own.
use std::{
    io::Write,
    process::{Command, Stdio},
    sync::atomic::{AtomicU8, Ordering},
};

/// On, or chains without the rules that lead to them, or nothing at all.
pub const MODES: [&str; 3] = ["on", "nodivert", "off"];
static MODE: AtomicU8 = AtomicU8::new(0);
/// What is in place must be gone before.
pub fn set_mode(name: &str) {
    MODE.store(MODES.iter().position(|m| *m == name).unwrap_or(0) as u8, Ordering::Release);
}
fn mode() -> &'static str {
    MODES[usize::from(MODE.load(Ordering::Acquire))]
}

pub fn run(program: &str, args: &[&str], input: &str) -> bool {
    let child = Command::new(program).args(args).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
    let Ok(mut child) = child else { return false };
    let sent = child.stdin.take().is_some_and(|mut pipe| pipe.write_all(input.as_bytes()).is_ok());
    child.wait().is_ok_and(|s| s.success()) && sent
}
fn nft(input: &str) -> bool {
    run("nft", &["-f", "-"], input)
}
fn words(line: &str) -> Vec<&str> {
    line.split(' ').collect()
}
const FOUR: &str = "iptables";
const SIX: &str = "ip6tables";
fn table(program: &str, line: &str) -> bool {
    run(program, &[&["-w"][..], &words(line)].concat(), "")
}
/// A chain of our own in a table, and the rule that leads to it.
fn chain(program: &str, name: &str, place: &str, from: &str, jump: &str, rules: &[String]) -> bool {
    unchain(program, name, place, from, jump);
    table(program, &format!("-t {place} -N {name}")); // The administrator's own rule may have kept it.
    table(program, &format!("-t {place} -F {name}"))
        && rules.iter().all(|r| table(program, &format!("-t {place} -A {name} {r}")))
        && (mode() == "nodivert" || table(program, &format!("-t {place} -I {from} 1{jump} -j {name}")))
}
fn unchain(program: &str, name: &str, place: &str, from: &str, jump: &str) {
    if mode() == "on" {
        while table(program, &format!("-t {place} -D {from}{jump} -j {name}")) {}
    }
    table(program, &format!("-t {place} -F {name}"));
    if mode() == "on" {
        table(program, &format!("-t {place} -X {name}"));
    }
}

/// A firewall that refuses everything new, such as ufw, still lets the devices reach these.
/// Rules of nftables cannot do this for another table, so without iptables nothing changes.
pub fn open_ports(tcp: &[u16], udp: &[u16]) {
    if mode() == "off" {
        return;
    }
    let rule = |kind: &str, port: &u16| format!("-p {kind} --dport {port} -j ACCEPT");
    let rules: Vec<_> = tcp.iter().map(|p| rule("tcp", p)).chain(udp.iter().map(|p| rule("udp", p))).collect();
    for program in [FOUR, SIX] {
        if rules.is_empty() {
            unchain(program, "HAHASCALE-PORTS", "filter", "INPUT", " -i hlink+");
        } else {
            chain(program, "HAHASCALE-PORTS", "filter", "INPUT", " -i hlink+", &rules);
        }
    }
}

/// Another ssh server has port 22. Connections of the private network go to ours.
pub fn redirect_ssh(port: u16) -> bool {
    restore_ssh();
    if mode() == "off" {
        return false;
    }
    let mut done = false;
    for (family, program) in [("ip", FOUR), ("ip6", SIX)] {
        let good = mode() == "on" && nft(&format!("table {family} hahascale_ssh {{\nchain pre {{\ntype nat hook prerouting priority -110; policy accept;\niifname \"hlink*\" tcp dport 22 redirect to :{port}\n}}\n}}\n"))
            || chain(program, "HAHASCALE-SSH", "nat", "PREROUTING", " -i hlink+ -p tcp", &[format!("-p tcp --dport 22 -j REDIRECT --to-ports {port}")]);
        // Some systems have no NAT for IPv6.
        done |= good && family == "ip";
    }
    done
}
pub fn restore_ssh() {
    if mode() == "off" {
        return;
    }
    for (family, program) in [("ip", FOUR), ("ip6", SIX)] {
        nft(&format!("delete table {family} hahascale_ssh\n"));
        unchain(program, "HAHASCALE-SSH", "nat", "PREROUTING", " -i hlink+ -p tcp");
    }
}

/// Traffic between the devices and these subnets. Those in hidden see this computer instead of the device.
/// If it is stateful, only the devices can begin a connection.
pub fn share_subnets(link: &str, subnets: &[String], hidden: &[String], stateful: bool) -> bool {
    stop_sharing();
    if mode() == "off" {
        return true;
    }
    let each = |f: &dyn Fn(&String) -> String| subnets.iter().map(f).collect::<Vec<_>>();
    // Docker and ufw drop what they do not know, and only iptables can put a rule before theirs.
    let mut pass = each(&|s| format!("-i {link} -d {s} -j ACCEPT"));
    if !stateful {
        pass.extend(each(&|s| format!("-o {link} -s {s} -j ACCEPT")));
    }
    pass.extend([format!("-o {link} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"), format!("-i {link} -j DROP"), format!("-o {link} -j DROP")]);
    let size: Vec<_> = ["-i", "-o"].iter().map(|d| format!("{d} {link} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss {}", super::route::MTU - 40)).collect();
    let hide = !hidden.is_empty();
    let nat: Vec<_> = hidden.iter().map(|s| format!("-s 10.203.0.0/16 -d {s} ! -o {link} -j MASQUERADE")).collect();
    if chain(FOUR, "HAHASCALE-FORWARD", "filter", "FORWARD", "", &pass)
        && chain(FOUR, "HAHASCALE-SIZE", "mangle", "FORWARD", "", &size)
        && (!hide || chain(FOUR, "HAHASCALE-NAT", "nat", "POSTROUTING", "", &nat))
    {
        return true;
    }
    stop_sharing();
    if mode() != "on" {
        return false;
    }
    let list = subnets.join(", ");
    let nat = if hide { format!("chain post {{\ntype nat hook postrouting priority 100; policy accept;\nip saddr 10.203.0.0/16 ip daddr {{ {} }} oifname != \"{link}\" masquerade\n}}\n", hidden.join(", ")) } else { String::new() };
    let open = if stateful { String::new() } else { format!("oifname \"{link}\" ip saddr {{ {list} }} accept\n") };
    let mss = super::route::MTU - 40;
    nft(&format!("table ip hahascale_routes {{\nchain forward {{\ntype filter hook forward priority -10; policy accept;\n\
        iifname \"{link}\" tcp flags & (syn | rst) == syn tcp option maxseg size set {mss}\noifname \"{link}\" tcp flags & (syn | rst) == syn tcp option maxseg size set {mss}\n\
        iifname \"{link}\" ip daddr {{ {list} }} accept\n{open}oifname \"{link}\" ct state established,related accept\n\
        iifname \"{link}\" drop\noifname \"{link}\" drop\n}}\n{nat}}}\n"))
}
pub fn stop_sharing() {
    if mode() == "off" {
        return;
    }
    nft("delete table ip hahascale_routes\n");
    unchain(FOUR, "HAHASCALE-FORWARD", "filter", "FORWARD", "");
    unchain(FOUR, "HAHASCALE-SIZE", "mangle", "FORWARD", "");
    unchain(FOUR, "HAHASCALE-NAT", "nat", "POSTROUTING", "");
}
