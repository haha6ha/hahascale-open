//! Refuses connections that other devices open through the adapter. Answers to own connections still pass.
use std::{
    io::Write,
    process::{Command, Stdio},
};

const TABLE: &str = "hahascale_shields";
const CHAIN: &str = "HAHASCALE-SHIELDS";

fn run(program: &str, args: &[&str], input: &str) -> bool {
    let child = Command::new(program).args(args).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
    let Ok(mut child) = child else { return false };
    let sent = child.stdin.take().is_some_and(|mut pipe| pipe.write_all(input.as_bytes()).is_ok());
    child.wait().is_ok_and(|s| s.success()) && sent
}
fn nft(input: &str) -> bool {
    run("nft", &["-f", "-"], input)
}
fn tables(args: &[&str]) -> bool {
    // Both families, or the other one would stay open.
    ["iptables", "ip6tables"].iter().all(|p| run(p, &[&["-w"], args].concat(), ""))
}

pub fn active() -> bool {
    run("nft", &["list", "table", "inet", TABLE], "") || tables(&["-C", "INPUT", "-i", "hlink+", "-j", CHAIN])
}
/// False if the system has no usable firewall.
pub fn raise() -> bool {
    if active() {
        return true;
    }
    if nft(&format!("table inet {TABLE} {{\nchain input {{\ntype filter hook input priority -10; policy accept;\niifname \"hlink*\" ct state established,related accept\niifname \"hlink*\" drop\n}}\n}}\n")) {
        return true;
    }
    lower();
    let done = tables(&["-N", CHAIN])
        && tables(&["-A", CHAIN, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])
        && tables(&["-A", CHAIN, "-j", "DROP"])
        && tables(&["-I", "INPUT", "1", "-i", "hlink+", "-j", CHAIN]);
    if !done {
        lower();
    }
    done
}
pub fn lower() {
    nft(&format!("delete table inet {TABLE}\n"));
    for program in ["iptables", "ip6tables"] {
        for args in [&["-D", "INPUT", "-i", "hlink+", "-j", CHAIN][..], &["-F", CHAIN], &["-X", CHAIN]] {
            run(program, &[&["-w"], args].concat(), "");
        }
    }
}
