//! The names of the devices, for every program of this computer. They are kept in /etc/hosts.
use crate::api::{address, Device};
use std::{collections::BTreeMap, fs, io::{Seek, Write}, path::Path};

pub const FILE: &str = "/etc/hosts";
pub const DOMAIN: &str = "haha.internal";
const BEGIN: &str = "# hahascale begin. Changes in this part are lost.";
const END: &str = "# hahascale end";

/// The name as one label, which may have letters of any language. None if nothing usable is left.
fn label(name: &str) -> Option<String> {
    let raw: String = name.to_lowercase().chars().map(|c| if c.is_alphanumeric() { c } else { '-' }).collect();
    let mut out = String::new();
    for part in raw.split('-').filter(|p| !p.is_empty()) {
        out = if out.is_empty() { part.into() } else { format!("{out}-{part}") };
    }
    while encoded(&out).is_some_and(|v| v.len() > 63) {
        out.pop();
    }
    // A number alone could be read as an address.
    let out = out.trim_end_matches('-').to_string();
    (out.chars().any(char::is_alphabetic) && out != "localhost" && encoded(&out).is_some()).then_some(out)
}
/// The form that every program understands, such as xn--1lq90i.
fn encoded(label: &str) -> Option<String> {
    if label.is_ascii() { Some(label.into()) } else { idna::domain_to_ascii(label).ok() }
}
/// The names in a certificate of this device.
pub fn own(rows: &[Device], ip: &str) -> Vec<String> {
    let Some(me) = rows.iter().find(|d| d.ip == ip) else { return vec![ip.into()] };
    let name = label(if me.alias.trim().is_empty() { &me.name } else { &me.alias }).and_then(|l| encoded(&l));
    let named = name.into_iter().flat_map(|n| [format!("{n}.{DOMAIN}"), n]);
    named.chain([me.ip.clone(), me.ipv6.clone()].into_iter().filter(|v| !v.is_empty())).collect()
}
/// Label and address, first all of IPv4. Two devices with the same name both go without it.
pub fn list(rows: &[Device]) -> Vec<(String, String)> {
    let mut found: BTreeMap<String, Vec<&Device>> = BTreeMap::new();
    for d in rows.iter().filter(|d| !d.shared && !d.limited && address(&d.ip)) {
        let name = if d.alias.trim().is_empty() { &d.name } else { &d.alias };
        if let Some(label) = label(name) {
            found.entry(label).or_default().push(d);
        }
    }
    let single: Vec<_> = found.into_iter().filter(|(_, d)| d.len() == 1).collect();
    let six = single.iter().filter(|(_, d)| d[0].ipv6.parse::<std::net::Ipv6Addr>().is_ok());
    single.iter().map(|(name, d)| (name.clone(), d[0].ip.clone())).chain(six.map(|(name, d)| (name.clone(), d[0].ipv6.clone()))).collect()
}
/// Names made of the address, for devices without one of their own. Programs that ask for the
/// name of an address then need not wait for a DNS server.
pub fn numbered(rows: &[Device], listed: &[(String, String)]) -> Vec<(String, String)> {
    let rest = rows.iter().filter(|d| address(&d.ip) && !listed.iter().any(|(_, ip)| *ip == d.ip));
    rest.map(|d| (format!("{}.{DOMAIN}", d.ip.replace('.', "-")), d.ip.clone())).collect()
}
/// The file without our part.
fn without(text: &str) -> String {
    let mut inside = false;
    let kept = text.split_inclusive('\n').filter(|line| {
        let was = inside;
        match line.trim_end() {
            BEGIN => inside = true,
            END if was => inside = false,
            _ => {}
        }
        !(was || inside)
    });
    kept.collect()
}
fn with(text: &str, names: &[(String, String)], host: &str) -> String {
    let mut out = without(text);
    if names.is_empty() {
        return out;
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    // Names that the user or the system set stay as they are.
    let taken: Vec<String> = out.lines().filter_map(|l| l.split('#').next()).flat_map(|l| l.split_whitespace().skip(1)).map(str::to_lowercase).collect();
    let own = label(host).unwrap_or_default();
    out += &format!("{BEGIN}\n");
    for (name, ip) in names {
        // A whole name, of a certificate or of a site behind another device.
        if name.contains('.') {
            if !taken.contains(name) {
                out += &format!("{ip} {name}\n");
            }
            continue;
        }
        out += ip;
        let ascii = encoded(name).unwrap_or_else(|| name.clone());
        // Not every program changes other letters to the ASCII form before it looks here.
        for form in [Some(&ascii), Some(name).filter(|n| **n != ascii)].into_iter().flatten() {
            let short = if taken.contains(form) || *name == own { String::new() } else { format!(" {form}") };
            out += &format!(" {form}.{DOMAIN}{short}");
        }
        out.push('\n');
    }
    out + END + "\n"
}
/// None removes our part. The file keeps its place, because containers mount it.
pub fn write(path: &Path, names: Option<&[(String, String)]>, host: &str) -> bool {
    let Ok(old) = fs::read_to_string(path) else {
        return names.is_none();
    };
    let new = with(&old, names.unwrap_or_default(), host);
    if new == old {
        return true;
    }
    let store = |text: &str| -> std::io::Result<()> {
        let mut file = fs::OpenOptions::new().write(true).open(path)?;
        file.write_all(text.as_bytes())?;
        let end = file.stream_position()?;
        file.set_len(end)?;
        file.sync_all()
    };
    store(&new).is_ok() || {
        let _ = store(&old);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn device(name: &str, ip: &str) -> Device {
        Device { name: name.into(), ip: ip.into(), ..Device::default() }
    }
    #[test]
    fn labels() {
        assert_eq!(label("My PC (2)").as_deref(), Some("my-pc-2"));
        assert_eq!(label("google.com").as_deref(), Some("google-com"));
        assert_eq!(label("客厅 PC").as_deref(), Some("客厅-pc"));
        assert_eq!(encoded("中国").as_deref(), Some("xn--fiqs8s"));
        assert!(encoded(&label(&"客".repeat(80)).unwrap()).unwrap().len() <= 63 && label(&"a".repeat(80)).unwrap().len() == 63);
        for bad in ["10.0.0.1", "LocalHost", "", "--", "①"] {
            assert_eq!(label(bad), None, "{bad}");
        }
        let rows = [device("a", "10.203.0.2"), device("A", "10.203.0.3"), device("b", "10.203.0.4")];
        assert_eq!(list(&rows), [("b".into(), "10.203.0.4".into())]);
        let more = numbered(&rows, &list(&rows));
        assert_eq!(more, [("10-203-0-2.haha.internal".into(), "10.203.0.2".into()), ("10-203-0-3.haha.internal".into(), "10.203.0.3".into())]);
        let six = Device { ipv6: "fd73::4".into(), ..device("中国", "10.203.0.4") };
        assert_eq!(list(std::slice::from_ref(&six)), [("中国".into(), "10.203.0.4".into()), ("中国".into(), "fd73::4".into())]);
        assert_eq!(own(&[six], "10.203.0.4"), ["xn--fiqs8s.haha.internal", "xn--fiqs8s", "10.203.0.4", "fd73::4"]);
    }
    #[test]
    fn hosts() {
        let names = [("nas".into(), "10.203.0.4".into()), ("pc".into(), "10.203.0.5".into()), ("me".into(), "10.203.0.1".into())];
        let old = "127.0.0.1 localhost\n192.168.1.2 NAS # x";
        let new = with(old, &names, "me");
        assert!(new.contains("\n10.203.0.4 nas.haha.internal\n10.203.0.5 pc.haha.internal pc\n10.203.0.1 me.haha.internal\n"), "{new}");
        assert_eq!(with(&new, &names, "me"), new);
        assert_eq!(without(&new), format!("{old}\n"));
        assert_eq!(with(old, &[], "me"), old);
        let whole = [("nas.example.com".to_string(), "10.203.0.4".to_string()), ("printer.example.com".into(), "10.203.0.5".into())];
        let old = "192.168.1.9 printer.example.com\n";
        assert_eq!(with(old, &whole, "me"), format!("{old}{BEGIN}\n10.203.0.4 nas.example.com\n{END}\n"));
        assert!(with("", &[("中国".into(), "10.203.0.4".into())], "me").contains("10.203.0.4 xn--fiqs8s.haha.internal xn--fiqs8s 中国.haha.internal 中国\n"));
    }
}
