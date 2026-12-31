//! App connectors: websites that the other devices reach through this one, by name.
//! This device looks the names up and reports the addresses. The others route only those.
use crate::{say, text::L};
use hahascale_runtime::subnet::{public, Net};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, ToSocketAddrs},
    sync::{Arc, Mutex, PoisonError, Weak},
    thread,
    time::{Duration, Instant},
};

pub const MOST: usize = 32;
const ADDRESSES: usize = 16;
const AGAIN: Duration = Duration::from_secs(300);
/// Sites change their addresses often, and open connections still use the old ones.
const KEEP: Duration = Duration::from_secs(3600);

/// The same rule as on the server.
pub fn good(name: &str) -> bool {
    let label = |l: &str| (1..=63).contains(&l.len()) && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') && !l.starts_with('-') && !l.ends_with(['-', '_']);
    let end = name.rsplit('.').next().unwrap_or_default();
    name.len() <= 253 && name.contains('.') && name.split('.').all(label) && end.len() > 1 && end.starts_with(|c: char| c.is_ascii_lowercase()) && !end.contains('_')
        && name != hahascale_runtime::names::DOMAIN && !name.ends_with(&format!(".{}", hahascale_runtime::names::DOMAIN))
}
/// What the user wrote: names with commas between them.
pub fn parse(text: &str) -> Result<Vec<String>, String> {
    let mut all: Vec<String> = Vec::new();
    for name in text.split(',').map(|v| v.trim().trim_end_matches('.').to_lowercase()).filter(|v| !v.is_empty()) {
        if !good(&name) {
            return Err(say!("域名无效：{}。请填写完整域名，例如 example.com，不含 https:// 和 *。", "Invalid domain: {}. Use a full name such as example.com, without https:// and *.", name));
        }
        if !all.contains(&name) {
            all.push(name);
        }
    }
    if all.len() > MOST { Err(L("最多 32 个域名。", "Use up to 32 domains.").into()) } else { Ok(all) }
}

type Found = BTreeMap<String, BTreeMap<Ipv4Addr, Instant>>;
/// Looks names up while it exists.
#[derive(Default)]
pub struct Connector {
    domains: Vec<String>,
    found: Arc<Mutex<Found>>,
}
fn look(name: &str) -> Vec<Ipv4Addr> {
    let found = (name, 443).to_socket_addrs().into_iter().flatten();
    let mut ips: Vec<_> = found.filter_map(|a| if let IpAddr::V4(ip) = a.ip() { Some(ip) } else { None }).filter(|ip| public(*ip)).collect();
    ips.sort();
    ips
}
fn note(found: &mut Found, name: &str, ips: &[Ipv4Addr], now: Instant) {
    let Some(all) = found.get_mut(name) else { return };
    all.extend(ips.iter().map(|ip| (*ip, now)));
    all.retain(|_, at| now.duration_since(*at) < KEEP);
    while all.len() > ADDRESSES {
        let Some(old) = all.iter().min_by_key(|v| v.1).map(|v| *v.0) else { break };
        all.remove(&old);
    }
}
impl Connector {
    pub fn set(&mut self, domains: &[String]) {
        if self.domains == domains {
            return;
        }
        self.domains = domains.to_vec();
        // A new map also ends the thread of the old one.
        let old = std::mem::take(&mut *self.found.lock().unwrap_or_else(PoisonError::into_inner));
        let new = domains.iter().map(|d| (d.clone(), old.get(d).cloned().unwrap_or_default())).collect();
        self.found = Arc::new(Mutex::new(new));
        if !domains.is_empty() {
            let (names, to) = (self.domains.clone(), Arc::downgrade(&self.found));
            thread::spawn(move || run(&names, &to));
        }
    }
    /// For the report to the server.
    pub fn list(&self) -> Vec<Value> {
        let found = self.found.lock().unwrap_or_else(PoisonError::into_inner);
        found.iter().map(|(name, ips)| json!({"domain": name, "ips": ips.keys().map(ToString::to_string).collect::<Vec<_>>()})).collect()
    }
    /// What the other devices may reach through this one.
    pub fn nets(&self) -> Vec<Net> {
        let found = self.found.lock().unwrap_or_else(PoisonError::into_inner);
        let mut all: Vec<_> = found.values().flat_map(|v| v.keys()).copied().collect();
        all.sort();
        all.dedup();
        all.into_iter().filter_map(Net::host).collect()
    }
}
fn run(names: &[String], to: &Weak<Mutex<Found>>) {
    loop {
        for name in names {
            let ips = look(name);
            let Some(found) = to.upgrade() else { return };
            note(&mut found.lock().unwrap_or_else(PoisonError::into_inner), name, &ips, Instant::now());
        }
        let end = Instant::now() + AGAIN;
        while Instant::now() < end {
            thread::sleep(Duration::from_secs(1));
            if to.strong_count() == 0 {
                return;
            }
        }
    }
}

/// A site that another own device connects.
#[derive(Clone, Debug, PartialEq)]
pub struct App {
    pub domain: String,
    pub ips: Vec<Ipv4Addr>,
    /// The device, in the mesh.
    pub via: Ipv4Addr,
}
/// The part "apps" of an answer. The server only passes on what the other device said. Its own address, server,
/// carries the mesh itself and must not lead through it.
pub fn read(reply: &Value, own: &[String], server: &str) -> Vec<App> {
    if reply["apps"].as_array().is_none_or(Vec::is_empty) {
        return Vec::new();
    }
    let avoid = look(server);
    let mut all: Vec<App> = Vec::new();
    for v in reply["apps"].as_array().into_iter().flatten().take(1024) {
        let Some(domain) = v["domain"].as_str().filter(|d| good(d) && !own.iter().any(|o| o == d)) else { continue };
        let Some(via) = v["ip"].as_str().filter(|ip| hahascale_runtime::slot(ip).is_ok()).and_then(|ip| ip.parse().ok()) else { continue };
        let ips: Vec<Ipv4Addr> = v["ips"].as_array().into_iter().flatten().take(ADDRESSES).filter_map(|ip| ip.as_str()?.parse().ok()).filter(|ip| public(*ip) && !avoid.contains(ip)).collect();
        if !ips.is_empty() && !all.iter().any(|a| a.domain == domain) {
            all.push(App { domain: domain.into(), ips, via });
        }
    }
    all
}
/// One way for each address, even if two sites share it.
pub fn ways(apps: &[App]) -> Vec<(Net, Ipv4Addr)> {
    let mut all: BTreeMap<Ipv4Addr, Ipv4Addr> = BTreeMap::new();
    for (a, ip) in apps.iter().flat_map(|a| a.ips.iter().map(move |ip| (a, ip))) {
        all.entry(*ip).or_insert(a.via);
    }
    all.into_iter().filter_map(|(ip, via)| Some((Net::host(ip)?, via))).collect()
}
/// For "appc-routes": what this device connects, and what it uses.
pub fn describe(own: &[Value], used: &[Value]) -> String {
    let row = |v: &Value| {
        let ips: Vec<_> = v["ips"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        format!("  {}  {}\n", v["domain"].as_str().unwrap_or_default(), if ips.is_empty() { L("（尚未解析）", "(not resolved yet)").into() } else { ips.join(" ") })
    };
    if own.is_empty() && used.is_empty() {
        return L("没有应用连接器。见 hahascale set --advertise-connector=example.com。\n", "No app connector. See hahascale set --advertise-connector=example.com.\n").into();
    }
    let mut out = String::new();
    if !own.is_empty() {
        out += L("经本机访问：\n", "Reached through this device:\n");
        out.extend(own.iter().map(row));
    }
    if !used.is_empty() {
        out += L("经其他设备访问：\n", "Reached through other devices:\n");
        out.extend(used.iter().map(|v| format!("{}    ← {}\n", row(v), v["ip"].as_str().unwrap_or_default())));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names_and_addresses() {
        assert_eq!(parse("Example.com., a.b-c.io,example.com").unwrap(), ["example.com", "a.b-c.io"]);
        for bad in ["localhost", "*.a.com", "https://a.com", "a..com", "nas.haha.internal", "1.2.3.4", "-a.com"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        let start = Instant::now();
        let mut found = Found::from([("a.com".into(), BTreeMap::new())]);
        let ip = |n: u8| Ipv4Addr::new(93, 184, 216, n);
        note(&mut found, "a.com", &[ip(1), ip(2)], start);
        note(&mut found, "a.com", &[ip(2)], start + KEEP);
        note(&mut found, "b.com", &[ip(2)], start);
        assert_eq!(found["a.com"].keys().copied().collect::<Vec<_>>(), [ip(2)]);
        note(&mut found, "a.com", &(10..40).map(ip).collect::<Vec<_>>(), start + KEEP + AGAIN);
        assert!(found["a.com"].len() == ADDRESSES && !found["a.com"].contains_key(&ip(2)));
    }
    #[test]
    fn answers_are_checked() {
        let reply = json!({"apps": [
            {"domain": "a.com", "ips": ["93.184.216.34", "10.0.0.1", "x"], "ip": "10.203.0.4"},
            {"domain": "b.com", "ips": ["93.184.216.34"], "ip": "10.203.0.5"},
            {"domain": "mine.com", "ips": ["93.184.216.34"], "ip": "10.203.0.5"},
            {"domain": "c.com", "ips": ["192.168.1.1"], "ip": "10.203.0.5"},
            {"domain": "d.com", "ips": ["93.184.216.35"], "ip": "1.1.1.1"}]});
        let apps = read(&reply, &["mine.com".into()], "");
        assert_eq!(apps.iter().map(|a| (a.domain.as_str(), a.ips.len())).collect::<Vec<_>>(), [("a.com", 1), ("b.com", 1)]);
        assert_eq!(ways(&apps), [(Net::host("93.184.216.34".parse().unwrap()).unwrap(), "10.203.0.4".parse().unwrap())]);
        assert!(read(&json!({}), &[], "").is_empty());
    }
}
