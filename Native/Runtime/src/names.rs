//! The names of the devices, answered on this device itself. Clients that cannot
//! edit a list of the system send their questions for `haha.internal` here.
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr},
};

pub const DOMAIN: &str = "haha.internal";
/// No device can have this address, and nothing sent to it leaves this device.
pub const RESOLVER: Ipv4Addr = Ipv4Addr::new(10, 203, 255, 254);

/// The name as one label, which may have letters of any language. None if nothing usable is left.
pub fn label(name: &str) -> Option<String> {
    let lower = name.to_lowercase();
    let parts: Vec<_> = lower.split(|c: char| !c.is_alphanumeric()).filter(|p| !p.is_empty()).collect();
    let mut out = parts.join("-");
    while encoded(&out).len() > 63 {
        out.pop();
    }
    // A number alone could be read as an address.
    let out = out.trim_end_matches('-').to_string();
    (out.chars().any(char::is_alphabetic) && out != "localhost").then_some(out)
}
/// The form that every program understands, such as xn--fiqs8s (RFC 3492).
pub fn encoded(label: &str) -> String {
    if label.is_ascii() {
        return label.into();
    }
    let input: Vec<u32> = label.chars().map(u32::from).collect();
    let mut out: String = label.chars().filter(char::is_ascii).collect();
    let basic = out.len() as u32;
    if basic > 0 {
        out.push('-');
    }
    let digit = |d: u32| char::from(if d < 26 { b'a' + d as u8 } else { b'0' + (d - 26) as u8 });
    let (mut n, mut delta, mut bias, mut done) = (128u32, 0u32, 72u32, basic);
    while done < input.len() as u32 {
        let next = input.iter().copied().filter(|c| *c >= n).min().unwrap_or(n);
        delta = delta.saturating_add((next - n).saturating_mul(done + 1));
        n = next;
        for &c in &input {
            if c < n {
                delta += 1;
            } else if c == n {
                let (mut q, mut k) = (delta, 36);
                loop {
                    let t = k.max(bias + 1).min(bias + 26) - bias;
                    if q < t {
                        break;
                    }
                    out.push(digit(t + (q - t) % (36 - t)));
                    q = (q - t) / (36 - t);
                    k += 36;
                }
                out.push(digit(q));
                let mut d = if done == basic { delta / 700 } else { delta / 2 };
                d += d / (done + 1);
                let mut k = 0;
                while d > 455 {
                    d /= 35;
                    k += 36;
                }
                bias = k + 36 * d / (d + 38);
                delta = 0;
                done += 1;
            }
        }
        delta += 1;
        n += 1;
    }
    format!("xn--{out}")
}

/// Label in both forms, and the addresses.
#[derive(Clone, Default, Debug, PartialEq)]
pub struct Names {
    labels: BTreeMap<String, Vec<IpAddr>>,
    /// Whole names outside of our domain that lead into the mesh.
    whole: BTreeMap<String, Vec<IpAddr>>,
}
impl Names {
    /// Two devices with the same name both go without it.
    pub fn new(devices: &[(String, Vec<IpAddr>)]) -> Self {
        let mut found: BTreeMap<String, Vec<&Vec<IpAddr>>> = BTreeMap::new();
        for (name, ips) in devices {
            if let Some(label) = label(name) {
                found.entry(label).or_default().push(ips);
            }
        }
        let single = found.into_iter().filter(|(_, v)| v.len() == 1);
        let labels = single.flat_map(|(name, v)| [(encoded(&name), v[0].clone()), (name, v[0].clone())]).collect();
        Self { labels, whole: BTreeMap::new() }
    }
    /// Lower-case names such as `example.com`. Names below them are not ours.
    pub fn with_whole(mut self, names: impl IntoIterator<Item = (String, Vec<IpAddr>)>) -> Self {
        self.whole = names.into_iter().collect();
        self
    }
    /// The answer to a question, or None if it is not about our domain. An unknown name does not exist.
    pub fn answer(&self, q: &[u8]) -> Option<Vec<u8>> {
        let (name, end) = question(q)?;
        let ips = match (self.whole.get(&name), name.strip_suffix(DOMAIN)) {
            (Some(ips), _) => Some(ips),
            (None, Some("")) => Some(const { &Vec::new() }),
            (None, Some(host)) => self.labels.get(host.strip_suffix('.')?),
            (None, None) => return None,
        };
        let kind = u16::from_be_bytes([q[end - 4], q[end - 3]]);
        let mut out = q[..end].to_vec();
        out[2] = 0x84 | q[2] & 1;
        out[3] = 0x80 | if ips.is_none() { 3 } else { 0 };
        let mut count = 0u16;
        for ip in ips.into_iter().flatten() {
            let data = match (ip, kind) {
                (IpAddr::V4(v), 1 | 255) => v.octets().to_vec(),
                (IpAddr::V6(v), 28 | 255) => v.octets().to_vec(),
                _ => continue,
            };
            count += 1;
            out.extend([0xc0, 12, 0, if data.len() == 4 { 1 } else { 28 }, 0, 1, 0, 0, 0, 30, 0, data.len() as u8]);
            out.extend(data);
        }
        out[6..12].copy_from_slice(&[(count >> 8) as u8, count as u8, 0, 0, 0, 0]);
        Some(out)
    }
}
/// The name of the only question in lower case, and where it ends.
fn question(q: &[u8]) -> Option<(String, usize)> {
    if q.len() < 17 || q[2] & 0xf8 != 0 || q[4..6] != [0, 1] {
        return None;
    }
    let (mut name, mut at) = (Vec::new(), 12);
    loop {
        let len = usize::from(*q.get(at)?);
        at += 1;
        if len == 0 {
            break;
        }
        if len > 63 || at > 12 + 255 {
            return None;
        }
        if !name.is_empty() {
            name.push(b'.');
        }
        name.extend(q.get(at..at + len)?);
        at += len;
    }
    let end = at + 4;
    let name = String::from_utf8(name).ok()?.to_lowercase();
    (q.len() >= end && q[end - 2..end] == [0, 1]).then_some((name, end))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    #[test]
    fn whole_names_are_exact() {
        let names = Names::new(&[]).with_whole([("a.example.com".to_string(), vec!["93.184.216.34".parse().unwrap()])]);
        let count = |name: &str, kind| names.answer(&ask(name, kind)).map(|a| a[7]);
        assert_eq!((count("A.example.com", 1), count("a.example.com", 28)), (Some(1), Some(0)));
        assert_eq!((count("b.a.example.com", 1), count("example.com", 1)), (None, None));
    }
    pub fn ask(name: &str, kind: u8) -> Vec<u8> {
        let mut q = vec![7, 9, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for part in name.split('.') {
            q.push(part.len() as u8);
            q.extend(part.bytes());
        }
        q.extend([0, 0, kind, 0, 1]);
        q
    }
    #[test]
    fn labels() {
        assert_eq!(label("My PC (2)").as_deref(), Some("my-pc-2"));
        assert_eq!(label("客厅 PC").as_deref(), Some("客厅-pc"));
        assert_eq!((label("192.168.1.1"), label("--"), label("LocalHost")), (None, None, None));
        assert_eq!(encoded(&label(&"a".repeat(80)).unwrap()).len(), 63);
        assert!(encoded(&label(&"客".repeat(80)).unwrap()).len() <= 63);
        for (from, to) in [("中国", "xn--fiqs8s"), ("bücher", "xn--bcher-kva"), ("münchen-ost", "xn--mnchen-ost-9db"), ("他们为什么不说中文", "xn--ihqwcrb4cv8a8dqg056pqjye"), ("пример", "xn--e1afmkfd")] {
            assert_eq!(encoded(from), to);
        }
    }
    #[test]
    fn answers() {
        let v4: IpAddr = "10.203.0.5".parse().unwrap();
        let v6: IpAddr = "fd73:6861:6861::5".parse().unwrap();
        let names = Names::new(&[("NAS".into(), vec![v4, v6]), ("客厅".into(), vec![v4]), ("a b".into(), vec![v4]), ("A-B".into(), vec![v6])]);
        let a = names.answer(&ask("Nas.Haha.Internal", 1)).unwrap();
        assert_eq!((&a[..4], &a[6..8], &a[a.len() - 4..]), (&[7, 9, 0x85, 0x80][..], &[0, 1][..], &[10, 203, 0, 5][..]));
        assert_eq!(names.answer(&ask("nas.haha.internal", 28)).unwrap()[a.len() - 4..].len(), 16);
        // Known, but without such an address.
        let none = names.answer(&ask("nas.haha.internal", 16)).unwrap();
        assert_eq!((none[3] & 15, none[7]), (0, 0));
        assert_eq!(names.answer(&ask("xn--wer43ohz7a.haha.internal", 1)).map(|v| v[3] & 15), Some(3));
        assert_eq!(names.answer(&ask(&format!("{}.haha.internal", encoded("客厅")), 1)).unwrap()[7], 1);
        for unknown in ["a-b.haha.internal", "x.nas.haha.internal"] {
            assert_eq!(names.answer(&ask(unknown, 1)).unwrap()[3] & 15, 3, "{unknown}");
        }
        assert_eq!(names.answer(&ask("haha.internal", 1)).unwrap()[3] & 15, 0);
        assert!(names.answer(&ask("example.com", 1)).is_none() && names.answer(&ask("nohaha.internal", 1)).is_none());
        for n in 0..a.len() {
            let _ = names.answer(&ask("nas.haha.internal", 1)[..n.min(35)]);
        }
    }
}
