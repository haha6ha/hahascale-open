//! Exit grants and the remembered exit. An address alone never grants access.
use crate::json::Json;
use std::{collections::{BTreeMap, HashSet}, time::Instant};

pub fn is_id(v: &str) -> bool {
    hahascale_runtime::hex(v, 24)
}
/// A canonical member address, never the service or an unassigned slot.
pub fn address(v: &str) -> bool {
    hahascale_runtime::slot(v).is_ok()
}

/// One of this account's own devices.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Device {
    pub id: String,
    pub ip: String,
    pub ipv6: String,
    pub name: String,
    pub os: String,
    pub favorite: bool,
    pub online: bool,
    pub blocked: bool,
    /// The row as received, for details.
    pub meta: Json,
}
/// A device that another account shares. It never counts as an own device.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SharedDevice {
    pub id: String,
    pub ip: String,
    pub ipv6: String,
    pub name: String,
    pub owner: String,
    pub access: String,
    pub online: bool,
    pub exit_node: bool,
    pub meta: Json,
}

#[derive(Clone, Debug)]
struct Grant {
    share: String,
    version: i64,
    /// None is an unlimited grant.
    until: Option<String>,
    end: i64,
}
/// Online exit peers from other accounts, valid for 90 seconds.
#[derive(Clone, Debug)]
pub struct Directory {
    read: Instant,
    exits: BTreeMap<String, Grant>,
    clients: BTreeMap<String, Grant>,
}
impl Default for Directory {
    fn default() -> Self {
        Directory { read: Instant::now(), exits: BTreeMap::new(), clients: BTreeMap::new() }
    }
}

/// "yyyy-MM-ddTHH:mm:ssZ", optionally with milliseconds, as Unix milliseconds.
pub fn date(v: &str) -> Option<i64> {
    let b = v.as_bytes();
    let shape = match b.len() {
        20 => "dddd-dd-ddTdd:dd:ddZ",
        24 => "dddd-dd-ddTdd:dd:dd.dddZ",
        _ => return None,
    };
    if !b.iter().zip(shape.bytes()).all(|(c, s)| if s == b'd' { c.is_ascii_digit() } else { *c == s }) {
        return None;
    }
    let n = |a: usize, z: usize| v[a..z].parse::<i64>().unwrap_or(0);
    let (y, m, d) = (n(0, 4), n(5, 7), n(8, 10));
    let (h, min, s) = (n(11, 13), n(14, 16), n(17, 19));
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let days = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if y < 1 || !(1..=12).contains(&m) || d < 1 || d > days[m as usize - 1] || h > 23 || min > 59 || s > 59 {
        return None;
    }
    // Days since 1970 in the proleptic Gregorian calendar.
    let (yy, mm) = if m > 2 { (y, m - 3) } else { (y - 1, m + 9) };
    let day = 365 * yy + yy / 4 - yy / 100 + yy / 400 + (153 * mm + 2) / 5 + d - 1 - 719_468;
    Some(((day * 24 + h) * 60 + min) * 60_000 + s * 1000 + if b.len() == 24 { n(20, 23) } else { 0 })
}

impl Directory {
    pub fn new(reply: &Json, own: &str, devices: &[Device]) -> Option<Directory> {
        let mine: HashSet<&str> = devices.iter().map(|d| d.ip.as_str()).chain([own]).collect();
        let read = |name: &str| {
            let rows = reply.get(name).list().filter(|v| v.len() <= 1024)?;
            let mut out = BTreeMap::new();
            for row in rows {
                let (ip, share) = (row.str("ip"), row.str("shareId"));
                let version = row.get("version").int().filter(|v| *v >= 1)?;
                let until = match row.get("accessUntil") {
                    // Only an explicit null means unlimited.
                    Json::Null if row.has("accessUntil") => None,
                    Json::Text(v) => Some(v.clone()),
                    _ => return None,
                };
                let end = until.as_ref().map_or(Some(i64::MAX), |v| date(v))?;
                if !address(ip) || mine.contains(ip) || !is_id(share) {
                    return None;
                }
                let grant = Grant { share: share.into(), version, until, end };
                if out.insert(ip.to_owned(), grant).is_some() {
                    return None;
                }
            }
            Some(out)
        };
        Some(Directory { read: Instant::now(), exits: read("exits")?, clients: read("clients")? })
    }
    pub fn count(&self) -> usize {
        self.exits.len() + self.clients.len()
    }
    pub fn exit_count(&self) -> usize {
        self.exits.len()
    }
    pub fn can_use(&self, ip: &str) -> bool {
        self.read.elapsed().as_secs() < 90
            && self.exits.get(ip).is_some_and(|g| g.end > crate::sys::wall())
    }
    pub fn identity(&self, ip: &str) -> Option<String> {
        self.can_use(ip).then(|| {
            let g = &self.exits[ip];
            format!("{}/{}/{}", g.share, g.version, g.until.as_deref().unwrap_or(""))
        })
    }
    /// Rows for the engine: kind, address, share, version, end in milliseconds.
    pub fn rows(&self) -> Vec<String> {
        [("E", &self.exits), ("C", &self.clients)]
            .into_iter()
            .flat_map(|(kind, list)| {
                list.iter().map(move |(ip, g)| {
                    let end = g.until.as_ref().map_or("-".into(), |_| g.end.to_string());
                    format!("{kind},{ip},{},{},{end}", g.share, g.version)
                })
            })
            .collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Review {
    Wait,
    Ready,
    Changed,
}
/// The chosen exit, bound to this account and device and to the exact peer.
#[derive(Clone, Debug, PartialEq)]
pub struct Selection {
    pub own: String,
    pub ip: String,
    pub name: String,
    pub identity: String,
    pub binding: String,
    pub shared_id: String,
    pub shared: bool,
    pub family: u8,
}
impl Selection {
    pub fn provider(&self) -> bool {
        self.ip == "share"
    }
    pub fn capture(
        own: &str, ip: &str, rows: &[Device], directory: &Directory, binding: &str, shares: &[SharedDevice],
    ) -> Option<Selection> {
        let make = |name: &str, identity: &str, shared, id: &str| {
            Some(Selection {
                own: own.into(),
                ip: ip.into(),
                name: name.into(),
                identity: identity.into(),
                binding: binding.into(),
                shared_id: id.into(),
                shared,
                family: 0,
            })
        };
        if !address(own) {
            return None;
        }
        if ip == "share" {
            return make(own, "share", false, "");
        }
        if !address(ip) || ip == own {
            return None;
        }
        let mut found = rows.iter().filter(|d| d.ip == ip);
        if let Some(d) = found.next() {
            return if found.next().is_some() || d.blocked || d.id.is_empty() {
                None
            } else {
                make(&d.name, &d.id, false, "")
            };
        }
        let grant = directory.identity(ip)?;
        let mut found = shares.iter().filter(|d| d.ip == ip && d.exit_node);
        let target = found.next().filter(|d| !d.id.is_empty())?;
        if found.next().is_some() {
            return None;
        }
        make(&target.name, &grant, true, &target.id)
    }
    pub fn review(
        &self, own: &str, rows: &[Device], directory: &Directory, binding: &str, wait_for_missing: bool,
        shares: &[SharedDevice],
    ) -> Review {
        use Review::*;
        if self.own != own || self.binding != binding {
            return Changed;
        }
        let local: Vec<_> = rows.iter().filter(|d| d.ip == self.own).collect();
        match local[..] {
            [] => return Wait,
            [d] if !d.blocked && !d.id.is_empty() && self.binding.ends_with(&format!("/{}", d.id)) => (),
            _ => return Changed,
        }
        if self.provider() {
            return Ready;
        }
        let matches: Vec<_> = rows.iter().filter(|d| d.ip == self.ip).collect();
        if self.shared {
            if !matches.is_empty() {
                return Changed;
            }
            let grant = directory.identity(&self.ip);
            let missing = grant.is_none() && wait_for_missing;
            if missing {
                // Only online peers are listed. Absence suspends the exit and
                // never moves it to another share with the same address.
                let until = self.identity.rsplit('/').next().unwrap_or("");
                if !until.is_empty() && !date(until).is_some_and(|v| v > crate::sys::wall()) {
                    return Changed;
                }
            }
            let targets: Vec<_> = shares.iter().filter(|d| d.ip == self.ip).collect();
            match targets[..] {
                [] => return if missing { Wait } else { Changed },
                [d] if d.id == self.shared_id && d.exit_node => (),
                _ => return Changed,
            }
            return if missing {
                Wait
            } else if grant.as_deref() == Some(&self.identity) {
                Ready
            } else {
                Changed
            };
        }
        match matches[..] {
            [] if wait_for_missing && !directory.can_use(&self.ip) => Wait,
            [d] if !d.blocked && d.id == self.identity => {
                if d.online { Ready } else { Wait }
            }
            _ => Changed,
        }
    }

    pub fn record(&self) -> Option<String> {
        if !is_binding(&self.binding) || self.provider() && self.family != 0 {
            return None;
        }
        let shared = if self.shared { "1" } else { "0" };
        let mut out = [&self.binding, &self.own, &self.ip, &self.identity, shared, &self.shared_id].join("\n");
        if self.family != 0 {
            out.push_str(if self.family == 4 { "\n4" } else { "\n6" });
        }
        Some(out)
    }
    /// Only a request to find the same exit again. It grants nothing.
    pub fn parse(text: &str, binding: &str, own: &str) -> Option<Selection> {
        let fields: Vec<_> = text.split('\n').collect();
        let (base, family) = match fields[..] {
            [ref base @ .., "4"] if base.len() == 6 => (base, 4),
            [ref base @ .., "6"] if base.len() == 6 => (base, 6),
            ref base if base.len() == 6 => (base, 0),
            _ => return None,
        };
        let (ip, key, shared, device) = (base[2], base[3], base[4] == "1", base[5]);
        if !is_binding(binding) || !address(own) || base[0] != binding || base[1] != own
            || !matches!(base[4], "0" | "1")
        {
            return None;
        }
        let ok = if ip == "share" {
            key == "share" && !shared && family == 0
        } else if !address(ip) || ip == own {
            false
        } else if shared {
            let part: Vec<_> = key.split('/').collect();
            part.len() == 3
                && is_id(part[0])
                && part[1].len() <= 19
                && !part[1].starts_with('0')
                && !part[1].is_empty()
                && part[1].bytes().all(|c| c.is_ascii_digit())
                && part[2].len() <= 32
                && part[2].bytes().all(|c| c.is_ascii_digit() || b"TZ:.-".contains(&c))
                && is_id(device)
        } else {
            is_id(key)
        };
        ok.then(|| Selection {
            own: own.into(),
            ip: ip.into(),
            name: if ip == "share" { own.into() } else { ip.into() },
            identity: key.into(),
            binding: binding.into(),
            shared_id: if shared { device.into() } else { String::new() },
            shared,
            family,
        })
    }
}
pub fn is_binding(v: &str) -> bool {
    v.len() == 49 && v.is_ascii() && is_id(&v[..24]) && &v[24..25] == "/" && is_id(&v[25..])
}

#[cfg(test)]
mod tests {
    use super::*;
    fn id(c: char) -> String {
        c.to_string().repeat(24)
    }
    fn device(ip: &str, c: char) -> Device {
        Device { id: id(c), ip: ip.into(), name: "n".into(), online: true, ..Default::default() }
    }
    fn exits(until: &str, version: i64) -> Directory {
        let text = format!(
            r#"{{"exits":[{{"ip":"10.203.0.9","shareId":"{}","version":{version},"accessUntil":{until}}}],"clients":[]}}"#,
            id('5')
        );
        Directory::new(&Json::parse(&text).unwrap(), "10.203.0.1", &[]).unwrap()
    }
    #[test]
    fn dates_are_strict() {
        assert_eq!(date("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(date("2026-12-29T01:02:03.004Z"), Some(1_798_506_123_004));
        assert!(date("2024-02-29T00:00:00Z").is_some());
        for bad in ["2026-02-29T00:00:00Z", "2026-13-01T00:00:00Z", "2026-01-01T24:00:00Z", "2026-01-01", "2026-01-01T00:00:00+0"] {
            assert_eq!(date(bad), None, "{bad}");
        }
    }
    #[test]
    fn directory_refuses_partial_or_ambiguous_grants() {
        let ok = r#"{"ip":"10.203.0.9","shareId":"555555555555555555555555","version":1,"accessUntil":null}"#;
        let read = |rows: &str| {
            let v = Json::parse(&format!(r#"{{"exits":[{rows}],"clients":[]}}"#)).unwrap();
            Directory::new(&v, "10.203.0.1", &[device("10.203.0.2", 'a')])
        };
        let good = read(ok).unwrap();
        assert_eq!(good.identity("10.203.0.9").unwrap(), format!("{}/1/", id('5')));
        assert_eq!(good.rows(), [format!("E,10.203.0.9,{},1,-", id('5'))]);
        for bad in [
            format!("{ok},{ok}"),
            ok.replace(",\"accessUntil\":null", ""),
            ok.replace("10.203.0.9", "10.203.0.1"),
            ok.replace("10.203.0.9", "10.203.0.2"),
            ok.replace(":1,", ":0,"),
            ok.replace(":1,", ":1.5,"),
            ok.replace("null", "\"soon\""),
        ] {
            assert!(read(&bad).is_none(), "{bad}");
        }
        assert!(Directory::new(&Json::parse("{\"exits\":[]}").unwrap(), "10.203.0.1", &[]).is_none());
        assert!(!exits("\"2020-01-01T00:00:00Z\"", 1).can_use("10.203.0.9"));
    }
    #[test]
    fn an_exit_is_restored_only_for_the_same_peer_and_grant() {
        let binding = format!("{}/{}", id('b'), id('c'));
        let own = "10.203.0.1";
        let rows = vec![device(own, 'c'), device("10.203.0.2", 'a')];
        let none = Directory::default();
        let s = Selection::capture(own, "10.203.0.2", &rows, &none, &binding, &[]).unwrap();
        let review = |rows: &[Device]| s.review(own, rows, &none, &binding, true, &[]);
        assert_eq!(review(&rows), Review::Ready);
        assert_eq!(review(&rows[..1]), Review::Wait);
        assert_eq!(review(&[]), Review::Wait);
        let mut other = rows.clone();
        other[1].online = false;
        assert_eq!(review(&other), Review::Wait);
        other[1].id = id('d');
        assert_eq!(review(&other), Review::Changed);
        other = rows.clone();
        other[0].id = id('d');
        assert_eq!(review(&other), Review::Changed);

        let grant = exits("\"2999-01-01T00:00:00Z\"", 1);
        let mut share = SharedDevice { id: id('e'), ip: "10.203.0.9".into(), exit_node: true, ..Default::default() };
        let list = vec![share.clone()];
        let s = Selection::capture(own, "10.203.0.9", &rows, &grant, &binding, &list).unwrap();
        assert!(s.shared);
        let review = |d: &Directory, l: &[SharedDevice]| s.review(own, &rows, d, &binding, true, l);
        assert_eq!(review(&grant, &list), Review::Ready);
        assert_eq!(review(&none, &list), Review::Wait);
        assert_eq!(review(&none, &[]), Review::Wait);
        assert_eq!(review(&grant, &[]), Review::Changed);
        assert_eq!(review(&exits("\"2999-01-01T00:00:00Z\"", 2), &list), Review::Changed);
        share.id = id('f');
        assert_eq!(review(&grant, &[share]), Review::Changed);
    }
    #[test]
    fn records_round_trip_and_reject_edits() {
        let binding = format!("{}/{}", id('b'), id('c'));
        let own = "10.203.0.1";
        let mut s = Selection::parse(&format!("{binding}\n{own}\n10.203.0.2\n{}\n0\n", id('a')), &binding, own).unwrap();
        s.family = 6;
        let text = s.record().unwrap();
        assert_eq!(Selection::parse(&text, &binding, own).unwrap(), s);
        assert!(Selection::parse(&text, &binding, "10.203.0.3").is_none());
        assert!(Selection::parse(&text.replace("\n6", "\n5"), &binding, own).is_none());
        assert!(Selection::parse(&text.replace("10.203.0.2", own), &binding, own).is_none());
        let shared = format!("{binding}\n{own}\n10.203.0.2\n{}/3/2999-01-01T00:00:00Z\n1\n{}", id('a'), id('e'));
        assert_eq!(Selection::parse(&shared, &binding, own).unwrap().record().unwrap(), shared);
        assert!(Selection::parse(&shared.replace("/3/", "/03/"), &binding, own).is_none());
        let provider = format!("{binding}\n{own}\nshare\nshare\n0\n");
        assert!(Selection::parse(&provider, &binding, own).unwrap().provider());
        assert!(Selection::parse(&(provider + "\n4"), &binding, own).is_none());
    }
}
