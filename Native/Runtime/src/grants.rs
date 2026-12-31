//! A complete pair of GRANTS BEGIN/END messages replaces the previous snapshot.
//! Owner peers, exit candidates and exit guests have deliberately disjoint scopes.
use super::{invalid, slot, Grant};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};

const MAX_AGE: u64 = 90000;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub id: String,
    pub version: u64,
    pub until: Option<u64>,
}
#[derive(Default)]
struct Snapshot {
    expires: u64,
    hosts: BTreeMap<u16, Identity>,
    guests: BTreeMap<u16, Identity>,
}

#[derive(Default)]
pub struct Directory {
    peers: BTreeSet<u16>,
    expires: u64,
    current: Snapshot,
    staging: Option<Snapshot>,
    next_expiry: u64,
}

// The Android shell has already parsed the directory and passes milliseconds.
#[cfg(not(feature = "desktop"))]
fn timestamp(value: &str) -> io::Result<u64> {
    value.parse().map_err(|_| invalid())
}
#[cfg(feature = "desktop")]
fn timestamp(value: &str) -> io::Result<u64> {
    use time::{format_description::well_known::Rfc3339, OffsetDateTime};
    if !matches!(value.len(), 20 | 24)
        || !value.ends_with('Z')
        || value.as_bytes().get(10) != Some(&b'T')
        || !value.is_ascii()
        || &value[17..19] == "60"
    {
        return Err(invalid());
    }
    let ts = OffsetDateTime::parse(value, &Rfc3339).map_err(|_| invalid())?;
    (ts.unix_timestamp_nanos() / 1_000_000)
        .try_into()
        .map_err(|_| invalid())
}

impl Directory {
    pub fn replace(&mut self, items: &[&str], own: u16, at: u64) -> io::Result<()> {
        if items.len() > 64 {
            return Err(invalid());
        }
        let mut next = BTreeSet::new();
        for text in items {
            let peer = slot(text)?;
            if peer != own {
                next.insert(peer);
            }
        }
        self.peers = next;
        self.expires = at + MAX_AGE;
        self.next_expiry = 0;
        Ok(())
    }

    pub fn update(&mut self, items: &[&str], own: u16, at: u64) -> io::Result<()> {
        if items == ["BEGIN"] {
            self.staging = Some(Snapshot {
                expires: at + MAX_AGE,
                ..Default::default()
            });
            return Ok(());
        }
        let mut snap = self.staging.take().ok_or_else(invalid)?;
        if items == ["END"] {
            self.current = snap;
            self.next_expiry = 0;
            return Ok(());
        }
        if items.is_empty() {
            return Err(invalid());
        }
        for item in items {
            let fields: Vec<_> = item.split(',').collect();
            let [direction, addr, id, version, deadline] = fields[..] else {
                return Err(invalid());
            };
            let table = match direction {
                "E" => &mut snap.hosts,
                "C" => &mut snap.guests,
                _ => return Err(invalid()),
            };
            let peer = slot(addr)?;
            if peer == own
                || !super::hex(id, 24)
                || table.len() >= 1024
                || table.contains_key(&peer)
                || version.starts_with('0')
                || !version.bytes().all(|x| x.is_ascii_digit())
            {
                return Err(invalid());
            }
            let version = version.parse::<i64>().map_err(|_| invalid())? as u64;
            let until = if deadline == "-" {
                None
            } else {
                Some(timestamp(deadline)?)
            };
            table.insert(
                peer,
                Identity {
                    id: id.to_owned(),
                    version,
                    until,
                },
            );
        }
        self.staging = Some(snap);
        Ok(())
    }

    /// The entry of the last complete snapshot, whatever its age. It can show
    /// that a permission was replaced, never that one is still valid.
    pub fn listed(&self, peer: u16) -> Option<&Identity> {
        self.current.hosts.get(&peer)
    }
    pub fn guest(&self, peer: u16, at: u64, wall: u64) -> bool {
        self.current
            .guests
            .get(&peer)
            .is_some_and(|g| at < self.current.expires && g.until.is_none_or(|ts| ts > wall))
    }

    pub fn own(&self, peer: u16, at: u64) -> bool {
        at < self.expires && self.peers.contains(&peer)
    }
    pub fn host(&self, peer: u16, at: u64, wall: u64) -> Option<&Identity> {
        self.current
            .hosts
            .get(&peer)
            .filter(|g| at < self.current.expires && g.until.is_none_or(|ts| ts > wall))
    }
    pub fn authorized(&self, peer: u16, id: &Option<Identity>, at: u64, wall: u64) -> bool {
        match id {
            Some(entry) => self.host(peer, at, wall) == Some(entry),
            None => self.own(peer, at),
        }
    }

    pub fn candidates(
        &self,
        own: &[&str],
        at: u64,
        wall: u64,
    ) -> io::Result<BTreeMap<u16, Option<Identity>>> {
        if own.len() > 64 {
            return Err(invalid());
        }
        let mut out = BTreeMap::new();
        for addr in own {
            let peer = slot(addr)?;
            if self.own(peer, at) {
                out.insert(peer, None);
            }
        }
        for &peer in self.current.hosts.keys() {
            if let Some(id) = self.host(peer, at, wall) {
                if !self.own(peer, at) {
                    out.insert(peer, Some(id.clone()));
                }
            }
        }
        Ok(out)
    }

    /// Convert wall deadlines to session monotonic limits. A refresh cannot
    /// keep an old owner directory alive when only the guest list was renewed.
    pub fn refresh(&mut self, at: u64, wall: u64) -> Option<(Vec<u16>, Vec<Grant>)> {
        if at < self.next_expiry {
            return None;
        }
        self.next_expiry = u64::MAX;
        let mut own = Vec::new();
        let mut guests = Vec::new();
        if at < self.expires {
            own.extend(self.peers.iter().copied());
            self.next_expiry = self.expires;
        }
        if at < self.current.expires {
            self.next_expiry = self.next_expiry.min(self.current.expires);
            for (&peer, g) in &self.current.guests {
                if self.own(peer, at) {
                    continue;
                }
                let until = match g.until {
                    Some(ts) if ts <= wall => continue,
                    Some(ts) => at.saturating_add(ts - wall),
                    None => 0,
                };
                if until > 0 {
                    self.next_expiry = self.next_expiry.min(until);
                }
                guests.push(Grant {
                    slot: peer,
                    id: g.id.clone(),
                    version: g.version,
                    until,
                });
            }
        }
        Some((own, guests))
    }
}

#[cfg(all(test, feature = "desktop"))]
mod tests {
    use super::*;
    #[test]
    fn parse_canonical_utc() {
        assert_eq!(timestamp("1970-01-01T00:00:00Z").unwrap(), 0);
        assert_eq!(timestamp("2000-02-29T00:00:00.231Z").unwrap(), 951782400231);
        for t in [
            "2001-02-29T12:12:12Z",
            "2025-01-01T00:00:60Z",
            "2025-01-01T00:00:00.3Z",
        ] {
            assert!(timestamp(t).is_err());
        }
    }
    #[test]
    fn renewal_does_not_reuse_changed_or_stale_authority() {
        let mut d = Directory::default();
        d.replace(&["10.203.0.3"], 1, 1).unwrap();
        d.update(&["BEGIN"], 1, 2).unwrap();
        d.update(
            &[
                "E,10.203.0.2,0123456789abcdef01234567,1,-",
                "C,10.203.0.4,0123456789abcdef01234567,1,1970-01-01T00:00:05Z",
            ],
            1,
            2,
        )
        .unwrap();
        assert!(d.host(2, 2, 0).is_none());
        d.update(&["END"], 1, 2).unwrap();
        let old = d.host(2, 2, 0).cloned();
        assert!(old.is_some() && !d.own(2, 2) && d.own(3, 2));
        let (peers, guests) = d.refresh(2, 1000).unwrap();
        assert_eq!(peers, [3]);
        assert_eq!(guests.len(), 1);
        assert_eq!((guests[0].slot, guests[0].until), (4, 4002));
        assert!(d.refresh(4002, 5000).unwrap().1.is_empty());
        d.update(&["BEGIN"], 1, 5000).unwrap();
        d.update(&["E,10.203.0.2,0123456789abcdef01234567,2,-"], 1, 5000)
            .unwrap();
        d.update(&["END"], 1, 5000).unwrap();
        assert!(!d.authorized(2, &old, 5000, 5000));
        assert!(!d.own(3, 90001) && d.host(2, 95000, 5000).is_none());
        d.update(&["BEGIN"], 1, 95001).unwrap();
        assert!(d
            .update(&["C,10.203.0.1,0123456789abcdef01234567,1,-"], 1, 95001)
            .is_err());
        assert!(d.update(&["END"], 1, 95002).is_err());
    }
}
