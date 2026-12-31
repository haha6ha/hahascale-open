//! Only the authenticated control channel can grant access or advance TCP handshakes.
use crate::{word, EXIT_PORT};
use std::collections::{HashMap, HashSet};

type Tuple = (bool, u8, u16, u16);
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Scope {
    Own,
    Shared {
        provider: bool,
        ports: Option<HashSet<(u8, u16)>>,
    },
}
impl Scope {
    pub(crate) fn parse(flags: u8, acl: &[u8], consent: bool) -> Option<Self> {
        if flags == 5 && acl == b"all" {
            return Some(Self::Own);
        }
        // Exit-only shares must stay on the dedicated, explicitly enabled exit client.
        if !consent || flags & !6 != 0 || acl == b"none" {
            return None;
        }
        let provider = flags & 2 != 0;
        if acl == b"all" {
            return Some(Self::Shared {
                provider,
                ports: None,
            });
        }
        let mut ports = HashSet::new();
        let mut seen = HashSet::new();
        for rule in std::str::from_utf8(acl).ok()?.split(';') {
            let (proto, numbers) = rule.split_once(':')?;
            let proto = match proto {
                "tcp" => 6,
                "udp" => 17,
                _ => return None,
            };
            if !seen.insert(proto) {
                return None;
            }
            for (i, n) in numbers.split(',').enumerate() {
                if n.starts_with('0') || i >= 24 || !n.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                let port = n.parse::<u16>().ok()?;
                if (proto == 17 && port == EXIT_PORT) || !ports.insert((proto, port)) {
                    return None;
                }
            }
        }
        Some(Self::Shared {
            provider,
            ports: Some(ports),
        })
    }
}

#[derive(Default)]
pub(crate) struct Flows(HashMap<Tuple, (u8, u64, u64)>);
impl Flows {
    pub(crate) fn permit(
        &mut self,
        scope: &Scope,
        p: &[u8],
        outbound: bool,
        relayed: bool,
        now: u64,
    ) -> bool {
        let Scope::Shared { provider, ports } = scope else {
            return true;
        };
        let request = outbound != *provider;
        // mesh_peer validates both complete IP and transport headers first.
        // A v4 exchange must never open a return window for v6 or vice versa.
        let v6 = p[0] >> 4 == 6;
        let offset = if v6 { 40 } else { 20 };
        let (client, server) = if request {
            (word(p, offset), word(p, offset + 2))
        } else {
            (word(p, offset + 2), word(p, offset))
        };
        let proto = p[if v6 { 6 } else { 9 }];
        if client == 0
            || server == 0
            || !matches!(proto, 6 | 17)
            || ports
                .as_ref()
                .is_some_and(|s| !s.contains(&(proto, server)))
        {
            return false;
        }
        let key = (v6, proto, client, server);
        let flags = if proto == 6 { p[offset + 13] & 0x17 } else { 0 };
        // Make sure the trusted relay knows the request before it may have
        // to carry a reply. A response cannot renew its own permission.
        if relayed && request && (proto == 17 || flags == 2) {
            if self.0.len() >= 512 {
                self.0.retain(|_, f| f.1 > now);
            }
            if self.0.len() >= 512 && !self.0.contains_key(&key) {
                return false;
            }
            self.0.insert(key, (1, now + 30_000, now + 20_000));
            return false;
        }
        if relayed && flags & 5 != 0 {
            self.0.remove(&key);
            return false;
        }
        let Some(f) = self.0.get_mut(&key) else {
            return false;
        };
        if now >= f.1 {
            return false;
        }
        if proto == 17 {
            return !request || !outbound || now < f.2;
        }
        if relayed && !request && flags == 18 && f.0 == 1 {
            f.0 = 2;
            return false;
        }
        if flags != 16 {
            return false;
        }
        if relayed && f.0 == 2 && request {
            f.0 = 3;
        }
        if f.0 != 3 {
            return false;
        }
        if relayed {
            f.2 = now + 240_000;
        }
        if outbound && now >= f.2 {
            return false;
        }
        f.1 = now + 300_000;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn v6_shares_keep_services_and_return_state_separate() {
        let scope = Scope::parse(0, b"udp:9999", true).unwrap();
        let mut p = [0; 48];
        p[0] = 0x60;
        p[6] = 17;
        p[40..44].copy_from_slice(&[12, 0, 39, 15]);
        let mut f = Flows::default();
        assert!(!f.permit(&scope, &p, true, false, 0));
        assert!(!f.permit(&scope, &p, true, true, 1));
        assert!(f.permit(&scope, &p, true, false, 2));
        let mut v4 = [0; 28];
        v4[9] = 17;
        v4[20..24].copy_from_slice(&p[40..44]);
        assert!(!f.permit(&scope, &v4, true, false, 2));
        p[6] = 58;
        assert!(!f.permit(&scope, &p, true, true, 3));
        p[6] = 17;
        p[43] += 1;
        assert!(!f.permit(&scope, &p, true, true, 4));
        assert!(!f.permit(&scope, &p, true, false, 5));
    }
    #[test]
    fn acl_requires_consent_and_enforces_direction() {
        for s in [
            "none",
            "tcp:0",
            "tcp:1,",
            "udp:48373",
            "*",
            "tcp:1;tcp:2",
            "tcp:65536",
        ] {
            assert!(Scope::parse(2, s.as_bytes(), true).is_none());
        }
        assert!(Scope::parse(2, b"all", false).is_none());
        let scope = Scope::parse(2, b"udp:9999;tcp:443", true).unwrap();
        let mut p = [0; 28];
        p[9] = 17;
        p[20..24].copy_from_slice(&[12, 0, 39, 15]);
        let mut f = Flows::default();
        let mut r = p;
        r[20..24].copy_from_slice(&[39, 15, 12, 0]);
        assert!(!f.permit(&scope, &r, true, false, 10));
        assert!(!f.permit(&scope, &p, false, false, 10));
        f.permit(&scope, &p, false, true, 11);
        assert!(f.permit(&scope, &p, false, false, 12));
        assert!(f.permit(&scope, &r, true, false, 12));
        assert!(!f.permit(&scope, &r, true, false, 30_011));
        p[23] += 1;
        assert!(!f.permit(&scope, &p, false, false, 13));
        p[9] = 1;
        assert!(!f.permit(&scope, &p, false, false, 14));
    }
    #[test]
    fn udp_request_initializes_and_refreshes_the_relay() {
        let scope = Scope::parse(0, b"udp:9999", true).unwrap();
        let mut p = [0; 28];
        p[9] = 17;
        p[20..24].copy_from_slice(&[12, 0, 39, 15]);
        let mut f = Flows::default();
        assert!(!f.permit(&scope, &p, true, false, 0));
        f.permit(&scope, &p, true, true, 1);
        assert!(f.permit(&scope, &p, true, false, 20_000));
        assert!(!f.permit(&scope, &p, true, false, 20_001));
        f.permit(&scope, &p, true, true, 20_001);
        assert!(f.permit(&scope, &p, true, false, 30_002));
        assert!(!f.permit(&scope, &p, true, false, 50_001));
    }
    #[test]
    fn tcp_establishment_and_termination_go_through_relay() {
        let scope = Scope::parse(0, b"tcp:443", true).unwrap();
        let mut p = [0; 40];
        p[9] = 6;
        p[20..24].copy_from_slice(&[12, 0, 1, 187]);
        p[33] = 2;
        let mut r = p;
        r[20..24].copy_from_slice(&[1, 187, 12, 0]);
        r[33] = 18;
        let mut f = Flows::default();
        assert!(!f.permit(&scope, &p, true, false, 0));
        f.permit(&scope, &p, true, true, 1);
        p[33] = 16;
        assert!(!f.permit(&scope, &p, true, false, 2));
        f.permit(&scope, &r, false, true, 3);
        assert!(!f.permit(&scope, &p, true, false, 4));
        f.permit(&scope, &p, true, true, 5);
        assert!(f.permit(&scope, &p, true, false, 6));
        r[33] = 4;
        f.permit(&scope, &r, false, true, 7);
        assert!(!f.permit(&scope, &p, true, false, 8));
    }
}
