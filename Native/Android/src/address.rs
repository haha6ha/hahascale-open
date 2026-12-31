//! The addresses offered to peers for a direct path. Never a tunnel, a
//! container network or, for IPv4, a carrier's private range.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Default)]
struct Selected {
    lan: Option<(u8, Ipv4Addr)>,
    v6: Option<(u8, Ipv6Addr)>,
    seen: bool,
}
fn global(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    s[0] & 0xe000 == 0x2000
        && !(s[0] == 0x2001 && (s[1] == 0x0db8 || s[1] < 0x0200))
        && s[0] != 0x2002
        && !(s[0] == 0x3fff && s[1] < 0x1000)
}
impl Selected {
    fn offer(&mut self, name: &str, ip: IpAddr, source: IpAddr) {
        let name = name.to_ascii_lowercase();
        let starts = |list: &[&str]| list.iter().any(|p| name.starts_with(p));
        let routed = ip == source;
        self.seen |= routed;
        let guest = starts(&["vmnet", "vbox", "virbr", "br-"]);
        if ip.is_loopback()
            || starts(&["tun", "tap", "wg", "p2p", "veth", "docker", "ppp"])
            || (guest && !routed)
        {
            return;
        }
        let cellular = starts(&["rmnet", "ccmni", "pdp", "wwan"]);
        let rank = if guest {
            1
        } else if cellular {
            2
        } else if routed {
            8
        } else if starts(&["wlan", "wifi"]) {
            6
        } else {
            4
        };
        match ip {
            IpAddr::V4(ip)
                if !cellular
                    && ip.is_private()
                    && !ip.octets().starts_with(&[10, 203])
                    && self.lan.is_none_or(|(best, _)| rank > best) =>
            {
                self.lan = Some((rank, ip))
            }
            IpAddr::V6(ip) if global(ip) && self.v6.is_none_or(|(best, _)| rank > best) => {
                self.v6 = Some((rank, ip))
            }
            _ => (),
        }
    }
    // Restricted enumeration can hide the active Wi-Fi interface. Reuse only a
    // home network address of the connected control socket, never one that an
    // interface rule above has just refused.
    fn complete(&mut self, source: IpAddr) {
        if let (None, false, IpAddr::V4(ip)) = (self.lan, self.seen, source) {
            let [a, b, _, d] = ip.octets();
            if (a, b) == (192, 168) && !matches!(d, 0 | 255) {
                self.lan = Some((0, ip));
            }
        }
    }
}
pub fn select(source: IpAddr) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
    if source.is_loopback() {
        // Only the test controller. Its peers share this host.
        return (None, None);
    }
    let mut found = Selected::default();
    for nic in if_addrs::get_if_addrs().unwrap_or_default() {
        if nic.is_oper_up() {
            found.offer(&nic.name, nic.ip(), source);
        }
    }
    found.complete(source);
    (found.lan.map(|v| v.1), found.v6.map(|v| v.1))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn pick(source: &str, list: &[(&str, &str)]) -> (Option<String>, Option<String>) {
        let source = source.parse().unwrap();
        let mut s = Selected::default();
        for (name, ip) in list {
            s.offer(name, ip.parse().unwrap(), source);
        }
        s.complete(source);
        (
            s.lan.map(|v| v.1.to_string()),
            s.v6.map(|v| v.1.to_string()),
        )
    }
    #[test]
    fn prefers_the_routed_network_and_ignores_tunnels() {
        let (lan, v6) = pick(
            "192.168.1.5",
            &[
                ("tun0", "10.8.0.2"),
                ("rmnet0", "10.44.1.2"),
                ("rmnet0", "2409:8a00::1"),
                ("eth0", "172.16.0.9"),
                ("wlan0", "192.168.1.5"),
                ("wlan0", "2606:4700::9"),
                ("wlan1", "192.168.2.5"),
            ],
        );
        assert_eq!(lan.as_deref(), Some("192.168.1.5"));
        assert_eq!(v6.as_deref(), Some("2606:4700::9"));
        assert_eq!(pick("10.44.1.2", &[("rmnet0", "10.44.1.2")]).0, None);
        assert_eq!(pick("10.203.0.7", &[("wlan0", "10.203.0.7")]).0, None);
    }
    #[test]
    fn a_hidden_interface_reuses_only_a_home_address() {
        assert_eq!(pick("192.168.4.3", &[]).0.as_deref(), Some("192.168.4.3"));
        assert_eq!(pick("10.0.0.3", &[]).0, None);
        assert_eq!(pick("192.168.4.255", &[]).0, None);
        assert_eq!(pick("192.168.4.3", &[("tun0", "192.168.4.3")]).0, None);
    }
    #[test]
    fn only_global_unicast_ipv6() {
        for ip in [
            "fe80::1",
            "fd00::1",
            "2001:db8::1",
            "2001::1",
            "2002::1",
            "3fff::1",
            "::1",
        ] {
            assert!(!global(ip.parse().unwrap()), "{ip}");
        }
        assert!(global("2001:4860::1".parse().unwrap()));
    }
}
