//! What is known about the way to each device. A probe result, a verified
//! path and the way the last packet took are separate observations.
use crate::{engine::Reason, lang::l};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

const LIFETIME: Duration = Duration::from_secs(15);

#[derive(Default)]
pub struct Paths {
    udp: Option<bool>,
    peers: BTreeMap<u16, Reason>,
    sends: BTreeMap<u16, (bool, Instant)>,
    pub direct: BTreeSet<u16>,
    pub direct_exits: BTreeSet<u16>,
    /// Whether the key of a device changed, and the safety code.
    pub keys: BTreeMap<u16, (bool, String)>,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Code {
    /// Nothing about this peer; whether UDP works here at all.
    Local(Option<bool>),
    Peer(Reason),
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Path {
    pub direct: bool,
    verified: bool,
    code: Code,
    sent: Option<bool>,
    /// Nothing is exchanged until the person trusts the new key.
    changed: bool,
}
impl Default for Path {
    fn default() -> Self {
        Path { direct: false, verified: false, code: Code::Local(None), sent: None, changed: false }
    }
}

impl Paths {
    /// True when the display changes.
    pub fn sent(&mut self, peer: u16, direct: bool, now: Instant) -> bool {
        if !self.sends.contains_key(&peer) && self.sends.len() >= 128 {
            if let Some(old) = self.sends.iter().min_by_key(|(_, v)| v.1).map(|(k, _)| *k) {
                self.sends.remove(&old);
            }
        }
        match self.sends.insert(peer, (direct, now)) {
            Some((d, at)) => d != direct || now.duration_since(at) >= LIFETIME,
            None => true,
        }
    }
    pub fn report(&mut self, udp: bool, peers: Vec<(u16, Reason)>) {
        self.udp = Some(udp);
        self.peers = peers.into_iter().collect();
    }
    /// Whether UDP works here, once known.
    pub fn udp(&self) -> Option<bool> {
        self.udp
    }
    pub fn get(&self, peer: u16, now: Instant) -> Path {
        let sent = self.sends.get(&peer).filter(|v| now.duration_since(v.1) < LIFETIME).map(|v| v.0);
        let code = self.peers.get(&peer).map_or(Code::Local(self.udp), |r| Code::Peer(*r));
        // A fallback can arrive just before the refreshed list of direct peers.
        let direct = self.direct.contains(&peer) && code != Code::Peer(Reason::Fallback);
        Path {
            // A verified candidate does not override an actual relay write.
            direct: direct && sent != Some(false),
            verified: direct,
            code: match code {
                Code::Peer(Reason::Lan | Reason::V6) if !direct => Code::Peer(Reason::Probe),
                c => c,
            },
            sent,
            changed: self.keys.get(&peer).is_some_and(|k| k.0),
        }
    }
    pub fn next_expiry(&self, now: Instant) -> Option<Duration> {
        self.sends
            .values()
            .filter_map(|v| LIFETIME.checked_sub(now.duration_since(v.1)).filter(|d| !d.is_zero()))
            .min()
            .map(|d| d + Duration::from_millis(1))
    }
}

impl Path {
    pub fn label(&self) -> &'static str {
        if self.changed {
            return l("密钥已变化", "Key changed");
        }
        if self.direct {
            return match self.code {
                Code::Peer(Reason::V6) => l("IPv6 直连", "IPv6 direct"),
                Code::Peer(Reason::Lan) => l("局域网直连", "LAN direct"),
                _ => l("P2P 直连", "P2P direct"),
            };
        }
        if self.code == Code::Peer(Reason::Fallback) || self.sent == Some(false) {
            return l("VPS 中继", "VPS relay");
        }
        match self.code {
            Code::Local(Some(false)) => l("UDP 不可用", "No UDP"),
            Code::Local(Some(true)) => l("等待对端", "Waiting for peer"),
            Code::Peer(Reason::Probe) => l("探测中", "Probing"),
            Code::Peer(Reason::NoAddress) => l("无可用地址", "No address"),
            _ => l("路径未确认", "Unconfirmed"),
        }
    }
    fn reason(&self) -> &'static str {
        if self.changed {
            return l(
                "此设备的加密密钥已变化，互访已停止。请打开设备详情核对。",
                "The encryption key of this device changed, so the connection is stopped. Check it in the device details.",
            );
        }
        if self.verified && !self.direct {
            return l("直连已验证，最近一次发送使用了中继。", "A direct path is verified but the latest send used the relay.");
        }
        if self.direct {
            return match self.code {
                Code::Peer(Reason::V6) => l("已验证到此设备的 IPv6 直连。", "A direct IPv6 path is verified."),
                Code::Peer(Reason::Lan) => l("已验证到此设备的局域网直连。", "A direct LAN path to this device is verified."),
                _ => l("已验证到此设备的直连路径。", "A direct path to this device is verified."),
            };
        }
        match self.code {
            Code::Local(Some(false)) => l(
                "本机 UDP 不可用，请检查网络和应用防火墙权限。",
                "UDP is unavailable. Check the network and app firewall permissions on this PC.",
            ),
            Code::Local(Some(true)) => l(
                "尚未收到对端信息。请检查两端版本是否为 2.0.0 或更新版本，以及账号直连策略。",
                "No peer information yet. Check that both devices run 2.0.0 or later and that account policy permits direct connections.",
            ),
            Code::Peer(Reason::Probe) => l("正在向对端发送直连探测。", "Probing a direct path to this device."),
            Code::Peer(Reason::Fallback) => l(
                "正在使用 VPS 中继。检测到直连可用后会自动切换。",
                "Using the VPS relay. The connection switches back automatically when a direct path is verified.",
            ),
            Code::Peer(Reason::NoAddress) => l("对端没有提供可用的直连地址。", "The peer has no usable direct address."),
            _ => l("组网组件尚未报告路径详情。", "The network component hasn't reported path details yet."),
        }
    }
    pub fn changed(&self) -> bool {
        self.changed
    }
    /// Known to go through the relay.
    pub fn relayed(&self) -> bool {
        !self.direct && (self.sent == Some(false) || matches!(self.code, Code::Peer(Reason::Fallback)))
    }
    pub fn hint(&self) -> String {
        let reason = self.reason();
        match self.sent {
            None => reason.into(),
            Some(direct) => format!(
                "{reason}\n{}{}",
                l("近 15 秒内最后一次发送 · ", "Last send within 15 seconds · "),
                if direct { l("直连发送", "Direct send") } else { l("VPS 中继", "VPS relay") }
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_relay_write_hides_a_verified_path_until_it_ages() {
        let t = Instant::now();
        let mut p = Paths::default();
        assert_eq!(p.get(5, t).label(), "路径未确认");
        p.report(true, vec![(5, Reason::Lan)]);
        assert_eq!(p.get(5, t).label(), "探测中");
        assert_eq!(p.get(6, t).label(), "等待对端");
        p.direct.insert(5);
        assert!(p.get(5, t).direct && p.get(5, t).label() == "局域网直连");
        assert!(p.sent(5, false, t) && !p.sent(5, false, t));
        assert!(!p.get(5, t).direct && p.get(5, t).label() == "VPS 中继");
        assert_eq!(p.next_expiry(t), Some(LIFETIME + Duration::from_millis(1)));
        let later = t + LIFETIME;
        assert!(p.get(5, later).direct && p.next_expiry(later).is_none() && p.sent(5, false, later));
        p.report(true, vec![(5, Reason::Fallback)]);
        assert!(!p.get(5, later + LIFETIME).direct);
        for i in 100..300 {
            p.sent(i, true, t);
        }
        assert_eq!(p.sends.len(), 128);
    }
}
