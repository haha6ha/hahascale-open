//! Methods for client shells which also implement the opt-in exit provider.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ExitKind {
    Find = 1,
    Offer = 2,
    Hello = 3,
    Ready = 4,
    Up = 5,
    Down = 6,
}

pub fn valid_inner(data: &[u8], client: u16, up: bool) -> bool {
    (1..DIAGNOSTIC).contains(&client) && flow(data, client, up).is_some()
}
pub fn decode_exit(p: &[u8], local: u16) -> Option<(u16, ExitKind, [u8; 16])> {
    if p.len() < HEADER {
        return None;
    }
    let from = word(p, 14);
    if !(1..DIAGNOSTIC).contains(&from) || from == local {
        return None;
    }
    let token: Token = p[32..48].try_into().ok()?;
    let kind = match envelope(p, from, local, &token)? {
        1 => ExitKind::Find,
        2 => ExitKind::Offer,
        HELLO => ExitKind::Hello,
        READY => ExitKind::Ready,
        UP if valid_inner(&p[HEADER..], from, true) => ExitKind::Up,
        DOWN if valid_inner(&p[HEADER..], local, false) => ExitKind::Down,
        _ => return None,
    };
    Some((from, kind, token))
}
pub fn encode_exit(from: u16, to: u16, kind: ExitKind, t: &Token, p: &[u8]) -> Option<Vec<u8>> {
    if !(1..DIAGNOSTIC).contains(&from) || !(1..DIAGNOSTIC).contains(&to) || from == to {
        return None;
    }
    match kind {
        ExitKind::Up if !valid_inner(p, from, true) => return None,
        ExitKind::Down if !valid_inner(p, to, false) => return None,
        ExitKind::Up | ExitKind::Down => (),
        _ if !p.is_empty() => return None,
        _ => (),
    }
    Some(wrap(from, to, kind as u8, t, p))
}
impl Transport {
    /// From now on every frame to another device is protected end to end, and
    /// only protected frames are accepted.
    pub fn protect(&mut self, secret: Key, known: impl IntoIterator<Item = (Id, Key)>) {
        self.secure = Some(Secure::new(self.slot, secret, known));
    }
    pub fn secure(&mut self) -> Option<&mut Secure> {
        self.secure.as_mut()
    }
    /// None after the direct path took the message. The rest goes to the relay.
    pub(super) fn carry(&mut self, message: Sealed, now: u64) -> Option<Vec<u8>> {
        let direct = message.data()
            && self
                .direct
                .as_mut()
                .is_some_and(|d| d.send_sealed(message.slot, &message.bytes, now));
        (!direct).then(|| message.relayed())
    }
    /// Exit negotiation stays on the relay.
    pub fn relay_only(&mut self, frame: Vec<u8>, now: u64) -> Option<Vec<u8>> {
        let peer = word(&frame, 18);
        match &mut self.secure {
            Some(s) => s.seal(peer, &frame, false, now).map(|m| m.relayed()),
            None => Some(frame),
        }
    }
    pub(super) fn outgoing_sealed(&mut self, data: &[u8], now: u64) -> Option<Vec<u8>> {
        if let Some(slot) = mesh_peer(data, self.slot, true) {
            // The relay answers this probe itself. It holds no user data.
            if slot == DIAGNOSTIC {
                return Some(data.to_vec());
            }
            let message = self.secure.as_mut()?.seal(slot, data, true, now)?;
            let relay = self.carry(message, now);
            self.record(slot, relay.is_none(), now);
            return relay;
        }
        if !self.allows_exit_family(data) {
            return None;
        }
        let e = self.exit.as_mut()?;
        let slot = e.slot;
        let bytes = e.request(self.slot, data, now)?;
        self.post_exit(slot, &bytes, now)
    }
    fn post_exit(&mut self, slot: u16, bytes: &[u8], now: u64) -> Option<Vec<u8>> {
        let direct = self
            .direct
            .as_ref()
            .is_some_and(|d| d.exit_allowed(slot, bytes, now));
        let message = self.secure.as_mut()?.seal(slot, bytes, false, now)?;
        if direct {
            self.carry(message, now)
        } else {
            Some(message.relayed())
        }
    }
    /// The authenticated packet inside a message, and what the relay must carry back.
    pub(super) fn open(
        &mut self,
        peer: u16,
        bytes: &[u8],
        now: u64,
        replies: &mut Vec<Vec<u8>>,
    ) -> Option<Vec<u8>> {
        let mut answers = vec![];
        let packet = self
            .secure
            .as_mut()?
            .open(peer, bytes, now, &mut answers);
        for message in answers {
            replies.extend(self.carry(message, now));
        }
        packet
    }
    /// The first step for every relay frame.
    pub fn unseal(&mut self, frame: Vec<u8>, now: u64, replies: &mut Vec<Vec<u8>>) -> Option<Vec<u8>> {
        let Some(secure) = &mut self.secure else {
            return Some(frame);
        };
        if frame.starts_with(b"HDP1") {
            secure.control(&frame);
            // How the peer's account numbers both devices.
            if frame.len() > 11 && frame[4] == 30 {
                if let Some(d) = &mut self.direct {
                    d.rename(word(&frame, 5), word(&frame, 7), word(&frame, 9));
                }
            }
            return Some(frame);
        }
        if let Some((peer, bytes)) = relayed(&frame) {
            return self.open(peer, bytes, now, replies);
        }
        (mesh_peer(&frame, self.slot, false) == Some(DIAGNOSTIC)).then_some(frame)
    }
    /// The last packets to this peer took the direct path.
    pub fn sent_direct(&self, peer: u16) -> bool {
        self.sent.contains_key(&peer)
    }
    pub fn available(&self) -> bool {
        self.direct.is_some()
    }
    pub fn disable_direct(&mut self) {
        self.direct = None;
        self.sent.clear();
    }
    pub fn set_direct_share(&mut self, value: bool) -> bool {
        if let Some(d) = self.direct.as_mut() {
            d.set_consent(value);
            self.sent.retain(|s, _| d.has_peer(*s));
            return value;
        }
        false
    }
    pub fn restrict_public_ipv4(&mut self) {
        if let Some(d) = self.direct.as_mut() {
            d.restrict_public_ipv4()
        }
        self.sent.clear();
    }
    #[cfg(any(all(windows, target_arch = "x86_64"), target_os = "linux"))]
    pub fn prepare_windows_exit(
        &mut self,
        pin4: impl FnOnce(&std::net::UdpSocket) -> bool,
        pin6: impl FnOnce(&std::net::UdpSocket) -> bool,
    ) {
        if let Some(d) = self.direct.as_mut() {
            d.prepare_windows_exit(pin4, pin6)
        }
        self.sent.clear();
    }
    pub fn select_exit(&mut self, target: Option<u16>) -> io::Result<()> {
        self.exit = None;
        if let Some(s) = target {
            if !(1..DIAGNOSTIC).contains(&s) || s == self.slot {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            self.exit = Some(Exit::new(s)?);
        }
        Ok(())
    }
    /// 0 accepts both families. Re-negotiate with a fresh nonce before
    /// forwarding anything after a change, dropping all old reply windows.
    pub fn set_exit_family(&mut self, family: u8) -> io::Result<()> {
        if !matches!(family, 0 | 4 | 6) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if family != self.exit_family {
            let target = self.exit.as_ref().map(|e| e.slot);
            self.select_exit(target)?;
            self.exit_family = family;
        }
        Ok(())
    }
    pub fn allows_exit_family(&self, data: &[u8]) -> bool {
        self.exit_family == 0 || data.first().is_some_and(|b| b >> 4 == self.exit_family)
    }
    pub fn active_exits(&self, now: u64) -> Vec<u16> {
        let Some(d) = &self.direct else { return vec![] };
        d.active(now)
            .into_iter()
            .filter(|s| d.exit_active(*s, now))
            .collect()
    }
    pub fn observe_exit(&mut self, frame: &[u8], outgoing: bool, now: u64) {
        if let Some(d) = self.direct.as_mut() {
            d.observe_exit(frame, outgoing, now)
        }
    }
    /// None after the direct path took it, or without a protected peer.
    pub fn send_down_sealed(&mut self, body: &[u8], direct: bool, now: u64) -> (bool, Option<Vec<u8>>) {
        let peer = word(body, 18);
        if direct {
            let relay = self.post_exit(peer, body, now);
            return (relay.is_none(), relay);
        }
        (false, self.relay_only(body.to_vec(), now))
    }
    pub fn send_down(&mut self, body: &[u8], now: u64) -> bool {
        if body.len() <= HEADER || body[31] != DOWN {
            return false;
        }
        self.direct
            .as_mut()
            .is_some_and(|d| d.send_exit(word(body, 18), body, now))
    }
    /// May include authenticated HX UP envelopes: never write those to a TUN.
    pub fn poll_with_provider(&mut self, now: u64) -> Vec<Frame> {
        self.drain(now, true)
    }
}
