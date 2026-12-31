//! The secret of this device and the first key of every other one. The host keeps
//! the text in the place, and with the protection, of its installation identity.
use hahascale_core::secure::{new_secret, public_key, Id, Key};
use std::{collections::HashMap, io};

#[derive(Clone)]
pub struct Identity {
    pub(crate) secret: Key,
    pub(crate) known: HashMap<Id, Key>,
}
fn text(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn bytes<const N: usize>(value: &str) -> Option<[u8; N]> {
    if !super::hex(value, 2 * N) {
        return None;
    }
    let mut out = [0; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&value[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}
impl Identity {
    /// The largest text that a host has to read back.
    pub const LIMIT: usize = 256 * 1024;
    pub fn generate() -> io::Result<Self> {
        Ok(Self {
            secret: new_secret()?,
            known: HashMap::new(),
        })
    }
    /// None for a damaged text. The host must not silently replace it, because
    /// every other device would then report a changed key.
    pub fn parse(value: &str) -> Option<Self> {
        let mut lines = value.lines();
        let secret = bytes(lines.next()?)?;
        let known = lines
            .map(|l| {
                let (id, key) = l.split_once(' ')?;
                Some((bytes(id)?, bytes(key)?))
            })
            .collect::<Option<_>>()?;
        Some(Self { secret, known })
    }
    pub fn to_text(&self) -> String {
        let mut lines: Vec<_> = self
            .known
            .iter()
            .map(|(id, key)| format!("\n{} {}", text(id), text(key)))
            .collect();
        lines.sort_unstable();
        text(&self.secret) + &lines.concat()
    }
    /// Reported with the ticket. This is the only part that leaves the device.
    pub fn public(&self) -> String {
        text(&public_key(&self.secret))
    }
    /// A key in the text form that the bridge reports.
    pub fn learn_text(&mut self, id: &str, key: &str) -> bool {
        match (bytes(id), bytes(key)) {
            (Some(id), Some(key)) => {
                self.learn(id, key);
                true
            }
            _ => false,
        }
    }
    pub fn learn(&mut self, id: Id, key: Key) {
        // Far more devices than one account can reach. Old ones start over.
        if self.known.len() >= 2048 {
            self.known.clear();
        }
        self.known.insert(id, key);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn text_round_trips_and_damage_is_reported() {
        let mut a = Identity::generate().unwrap();
        assert_ne!(a.public(), text(&a.secret));
        a.learn([1; 12], [2; 32]);
        assert!(a.learn_text(&"03".repeat(12), &"04".repeat(32)) && !a.learn_text("03", "04"));
        let saved = a.to_text();
        let b = Identity::parse(&saved).unwrap();
        assert_eq!((b.secret, &b.known), (a.secret, &a.known));
        for bad in ["", "ab", &saved[1..], &saved[..saved.len() - 1], &(saved.clone() + "\nx")] {
            assert!(Identity::parse(bad).is_none(), "{bad}");
        }
    }
}
