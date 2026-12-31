//! Two devices of one account exchange text and small files through the controller.
//! The code is made on the first device and typed on the second one. The controller
//! gets only a hash of it, so it can match both devices but not read anything.
use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit,
};
use sha2::{Digest, Sha256};
use std::io;

const LETTERS: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
/// 80 random bits.
pub const CODE: usize = 16;
/// Added to the length of the content.
pub const OVERHEAD: usize = 12 + 4 + 16;

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Text = 1,
    Name = 2,
    File = 3,
    // 4 is the network path of a direct connection between two phones.
}
pub struct Pair {
    pub code: String,
    /// The name that the controller knows.
    pub room: String,
    cipher: Aes256Gcm,
    host: bool,
    sent: u32,
    /// The last text and the last file of the other device.
    heard: [u32; 2],
}
/// For people: groups of four.
pub fn grouped(code: &str) -> String {
    let groups: Vec<_> = code.as_bytes().chunks(4).map(String::from_utf8_lossy).collect();
    groups.join("-")
}
fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::getrandom(&mut bytes).map_err(|_| io::ErrorKind::Other)?;
    Ok(bytes)
}
impl Pair {
    pub fn create() -> io::Result<Self> {
        let code: String = random::<CODE>()?
            .iter()
            .map(|b| char::from(LETTERS[usize::from(b & 31)]))
            .collect();
        Self::new(&code, true).ok_or_else(|| io::ErrorKind::Other.into())
    }
    /// The code as a person typed it.
    pub fn join(typed: &str) -> Option<Self> {
        Self::new(typed, false)
    }
    fn new(typed: &str, host: bool) -> Option<Self> {
        let code: String = typed
            .chars()
            .filter(|c| !matches!(c, ' ' | '-'))
            .map(|c| c.to_ascii_uppercase())
            .collect();
        if code.len() != CODE || !code.bytes().all(|b| LETTERS.contains(&b)) {
            return None;
        }
        let hash = |label: &str| Sha256::digest(format!("hahascale pair {label} v1\n{code}"));
        let room = hash("room")[..6].iter().map(|b| format!("{b:02x}")).collect();
        let cipher = Aes256Gcm::new(&hash("key"));
        Some(Self {
            code,
            room,
            cipher,
            host,
            sent: 0,
            heard: [0; 2],
        })
    }
    /// A name and its file share one number. Everything else gets the next one.
    pub fn next(&mut self) -> u32 {
        self.sent += 1;
        self.sent
    }
    pub fn seal(&self, kind: Kind, number: u32, data: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = random::<12>()?.to_vec();
        let msg = [&number.to_be_bytes(), data].concat();
        let aad = [u8::from(self.host), kind as u8];
        let sealed = self
            .cipher
            .encrypt(out[..12].into(), Payload { msg: &msg, aad: &aad })
            .map_err(|_| io::ErrorKind::Other)?;
        out.extend(sealed);
        Ok(out)
    }
    fn later(&mut self, kind: Kind, sealed: &[u8]) -> Option<(u32, String)> {
        let (number, data) = self.open(kind, sealed)?;
        let last = &mut self.heard[usize::from(kind == Kind::Name)];
        // The controller must not repeat something old.
        if number <= *last {
            return None;
        }
        *last = number;
        Some((number, String::from_utf8(data).ok()?))
    }
    pub fn text(&mut self, sealed: &[u8]) -> Option<String> {
        self.later(Kind::Text, sealed).map(|(_, v)| v)
    }
    /// The number and the name of a new file.
    pub fn name(&mut self, sealed: &[u8]) -> Option<(u32, String)> {
        self.later(Kind::Name, sealed)
    }
    /// The content that belongs to this name.
    pub fn file(&self, number: u32, sealed: &[u8]) -> Option<Vec<u8>> {
        self.open(Kind::File, sealed).filter(|f| f.0 == number).map(|f| f.1)
    }
    /// The number and the content, if the other device made it.
    fn open(&self, kind: Kind, sealed: &[u8]) -> Option<(u32, Vec<u8>)> {
        if sealed.len() < OVERHEAD {
            return None;
        }
        let (nonce, msg) = sealed.split_at(12);
        let aad = [u8::from(!self.host), kind as u8];
        let mut data = self.cipher.decrypt(nonce.into(), Payload { msg, aad: &aad }).ok()?;
        let content = data.split_off(4);
        Some((u32::from_be_bytes(data.try_into().ok()?), content))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_other_device_reads_a_message() {
        let mut a = Pair::create().unwrap();
        let shown = grouped(&a.code);
        assert_eq!(shown.len(), 19);
        let mut b = Pair::join(&format!(" {} ", shown.to_lowercase())).unwrap();
        assert_eq!((a.room.len(), &a.room), (12, &b.room));
        let n = a.next();
        let mut sealed = a.seal(Kind::Text, n, b"hello").unwrap();
        assert_eq!(sealed.len(), 5 + OVERHEAD);
        assert_eq!(b.open(Kind::Text, &sealed), Some((1, b"hello".to_vec())));
        assert_eq!(b.text(&sealed).as_deref(), Some("hello"));
        assert!(b.text(&sealed).is_none(), "repeated");
        let n = a.next();
        let (name, file) = (a.seal(Kind::Name, n, b"a").unwrap(), a.seal(Kind::File, n, b"x").unwrap());
        assert_eq!(b.name(&name), Some((2, "a".into())));
        assert_eq!((b.file(2, &file), b.file(3, &file)), (Some(b"x".to_vec()), None));
        // Neither returned to the sender, nor as something else, nor changed.
        assert!(a.open(Kind::Text, &sealed).is_none());
        assert!(b.open(Kind::Name, &sealed).is_none());
        assert!(Pair::create().unwrap().open(Kind::Text, &sealed).is_none());
        *sealed.last_mut().unwrap() ^= 1;
        assert!(b.open(Kind::Text, &sealed).is_none());
        for bad in ["", "0123456789ab", "ABCD-EFGH-JKLM-NPQ0", "ABCD-EFGH-JKLM-NPQRS"] {
            assert!(Pair::join(bad).is_none(), "{bad}");
        }
    }
    /// Also in the Java test, so that both sides stay compatible.
    #[test]
    fn fixed_example() {
        let guest = Pair::join("ABCDEFGHJKLMNPQR").unwrap();
        let example: Vec<u8> = EXAMPLE
            .as_bytes()
            .chunks(2)
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect();
        assert_eq!(guest.room, ROOM);
        assert_eq!(guest.open(Kind::Text, &example), Some((7, "你好".into())));
    }
    const ROOM: &str = "c3d40ecd0beb";
    const EXAMPLE: &str = "000102030405060708090a0b4a6e75e45068f5505641e1ab8f9ee7ca00fad8d72c0e9092e447";
}
