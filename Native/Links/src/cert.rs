//! The key of a public link never leaves the device. Only a request for a certificate does.
use ring::{
    rand::SystemRandom,
    signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivatePkcs8KeyDer},
    ServerConfig,
};
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}
fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let mut out = vec![tag];
    match body.len() {
        n @ 0..=127 => out.push(n as u8),
        n @ 128..=255 => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend(body);
    out
}
/// PKCS #10 for one name.
pub fn request(key: &EcdsaKeyPair, name: &str) -> Option<Vec<u8>> {
    let kind = der(0x30, &[&[6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1], &[6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7]]);
    let public = der(0x30, &[&kind, &der(3, &[&[0], key.public_key().as_ref()])]);
    let names = der(0x30, &[&der(0x82, &[name.as_bytes()])]);
    let extensions = der(0x30, &[&der(0x30, &[&[6, 3, 0x55, 0x1d, 17], &der(4, &[&names])])]);
    let wanted = der(0x30, &[&[6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 14], &der(0x31, &[&extensions])]);
    let body = der(0x30, &[&[2, 1, 0], &der(0x30, &[]), &public, &der(0xa0, &[&wanted])]);
    let signature = key.sign(&SystemRandom::new(), &body).ok()?;
    let algorithm = der(0x30, &[&[6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2]]);
    Some(der(0x30, &[&body, &algorithm, &der(3, &[&[0], signature.as_ref()])]))
}
/// One value and what follows it.
fn item(raw: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (tag, first) = (*raw.first()?, *raw.get(1)? as usize);
    let (size, at) = if first < 128 {
        (first, 2)
    } else {
        let n = first & 127;
        if n == 0 || n > 3 {
            return None;
        }
        (raw.get(2..2 + n)?.iter().fold(0, |a, b| a << 8 | *b as usize), 2 + n)
    };
    Some((tag, raw.get(at..at + size)?, &raw[at + size..]))
}
fn moment(tag: u8, raw: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(raw).ok()?.strip_suffix('Z')?;
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (year, rest) = match (tag, text.len()) {
        (0x17, 12) => (text[..2].parse::<i64>().ok()?, &text[2..]),
        (0x18, 14) => (text[..4].parse::<i64>().ok()?, &text[4..]),
        _ => return None,
    };
    let year = if tag == 0x17 { year + if year < 50 { 2000 } else { 1900 } } else { year };
    let n = |i: usize| rest[i * 2..i * 2 + 2].parse::<i64>().unwrap_or(0);
    let (month, day) = (n(0), n(1));
    // Days since 1970, with the year starting in March.
    let y = if month <= 2 { year - 1 } else { year };
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * ((month + 9) % 12) + 2) / 5 + day - 1 - 719_468;
    Some(days * 86400 + n(2) * 3600 + n(3) * 60 + n(4))
}
/// The first and last second of a certificate.
pub fn validity(cert: &[u8]) -> Option<(i64, i64)> {
    let (_, whole, _) = item(cert)?;
    let (_, mut rest, _) = item(whole)?;
    if rest.first() == Some(&0xa0) {
        rest = item(rest)?.2;
    }
    for _ in 0..3 {
        rest = item(rest)?.2; // Serial number, algorithm and issuer.
    }
    let (_, times, _) = item(rest)?;
    let (tag, from, rest) = item(times)?;
    let (last, until, _) = item(rest)?;
    Some((moment(tag, from)?, moment(last, until)?))
}

pub struct Store {
    folder: PathBuf,
}
pub struct Ready {
    pub config: Arc<ServerConfig>,
    pub until: i64,
    /// Ask for the next one from here on.
    pub renew: i64,
}
impl Store {
    pub fn new(folder: &Path) -> Self {
        Self { folder: folder.into() }
    }
    fn path(&self, name: &str, end: &str) -> PathBuf {
        // The name comes from the server.
        let safe: String = name.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.')).take(253).collect();
        self.folder.join(format!("link-{safe}.{end}"))
    }
    fn write(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        fs::create_dir_all(&self.folder)?;
        let draft = path.with_extension("new");
        let _ = fs::remove_file(&draft);
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&draft)?;
        io::Write::write_all(&mut file, data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(draft, path)
    }
    fn key(&self, name: &str) -> Option<(Vec<u8>, EcdsaKeyPair)> {
        let path = self.path(name, "key");
        let random = SystemRandom::new();
        let open = |raw: &[u8]| EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, raw, &random).ok();
        if let Some(found) = fs::read(&path).ok().and_then(|raw| open(&raw).map(|k| (raw, k))) {
            return Some(found);
        }
        let raw = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random).ok()?.as_ref().to_vec();
        self.write(&path, &raw).ok()?;
        let key = open(&raw)?;
        Some((raw, key))
    }
    pub fn request(&self, name: &str) -> Option<Vec<u8>> {
        request(&self.key(name)?.1, name)
    }
    pub fn save(&self, name: &str, pem: &str) -> Option<Ready> {
        let ready = self.build(name, pem)?;
        self.write(&self.path(name, "pem"), pem.as_bytes()).ok()?;
        Some(ready)
    }
    pub fn load(&self, name: &str) -> Option<Ready> {
        self.build(name, &fs::read_to_string(self.path(name, "pem")).ok()?).filter(|r| r.until > now())
    }
    /// Certificate and key as PEM, for other programs of the user.
    pub fn export(&self, name: &str) -> Option<(String, String)> {
        self.load(name)?;
        let chain = fs::read_to_string(self.path(name, "pem")).ok()?;
        let key = crate::base64(&self.key(name)?.0);
        let rows: Vec<_> = key.as_bytes().chunks(64).map(String::from_utf8_lossy).collect();
        Some((chain, format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", rows.join("\n"))))
    }
    fn build(&self, name: &str, pem: &str) -> Option<Ready> {
        let chain: Vec<CertificateDer> = CertificateDer::pem_slice_iter(pem.as_bytes()).collect::<Result<_, _>>().ok()?;
        let (from, until) = validity(chain.first()?)?;
        let key = PrivatePkcs8KeyDer::from(self.key(name)?.0);
        let mut config = ServerConfig::builder_with_provider(crate::provider()).with_safe_default_protocol_versions().ok()?
            .with_no_client_auth().with_single_cert(chain, key.into()).ok()?; // Also checks that both fit together.
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Some(Ready { config: Arc::new(config), until, renew: until - (until - from) / 3 })
    }
}
