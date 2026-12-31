//! HTTPS for the shared ports, with a certificate that this device makes itself,
//! and with one of a public authority for the name that has one.
use crate::{
    http,
    text::{self, random},
};
use hahascale_links::Ready;
use ring::{
    digest::{digest, SHA256},
    rand::SystemRandom,
    signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider},
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
    ClientConfig, ClientConnection, Connection, DigitallySignedStruct, Error, ServerConfig, ServerConnection, SignatureScheme,
};
use serde_json::{json, Value};
use std::{
    io::{self, ErrorKind, Read, Write},
    net::{IpAddr, Shutdown, TcpStream},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

const DAY: i64 = 86400;

pub struct Identity {
    pub config: Arc<ServerConfig>,
    pub names: Vec<String>,
    /// Compared by a person with what the browser shows.
    pub fingerprint: String,
    renew: i64,
    /// The public name, and when its certificate should be read again.
    public: Option<(String, i64)>,
}
/// Two certificates on one port. The name that the browser asks for decides.
#[derive(Debug)]
struct Both {
    name: String,
    public: Arc<dyn ResolvesServerCert>,
    own: Arc<dyn ResolvesServerCert>,
}
impl ResolvesServerCert for Both {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let public = hello.server_name().is_some_and(|n| n.eq_ignore_ascii_case(&self.name));
        if public { &self.public } else { &self.own }.resolve(hello)
    }
}

#[allow(deprecated)] // As in api.rs.
fn provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

// -- the certificate -----------------------------------------------------------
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
fn moment(time: i64) -> Vec<u8> {
    // 2026-01-02T03:04:05Z as 260102030405Z
    let digits: String = http::iso_date(time).chars().filter(char::is_ascii_digit).skip(2).take(12).collect();
    der(0x17, &[digits.as_bytes(), b"Z"])
}
/// The names are ASCII, and the first one is the subject.
fn certificate(key: &EcdsaKeyPair, names: &[String], from: i64, until: i64) -> Option<Vec<u8>> {
    let algorithm = der(0x30, &[&[6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2]]);
    let subject = der(0x30, &[&der(0x31, &[&der(0x30, &[&[6, 3, 0x55, 4, 3], &der(0x0c, &[names.first()?.as_bytes()])])])]);
    let mut serial = random::<16>()?;
    serial[0] = serial[0] & 0x3f | 0x40;
    let kind = der(0x30, &[&[6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1], &[6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7]]);
    let public = der(0x30, &[&kind, &der(3, &[&[0], key.public_key().as_ref()])]);
    let others: Vec<_> = names.iter().map(|n| match n.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => der(0x87, &[&ip.octets()]),
        Ok(IpAddr::V6(ip)) => der(0x87, &[&ip.octets()]),
        Err(_) => der(0x82, &[n.as_bytes()]),
    }).collect();
    let extension = |id: &[u8], critical: &[u8], value: Vec<u8>| der(0x30, &[&der(6, &[id]), critical, &der(4, &[&value])]);
    let extensions = der(0x30, &[
        &extension(&[0x55, 0x1d, 19], &[1, 1, 0xff], der(0x30, &[])), // It cannot sign others.
        &extension(&[0x55, 0x1d, 37], &[], der(0x30, &[&[6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 1]])),
        &extension(&[0x55, 0x1d, 17], &[], der(0x30, &others.iter().map(Vec::as_slice).collect::<Vec<_>>())),
    ]);
    let body = der(0x30, &[&[0xa0, 3, 2, 1, 2], &der(2, &[&serial]), &algorithm, &subject, &der(0x30, &[&moment(from), &moment(until)]), &subject, &public, &der(0xa3, &[&extensions])]);
    let signature = key.sign(&SystemRandom::new(), &body).ok()?;
    Some(der(0x30, &[&body, &algorithm, &der(3, &[&[0], signature.as_ref()])]))
}
fn unhex(value: &str) -> Option<Vec<u8>> {
    (0..value.len() / 2).map(|i| u8::from_str_radix(value.get(i * 2..i * 2 + 2)?, 16).ok()).collect()
}
impl Identity {
    /// The saved one, or a new one if the names changed or it ends soon. Then also what to save.
    /// public is the name with a certificate of an authority.
    pub fn load(saved: Option<&str>, names: &[String], public: Option<(&str, Ready)>) -> Option<(Self, Option<String>)> {
        let now = text::wall();
        let saved: Value = saved.and_then(|v| serde_json::from_str(v).ok()).unwrap_or_default();
        let part = |key: &str| saved[key].as_str().and_then(unhex);
        let rng = SystemRandom::new();
        let pair = |raw: &[u8]| EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, raw, &rng).ok();
        let key = part("key").filter(|k| pair(k).is_some());
        let until = saved["until"].as_i64().unwrap_or(0);
        let kept = key.is_some() && saved["names"] == json!(names) && (30 * DAY..=825 * DAY).contains(&(until - now));
        let mut save = None;
        let (key, chain, until) = match (key, part("cert").filter(|_| kept)) {
            (Some(key), Some(chain)) => (key, chain, until),
            (key, _) => {
                let key = match key {
                    Some(key) => key,
                    None => EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).ok()?.as_ref().to_vec(),
                };
                // Apple devices refuse a longer time.
                let until = now + 820 * DAY;
                let chain = certificate(&pair(&key)?, names, now - DAY, until)?;
                save = Some(json!({"key": text::hex(&key), "cert": text::hex(&chain), "names": names, "until": until}).to_string());
                (key, chain, until)
            }
        };
        let fingerprint = digest(&SHA256, &chain).as_ref().iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":");
        let mut config = ServerConfig::builder_with_provider(Arc::new(provider())).with_safe_default_protocol_versions().ok()?
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(chain)], PrivatePkcs8KeyDer::from(key).into()).ok()?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let public = public.map(|(name, ready)| {
            config.cert_resolver = Arc::new(Both { name: name.into(), public: ready.config.cert_resolver.clone(), own: config.cert_resolver.clone() });
            // Until then it does not change, unless it could not be renewed.
            (name.to_string(), ready.renew.max(now + 3600))
        });
        Some((Self { config: Arc::new(config), names: names.to_vec(), fingerprint, renew: until - 30 * DAY, public }, save))
    }
    /// public is the name that should have a certificate of an authority.
    pub fn fits(&self, names: &[String], public: Option<&str>) -> bool {
        let now = text::wall();
        self.names == names && now < self.renew && match &self.public {
            Some((name, until)) => public == Some(name) && now < *until,
            None => public.is_none(),
        }
    }
}

// -- connections ---------------------------------------------------------------
use hahascale_runtime::doors::pair;
/// The plain side of a new encrypted connection.
fn wrap(tls: Connection, outer: TcpStream) -> io::Result<TcpStream> {
    let (inner, plain) = pair()?;
    thread::Builder::new().spawn(move || {
        let _ = bridge(tls, &outer, &inner);
        let _ = outer.shutdown(Shutdown::Both);
        let _ = inner.shutdown(Shutdown::Both);
    })?;
    Ok(plain)
}
pub fn accept(link: TcpStream, config: Arc<ServerConfig>) -> Option<TcpStream> {
    wrap(ServerConnection::new(config).ok()?.into(), link).ok()
}
/// A server on this computer itself, whose certificate nobody could check.
pub fn dial_unchecked(link: TcpStream) -> Option<TcpStream> {
    let checks = Arc::new(provider());
    let config = ClientConfig::builder_with_provider(checks.clone()).with_safe_default_protocol_versions().ok()?
        .dangerous().with_custom_certificate_verifier(Arc::new(Anyone(checks))).with_no_client_auth();
    wrap(ClientConnection::new(Arc::new(config), "localhost".try_into().ok()?).ok()?.into(), link).ok()
}
#[derive(Debug)]
struct Anyone(Arc<CryptoProvider>);
impl ServerCertVerifier for Anyone {
    fn verify_server_cert(&self, _: &CertificateDer, _: &[CertificateDer], _: &ServerName, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer, signed: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, signed, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer, signed: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, signed, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// None if the socket has nothing at the moment.
fn now(result: io::Result<usize>) -> io::Result<Option<usize>> {
    match result {
        Ok(n) => Ok(Some(n)),
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => Ok(None),
        Err(e) => Err(e),
    }
}
/// Waits until one of two sockets can go on: whether to read, and whether to write.
mod poll {
    use super::{Duration, TcpStream};
    #[cfg(unix)]
    use libc::{poll, pollfd as Poll, POLLIN, POLLOUT};
    #[cfg(windows)]
    use windows_sys::Win32::Networking::WinSock::{WSAPoll as poll, POLLIN, POLLOUT, WSAPOLLFD as Poll};

    pub fn wait(sockets: [(&TcpStream, bool, bool); 2], time: Duration) -> [bool; 2] {
        // One that needs nothing would end the wait at once if its other side is closed.
        let used: Vec<usize> = (0..2).filter(|i| sockets[*i].1 || sockets[*i].2).collect();
        let mut all: Vec<Poll> = used.iter().map(|i| {
            let (socket, read, write) = sockets[*i];
            #[cfg(unix)]
            let fd = std::os::fd::AsRawFd::as_raw_fd(socket);
            #[cfg(windows)]
            let fd = std::os::windows::io::AsRawSocket::as_raw_socket(socket) as usize;
            Poll { fd, events: if read { POLLIN } else { 0 } | if write { POLLOUT } else { 0 }, revents: 0 }
        }).collect();
        if all.is_empty() {
            std::thread::sleep(time.min(Duration::from_millis(50)));
        } else {
            // SAFETY: structures of open sockets, and their number.
            unsafe { poll(all.as_mut_ptr(), all.len() as _, time.as_millis() as i32) };
        }
        let mut out = [false; 2];
        for (i, one) in used.into_iter().zip(all) {
            out[i] = one.revents != 0;
        }
        out
    }
}
fn bridge(mut tls: Connection, outer: &TcpStream, inner: &TcpStream) -> io::Result<()> {
    outer.set_nonblocking(true)?;
    inner.set_nonblocking(true)?;
    let (mut data, mut plain) = ([0; 16384], Vec::new());
    let (mut outer_ended, mut told) = (false, false);
    let begun = Instant::now();
    // Set once our side has nothing more to send.
    let mut last: Option<Instant> = None;
    loop {
        while !plain.is_empty() {
            let Some(n) = now((&*inner).write(&plain))? else { break };
            plain.drain(..n);
        }
        if outer_ended && plain.is_empty() && !told {
            told = true;
            let _ = inner.shutdown(Shutdown::Write);
        }
        while tls.wants_write() {
            if now(tls.write_tls(&mut &*outer))?.is_none() {
                break;
            }
        }
        if last.is_some() && !tls.wants_write() {
            let _ = outer.shutdown(Shutdown::Write);
            if outer_ended {
                return Ok(());
            }
        }
        let wait = match last {
            _ if tls.is_handshaking() => Duration::from_secs(15).saturating_sub(begun.elapsed()),
            Some(at) => Duration::from_secs(5).saturating_sub(at.elapsed()),
            None => Duration::from_secs(3600),
        };
        let ready = poll::wait([
            (outer, plain.is_empty() && !outer_ended, tls.wants_write()),
            (inner, last.is_none() && !tls.wants_write() && !tls.is_handshaking(), !plain.is_empty()),
        ], wait);
        if ready == [false; 2] && (last.is_some() || tls.is_handshaking()) {
            return Ok(());
        }
        if ready[0] && plain.is_empty() && !outer_ended {
            if let Some(n) = now(tls.read_tls(&mut &*outer))? {
                outer_ended = n == 0;
                if let Err(e) = tls.process_new_packets() {
                    let _ = tls.write_tls(&mut &*outer); // The alert.
                    return Err(io::Error::new(ErrorKind::InvalidData, e));
                }
                loop {
                    match tls.reader().read(&mut data) {
                        Ok(0) => {
                            outer_ended = true;
                            break;
                        }
                        Ok(n) => plain.extend_from_slice(&data[..n]),
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(_) => {
                            outer_ended = true;
                            break;
                        }
                    }
                }
            }
        }
        if ready[1] && last.is_none() && !tls.wants_write() {
            match now((&*inner).read(&mut data))? {
                Some(0) => {
                    tls.send_close_notify();
                    last = Some(Instant::now());
                }
                Some(n) => tls.writer().write_all(&data[..n])?,
                None => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    #[test]
    fn certificates_and_connections() {
        let names: Vec<String> = ["nas.haha.internal", "10.203.0.5", "fd73:6861:6861::5"].map(Into::into).into();
        let (first, saved) = Identity::load(None, &names, None).unwrap();
        let (same, again) = Identity::load(saved.as_deref(), &names, None).unwrap();
        assert!(same.fingerprint == first.fingerprint && again.is_none());
        assert!(first.fits(&names, None) && !first.fits(&names[..1], None) && !first.fits(&names, Some("a.example")));
        assert_ne!(Identity::load(saved.as_deref(), &names[..1], None).unwrap().0.fingerprint, first.fingerprint);
        // The check of rustls itself reads what we wrote.
        let saved: Value = serde_json::from_str(&saved.unwrap()).unwrap();
        let chain = unhex(saved["cert"].as_str().unwrap()).unwrap();
        rustls::server::ParsedCertificate::try_from(&CertificateDer::from(chain)).unwrap();

        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = server.local_addr().unwrap();
        let config = first.config.clone();
        let size = 3_000_000;
        let serving = thread::spawn(move || {
            let mut link = accept(server.accept().unwrap().0, config).unwrap();
            let mut all = Vec::new();
            link.read_to_end(&mut all).unwrap();
            link.write_all(&all).unwrap();
        });
        let mut link = dial_unchecked(TcpStream::connect(at).unwrap()).unwrap();
        let sent: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        link.write_all(&sent).unwrap();
        link.shutdown(Shutdown::Write).unwrap();
        let mut back = Vec::new();
        link.read_to_end(&mut back).unwrap();
        assert!(back == sent, "{} bytes", back.len());
        serving.join().unwrap();
    }
}
