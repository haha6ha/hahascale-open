//! A client TLS stream over a TCP socket, using the security provider built
//! into Windows. It checks the certificate chain and host name itself.
use crate::sys::{bad, wide};
use std::{
    io::{self, Read, Write},
    net::TcpStream,
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{SEC_E_INCOMPLETE_MESSAGE, SEC_E_OK, SEC_I_CONTINUE_NEEDED},
    Security::{
        Authentication::Identity::*,
        Credentials::SecHandle,
    },
};

const FLAGS: u32 = ISC_REQ_SEQUENCE_DETECT
    | ISC_REQ_REPLAY_DETECT
    | ISC_REQ_CONFIDENTIALITY
    | ISC_REQ_ALLOCATE_MEMORY
    | ISC_REQ_STREAM;
/// Stop encrypting while the peer does not read.
const QUEUE: usize = 1024 * 1024;

struct Credentials(SecHandle);
impl Drop for Credentials {
    fn drop(&mut self) {
        // SAFETY: acquired once.
        unsafe { FreeCredentialsHandle(&self.0) };
    }
}
struct Context(SecHandle);
impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: created by the handshake.
        unsafe { DeleteSecurityContext(&self.0) };
    }
}

pub struct Tls {
    socket: TcpStream,
    context: Context,
    _credentials: Credentials,
    sizes: SecPkgContext_StreamSizes,
    sealed: Vec<u8>,
    out: Vec<u8>,
    sent: usize,
}
// SAFETY: the handles are not tied to a thread and the stream has one owner.
unsafe impl Send for Tls {}

fn buffer(kind: u32, data: &mut [u8]) -> SecBuffer {
    SecBuffer { cbBuffer: data.len() as u32, BufferType: kind, pvBuffer: data.as_mut_ptr().cast() }
}
fn empty() -> SecBuffer {
    SecBuffer { cbBuffer: 0, BufferType: SECBUFFER_EMPTY, pvBuffer: null_mut() }
}
fn describe(buffers: &mut [SecBuffer]) -> SecBufferDesc {
    SecBufferDesc { ulVersion: SECBUFFER_VERSION, cBuffers: buffers.len() as u32, pBuffers: buffers.as_mut_ptr() }
}

impl Tls {
    /// Blocks for at most `timeout`. The stream is non-blocking afterwards.
    pub fn connect(socket: TcpStream, host: &str, timeout: Duration) -> io::Result<Tls> {
        let end = Instant::now() + timeout;
        let package = wide("Microsoft Unified Security Protocol Provider");
        let name = wide(host);
        let policy = SCHANNEL_CRED {
            dwVersion: SCHANNEL_CRED_VERSION,
            grbitEnabledProtocols: SP_PROT_TLS1_2_CLIENT,
            dwFlags: SCH_USE_STRONG_CRYPTO | SCH_CRED_AUTO_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS,
            ..Default::default()
        };
        let mut handle = SecHandle::default();
        // SAFETY: the structures outlive the call and the handle is owned.
        let status = unsafe {
            AcquireCredentialsHandleW(
                null(), package.as_ptr(), SECPKG_CRED_OUTBOUND, null(), (&raw const policy).cast(),
                None, null(), &mut handle, null_mut(),
            )
        };
        if status != SEC_E_OK {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let credentials = Credentials(handle);
        let mut context: Option<Context> = None;
        let mut sealed: Vec<u8> = Vec::new();
        loop {
            let mut input = [buffer(SECBUFFER_TOKEN, &mut sealed), empty()];
            let mut output = [SecBuffer { BufferType: SECBUFFER_TOKEN, ..empty() }];
            let (input_desc, mut output_desc) = (describe(&mut input), describe(&mut output));
            let mut created = SecHandle::default();
            let mut attributes = 0;
            // SAFETY: descriptors point at live buffers. Schannel allocates the
            // output token, which is copied and released right below.
            let (status, token) = unsafe {
                let current = context.as_ref().map(|c| &raw const c.0);
                let status = InitializeSecurityContextW(
                    &credentials.0, current.unwrap_or(null()), name.as_ptr(), FLAGS, 0, 0,
                    if current.is_some() { &input_desc } else { null() }, 0,
                    if current.is_some() { null_mut() } else { &mut created },
                    &mut output_desc, &mut attributes, null_mut(),
                );
                let part = output[0];
                let token = if part.pvBuffer.is_null() {
                    Vec::new()
                } else {
                    let v = std::slice::from_raw_parts(part.pvBuffer.cast::<u8>(), part.cbBuffer as usize).to_vec();
                    FreeContextBuffer(part.pvBuffer);
                    v
                };
                (status, token)
            };
            if context.is_none() && (status == SEC_I_CONTINUE_NEEDED || status == SEC_E_OK) {
                context = Some(Context(created));
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            socket.set_read_timeout(Some(left))?;
            socket.set_write_timeout(Some(left))?;
            match status {
                SEC_E_OK | SEC_I_CONTINUE_NEEDED => {
                    (&socket).write_all(&token)?;
                    let extra = if input[1].BufferType == SECBUFFER_EXTRA { input[1].cbBuffer as usize } else { 0 };
                    sealed.drain(..sealed.len().saturating_sub(extra));
                    if status == SEC_E_OK {
                        break;
                    }
                    if extra > 0 {
                        continue;
                    }
                }
                SEC_E_INCOMPLETE_MESSAGE => (),
                // Includes an untrusted chain, a wrong name and an expired certificate.
                _ => return Err(io::ErrorKind::PermissionDenied.into()),
            }
            let mut part = [0; 16 * 1024];
            let n = (&socket).read(&mut part)?;
            if n == 0 || sealed.len() + n > 128 * 1024 {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            sealed.extend_from_slice(&part[..n]);
        }
        let context = context.ok_or_else(bad)?;
        let mut sizes = SecPkgContext_StreamSizes::default();
        // SAFETY: the attribute writes exactly this structure.
        if unsafe { QueryContextAttributesW(&context.0, SECPKG_ATTR_STREAM_SIZES, (&raw mut sizes).cast()) } != SEC_E_OK {
            return Err(bad());
        }
        socket.set_nonblocking(true)?;
        Ok(Tls { socket, context, _credentials: credentials, sizes, sealed, out: Vec::new(), sent: 0 })
    }
    pub fn socket(&self) -> &TcpStream {
        &self.socket
    }

    /// Everything that has arrived, up to roughly `limit` bytes.
    pub fn read(&mut self, limit: usize) -> io::Result<Vec<u8>> {
        let mut plain = Vec::new();
        let mut part = [0; 32 * 1024];
        while plain.len() < limit {
            match self.socket.read(&mut part) {
                Ok(0) => {
                    self.open(&mut plain)?;
                    return if plain.is_empty() { Err(io::ErrorKind::ConnectionAborted.into()) } else { Ok(plain) };
                }
                Ok(n) => self.sealed.extend_from_slice(&part[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.open(&mut plain)?;
                    break;
                }
                Err(e) => return Err(e),
            }
            self.open(&mut plain)?;
        }
        Ok(plain)
    }
    fn open(&mut self, plain: &mut Vec<u8>) -> io::Result<()> {
        let mut at = 0;
        while at < self.sealed.len() {
            let mut buffers = [buffer(SECBUFFER_DATA, &mut self.sealed[at..]), empty(), empty(), empty()];
            let desc = describe(&mut buffers);
            // SAFETY: decrypts in place inside `sealed`.
            let status = unsafe { DecryptMessage(&self.context.0, &desc, 0, null_mut()) };
            match status {
                SEC_E_OK => (),
                SEC_E_INCOMPLETE_MESSAGE => break,
                // Close notifications and renegotiation both end the tunnel.
                _ => return Err(io::ErrorKind::ConnectionAborted.into()),
            }
            let mut left = 0;
            for b in &buffers {
                if b.BufferType == SECBUFFER_DATA {
                    // SAFETY: Schannel returns a range inside `sealed`.
                    plain.extend_from_slice(unsafe {
                        std::slice::from_raw_parts(b.pvBuffer.cast::<u8>(), b.cbBuffer as usize)
                    });
                } else if b.BufferType == SECBUFFER_EXTRA {
                    left = b.cbBuffer as usize;
                }
            }
            at = self.sealed.len() - left;
        }
        self.sealed.drain(..at);
        Ok(())
    }

    /// Bytes that the socket has not taken yet.
    pub fn pending(&self) -> usize {
        self.out.len() - self.sent
    }
    pub fn write(&mut self, data: &[u8]) -> io::Result<()> {
        if self.pending() > QUEUE {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        let (head, tail) = (self.sizes.cbHeader as usize, self.sizes.cbTrailer as usize);
        for part in data.chunks((self.sizes.cbMaximumMessage as usize).max(1)) {
            let from = self.out.len();
            self.out.resize(from + head + part.len() + tail, 0);
            let (h, rest) = self.out[from..].split_at_mut(head);
            let (d, t) = rest.split_at_mut(part.len());
            d.copy_from_slice(part);
            let mut buffers = [
                buffer(SECBUFFER_STREAM_HEADER, h),
                buffer(SECBUFFER_DATA, d),
                buffer(SECBUFFER_STREAM_TRAILER, t),
                empty(),
            ];
            let desc = describe(&mut buffers);
            // SAFETY: the three buffers lie inside `out` and have the sizes
            // that Schannel asked for.
            if unsafe { EncryptMessage(&self.context.0, 0, &desc, 0) } != SEC_E_OK {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            let used = buffers[..3].iter().map(|b| b.cbBuffer as usize).sum::<usize>();
            self.out.truncate(from + used);
        }
        self.flush()
    }
    pub fn flush(&mut self) -> io::Result<()> {
        while self.sent < self.out.len() {
            match self.socket.write(&self.out[self.sent..]) {
                Ok(0) => return Err(io::ErrorKind::ConnectionAborted.into()),
                Ok(n) => self.sent += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    // Do not move the queue for every small write.
                    if self.sent > 256 * 1024 {
                        self.out.drain(..self.sent);
                        self.sent = 0;
                    }
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
        }
        self.out.clear();
        self.sent = 0;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Reaches the public site without an account: `cargo test -- --ignored`.
    fn dial() -> TcpStream {
        TcpStream::connect("haha2.cc.cd:443").unwrap()
    }
    #[test]
    #[ignore]
    fn public_site_answers_and_a_wrong_name_is_refused() {
        let mut t = Tls::connect(dial(), "haha2.cc.cd", Duration::from_secs(10)).unwrap();
        t.write(b"GET /releases.json HTTP/1.1\r\nHost: haha2.cc.cd\r\nConnection: close\r\n\r\n").unwrap();
        let mut all = Vec::new();
        let end = Instant::now() + Duration::from_secs(10);
        while Instant::now() < end {
            t.flush().unwrap();
            match t.read(65536) {
                Ok(v) => all.extend(v),
                Err(_) => break,
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let text = String::from_utf8_lossy(&all);
        assert!(text.starts_with("HTTP/1.1 200") && text.contains("\"schema\""));
        assert_eq!(
            Tls::connect(dial(), "example.com", Duration::from_secs(10)).err().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
