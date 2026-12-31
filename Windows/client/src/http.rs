//! HTTPS requests to the fixed controller through WinHTTP. Windows checks the
//! certificate. Redirects, proxies, cookies and stored credentials are off.
use crate::sys::{last, narrow, wide};
use std::{ffi::c_void, io, ptr::{null, null_mut}};
use windows_sys::Win32::Networking::WinHttp::*;

pub struct Reply {
    pub status: u32,
    pub body: Vec<u8>,
    pub cookies: Vec<String>,
    pub location: String,
}
struct Net(*mut c_void);
impl Net {
    fn new(raw: *mut c_void) -> io::Result<Net> {
        if raw.is_null() { Err(last()) } else { Ok(Net(raw)) }
    }
}
impl Drop for Net {
    fn drop(&mut self) {
        // SAFETY: owned WinHTTP handle.
        unsafe { WinHttpCloseHandle(self.0) };
    }
}
fn check(ok: i32) -> io::Result<()> {
    if ok == 0 { Err(last()) } else { Ok(()) }
}

pub struct Target<'a> {
    pub host: &'a str,
    pub port: u16,
    pub secure: bool,
}

pub struct Client {
    session: Net,
}
// SAFETY: WinHTTP session handles may be used from any thread.
unsafe impl Send for Client {}
unsafe impl Sync for Client {}

impl Client {
    pub fn new() -> io::Result<Client> {
        let agent = wide("hahascale");
        // SAFETY: valid strings; the handle is owned by Net.
        unsafe {
            let session = Net::new(WinHttpOpen(agent.as_ptr(), WINHTTP_ACCESS_TYPE_NO_PROXY, null(), null(), 0))?;
            // Older protocols stay off. Windows ignores the bit it does not know.
            let modern = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
            let set = |v: u32| {
                WinHttpSetOption(session.0, WINHTTP_OPTION_SECURE_PROTOCOLS, (&raw const v).cast(), 4)
            };
            if set(modern) == 0 {
                check(set(WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2))?;
            }
            Ok(Client { session })
        }
    }

    /// `headers` lines must already be free of control characters.
    #[allow(clippy::too_many_arguments)]
    pub fn send(
        &self, to: &Target, method: &str, path: &str, headers: &[(&str, &str)],
        body: Option<&[u8]>, timeout: u32, limit: usize,
    ) -> io::Result<Reply> {
        self.watch(to, method, path, headers, body, timeout, limit, &|_| ())
    }
    /// `progress` hears how many bytes have arrived.
    #[allow(clippy::too_many_arguments)]
    pub fn watch(
        &self, to: &Target, method: &str, path: &str, headers: &[(&str, &str)],
        body: Option<&[u8]>, timeout: u32, limit: usize, progress: &dyn Fn(usize),
    ) -> io::Result<Reply> {
        let mut lines = String::new();
        for (name, value) in headers {
            if value.chars().any(|c| c.is_control()) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            lines.push_str(&format!("{name}: {value}\r\n"));
        }
        let (host, method, path, lines) = (wide(to.host), wide(method), wide(path), wide(lines));
        let end = std::time::Instant::now() + std::time::Duration::from_millis(timeout.into());
        // SAFETY: every pointer refers to a live buffer of the given length.
        unsafe {
            let link = Net::new(WinHttpConnect(self.session.0, host.as_ptr(), to.port, 0))?;
            let flags = if to.secure { WINHTTP_FLAG_SECURE } else { 0 };
            let call = Net::new(WinHttpOpenRequest(
                link.0, method.as_ptr(), path.as_ptr(), null(), null(), null(), flags,
            ))?;
            // A long download still notices a dead connection.
            let t = timeout.min(60_000) as i32;
            check(WinHttpSetTimeouts(call.0, t, t, t, t))?;
            let off = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
            check(WinHttpSetOption(call.0, WINHTTP_OPTION_DISABLE_FEATURE, (&raw const off).cast(), 4))?;
            let data = body.unwrap_or(&[]);
            let size = u32::try_from(data.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
            check(WinHttpSendRequest(
                call.0, lines.as_ptr(), lines.len() as u32 - 1,
                if size == 0 { null() } else { data.as_ptr().cast() }, size, size, 0,
            ))?;
            check(WinHttpReceiveResponse(call.0, null_mut()))?;
            let (mut status, mut four) = (0u32, 4u32);
            check(WinHttpQueryHeaders(
                call.0, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, null(),
                (&raw mut status).cast(), &mut four, null_mut(),
            ))?;
            let mut cookies = Vec::new();
            let mut index = 0;
            while cookies.len() < 16 {
                let mut text = [0u16; 2048];
                let mut size = 4096;
                if WinHttpQueryHeaders(
                    call.0, WINHTTP_QUERY_SET_COOKIE, null(), text.as_mut_ptr().cast(), &mut size, &mut index,
                ) == 0 {
                    break;
                }
                cookies.push(narrow(&text));
            }
            let mut location = [0u16; 4096];
            let mut size = 8192;
            WinHttpQueryHeaders(
                call.0, WINHTTP_QUERY_LOCATION, null(), location.as_mut_ptr().cast(), &mut size, null_mut(),
            );
            let mut out = Vec::new();
            let mut part = vec![0u8; 16 * 1024];
            loop {
                if std::time::Instant::now() > end {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                let mut read = 0;
                check(WinHttpReadData(call.0, part.as_mut_ptr().cast(), part.len() as u32, &mut read))?;
                if read == 0 {
                    break;
                }
                if out.len() + read as usize > limit {
                    return Err(crate::sys::bad());
                }
                out.extend_from_slice(&part[..read as usize]);
                progress(out.len());
            }
            Ok(Reply { status, body: out, cookies, location: narrow(&location) })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::{Read, Write}, net::TcpListener};
    fn serve(answer: &'static [u8]) -> (u16, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = std::thread::spawn(move || {
            let mut s = listener.accept().unwrap().0;
            let mut got = Vec::new();
            let mut b = [0; 1024];
            while !got.ends_with(b"{}") {
                match s.read(&mut b) {
                    Ok(n) if n > 0 => got.extend_from_slice(&b[..n]),
                    _ => break,
                }
            }
            s.write_all(answer).unwrap();
            String::from_utf8(got).unwrap()
        });
        (port, task)
    }
    #[test]
    fn redirects_are_returned_and_cookies_are_listed() {
        let (port, task) = serve(
            b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        );
        let c = Client::new().unwrap();
        let to = Target { host: "127.0.0.1", port, secure: false };
        let r = c.send(&to, "POST", "/api/x", &[("X-A", "b")], Some(b"{}"), 5000, 100).unwrap();
        assert_eq!((r.status, &r.body[..]), (302, &b"ok"[..]));
        assert_eq!((r.cookies, r.location.as_str()), (vec!["a=1".to_owned(), "b=2".into()], "http://127.0.0.1:1/"));
        let got = task.join().unwrap();
        assert!(got.starts_with("POST /api/x HTTP/1.1\r\n") && got.contains("X-A: b\r\n"));
        assert!(c.send(&to, "GET", "/", &[("X-A", "b\r\nC: d")], None, 500, 9).is_err());
    }
    #[test]
    fn large_answers_are_refused() {
        let (port, task) = serve(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello");
        let to = Target { host: "127.0.0.1", port, secure: false };
        assert!(Client::new().unwrap().send(&to, "POST", "/", &[], Some(b"{}"), 5000, 4).is_err());
        task.join().unwrap();
    }
}
