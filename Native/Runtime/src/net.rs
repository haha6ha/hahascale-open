//! TLS is terminated in this process. Redirects must never carry a cookie or tunnel ticket.
use super::{
    dial::{connect_controller, controller_addresses},
    now, Response,
};
use serde_json::Value;
use std::{
    io::{self, Read},
    net::{Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs},
    time::Duration,
};
use tungstenite::{
    client::IntoClientRequest, protocol::WebSocketConfig, stream::MaybeTlsStream, Error, Message,
    WebSocket,
};
const TIMEOUT: Duration = Duration::from_secs(15);
fn bad() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn offline() -> io::Error {
    io::ErrorKind::ConnectionAborted.into()
}

// Do not log errors returned by either HTTP client. They can include request
// details. Only temporary connectivity problems should enter a reconnect loop.
fn transport_io(err: &io::Error) -> io::Error {
    use io::ErrorKind::*;
    if err.get_ref().is_some_and(|e| e.is::<rustls::Error>()) {
        return bad();
    }
    match err.kind() {
        InvalidData | InvalidInput | PermissionDenied => err.kind().into(),
        TimedOut | WouldBlock => TimedOut.into(),
        _ => offline(),
    }
}
fn http_transport(err: &ureq::Transport) -> io::Error {
    use ureq::ErrorKind::*;
    match err.kind() {
        Dns | Io | ConnectionFailed | ProxyConnect => match std::error::Error::source(err) {
            Some(source) if source.is::<rustls::Error>() => bad(),
            Some(source) => source
                .downcast_ref::<io::Error>()
                .map_or_else(offline, transport_io),
            None => offline(),
        },
        _ => bad(),
    }
}
fn websocket_error(err: Error) -> io::Error {
    use tungstenite::error::ProtocolError;
    match err {
        Error::Io(e) => transport_io(&e),
        Error::Http(r) => match r.status().as_u16() {
            408 | 500 | 502..=504 => offline(),
            400..=499 => io::ErrorKind::PermissionDenied.into(),
            _ => bad(),
        },
        Error::ConnectionClosed
        | Error::AlreadyClosed
        | Error::WriteBufferFull(_)
        | Error::Protocol(
            ProtocolError::ResetWithoutClosingHandshake | ProtocolError::HandshakeIncomplete,
        ) => offline(),
        _ => bad(),
    }
}
fn hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn origin_host(origin: &str) -> io::Result<String> {
    let host = origin
        .strip_prefix("https://")
        .ok_or_else(bad)?
        .strip_suffix('/')
        .unwrap_or(&origin[8..]);
    if host.is_empty()
        || host.len() > 300
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".:-[]".contains(&b))
    {
        return Err(bad());
    }
    Ok(host.to_owned())
}
fn cookie_ok(v: &str) -> bool {
    v.strip_prefix("__Host-p2plink=").is_some_and(|x| {
        x.len() == 43
            && x.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    })
}
pub fn request(
    origin: &str,
    os: &str,
    path: &str,
    body: Option<&Value>,
    cookie: &str,
    account: &str,
) -> io::Result<Response> {
    let host = origin_host(origin)?;
    if !matches!(os, "windows" | "linux" | "Windows" | "Linux")
        || path.is_empty()
        || path.starts_with('/')
        || path.contains("..")
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_-?=&".contains(&b))
        || (!cookie.is_empty() && !cookie_ok(cookie))
        || (!account.is_empty() && !hex(account, 24))
    {
        return Err(bad());
    }
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .resolver(|authority: &str| Ok(controller_addresses(authority.to_socket_addrs()?)))
        .timeout(TIMEOUT)
        .build();
    let mut call = agent
        .request(
            if body.is_some() { "POST" } else { "GET" },
            &format!("https://{host}/api/{path}"),
        )
        .set("X-P2P-Link", "1")
        .set("X-P2P-Version", env!("CARGO_PKG_VERSION"))
        .set("X-P2P-Client", &os.to_ascii_lowercase())
        .set("Accept", "application/json")
        .set(
            "User-Agent",
            concat!("hahascale/", env!("CARGO_PKG_VERSION")),
        );
    if !cookie.is_empty() {
        call = call.set("Cookie", cookie);
    }
    if !account.is_empty() {
        call = call.set("X-P2P-Account", account);
    }
    let r = match if let Some(json) = body {
        call.set("Content-Type", "application/json")
            .send_string(&json.to_string())
    } else {
        call.call()
    } {
        Ok(r) | Err(ureq::Error::Status(_, r)) => r,
        Err(ureq::Error::Transport(e)) => return Err(http_transport(&e)),
    };
    let status = r.status();
    if (300..400).contains(&status) {
        return Err(bad());
    }
    let cookie = r
        .all("Set-Cookie")
        .iter()
        .filter_map(|v| v.split(';').next())
        .find(|s| cookie_ok(s))
        .map(str::to_owned);
    let mut buf = vec![];
    r.into_reader()
        .take(2_097_153)
        .read_to_end(&mut buf)
        .map_err(|e| transport_io(&e))?;
    if buf.len() > 2_097_152 {
        return Err(bad());
    }
    let data = serde_json::from_slice(&buf).map_err(|_| bad())?;
    Ok(Response {
        status,
        data,
        cookie,
    })
}

pub(crate) struct Channel {
    wire: WebSocket<MaybeTlsStream<TcpStream>>,
    pub slot: u16,
    pub local: Ipv4Addr,
    pub local6: Option<std::net::Ipv6Addr>,
    pub remote: Option<Ipv4Addr>,
    next_ping: u64,
    pending: Option<[u8; 8]>,
    // Pause datagrams while tungstenite drains an accepted frame. Heartbeats
    // and lease renewals must still be able to enter the bounded write queue.
    backpressured: bool,
}

impl Channel {
    #[cfg(unix)]
    pub(crate) fn fd(&self) -> i32 {
        use std::os::fd::AsRawFd;
        match self.wire.get_ref() {
            MaybeTlsStream::Plain(s) => s.as_raw_fd(),
            MaybeTlsStream::Rustls(t) => t.get_ref().as_raw_fd(),
            _ => -1,
        }
    }
    pub fn open(
        origin: &str,
        fixture: Option<SocketAddr>,
        token: &str,
        id: &str,
        ip: &str,
    ) -> io::Result<Self> {
        if !hex(token, 64) || !hex(id, 24) {
            return Err(bad());
        }
        let [10, 203, a, b] = ip.parse::<Ipv4Addr>().map_err(|_| bad())?.octets() else {
            return Err(bad());
        };
        let slot = u16::from_be_bytes([a, b]);
        if !(1..65534).contains(&slot) {
            return Err(bad());
        }
        let host = origin_host(origin)?;
        let scheme = if fixture.is_some() { "ws" } else { "wss" };
        let mut req = format!("{scheme}://{host}/api/tunnel/socket")
            .into_client_request()
            .map_err(|_| bad())?;
        let name = req
            .uri()
            .host()
            .ok_or_else(bad)?
            .trim_matches(&['[', ']'][..]);
        let port = req.uri().port_u16().unwrap_or(443);
        let socket = if let Some(address) = fixture {
            if !cfg!(debug_assertions) || !address.ip().is_loopback() {
                return Err(bad());
            }
            TcpStream::connect_timeout(&address, TIMEOUT)?
        } else {
            connect_controller(&controller_addresses((name, port).to_socket_addrs()?))?
        };
        socket.set_nodelay(true)?;
        socket.set_read_timeout(Some(TIMEOUT))?;
        socket.set_write_timeout(Some(TIMEOUT))?;
        let (local, local6) = match socket.local_addr()? {
            SocketAddr::V4(v) => (*v.ip(), None),
            SocketAddr::V6(v) => (Ipv4Addr::UNSPECIFIED, Some(*v.ip())),
        };
        let remote = match socket.peer_addr()? {
            SocketAddr::V4(v) => Some(*v.ip()),
            _ => None,
        };
        let mut auth: tungstenite::http::HeaderValue =
            format!("Bearer {token}").parse().map_err(|_| bad())?;
        auth.set_sensitive(true);
        req.headers_mut().insert("Authorization", auth);
        let config = WebSocketConfig::default()
            .max_message_size(Some(2048))
            .max_frame_size(Some(2048))
            .read_buffer_size(16384)
            .write_buffer_size(0)
            .max_write_buffer_size(524288);
        let (mut wire, _) = tungstenite::client_tls_with_config(req, socket, Some(config), None)
            .map_err(|e| match e {
                tungstenite::HandshakeError::Failure(e) => websocket_error(e),
                tungstenite::HandshakeError::Interrupted(_) => io::ErrorKind::TimedOut.into(),
            })?;
        let Message::Binary(greeting) = wire.read().map_err(websocket_error)? else {
            return Err(bad());
        };
        if greeting.len() > 512 {
            return Err(bad());
        }
        let v: Value = serde_json::from_slice(&greeting).map_err(|_| bad())?;
        if v["id"] != id
            || v["ip"] != ip
            || v["v"] != 1
            || v["mtu"] != 1280
            || v.get("error").is_some()
        {
            return Err(bad());
        }
        let raw = match wire.get_ref() {
            MaybeTlsStream::Plain(s) => s,
            MaybeTlsStream::Rustls(t) => t.get_ref(),
            _ => return Err(bad()),
        };
        raw.set_nonblocking(true)?;
        Ok(Self {
            wire,
            slot,
            local,
            local6,
            remote,
            next_ping: now() + 12000,
            pending: None,
            backpressured: false,
        })
    }
    fn write(&mut self, msg: Message) -> io::Result<()> {
        match self.wire.send(msg) {
            Ok(()) => self.backpressured = false,
            // WouldBlock leaves the frame in the write buffer. Do not resubmit it.
            Err(Error::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => self.backpressured = true,
            Err(e) => return Err(websocket_error(e)),
        }
        Ok(())
    }
    pub fn can_send_packet(&self) -> bool {
        !self.backpressured
    }
    // Like a full TUN ring, shed excess IP datagrams instead of tearing down
    // every peer on this connection. Never use this for protocol messages.
    pub fn send_packet(&mut self, data: Vec<u8>) -> io::Result<bool> {
        if !self.can_send_packet() {
            return Ok(false);
        }
        self.send(data)?;
        Ok(true)
    }
    pub fn send(&mut self, data: Vec<u8>) -> io::Result<()> {
        if !(1..=hahascale_core::secure::RELAY_FRAME_MAX).contains(&data.len()) {
            return Err(bad());
        }
        self.write(Message::Binary(data.into()))
    }
    pub fn read(&mut self, at: u64) -> io::Result<Vec<Vec<u8>>> {
        if at >= self.next_ping {
            if self.pending.is_some() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let p = at.to_be_bytes();
            self.write(Message::Ping(p.to_vec().into()))?;
            self.pending = Some(p);
            self.next_ping = at + 12000;
        }
        match self.wire.flush() {
            Ok(()) => self.backpressured = false,
            Err(Error::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => self.backpressured = true,
            Err(e) => return Err(websocket_error(e)),
        }
        let mut out = vec![];
        for _ in 0..64 {
            match self.wire.read() {
                Ok(Message::Binary(p))
                    if (1..=hahascale_core::secure::RELAY_FRAME_MAX).contains(&p.len()) =>
                {
                    out.push(p.to_vec())
                }
                Ok(Message::Ping(_)) => (), // tungstenite queues the protocol pong
                Ok(Message::Pong(p)) => {
                    if self.pending.is_some_and(|t| t[..] == p[..]) {
                        self.pending = None
                    }
                }
                Err(Error::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => break,
                Ok(Message::Close(Some(reason)))
                    if reason.code == tungstenite::protocol::frame::coding::CloseCode::Policy =>
                {
                    return Err(io::ErrorKind::PermissionDenied.into())
                }
                Ok(Message::Close(_)) => return Err(offline()),
                Err(e) => return Err(websocket_error(e)),
                Ok(_) => return Err(bad()),
            }
        }
        Ok(out)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn controller_filters_both_mesh_families_and_keeps_aaaa_in_the_first_pair() {
        let plan = controller_addresses(
            [
                "10.203.0.2:443",
                "[fd73:6861:6861::4]:443",
                "[::ffff:10.203.0.3]:443",
                "192.0.2.1:443",
                "192.0.2.1:443",
                "192.0.2.2:443",
                "192.0.2.3:443",
                "192.0.2.4:443",
                "192.0.2.5:443",
                "192.0.2.6:443",
                "[2001:db8::1]:443",
            ]
            .map(|v| v.parse().unwrap()),
        );
        assert_eq!(plan.len(), 6);
        assert_eq!(plan[0].to_string(), "192.0.2.1:443");
        assert_eq!(plan[1].to_string(), "[2001:db8::1]:443");
        assert_eq!(plan[2].to_string(), "192.0.2.2:443");
        assert!(connect_controller(&[]).is_err());
    }
    #[test]
    fn controller_dials_ipv6_when_ipv4_is_absent_or_unreachable() {
        use std::net::{Ipv6Addr, TcpListener};
        // The IPv4 socket is reserved but has no listener.
        let reserved =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        reserved
            .bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())
            .unwrap();
        let a = reserved.local_addr().unwrap().as_socket().unwrap();
        let listener = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        let aaaa = listener.local_addr().unwrap();
        for addrs in [vec![aaaa], vec![a, aaaa]] {
            let socket = connect_controller(&controller_addresses(addrs)).unwrap();
            assert_eq!(socket.peer_addr().unwrap(), aaaa);
            assert!(listener.accept().unwrap().1.is_ipv6());
        }
    }
    #[test]
    #[cfg(debug_assertions)]
    fn ipv6_only_relay_carries_maximum_exit_frame() {
        use hahascale_core::secure::RELAY_FRAME_MAX as EXIT_FRAME_MAX;
        use std::net::{Ipv6Addr, TcpListener};
        let listener = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let id = "a".repeat(24);
        let ip = "10.203.0.5";
        let greeting = serde_json::json!({"v":1, "id":id, "ip":ip, "mtu":1280});
        let relay = std::thread::spawn(move || {
            let (socket, addr) = listener.accept().unwrap();
            assert!(addr.is_ipv6());
            socket
                .set_read_timeout(Some(Duration::from_secs(4)))
                .unwrap();
            let mut ws = tungstenite::accept(socket).unwrap();
            ws.send(Message::binary(serde_json::to_vec(&greeting).unwrap()))
                .unwrap();
            let bytes = ws.read().unwrap().into_data();
            assert_eq!(bytes.len(), EXIT_FRAME_MAX);
            ws.send(Message::binary(bytes)).unwrap();
            ws
        });
        let mut client = Channel::open(
            "https://test.invalid",
            Some(address),
            &"c".repeat(64),
            &id,
            ip,
        )
        .unwrap();
        assert!(client.remote.is_none());
        assert_eq!(client.local6, Some(Ipv6Addr::LOCALHOST));
        let body = vec![1; EXIT_FRAME_MAX];
        assert!(client.send(vec![1; EXIT_FRAME_MAX + 1]).is_err());
        client.send(body.clone()).unwrap();
        let ws = relay.join().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(4);
        loop {
            let frames = client.read(now()).unwrap();
            if !frames.is_empty() {
                assert_eq!(frames, vec![body]);
                break;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(2));
        }
        drop(ws);
    }
    #[test]
    fn tls_and_policy_errors_are_terminal_for_https_and_websockets() {
        use io::ErrorKind::*;
        let cert = || {
            io::Error::new(
                InvalidData,
                rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
            )
        };
        let ureq::Error::Transport(e) = ureq::Error::from(cert()) else {
            unreachable!()
        };
        assert_eq!(http_transport(&e).kind(), InvalidData);
        assert_eq!(websocket_error(Error::Io(cert())).kind(), InvalidData);
        let status = |n: u16| {
            websocket_error(Error::Http(Box::new(
                tungstenite::http::Response::builder()
                    .status(n)
                    .body(None)
                    .unwrap(),
            )))
            .kind()
        };
        for denied in [400, 401, 403, 404, 429] {
            assert_eq!(status(denied), PermissionDenied);
        }
        assert_eq!(status(302), InvalidData);
        assert_eq!(status(503), ConnectionAborted);
        assert_eq!(
            websocket_error(Error::Protocol(
                tungstenite::error::ProtocolError::SecWebSocketAcceptKeyMismatch
            ))
            .kind(),
            InvalidData
        );
        assert_eq!(
            websocket_error(Error::Io(ConnectionReset.into())).kind(),
            ConnectionAborted
        );
        let ureq::Error::Transport(e) = ureq::Error::from(io::Error::from(TimedOut)) else {
            unreachable!()
        };
        assert_eq!(http_transport(&e).kind(), TimedOut);
    }
    #[test]
    fn rejects_other_authorities_and_invalid_sessions() {
        for s in [
            "http://site",
            "https://site@other",
            "https://a/b",
            "https://a?",
            "https://a\\other",
            "https://",
        ] {
            assert!(origin_host(s).is_err());
        }
        assert_eq!(
            origin_host("https://site.test:443/").unwrap(),
            "site.test:443"
        );
        assert!(request(
            "https://site.test",
            "linux",
            "me",
            None,
            "__Host-p2plink=bad",
            ""
        )
        .is_err());
        assert!(request("https://site.test", "linux", "../admin", None, "", "").is_err());
    }
}
