//! Real clients on a local WebSocket relay that sees only protected frames.
use hahascale_core::secure::public_key;
use hahascale_runtime::{Identity, Runtime};
use serde_json::json;
use socket2::{Domain, Socket, Type};
use std::{
    io::ErrorKind,
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};
use tungstenite::{Error, Message, WebSocket};

pub struct Endpoint {
    pub slot: u16,
    pub client: Runtime,
    pub relay: WebSocket<TcpStream>,
}

impl Endpoint {
    pub fn open(slot: u16) -> Self {
        // Set a small receive window *before* the handshake, including on Winsock.
        let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        socket.set_recv_buffer_size(32 * 1024).unwrap();
        socket
            .bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())
            .unwrap();
        socket.listen(1).unwrap();
        let listener = TcpListener::from(socket);
        let addr = listener.local_addr().unwrap();
        let ip = format!("10.203.0.{slot}");
        let id = format!("{slot:024x}");
        let greeting = json!({"v":1, "ip":ip, "id":id, "mtu":1280});
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream.set_nodelay(true).unwrap();
            let mut ws = tungstenite::accept(stream).unwrap();
            ws.send(Message::binary(serde_json::to_vec(&greeting).unwrap()))
                .unwrap();
            ws.get_ref().set_nonblocking(true).unwrap();
            ws
        });
        let identity = Identity::parse(&format!("{slot:02x}").repeat(32)).unwrap();
        let mut client =
            Runtime::loopback(addr, &format!("{slot:064x}"), &id, &ip, identity).unwrap();
        client.disable_direct();
        Self {
            slot,
            client,
            relay: server.join().unwrap(),
        }
    }

    /// What the controller tells this device about the other one.
    fn allow(&mut self, other: u16) {
        let mut p = b"HDP1\x1e".to_vec();
        for n in [other, self.slot, other] {
            p.extend(n.to_be_bytes());
        }
        p.extend([other as u8; 12]);
        p.extend(public_key(&[other as u8; 32]));
        p.extend([7, 0, 0]);
        self.relay.send(Message::binary(p)).unwrap();
    }

    fn read(&mut self) -> Option<tungstenite::Bytes> {
        match self.relay.read() {
            Ok(Message::Binary(data)) => Some(data),
            Err(Error::Io(err)) if err.kind() == ErrorKind::WouldBlock => None,
            _ => panic!("unexpected relay event"),
        }
    }

    fn forward(&mut self, other: &mut Self) {
        while let Some(frame) = self.read() {
            let mut frame = frame.to_vec();
            assert_eq!(&frame[..4], [0x10, 1, 0, other.slot as u8]);
            assert!(!frame.windows(3).any(|w| w == b"HX\x01"));
            frame[2..4].copy_from_slice(&self.slot.to_be_bytes());
            other.relay.send(Message::binary(frame)).unwrap();
        }
    }
}

pub fn introduce(a: &mut Endpoint, b: &mut Endpoint) {
    a.allow(b.slot);
    b.allow(a.slot);
}

/// Carry everything both ways. Returns the packets for the first device.
pub fn carry(a: &mut Endpoint, b: &mut Endpoint) -> Vec<Vec<u8>> {
    let got = a.client.poll().unwrap();
    assert!(b.client.poll().unwrap().is_empty());
    a.forward(b);
    b.forward(a);
    got
}

pub fn until(
    a: &mut Endpoint,
    b: &mut Endpoint,
    ready: impl Fn(&Endpoint, &Endpoint) -> bool,
) {
    let end = Instant::now() + Duration::from_secs(4);
    while !ready(a, b) {
        assert!(carry(a, b).is_empty());
        assert!(Instant::now() < end, "state transition timed out");
        thread::sleep(Duration::from_millis(2));
    }
}
