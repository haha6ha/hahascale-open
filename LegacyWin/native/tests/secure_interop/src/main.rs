//! The C tunnel of the XP client against the Rust core of the other clients.
//! Started by secure_interop.py. A second argument keeps talking for that many
//! seconds, which covers the key changes.
use hahascale_core::{secure::{public_key, safety_code}, transport::Transport};
use std::{
    io::{BufRead, BufReader, Write},
    net::Ipv4Addr,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    time::{Duration, Instant},
};

struct Peer {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}
impl Peer {
    fn ask(&mut self, head: String, data: &[u8]) -> Vec<(char, Vec<u8>)> {
        let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
        writeln!(self.input, "{head} {hex}").unwrap();
        self.input.flush().unwrap();
        let mut answers = vec![];
        loop {
            let mut line = String::new();
            assert!(self.output.read_line(&mut line).unwrap() > 0, "the C peer stopped");
            let line = line.trim();
            if line == "." {
                return answers;
            }
            let (kind, body) = line.split_at(1);
            let body = body.trim();
            let bytes = if kind == "C" {
                body.into()
            } else {
                (0..body.len()).step_by(2).map(|i| u8::from_str_radix(&body[i..i + 2], 16).unwrap()).collect()
            };
            answers.push((kind.chars().next().unwrap(), bytes));
        }
    }
}
struct Pair {
    c: Peer,
    rust: Transport,
    start: Instant,
    handshakes: [u32; 2], // started by C, started by Rust
}
/// C is device 1 for itself and 9 for Rust, which is device 2 and 7 for C.
const C_AT_RUST: u16 = 9;
const RUST_AT_C: u16 = 7;
impl Pair {
    fn now(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
    // The relay replaces the recipient with the sender.
    fn to_rust(&mut self, mut frame: Vec<u8>) -> Vec<Vec<u8>> {
        assert_eq!(&frame[..4], &[0x10, 1, 0, RUST_AT_C as u8]);
        self.handshakes[0] += u32::from(frame[4] == 1);
        frame[3] = C_AT_RUST as u8;
        let (mut replies, mut got) = (vec![], vec![]);
        got.extend(self.rust.unseal(frame, self.now(), &mut replies));
        for reply in replies {
            got.extend(self.to_c(reply));
        }
        got
    }
    fn to_c(&mut self, mut frame: Vec<u8>) -> Vec<Vec<u8>> {
        assert_eq!(&frame[..4], &[0x10, 1, 0, C_AT_RUST as u8]);
        self.handshakes[1] += u32::from(frame[4] == 1);
        frame[3] = RUST_AT_C as u8;
        let answers = self.c.ask("R".into(), &frame);
        self.collect(answers)
    }
    /// Packets that arrived at C, or at Rust while C answered.
    fn collect(&mut self, answers: Vec<(char, Vec<u8>)>) -> Vec<Vec<u8>> {
        let mut got = vec![];
        for (kind, bytes) in answers {
            match kind {
                'P' => got.push(bytes),
                'F' => got.extend(self.to_rust(bytes)),
                _ => panic!("unexpected answer"),
            }
        }
        got
    }
    fn from_c(&mut self, p: &[u8], mesh: bool) -> Vec<Vec<u8>> {
        let answers = self.c.ask(format!("{}{RUST_AT_C}", if mesh { 'O' } else { 'X' }), p);
        self.collect(answers)
    }
    fn from_rust(&mut self, p: &[u8]) -> Vec<Vec<u8>> {
        let now = self.now();
        self.rust.outgoing(p, now).map_or_else(Vec::new, |(_, frame)| self.to_c(frame))
    }
    fn exit_from_rust(&mut self, p: Vec<u8>) -> Vec<Vec<u8>> {
        let now = self.now();
        self.rust.relay_only(p, now).map_or_else(Vec::new, |frame| self.to_c(frame))
    }
    fn tick(&mut self) {
        let answers = self.c.ask("T".into(), &[]);
        assert!(self.collect(answers).is_empty());
        let now = self.now();
        for (_, frame) in self.rust.tick(now) {
            assert!(self.to_c(frame).is_empty());
        }
    }
}
fn grant(slot: u16, id: u8, key: [u8; 32], flags: u8, ports: &[(u8, u16)]) -> Vec<u8> {
    let mut p = b"HDP1\x1e".to_vec();
    p.extend(slot.to_be_bytes());
    p.extend([0; 4]);
    p.extend([id; 12]);
    p.extend(key);
    p.push(flags);
    p.extend((ports.len() as u16).to_be_bytes());
    for (proto, port) in ports {
        p.push(*proto);
        p.extend(port.to_be_bytes());
    }
    p
}
fn sum(p: &[u8], mut n: u32) -> u16 {
    for w in p.chunks(2) {
        n += u32::from(w[0]) << 8 | u32::from(*w.get(1).unwrap_or(&0));
    }
    while n > 0xffff {
        n = (n & 0xffff) + (n >> 16);
    }
    !(n as u16)
}
fn put(p: &mut [u8], at: usize, n: u16) {
    p[at..at + 2].copy_from_slice(&n.to_be_bytes());
}
fn packet(from: [u8; 4], to: [u8; 4], proto: u8, src: u16, dst: u16, flags: u8, len: usize) -> Vec<u8> {
    let mut p: Vec<u8> = (0..len).map(|i| i as u8).collect();
    p[..40.min(len)].fill(0);
    p[0] = 0x45;
    put(&mut p, 2, len as u16);
    p[8] = 64;
    p[9] = proto;
    p[12..16].copy_from_slice(&from);
    p[16..20].copy_from_slice(&to);
    let ip = sum(&p[..20], 0);
    put(&mut p, 10, ip);
    if proto == 1 {
        p[20] = flags;
        let c = sum(&p[20..], 0);
        put(&mut p, 22, c);
        return p;
    }
    put(&mut p, 20, src);
    put(&mut p, 22, dst);
    let at = if proto == 6 {
        p[32] = 0x50;
        p[33] = flags;
        36
    } else {
        put(&mut p, 24, len as u16 - 20);
        26
    };
    let c = sum(&p[12..], u32::from(proto) + len as u32 - 20);
    put(&mut p, at, c);
    p
}
fn mesh(slot: u16) -> [u8; 4] {
    let [a, b] = slot.to_be_bytes();
    [10, 203, a, b]
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut child = Command::new(args.next().expect("path of the C peer"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let c = Peer {
        input: child.stdin.take().unwrap(),
        output: BufReader::new(child.stdout.take().unwrap()),
        child,
    };
    let mut rust = Transport::new(2, None, Ipv4Addr::UNSPECIFIED, false, None).unwrap();
    rust.protect([2; 32], []);
    let mut t = Pair { c, rust, start: Instant::now(), handshakes: [0; 2] };
    let (c_key, rust_key) = (public_key(&[1; 32]), public_key(&[2; 32]));
    assert!(t.c.ask("G".into(), &grant(RUST_AT_C, 2, rust_key, 2, &[(6, 80), (17, 53)])).is_empty());
    t.rust.unseal(grant(C_AT_RUST, 1, c_key, 4, &[(6, 443)]), 0, &mut vec![]);
    let code = t.c.ask(format!("C{RUST_AT_C}"), &[]);
    assert_eq!(String::from_utf8(code[0].1.clone()).unwrap(), safety_code(&c_key, &rust_key));

    // From C: started here, renumbered, checksums intact, only the permitted port.
    let (one, two) = (mesh(1), mesh(2));
    let (c_there, rust_there) = (mesh(C_AT_RUST), mesh(RUST_AT_C));
    for len in [40, 41, 600, 1279, 1280] {
        assert_eq!(t.from_c(&packet(one, rust_there, 6, 5000, 443, 2, len), true), [packet(c_there, two, 6, 5000, 443, 2, len)]);
    }
    assert!(t.from_c(&packet(one, rust_there, 6, 5000, 444, 2, 40), true).is_empty());
    assert!(t.from_c(&packet(one, rust_there, 1, 0, 0, 8, 60), true).is_empty());
    // From Rust: a permitted port, a permitted ping, an answer, and what has no rule.
    for (proto, src, dst, flags) in [(6, 9000, 80, 2), (17, 9000, 53, 0), (1, 0, 0, 8), (6, 444, 5000, 18)] {
        assert_eq!(
            t.from_rust(&packet(two, c_there, proto, src, dst, flags, 900)),
            [packet(rust_there, one, proto, src, dst, flags, 900)]
        );
    }
    for (proto, src, dst) in [(6, 9000, 81), (17, 9000, 54), (6, 444, 5001)] {
        assert!(t.from_rust(&packet(two, c_there, proto, src, dst, 2, 60)).is_empty());
    }
    println!("mesh: ok");

    // Exit frames, both ways. Rust may offer an exit to C, C may use the exit of Rust.
    use hahascale_core::transport::{encode_exit, ExitKind::*};
    let web = [8, 8, 8, 8];
    let token = [7; 16];
    let up = |client| packet(mesh(client), web, 6, 5000, 443, 2, 1280);
    let down = |client| packet(web, mesh(client), 6, 443, 5000, 18, 1280);
    let find = encode_exit(1, RUST_AT_C, Hello, &token, &[]).unwrap();
    assert_eq!(t.from_c(&find, false), [encode_exit(C_AT_RUST, 2, Hello, &token, &[]).unwrap()]);
    let sent = encode_exit(1, RUST_AT_C, Up, &token, &up(1)).unwrap();
    assert_eq!(t.from_c(&sent, false), [encode_exit(C_AT_RUST, 2, Up, &token, &up(C_AT_RUST)).unwrap()]);
    let sent = encode_exit(2, C_AT_RUST, Down, &token, &down(C_AT_RUST)).unwrap();
    assert_eq!(t.exit_from_rust(sent), [encode_exit(RUST_AT_C, 1, Down, &token, &down(1)).unwrap()]);
    // C did not permit Rust to use it as an exit.
    assert!(t.exit_from_rust(encode_exit(2, C_AT_RUST, Hello, &token, &[]).unwrap()).is_empty());
    assert!(t.exit_from_rust(encode_exit(2, C_AT_RUST, Up, &token, &up(2)).unwrap()).is_empty());
    println!("exit: ok");
    assert_eq!(t.handshakes, [1, 0]);

    // A new tunnel started by Rust, after C forgot the old one.
    t.c.ask("G".into(), b"HDP1\x1f\0\x07");
    t.c.ask("G".into(), &grant(RUST_AT_C, 2, rust_key, 1, &[]));
    t.rust.unseal(b"HDP1\x1f\0\x09".to_vec(), 0, &mut vec![]);
    t.rust.unseal(grant(C_AT_RUST, 1, c_key, 1, &[]), 0, &mut vec![]);
    let there = packet(two, c_there, 17, 1, 2, 0, 1280);
    let here = packet(rust_there, one, 17, 1, 2, 0, 1280);
    assert_eq!(t.from_rust(&there), [here.clone()]);
    assert_eq!(t.handshakes, [1, 1]);
    println!("handshake from Rust: ok");

    let seconds: u64 = args.next().map_or(0, |v| v.parse().unwrap());
    let end = Instant::now() + Duration::from_secs(seconds);
    let (mut count, mut lost) = (0, 0);
    while Instant::now() < end {
        t.tick();
        count += 2;
        lost += usize::from(t.from_rust(&there) != [here.clone()]);
        let got = t.from_c(&packet(one, rust_there, 17, 1, 2, 0, 700), true);
        lost += usize::from(got != [packet(c_there, two, 17, 1, 2, 0, 700)]);
        std::thread::sleep(Duration::from_millis(250));
    }
    println!("{seconds} s: {count} packets, {lost} lost, handshakes {:?}", t.handshakes);
    assert_eq!(lost, 0);
    let Peer { mut child, input, .. } = t.c;
    drop(input);
    assert!(child.wait().unwrap().success());
}
