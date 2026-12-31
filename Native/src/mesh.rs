//! An unprivileged packet engine. TUN setup, site TLS and login stay in the parent.
//! Pipe frames are (kind, u16 big-endian length, payload). Never print packets.
use hahascale_core::{direct::Direct, mesh_peer, DIAGNOSTIC, MTU};
use std::{
    io::{self, Read, Write},
    net::Ipv4Addr,
    sync::mpsc,
    time::{Duration, Instant},
};

fn emit(stream: &mut impl Write, kind: u8, p: &[u8]) -> io::Result<()> {
    stream.write_all(&[kind, (p.len() >> 8) as u8, p.len() as u8])?;
    stream.write_all(p)?;
    stream.flush()
}
fn run() -> io::Result<()> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() == 2 && args[1] == "--version" {
        println!("hahascale-mesh {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if args.len() != 5 || !matches!(args[4].as_str(), "own" | "shared") {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let slot = args[1]
        .parse::<u16>()
        .ok()
        .filter(|s| (1..DIAGNOSTIC).contains(s))
        .ok_or(io::ErrorKind::InvalidInput)?;
    let server = args[2]
        .parse::<Ipv4Addr>()
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    let local = args[3]
        .parse::<Ipv4Addr>()
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut engine = Direct::new(slot, server, local, args[4] == "shared").ok();
    let (send, recv) = mpsc::sync_channel(64);
    std::thread::spawn(move || {
        let mut input = io::stdin().lock();
        let mut h = [0u8; 3];
        while input.read_exact(&mut h).is_ok() {
            let n = usize::from(u16::from_be_bytes([h[1], h[2]]));
            if !(1..=MTU).contains(&n) || !matches!(h[0], 1 | 2) {
                break;
            }
            let mut p = vec![0u8; n];
            if input.read_exact(&mut p).is_err() || send.send((h[0], p)).is_err() {
                break;
            }
        }
    });
    let mut out = io::stdout().lock();
    let start = Instant::now();
    let mut active = Vec::new();
    let mut next = 0;
    loop {
        let item = recv.recv_timeout(Duration::from_millis(5));
        let now = start.elapsed().as_millis() as u64;
        match item {
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Ok((2, frame)) if frame.starts_with(b"HDP1") => {
                if let Some(e) = &mut engine {
                    e.control(&frame, now)
                }
            }
            Ok((kind, packet)) if mesh_peer(&packet, slot, kind == 1).is_some() => {
                if kind == 1 {
                    if !engine.as_mut().is_some_and(|d| d.send(&packet, now)) {
                        emit(&mut out, 1, &packet)?;
                    }
                } else {
                    if let Some(e) = &mut engine {
                        e.relay_in(&packet, now);
                    }
                    emit(&mut out, 2, &packet)?;
                }
            }
            _ => {}
        }
        if let Some(e) = &mut engine {
            if now >= next {
                for msg in e.tick(now) {
                    emit(&mut out, 1, &msg)?
                }
                let paths = e.active(now);
                if paths != active {
                    let bytes: Vec<_> = paths.iter().flat_map(|s| s.to_be_bytes()).collect();
                    emit(&mut out, 3, &bytes)?;
                    active = paths;
                }
                next = now + 100;
            }
            for (control, p) in e.poll(now) {
                emit(&mut out, if control { 1 } else { 2 }, &p)?;
            }
        }
    }
    Ok(())
}
fn main() {
    if run().is_err() {
        eprintln!("hahascale-mesh: expected control via the VPN launcher");
        std::process::exit(1);
    }
}
