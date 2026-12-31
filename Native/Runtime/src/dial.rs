//! Choosing and reaching the controller, shared by every TLS client.
use std::{
    io,
    net::{IpAddr, SocketAddr, TcpStream},
    time::Duration,
};
const TIMEOUT: Duration = Duration::from_secs(15);

// Never enter the mesh to reach its controller. Keep both DNS families in
// the first two positions, even if DNS returns many unusable A records.
pub fn controller_addresses(addrs: impl IntoIterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for addr in addrs {
        let group = match addr.ip().to_canonical() {
            IpAddr::V4(ip) if ip.octets().starts_with(&[10, 203]) => continue,
            IpAddr::V6(ip) if ip.octets().starts_with(&hahascale_core::MESH_V6_PREFIX) => continue,
            _ if addr.is_ipv4() => &mut v4,
            _ => &mut v6,
        };
        if group.len() < 6 && !group.contains(&addr) {
            group.push(addr);
        }
    }
    let mut plan = Vec::new();
    for i in 0..6 {
        plan.extend(v4.get(i).copied());
        plan.extend(v6.get(i).copied());
    }
    plan.truncate(6);
    plan
}

// Preserve the IPv4 head start for legacy HDP1. A slow IPv4 SYN must not
// block IPv6 for the entire ticket lifetime. Only TCP connects are raced.
// TLS, certificate checks and the one-use ticket run once on the winner.
pub fn connect_controller(addrs: &[SocketAddr]) -> io::Result<TcpStream> {
    use std::sync::mpsc;
    const ATTEMPT: Duration = Duration::from_secs(6);
    let start = std::time::Instant::now();
    let mut next = 0;
    if addrs.len() >= 2 && addrs[0].is_ipv4() != addrs[1].is_ipv4() {
        let (tx, rx) = mpsc::channel();
        for &addr in &addrs[..2] {
            let send = tx.clone();
            if std::thread::Builder::new()
                .spawn(move || {
                    let _ = send.send(TcpStream::connect_timeout(&addr, ATTEMPT));
                })
                .is_err()
            {
                break;
            }
            next += 1;
            if next == 1 {
                if let Ok(Ok(socket)) = rx.recv_timeout(Duration::from_millis(250)) {
                    return Ok(socket);
                }
            }
        }
        drop(tx);
        if let Some(socket) = rx.into_iter().find_map(Result::ok) {
            return Ok(socket);
        }
    }
    for addr in &addrs[next..] {
        let budget = TIMEOUT.saturating_sub(start.elapsed()).min(ATTEMPT);
        if budget.is_zero() {
            break;
        }
        if let Ok(socket) = TcpStream::connect_timeout(addr, budget) {
            return Ok(socket);
        }
    }
    Err(io::ErrorKind::ConnectionAborted.into())
}
