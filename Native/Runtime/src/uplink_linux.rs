//! Keep only HDP1 UDP on the interface carrying the authenticated control
//! connection. IP_UNICAST_IF needs no privilege, and an exit's policy routes
//! never match a socket pinned to another interface.
use std::{
    net::{IpAddr, Ipv4Addr, UdpSocket},
    os::fd::AsRawFd,
};

fn set_interface(udp: &UdpSocket, index: u32) -> bool {
    // linux/in.h and linux/in6.h. The value is in network order in both.
    let (level, option) = match udp.local_addr() {
        Ok(addr) if addr.is_ipv6() => (libc::IPPROTO_IPV6, 76),
        Ok(_) => (libc::IPPROTO_IP, 50),
        Err(_) => return false,
    };
    let value = index.to_be_bytes();
    // SAFETY: a borrowed live socket and a four byte value.
    unsafe { libc::setsockopt(udp.as_raw_fd(), level, option, value.as_ptr().cast(), 4) == 0 }
}

pub(super) fn pin(udp: &UdpSocket, local: Ipv4Addr) -> bool {
    let Ok(bound) = udp.local_addr() else {
        return false;
    };
    // On an IPv6-only control connection HDP1 binds a concrete source.
    let address = if local.is_unspecified() {
        match bound.ip() {
            IpAddr::V6(ip) if ip.segments()[0] >> 13 == 1 => IpAddr::V6(ip),
            _ => return false,
        }
    } else if local.is_loopback() || local.is_link_local() || local.octets().starts_with(&[10, 203])
    {
        return false;
    } else {
        IpAddr::V4(local)
    };
    let Ok(nics) = if_addrs::get_if_addrs() else {
        return false;
    };
    let Some(nic) = nics.iter().find(|n| n.ip() == address) else {
        return false;
    };
    let Some(index) = nic.index.filter(|v| *v != 0) else {
        return false;
    };
    if nic.name.starts_with("hlink") {
        return false;
    }
    if let std::net::SocketAddr::V6(v6) = bound {
        if !nics
            .iter()
            .any(|n| n.index == Some(index) && n.ip() == IpAddr::V6(*v6.ip()))
        {
            return false;
        }
    }
    set_interface(udp, index)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_mesh_and_wildcard_addresses() {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        for ip in ["0.0.0.0", "127.0.0.1", "169.254.1.2", "10.203.0.3"] {
            assert!(!pin(&udp, ip.parse().unwrap()));
        }
    }
}
