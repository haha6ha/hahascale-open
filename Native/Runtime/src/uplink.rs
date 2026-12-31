//! Keep only HDP1 UDP on the physical interface carrying the authenticated
//! control connection. Never add a destination exception to the system routes.
use std::{
    net::{IpAddr, Ipv4Addr, UdpSocket},
    os::windows::io::AsRawSocket,
};
use windows_sys::Win32::{
    NetworkManagement::{
        IpHelper::{GetIfEntry2, MIB_IF_ROW2},
        Ndis::IfOperStatusUp,
    },
    Networking::WinSock::{
        getsockopt, setsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF, SOCKET,
    },
};

fn physical(row: &MIB_IF_ROW2) -> bool {
    // MIB_IF_ROW2.InterfaceAndOperStatusFlags, in declaration order.
    const HARDWARE: u8 = 1;
    const FILTER: u8 = 2;
    row.OperStatus == IfOperStatusUp
        && row.InterfaceAndOperStatusFlags._bitfield & (HARDWARE | FILTER) == HARDWARE
}

fn set_interface(udp: &UdpSocket, index: u32) -> bool {
    if !(1..=0x00ff_ffff).contains(&index) {
        return false;
    }
    let fd = udp.as_raw_socket() as SOCKET;
    // IPv4 input uses network order. IPv6 and readback use host order.
    let (level, option, input) = match udp.local_addr() {
        Ok(addr) if addr.is_ipv6() => (IPPROTO_IPV6, IPV6_UNICAST_IF, index.to_ne_bytes()),
        Ok(_) => (IPPROTO_IP, IP_UNICAST_IF, index.to_be_bytes()),
        Err(_) => return false,
    };
    let mut value = [0u8; 4];
    let mut size = value.len() as i32;
    // SAFETY: fd is borrowed from a live UDP socket. Both buffers are
    // DWORD-sized and the calls do not retain the pointers.
    unsafe {
        setsockopt(fd, level, option, input.as_ptr(), size) == 0
            && getsockopt(fd, level, option, value.as_mut_ptr(), &mut size) == 0
            && size == 4
            && u32::from_ne_bytes(value) == index
    }
}

pub(super) fn pin(udp: &UdpSocket, local: Ipv4Addr) -> bool {
    let Ok(bound) = udp.local_addr() else {
        return false;
    };
    // On an IPv6-only control connection, HDP1 binds a concrete source
    // IPv6 address on the same physical adapter. Never accept a wildcard.
    let interface_address = if local.is_unspecified() {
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
    let mut matching = nics
        .iter()
        .filter(|nic| nic.is_oper_up() && nic.ip() == interface_address);
    let Some(index) = matching.next().and_then(|nic| nic.index) else {
        return false;
    };
    if index == 0 || matching.any(|nic| nic.index != Some(index)) {
        return false;
    }
    if let std::net::SocketAddr::V6(addr) = bound {
        // IPv6 probes must still originate from the physical control NIC.
        if !nics
            .iter()
            .any(|n| n.index == Some(index) && n.is_oper_up() && n.ip() == IpAddr::V6(*addr.ip()))
        {
            return false;
        }
    }
    let mut row = MIB_IF_ROW2 {
        InterfaceIndex: index,
        ..Default::default()
    };
    // SAFETY: initialized writable row, queried by index (LUID is zero).
    let status = unsafe { GetIfEntry2(&mut row) };
    status == 0 && row.InterfaceIndex == index && physical(&row) && set_interface(udp, index)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_nonphysical_or_unavailable_interfaces() {
        let mut nic = MIB_IF_ROW2 {
            OperStatus: IfOperStatusUp,
            ..Default::default()
        };
        assert!(!physical(&nic));
        nic.InterfaceAndOperStatusFlags._bitfield = 3;
        assert!(!physical(&nic));
        nic.InterfaceAndOperStatusFlags._bitfield = 5;
        assert!(physical(&nic));
        nic.OperStatus = 2;
        assert!(!physical(&nic));
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        for local in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(169, 254, 1, 2),
            Ipv4Addr::new(10, 203, 0, 3),
        ] {
            assert!(!pin(&udp, local));
        }
        assert!(!set_interface(&udp, 0));
        assert!(!set_interface(&udp, 0x0100_0000));
    }
    #[test]
    fn winsock_round_trip_on_loopback_socket_only() {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let local = u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets());
        let mut index = 0;
        // SAFETY: query the local loopback index into writable storage.
        let status = unsafe {
            windows_sys::Win32::NetworkManagement::IpHelper::GetBestInterface(local, &mut index)
        };
        assert_eq!(status, 0);
        assert!(set_interface(&udp, index));
        let udp6 = UdpSocket::bind((std::net::Ipv6Addr::LOCALHOST, 0)).unwrap();
        assert!(!pin(&udp6, Ipv4Addr::UNSPECIFIED));
        assert!(set_interface(&udp6, index));
    }
}
