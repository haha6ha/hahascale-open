//! Shared ICMP framing for the desktop and headless provider.
use std::{io, net::Ipv4Addr};

pub fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
pub fn hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub fn slot(text: &str) -> io::Result<u16> {
    let ip = text.parse::<Ipv4Addr>().map_err(|_| invalid())?;
    let [a, b, c, d] = ip.octets();
    let n = u16::from_be_bytes([c, d]);
    if (a, b) != (10, 203) || !(1..65534).contains(&n) || ip.to_string() != text {
        return Err(invalid());
    }
    Ok(n)
}
pub fn address(s: u16) -> String {
    format!("10.203.{}.{}", s >> 8, s & 255)
}

pub fn checksum(data: &[u8]) -> u16 {
    let (words, tail) = data.as_chunks::<2>();
    let mut total: u32 = words.iter().map(|p| u16::from_be_bytes(*p) as u32).sum();
    if let [b] = tail {
        total += (*b as u32) << 8;
    }
    while total > 65535 {
        total = (total >> 16) + (total & 65535);
    }
    !(total as u16)
}
pub fn echo_peer(data: &[u8], local: u16) -> Option<u16> {
    let peer = hahascale_core::mesh_peer(data, local, false)?;
    if data[9] != 1 || checksum(&data[..20]) != 0 || checksum(&data[20..]) != 0 {
        return None;
    }
    Some(peer)
}
pub fn finish(p: &mut [u8]) {
    p[10..12].fill(0);
    p[22..24].fill(0);
    let ip = checksum(&p[..20]);
    let icmp = checksum(&p[20..]);
    p[10..12].copy_from_slice(&ip.to_be_bytes());
    p[22..24].copy_from_slice(&icmp.to_be_bytes());
}
pub fn reply(data: &[u8]) -> Vec<u8> {
    let mut p = data.to_vec();
    p[12..16].copy_from_slice(&data[16..20]);
    p[16..20].copy_from_slice(&data[12..16]);
    p[8] = 64;
    p[20] = 0;
    finish(&mut p);
    p
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accept_valid_addresses_only() {
        for slot_id in [1, 65533, 257] {
            assert_eq!(slot(&address(slot_id)).unwrap(), slot_id)
        }
        for text in [
            "10.203.0.0",
            "10.203.255.254",
            "10.203.255.255",
            "10.204.1.1",
            "10.203.01.0",
        ] {
            assert!(slot(text).is_err());
        }
    }
}
