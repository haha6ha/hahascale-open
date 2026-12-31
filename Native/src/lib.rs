//! Portable packet validation for both private mesh prefixes. No OS side effects.
#![deny(unsafe_op_in_unsafe_fn)]
#[cfg(feature = "direct")]
pub mod direct;
#[cfg(feature = "direct")]
mod policy;
#[cfg(feature = "modern")]
pub mod secure;
#[cfg(feature = "pair")]
pub mod pair;
#[cfg(feature = "modern")]
pub mod transport;

pub const MTU: usize = 1280;
pub const EXIT_PORT: u16 = 48373;
pub const DIAGNOSTIC: u16 = 65534;
pub const MESH_V6_PREFIX: [u8; 14] = [0xfd, 0x73, 0x68, 0x61, 0x68, 0x61, 0, 0, 0, 0, 0, 0, 0, 0];

pub fn mesh_ipv6(slot: u16) -> std::net::Ipv6Addr {
    let mut addr = [0; 16];
    addr[..14].copy_from_slice(&MESH_V6_PREFIX);
    addr[14..].copy_from_slice(&slot.to_be_bytes());
    addr.into()
}

fn word(p: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([p[i], p[i + 1]])
}

// IPv6 pseudo-header. No extension headers or fragments are admitted, so the
// fixed Next Header and Payload Length identify the transport unambiguously.
fn v6_checksum(p: &[u8]) -> u16 {
    let mut sum = word(p, 4) as u32 + p[6] as u32;
    for w in p[8..].chunks(2) {
        sum += u16::from_be_bytes([w[0], w.get(1).copied().unwrap_or(0)]) as u32;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn mesh_peer6(p: &[u8], local: u16, outbound: bool) -> Option<u16> {
    if !(1..DIAGNOSTIC).contains(&local)
        || !(48..=MTU).contains(&p.len())
        || word(p, 4) as usize != p.len() - 40
        || p[7] == 0
        || p[8..22] != MESH_V6_PREFIX
        || p[24..38] != MESH_V6_PREFIX
    {
        return None;
    }
    let (src, dst) = (word(p, 22), word(p, 38));
    let (me, peer) = if outbound { (src, dst) } else { (dst, src) };
    if me != local || me == peer || !(1..DIAGNOSTIC).contains(&peer) {
        return None;
    }
    match p[6] {
        6 if p.len() >= 60 && p[52] >> 4 >= 5 && 40 + usize::from(p[52] >> 4) * 4 <= p.len() => {}
        17 if word(p, 44) as usize == p.len() - 40
            && word(p, 46) != 0
            && word(p, 40) != EXIT_PORT
            && word(p, 42) != EXIT_PORT => {}
        58 if matches!(p[40], 128 | 129) && p[41] == 0 => {}
        _ => return None,
    }
    (v6_checksum(p) == 0).then_some(peer)
}

/// Called only by an endpoint after checking that the peer is its own device.
pub fn mesh_echo6(p: &[u8], local: u16) -> Option<Vec<u8>> {
    mesh_peer(p, local, false)?;
    if p[0] >> 4 != 6 || p[6] != 58 || p[40] != 128 {
        return None;
    }
    let mut reply = p.to_vec();
    reply[8..40].rotate_left(16);
    reply[7] = 64;
    reply[40] = 129;
    reply[42..44].fill(0);
    let check = v6_checksum(&reply);
    reply[42..44].copy_from_slice(&check.to_be_bytes());
    Some(reply)
}

pub fn mesh_peer(p: &[u8], local: u16, outbound: bool) -> Option<u16> {
    if p.first().is_some_and(|v| v >> 4 == 6) {
        return mesh_peer6(p, local, outbound);
    }
    if !(1..DIAGNOSTIC).contains(&local)
        || !(28..=MTU).contains(&p.len())
        || p[0] != 0x45
        || usize::from(word(p, 2)) != p.len()
        || word(p, 6) & 0xbfff != 0
        || p[8] == 0
        || word(p, 12) != 0x0acb
        || word(p, 16) != 0x0acb
    {
        return None;
    }
    let (src, dst) = (word(p, 14), word(p, 18));
    let (me, peer) = if outbound { (src, dst) } else { (dst, src) };
    if me != local || me == peer || !(1..=DIAGNOSTIC).contains(&peer) {
        return None;
    }
    if peer == DIAGNOSTIC && (p[9] != 17 || word(p, if outbound { 22 } else { 20 }) != 39991) {
        return None;
    }
    match p[9] {
        6 if p.len() >= 40 && p[32] >> 4 >= 5 && 20 + usize::from(p[32] >> 4) * 4 <= p.len() => {}
        17 if usize::from(word(p, 24)) == p.len() - 20
            && word(p, 20) != EXIT_PORT
            && word(p, 22) != EXIT_PORT => {}
        1 if matches!(p[20], 0 | 8) && p[21] == 0 => {}
        _ => return None,
    }
    Some(peer)
}

#[no_mangle]
pub extern "C" fn haha_core_version() -> u32 {
    1
}

/// # Safety
/// A non-null pointer must reference length readable bytes for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn haha_mesh_peer(
    packet: *const u8,
    length: usize,
    self_slot: u16,
    outbound: i32,
) -> u16 {
    if packet.is_null() || !(28..=MTU).contains(&length) || !matches!(outbound, 0 | 1) {
        return 0;
    }
    // SAFETY: caller guarantees access; the slice is never retained by the library.
    let p = unsafe { std::slice::from_raw_parts(packet, length) };
    mesh_peer(p, self_slot, outbound == 1).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ipv6_packet(proto: u8, n: usize) -> Vec<u8> {
        let mut p = vec![0; n];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&((n - 40) as u16).to_be_bytes());
        p[6] = proto;
        p[7] = 64;
        p[8..24].copy_from_slice(&mesh_ipv6(1).octets());
        p[24..40].copy_from_slice(&mesh_ipv6(258).octets());
        p[40..44].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
        let at = match proto {
            6 => {
                p[52] = 0x50;
                56
            }
            17 => {
                p[44..46].copy_from_slice(&((n - 40) as u16).to_be_bytes());
                46
            }
            _ => {
                p[40..44].copy_from_slice(&[128, 0, 0, 0]);
                42
            }
        };
        let check = v6_checksum(&p);
        p[at..at + 2].copy_from_slice(&check.to_be_bytes());
        p
    }
    #[test]
    fn dual_stack_slots_and_mandatory_checksum() {
        assert_eq!(mesh_ipv6(258).to_string(), "fd73:6861:6861::102");
        for (proto, n) in [(6, 60), (17, 49), (58, MTU)] {
            let p = ipv6_packet(proto, n);
            assert_eq!(mesh_peer(&p, 1, true), Some(258));
            assert_eq!(mesh_peer(&p, 258, false), Some(1));
            assert_eq!(mesh_peer(&p, 258, true), None);
            assert_eq!(mesh_peer(&p, 3, false), None);
            for (at, byte) in [
                (0, 0x45),
                (5, 0),
                (6, 44),
                (7, 0),
                (8, 0x20),
                (24, 0x20),
                (n - 1, 1),
            ] {
                let mut bad = p.clone();
                bad[at] = byte;
                assert_eq!(mesh_peer(&bad, 1, true), None);
            }
        }
        for n in 0..48 {
            assert_eq!(mesh_peer(&ipv6_packet(17, 48)[..n], 1, true), None);
        }
        let p = ipv6_packet(58, 89);
        let reply = mesh_echo6(&p, 258).unwrap();
        assert_eq!(mesh_peer(&reply, 1, false), Some(258));
        assert_eq!(&reply[44..], &p[44..]);
        assert!(mesh_echo6(&reply, 1).is_none());
        assert!(mesh_echo6(&p, 2).is_none());
        assert!(mesh_peer(&ipv6_packet(17, MTU + 1), 1, true).is_none());
    }
    #[test]
    fn inbound_and_outbound_are_bound_to_local_device() {
        let mut p = [0_u8; 28];
        p[0] = 0x45;
        p[3] = 28;
        p[8] = 64;
        p[9] = 17;
        p[12..20].copy_from_slice(&[10, 203, 1, 1, 10, 203, 0, 2]);
        p[25] = 8;
        assert_eq!(mesh_peer(&p, 257, true), Some(2));
        assert_eq!(mesh_peer(&p, 2, false), Some(257));
        assert_eq!(mesh_peer(&p, 257, false), None);
        for (i, b) in [
            (0, 0x46),
            (3, 27),
            (6, 0x20),
            (7, 1),
            (8, 0),
            (9, 6),
            (12, 11),
            (16, 11),
            (19, 0),
            (25, 9),
        ] {
            let mut bad = p;
            bad[i] = b;
            assert_eq!(mesh_peer(&bad, 257, true), None);
        }
        for i in [20, 22] {
            let mut bad = p;
            bad[i..i + 2].copy_from_slice(&EXIT_PORT.to_be_bytes());
            assert!(mesh_peer(&bad, 257, true).is_none())
        }
        p[18..20].copy_from_slice(&DIAGNOSTIC.to_be_bytes());
        assert_eq!(mesh_peer(&p, 257, true), None);
        p[22..24].copy_from_slice(&39991u16.to_be_bytes());
        assert_eq!(mesh_peer(&p, 257, true), Some(DIAGNOSTIC));
    }
    #[test]
    fn bad_input_never_reaches_an_adapter() {
        assert_eq!(unsafe { haha_mesh_peer(std::ptr::null(), 1280, 2, 1) }, 0);
        let mut seed = 0x14a2ffed_u32;
        for n in 0..=MTU + 1 {
            let bytes: Vec<u8> = (0..n)
                .map(|_| {
                    seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                    (seed >> 24) as u8
                })
                .collect();
            assert_eq!(unsafe { haha_mesh_peer(bytes.as_ptr(), n, 2, 1) }, 0);
        }
    }
}
