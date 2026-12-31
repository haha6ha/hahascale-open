//! A slow relay must not tear down the provider's authenticated connection.
//! Only synthetic packets and one local WebSocket are used; no upstream dials.
#![cfg(debug_assertions)]

mod relay;

use hahascale_core::MTU;
use hahascale_runtime::Grant;
use relay::{carry, introduce, until, Endpoint};
use std::{
    thread,
    time::{Duration, Instant},
};

// Count whole data frames until the expected one arrives.
fn drain_until(guest: &mut Endpoint, provider: &mut Endpoint, expected: &[u8], data: &[u8]) -> usize {
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut count = 0;
    loop {
        assert!(Instant::now() < deadline, "relay failed to resume");
        for packet in carry(guest, provider) {
            if packet == expected {
                return count;
            }
            assert_eq!(packet, data);
            count += 1;
        }
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn stalled_relay_sheds_datagrams_preserves_exit_renewal_and_recovers() {
    let (mut guest, mut provider) = (Endpoint::open(4), Endpoint::open(3));
    introduce(&mut guest, &mut provider);
    provider.client.provide_exit(true);
    let grants = [Grant {
        slot: 4,
        id: "b".repeat(24),
        version: 1,
        until: 0,
    }];
    provider.client.update_authorized(&[], &grants);
    guest.client.discover(&[3]);
    until(&mut guest, &mut provider, |g, _| g.client.offers() == [3]);
    guest.client.select_exit(Some(3)).unwrap();
    until(&mut guest, &mut provider, |g, _| g.client.exit_status() == Some([0, 3, 1]));
    assert_eq!(provider.client.users(), 1);

    // Exercise the same bounded packet writer used by exit DOWN without
    // requiring an actual Internet destination or installing an adapter.
    let mut packet = [0u8; MTU];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(MTU as u16).to_be_bytes());
    packet[8..10].copy_from_slice(&[64, 17]);
    packet[12..20].copy_from_slice(&[10, 203, 0, 3, 10, 203, 0, 4]);
    let sum = packet[..20]
        .chunks(2)
        .map(|v| u16::from_be_bytes([v[0], v[1]]))
        .sum::<u16>();
    packet[10..12].copy_from_slice(&(!sum).to_be_bytes());
    packet[20..24].copy_from_slice(&[0x80, 1, 0x80, 2]);
    packet[24..26].copy_from_slice(&((MTU - 20) as u16).to_be_bytes());
    const BURST: usize = 16_384;
    for _ in 0..BURST {
        assert!(!provider.client.submit_tun(&packet).unwrap());
    }
    // Still no reads. An ordinary authorization refresh must not lose the lease.
    provider.client.update_authorized(&[], &grants);
    assert!(provider.client.poll().unwrap().is_empty());
    let first = packet;
    packet[MTU - 1] = 1;
    // The marker needs room, so let the relay read what it already holds.
    let mut sent = 0;
    for _ in 0..500 {
        sent += carry(&mut guest, &mut provider).len();
        thread::sleep(Duration::from_millis(1));
    }
    assert!((1..BURST).contains(&sent), "did not exercise backpressure");
    assert_eq!(provider.client.users(), 1);
    assert_eq!(guest.client.exit_status(), Some([0, 3, 1]));
    assert!(!provider.client.submit_tun(&packet).unwrap());
    assert_eq!(drain_until(&mut guest, &mut provider, &packet, &first), 0);
}
