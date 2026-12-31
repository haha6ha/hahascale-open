//! Two real Rust clients and a local WebSocket relay. Never forward user packets.
#![cfg(debug_assertions)]

mod relay;

use hahascale_runtime::{now, Grant};
use relay::{carry, introduce, until, Endpoint};
use std::{thread, time::Duration};

fn settle(guest: &mut Endpoint, provider: &mut Endpoint) {
    for _ in 0..40 {
        assert!(carry(guest, provider).is_empty());
        thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(provider.client.users(), 0);
}

#[test]
fn shared_exit_requires_a_current_grant_for_discovery_and_lease() {
    let mut guest = Endpoint::open(1);
    let mut provider = Endpoint::open(2);
    provider.client.provide_exit(true);
    assert!(provider.client.select_exit(Some(1)).is_err());
    provider.client.update_authorized(&[], &[]);
    introduce(&mut guest, &mut provider);
    settle(&mut guest, &mut provider);
    guest.client.discover(&[2]);
    settle(&mut guest, &mut provider);
    assert!(guest.client.offers().is_empty());

    let mut grant = Grant {
        slot: 1,
        id: "a".repeat(24),
        version: 1,
        until: 0,
    };
    provider
        .client
        .update_authorized(&[], std::slice::from_ref(&grant));
    guest.client.discover(&[2]);
    until(&mut guest, &mut provider, |g, _| g.client.offers() == [2]);

    let handshake = |guest: &mut Endpoint, provider: &mut Endpoint| {
        guest.client.select_exit(Some(2)).unwrap();
        until(guest, provider, |g, _| g.client.exit_status() == Some([0, 2, 1]));
        assert_eq!(provider.client.users(), 1);
    };
    handshake(&mut guest, &mut provider);

    grant.version += 1;
    provider
        .client
        .update_authorized(&[], std::slice::from_ref(&grant));
    assert_eq!(provider.client.users(), 0);
    handshake(&mut guest, &mut provider);

    provider.client.update_authorized(&[], &[]);
    assert_eq!(provider.client.users(), 0);
    guest.client.select_exit(Some(2)).unwrap();
    settle(&mut guest, &mut provider);
    assert_eq!(guest.client.exit_status(), Some([0, 2, 0]));

    grant.until = now().max(1);
    provider.client.update_authorized(&[], &[grant]);
    guest.client.discover(&[2]);
    settle(&mut guest, &mut provider);
    assert!(guest.client.offers().is_empty());

    provider.client.update_authorized(&[1], &[]);
    handshake(&mut guest, &mut provider);
    provider.client.provide_exit(false);
    assert_eq!(provider.client.users(), 0);
}
