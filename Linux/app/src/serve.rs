//! Ports of this computer for the devices of the same account.
use crate::{api::{lock, Device}, drive};
pub use hahascale_serve::serve::*;
use std::{net::TcpStream, sync::{Arc, Mutex}};

/// All devices, to name the one that asks.
pub type Names = Arc<Mutex<Vec<Device>>>;

/// One connection from another device to a port.
pub fn door(link: TcpStream, port: u16, config: &Mutex<Config>, names: &Names, certificate: &Certificate, user: &str) {
    let from = link.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
    let device = lock(names).iter().find(|d| d.ip == from || d.ipv6 == from).map(|d| d.name.clone()).unwrap_or_default();
    let who = Who { from, device, user: user.into() };
    hahascale_serve::serve::door(link, port, config, certificate, &who, |link, head, entry, root, base| drive::hand_over(link, head, entry, root, base, true));
}
