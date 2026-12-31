//! Other ways to ping a device: a real ICMP echo, and the port for files.
use crate::{commands::{catch_interrupt, interrupted, stop}, peer, say, text::{self, L}};
use std::{
    io,
    net::{IpAddr, SocketAddr, TcpStream, UdpSocket},
    os::fd::FromRawFd,
    thread,
    time::{Duration, Instant},
};

pub struct Plan {
    pub count: u32,
    pub wait: Duration,
    pub size: usize,
}
/// A datagram socket works without root where the system allows it.
fn socket(ip: IpAddr) -> io::Result<UdpSocket> {
    let (family, kind) = if ip.is_ipv4() { (libc::AF_INET, libc::IPPROTO_ICMP) } else { (libc::AF_INET6, libc::IPPROTO_ICMPV6) };
    let mut last = io::ErrorKind::PermissionDenied.into();
    for style in [libc::SOCK_DGRAM, libc::SOCK_RAW] {
        // SAFETY: the new descriptor is owned at once. A UdpSocket only uses calls that fit it.
        let fd = unsafe { libc::socket(family, style | libc::SOCK_CLOEXEC, kind) };
        if fd >= 0 {
            return Ok(unsafe { UdpSocket::from_raw_fd(fd) });
        }
        last = io::Error::last_os_error();
    }
    Err(last)
}
fn sum(data: &[u8]) -> u16 {
    let mut sum: u32 = data.chunks(2).map(|c| u32::from(c[0]) << 8 | u32::from(*c.get(1).unwrap_or(&0))).sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
/// The number is also in the data, because the system replaces the identifier.
fn echo(ip: IpAddr, number: u16, token: &[u8; 8], size: usize) -> Vec<u8> {
    let mut data = vec![0; 8 + size.max(8)];
    data[0] = if ip.is_ipv4() { 8 } else { 128 };
    data[6..8].copy_from_slice(&number.to_be_bytes());
    data[8..16].copy_from_slice(token);
    if ip.is_ipv4() {
        let sum = sum(&data);
        data[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    data
}
fn answers(packet: &[u8], ip: IpAddr, number: u16, token: &[u8; 8]) -> bool {
    // A raw IPv4 socket also gives the IP header.
    let packet = if ip.is_ipv4() && packet.first().is_some_and(|b| b >> 4 == 4) { packet.get(usize::from(packet[0] & 15) * 4..).unwrap_or_default() } else { packet };
    let kind = if ip.is_ipv4() { 0 } else { 129 };
    packet.len() >= 16 && packet[0] == kind && packet[6..8] == number.to_be_bytes() && packet[8..16] == *token
}
fn icmp(link: &UdpSocket, ip: IpAddr, number: u16, plan: &Plan) -> io::Result<Option<Duration>> {
    let token = text::random::<8>().unwrap_or_default();
    let begun = Instant::now();
    link.send_to(&echo(ip, number, &token, plan.size), SocketAddr::new(ip, 0))?;
    let mut data = [0; 2048];
    loop {
        let left = plan.wait.saturating_sub(begun.elapsed());
        if left.is_zero() || interrupted() {
            return Ok(None);
        }
        link.set_read_timeout(Some(left.min(Duration::from_millis(200))))?;
        match link.recv_from(&mut data) {
            Ok((n, from)) if from.ip() == ip && answers(&data[..n], ip, number, &token) => return Ok(Some(begun.elapsed())),
            Ok(_) => {}
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => {}
            Err(e) => return Err(e),
        }
    }
}
pub fn run(ip: IpAddr, files: bool, plan: &Plan) -> bool {
    let link = (!files).then(|| socket(ip).unwrap_or_else(|_| stop(L("当前用户不能发送 ICMP，请在命令前加 sudo。", "This user may not send ICMP. Use sudo."))));
    let what = if files { "peerapi" } else { "icmp" };
    catch_interrupt();
    let (mut sent, mut good, mut total) = (0, 0, Duration::ZERO);
    while (plan.count == 0 || sent < plan.count) && !interrupted() {
        if sent > 0 {
            thread::sleep(Duration::from_secs(1));
            if interrupted() {
                break;
            }
        }
        sent += 1;
        let begun = Instant::now();
        let result = match &link {
            Some(link) => icmp(link, ip, sent as u16, plan),
            None => TcpStream::connect_timeout(&SocketAddr::new(ip, peer::PORT), plan.wait).map(|_| Some(begun.elapsed())),
        };
        match result {
            Ok(Some(time)) => {
                good += 1;
                total += time;
                println!("{ip}  #{sent}  {:.1} ms  {what}", time.as_secs_f64() * 1000.0);
            }
            Ok(None) if interrupted() => {
                sent -= 1;
                break;
            }
            Ok(None) => println!("{ip}  #{sent}  {}  {what}", L("超时", "timeout")),
            Err(e) if e.kind() == io::ErrorKind::TimedOut => println!("{ip}  #{sent}  {}  {what}", L("超时", "timeout")),
            Err(e) => println!("{ip}  #{sent}  {e}  {what}"),
        }
    }
    let average = if good > 0 { say!("，平均 {} ms", ", average {} ms", format!("{:.1}", total.as_secs_f64() * 1000.0 / f64::from(good))) } else { String::new() };
    println!("{}{average}", say!("成功 {} / {}", "{} of {} received", good, sent));
    good > 0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn echoes() {
        let ip = "10.203.0.2".parse().unwrap();
        let packet = echo(ip, 7, &[1; 8], 56);
        assert_eq!((packet.len(), sum(&packet)), (64, 0));
        let mut reply = packet.clone();
        reply[0] = 0;
        assert!(answers(&reply, ip, 7, &[1; 8]) && !answers(&packet, ip, 7, &[1; 8]) && !answers(&reply, ip, 8, &[1; 8]) && !answers(&reply, ip, 7, &[2; 8]));
        let raw = [&[0x45; 20][..], &reply].concat();
        assert!(answers(&raw, ip, 7, &[1; 8]) && !answers(&raw[..20], ip, 7, &[1; 8]));
        let six = "fd73::1".parse().unwrap();
        let mut reply = echo(six, 1, &[3; 8], 0);
        assert_eq!((reply[0], reply.len()), (128, 16));
        reply[0] = 129;
        assert!(answers(&reply, six, 1, &[3; 8]));
    }
}
