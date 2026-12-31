//! A listener on the private address that only the devices of this account can use.
use crate::{api::lock, peer::Friends};
use std::{
    io,
    net::{IpAddr, TcpListener, TcpStream},
    os::fd::AsRawFd,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

const MOST: usize = 128;

/// Listens until it is dropped. Then the port is free again.
pub struct Door {
    stop: Arc<AtomicBool>,
    loops: Vec<(TcpListener, JoinHandle<()>)>,
}
impl Door {
    /// Each connection gets a thread of its own. Only the first address must be free.
    pub fn open(ips: &[IpAddr], port: u16, friends: Friends, serve: impl Fn(TcpStream) + Send + Sync + 'static) -> io::Result<Self> {
        let (serve, busy) = (Arc::new(serve), Arc::new(AtomicUsize::new(0)));
        let mut door = Self { stop: Arc::new(AtomicBool::new(false)), loops: Vec::new() };
        for ip in ips.iter().copied() {
            let server = match TcpListener::bind((ip, port)) {
                Ok(server) => server,
                Err(e) if door.loops.is_empty() => return Err(e),
                Err(_) => continue,
            };
            let (accept, stopped, friends, serve, busy) = (server.try_clone()?, door.stop.clone(), friends.clone(), serve.clone(), busy.clone());
            let waiting = thread::spawn(move || {
                while !stopped.load(Ordering::Acquire) {
                    let Ok((link, from)) = accept.accept() else {
                        if !stopped.load(Ordering::Acquire) {
                            thread::sleep(Duration::from_millis(200));
                        }
                        continue;
                    };
                    let known = from.ip() == ip || lock(&friends).contains(&from.ip());
                    if !known || busy.load(Ordering::Acquire) >= MOST {
                        continue;
                    }
                    busy.fetch_add(1, Ordering::AcqRel);
                    let (serve, busy) = (serve.clone(), busy.clone());
                    thread::spawn(move || {
                        let _ = link.set_nodelay(true);
                        serve(link);
                        busy.fetch_sub(1, Ordering::AcqRel);
                    });
                }
            });
            door.loops.push((server, waiting));
        }
        Ok(door)
    }
}
impl Drop for Door {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        for (server, waiting) in self.loops.drain(..) {
            // SAFETY: an open descriptor. On Linux this ends a waiting accept.
            unsafe { libc::shutdown(server.as_raw_fd(), libc::SHUT_RDWR) };
            let _ = waiting.join();
        }
    }
}
