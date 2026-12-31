//! Answers the shared ports and folders inside of the client, on systems without a listener of their own.
use crate::{
    drive::{self, Shares},
    serve::{self, Certificate, Config, Who},
};
use hahascale_runtime::doors::Serve;
use std::{
    collections::HashMap,
    sync::{atomic::{AtomicUsize, Ordering::Relaxed}, Arc, Mutex, MutexGuard, PoisonError},
    thread,
};

const MOST: usize = 128;
fn lock<T>(value: &Mutex<T>) -> MutexGuard<'_, T> {
    value.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Clone, Default)]
pub struct Host {
    pub config: Arc<Mutex<Config>>,
    pub shares: Arc<Mutex<Shares>>,
    pub certificate: Certificate,
    /// By the number of the device.
    pub people: Arc<Mutex<HashMap<u16, Who>>>,
    busy: Arc<AtomicUsize>,
}
struct Turn(Arc<AtomicUsize>);
impl Drop for Turn {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}
impl Host {
    /// The ports that need an answer.
    pub fn ports(&self) -> Vec<u16> {
        let mut all: Vec<u16> = lock(&self.config).keys().filter_map(|p| p.parse().ok()).collect();
        if !lock(&self.shares).is_empty() {
            all.push(drive::PORT);
        }
        all
    }
    pub fn needs_certificate(&self) -> bool {
        lock(&self.config).values().any(|row| row["tls"] == true)
    }
    /// For [`hahascale_runtime::Runtime::set_doors`].
    pub fn serve(&self) -> Serve {
        let host = self.clone();
        Arc::new(move |link, port, slot| {
            let turn = Turn(host.busy.clone());
            if host.busy.fetch_add(1, Relaxed) >= MOST {
                return;
            }
            let host = host.clone();
            // Without a thread the connection just ends.
            let _ = thread::Builder::new().spawn(move || {
                let _turn = turn;
                if port == drive::PORT {
                    let shares = lock(&host.shares).clone();
                    return drive::door(link, &shares, |link, head, row, base| drive::answer_here(link, head, row["path"].as_str().unwrap_or_default(), base, false));
                }
                let who = lock(&host.people).get(&slot).cloned().unwrap_or_default();
                serve::door(link, port, &host.config, &host.certificate, &who, |link, head, _, root, base| drive::answer_here(link, head, root, base, true));
            });
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{io::{Read, Write}, net::{TcpListener, TcpStream}};
    #[test]
    fn pages_and_folders() {
        let host = Host::default();
        *lock(&host.config) = json!({"80": {"http": {"/": {"text": "hello"}}}}).as_object().unwrap().clone();
        assert_eq!(host.ports(), [80]);
        lock(&host.shares).insert("tmp".into(), json!({"path": std::env::temp_dir().to_string_lossy()}));
        assert_eq!(host.ports(), [80, drive::PORT]);
        let ask = |port: u16, request: &str| {
            let s = TcpListener::bind("127.0.0.1:0").unwrap();
            let mut link = TcpStream::connect(s.local_addr().unwrap()).unwrap();
            host.serve()(s.accept().unwrap().0, port, 5);
            link.write_all(request.as_bytes()).unwrap();
            let mut out = String::new();
            link.read_to_string(&mut out).unwrap();
            out
        };
        assert!(ask(80, "GET / HTTP/1.1\r\n\r\n").ends_with("hello"));
        assert!(ask(drive::PORT, "GET / HTTP/1.1\r\nHost: 10.203.0.5:39995\r\n\r\n").contains("tmp"));
    }
}
