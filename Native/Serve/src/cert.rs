//! A certificate of a public authority for this device itself, under a name of our own domain.
//! The key stays here. The server only carries the request to the authority.
use crate::{lock::Call, say, text::L};
use hahascale_links::{base64, Ready, Store};
use serde_json::{json, Value};
use std::{
    sync::{Arc, Mutex, PoisonError},
    thread,
    time::{Duration, Instant},
};

const PATH: &str = "tunnel/certificate";
const STEP: Duration = Duration::from_secs(5);
const PATIENCE: Duration = Duration::from_secs(200);
const AGAIN: Duration = Duration::from_secs(1800);

/// The part before our domain.
pub fn good_label(label: &str) -> bool {
    (3..=32).contains(&label.len()) && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') && !label.starts_with('-') && !label.ends_with('-')
}
/// The label of a full name. zone is the host that this client connects to, so a server cannot name another one.
pub fn label<'a>(name: &'a str, zone: &str) -> Option<&'a str> {
    name.strip_suffix(zone)?.strip_suffix('.').filter(|l| good_label(l))
}
fn named(reply: &Value, zone: &str) -> Result<Option<String>, String> {
    match &reply["name"] {
        Value::Null => Ok(None),
        Value::String(name) if label(name, zone).is_some() => Ok(Some(name.clone())),
        _ => Err(L("服务器的回答无效。", "The answer of the server is not valid.").into()),
    }
}
/// Takes a name for this device, or gives it back if the label is empty.
pub fn claim(call: Call, device: &str, zone: &str, wanted: &str) -> Result<Option<String>, String> {
    if !wanted.is_empty() && !good_label(wanted) {
        return Err(L("名称为 3 至 32 个小写字母、数字或连字符。", "A name has 3 to 32 lowercase letters, digits or hyphens.").into());
    }
    named(&call(PATH, &json!({"deviceId": device, "name": wanted}))?, zone)
}
/// Orders a certificate for the name of this device, which takes up to a few minutes.
pub fn obtain(call: Call, device: &str, zone: &str, name: &str, store: &Store) -> Result<Ready, String> {
    let failed = || L("证书暂时无法签发，请稍后重试。", "The certificate could not be issued. Try again later.").to_string();
    let body = json!({"deviceId": device, "csr": base64(&store.request(name).ok_or_else(failed)?)});
    let end = Instant::now() + PATIENCE;
    loop {
        let reply = call(PATH, &body)?;
        if named(&reply, zone)?.as_deref() != Some(name) {
            return Err(L("证书名称已经变化，请重试。", "The name has changed. Try again.").into());
        }
        match reply["state"].as_str() {
            Some("ready") => return store.save(name, reply["pem"].as_str().unwrap_or_default()).ok_or_else(failed),
            Some("limit") => return Err(L("本周申请的证书太多，请过几天再试。", "Too many certificates this week. Try again in a few days.").into()),
            Some("working") if Instant::now() < end => thread::sleep(STEP),
            _ => return Err(failed()),
        }
    }
}
/// Has the certificate renewed in the background. One order at a time.
#[derive(Clone, Default)]
pub struct Keeper(Arc<Mutex<Kept>>);
#[derive(Default)]
struct Kept {
    busy: bool,
    next: Option<Instant>,
    name: String,
    problem: Option<String>,
}
impl Keeper {
    /// Runs the order if the stored certificate is missing or ends soon. work gets true for a new certificate.
    pub fn check(&self, store: &Store, name: &str, order: impl FnOnce() -> Result<(), String> + Send + 'static, done: impl FnOnce(bool) + Send + 'static) {
        let mut now = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if now.name != name {
            (now.name, now.next, now.problem) = (name.into(), None, None);
        }
        if name.is_empty() || now.busy || now.next.is_some_and(|at| at > Instant::now()) {
            return;
        }
        if store.load(name).is_some_and(|r| r.renew > hahascale_links::now()) {
            now.next = Some(Instant::now() + AGAIN);
            return;
        }
        now.busy = true;
        let kept = self.0.clone();
        thread::spawn(move || {
            let result = order();
            let good = result.is_ok();
            {
                let mut now = kept.lock().unwrap_or_else(PoisonError::into_inner);
                (now.busy, now.next, now.problem) = (false, Some(Instant::now() + AGAIN), result.err());
            }
            done(good);
        });
    }
    pub fn problem(&self) -> Option<String> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).problem.clone()
    }
}
/// Printed before the first order.
pub fn warning(name: &str) -> String {
    say!("{} 会写入公开的证书日志，任何人都能查到这个名称。它只在组网内指向本机。", "{} is written to public certificate logs, where anyone can find it. It leads to this device only inside the mesh.", name)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_names_of_our_own_domain() {
        assert_eq!(label("nas.v2.example.com", "v2.example.com"), Some("nas"));
        for bad in ["v2.example.com", "a.b.v2.example.com", "nas.example.com", "nasv2.example.com", "-as.v2.example.com"] {
            assert_eq!(label(bad, "v2.example.com"), None, "{bad}");
        }
        let call = |_: &str, body: &Value| Ok(json!({"name": if body["name"] == "" { Value::Null } else { "nas.evil.com".into() }}));
        assert!(claim(&call, "d", "v2.example.com", "nas").is_err() && claim(&call, "d", "v2.example.com", "N").is_err());
        assert_eq!(claim(&call, "d", "v2.example.com", ""), Ok(None));
    }
    #[test]
    fn an_order_asks_until_it_is_done_and_then_rests() {
        let folder = std::env::temp_dir().join(format!("haha-cert-{}", std::process::id()));
        let store = Store::new(&folder);
        let call = |_: &str, body: &Value| {
            assert!(body["csr"].as_str().unwrap().len() > 200);
            Ok(json!({"name": "nas.v2.example.com", "state": "limit"}))
        };
        assert!(obtain(&call, "d", "v2.example.com", "nas.v2.example.com", &store).is_err());
        let keeper = Keeper::default();
        let (tx, rx) = std::sync::mpsc::channel();
        for _ in 0..2 {
            let tx = tx.clone();
            keeper.check(&store, "nas.v2.example.com", || Err("no".into()), move |good| tx.send(good).unwrap());
            let _ = rx.recv_timeout(Duration::from_secs(2)).map(|good| assert!(!good));
        }
        assert_eq!(keeper.problem().as_deref(), Some("no"));
        keeper.check(&store, "", || Ok(()), |_| panic!());
        assert_eq!(keeper.problem(), None);
        let _ = std::fs::remove_dir_all(folder);
    }
}
