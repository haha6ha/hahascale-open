//! A small page to look at this device, and on this computer also to change it.
use crate::{
    drive::linger,
    http::{self, answer, plain, Head},
    service::{socket_path, Lines},
    text::L,
};
use serde_json::{json, Value};
use std::{
    io::Write,
    net::TcpStream,
    os::unix::net::UnixStream,
};

/// On the private address, for the other devices of the account. Only to look.
pub const PORT: u16 = 5252;
const PAGE: &str = include_str!("panel.html");
/// Changes that the page may ask for.
const ALLOWED: [&str; 4] = ["exit", "adapter", "shields", "extra"];

fn service(request: &Value) -> Value {
    let failed = || json!({"error": L("后台服务没有响应。", "The background service does not answer.")});
    let Ok(link) = UnixStream::connect(socket_path()) else { return failed() };
    if (&link).write_all(format!("{request}\n").as_bytes()).is_err() {
        return failed();
    }
    let mut lines = Lines::new(&link, usize::MAX);
    while let Ok(Some(reply)) = lines.next() {
        if reply["done"] == true {
            return reply;
        }
    }
    failed()
}
/// Another site must not reach this one through a name that it controls.
pub fn known_host(head: &Head) -> bool {
    let host = head.get("host").unwrap_or_default().to_lowercase();
    let name = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => &host,
    };
    name.parse::<std::net::Ipv4Addr>().is_ok() || name.starts_with('[') && name.ends_with(']')
        || !name.is_empty() && !name.contains('.') || name.strip_suffix(crate::names::DOMAIN).is_some_and(|n| n.ends_with('.'))
}
/// key opens the page, and without one it cannot change anything.
pub fn door(mut link: TcpStream, key: Option<&str>, readonly: bool) {
    if let Some(head) = http::head(&mut link) {
        let _ = respond(&mut link, &head, key, readonly);
        linger(&mut link);
    }
}
fn respond(link: &mut TcpStream, head: &Head, key: Option<&str>, readonly: bool) -> std::io::Result<()> {
    const JSON: (&str, &str) = ("Content-Type", "application/json; charset=utf-8");
    let allowed = key.is_none_or(|k| head.get("x-key") == Some(k));
    if !known_host(head) {
        return plain(link, "403 Forbidden");
    }
    match (head.method.as_str(), head.path()) {
        ("GET", "/") => answer(link, "200 OK", &[("Content-Type", "text/html; charset=utf-8"), ("Cache-Control", "no-store"), ("Referrer-Policy", "no-referrer"), ("X-Frame-Options", "DENY"),
            ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")], PAGE.as_bytes()),
        (_, "/status" | "/set") if !allowed => plain(link, "403 Forbidden"),
        ("GET", "/status") => {
            let mut reply = service(&json!({"do": "status"}));
            reply["readonly"] = (readonly || key.is_none()).into();
            answer(link, "200 OK", &[JSON, ("Cache-Control", "no-store")], reply.to_string().as_bytes())
        }
        ("POST", "/set") if !readonly && key.is_some() => {
            let mut raw = String::new();
            if let Some(body) = head.body(link) {
                use std::io::Read;
                body.take(4096).read_to_string(&mut raw)?;
            }
            let asked: Value = serde_json::from_str(&raw).unwrap_or_default();
            let request = match asked["do"].as_str() {
                Some("down") => json!({"do": "down"}),
                Some("up") => json!({"do": "up", "lang": crate::text::language()}),
                Some("set") => {
                    let mut request = json!({"do": "set"});
                    for name in ALLOWED.iter().filter(|n| !asked[**n].is_null()) {
                        request[*name] = asked[*name].clone();
                    }
                    request
                }
                _ => return plain(link, "400 Bad Request"),
            };
            answer(link, "200 OK", &[JSON], service(&request).to_string().as_bytes())
        }
        (_, "/" | "/status" | "/set") => plain(link, "405 Method Not Allowed"),
        _ => plain(link, "404 Not Found"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hosts() {
        let known = |host: &str| known_host(&Head::parse(&format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n")).unwrap());
        for good in ["localhost:8088", "10.203.0.1:5252", "nas", "nas.haha.internal", "[::1]:80"] {
            assert!(known(good), "{good}");
        }
        for bad in ["evil.com", "evil.com:5252", "10.203.0.1.evil.com", "xhaha.internal", ""] {
            assert!(!known(bad), "{bad}");
        }
    }
}
