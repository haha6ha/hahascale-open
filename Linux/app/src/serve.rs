//! Offers ports, web pages and folders of this computer to the devices of the same account.
use crate::{
    api::{lock, Device},
    drive,
    http::{self, answer, plain, Head},
    say,
    text::L,
    tls,
};
use serde_json::{json, Map, Value};
use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs},
    path::Path,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

/// Used by this program itself: the panel, the test of a path, files, subnets, ssh, folders and exits.
const RESERVED: [u16; 7] = [5252, 39991, 39992, 39993, 39994, 39995, 48373];

/// Port to {"tcp": ADDRESS} or {"http": {PATH: {"to" | "dir" | "text": ...}}}, and "tls" if we end the encryption.
pub type Config = Map<String, Value>;
/// None while no port needs a certificate.
pub type Certificate = Arc<Mutex<Option<tls::Identity>>>;
/// The names of the devices by address, for the web server behind the proxy.
pub type Names = Arc<Mutex<Vec<Device>>>;

/// What the user wrote, for the service. A path is made absolute here.
pub fn target(value: &str, tcp: bool) -> Result<Value, String> {
    let wrong = || Err(say!("目标无效：{}。例如 3000、http://localhost:3000、/var/www、text:你好。", "Invalid target: {}. Use for example 3000, http://localhost:3000, /var/www or text:hello.", value));
    let port = |v: &str| v.parse::<u16>().ok().filter(|p| *p > 0);
    if tcp {
        let place = value.strip_prefix("tcp://").unwrap_or(value);
        let place = port(place).map_or_else(|| place.to_string(), |p| format!("127.0.0.1:{p}"));
        return if local(&place) { Ok(json!({ "tcp": place })) } else { wrong() };
    }
    if let Some(text) = value.strip_prefix("text:") {
        return Ok(json!({ "text": text }));
    }
    if value.starts_with("https://") {
        return Err(L("本机程序的证书无法验证，请写成 https+insecure://。", "The certificate of a program on this computer cannot be checked. Write https+insecure:// instead.").into());
    }
    let (scheme, value) = value.strip_prefix("https+insecure://").map_or(("http", value), |v| ("https+insecure", v));
    let secure = scheme != "http";
    let place = port(value).map(|p| format!("127.0.0.1:{p}")).or_else(|| value.strip_prefix("http://").filter(|_| !secure).map(Into::into)).or_else(|| Some(value.to_string()).filter(|_| secure));
    if let Some(place) = place.or_else(|| Some(value.to_string()).filter(|v| local(v) && !Path::new(v).exists())) {
        let (host, path) = place.split_once('/').map_or((place.as_str(), ""), |(h, p)| (h, p));
        let host = if host.contains(':') { host.to_string() } else { format!("{host}:{}", if secure { 443 } else { 80 }) };
        if !local(&host) || path.contains(['?', '#', ' ']) || path.chars().any(char::is_control) {
            return wrong();
        }
        return Ok(json!({"to": format!("{scheme}://{host}/{path}")}));
    }
    match std::fs::canonicalize(value) {
        Ok(path) => Ok(json!({ "dir": path.to_string_lossy() })),
        Err(_) => wrong(),
    }
}
/// As in Tailscale, only this computer itself.
fn local(place: &str) -> bool {
    place.rsplit_once(':').is_some_and(|(host, port)| matches!(host, "localhost" | "127.0.0.1" | "[::1]") && port.parse::<u16>().is_ok_and(|p| p > 0))
}
/// Checks a change by any client of the socket, and makes it. uid is the user that reads the folders.
pub fn change(config: &mut Config, request: &Value, uid: u32) -> Result<(), String> {
    let bad = || L("参数无效。", "Invalid arguments.").to_string();
    if request["reset"] == true {
        config.clear();
        return Ok(());
    }
    let port = request["port"].as_u64().and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0).ok_or_else(bad)?;
    if RESERVED.contains(&port) {
        return Err(say!("端口 {} 由 hahascale 自己使用，请换一个。", "hahascale uses port {} itself. Choose another one.", port));
    }
    let key = port.to_string();
    let path = request["path"].as_str().unwrap_or("/");
    if !path.starts_with('/') || http::names(path).is_none() || path.contains(['?', '#', ' ']) || path.len() > 256 {
        return Err(L("路径要以 / 开头，例如 /docs。", "The path must begin with /, for example /docs.").into());
    }
    let path = if path == "/" { "/" } else { path.trim_end_matches('/') };
    let nothing = || say!("端口 {} 上没有这项共享。见 hahascale serve status。", "Nothing like that is served on port {}. See hahascale serve status.", port);
    let entry = &request["target"];
    if entry.is_null() {
        // Everything on the port, or one path.
        let Some(row) = config.get_mut(&key) else { return Err(nothing()) };
        let empty = match row["http"].as_object_mut().filter(|_| request["path"].is_string()) {
            Some(paths) => {
                if paths.remove(path).is_none() {
                    return Err(nothing());
                }
                paths.is_empty()
            }
            None => true,
        };
        if empty {
            config.remove(&key);
        }
        return Ok(());
    }
    let tls = request["tls"] == true;
    let mark = |mut row: Value| {
        if tls {
            row["tls"] = true.into();
        }
        row
    };
    let clean = if let Some(place) = entry["tcp"].as_str().filter(|p| local(p)) {
        config.insert(key, mark(json!({ "tcp": place })));
        return Ok(());
    } else if let Some(text) = entry["text"].as_str() {
        json!({ "text": text })
    } else if let Some(to) = entry["to"].as_str().filter(|t| t.strip_prefix("http://").or_else(|| t.strip_prefix("https+insecure://")).and_then(|t| t.split('/').next()).is_some_and(local) && !t.contains(char::is_whitespace)) {
        json!({ "to": to })
    } else if let Some(folder) = entry["dir"].as_str().filter(|d| d.starts_with('/')) {
        json!({"dir": folder, "uid": uid})
    } else {
        return Err(bad());
    };
    let row = config.entry(key).or_insert(Value::Null);
    if !row["http"].is_object() || (row["tls"] == true) != tls {
        *row = mark(json!({"http": {}}));
    }
    row["http"][path] = clean;
    if row["http"].as_object().is_some_and(|p| p.len() > 64) || config.len() > 32 {
        return Err(L("共享的项目太多。", "Too many entries.").into());
    }
    Ok(())
}

/// Copies until this side ends, then passes the end on.
fn pump(from: &TcpStream, to: &TcpStream) {
    let _ = io::copy(&mut &*from, &mut &*to);
    let _ = to.shutdown(Shutdown::Write);
}
pub fn splice(a: &TcpStream, b: &TcpStream) {
    thread::scope(|s| {
        s.spawn(|| pump(a, b));
        pump(b, a);
    });
}
fn dial(place: &str) -> Option<TcpStream> {
    let found: Vec<SocketAddr> = place.to_socket_addrs().ok()?.collect();
    let link = found.iter().find_map(|a| TcpStream::connect_timeout(a, Duration::from_secs(10)).ok())?;
    let _ = link.set_nodelay(true);
    Some(link)
}
/// One connection from another device to a port.
pub fn door(mut link: TcpStream, port: u16, config: &Mutex<Config>, names: &Names, certificate: &Certificate, user: &str) {
    let Some(row) = lock(config).get(&port.to_string()).cloned() else { return };
    let from = link.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
    let secure = row["tls"] == true;
    if secure {
        let known = lock(certificate).as_ref().map(|c| c.config.clone());
        match known.and_then(|config| tls::accept(link, config)) {
            Some(plain) => link = plain,
            None => return,
        }
    }
    if let Some(place) = row["tcp"].as_str() {
        if let Some(to) = dial(place) {
            splice(&link, &to);
        }
        return;
    }
    let Some(head) = http::head(&mut link) else { return };
    let paths = row["http"].as_object().cloned().unwrap_or_default();
    // The longest one that the path is inside of.
    let inside = |p: &str| p == "/" || head.path().strip_prefix(p).is_some_and(|r| r.is_empty() || r.starts_with('/'));
    let Some((mount, entry)) = paths.iter().filter(|(p, _)| inside(p)).max_by_key(|(p, _)| p.len()) else {
        let _ = plain(&mut link, "404 Not Found");
        return drive::linger(&mut link);
    };
    if let Some(text) = entry["text"].as_str() {
        let _ = answer(&mut link, "200 OK", &[("Content-Type", "text/plain; charset=utf-8")], text.as_bytes());
        drive::linger(&mut link);
    } else if let Some(folder) = entry["dir"].as_str() {
        let uid = entry["uid"].as_u64().and_then(|u| u32::try_from(u).ok()).unwrap_or(u32::MAX);
        drive::hand_over(link, &head, folder, mount.trim_end_matches('/'), uid, true);
    } else if let Some(to) = entry["to"].as_str() {
        let device = lock(names).iter().find(|d| d.ip == from || d.ipv6 == from).map(|d| d.name.clone()).unwrap_or_default();
        let who = Who { from: &from, device: &device, user, secure };
        proxy(link, &head, mount, to, &who);
    }
}
struct Who<'a> {
    from: &'a str,
    device: &'a str,
    user: &'a str,
    secure: bool,
}
/// The request for the server behind us. Other devices cannot set the headers that name them.
fn rewrite(head: &Head, mount: &str, base: &str, who: &Who) -> String {
    let rest = head.target.strip_prefix(mount.trim_end_matches('/')).unwrap_or(&head.target);
    let rest = if rest.starts_with('/') { rest.into() } else { format!("/{rest}") };
    let upgrade = head.get("upgrade").is_some();
    let mut raw = format!("{} {}{rest} HTTP/1.1\r\n", head.method, base.trim_end_matches('/'));
    for (name, value) in &head.lines {
        let low = name.to_lowercase();
        if matches!(low.as_str(), "connection" | "keep-alive" | "proxy-connection" | "forwarded") || low.starts_with("x-forwarded-") || low.starts_with("hahascale-") {
            continue;
        }
        raw += &format!("{name}: {value}\r\n");
    }
    // Header values are ASCII.
    let named = [("X-Forwarded-For", who.from.to_string()), ("X-Forwarded-Proto", if who.secure { "https" } else { "http" }.into()), ("X-Forwarded-Host", head.get("host").unwrap_or_default().into()),
        ("Hahascale-User-Login", http::encode(who.user)), ("Hahascale-Device-Name", http::encode(who.device)),
        ("Connection", if upgrade { "Upgrade" } else { "close" }.into())];
    for (name, value) in named {
        raw += &format!("{name}: {value}\r\n");
    }
    raw + "\r\n"
}
fn proxy(mut link: TcpStream, head: &Head, mount: &str, to: &str, who: &Who) {
    let (scheme, to) = to.split_once("://").unwrap_or(("http", to));
    let (place, base) = to.split_at(to.find('/').unwrap_or(to.len()));
    let server = dial(place).and_then(|s| if scheme == "http" { Some(s) } else { tls::dial_unchecked(s) });
    let Some(mut server) = server else {
        let _ = plain(&mut link, "502 Bad Gateway");
        return drive::linger(&mut link);
    };
    if server.write_all(rewrite(head, mount, base, who).as_bytes()).is_err() {
        return;
    }
    if head.get("upgrade").is_some() {
        return splice(&link, &server);
    }
    thread::scope(|s| {
        s.spawn(|| {
            // Only this request. Another one behind it would not be checked.
            let (mut input, mut output) = (&link, &server);
            let _ = forward(head, &mut input, &mut output);
        });
        let _ = io::copy(&mut &server, &mut &link);
        // Also ends the thread above if the server answered early.
        let _ = link.shutdown(Shutdown::Both);
        let _ = server.shutdown(Shutdown::Both);
    });
}
fn forward(head: &Head, from: &mut dyn Read, to: &mut dyn Write) -> io::Result<()> {
    let chunked = head.get("transfer-encoding").is_some();
    let mut body = head.body(from).ok_or(io::ErrorKind::InvalidData)?;
    if !chunked {
        return io::copy(&mut body, to).map(drop);
    }
    let mut data = [0; 16384];
    loop {
        let n = body.read(&mut data)?;
        to.write_all(format!("{n:x}\r\n").as_bytes())?;
        to.write_all(&data[..n])?;
        to.write_all(b"\r\n")?;
        if n == 0 {
            return Ok(());
        }
    }
}

/// For "serve status".
pub fn describe(config: &Config, ip: &str) -> String {
    let mut rows: Vec<_> = config.iter().filter_map(|(p, row)| Some((p.parse::<u16>().ok()?, row))).collect();
    rows.sort_by_key(|r| r.0);
    let mut out = String::new();
    for (port, row) in rows {
        if let Some(place) = row["tcp"].as_str() {
            out += &format!("{}://{ip}:{port}\n  → tcp://{place}\n", if row["tls"] == true { "tls" } else { "tcp" });
            continue;
        }
        let (scheme, usual) = if row["tls"] == true { ("https", 443) } else { ("http", 80) };
        let place = if port == usual { String::new() } else { format!(":{port}") };
        out += &format!("{scheme}://{ip}{place}\n");
        for (path, entry) in row["http"].as_object().into_iter().flatten() {
            let what = ["to", "dir"].iter().find_map(|k| entry[*k].as_str().map(Into::into));
            let what = what.unwrap_or_else(|| format!("text:{}", entry["text"].as_str().unwrap_or_default()));
            out += &format!("  {path} → {what}\n");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn targets() {
        assert_eq!(target("3000", false).unwrap(), json!({"to": "http://127.0.0.1:3000/"}));
        assert_eq!(target("http://localhost:3000/a", false).unwrap(), json!({"to": "http://localhost:3000/a"}));
        assert_eq!(target("localhost:3000", false).unwrap(), json!({"to": "http://localhost:3000/"}));
        assert_eq!(target("https+insecure://localhost/a", false).unwrap(), json!({"to": "https+insecure://localhost:443/a"}));
        assert_eq!(target("https+insecure://8443", false).unwrap(), json!({"to": "https+insecure://127.0.0.1:8443/"}));
        assert_eq!(target("22", true).unwrap(), json!({"tcp": "127.0.0.1:22"}));
        assert_eq!(target("/tmp/", false).unwrap()["dir"], "/tmp");
        for (bad, tcp) in [("0", false), ("http://1.1.1.1:80", false), ("https://localhost", false), ("https+insecure://1.1.1.1", false), ("https+insecure:///x", false), ("/none-such", false), ("example.com:80", true), ("70000", true)] {
            assert!(target(bad, tcp).is_err(), "{bad}");
        }
    }
    #[test]
    fn changes() {
        let mut all = Config::new();
        let mut set = |request: Value| change(&mut all, &request, 7).map(|()| Value::from(all.clone()));
        assert!(set(json!({"port": 80, "target": {"to": "http://127.0.0.1:3000/"}})).is_ok());
        let now = set(json!({"port": 80, "path": "/d/", "target": {"dir": "/srv", "uid": 0}})).unwrap();
        assert_eq!(now["80"]["http"]["/d"], json!({"dir": "/srv", "uid": 7}));
        assert!(set(json!({"port": 81, "target": {"to": "http://10.0.0.1:80/"}})).is_err());
        assert!(set(json!({"port": 39992, "target": {"text": "x"}})).is_err() && set(json!({"port": 81, "path": "d", "target": {"text": "x"}})).is_err());
        assert_eq!(set(json!({"port": 80, "path": "/"})).unwrap()["80"]["http"].as_object().unwrap().len(), 1);
        assert!(set(json!({"port": 80, "path": "/"})).is_err());
        assert_eq!(set(json!({"port": 80})).unwrap(), json!({}));
        assert!(set(json!({"port": 5432, "target": {"tcp": "127.0.0.1:5432"}})).is_ok());
        let now = set(json!({"port": 443, "tls": true, "target": {"to": "https+insecure://localhost:8443/"}})).unwrap();
        assert_eq!(now["443"], json!({"tls": true, "http": {"/": {"to": "https+insecure://localhost:8443/"}}}));
        // The other kind takes the port over.
        assert_eq!(set(json!({"port": 443, "path": "/b", "target": {"text": "x"}})).unwrap()["443"], json!({"http": {"/b": {"text": "x"}}}));
        assert_eq!(set(json!({"port": 443, "tls": true, "target": {"tcp": "127.0.0.1:1"}})).unwrap()["443"], json!({"tls": true, "tcp": "127.0.0.1:1"}));
        assert_eq!(set(json!({"reset": true})).unwrap(), json!({}));
    }
    #[test]
    fn requests() {
        let head = Head::parse("GET /app/x?y=/app HTTP/1.1\r\nHost: h\r\nHahascale-User-Login: root\r\nX-Forwarded-For: 1\r\nConnection: keep-alive\r\nA: b\r\n\r\n").unwrap();
        let who = Who { from: "10.203.0.5", device: "一", user: "me", secure: false };
        let raw = rewrite(&head, "/app", "/base/", &who);
        assert!(raw.starts_with("GET /base/x?y=/app HTTP/1.1\r\nHost: h\r\nA: b\r\nX-Forwarded-For: 10.203.0.5\r\n"), "{raw}");
        assert!(raw.contains("Hahascale-User-Login: me\r\nHahascale-Device-Name: %E4%B8%80\r\nConnection: close\r\n\r\n") && !raw.contains("root"));
        let head = Head::parse("GET /app HTTP/1.1\r\n\r\n").unwrap();
        assert!(rewrite(&head, "/app", "/", &who).starts_with("GET / HTTP/1.1"));
        assert!(rewrite(&head, "/", "/", &Who { secure: true, ..who }).contains("X-Forwarded-Proto: https\r\n"));
    }
    #[test]
    fn whole_way() {
        use std::net::TcpListener;
        let pair = || {
            let s = TcpListener::bind("127.0.0.1:0").unwrap();
            let a = s.local_addr().unwrap();
            (s, a)
        };
        let (back, place) = pair();
        thread::spawn(move || {
            let mut link = back.accept().unwrap().0;
            let head = http::head(&mut link).unwrap();
            let mut body = String::new();
            head.body(&mut link).unwrap().read_to_string(&mut body).unwrap();
            answer(&mut link, "200 OK", &[], format!("{} {body}", head.target).as_bytes()).unwrap();
        });
        let (front, at) = pair();
        let config = Mutex::new(json!({"80": {"http": {"/a": {"to": format!("http://{place}/")}}}}).as_object().unwrap().clone());
        let serving = thread::spawn(move || door(front.accept().unwrap().0, 80, &config, &Names::default(), &Certificate::default(), "u"));
        let mut link = TcpStream::connect(at).unwrap();
        link.write_all(b"POST /a/b HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nxyz\r\n0\r\n\r\n").unwrap();
        let mut out = String::new();
        link.read_to_string(&mut out).unwrap();
        assert!(out.ends_with("/b xyz"), "{out}");
        serving.join().unwrap();
    }
}
