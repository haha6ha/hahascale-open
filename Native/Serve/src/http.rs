//! The part of HTTP/1.1 that the servers of this program share. One request per connection.
use crate::text;
use serde_json::{json, Value};
use std::{
    io::{self, Read, Write},
    net::TcpStream,
    time::Duration,
};

const LIMIT: usize = 32768;
/// The longest pause of the other side.
pub const PAUSE: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Head {
    pub method: String,
    pub target: String,
    pub lines: Vec<(String, String)>,
}
impl Head {
    pub fn parse(raw: &str) -> Option<Self> {
        let mut rows = raw.split("\r\n");
        let first: Vec<_> = rows.next()?.split(' ').collect();
        let [method, target, "HTTP/1.1" | "HTTP/1.0"] = first[..] else { return None };
        if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) || !target.starts_with('/') && target != "*" {
            return None;
        }
        let mut lines = Vec::new();
        for row in rows.filter(|r| !r.is_empty()) {
            let (name, value) = row.split_once(':')?;
            let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
            if name.is_empty() || !name.bytes().all(token) || value.bytes().any(|b| b < 32 && b != 9) {
                return None;
            }
            lines.push((name.to_string(), value.trim().to_string()));
        }
        let head = Self { method: method.into(), target: target.into(), lines };
        // Two answers about the length are how requests get smuggled.
        let count = |name| head.all(name).count();
        (count("content-length") <= 1 && count("transfer-encoding") + count("content-length") <= 1 && count("host") <= 1).then_some(head)
    }
    fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.lines.iter().filter(move |l| l.0.eq_ignore_ascii_case(name)).map(|l| l.1.as_str())
    }
    pub fn get(&self, name: &str) -> Option<&str> {
        self.lines.iter().find(|l| l.0.eq_ignore_ascii_case(name)).map(|l| l.1.as_str())
    }
    /// Without the query.
    pub fn path(&self) -> &str {
        self.target.split(['?', '#']).next().unwrap_or("/")
    }
    pub fn json(&self) -> Value {
        json!({"method": self.method, "target": self.target, "lines": self.lines})
    }
    pub fn from_json(value: &Value) -> Option<Self> {
        Some(Self {
            method: value["method"].as_str()?.into(),
            target: value["target"].as_str()?.into(),
            lines: serde_json::from_value(value["lines"].clone()).ok()?,
        })
    }
    /// The body, decoded. None if its form is unknown.
    pub fn body<'a>(&self, link: &'a mut dyn Read) -> Option<Box<dyn Read + 'a>> {
        if let Some(coding) = self.get("transfer-encoding") {
            return coding.eq_ignore_ascii_case("chunked").then(|| Box::new(Chunks { link, left: 0, first: true, end: false }) as _);
        }
        let size = match self.get("content-length") {
            Some(n) if n.bytes().all(|b| b.is_ascii_digit()) => n.parse().ok()?,
            Some(_) => return None,
            None => 0,
        };
        Some(Box::new(Exact { link, left: size }))
    }
}
/// Reads the request line and headers, and nothing after them.
pub fn head(link: &mut TcpStream) -> Option<Head> {
    link.set_read_timeout(Some(Duration::from_secs(30))).ok()?;
    let mut raw = Vec::new();
    while !raw.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        if raw.len() >= LIMIT || link.read(&mut byte).ok()? == 0 {
            return None;
        }
        raw.push(byte[0]);
    }
    link.set_read_timeout(Some(PAUSE)).ok()?;
    link.set_write_timeout(Some(PAUSE)).ok()?;
    Head::parse(std::str::from_utf8(&raw).ok()?)
}
/// An early end is an error, so that no half file is taken for a whole one.
struct Exact<'a> {
    link: &'a mut dyn Read,
    left: u64,
}
impl Read for Exact<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let most = out.len().min(usize::try_from(self.left).unwrap_or(usize::MAX));
        if most == 0 {
            return Ok(0);
        }
        let n = self.link.read(&mut out[..most])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.left -= n as u64;
        Ok(n)
    }
}
struct Chunks<'a> {
    link: &'a mut dyn Read,
    left: u64,
    first: bool,
    end: bool,
}
impl Chunks<'_> {
    fn row(&mut self) -> io::Result<String> {
        let mut row = Vec::new();
        while !row.ends_with(b"\r\n") {
            let mut byte = [0];
            self.link.read_exact(&mut byte)?;
            row.push(byte[0]);
            if row.len() > 4096 {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        row.truncate(row.len() - 2);
        String::from_utf8(row).map_err(|_| io::ErrorKind::InvalidData.into())
    }
}
impl Read for Chunks<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 && !self.end {
            if !std::mem::take(&mut self.first) && !self.row()?.is_empty() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let row = self.row()?;
            let size = row.split(';').next().unwrap_or_default().trim();
            if size.is_empty() || !size.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.left = u64::from_str_radix(size, 16).map_err(|_| io::ErrorKind::InvalidData)?;
            if self.left == 0 {
                while !self.row()?.is_empty() {}
                self.end = true;
            }
        }
        if self.end {
            return Ok(0);
        }
        let mut part = Exact { link: self.link, left: self.left };
        let n = part.read(out)?;
        self.left = part.left;
        Ok(n)
    }
}

pub fn answer(to: &mut dyn Write, status: &str, lines: &[(&str, &str)], body: &[u8]) -> io::Result<()> {
    begin(to, status, lines, body.len() as u64)?;
    to.write_all(body)
}
/// The caller writes the body.
pub fn begin(to: &mut dyn Write, status: &str, lines: &[(&str, &str)], size: u64) -> io::Result<()> {
    let mut raw = format!("HTTP/1.1 {status}\r\nContent-Length: {size}\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n");
    for (name, value) in lines {
        raw += &format!("{name}: {value}\r\n");
    }
    to.write_all((raw + "\r\n").as_bytes())
}
pub fn plain(to: &mut dyn Write, status: &str) -> io::Result<()> {
    answer(to, status, &[("Content-Type", "text/plain; charset=utf-8")], format!("{status}\n").as_bytes())
}

/// The names in a path. None for anything that could leave the folder.
pub fn names(path: &str) -> Option<Vec<String>> {
    let mut found = Vec::new();
    for part in path.split('/').filter(|p| !p.is_empty()) {
        let mut raw = Vec::new();
        let mut rest = part.bytes();
        while let Some(b) = rest.next() {
            raw.push(match b {
                b'%' => {
                    let pair = [rest.next()?, rest.next()?];
                    u8::from_str_radix(std::str::from_utf8(&pair).ok().filter(|p| p.bytes().all(|b| b.is_ascii_hexdigit()))?, 16).ok()?
                }
                b => b,
            });
        }
        let name = String::from_utf8(raw).ok()?;
        if matches!(name.as_str(), "." | "..") || name.contains(['/', '\0']) {
            return None;
        }
        found.push(name);
    }
    Some(found)
}
pub fn encode(name: &str) -> String {
    name.bytes().map(|b| match b {
        b if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) => (b as char).to_string(),
        b => format!("%{b:02X}"),
    }).collect()
}
/// The name of our domain, or an address. Not a name that somebody else controls,
/// which a page could use to reach us through the browser of its reader.
pub fn known_host(head: &Head) -> bool {
    let host = head.get("host").unwrap_or_default().to_lowercase();
    let name = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => &host,
    };
    name.parse::<std::net::Ipv4Addr>().is_ok() || name.starts_with('[') && name.ends_with(']')
        || !name.is_empty() && !name.contains('.') || name.strip_suffix("haha.internal").is_some_and(|n| n.ends_with('.'))
}
/// An unread body would make the system cut off the answer.
pub fn linger(link: &mut TcpStream) {
    let _ = link.shutdown(std::net::Shutdown::Write);
    let _ = link.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = io::copy(&mut link.take(1 << 20), &mut io::sink());
}
/// For HTML and XML.
pub fn escape(value: &str) -> String {
    let mut out = String::new();
    for c in value.chars() {
        match c {
            '&' => out += "&amp;",
            '<' => out += "&lt;",
            '>' => out += "&gt;",
            '"' => out += "&quot;",
            '\'' => out += "&#39;",
            c if c < ' ' && !matches!(c, '\t' | '\n') => out.push('\u{fffd}'),
            c => out.push(c),
        }
    }
    out
}
/// Year, month, day, and the rest of the day in seconds.
fn day(time: i64) -> (i64, i64, i64, i64) {
    let (days, rest) = (time.div_euclid(86400), time.rem_euclid(86400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(month <= 2), month, doy - (153 * mp + 2) / 5 + 1, rest)
}
/// As in "Sun, 06 Nov 1994 08:49:37 GMT".
pub fn date(time: i64) -> String {
    let (y, m, d, s) = day(time);
    let week = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][time.div_euclid(86400).rem_euclid(7) as usize];
    let month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][m as usize - 1];
    format!("{week}, {d:02} {month} {y:04} {:02}:{:02}:{:02} GMT", s / 3600, s / 60 % 60, s % 60)
}
pub fn iso_date(time: i64) -> String {
    let (y, m, d, s) = day(time);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", s / 3600, s / 60 % 60, s % 60)
}
pub fn token() -> Option<String> {
    text::random::<16>().map(|b| text::hex(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn heads() {
        let head = Head::parse("GET /a?b HTTP/1.1\r\nHost: x\r\nA-b:  c \r\n\r\n").unwrap();
        assert_eq!((head.path(), head.get("a-B"), head.get("c")), ("/a", Some("c"), None));
        assert_eq!(Head::from_json(&head.json()), Some(head));
        for bad in ["GET a HTTP/1.1\r\n\r\n", "GET / HTTP/2\r\n\r\n", "GET / HTTP/1.1\r\nA : b\r\n\r\n", "GET / HTTP/1.1\r\nA: b\nC: d\r\n\r\n",
                    "GET / HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n", "GET / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n"] {
            assert!(Head::parse(bad).is_none(), "{bad}");
        }
    }
    #[test]
    fn bodies() {
        let read = |lines: &str, data: &[u8]| {
            let head = Head::parse(&format!("PUT / HTTP/1.1\r\n{lines}\r\n\r\n")).unwrap();
            let (mut link, mut out) = (data, Vec::new());
            let good = head.body(&mut link).is_some_and(|mut b| b.read_to_end(&mut out).is_ok());
            good.then_some((out, link.len()))
        };
        assert_eq!(read("Content-Length: 2", b"abc"), Some((b"ab".to_vec(), 1)));
        assert_eq!(read("Content-Length: 4", b"abc"), None);
        assert_eq!(read("Content-Length: +1", b"abc"), None);
        assert_eq!(read("A: b", b"abc"), Some((vec![], 3)));
        assert_eq!(read("Transfer-Encoding: chunked", b"3;x=1\r\nabc\r\nA\r\n0123456789\r\n0\r\nT: x\r\n\r\nGET"), Some((b"abc0123456789".to_vec(), 3)));
        assert_eq!(read("Transfer-Encoding: chunked", b"3\r\nabcd\r\n0\r\n\r\n"), None);
        assert_eq!(read("Transfer-Encoding: chunked", b"3\r\nab"), None);
    }
    #[test]
    fn paths_and_dates() {
        assert_eq!(names("/a//%E4%B8%80%20b/"), Some(vec!["a".into(), "一 b".into()]));
        for bad in ["/../a", "/%2e%2e/a", "/a%2fb", "/%0", "/%zz", "/%00", "/%+1"] {
            assert!(names(bad).is_none(), "{bad}");
        }
        assert_eq!(names(&format!("/{}", encode("一 b&?#"))), Some(vec!["一 b&?#".into()]));
        assert_eq!(date(784_111_777), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!((iso_date(951_782_400), iso_date(1_709_251_199)), ("2000-02-29T00:00:00Z".into(), "2024-02-29T23:59:59Z".into()));
    }
}
