//! Folders for the other devices, as WebDAV, and folders of "serve" as web pages.
use crate::http::{self, answer, begin, date, encode, escape, iso_date, linger, plain, Head};
use crate::{say, serve::{capped, plain_text}, text::L};
use serde_json::{json, Value};
use std::{
    fs, io::{self, Read, Seek, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};

pub const PORT: u16 = 39995;
const PART: &str = ".hahascale-part-";
const FAILED: &str = "500 Internal Server Error";
const NONE: &str = "404 Not Found";
const CONFLICT: &str = "409 Conflict";
const HTML: (&str, &str) = ("Content-Type", "text/html; charset=utf-8");
const XML: (&str, &str) = ("Content-Type", "application/xml; charset=utf-8");

/// A name that every system can show, without a separator.
pub fn good_name(name: &str) -> bool {
    (1..=64).contains(&name.chars().count()) && name.trim() == name && !name.starts_with('.')
        && !name.chars().any(|c| c.is_control() || "/\\:*?\"<>|".contains(c))
}

/// Answers one request about a folder, with the rights of this process. base is the path that leads to it.
pub fn answer_here(mut link: TcpStream, head: &Head, root: &str, base: &str, web: bool) {
    let folder = Folder { root: root.into(), base: base.trim_end_matches('/').into(), web };
    if let Err(Trouble::Status(status)) = folder.serve(head, &mut link) {
        let _ = plain(&mut link, status);
    }
    linger(&mut link);
}

/// The top: a list of the shares.
pub fn list(link: &mut TcpStream, head: &Head, names: &[String]) -> io::Result<()> {
    match head.method.as_str() {
        "OPTIONS" => options(link),
        "PROPFIND" => {
            let mut rows = entry("/", None, "");
            if head.get("depth") != Some("0") {
                rows += &names.iter().map(|n| entry(&format!("/{}/", encode(n)), None, n)).collect::<String>();
            }
            answer(link, "207 Multi-Status", &[XML], multi(&rows).as_bytes())
        }
        "GET" | "HEAD" => {
            let rows: String = names.iter().map(|n| format!("<li><a href=\"/{}/\">{}</a></li>", encode(n), escape(n))).collect();
            page(link, head, "hahascale", &rows)
        }
        _ => plain(link, "403 Forbidden"),
    }
}
fn page(link: &mut TcpStream, head: &Head, title: &str, rows: &str) -> io::Result<()> {
    let body = format!("<!doctype html><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>{0}</title><h1>{0}</h1><ul>{rows}</ul>", escape(title));
    begin(link, "200 OK", &[HTML], body.len() as u64)?;
    if head.method == "HEAD" { Ok(()) } else { link.write_all(body.as_bytes()) }
}
fn options(link: &mut TcpStream) -> io::Result<()> {
    answer(link, "200 OK", &[("DAV", "1, 2"), ("MS-Author-Via", "DAV"),
        ("Allow", "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, COPY, MOVE, PROPFIND, PROPPATCH, LOCK, UNLOCK")], b"")
}
fn multi(rows: &str) -> String {
    format!("<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">{rows}</D:multistatus>")
}
fn entry(href: &str, meta: Option<&fs::Metadata>, name: &str) -> String {
    let mut props = format!("<D:displayname>{}</D:displayname>", escape(name));
    match meta {
        Some(m) if !m.is_dir() => {
            props += &format!("<D:resourcetype/><D:getcontentlength>{}</D:getcontentlength><D:getcontenttype>{}</D:getcontenttype><D:getetag>{}</D:getetag>", m.len(), kind(name), escape(&tag(m)));
        }
        _ => props += "<D:resourcetype><D:collection/></D:resourcetype>",
    }
    if let Some(m) = meta {
        let time = changed(m).0;
        props += &format!("<D:getlastmodified>{}</D:getlastmodified><D:creationdate>{}</D:creationdate>", date(time), iso_date(time));
    }
    props += "<D:supportedlock><D:lockentry><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock>";
    format!("<D:response><D:href>{href}</D:href><D:propstat><D:prop>{props}</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>")
}
/// Seconds and the rest since 1970.
fn changed(m: &fs::Metadata) -> (i64, u32) {
    m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or((0, 0), |d| (d.as_secs() as i64, d.subsec_nanos()))
}
fn tag(m: &fs::Metadata) -> String {
    #[cfg(unix)]
    let number = std::os::unix::fs::MetadataExt::ino(m);
    #[cfg(not(unix))]
    let number = 0;
    let (time, rest) = changed(m);
    format!("\"{number:x}-{:x}-{:x}\"", m.len(), time * 1_000_000_000 + i64::from(rest))
}
/// Whether Windows takes this as one name in a folder. A colon would open another
/// stream or drive, and the names of devices are no files.
fn windows_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or_default().trim_end().to_lowercase();
    let numbered = ["com", "lpt"].iter().any(|p| stem.strip_prefix(p).is_some_and(|n| n.chars().count() == 1 && "0123456789¹²³".contains(n)));
    !numbered && !["con", "prn", "aux", "nul", "conin$", "conout$"].contains(&&*stem) && !name.ends_with(['.', ' '])
        && !name.chars().any(|c| c.is_control() || "\\:*?\"<>|".contains(c))
}
fn kind(name: &str) -> &'static str {
    match name.rsplit_once('.').map(|n| n.1.to_lowercase()).as_deref() {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("txt" | "md" | "log") => "text/plain; charset=utf-8",
        Some("json") => "application/json",
        Some("xml") => "application/xml",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("pdf") => "application/pdf",
        Some("wasm") => "application/wasm",
        Some("woff2") => "font/woff2",
        Some("mp4") => "video/mp4",
        Some("webm") => "video/webm",
        Some("mp3") => "audio/mpeg",
        _ => "application/octet-stream",
    }
}

enum Trouble {
    Status(&'static str),
    /// The connection itself failed.
    Link,
}
impl From<&'static str> for Trouble {
    fn from(status: &'static str) -> Self {
        Self::Status(status)
    }
}
fn trouble(e: &io::Error) -> Trouble {
    Trouble::Status(match e.kind() {
        io::ErrorKind::NotFound => NONE,
        io::ErrorKind::PermissionDenied => "403 Forbidden",
        io::ErrorKind::StorageFull => "507 Insufficient Storage",
        _ => FAILED,
    })
}
type Done = Result<(), Trouble>;
fn sent(result: io::Result<()>) -> Done {
    result.map_err(|_| Trouble::Link)
}

struct Folder {
    root: PathBuf,
    base: String,
    /// Read only, with index.html.
    web: bool,
}
impl Folder {
    /// The place that a path means. Its folder exists and is inside the root, also through links.
    fn place(&self, path: &str) -> Result<PathBuf, Trouble> {
        let rest = path.strip_prefix(&self.base).filter(|r| r.is_empty() || r.starts_with('/')).ok_or(NONE)?;
        let names = http::names(rest).ok_or("400 Bad Request")?;
        if cfg!(windows) && !names.iter().all(|n| windows_name(n)) {
            return Err("400 Bad Request".into());
        }
        let root = fs::canonicalize(&self.root).map_err(|e| trouble(&e))?;
        let Some((last, folders)) = names.split_last() else { return Ok(root) };
        if names.iter().any(|n| n.starts_with(PART)) {
            return Err(NONE.into());
        }
        let parent = folders.iter().fold(root.clone(), |p, n| p.join(n));
        let parent = fs::canonicalize(parent).map_err(|e| if self.web { trouble(&e) } else { CONFLICT.into() })?;
        let path = parent.join(last);
        let real = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        let hanging = !real.exists() && path.symlink_metadata().is_ok();
        if !parent.starts_with(&root) || !real.starts_with(&root) || hanging {
            return Err("403 Forbidden".into());
        }
        Ok(path)
    }
    fn serve(&self, head: &Head, link: &mut TcpStream) -> Done {
        let path = self.place(head.path());
        match head.method.as_str() {
            "GET" | "HEAD" => self.get(head, link, &path?),
            _ if self.web => Err("405 Method Not Allowed".into()),
            "OPTIONS" => sent(options(link)),
            "PROPFIND" => self.list(head, link, &path?),
            "PUT" => put(head, link, &path?),
            "MKCOL" => {
                let path = path?;
                if path.exists() {
                    return Err("405 Method Not Allowed".into());
                }
                fs::create_dir(path).map_err(|e| trouble(&e))?;
                sent(answer(link, "201 Created", &[], b""))
            }
            "DELETE" => {
                self.remove(&path?)?;
                sent(begin(link, "204 No Content", &[], 0))
            }
            name @ ("COPY" | "MOVE") => self.carry(head, link, &path?, name == "MOVE"),
            "LOCK" => {
                let token = format!("opaquelocktoken:{}", http::token().ok_or(FAILED)?);
                let path = path?;
                let fresh = !path.exists();
                if fresh {
                    fs::File::create_new(&path).map_err(|e| trouble(&e))?;
                }
                let body = format!("<?xml version=\"1.0\" encoding=\"utf-8\"?><D:prop xmlns:D=\"DAV:\"><D:lockdiscovery><D:activelock><D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope><D:depth>infinity</D:depth><D:timeout>Second-3600</D:timeout><D:locktoken><D:href>{token}</D:href></D:locktoken></D:activelock></D:lockdiscovery></D:prop>");
                sent(answer(link, if fresh { "201 Created" } else { "200 OK" }, &[XML, ("Lock-Token", &format!("<{token}>"))], body.as_bytes()))
            }
            "UNLOCK" => sent(begin(link, "204 No Content", &[], 0)),
            // Windows sets times this way and gives up on a refusal.
            "PROPPATCH" => {
                path?;
                let row = format!("<D:response><D:href>{}</D:href><D:propstat><D:prop/><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>", escape(head.path()));
                sent(answer(link, "207 Multi-Status", &[XML], multi(&row).as_bytes()))
            }
            _ => Err("405 Method Not Allowed".into()),
        }
    }
    fn rows(path: &Path) -> Result<Vec<(String, fs::Metadata)>, Trouble> {
        let found = fs::read_dir(path).map_err(|e| trouble(&e))?.flatten();
        // Links that lead nowhere are left out, as are unfinished files.
        let mut rows: Vec<_> = found.filter_map(|e| Some((e.file_name().into_string().ok().filter(|n| !n.starts_with(PART))?, fs::metadata(e.path()).ok()?))).collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(rows)
    }
    fn list(&self, head: &Head, link: &mut TcpStream, path: &Path) -> Done {
        let meta = fs::metadata(path).map_err(|e| trouble(&e))?;
        let here = head.path().trim_end_matches('/');
        let href = escape(here) + if meta.is_dir() { "/" } else { "" };
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let mut rows = entry(&href, Some(&meta), &name);
        if meta.is_dir() && head.get("depth") != Some("0") {
            for (name, m) in Self::rows(path)? {
                rows += &entry(&format!("{href}{}{}", encode(&name), if m.is_dir() { "/" } else { "" }), Some(&m), &name);
            }
        }
        sent(answer(link, "207 Multi-Status", &[XML], multi(&rows).as_bytes()))
    }
    fn get(&self, head: &Head, link: &mut TcpStream, path: &Path) -> Done {
        let meta = fs::metadata(path).map_err(|e| trouble(&e))?;
        if meta.is_dir() {
            if !head.path().ends_with('/') {
                return sent(answer(link, "301 Moved Permanently", &[("Location", &format!("{}/", head.path()))], b""));
            }
            let index = path.join("index.html");
            if self.web && index.is_file() {
                return self.get(head, link, &self.place(&format!("{}index.html", head.path()))?);
            }
            let rows: String = Self::rows(path)?.iter().map(|(n, m)| {
                let end = if m.is_dir() { "/" } else { "" };
                format!("<li><a href=\"./{}{end}\">{}{end}</a></li>", encode(n), escape(n))
            }).collect();
            return sent(page(link, head, &path.file_name().unwrap_or_default().to_string_lossy(), &rows));
        }
        if !meta.is_file() {
            return Err("403 Forbidden".into()); // A pipe would never answer.
        }
        let mut file = fs::File::open(path).map_err(|e| trouble(&e))?;
        let (size, tag, time) = (meta.len(), tag(&meta), date(changed(&meta).0));
        if head.get("if-none-match") == Some(&tag) {
            return sent(begin(link, "304 Not Modified", &[("ETag", &tag)], 0));
        }
        let asked = head.get("range").filter(|_| head.get("if-range").is_none_or(|v| v == tag)).and_then(|r| range(r, size));
        let (from, to) = match asked {
            Some(Err(())) => return sent(answer(link, "416 Range Not Satisfiable", &[("Content-Range", &format!("bytes */{size}"))], b"")),
            Some(Ok(part)) => part,
            None => (0, size),
        };
        file.seek(io::SeekFrom::Start(from)).map_err(|e| trouble(&e))?;
        let part = format!("bytes {from}-{}/{size}", to.max(1) - 1);
        let mut lines = vec![("Content-Type", kind(&path.to_string_lossy())), ("ETag", &tag), ("Last-Modified", &time), ("Accept-Ranges", "bytes")];
        if asked.is_some() {
            lines.push(("Content-Range", &part));
        }
        sent(begin(link, if asked.is_some() { "206 Partial Content" } else { "200 OK" }, &lines, to - from))?;
        if head.method == "HEAD" {
            return Ok(());
        }
        sent(io::copy(&mut file.take(to - from), link).map(drop))
    }
    fn remove(&self, path: &Path) -> Done {
        if fs::canonicalize(&self.root).is_ok_and(|r| r == path) {
            return Err("403 Forbidden".into());
        }
        let meta = path.symlink_metadata().map_err(|e| trouble(&e))?;
        if meta.is_dir() { fs::remove_dir_all(path) } else { fs::remove_file(path) }.map_err(|e| trouble(&e))
    }
    fn carry(&self, head: &Head, link: &mut TcpStream, from: &Path, away: bool) -> Done {
        let target = head.get("destination").ok_or("400 Bad Request")?;
        // An address or only a path.
        let target = target.split_once("://").map_or(target, |(_, rest)| rest.find('/').map_or("/", |at| &rest[at..]));
        let to = self.place(target)?;
        fs::metadata(from).map_err(|e| trouble(&e))?;
        let (old, new) = (own_name(from), own_name(&to));
        if old == new && away && from != to {
            // Only other letters of the same name, so there is nothing to replace.
            fs::rename(from, &to).map_err(|e| trouble(&e))?;
            return sent(answer(link, "201 Created", &[], b""));
        }
        if new.starts_with(&old) || old.starts_with(&new) {
            return Err("403 Forbidden".into());
        }
        let taken = to.exists();
        if taken {
            if head.get("overwrite") == Some("F") {
                return Err("412 Precondition Failed".into());
            }
            self.remove(&to)?;
        }
        let moved = away && fs::rename(from, &to).is_ok();
        if !moved {
            let deep = head.get("depth") != Some("0") || away;
            copy(from, &to, deep).map_err(|e| trouble(&e))?;
            if away {
                self.remove(from)?;
            }
        }
        sent(if taken { begin(link, "204 No Content", &[], 0) } else { answer(link, "201 Created", &[], b"") })
    }
}
/// The same for every way to write a path from [`Folder::place`]. Windows ignores the case of a name and knows short ones.
fn own_name(path: &Path) -> PathBuf {
    if !cfg!(windows) {
        return path.into();
    }
    // A link is not the same as its target.
    let link = path.symlink_metadata().is_ok_and(|m| m.is_symlink());
    fs::canonicalize(path).ok().filter(|_| !link)
        .unwrap_or_else(|| path.with_file_name(path.file_name().unwrap_or_default().to_string_lossy().to_lowercase()))
}
fn copy(from: &Path, to: &Path, deep: bool) -> io::Result<()> {
    let meta = from.symlink_metadata()?;
    if meta.is_dir() {
        fs::create_dir(to)?;
        for one in fs::read_dir(from)?.flatten().filter(|_| deep) {
            copy(&one.path(), &to.join(one.file_name()), true)?;
        }
        Ok(())
    } else if meta.is_symlink() {
        #[cfg(unix)]
        std::os::unix::fs::symlink(fs::read_link(from)?, to)?;
        // Making one needs special rights on Windows, so it is left out there.
        Ok(())
    } else if meta.is_file() {
        fs::copy(from, to).map(drop)
    } else {
        Ok(())
    }
}
/// The old file stays until the new one is complete.
fn put(head: &Head, link: &mut TcpStream, path: &Path) -> Done {
    let old = fs::metadata(path).ok();
    if old.as_ref().is_some_and(|m| !m.is_file()) || head.get("content-range").is_some() {
        return Err(CONFLICT.into());
    }
    if head.get("expect").is_some() {
        sent(link.write_all(b"HTTP/1.1 100 Continue\r\n\r\n"))?;
    }
    let temp = path.with_file_name(format!("{PART}{}", http::token().ok_or(FAILED)?));
    // A link inside the folder keeps pointing to its file.
    let real = fs::canonicalize(path).unwrap_or_else(|_| path.into());
    let store = |link: &mut TcpStream| -> io::Result<()> {
        let mut options = fs::OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            options.mode(old.as_ref().map_or(0o666, |m| m.permissions().mode() & 0o777));
        }
        let mut file = options.write(true).create_new(true).open(&temp)?;
        let mut body = head.body(link).ok_or(io::ErrorKind::InvalidData)?;
        io::copy(&mut body, &mut file)?;
        file.sync_all()?;
        drop(file); // Windows cannot rename an open file.
        fs::rename(&temp, &real)
    };
    store(link).map_err(|e| {
        let _ = fs::remove_file(&temp);
        trouble(&e)
    })?;
    sent(if old.is_some() { begin(link, "204 No Content", &[], 0) } else { answer(link, "201 Created", &[], b"") })
}
/// First byte and the one after the last. None for a form that is ignored.
fn range(value: &str, size: u64) -> Option<Result<(u64, u64), ()>> {
    let (from, to) = value.strip_prefix("bytes=")?.split_once('-')?;
    let number = |v: &str| v.trim().parse::<u64>().ok();
    let part = match (from.trim().is_empty(), to.trim().is_empty()) {
        (true, _) => (size.saturating_sub(number(to)?), size),
        (false, true) => (number(from)?, size),
        (false, false) => (number(from)?, number(to)?.saturating_add(1).min(size)),
    };
    Some(if part.0 < part.1 { Ok(part) } else { Err(()) })
}

/// Name to folder. The client may keep more beside "path".
pub type Shares = serde_json::Map<String, Value>;
/// One change of the shares. uid is the user who asks, on systems where that is not the user of the client.
pub fn change(shares: &mut Shares, request: &Value, uid: Option<u32>) -> Result<(), String> {
    let name = request["name"].as_str().unwrap_or_default();
    let missing = || say!("没有这个共享：{}", "No such share: {}", name);
    let mine = |row: &Value| uid.is_none_or(|uid| uid == 0 || row["uid"] == uid);
    if shares.get(name).is_some_and(|row| !mine(row)) {
        return Err(L("这是其他用户的共享，请加 sudo。", "Another user shares this. Use sudo.").into());
    }
    if request["remove"] == true {
        shares.remove(name).ok_or_else(missing)?;
    } else if let Some(new) = request["rename"].as_str() {
        if !good_name(new) || shares.contains_key(new) {
            return Err(say!("名称无效或已存在：{}", "This name is invalid or taken: {}", new));
        }
        let row = shares.remove(name).ok_or_else(missing)?;
        shares.insert(new.into(), row);
    } else {
        if !good_name(name) {
            return Err(L("共享名最多 64 个字符，不能以点开头，也不能含有 / \\ : * ? \" < > |。", "A share name has up to 64 characters, no dot at the start, and none of / \\ : * ? \" < > |.").into());
        }
        let path = request["path"].as_str().filter(|p| Path::new(p).is_absolute());
        let Some(path) = path.filter(|_| shares.len() < 64) else { return Err(L("参数无效。", "Invalid arguments.").into()) };
        let owner = uid.map(|uid| request["owner"].as_u64().and_then(|u| u32::try_from(u).ok()).filter(|_| uid == 0).unwrap_or(uid));
        shares.insert(name.into(), owner.map_or_else(|| json!({"path": path}), |owner| json!({"path": path, "uid": owner})));
    }
    Ok(())
}
/// Every share as the user center shows it.
pub fn items(shares: &Shares) -> Vec<Value> {
    let shown = |(name, row): (&String, &Value)| {
        let path = row["path"].as_str().filter(|p| plain_text(p, 1024) && plain_text(name, 64))?;
        Some(json!({"name": name, "path": path}))
    };
    capped(shares.iter().filter_map(shown).collect())
}
/// The items of a wanted list that are not there yet, for a question to the user.
pub fn added(shares: &Shares, wanted: &[Value]) -> Vec<String> {
    let known = items(shares);
    wanted.iter().filter(|v| !known.contains(v)).map(|v| format!("{} → {}", v["name"].as_str().unwrap_or_default(), v["path"].as_str().unwrap_or_default())).collect()
}
/// The shares that have these items. Those that are not in [`items`] stay.
pub fn wanted(shares: &Shares, list: &[Value], uid: Option<u32>) -> Result<Shares, String> {
    let mut new = shares.clone();
    let known = items(shares);
    for old in known.iter().filter(|v| !list.contains(v)) {
        new.remove(old["name"].as_str().unwrap_or_default());
    }
    for item in list.iter().filter(|v| !known.contains(v)) {
        let path = item["path"].as_str().unwrap_or_default();
        if !Path::new(path).is_absolute() || !Path::new(path).is_dir() {
            return Err(say!("文件夹不存在：{}", "No such folder: {}", path));
        }
        change(&mut new, &json!({"name": item["name"], "path": path}), uid)?;
    }
    Ok(new)
}
/// One request for a share, or for the list of them. folder gets the request, the share and the path that leads to it.
pub fn door(mut link: TcpStream, shares: &Shares, folder: impl FnOnce(TcpStream, &Head, &Value, &str)) {
    let Some(head) = http::head(&mut link) else { return };
    if !http::known_host(&head) {
        let _ = plain(&mut link, "403 Forbidden");
        return linger(&mut link);
    }
    let first = http::names(head.path()).and_then(|n| n.into_iter().next());
    let row = first.as_ref().and_then(|n| shares.get(n));
    let done = match (first, row) {
        (None, _) => list(&mut link, &head, &shares.keys().cloned().collect::<Vec<_>>()),
        (Some(_), None) => plain(&mut link, NONE),
        (Some(_), Some(row)) => {
            // As the client wrote it, so that the rest of the path fits.
            let base = head.path().trim_start_matches('/').split('/').next().unwrap_or_default();
            return folder(link, &head, row, &format!("/{base}"));
        }
    };
    if done.is_ok() {
        linger(&mut link);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpListener, thread};
    fn ask(folder: &Path, web: bool, request: &str) -> String {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let place = server.local_addr().unwrap();
        let folder = Folder { root: folder.into(), base: "/s".into(), web };
        let worker = thread::spawn(move || {
            let mut link = server.accept().unwrap().0;
            let head = http::head(&mut link).unwrap();
            if let Err(Trouble::Status(status)) = folder.serve(&head, &mut link) {
                plain(&mut link, status).unwrap();
            }
            linger(&mut link);
        });
        let mut link = TcpStream::connect(place).unwrap();
        link.write_all(request.as_bytes()).unwrap();
        let mut out = String::new();
        link.read_to_string(&mut out).unwrap();
        drop(link);
        worker.join().unwrap();
        out
    }
    #[test]
    fn shares_change_one_by_one_or_as_a_list() {
        let here = std::env::temp_dir().to_string_lossy().trim_end_matches(['/', '\\']).to_string();
        let mut all = Shares::new();
        change(&mut all, &json!({"name": "a", "path": here}), Some(7)).unwrap();
        assert_eq!(all["a"]["uid"], 7);
        assert!(change(&mut all, &json!({"name": "a", "remove": true}), Some(8)).is_err() && change(&mut all, &json!({"name": "a/b", "path": here}), None).is_err());
        let list = [json!({"name": "a", "path": here}), json!({"name": "b", "path": here})];
        assert_eq!(added(&all, &list).len(), 1);
        let new = wanted(&all, &list, None).unwrap();
        assert!(new["a"]["uid"] == 7 && new["b"].get("uid").is_none() && items(&new) == list);
        assert!(wanted(&new, &[], None).unwrap().is_empty());
        assert!(wanted(&all, &[json!({"name": "c", "path": format!("{here}/none-such")})], None).is_err());
        change(&mut all, &json!({"name": "a", "rename": "z"}), Some(0)).unwrap();
        assert!(all.contains_key("z"));
    }
    #[test]
    fn webdav() {
        let root = std::env::temp_dir().join(format!("haha-{}", http::token().unwrap()));
        fs::create_dir(&root).unwrap();
        let send = |line: &str, more: &str, body: &str| {
            let out = ask(&root, false, &format!("{line} HTTP/1.1\r\n{more}Content-Length: {}\r\n\r\n{body}", body.len()));
            (out[9..12].to_string(), out)
        };
        let code = |line: &str, more: &str| send(line, more, "").0;
        assert_eq!(send("PUT /s/a%20%E4%B8%80.txt", "", "hello").0, "201");
        assert_eq!(send("PUT /s/a%20%E4%B8%80.txt", "", "hello2").0, "204");
        assert_eq!(fs::read(root.join("a 一.txt")).unwrap(), b"hello2");
        assert!(send("GET /s/a%20%E4%B8%80.txt", "Range: bytes=1-2\r\n", "").1.ends_with("\r\n\r\nel"));
        assert_eq!((code("MKCOL /s/d", ""), code("MKCOL /s/d", ""), code("MKCOL /s/x/y", "")), ("201".into(), "405".into(), "409".into()));
        assert_eq!(code("MOVE /s/a%20%E4%B8%80.txt", "Destination: http://h:1/s/d/b\r\n"), "201");
        assert_eq!(code("COPY /s/d", "Destination: /s/e\r\n"), "201");
        assert_eq!(code("COPY /s/d", "Destination: /s/e\r\nOverwrite: F\r\n"), "412");
        assert_eq!(code("COPY /s/d", "Destination: /s/d/f\r\n"), "403");
        let (status, out) = send("PROPFIND /s/", "Depth: 1\r\n", "");
        assert!(status == "207" && out.contains("<D:href>/s/d/</D:href>") && out.contains("<D:href>/s/e/</D:href>"), "{out}");
        assert_eq!((code("DELETE /s/e", ""), code("DELETE /s/e", ""), code("DELETE /s/", "")), ("204".into(), "404".into(), "403".into()));
        assert_eq!((code("LOCK /s/d/b", ""), code("PROPPATCH /s/d/b", "")), ("200".into(), "207".into()));
        // Nothing outside, not even through a link.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc", root.join("etc")).unwrap();
            std::os::unix::fs::symlink("/tmp/haha-none", root.join("gone")).unwrap();
            for line in ["GET /s/etc/passwd", "GET /s/etc/", "PUT /s/etc/x", "PUT /s/gone", "PROPFIND /s/etc"] {
                assert_eq!(code(line, ""), "403", "{line}");
            }
        }
        #[cfg(windows)]
        for line in ["GET /s/c:", "PUT /s/a:b", "GET /s/d%5C..%5Cx", "PUT /s/nul", "PUT /s/com1.txt", "PUT /s/x.", "GET /s/d/C:%5CWindows"] {
            assert_eq!(code(line, ""), "400", "{line}");
        }
        assert_eq!((code("GET /s/../x", ""), code("GET /other", "")), ("400".into(), "404".into()));
        assert_eq!(ask(&root, true, "PUT /s/x HTTP/1.1\r\n\r\n")[9..12], *"405");
        fs::write(root.join("index.html"), "<p>").unwrap();
        assert!(ask(&root, true, "GET /s/ HTTP/1.1\r\n\r\n").ends_with("<p>"));
        assert!(ask(&root, true, "GET /s HTTP/1.1\r\n\r\n").contains("Location: /s/\r\n"));
        fs::remove_dir_all(root).unwrap();
    }
    /// Windows takes other letters of a name as the same file.
    #[cfg(windows)]
    fn other_case(test: impl FnOnce(&Path, &dyn Fn(&str, &str) -> String)) {
        let root = std::env::temp_dir().join(format!("haha-{}", http::token().unwrap()));
        fs::create_dir_all(root.join("Docs/in")).unwrap();
        fs::write(root.join("Docs/in/a.txt"), "hello").unwrap();
        test(&root, &|line, more| ask(&root, false, &format!("{line} HTTP/1.1\r\n{more}\r\n"))[9..12].to_string());
        fs::remove_dir_all(root).unwrap();
    }
    #[cfg(windows)]
    fn names_in(path: &Path) -> Vec<String> {
        fs::read_dir(path).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect()
    }
    #[cfg(windows)]
    #[test]
    fn other_case_of_a_file() {
        other_case(|root, code| {
            let folder = root.join("Docs/in");
            assert_eq!(code("MOVE /s/docs/in/a.txt", "Destination: /s/Docs/in/A.txt\r\n"), "201");
            assert_eq!((names_in(&folder), fs::read(folder.join("A.txt")).unwrap()), (vec!["A.txt".into()], b"hello".to_vec()));
            assert_eq!(code("MOVE /s/Docs/in/A.txt", "Destination: /s/Docs/in/a.TXT\r\nOverwrite: F\r\n"), "201");
            assert_eq!(code("COPY /s/Docs/in/a.txt", "Destination: /s/Docs/in/A.txt\r\n"), "403");
            assert_eq!((names_in(&folder), fs::read(folder.join("a.txt")).unwrap()), (vec!["a.TXT".into()], b"hello".to_vec()));
        });
    }
    #[cfg(windows)]
    #[test]
    fn other_case_of_a_folder() {
        other_case(|root, code| {
            assert_eq!(code("MOVE /s/Docs", "Destination: /s/DOCS\r\n"), "201");
            assert_eq!((names_in(root), fs::read(root.join("DOCS/in/a.txt")).unwrap()), (vec!["DOCS".into()], b"hello".to_vec()));
            for (line, to) in [("COPY /s/DOCS", "docs"), ("COPY /s/docs", "DOCS/x"), ("MOVE /s/docs", "DOCS/x"), ("MOVE /s/docs", "Docs/new"), ("MOVE /s/DOCS/in", "docs"), ("MOVE /s/docs/IN/a.txt", "Docs/iN")] {
                assert_eq!(code(line, &format!("Destination: /s/{to}\r\n")), "403", "{line} {to}");
            }
            assert_eq!((names_in(root), names_in(&root.join("DOCS")), fs::read(root.join("DOCS/in/a.txt")).unwrap()), (vec!["DOCS".into()], vec!["in".into()], b"hello".to_vec()));
        });
    }
    #[cfg(windows)]
    #[test]
    fn other_case_of_a_link() {
        other_case(|root, code| {
            let made = std::process::Command::new("cmd").args(["/c", "mklink", "/J", "link", "Docs"]).current_dir(root).output().unwrap();
            assert!(made.status.success());
            assert_eq!(code("MOVE /s/link", "Destination: /s/LINK\r\n"), "201");
            assert!(names_in(root).contains(&"LINK".into()) && root.join("LINK").symlink_metadata().unwrap().is_symlink());
            assert_eq!(fs::read(root.join("LINK/in/a.txt")).unwrap(), b"hello");
        });
    }
    #[test]
    fn ranges() {
        assert_eq!((range("bytes=0-", 5), range("bytes=-2", 5), range("bytes=1-99", 5)), (Some(Ok((0, 5))), Some(Ok((3, 5))), Some(Ok((1, 5)))));
        assert_eq!((range("bytes=5-", 5), range("x=1-2", 5), range("bytes=1-2,4-5", 9)), (Some(Err(())), None, None));
    }
    #[test]
    fn names_of_shares() {
        assert!(windows_name("照片 2.txt") && windows_name("console") && !windows_name("Con.txt") && !windows_name("LPT9") && !windows_name("a:b"));
        assert!(good_name("照片 2") && !good_name("a/b") && !good_name("") && !good_name(".x") && !good_name("a:b"));
    }
}
