//! Controller operations scoped to one interactive login. Tokens are never CLI arguments.
use super::{hex, invalid, now, slot, stopping, text, ORIGIN, OS};
use hahascale_runtime::{request, Grant, Response};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    io,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

pub struct Account {
    pub id: String,
    pub owner: String,
    cookie: String,
}
#[derive(Clone)]
pub struct Ticket {
    pub token: String,
    pub id: String,
    pub ip: String,
    pub slot: u16,
}
pub struct Directory {
    pub own: Vec<u16>,
    pub guests: Vec<Grant>,
    pub fetched: u64,
}
pub const MAX_AGE: u64 = 90_000;

pub fn retryable(e: &io::Error) -> bool {
    use io::ErrorKind::*;
    matches!(
        e.kind(),
        TimedOut
            | ConnectionAborted
            | ConnectionReset
            | ConnectionRefused
            | NotConnected
            | UnexpectedEof
            | BrokenPipe
            | HostUnreachable
            | NetworkUnreachable
            | NetworkDown
            | AddrNotAvailable
    )
}
fn status(code: u16) -> io::Error {
    io::Error::from(match code {
        408 | 500 | 502..=504 => io::ErrorKind::TimedOut,
        404 => io::ErrorKind::NotFound,
        _ => io::ErrorKind::PermissionDenied,
    })
}
fn field<'a>(v: &'a Value, key: &str) -> io::Result<&'a str> {
    v[key].as_str().ok_or_else(invalid)
}
fn check(body: &Value) -> io::Result<()> {
    if !body.is_object()
        || body.get("error").is_some()
        || body.get("ok").is_some_and(|x| x != true)
        || body["demo"] == true
    {
        return Err(invalid());
    }
    Ok(())
}
impl Ticket {
    fn request(installation: &str, key: &str) -> io::Result<Value> {
        if !hex(installation, 64) {
            return Err(invalid());
        }
        Ok(json!({
            "installation": installation,
            "os": OS,
            "name": format!("{OS} Exit {}", &installation[..6]),
            "clientVersion": env!("CARGO_PKG_VERSION"),
            "meshIPv6": true,
            "publicKey": key,
        }))
    }
    pub fn parse(v: &Value) -> io::Result<Self> {
        if v["ok"] != true || v["mtu"] != 1280 {
            return Err(invalid());
        }
        let (token, id, ip) = (field(v, "token")?, field(v, "id")?, field(v, "ip")?);
        if !hex(token, 64) || !hex(id, 24) {
            return Err(invalid());
        }
        Ok(Self {
            token: token.into(),
            id: id.into(),
            ip: ip.into(),
            slot: slot(ip)?,
        })
    }
    pub fn verify(&self, other: &Self) -> io::Result<()> {
        if self.id != other.id || self.ip != other.ip {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
}

fn browser_prompt(v: &Value) -> io::Result<(&str, Duration)> {
    check(v)?;
    let code = field(v, "userCode")?;
    let seconds = v["expiresIn"].as_u64().ok_or_else(invalid)?;
    if v["ok"] != true
        || !(1..=300).contains(&seconds)
        || v["interval"] != 3
        || code.len() != 9
        || !code.bytes().enumerate().all(|(i, c)| {
            if i == 4 {
                c == b'-'
            } else {
                c.is_ascii_uppercase() || c.is_ascii_digit()
            }
        })
    {
        return Err(invalid());
    }
    Ok((code, Duration::from_secs(seconds)))
}

fn device_name() -> String {
    let name = if cfg!(windows) {
        std::env::var("COMPUTERNAME").ok()
    } else {
        std::fs::read_to_string("/etc/hostname").ok()
    };
    let name = name.as_deref().unwrap_or("").trim();
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
    {
        return format!("{OS} Exit");
    }
    name.chars().take(60).collect()
}

impl Account {
    pub fn login(name: &str, password: String) -> io::Result<Self> {
        if !(2..=24).contains(&name.chars().count())
            || name.chars().any(char::is_control)
            || password.encode_utf16().count() < 6
        {
            return Err(invalid());
        }
        let mut body = json!({"username":name});
        body["password"] = Value::String(password);
        let reply = request(ORIGIN, OS, "login", Some(&body), "", "")?;
        drop(body);
        Self::accept(reply, Some(name))
    }
    fn accept(reply: Response, name: Option<&str>) -> io::Result<Self> {
        if reply.status != 200 {
            return Err(status(reply.status));
        }
        let v = reply.data;
        check(&v)?;
        let id = field(&v["user"], "id")?;
        let owner = field(&v["user"], "username")?;
        if !hex(id, 24)
            || !(2..=24).contains(&owner.chars().count())
            || owner.chars().any(char::is_control)
            || name.is_some_and(|name| owner.to_lowercase() != name.to_lowercase())
            || (name.is_none() && v["status"] != "approved")
        {
            return Err(invalid());
        }
        let api = Self {
            id: id.into(),
            owner: owner.into(),
            cookie: reply.cookie.ok_or_else(invalid)?,
        };
        if v["tunnelVersion"] != 1 {
            let _ = api.logout();
            return Err(invalid());
        }
        Ok(api)
    }
    pub fn browser_login() -> io::Result<Self> {
        let started = Instant::now();
        let start = json!({"deviceName": device_name()});
        let reply = request(ORIGIN, OS, "device-login/start", Some(&start), "", "")?;
        if reply.status != 200 {
            return Err(status(reply.status));
        }
        let secret = field(&reply.data, "deviceCode")?;
        if !hex(secret, 64) {
            return Err(invalid());
        }
        let body = json!({"deviceCode": secret});
        let result = Self::poll_browser(&reply.data, started, &body);
        if result.is_err() {
            let _ = request(ORIGIN, OS, "device-login/cancel", Some(&body), "", "");
        }
        result
    }
    fn poll_browser(start: &Value, started: Instant, body: &Value) -> io::Result<Self> {
        let (code, duration) = browser_prompt(start)?;
        let deadline = started + duration;
        if !stopping() {
            println!("{ORIGIN}/user/#/device  {code}  ({} s)", duration.as_secs());
            println!("{}", text(
                "在浏览器输入此码并确认，请勿分享。按 Ctrl+C 取消。",
                "Enter this code in your browser and approve. Keep it private. Press Ctrl+C to cancel."
            ));
        }
        loop {
            let poll_at = (Instant::now() + Duration::from_secs(3)).min(deadline);
            while !stopping() && Instant::now() < poll_at {
                std::thread::sleep(Duration::from_millis(100));
            }
            if stopping() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let reply = request(ORIGIN, OS, "device-login/poll", Some(body), "", "")?;
            if reply.status != 200 {
                return Err(status(reply.status));
            }
            check(&reply.data)?;
            match field(&reply.data, "status")? {
                "pending" => continue,
                "denied" => return Err(io::ErrorKind::PermissionDenied.into()),
                "expired" => return Err(io::ErrorKind::TimedOut.into()),
                "approved" => {
                    let api = Self::accept(reply, None)?;
                    if Instant::now() >= deadline || stopping() {
                        let _ = api.logout();
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    return Ok(api);
                }
                _ => return Err(invalid()),
            }
        }
    }
    fn api(&self, path: &str, body: Option<&Value>) -> io::Result<Value> {
        let reply = request(ORIGIN, OS, path, body, &self.cookie, &self.id)?;
        if reply.status != 200 {
            return Err(status(reply.status));
        }
        check(&reply.data)?;
        Ok(reply.data)
    }
    pub fn set_login_days(&self, days: u16) -> io::Result<()> {
        let reply = self.api("settings/general", Some(&json!({"sessionLoginDays": days})))?;
        if reply["ok"] != true || reply["sessionLoginDays"] != days {
            return Err(invalid());
        }
        Ok(())
    }
    pub fn logout(&self) -> io::Result<()> {
        if self.api("logout", Some(&json!({})))?["ok"] != true {
            return Err(invalid());
        }
        Ok(())
    }
    pub fn ticket(&self, installation: &str, key: &str) -> io::Result<Ticket> {
        let request = Ticket::request(installation, key)?;
        Ticket::parse(&self.api("tunnel/ticket", Some(&request))?)
    }
    pub fn directory(&self, ticket: &Ticket) -> io::Result<Directory> {
        let fetched = now();
        let own = self.own(&self.api("devices", None)?, ticket)?;
        let uri = format!("tunnel/exit-peers?deviceId={}", ticket.id);
        let guests = match self.api(&uri, None) {
            Ok(v) => guests(&v, ticket.slot, &own)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => vec![],
            Err(e) => return Err(e),
        };
        if now().saturating_sub(fetched) >= MAX_AGE {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(Directory {
            own,
            guests,
            fetched,
        })
    }
    fn own(&self, v: &Value, ticket: &Ticket) -> io::Result<Vec<u16>> {
        let mut peers = BTreeSet::new();
        for row in v["devices"].as_array().ok_or_else(invalid)? {
            if row["tunnel"] != true
                || row["owner"] != self.owner
                || row["shared"] != false
                || row.get("ownerId").is_some_and(|id| id != &self.id)
                || [
                    "blocked",
                    "adminBlocked",
                    "accountDisabled",
                    "pendingApproval",
                ]
                .iter()
                .any(|&k| row.get(k).is_some_and(|v| v != false))
            {
                continue;
            }
            let peer = slot(field(row, "ip")?)?;
            if !hex(field(row, "id")?, 24)
                || (peer == ticket.slot) != (row["id"] == ticket.id)
                || !peers.insert(peer)
                || peers.len() > 64
            {
                return Err(invalid());
            }
        }
        if !peers.remove(&ticket.slot) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(peers.into_iter().collect())
    }
}

fn guests(v: &Value, local: u16, own: &[u16]) -> io::Result<Vec<Grant>> {
    let rows = v["clients"].as_array().ok_or_else(invalid)?;
    if rows.len() > 1024 {
        return Err(invalid());
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let elapsed = now();
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid())?
        .as_millis() as i128;
    for row in rows {
        let peer = slot(field(row, "ip")?)?;
        let id = field(row, "shareId")?;
        let version = row["version"]
            .as_u64()
            .filter(|n| *n > 0)
            .ok_or_else(invalid)?;
        if !hex(id, 24) || peer == local || own.contains(&peer) || !seen.insert(peer) {
            return Err(invalid());
        }
        let until = match row.get("accessUntil") {
            Some(Value::Null) => 0,
            Some(Value::String(text)) if text.ends_with('Z') => {
                let time = OffsetDateTime::parse(text, &Rfc3339)
                    .map_err(|_| invalid())?
                    .unix_timestamp_nanos()
                    / 1_000_000;
                if time <= wall {
                    continue;
                }
                elapsed
                    .checked_add((time - wall).try_into().map_err(|_| invalid())?)
                    .ok_or_else(invalid)?
            }
            _ => return Err(invalid()),
        };
        out.push(Grant {
            slot: peer,
            id: id.into(),
            version,
            until,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn browser_login_requires_valid_prompt_and_approved_session() {
        let mut challenge =
            json!({"ok": true, "userCode": "ABCD-1234", "expiresIn": 300, "interval": 3});
        assert!(browser_prompt(&challenge).is_ok());
        challenge["userCode"] = json!("ABCD-\n234");
        assert!(browser_prompt(&challenge).is_err());
        let reply = |state: &str, cookie: Option<String>| Response {
            status: 200,
            data: json!({"status": state, "user": {"id": "c".repeat(24), "username": "demo-user"}, "tunnelVersion": 1}),
            cookie,
        };
        assert!(Account::accept(reply("pending", Some("fake".into())), None).is_err());
        assert!(Account::accept(reply("approved", None), None).is_err());
        assert!(Account::accept(reply("approved", Some("fake".into())), None).is_ok());
    }
    fn ticket() -> Ticket {
        Ticket::parse(&json!({"token":"a".repeat(64),"ok":true,"ip":"10.203.0.1","id":"1".repeat(24),"mtu":1280})).unwrap()
    }
    #[test]
    fn ticket_reports_running_package_version_on_every_request() {
        assert!(Ticket::request("", "").is_err());
        let installation = "ab".repeat(32);
        let body = Ticket::request(&installation, "k").unwrap();
        assert_eq!(body["clientVersion"], env!("CARGO_PKG_VERSION"));
        assert_eq!(body["os"], OS);
        assert_eq!(body["installation"], installation);
        assert_eq!(body["name"], format!("{OS} Exit ababab"));
    }
    #[test]
    fn only_original_local_owner_can_serve() {
        let a = Account {
            id: "b".repeat(24),
            owner: "ab".into(),
            cookie: String::new(),
        };
        let t = ticket();
        let local = json!({"tunnel":true,"owner":"ab","ip":t.ip,"id":t.id,"shared":false});
        let mut remote = local.clone();
        remote["ip"] = json!("10.203.0.2");
        remote["id"] = json!("c".repeat(24));
        let mut list = json!({"devices":[local,remote]});
        assert_eq!(a.own(&list, &t).unwrap(), [2]);
        list["devices"][1]["shared"] = json!(true);
        assert!(a.own(&list, &t).unwrap().is_empty());
        list["devices"][0]["blocked"] = json!(true);
        assert!(a.own(&list, &t).is_err());
        let mut alternate = ticket();
        alternate.token = "c".repeat(64);
        assert!(t.verify(&alternate).is_ok());
        alternate.ip = "10.203.0.2".into();
        assert!(t.verify(&alternate).is_err());
    }
    #[test]
    fn grants_fail_closed_and_expire() {
        let row =
            json!({"ip":"10.203.0.8","shareId":"a".repeat(24),"version":1,"accessUntil":null});
        let mut list = json!({"clients":[row]});
        assert_eq!(guests(&list, 1, &[]).unwrap()[0].slot, 8);
        assert!(guests(&list, 8, &[]).is_err());
        assert!(guests(&list, 1, &[8]).is_err());
        assert!(guests(&json!({"clients":[row,row]}), 1, &[]).is_err());
        list["clients"][0]["accessUntil"] = json!("2020-01-01T00:00:00.000Z");
        assert!(guests(&list, 1, &[]).unwrap().is_empty());
        list["clients"][0]["accessUntil"] = json!("bad");
        assert!(guests(&list, 1, &[]).is_err());
        assert!(!retryable(&status(401)) && !retryable(&status(403)) && !retryable(&status(429)));
        assert!(retryable(&status(503)));
    }
}
