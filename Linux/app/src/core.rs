//! Saved choices, exit rules and path reports. The files are those of earlier versions.
use crate::{
    api::{address, moment, Device, Fail, Login, SITE},
    say,
    text::{self, hex, is_hex, is_id, wall, L},
};
use hahascale_runtime::Identity;
use hahascale_serve::lock::{Lock, Signer};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

pub const LINE: usize = 2048;
const SAVED: usize = 8192;

// -- saved choices -----------------------------------------------------------
/// The user sign-in. Only file permissions protect it.
const SESSION: &str = "user-session.v1";
pub fn read_login(folder: &Path) -> Option<Login> {
    let value = text::read(folder, SESSION, SAVED)?;
    let fields: Vec<_> = value.split('\n').collect();
    if let ["1", SITE, account, username, token, until, connect @ ("0" | "1")] = fields[..] {
        let login = Login {
            account: account.into(),
            username: username.into(),
            token: token.into(),
            until: until.parse().unwrap_or(0),
            connect: connect == "1",
        };
        if login.valid() {
            return Some(login);
        }
    }
    clear_login(folder);
    None
}
pub fn write_login(folder: &Path, login: &Login) -> bool {
    let value = [
        "1",
        SITE,
        &login.account,
        &login.username,
        &login.token,
        &login.until.to_string(),
        if login.connect { "1" } else { "0" },
    ]
    .join("\n");
    login.valid() && text::write(folder, SESSION, Some(&value))
}
pub fn clear_login(folder: &Path) {
    text::write(folder, SESSION, None);
}

/// Permanent consent to direct sharing, bound to an exact account and controller.
fn consent(account: &str) -> (String, String) {
    let value = format!("direct-share\n{SITE}\n{account}");
    let name = format!("direct-share-{}.v1", hex(&Sha256::digest(&value)));
    (name, value)
}
pub fn read_consent(folder: &Path, account: &str) -> bool {
    let (name, value) = consent(account);
    text::read(folder, &name, SAVED) == Some(value)
}
pub fn write_consent(folder: &Path, account: &str, on: bool) -> bool {
    let (name, value) = consent(account);
    text::write(folder, &name, on.then_some(&value))
}

fn installation_file(account: &str) -> (PathBuf, String) {
    #[cfg(feature = "fixture")]
    let folder = std::env::var_os("HAHA_IDENTITY").map(PathBuf::from);
    #[cfg(not(feature = "fixture"))]
    let folder: Option<PathBuf> = None;
    let folder = folder.unwrap_or_else(|| {
        if text::uid() == 0 {
            "/var/lib/haha-p2p-link".into()
        } else {
            text::home().join(".haha-p2p-link")
        }
    });
    (
        folder,
        hex(&Sha256::digest(format!("{SITE}\0{account}"))),
    )
}
/// Take over the identity that a window used before, so this computer stays one device.
pub fn keep_installation(account: &str, value: &str) {
    let (folder, name) = installation_file(account);
    if folder.join(&name).symlink_metadata().is_err() {
        text::write(&folder, &name, Some(value));
    }
}
/// The stable identity of this computer.
pub fn installation(account: &str) -> Result<String, Fail> {
    let (folder, name) = installation_file(account);
    let mut value = text::read(&folder, &name, 64);
    if value.is_none() && folder.join(&name).symlink_metadata().is_err() {
        value = text::random::<32>()
            .map(|b| hex(&b))
            .filter(|v| text::write(&folder, &name, Some(v)));
    }
    value.filter(|v| is_hex(v, 64)).ok_or_else(|| {
        Fail::Problem(
            L(
                "无法读取或保存本机设备标识。",
                "Could not read or save this device's identity.",
            )
            .into(),
        )
    })
}

/// The secret of this computer and the keys of the other devices. A damaged file
/// is not replaced, because every other device would then report a changed key.
pub fn keys(account: &str) -> Result<Identity, Fail> {
    let (folder, name) = installation_file(account);
    let name = name + ".keys";
    let found = if folder.join(&name).symlink_metadata().is_ok() {
        text::read(&folder, &name, Identity::LIMIT).and_then(|v| Identity::parse(&v))
    } else {
        Identity::generate().ok().filter(|keys| save_keys(account, keys))
    };
    found.ok_or_else(|| {
        Fail::Problem(say!(
            "无法读取或保存本机的加密密钥：{}",
            "Could not read or save the encryption key of this device: {}",
            folder.join(&name).display()
        ))
    })
}
/// The lock of the account as this computer knows it, and the key that signs for it. A damaged lock
/// must not open the connection for everybody, so that is an error.
pub fn locking(account: &str) -> Result<(Lock, Signer), Fail> {
    let (folder, name) = installation_file(account);
    let place = |end: &str| (format!("{name}.{end}"), folder.join(format!("{name}.{end}")).symlink_metadata().is_ok());
    let (file, there) = place("lock");
    let lock = if there { text::read(&folder, &file, 4 << 20).and_then(|v| Lock::load(&v)) } else { Some(Lock::default()) };
    let (file, there) = place("signer");
    let secret = if there {
        text::read(&folder, &file, 64).filter(|v| is_hex(v, 64)).and_then(|v| {
            let mut raw = [0; 32];
            raw.iter_mut().enumerate().try_for_each(|(i, b)| u8::from_str_radix(&v[2 * i..2 * i + 2], 16).map(|v| *b = v)).ok().map(|()| raw)
        })
    } else {
        text::random::<32>().filter(|raw| text::write(&folder, &file, Some(&hex(raw))))
    };
    let signer = secret.and_then(|s| Signer::new(&s));
    lock.zip(signer).ok_or_else(|| Fail::Problem(say!("无法读取或保存设备锁：{}", "Could not read or save the lock: {}", folder.join(&name).display())))
}
pub fn save_lock(account: &str, lock: &Lock) -> bool {
    let (folder, name) = installation_file(account);
    text::write(&folder, &(name + ".lock"), Some(&lock.save()))
}
/// The commands that tell the bridge which devices are signed.
pub fn lock_lines(lock: &Lock) -> Vec<String> {
    let Some(signed) = lock.signed() else { return vec!["LOCK\tOFF".into()] };
    let rows: Vec<_> = signed.iter().map(|(id, key)| format!("\t{}:{}", hex(id), hex(key))).collect();
    let rows = rows.chunks(20).map(|c| format!("LOCK{}", c.concat()));
    ["LOCK\tBEGIN".to_string()].into_iter().chain(rows).chain(["LOCK\tEND".into()]).collect()
}
pub fn save_keys(account: &str, keys: &Identity) -> bool {
    let (folder, name) = installation_file(account);
    text::write(&folder, &(name + ".keys"), Some(&keys.to_text()))
}

// -- exits -------------------------------------------------------------------
#[derive(Debug, Clone)]
struct Grant {
    share: String,
    version: u64,
    until: Option<String>,
    end: i64,
}
/// Exit grants. A grant never authorizes any other device action.
#[derive(Debug, Clone)]
pub struct ExitDirectory {
    at: Instant,
    exits: BTreeMap<String, Grant>,
    clients: BTreeMap<String, Grant>,
}
impl Default for ExitDirectory {
    fn default() -> Self {
        Self {
            at: Instant::now(),
            exits: BTreeMap::new(),
            clients: BTreeMap::new(),
        }
    }
}
impl ExitDirectory {
    pub fn parse(reply: &Value, own: &HashSet<&str>) -> Option<Self> {
        let read = |key: &str| {
            let rows = reply[key].as_array().filter(|r| r.len() <= 1024)?;
            let mut found = BTreeMap::new();
            for row in rows {
                let ip = row["ip"].as_str().filter(|v| address(v))?;
                let share = row["shareId"].as_str().filter(|v| is_id(v))?;
                let version = row["version"].as_u64().filter(|v| (1..1 << 63).contains(v))?;
                let (until, end) = match row.get("accessUntil")? {
                    Value::Null => (None, i64::MAX),
                    Value::String(v) => (Some(v.clone()), moment(v)?),
                    _ => return None,
                };
                let share = share.to_string();
                let grant = Grant { share, version, until, end };
                if own.contains(ip) || found.insert(ip.to_string(), grant).is_some() {
                    return None;
                }
            }
            Some(found)
        };
        Some(Self {
            at: Instant::now(),
            exits: read("exits")?,
            clients: read("clients")?,
        })
    }
    pub fn is_empty(&self) -> bool {
        self.exits.is_empty() && self.clients.is_empty()
    }
    fn can_use(&self, ip: &str) -> bool {
        self.at.elapsed() < Duration::from_secs(90)
            && self.exits.get(ip).is_some_and(|g| g.end > wall())
    }
    pub fn identity(&self, ip: &str) -> Option<String> {
        let g = self.exits.get(ip).filter(|_| self.can_use(ip))?;
        Some(format!(
            "{}/{}/{}",
            g.share,
            g.version,
            g.until.as_deref().unwrap_or("")
        ))
    }
    /// The bridge applies END atomically, so a partial write grants nothing.
    pub fn commands(&self) -> Vec<String> {
        let mut found = vec!["GRANTS\tBEGIN".to_string()];
        let mut line = "GRANTS".to_string();
        for (kind, rows) in [("E", &self.exits), ("C", &self.clients)] {
            for (ip, g) in rows {
                let until = g.until.as_deref().unwrap_or("-");
                let row = format!("\t{kind},{ip},{},{},{until}", g.share, g.version);
                if line.len() + row.len() > LINE {
                    found.push(std::mem::replace(&mut line, "GRANTS".into()));
                }
                line += &row;
            }
        }
        if line.len() > 6 {
            found.push(line);
        }
        found.push("GRANTS\tEND".into());
        found
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Check {
    Wait,
    Ready,
    Changed,
}

/// A chosen exit bound to both ends. An IP by itself is never authorization.
#[derive(Debug, Clone, PartialEq)]
pub struct ExitSelection {
    own: String,
    pub ip: String,
    pub name: String,
    pub identity: String,
    pub shared: bool,
    binding: String,
    device: String,
    pub family: u8,
}
const EXIT: &str = "haha-exit-always.v1";
fn is_grant(value: &str) -> bool {
    let fields: Vec<_> = value.split('/').collect();
    let [share, version, until] = fields[..] else {
        return false;
    };
    is_id(share)
        && version.len() <= 19
        && version.starts_with(|c: char| ('1'..='9').contains(&c))
        && version.bytes().all(|b| b.is_ascii_digit())
        && until.len() <= 32
        && until
            .bytes()
            .all(|b| b.is_ascii_digit() || b"TZ:.-".contains(&b))
}

impl ExitSelection {
    pub fn provider(&self) -> bool {
        self.ip == "share"
    }
    pub fn capture(
        own: &str,
        ip: &str,
        rows: &[Device],
        directory: &ExitDirectory,
        binding: &str,
        shared: &[Device],
    ) -> Option<Self> {
        if !address(own) || binding.is_empty() {
            return None;
        }
        let make = |name: &str, identity: String, shared, device: &str| {
            Some(Self {
                own: own.into(),
                ip: ip.into(),
                name: name.into(),
                identity,
                shared,
                binding: binding.into(),
                device: device.into(),
                family: 0,
            })
        };
        if ip == "share" {
            return make(own, "share".into(), false, "");
        }
        if !address(ip) || ip == own {
            return None;
        }
        let found: Vec<_> = rows.iter().filter(|d| d.ip == ip).collect();
        if let [d] = found[..] {
            return if d.limited { None } else { make(&d.name, d.id.clone(), false, "") };
        }
        let grant = directory.identity(ip).filter(|_| found.is_empty())?;
        let targets: Vec<_> = shared.iter().filter(|d| d.ip == ip && d.exit_node).collect();
        let [d] = targets[..] else { return None };
        make(&d.name, grant, true, &d.id)
    }

    pub fn evaluate(
        &self,
        own: &str,
        rows: &[Device],
        directory: &ExitDirectory,
        binding: Option<&str>,
        shared: &[Device],
    ) -> Check {
        if self.own != own || binding != Some(&self.binding) {
            return Check::Changed;
        }
        let local: Vec<_> = rows.iter().filter(|d| d.ip == self.own).collect();
        match local[..] {
            [] => return Check::Wait,
            [d] if !d.limited && self.binding.ends_with(&format!("/{}", d.id)) => {}
            _ => return Check::Changed,
        }
        if self.provider() {
            return Check::Ready;
        }
        let found: Vec<_> = rows.iter().filter(|d| d.ip == self.ip).collect();
        if self.shared {
            if !found.is_empty() {
                return Check::Changed;
            }
            let grant = directory.identity(&self.ip);
            // The directory lists online peers only. Absence suspends use.
            if grant.is_none() {
                let until = self.identity.rsplit('/').next().unwrap_or("");
                if !until.is_empty() && moment(until).unwrap_or(0) <= wall() {
                    return Check::Changed;
                }
            }
            let targets: Vec<_> = shared.iter().filter(|d| d.ip == self.ip).collect();
            return match targets[..] {
                [] if grant.is_none() => Check::Wait,
                [d] if d.id == self.device && d.exit_node => match grant {
                    None => Check::Wait,
                    Some(grant) if grant == self.identity => Check::Ready,
                    Some(_) => Check::Changed,
                },
                _ => Check::Changed,
            };
        }
        match found[..] {
            [] if !directory.can_use(&self.ip) => Check::Wait,
            [d] if !d.limited && d.id == self.identity => {
                if d.online {
                    Check::Ready
                } else {
                    Check::Wait
                }
            }
            _ => Check::Changed,
        }
    }

    pub fn load(folder: &Path, binding: &str, own: &str) -> Option<Self> {
        let value = read_exit(folder)?;
        let fields: Vec<_> = value.split('\n').collect();
        let [SITE, saved, me, ip, key, shared @ ("0" | "1"), device, family @ ("0" | "4" | "6")] =
            fields[..]
        else {
            return None;
        };
        let shared = shared == "1";
        if binding.is_empty() || saved != binding || me != own || !address(own) {
            return None;
        }
        let good = if ip == "share" {
            key == "share" && !shared
        } else {
            address(ip)
                && ip != own
                && if shared { is_grant(key) && is_id(device) } else { is_id(key) }
        };
        good.then(|| Self {
            own: own.into(),
            ip: ip.into(),
            name: if ip == "share" { own } else { ip }.into(),
            identity: key.into(),
            shared,
            binding: binding.into(),
            device: device.into(),
            family: family.parse().unwrap_or(0),
        })
    }
    pub fn save(&self, folder: &Path) -> bool {
        let value = [
            SITE,
            &self.binding,
            &self.own,
            &self.ip,
            &self.identity,
            if self.shared { "1" } else { "0" },
            &self.device,
            &self.family.to_string(),
        ]
        .join("\n");
        write_exit(folder, Some(&value))
    }
}
pub fn read_exit(folder: &Path) -> Option<String> {
    text::read(folder, EXIT, SAVED)
}
pub fn write_exit(folder: &Path, value: Option<&str>) -> bool {
    text::write(folder, EXIT, value)
}

// -- paths -------------------------------------------------------------------
/// A probe result, a verified route and the last actual hop are different facts.
#[derive(Debug, Clone, PartialEq)]
pub struct Route {
    pub direct: bool,
    pub relayed: bool,
    code: String,
    verified: bool,
    sent: &'static str,
}
impl Route {
    fn new(direct: bool, code: &str, sent: Option<&'static str>) -> Self {
        let direct = direct && code != "FALLBACK";
        let code = if !direct && matches!(code, "LAN" | "V6") { "PROBE" } else { code };
        let relay = sent == Some("RELAY");
        Self {
            direct: direct && !relay,
            relayed: code == "FALLBACK" || relay,
            code: code.into(),
            verified: direct,
            sent: sent.unwrap_or(""),
        }
    }
    fn reason(&self) -> &'static str {
        match self.code.as_str() {
            _ if self.verified && !self.direct => L("直连已验证，最近一次发送使用了中继。", "A direct path is verified but the latest send used the relay."),
            "V6" if self.direct => L("已验证到此设备的 IPv6 直连。", "A direct IPv6 path is verified."),
            "LAN" if self.direct => L("已验证到此设备的局域网直连。", "A direct LAN path to this device is verified."),
            _ if self.direct => L("已验证到此设备的直连路径。", "A direct path to this device is verified."),
            "CHECK" => L("正在检测本机的直连能力。", "Checking whether this PC can connect directly."),
            "NOUDP" => L("本机 UDP 不可用，请检查网络和应用防火墙权限。", "UDP is unavailable. Check the network and app firewall permissions on this PC."),
            "NOCTL" => L("控制端尚未确认直连，请检查连接和账号策略。", "Direct access is not confirmed by the controller. Check connectivity and account policy."),
            "KEY" => L("此设备的加密密钥已变化，互访已停止。请核对安全码。", "The encryption key of this device changed, so the connection is stopped. Compare the safety code."),
            "WAIT" => L("尚未收到对端信息。请检查两端版本是否为 2.0.0 或更新版本，以及账号直连策略。", "No peer information yet. Check that both devices run 2.0.0 or later and that account policy permits direct connections."),
            "LOCAL" => L("本机未找到局域网地址，请检查 Wi-Fi 或以太网连接。", "No local LAN address found. Check Wi-Fi or Ethernet on this PC."),
            "NOLAN" => L("没有与对端匹配的局域网地址，请检查两端网段。", "No matching LAN address. Check the subnet on each device."),
            "PROBE" => L("正在向对端发送直连探测。", "Probing a direct path to this device."),
            "FALLBACK" => L("正在使用 VPS 中继。检测到直连可用后会自动切换。", "Using the VPS relay. The connection switches back automatically when a direct path is verified."),
            "NOADDR" => L("对端没有提供可用的直连地址。", "The peer has no usable direct address."),
            "NOACK" => L("直连探测未收到应答。请检查两端 UDP 权限和 Wi-Fi 设备隔离设置。", "No direct probe reply. Check UDP permissions and Wi-Fi client isolation."),
            _ => L("组网组件尚未报告路径详情。", "The network component hasn't reported path details yet."),
        }
    }
    pub fn hint(&self) -> String {
        let way = match self.sent {
            "" => return self.reason().into(),
            "RELAY" => L("VPS 中继", "VPS relay"),
            _ => L("直连发送", "Direct send"),
        };
        format!("{}\n{}{way}", self.reason(), L("近 15 秒内最后一次发送 · ", "Last send within 15 seconds · "))
    }
    pub fn code(&self) -> &str {
        &self.code
    }
    pub fn label(&self) -> &'static str {
        Self::words(self.direct, self.relayed, &self.code)
    }
    pub fn words(direct: bool, relayed: bool, code: &str) -> &'static str {
        if direct {
            return match code {
                "V6" => L("IPv6 直连", "IPv6 direct"),
                "LAN" => L("局域网直连", "LAN direct"),
                _ => L("P2P 直连", "P2P direct"),
            };
        }
        if relayed {
            return L("VPS 中继", "VPS relay");
        }
        match code {
            "KEY" => L("密钥已变化", "Key changed"),
            "CHECK" => L("检测中", "Checking"),
            "NOUDP" => L("UDP 不可用", "No UDP"),
            "NOCTL" => L("等待控制端", "No confirmation"),
            "WAIT" => L("等待对端", "Waiting for peer"),
            "NOLAN" | "LOCAL" => L("无局域网", "No LAN path"),
            "PROBE" => L("探测中", "Probing"),
            "NOADDR" => L("无可用地址", "No address"),
            "NOACK" => L("探测无应答", "No probe reply"),
            _ => L("路径未确认", "Unconfirmed"),
        }
    }
}

const FRESH: Duration = Duration::from_secs(15);
#[derive(Default)]
pub struct PathReports {
    pub overall: String,
    peers: HashMap<String, String>,
    sends: HashMap<String, (&'static str, Instant)>,
    /// Whether the key of a device changed, and the safety code.
    pub keys: HashMap<String, (bool, String)>,
}
impl PathReports {
    pub fn apply(&mut self, line: &str, own: &str) {
        let fields: Vec<_> = line.split('\t').collect();
        if let ["CODE", ip, state, ref code @ ..] = fields[..] {
            if ip != own && address(ip) {
                match (state, code) {
                    ("OK" | "CHANGED", [code]) => self.keys.insert(ip.into(), (state == "CHANGED", code.to_string())),
                    _ => self.keys.remove(ip),
                };
            }
            return;
        }
        if let ["SENT", ip, way] = fields[..] {
            let way = match way {
                "RELAY" => "RELAY",
                "DIRECT" => "DIRECT",
                _ => return,
            };
            if ip == own || !address(ip) {
                return;
            }
            if !self.sends.contains_key(ip) && self.sends.len() >= 128 {
                let oldest = self.sends.iter().min_by_key(|(_, s)| s.1).map(|(ip, _)| ip.clone());
                oldest.and_then(|ip| self.sends.remove(&ip));
            }
            self.sends.insert(ip.into(), (way, Instant::now()));
            return;
        }
        let ["PATHS", overall @ ("CHECK" | "NOUDP" | "NOCTL" | "WAIT" | "NOLAN"), ref rows @ ..] = fields[..]
        else {
            return;
        };
        let mut peers = HashMap::new();
        for row in rows {
            let (ip, code) = row.split_once('=').unwrap_or((row, ""));
            if ip == own
                || !address(ip)
                || !matches!(code, "V6" | "PROBE" | "NOADDR" | "NOACK" | "NOLAN" | "LAN" | "FALLBACK")
                || peers.insert(ip.to_string(), code.to_string()).is_some()
            {
                return;
            }
        }
        if peers.len() <= 64 {
            self.peers = peers;
            self.overall = if overall == "NOLAN" { "LOCAL" } else { overall }.into();
        }
    }
    pub fn get(&self, ip: &str, direct: bool) -> Route {
        if self.keys.get(ip).is_some_and(|k| k.0) {
            return Route::new(false, "KEY", None);
        }
        let sent = self.sends.get(ip).filter(|s| s.1.elapsed() < FRESH).map(|s| s.0);
        Route::new(direct, self.peers.get(ip).unwrap_or(&self.overall), sent)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use serde_json::json;
    pub const OWN: &str = "10.203.0.1";
    const PEER: &str = "10.203.0.2";
    fn id(c: char) -> String {
        c.to_string().repeat(24)
    }
    fn device(c: char, ip: &str) -> Device {
        Device { id: id(c), name: format!("pc-{c}"), ip: ip.into(), online: true, exit_node: true, ..Device::default() }
    }
    fn folder() -> PathBuf {
        std::env::temp_dir().join(format!("haha-{}", hex(&text::random::<8>().unwrap())))
    }
    fn grants(until: Value) -> ExitDirectory {
        let reply = json!({"exits": [{"ip": PEER, "shareId": id('f'), "version": 3, "accessUntil": until}], "clients": []});
        ExitDirectory::parse(&reply, &HashSet::from([OWN])).unwrap()
    }

    #[test]
    fn stored_login() {
        let folder = folder();
        let mut login = Login { account: id('a'), username: "用户_1".into(), token: "t".repeat(43), until: wall() + 99, connect: true };
        assert!(write_login(&folder, &login));
        assert_eq!(read_login(&folder), Some(login.clone()));
        login.until = wall() - 1;
        assert!(!write_login(&folder, &login));
        text::write(&folder, SESSION, Some("1\nhttps://other"));
        assert!(read_login(&folder).is_none() && !folder.join(SESSION).exists());
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_changed_key_hides_every_path() {
        let mut p = PathReports::default();
        p.apply(&format!("PATHS\tWAIT\t{PEER}=LAN"), OWN);
        p.apply(&format!("CODE\t{PEER}\tCHANGED\t12345 67890"), OWN);
        assert_eq!((p.get(PEER, true).direct, p.get(PEER, true).code()), (false, "KEY"));
        p.apply(&format!("CODE\t{PEER}\tOK\t12345 67890"), OWN);
        assert_eq!((p.get(PEER, true).direct, &p.keys[PEER]), (true, &(false, "12345 67890".into())));
        p.apply(&format!("CODE\t{PEER}\tNONE"), OWN);
        assert!(p.keys.is_empty());
    }

    #[test]
    fn grant_rows_are_strict() {
        let row = json!({"ip": PEER, "shareId": id('f'), "version": 3, "accessUntil": null});
        let parse = |rows: Vec<Value>| ExitDirectory::parse(&json!({"exits": rows, "clients": []}), &HashSet::from([OWN]));
        assert!(parse(vec![row.clone()]).is_some());
        assert!(parse(vec![row.clone(), row.clone()]).is_none());
        for (key, bad) in [("ip", json!(OWN)), ("ip", json!("1.1.1.1")), ("shareId", json!("x")), ("version", json!(0)),
                           ("version", json!(true)), ("accessUntil", json!("soon")), ("accessUntil", json!(5))] {
            let mut row = row.clone();
            row[key] = bad;
            assert!(parse(vec![row]).is_none(), "{key}");
        }
        assert!(ExitDirectory::parse(&json!({"exits": []}), &HashSet::new()).is_none());
    }

    #[test]
    fn grant_commands() {
        let rows: Vec<_> = (1..100).map(|n| json!({"ip": format!("10.203.1.{n}"), "shareId": id('f'), "version": 1, "accessUntil": null})).collect();
        let directory = ExitDirectory::parse(&json!({"exits": rows, "clients": []}), &HashSet::new()).unwrap();
        let lines = directory.commands();
        assert_eq!((lines[0].as_str(), lines.last().unwrap().as_str()), ("GRANTS\tBEGIN", "GRANTS\tEND"));
        assert!(lines.len() > 3 && lines.iter().all(|l| l.len() <= LINE));
        assert_eq!(lines.iter().map(|l| l.matches("\tE,").count()).sum::<usize>(), 99);
        assert_eq!(ExitDirectory::default().commands().len(), 2);
    }

    #[test]
    fn own_exit() {
        let (me, mut pc) = (device('a', OWN), device('b', PEER));
        let binding = format!("{}/{}", id('9'), id('a'));
        let none = ExitDirectory::default();
        let rows = [me.clone(), pc.clone()];
        let chosen = ExitSelection::capture(OWN, PEER, &rows, &none, &binding, &[]).unwrap();
        let check = |rows: &[Device], b: &str| chosen.evaluate(OWN, rows, &none, Some(b), &[]);
        assert_eq!(check(&rows, &binding), Check::Ready);
        assert_eq!(check(&rows, "x/y"), Check::Changed);
        assert_eq!(check(&[me.clone()], &binding), Check::Wait);
        assert_eq!(check(&[pc.clone()], &binding), Check::Wait);
        assert_eq!(check(&[me.clone(), device('c', PEER)], &binding), Check::Changed);
        pc.online = false;
        assert_eq!(check(&[me.clone(), pc.clone()], &binding), Check::Wait);
        pc.limited = true;
        assert_eq!(check(&[me.clone(), pc.clone()], &binding), Check::Changed);
        assert!(ExitSelection::capture(OWN, PEER, &[me.clone(), pc], &none, &binding, &[]).is_none());
        assert!(ExitSelection::capture(OWN, OWN, &rows, &none, &binding, &[]).is_none());
        let share = ExitSelection::capture(OWN, "share", &rows, &none, &binding, &[]).unwrap();
        assert_eq!(share.evaluate(OWN, &rows, &none, Some(&binding), &[]), Check::Ready);
    }

    #[test]
    fn shared_exit() {
        let (rows, target) = ([device('a', OWN)], device('b', PEER));
        let binding = format!("{}/{}", id('9'), id('a'));
        let grant = grants(Value::Null);
        let chosen = ExitSelection::capture(OWN, PEER, &rows, &grant, &binding, std::slice::from_ref(&target)).unwrap();
        let check = |g: &ExitDirectory, shared: &[Device]| chosen.evaluate(OWN, &rows, g, Some(&binding), shared);
        assert_eq!(check(&grant, std::slice::from_ref(&target)), Check::Ready);
        let none = ExitDirectory::default();
        assert_eq!(check(&none, std::slice::from_ref(&target)), Check::Wait);
        assert_eq!(check(&none, &[]), Check::Wait);
        assert_eq!(check(&grant, &[]), Check::Changed);
        assert_eq!(check(&grant, &[device('c', PEER)]), Check::Changed);
        assert_eq!(check(&grants(json!("2999-01-01T00:00:00Z")), std::slice::from_ref(&target)), Check::Changed);
        assert!(ExitSelection::capture(OWN, PEER, &rows, &grants(json!("2020-01-01T00:00:00Z")), &binding, &[target]).is_none());
        let folder = folder();
        assert!(chosen.save(&folder));
        let loaded = ExitSelection::load(&folder, &binding, OWN).unwrap();
        assert_eq!((loaded.identity.as_str(), loaded.shared, loaded.device.as_str()), (chosen.identity.as_str(), true, chosen.device.as_str()));
        assert!(ExitSelection::load(&folder, "x/y", OWN).is_none());
        assert!(ExitSelection::load(&folder, &binding, "10.203.0.9").is_none());
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn paths() {
        let mut reports = PathReports::default();
        assert_eq!(reports.get(PEER, false).label(), L("路径未确认", "Unconfirmed"));
        reports.apply("PATHS\tNOLAN\t10.203.0.2=LAN", OWN);
        assert!(reports.get(PEER, true).direct && !reports.get(PEER, false).direct);
        assert_eq!((reports.get(PEER, false).code.as_str(), reports.overall.as_str()), ("PROBE", "LOCAL"));
        reports.apply("SENT\t10.203.0.2\tRELAY", OWN);
        let route = reports.get(PEER, true);
        assert!(route.relayed && !route.direct);
        reports.apply("SENT\t10.203.0.2\tDIRECT", OWN);
        assert!(reports.get(PEER, true).direct);
        for bad in ["PATHS\tODD", "PATHS\tWAIT\t10.203.0.1=LAN", "PATHS\tWAIT\t10.203.0.2=X", "PATHS\tWAIT\t10.203.0.2=LAN\t10.203.0.2=LAN", "SENT\t10.203.0.2\tX", "PATHS"] {
            reports.apply(bad, OWN);
            assert_eq!(reports.overall, "LOCAL");
        }
        reports.apply("PATHS\tWAIT\t10.203.0.2=FALLBACK", OWN);
        assert!(!reports.get(PEER, true).direct);
    }
}
