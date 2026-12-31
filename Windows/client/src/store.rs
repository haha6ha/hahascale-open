//! Files in %LOCALAPPDATA%\P2PLink, in the formats used since the first
//! desktop release. Anything secret is protected by Windows for this user.
use crate::{exit::{is_binding, is_id, Selection}, json::Json, sys};
use hahascale_runtime::Identity;
use hahascale_serve::release::Source;
use std::{io, path::{Path, PathBuf}};

pub const SITE: &str = "https://haha2.cc.cd";
/// Sign-in, API and tunnel. The pages and the saved data stay with SITE.
pub const CONNECT: &str = "v2.haha2.cc.cd";
const OLD_SITE: &str = "https://console.haha2.cc.cd";
/// .NET counts 100 ns from year 1, Windows from 1601.
const EPOCH: i64 = 504_911_232_000_000_000;
const DAY: i64 = 864_000_000_000;

pub fn ticks_now() -> i64 {
    sys::file_time() as i64 + EPOCH
}
pub fn ticks(unix_ms: i64) -> i64 {
    (unix_ms + 11_644_473_600_000) * 10_000 + EPOCH
}

#[derive(Clone, PartialEq, Default)]
pub struct Login {
    pub account: String,
    pub username: String,
    pub token: String,
    /// .NET UTC ticks.
    pub until: i64,
    pub connect: bool,
}
pub fn is_username(v: &str) -> bool {
    (2..=24).contains(&v.chars().count())
        && v.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || c == '_'
                || c == '-'
                || matches!(c, '\u{3400}'..='\u{4dbf}' | '\u{4e00}'..='\u{9fff}')
        })
}
pub fn is_token(v: &str) -> bool {
    v.len() == 43 && v.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}
impl Login {
    fn valid(&self) -> bool {
        let now = ticks_now();
        self.until > now
            && self.until <= now + 731 * DAY
            && is_id(&self.account)
            && is_username(&self.username)
            && is_token(&self.token)
    }
    fn encode(&self) -> Vec<u8> {
        let mut out = vec![1];
        for v in [SITE, &self.account, &self.username, &self.token] {
            // Every field is shorter than 128 bytes, so its length is one byte.
            out.push(v.len() as u8);
            out.extend_from_slice(v.as_bytes());
        }
        out.extend_from_slice(&self.until.to_le_bytes());
        out.push(u8::from(self.connect));
        out
    }
    fn decode(raw: &[u8], site: &str) -> Option<Login> {
        let mut rest = raw.strip_prefix(&[1])?;
        let mut text = || {
            let (n, tail) = rest.split_first().filter(|(n, _)| **n < 128)?;
            let (v, tail) = tail.split_at_checked(usize::from(*n))?;
            rest = tail;
            String::from_utf8(v.to_vec()).ok()
        };
        if text()? != site {
            return None;
        }
        let (account, username, token) = (text()?, text()?, text()?);
        let (until, connect) = rest.split_at_checked(8)?;
        let connect = match connect {
            [v @ 0..=1] => *v == 1,
            _ => return None,
        };
        let until = i64::from_le_bytes(until.try_into().ok()?);
        Some(Login { account, username, token, until, connect }).filter(Login::valid)
    }
}
fn login_purpose(site: &str) -> String {
    format!("haha p2p link|user-login|v1|{site}")
}
const KEYS: &str = "hahascale|device-keys|v1";
const SERVE: &str = "hahascale|serve|v1";
const DIRECT: &str = "hahascale|direct-share|v1";
const EXIT: &str = "hahascale|exit-always|https://haha2.cc.cd|v1";
const ADAPTER: &str = "hahascale|adapter-always|https://haha2.cc.cd|v1";

pub const DELAYS: [u32; 7] = [1, 3, 5, 10, 15, 30, 60];
pub const COUNTS: [u32; 4] = [10, 30, 100, 0];
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Reconnect {
    pub on: bool,
    pub seconds: u32,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Theme {
    System,
    Light,
    Dark,
}

/// The profile folder, or nothing in the offline preview.
#[derive(Clone)]
pub struct Store(pub Option<PathBuf>);

/// The files of `hahascale_serve::station` for one account.
pub struct AccountFiles {
    store: Store,
    account: String,
}
impl AccountFiles {
    fn name(&self, name: &str) -> (String, bool) {
        (format!("vpn\\{}.{name}", self.account), matches!(name, "signer" | "serve-cert" | "ssh-key"))
    }
}
impl hahascale_serve::station::Files for AccountFiles {
    fn read(&self, name: &str) -> io::Result<Option<String>> {
        let (name, secret) = self.name(name);
        let file = self.store.file(&name)?;
        if file.symlink_metadata().is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
            return Ok(None);
        }
        if !secret {
            return String::from_utf8(sys::read_small(&file, 1 << 22)?).map(Some).map_err(|_| sys::bad());
        }
        match self.store.sealed(&name, SERVE) {
            // As with the keys: Windows can lose the protection. Then a new secret is made.
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                sys::rename(&file, &self.store.file(&format!("{name}.bad"))?)?;
                Ok(None)
            }
            found => found.map(Some),
        }
    }
    fn write(&self, name: &str, text: &str) -> bool {
        let (name, secret) = self.name(name);
        if secret { self.store.seal(&name, SERVE, text.as_bytes()) } else { self.store.write(&name, text) }
    }
}

impl Store {
    pub fn open() -> Store {
        Store(
            std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join("P2PLink")),
        )
    }
    pub fn folder(&self) -> Option<&Path> {
        self.0.as_deref()
    }
    fn file(&self, name: &str) -> io::Result<PathBuf> {
        Ok(self.0.as_ref().ok_or(io::ErrorKind::NotFound)?.join(name))
    }
    fn sealed(&self, name: &str, purpose: &str) -> io::Result<String> {
        let raw = sys::unprotect(&sys::read_small(&self.file(name)?, 8192)?, purpose)?;
        String::from_utf8(raw).map_err(|_| sys::bad())
    }
    fn seal(&self, name: &str, purpose: &str, data: &[u8]) -> bool {
        self.file(name)
            .and_then(|f| sys::replace(&f, &sys::protect(data, purpose)?))
            .is_ok()
    }
    fn plain(&self, name: &str, limit: u64) -> String {
        self.file(name)
            .and_then(|f| sys::read_small(&f, limit))
            .map(|v| String::from_utf8_lossy(&v).trim_start_matches('\u{feff}').to_owned())
            .unwrap_or_default()
    }
    fn write(&self, name: &str, text: &str) -> bool {
        self.file(name).and_then(|f| sys::replace(&f, text.as_bytes())).is_ok()
    }

    pub fn login(&self) -> Option<Login> {
        let path = self.file("vpn\\user-session.v1").ok()?;
        let raw = match sys::read_small(&path, 8192) {
            Ok(v) => v,
            Err(e) => {
                if e.kind() == io::ErrorKind::InvalidData {
                    self.clear_login();
                }
                return None;
            }
        };
        let login = [SITE, OLD_SITE]
            .iter()
            .find_map(|site| Some((site, sys::unprotect(&raw, &login_purpose(site)).ok()?)))
            .and_then(|(site, raw)| Login::decode(&raw, site));
        if login.is_none() {
            self.clear_login();
        }
        login
    }
    /// False keeps the sign-in in memory only.
    pub fn save_login(&self, login: &Login) -> bool {
        login.valid() && self.seal("vpn\\user-session.v1", &login_purpose(SITE), &login.encode())
    }
    /// Sign-ins of other accounts, for `hahascale switch`.
    pub fn kept_logins(&self) -> Vec<Login> {
        let folder = self.file("vpn").and_then(std::fs::read_dir);
        let names = folder.into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned());
        let mut out: Vec<_> = names.filter_map(|n| self.kept_login(n.strip_suffix(".login")?)).collect();
        out.sort_by(|a, b| a.username.cmp(&b.username));
        out
    }
    fn kept_login(&self, account: &str) -> Option<Login> {
        let raw = is_id(account).then(|| self.file(&format!("vpn\\{account}.login")).ok())??;
        let raw = sys::unprotect(&sys::read_small(&raw, 8192).ok()?, &login_purpose(SITE)).ok()?;
        Login::decode(&raw, SITE).filter(|v| v.account == account)
    }
    pub fn keep_login(&self, login: &Login) -> bool {
        login.valid() && self.seal(&format!("vpn\\{}.login", login.account), &login_purpose(SITE), &login.encode())
    }
    pub fn drop_login(&self, account: &str) {
        if let Some(f) = is_id(account).then(|| self.file(&format!("vpn\\{account}.login")).ok()).flatten() {
            let _ = sys::remove(&f);
        }
    }
    pub fn clear_login(&self) {
        if let Ok(f) = self.file("vpn\\user-session.v1") {
            let _ = sys::remove(&f);
        }
    }

    fn direct(account: &str) -> Option<(String, String)> {
        let binding = format!("always\n{SITE}\n{account}");
        let id = sys::hex(&sys::sha256(binding.as_bytes()).ok()?).to_uppercase();
        is_id(account).then(|| (format!("vpn\\direct-share-{id}.v1"), binding))
    }
    pub fn direct_share(&self, account: &str) -> bool {
        Self::direct(account).is_some_and(|(name, v)| self.sealed(&name, DIRECT).is_ok_and(|s| s == v))
    }
    pub fn save_direct_share(&self, account: &str, always: bool) -> bool {
        let Some((name, v)) = Self::direct(account) else {
            return false;
        };
        if always {
            self.seal(&name, DIRECT, v.as_bytes())
        } else {
            self.file(&name).and_then(|f| sys::remove(&f)).is_ok()
        }
    }

    pub fn exit(&self, binding: &str, own: &str) -> Option<Selection> {
        Selection::parse(&self.sealed("haha-exit-always.v1", EXIT).ok()?, binding, own)
    }
    pub fn save_exit(&self, value: Option<&Selection>) -> bool {
        match value {
            Some(v) => v.record().is_some_and(|r| self.seal("haha-exit-always.v1", EXIT, r.as_bytes())),
            None => self.file("haha-exit-always.v1").and_then(|f| sys::remove(&f)).is_ok(),
        }
    }

    fn adapter_name(binding: &str) -> Option<String> {
        let id = sys::hex(&sys::sha256(binding.as_bytes()).ok()?).to_uppercase();
        is_binding(binding).then(|| format!("haha-adapter-{id}.v1"))
    }
    /// On unless this account and device saved an off choice.
    pub fn adapter(&self, binding: &str) -> bool {
        Self::adapter_name(binding).is_some_and(|name| {
            self.sealed(&name, ADAPTER).map_or(true, |v| v != format!("off|{binding}"))
        })
    }
    pub fn save_adapter(&self, binding: &str, on: bool) -> bool {
        let text = if on { binding.to_owned() } else { format!("off|{binding}") };
        Self::adapter_name(binding).is_some_and(|name| self.seal(&name, ADAPTER, text.as_bytes()))
    }
    /// Another account on this computer still uses the stored approval.
    pub fn any_adapter(&self) -> bool {
        let Some(folder) = &self.0 else {
            return false;
        };
        std::fs::read_dir(folder).into_iter().flatten().flatten().any(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.starts_with("haha-adapter-")
                && name.ends_with(".v1")
                && !self.sealed(&name, ADAPTER).is_ok_and(|v| v.starts_with("off|"))
        })
    }

    /// Identifies this installation to the controller for one account.
    pub fn installation(&self, account: &str) -> io::Result<String> {
        if !is_id(account) {
            return Err(sys::bad());
        }
        let file = self.file(&format!("vpn\\{account}.id"))?;
        if !file.exists() {
            sys::replace(&file, &sys::random::<32>()?)?;
        }
        let raw = sys::read_small(&file, 32)?;
        if raw.len() == 32 { Ok(sys::hex(&raw)) } else { Err(sys::bad()) }
    }

    /// The secret of this device and the keys of the others, for one account.
    pub fn keys(&self, account: &str) -> io::Result<Identity> {
        if !is_id(account) {
            return Err(sys::bad());
        }
        let file = self.file(&format!("vpn\\{account}.keys"))?;
        let read = || {
            let raw = sys::unprotect(&sys::read_small(&file, 2 * Identity::LIMIT as u64)?, KEYS)?;
            String::from_utf8(raw).ok().and_then(|v| Identity::parse(&v)).ok_or_else(sys::bad)
        };
        if file.symlink_metadata().is_ok() {
            match read() {
                // Windows can lose the protection, for example when someone else
                // resets the password. The other devices then report a new key.
                Err(e) if e.kind() == io::ErrorKind::InvalidData => sys::rename(&file, &file.with_extension("keys.bad"))?,
                found => return found,
            }
        }
        let made = Identity::generate()?;
        if self.save_keys(account, &made) { Ok(made) } else { Err(sys::bad()) }
    }
    pub fn save_keys(&self, account: &str, keys: &Identity) -> bool {
        is_id(account) && self.seal(&format!("vpn\\{account}.keys"), KEYS, keys.to_text().as_bytes())
    }

    pub fn reconnect(&self) -> Reconnect {
        let text = self.plain("haha-reconnect.txt", 12);
        text.split_once(' ')
            .and_then(|(on, s)| {
                let seconds = DELAYS.into_iter().find(|d| d.to_string() == s)?;
                matches!(on, "0" | "1").then_some(Reconnect { on: on == "1", seconds })
            })
            .unwrap_or(Reconnect { on: true, seconds: 5 })
    }
    pub fn save_reconnect(&self, v: Reconnect) -> bool {
        self.write("haha-reconnect.txt", &format!("{} {}", u8::from(v.on), v.seconds))
    }
    pub fn theme(&self) -> Theme {
        match self.plain("ui-theme.txt", 16).trim() {
            "light" => Theme::Light,
            "dark" => Theme::Dark,
            _ => Theme::System,
        }
    }
    pub fn save_theme(&self, v: Theme) -> bool {
        self.write("ui-theme.txt", match v {
            Theme::System => "system",
            Theme::Light => "light",
            Theme::Dark => "dark",
        })
    }
    pub fn ping_count(&self) -> Option<u32> {
        let text = self.plain("haha-ping-count.txt", 8);
        COUNTS.into_iter().find(|v| v.to_string() == text.trim())
    }
    pub fn save_ping_count(&self, v: u32) -> bool {
        self.write("haha-ping-count.txt", &v.to_string())
    }
    pub fn shields(&self) -> bool {
        self.plain("shields-up.txt", 8).trim() == "1"
    }
    pub fn save_shields(&self, up: bool) -> bool {
        self.write("shields-up.txt", if up { "1" } else { "0" })
    }
    /// Answers to requests of the user center, for one account.
    pub fn remote(&self, account: &str) -> Json {
        Some(account).filter(|a| is_id(a)).and_then(|a| Json::parse(&self.plain(&format!("vpn\\{a}.remote"), 1 << 20))).unwrap_or_default()
    }
    pub fn save_remote(&self, account: &str, value: &Json) -> bool {
        is_id(account) && self.write(&format!("vpn\\{account}.remote"), &value.to_string())
    }
    /// Settings of the network for one account, so that another one starts closed.
    pub fn network(&self, account: &str) -> Json {
        Some(account).filter(|a| is_id(a)).and_then(|a| Json::parse(&self.plain(&format!("vpn\\{a}.network"), 65536))).unwrap_or_default()
    }
    pub fn save_network(&self, account: &str, value: &Json) -> bool {
        is_id(account) && self.write(&format!("vpn\\{account}.network"), &value.to_string())
    }
    /// What this device offers, and the lock of the account.
    pub fn files(&self, account: &str) -> Option<AccountFiles> {
        is_id(account).then(|| AccountFiles { store: self.clone(), account: account.into() })
    }
    /// Certificates of public names.
    pub fn certificates(&self, account: &str) -> PathBuf {
        self.0.clone().unwrap_or_default().join("certificates").join(account)
    }
    pub fn update_check(&self) -> bool {
        self.plain("update-check.txt", 8).trim() != "0"
    }
    pub fn save_update_check(&self, on: bool) -> bool {
        self.write("update-check.txt", if on { "1" } else { "0" })
    }
    /// Where updates come from.
    pub fn update_source(&self) -> Source {
        Source::parse(&self.plain("update-source.txt", 8))
    }
    pub fn save_update_source(&self, from: Source) -> bool {
        self.write("update-source.txt", from.word())
    }
    /// Only the user center and the command change this one.
    pub fn auto_update(&self) -> bool {
        self.plain("auto-update.txt", 8).trim() == "1"
    }
    pub fn save_auto_update(&self, on: bool) -> bool {
        self.write("auto-update.txt", if on { "1" } else { "0" })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn login() -> Login {
        Login { account: "a".repeat(24), username: "张三_1".into(), token: "T".repeat(43), until: ticks_now() + DAY, connect: true }
    }
    #[test]
    fn device_keys_stay_and_are_protected() {
        let s = Store(Some(sys::scratch("keys")));
        let (account, file) = ("a".repeat(24), s.file(&format!("vpn\\{}.keys", "a".repeat(24))).unwrap());
        let mut keys = s.keys(&account).unwrap();
        keys.learn([1; 12], [2; 32]);
        assert!(s.save_keys(&account, &keys));
        assert_eq!(s.keys(&account).unwrap().to_text(), keys.to_text());
        assert!(sys::unprotect(&std::fs::read(&file).unwrap(), DIRECT).is_err());
        std::fs::write(&file, b"damaged").unwrap();
        assert_ne!(s.keys(&account).unwrap().public(), keys.public());
        assert!(s.keys("../x").is_err());
    }
    #[test]
    fn sign_in_survives_a_restart_and_the_old_address() {
        let s = Store(Some(sys::scratch("login")));
        assert!(s.login().is_none());
        assert!(s.save_login(&login()));
        assert!(s.login().is_some_and(|v| v.username == "张三_1" && v.connect));
        // Written by an earlier release for the previous host name.
        let mut old = login().encode();
        old.splice(1..2 + SITE.len(), [&[OLD_SITE.len() as u8], OLD_SITE.as_bytes()].concat());
        let file = s.file("vpn\\user-session.v1").unwrap();
        sys::replace(&file, &sys::protect(&old, &login_purpose(OLD_SITE)).unwrap()).unwrap();
        assert!(s.login().is_some());
        // The same bytes under the current purpose are not accepted.
        sys::replace(&file, &sys::protect(&old, &login_purpose(SITE)).unwrap()).unwrap();
        assert!(s.login().is_none() && !file.exists());
        let mut expired = login();
        expired.until = ticks_now() - 1;
        assert!(!s.save_login(&expired));
        std::fs::remove_dir_all(s.0.unwrap()).unwrap();
    }
    #[test]
    fn times_match_dotnet() {
        // DateTime(2026,1,1).Ticks
        assert_eq!(ticks(1_767_225_600_000), 639_028_224_000_000_000);
    }
    #[test]
    fn choices_are_kept_per_account() {
        let s = Store(Some(sys::scratch("choices")));
        let (a, b) = ("a".repeat(24), "b".repeat(24));
        assert!(!s.direct_share(&a) && s.save_direct_share(&a, true));
        assert!(s.direct_share(&a) && !s.direct_share(&b));
        assert!(s.save_direct_share(&a, false) && !s.direct_share(&a));
        let bind = format!("{a}/{b}");
        assert!(s.adapter(&bind) && !s.adapter("x") && !s.any_adapter());
        assert!(s.save_adapter(&bind, false) && !s.adapter(&bind) && !s.any_adapter());
        assert!(s.save_adapter(&bind, true) && s.adapter(&bind) && s.any_adapter());
        assert_eq!(s.reconnect(), Reconnect { on: true, seconds: 5 });
        assert!(s.save_reconnect(Reconnect { on: false, seconds: 60 }));
        assert_eq!(s.reconnect(), Reconnect { on: false, seconds: 60 });
        assert!(s.write("haha-reconnect.txt", "1 7") && s.reconnect().seconds == 5);
        assert!(s.ping_count().is_none() && s.save_ping_count(30) && s.ping_count() == Some(30));
        assert!(s.save_theme(Theme::Dark) && s.theme() == Theme::Dark);
        let id = s.installation(&a).unwrap();
        assert!(id.len() == 64 && s.installation(&a).unwrap() == id && s.installation(&b).unwrap() != id);
        assert!(s.update_check() && s.save_update_check(false) && !s.update_check());
        assert!(s.save_update_check(true) && s.update_check());
        assert!(s.update_source() == Source::Site && s.save_update_source(Source::Github) && s.update_source() == Source::Github);
        assert!(!s.auto_update() && s.save_auto_update(true) && s.auto_update());
        std::fs::remove_dir_all(s.0.unwrap()).unwrap();
    }
}
