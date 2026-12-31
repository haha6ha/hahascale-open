//! Same on-disk device identity and preference scope as the 1.2.1 provider.
//! Login, controller cookie and tunnel tickets never go to disk.
use super::{invalid, Identity, Ticket, ORIGIN};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    str::FromStr,
};

#[derive(Copy, Clone, PartialEq, Eq, Debug, Default)]
pub enum Mode {
    #[default]
    Off,
    Once,
    Always,
}

impl FromStr for Mode {
    type Err = io::Error;
    fn from_str(s: &str) -> io::Result<Self> {
        match s {
            "off" => Ok(Self::Off),
            "once" => Ok(Self::Once),
            "always" => Ok(Self::Always),
            _ => Err(invalid()),
        }
    }
}

impl Mode {
    pub fn code(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Once => "once",
            Self::Always => "always",
        }
    }
    pub fn enabled(self, first: bool) -> bool {
        self == Self::Always || (first && self == Self::Once)
    }
}

pub fn retry(s: &str) -> io::Result<u64> {
    match s {
        "0" | "1" | "3" | "5" | "10" | "15" | "30" | "60" => s.parse().map_err(|_| invalid()),
        _ => Err(invalid()),
    }
}

fn digest(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

fn file(path: &Path, new: bool, lock: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options
        .read(!new)
        .write(new || lock)
        .create_new(new)
        .create(lock);
    #[cfg(unix)]
    options
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x00200000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let f = options.open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err(invalid());
    }
    #[cfg(unix)]
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 || meta.nlink() != 1 {
        return Err(invalid());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(invalid());
        }
    }
    Ok(f)
}

pub fn prepare(path: &Path) -> io::Result<()> {
    if !path.is_absolute() {
        return Err(invalid());
    }
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let mut builder = builder;
    #[cfg(unix)]
    builder.mode(0o700);
    if let Err(e) = builder.create(path) {
        if e.kind() != io::ErrorKind::AlreadyExists {
            return Err(e);
        }
    }
    let meta = path.symlink_metadata()?;
    if !meta.is_dir() {
        return Err(invalid());
    }
    #[cfg(unix)]
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
        return Err(invalid());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(invalid());
        }
    }
    Ok(())
}

fn random() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|_| invalid())?;
    Ok(bytes.iter().map(|v| format!("{v:02x}")).collect())
}

pub fn installation(dir: &Path, account: &str) -> io::Result<String> {
    let path = dir.join(format!("{}.id", digest(&format!("{ORIGIN}\0{account}"))));
    let mut f = match file(&path, true, false) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let mut id = String::new();
            file(&path, false, false)?
                .take(65)
                .read_to_string(&mut id)?;
            return if super::hex(&id, 64) {
                Ok(id)
            } else {
                Err(invalid())
            };
        }
        Err(e) => return Err(e),
    };
    let id = random()?;
    f.write_all(id.as_bytes())?;
    f.sync_all()?;
    Ok(id)
}

fn replace(path: &Path, text: &str) -> io::Result<()> {
    let stage = path.with_file_name(format!("prefs-{}.tmp", random()?));
    let mut f = file(&stage, true, false)?;
    let result = (|| {
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&stage, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(stage);
    }
    result
}

/// The secret of this device, and the first key of every other one.
pub struct Keys(PathBuf);
impl Keys {
    pub fn open(dir: &Path, account: &str) -> io::Result<Self> {
        let path = dir.join(format!("{}.key", digest(&format!("{ORIGIN}\0{account}"))));
        match file(&path, false, false) {
            Ok(_) => Ok(Self(path)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                replace(&path, &Identity::generate()?.to_text())?;
                Ok(Self(path))
            }
            Err(e) => Err(e),
        }
    }
    pub fn load(&self) -> io::Result<Identity> {
        let mut text = String::new();
        file(&self.0, false, false)?
            .take(Identity::LIMIT as u64)
            .read_to_string(&mut text)?;
        Identity::parse(&text).ok_or_else(invalid)
    }
    pub fn save(&self, identity: &Identity) -> io::Result<()> {
        replace(&self.0, &identity.to_text())
    }
}

pub struct Settings {
    _lock: File,
    path: PathBuf,
    pub mode: Mode,
    pub seconds: u64,
}

impl Settings {
    pub fn open(dir: &Path, name: &str, ticket: &Ticket) -> io::Result<Self> {
        let account = digest(&format!("{ORIGIN}\0{}", name.to_lowercase()));
        let key = digest(&format!("{account}\0{}\0{}", ticket.id, ticket.ip));
        let lock = file(&dir.join(format!("{key}.lock")), false, true)?;
        lock.try_lock().map_err(io::Error::from)?;
        let path = dir.join(format!("{key}.server"));
        let mut body = String::new();
        match file(&path, false, false) {
            Ok(f) => {
                f.take(33).read_to_string(&mut body)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let (mode, seconds) = Self::decode(&body).unwrap_or((Mode::Off, 5));
        Ok(Self {
            _lock: lock,
            path,
            mode,
            seconds,
        })
    }
    fn decode(text: &str) -> Option<(Mode, u64)> {
        let (choice, seconds) = text
            .strip_suffix('\n')?
            .strip_prefix("v1 ")?
            .split_once(' ')?;
        let mode = choice.parse().ok()?;
        if mode == Mode::Once {
            return None;
        }
        Some((mode, retry(seconds).ok()?))
    }
    pub fn save(&self, mode: Mode, seconds: u64) -> io::Result<()> {
        let choice = if mode == Mode::Always {
            "always"
        } else {
            "off"
        };
        replace(&self.path, &format!("v1 {choice} {seconds}\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn damaged_settings_cannot_restore_consent() {
        for bad in [
            "v1 once 5\n",
            "v1 always 5",
            "v1 always 05\n",
            "v1 always 5\nextra",
            "v1 always 4\n",
            "v2 always 5\n",
        ] {
            assert_eq!(Settings::decode(bad), None);
        }
        assert_eq!(Settings::decode("v1 always 30\n"), Some((Mode::Always, 30)));
        assert!(!Mode::Once.enabled(false));
        assert!(Mode::Once.enabled(true));
        assert!(Mode::Always.enabled(false));
    }
    #[test]
    fn identity_lock_and_preferences_are_scoped() {
        let dir = std::env::temp_dir().join(format!("hahascale-settings-{}", random().unwrap()));
        prepare(&dir).unwrap();
        let id = installation(&dir, "account").unwrap();
        assert_eq!(id, installation(&dir, "account").unwrap());
        assert_ne!(id, installation(&dir, "other").unwrap());
        let mut t = Ticket {
            id: "f".repeat(24),
            ip: "10.203.0.1".into(),
            token: "a".repeat(64),
            slot: 1,
        };
        let first = Settings::open(&dir, "Test", &t).unwrap();
        assert!(Settings::open(&dir, "test", &t).is_err());
        first.save(Mode::Always, 15).unwrap();
        drop(first);
        let second = Settings::open(&dir, "test", &t).unwrap();
        assert_eq!((second.mode, second.seconds), (Mode::Always, 15));
        second.save(Mode::Once, 30).unwrap();
        drop(second);
        let third = Settings::open(&dir, "test", &t).unwrap();
        assert_eq!((third.mode, third.seconds), (Mode::Off, 30));
        drop(third);
        t.ip = "10.203.0.2".into();
        assert_eq!(Settings::open(&dir, "test", &t).unwrap().seconds, 5);
        for item in fs::read_dir(&dir).unwrap() {
            fs::remove_file(item.unwrap().path()).unwrap();
        }
        fs::remove_dir(dir).unwrap();
    }
}
