//! Display language and small private files of the current user.
use std::{
    env, fs,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static CHINESE: AtomicBool = AtomicBool::new(false);

#[allow(non_snake_case)]
pub fn L(zh: &'static str, en: &'static str) -> &'static str {
    if chinese() {
        zh
    } else {
        en
    }
}

/// One of two format strings.
#[macro_export]
macro_rules! say {
    ($zh:literal, $en:literal $(, $arg:expr)* $(,)?) => {
        if $crate::text::chinese() { format!($zh $(, $arg)*) } else { format!($en $(, $arg)*) }
    };
}

pub fn chinese() -> bool {
    CHINESE.load(Ordering::Relaxed)
}
pub fn language() -> &'static str {
    L("zh", "en")
}
fn system_chinese() -> bool {
    ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .find_map(|key| env::var(key).ok().filter(|v| !v.is_empty()))
        .is_some_and(|v| v.to_lowercase().starts_with("zh"))
}

pub fn data_folder() -> PathBuf {
    match env::var_os("XDG_DATA_HOME").map(PathBuf::from) {
        Some(root) if root.is_absolute() => root,
        _ => home().join(".local/share"),
    }
    .join("hahascale")
}
pub fn home() -> PathBuf {
    env::var_os("HOME").map_or_else(|| "/".into(), PathBuf::from)
}
pub fn uid() -> u32 {
    // SAFETY: takes no arguments and cannot fail.
    unsafe { libc::geteuid() }
}
/// Seconds since 1970.
pub fn wall() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub fn random<const N: usize>() -> Option<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::getrandom(&mut bytes).ok().map(|()| bytes)
}

/// Contents of a regular file owned by this user.
pub fn read(folder: &Path, name: &str, limit: usize) -> Option<String> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(folder.join(name))
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.uid() != uid() {
        return None;
    }
    let mut data = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut data).ok()?;
    (data.len() <= limit)
        .then(|| String::from_utf8(data).ok())
        .flatten()
}

/// Replace a file atomically, readable by this user only. None deletes it.
pub fn write(folder: &Path, name: &str, value: Option<&str>) -> bool {
    let path = folder.join(name);
    let Some(value) = value else {
        return match fs::remove_file(path) {
            Ok(()) => true,
            Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        };
    };
    let Some(random) = random::<8>() else {
        return false;
    };
    let temp = folder.join(format!("{name}.{}.tmp", hex(&random)));
    let store = || -> std::io::Result<()> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(folder)?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(value.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temp, &path)
    };
    let done = store().is_ok();
    if !done {
        let _ = fs::remove_file(&temp);
    }
    done
}

pub fn choose(folder: &Path, value: &str) -> bool {
    apply(value);
    write(folder, "ui-language.txt", Some(value))
}
pub fn load(folder: &Path) {
    apply(
        read(folder, "ui-language.txt", 16)
            .unwrap_or_default()
            .trim(),
    );
}
fn apply(value: &str) {
    let zh = match value {
        "zh" => true,
        "en" => false,
        _ => system_chinese(),
    };
    CHINESE.store(zh, Ordering::Relaxed);
    hahascale_serve::text::speak_chinese(zh);
}

/// Exactly n characters of lowercase hexadecimal.
pub fn is_hex(value: &str, n: usize) -> bool {
    value.len() == n
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub fn is_id(value: &str) -> bool {
    is_hex(value, 24)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn files_are_private_and_replaced() {
        let folder = env::temp_dir().join(format!("haha-{}", hex(&random::<8>().unwrap())));
        assert!(write(&folder, "a", Some("1")) && write(&folder, "a", Some("二")));
        assert_eq!(read(&folder, "a", 8).as_deref(), Some("二"));
        assert_eq!(read(&folder, "a", 2), None);
        let mode = |p: &Path| fs::metadata(p).unwrap().mode() & 0o777;
        assert_eq!(
            (mode(&folder), mode(&folder.join("a"))),
            (0o700, 0o600)
        );
        std::os::unix::fs::symlink(folder.join("a"), folder.join("b")).unwrap();
        assert_eq!(read(&folder, "b", 8), None);
        assert!(write(&folder, "a", None) && write(&folder, "a", None));
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
        fs::remove_dir_all(folder).unwrap();
    }
}
