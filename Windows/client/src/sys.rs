//! Small safe wrappers over the Windows calls shared by the other modules.
use std::{
    ffi::OsStr,
    fs,
    io::{self, Read, Write},
    os::windows::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    sync::{Mutex, MutexGuard},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, LocalFree, HANDLE},
    Security::Cryptography::{
        BCryptGenRandom, BCryptHash, CryptProtectData, CryptUnprotectData, BCRYPT_SHA256_ALG_HANDLE,
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    },
    Storage::FileSystem::{MoveFileExW, FILE_ATTRIBUTE_REPARSE_POINT, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH},
    System::SystemInformation::GetSystemTimeAsFileTime,
};

pub fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}
pub fn narrow(text: &[u16]) -> String {
    let end = text.iter().position(|c| *c == 0).unwrap_or(text.len());
    String::from_utf16_lossy(&text[..end])
}
pub fn bad() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
pub fn last() -> io::Error {
    io::Error::last_os_error()
}

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Free of control, format and line separator characters.
pub fn printable(text: &str) -> bool {
    !text.chars().any(|c| {
        c.is_control()
            || matches!(c, '\u{ad}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}' | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{180e}'
                | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206f}' | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}' | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0001}'..='\u{e007f}')
    })
}
/// A kernel handle that is closed once.
pub struct Handle(pub HANDLE);
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}
impl Handle {
    pub fn new(raw: HANDLE) -> io::Result<Handle> {
        if raw.is_null() || raw as isize == -1 {
            Err(last())
        } else {
            Ok(Handle(raw))
        }
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle is owned and valid.
        unsafe { CloseHandle(self.0) };
    }
}

pub fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut out = [0; N];
    // SAFETY: the buffer is writable for its whole length.
    let status = unsafe {
        BCryptGenRandom(null_mut(), out.as_mut_ptr(), N as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG)
    };
    if status == 0 { Ok(out) } else { Err(io::ErrorKind::Other.into()) }
}
pub fn sha256(data: &[u8]) -> io::Result<[u8; 32]> {
    let mut out = [0; 32];
    let size = u32::try_from(data.len()).map_err(|_| bad())?;
    // SAFETY: both buffers live through the call; the handle is a pseudo handle.
    let status = unsafe {
        BCryptHash(BCRYPT_SHA256_ALG_HANDLE, null(), 0, data.as_ptr(), size, out.as_mut_ptr(), 32)
    };
    if status == 0 { Ok(out) } else { Err(io::ErrorKind::Other.into()) }
}
pub fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}
/// A new lower-case identifier with 128 random bits.
pub fn nonce() -> io::Result<String> {
    Ok(hex(&random::<16>()?))
}

fn protection(data: &[u8], purpose: &str, seal: bool) -> io::Result<Vec<u8>> {
    let blob = |v: &[u8]| CRYPT_INTEGER_BLOB { cbData: v.len() as u32, pbData: v.as_ptr() as *mut u8 };
    let (input, entropy) = (blob(data), blob(purpose.as_bytes()));
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() };
    // SAFETY: inputs are only read. The output is copied and freed below.
    unsafe {
        let ok = if seal {
            CryptProtectData(&input, null(), &entropy, null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        } else {
            CryptUnprotectData(&input, null_mut(), &entropy, null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        };
        if ok == 0 || out.pbData.is_null() {
            return Err(bad());
        }
        let raw = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
        let copy = raw.to_vec();
        raw.fill(0);
        LocalFree(out.pbData.cast());
        Ok(copy)
    }
}
/// Readable only by this Windows user, and only for the same purpose.
pub fn protect(data: &[u8], purpose: &str) -> io::Result<Vec<u8>> {
    protection(data, purpose, true)
}
pub fn unprotect(data: &[u8], purpose: &str) -> io::Result<Vec<u8>> {
    protection(data, purpose, false)
}

const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
pub fn base64(data: &[u8]) -> String {
    let mut out = String::new();
    for part in data.chunks(3) {
        let n = (0..3).fold(0, |n, i| n << 8 | u32::from(part.get(i).copied().unwrap_or(0)));
        for i in 0..4 {
            out.push(if i <= part.len() { TABLE[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}
/// Canonical padded text only.
pub fn unbase64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut bits, mut n) = (0u32, 0);
    for c in text.trim_end_matches('=').bytes() {
        bits = bits << 6 | TABLE.iter().position(|v| *v == c)? as u32;
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    (base64(&out) == text).then_some(out)
}

pub fn is_link(meta: &fs::Metadata) -> bool {
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}
/// Reads a small regular file. Links and unexpected sizes are refused.
pub fn read_small(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || is_link(&meta) || meta.len() < 1 || meta.len() > limit {
        return Err(bad());
    }
    let mut out = Vec::new();
    fs::File::open(path)?.take(limit + 1).read_to_end(&mut out)?;
    if out.len() as u64 > limit { Err(bad()) } else { Ok(out) }
}
pub fn rename(from: &Path, to: &Path) -> io::Result<()> {
    let (from, to) = (wide(from), wide(to));
    // SAFETY: both names are terminated.
    let ok = unsafe {
        MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)
    };
    if ok == 0 { Err(last()) } else { Ok(()) }
}
/// Replaces the file in one step, so a reader sees the old or the new content.
pub fn replace(path: &Path, data: &[u8]) -> io::Result<()> {
    if fs::symlink_metadata(path).is_ok_and(|m| is_link(&m)) {
        return Err(bad());
    }
    let folder = path.parent().ok_or_else(bad)?;
    fs::create_dir_all(folder)?;
    let mut temp = path.as_os_str().to_owned();
    temp.push(format!(".{}.tmp", nonce()?));
    let temp = PathBuf::from(temp);
    let written = (|| {
        let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&temp)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        rename(&temp, path)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&temp);
    }
    written
}
/// Missing already counts as removed.
pub fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// 100 ns units since 1601, as Windows stamps processes and files.
pub fn file_time() -> u64 {
    let mut t = Default::default();
    // SAFETY: the structure is writable.
    unsafe { GetSystemTimeAsFileTime(&mut t) };
    u64::from(t.dwHighDateTime) << 32 | u64::from(t.dwLowDateTime)
}
/// Milliseconds since 1970.
pub fn wall() -> i64 {
    (file_time() / 10_000) as i64 - 11_644_473_600_000
}

#[cfg(test)]
pub fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hahascale-test-{name}-{}", nonce().unwrap()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn protection_is_bound_to_its_purpose() {
        let sealed = protect(b"secret", "a").unwrap();
        assert!(!sealed.windows(6).any(|v| v == b"secret"));
        assert_eq!(unprotect(&sealed, "a").unwrap(), b"secret");
        assert!(unprotect(&sealed, "b").is_err());
        assert_eq!(
            hex(&sha256(b"abc").unwrap()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        for text in ["", "YQ==", "YWI=", "YWJj"] {
            assert_eq!(base64(&unbase64(text).unwrap()), text);
        }
        assert!(["YQ", "YR==", "Y", "Y*=="].iter().all(|v| unbase64(v).is_none()));
        assert_ne!(nonce().unwrap(), nonce().unwrap());
    }
    #[test]
    fn files_are_replaced_whole() {
        let dir = scratch("files");
        let file = dir.join("sub").join("x.txt");
        replace(&file, b"one").unwrap();
        replace(&file, b"two").unwrap();
        assert_eq!(read_small(&file, 8).unwrap(), b"two");
        assert!(read_small(&file, 2).is_err());
        assert_eq!(fs::read_dir(dir.join("sub")).unwrap().count(), 1);
        remove(&file).unwrap();
        remove(&file).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}
