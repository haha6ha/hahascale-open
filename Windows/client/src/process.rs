//! Who a process is: its account, session, program file and start time.
use crate::sys::{last, narrow, Handle};
use std::{
    io,
    path::{Path, PathBuf},
    ptr::null_mut,
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::ConvertSidToStringSidW, *},
    System::{RemoteDesktop::ProcessIdToSessionId, Threading::*},
};

/// Windows refuses a buffer larger than a class of fixed size needs.
fn token_info(process: Option<HANDLE>, class: i32, size: u32) -> io::Result<[u64; 64]> {
    // SAFETY: the token is closed; the aligned buffer holds up to 512 bytes.
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(process.unwrap_or(GetCurrentProcess()), TOKEN_QUERY, &mut token) == 0 {
            return Err(last());
        }
        let token = Handle::new(token)?;
        let mut out = [0u64; 64];
        let mut n = 0;
        if GetTokenInformation(token.0, class, out.as_mut_ptr().cast(), size.min(512), &mut n) == 0 { Err(last()) } else { Ok(out) }
    }
}
/// Whether this process has administrator rights.
pub fn elevated() -> io::Result<bool> {
    Ok(token_info(None, TokenElevation, size_of::<TOKEN_ELEVATION>() as u32)?[0] != 0)
}
/// The account of a process, by default this one.
pub fn user_sid(process: Option<HANDLE>) -> io::Result<String> {
    let info = token_info(process, TokenUser, 512)?;
    let mut text = null_mut();
    // SAFETY: the buffer holds a TOKEN_USER; the text is freed after use.
    unsafe {
        let user = &*info.as_ptr().cast::<TOKEN_USER>();
        if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 {
            return Err(last());
        }
        let len = (0..).take_while(|i| *text.add(*i) != 0).count();
        let out = narrow(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        Ok(out)
    }
}
/// When a process started, in the units Windows uses for files.
pub fn stamp(process: HANDLE) -> io::Result<u64> {
    let mut t = [FILETIME::default(); 4];
    let [a, b, c, d] = &mut t;
    // SAFETY: all four structures are writable.
    if unsafe { GetProcessTimes(process, a, b, c, d) } == 0 {
        return Err(last());
    }
    Ok((t[0].dwHighDateTime as u64) << 32 | t[0].dwLowDateTime as u64)
}
/// Whether this process has more rights than the desktop of the same user.
#[allow(dead_code)]
pub fn raised() -> bool {
    token_info(None, TokenElevationType, 4).is_ok_and(|v| v[0] as u32 as i32 == TokenElevationTypeFull)
}
pub fn session(id: u32) -> Option<u32> {
    let mut out = 0;
    // SAFETY: out is writable.
    (unsafe { ProcessIdToSessionId(id, &mut out) } != 0).then_some(out)
}
pub fn image(process: HANDLE) -> io::Result<PathBuf> {
    let (mut name, mut n) = (vec![0u16; 32768], 32768);
    // SAFETY: the buffer has n characters.
    if unsafe { QueryFullProcessImageNameW(process, 0, name.as_mut_ptr(), &mut n) } == 0 {
        return Err(last());
    }
    Ok(narrow(&name[..n as usize]).into())
}
pub fn same_path(a: &Path, b: &Path) -> bool {
    a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn windows_answers_about_this_process() {
        // Any error reads as "not elevated" and keeps the adapter off.
        elevated().unwrap();
        assert!(user_sid(None).unwrap().starts_with("S-1-5-"));
        // The size that broke the adapter in 1.9.17.
        assert!(token_info(None, TokenElevation, 512).is_err());
    }
}
