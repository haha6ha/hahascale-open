//! Values below the current user's registry key.
use crate::sys::{narrow, wide};
use std::ptr::null_mut;
use windows_sys::Win32::System::Registry::*;

pub fn read(key: &str, name: &str) -> Option<Vec<u8>> {
    let mut data = vec![0u8; 4096];
    let mut n = data.len() as u32;
    // SAFETY: terminated names and a buffer of n bytes.
    let code = unsafe {
        RegGetValueW(HKEY_CURRENT_USER, wide(key).as_ptr(), wide(name).as_ptr(), RRF_RT_ANY, null_mut(), data.as_mut_ptr().cast(), &mut n)
    };
    data.truncate(n as usize);
    (code == 0).then_some(data)
}
pub fn text(key: &str, name: &str) -> Option<String> {
    let units: Vec<u16> = read(key, name)?.chunks_exact(2).map(|c| u16::from_ne_bytes([c[0], c[1]])).collect();
    Some(narrow(&units[..units.iter().position(|c| *c == 0).unwrap_or(units.len())]))
}
pub fn write(key: &str, name: &str, value: &str) -> bool {
    let value = wide(value);
    // SAFETY: terminated strings; the size is in bytes.
    unsafe {
        RegSetKeyValueW(HKEY_CURRENT_USER, wide(key).as_ptr(), wide(name).as_ptr(), REG_SZ, value.as_ptr().cast(), value.len() as u32 * 2) == 0
    }
}
pub fn delete(key: &str, name: &str) {
    // SAFETY: terminated names.
    unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, wide(key).as_ptr(), wide(name).as_ptr()) };
}
