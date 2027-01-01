//! Sends questions for our own domain and addresses to the tunnel, and nothing else: one rule in the
//! name resolution policy table of Windows. Runs only inside the elevated helper.
use crate::sys::{last, wide};
use hahascale_runtime::names::{DOMAIN, RESOLVER, REVERSE};
use std::io;
use windows_sys::{
    core::GUID,
    Win32::System::{LibraryLoader::*, Registry::*, Services::*},
};

/// Always the same key, so that a killed helper leaves at most this rule.
const RULE: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\{6E3A1F0B-52C6-4B7E-9A5D-1C0A8F2D7B31}";

fn check(code: u32) -> io::Result<()> {
    if code == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(code as i32)) }
}
fn put(key: &str, name: &str, kind: u32, data: &[u8]) -> io::Result<()> {
    // SAFETY: terminated names and a buffer of the given size.
    check(unsafe { RegSetKeyValueW(HKEY_LOCAL_MACHINE, wide(key).as_ptr(), wide(name).as_ptr(), kind, data.as_ptr().cast(), data.len() as u32) })
}
fn text(value: &str) -> Vec<u8> {
    wide(value).into_iter().flat_map(u16::to_ne_bytes).collect()
}
fn names(id: &GUID) -> String {
    let tail: String = id.data4.iter().enumerate().map(|(i, b)| format!("{}{b:02x}", if i == 2 { "-" } else { "" })).collect();
    format!(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{{{:08x}-{:04x}-{:04x}-{tail}}}", id.data1, id.data2, id.data3)
}
/// whole are names beside our domain that lead here too.
pub fn set(adapter: &GUID, on: bool, whole: &[String]) -> io::Result<()> {
    let adapter = names(adapter);
    let result = if on {
        // With a dot in front, everything below a name. The list ends with an empty one.
        let mut domain = text(&format!(".{DOMAIN}"));
        REVERSE.iter().for_each(|n| domain.extend(text(&format!(".{n}"))));
        whole.iter().for_each(|n| domain.extend(text(n)));
        domain.extend([0, 0]);
        put(RULE, "Version", REG_DWORD, &2u32.to_ne_bytes())
            .and_then(|_| put(RULE, "Name", REG_MULTI_SZ, &domain))
            .and_then(|_| put(RULE, "GenericDNSServers", REG_SZ, &text(&RESOLVER.to_string())))
            .and_then(|_| put(RULE, "ConfigOptions", REG_DWORD, &8u32.to_ne_bytes()))
            .and_then(|_| put(RULE, "Comment", REG_SZ, &text("hahascale")))
            // Names without a domain get this one.
            .and_then(|_| put(&adapter, "Domain", REG_SZ, &text(DOMAIN)))
    } else {
        // SAFETY: terminated names.
        unsafe {
            RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, wide(&adapter).as_ptr(), wide("Domain").as_ptr());
            RegDeleteTreeW(HKEY_LOCAL_MACHINE, wide(RULE).as_ptr());
        }
        Ok(())
    };
    let _ = reload();
    if result.is_err() && on {
        let _ = set_off();
    }
    result
}
fn set_off() -> io::Result<()> {
    // SAFETY: a terminated name.
    check(unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, wide(RULE).as_ptr()) })
}
/// The DNS client reads the table again and forgets earlier answers.
fn reload() -> io::Result<()> {
    // SAFETY: handles are closed once each; the function has this signature.
    unsafe {
        let manager = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return Err(last());
        }
        let service = OpenServiceW(manager, wide("Dnscache").as_ptr(), SERVICE_PAUSE_CONTINUE);
        if !service.is_null() {
            let mut status = SERVICE_STATUS::default();
            ControlService(service, SERVICE_CONTROL_PARAMCHANGE, &mut status);
            CloseServiceHandle(service);
        }
        CloseServiceHandle(manager);
        let lib = LoadLibraryExW(wide("dnsapi.dll").as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if let Some(flush) = GetProcAddress(lib, c"DnsFlushResolverCache".as_ptr().cast()) {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, unsafe extern "system" fn() -> i32>(flush)();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_key_of_an_adapter() {
        let id = windows_sys::core::GUID::from_u128(0x0123abcd_4567_89ab_cdef_0123456789ab);
        assert!(super::names(&id).ends_with(r"\{0123abcd-4567-89ab-cdef-0123456789ab}"));
    }
}
