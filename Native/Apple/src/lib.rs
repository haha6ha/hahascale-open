//! The platform extension supplies TUN packets and a serialized event loop.
//! WSS, TLS, session validation, fallback and UDP live in the same runtime
//! as Linux and Windows. Neither the account cookie nor password crosses this ABI.
#![deny(unsafe_op_in_unsafe_fn)]
use hahascale_runtime::{Identity, Runtime};
use std::{
    collections::VecDeque,
    ffi::{c_char, CStr},
    ptr,
};

pub struct Session {
    rt: Runtime,
    packets: VecDeque<Vec<u8>>,
}
fn failure_code(error: &std::io::Error) -> i32 {
    use std::io::ErrorKind::*;
    match error.kind() {
        TimedOut | ConnectionAborted | ConnectionReset | ConnectionRefused | NotConnected
        | UnexpectedEof | BrokenPipe | HostUnreachable | NetworkUnreachable | NetworkDown
        | AddrNotAvailable => 1,
        _ => 2,
    }
}
/// # Safety
/// The failure output must be writable and disjoint from the inputs.
/// All five strings must be live NUL-terminated UTF-8 inputs for this call.
#[no_mangle]
pub unsafe extern "C" fn hr_open(
    origin: *const c_char,
    token: *const c_char,
    id: *const c_char,
    ip: *const c_char,
    identity: *const c_char,
    shared: i32,
    exit: u16,
    failure: *mut i32,
) -> *mut Session {
    let Some(status) = (unsafe { failure.as_mut() }) else {
        return ptr::null_mut();
    };
    *status = 2;
    if !matches!(shared, 0 | 1)
        || exit >= 65534
        || [origin, token, id, ip, identity].iter().any(|s| s.is_null())
    {
        return ptr::null_mut();
    }
    let [Ok(origin), Ok(token), Ok(id), Ok(ip), Ok(identity)] =
        [origin, token, id, ip, identity].map(|p| unsafe { CStr::from_ptr(p) }.to_str())
    else {
        return ptr::null_mut();
    };
    // Never a new secret in place of a damaged one: the other devices would warn.
    let Some(identity) = Identity::parse(identity) else {
        return ptr::null_mut();
    };
    let mut rt = match Runtime::connect(origin, token, id, ip, identity) {
        Ok(value) => value,
        Err(e) => {
            *status = failure_code(&e);
            return ptr::null_mut();
        }
    };
    rt.set_direct_share(shared == 1);
    if rt.select_exit((exit != 0).then_some(exit)).is_err() {
        return ptr::null_mut();
    }
    *status = 0;
    Box::into_raw(Box::new(Session {
        rt,
        packets: VecDeque::new(),
    }))
}
// Writes the text and a final NUL. Returns its length, or -1 if it does not fit.
unsafe fn give(text: &str, out: *mut c_char, capacity: usize) -> i32 {
    if out.is_null() || capacity <= text.len() {
        return -1;
    }
    unsafe {
        ptr::copy_nonoverlapping(text.as_ptr(), out.cast(), text.len());
        out.add(text.len()).write(0);
    }
    text.len() as i32
}
/// A new secret for this device: 64 characters. Keep it in the Keychain.
/// # Safety
/// Output points to capacity writable bytes.
#[no_mangle]
pub unsafe extern "C" fn hr_new_identity(out: *mut c_char, capacity: usize) -> i32 {
    match Identity::generate() {
        Ok(v) => unsafe { give(&v.to_text(), out, capacity) },
        Err(_) => -1,
    }
}
/// The `publicKey` of the ticket request, or -1 if the identity is damaged.
/// # Safety
/// A live NUL-terminated input and an output with capacity writable bytes.
#[no_mangle]
pub unsafe extern "C" fn hr_public_key(
    identity: *const c_char,
    out: *mut c_char,
    capacity: usize,
) -> i32 {
    if identity.is_null() {
        return -1;
    }
    let text = unsafe { CStr::from_ptr(identity) }.to_str();
    match text.ok().and_then(Identity::parse) {
        Some(v) => unsafe { give(&v.public(), out, capacity) },
        None => -1,
    }
}
/// The next first key of another device, as a line to add to the identity text.
/// Returns 0 if there is none.
/// # Safety
/// Exclusive session and a disjoint output buffer with at least 90 bytes.
#[no_mangle]
pub unsafe extern "C" fn hr_learned(s: *mut Session, out: *mut c_char, capacity: usize) -> i32 {
    let Some(v) = (unsafe { s.as_mut() }) else {
        return -1;
    };
    if out.is_null() || capacity < 90 {
        return -1;
    }
    match v.rt.learned() {
        Some((id, key)) => {
            let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
            unsafe { give(&format!("{} {}", hex(&id), hex(&key)), out, capacity) }
        }
        None => 0,
    }
}
/// The safety code of a device. Returns 0 for a known key, 1 for a changed one
/// and -1 if the device has no key.
/// # Safety
/// Exclusive session and a disjoint output buffer with capacity bytes.
#[no_mangle]
pub unsafe extern "C" fn hr_safety(
    s: *mut Session,
    slot: u16,
    out: *mut c_char,
    capacity: usize,
) -> i32 {
    let Some(v) = (unsafe { s.as_mut() }) else {
        return -1;
    };
    match v.rt.protected().get(&slot) {
        Some((changed, code)) if unsafe { give(code, out, capacity) } > 0 => *changed as i32,
        _ => -1,
    }
}
/// Only after the person compared the safety code of a changed key.
/// # Safety
/// Exclusive session.
#[no_mangle]
pub unsafe extern "C" fn hr_trust(s: *mut Session, slot: u16) {
    if let Some(v) = unsafe { s.as_mut() } {
        v.rt.trust(slot);
    }
}
/// # Safety
/// Relinquish the only owner after all event readers have been cancelled.
#[no_mangle]
pub unsafe extern "C" fn hr_close(s: *mut Session) {
    if !s.is_null() {
        drop(unsafe { Box::from_raw(s) })
    }
}
/// # Safety
/// A live session. The returned descriptor is borrowed and must not be closed.
#[no_mangle]
pub unsafe extern "C" fn hr_fd(s: *mut Session, index: u8) -> i32 {
    #[cfg(unix)]
    if let Some(session) = unsafe { s.as_ref() } {
        let (wss, udp, udp6) = session.rt.descriptors();
        return match index {
            0 => wss,
            1 => udp,
            2 => udp6,
            _ => -1,
        };
    }
    let _ = (s, index);
    -1
}
/// # Safety
/// All access to the live session must be exclusive. Drain output after each poll.
#[no_mangle]
pub unsafe extern "C" fn hr_poll(s: *mut Session) -> i32 {
    let Some(v) = (unsafe { s.as_mut() }) else {
        return -1;
    };
    if !v.packets.is_empty() {
        return -1;
    }
    match v.rt.poll() {
        Ok(packets) => {
            v.packets.extend(packets);
            v.packets.len() as i32
        }
        Err(e) => -failure_code(&e),
    }
}
/// # Safety
/// Exclusive session. Input points to length readable bytes disjoint from it.
#[no_mangle]
pub unsafe extern "C" fn hr_submit(s: *mut Session, data: *const u8, length: usize) -> i32 {
    let Some(v) = (unsafe { s.as_mut() }) else {
        return -1;
    };
    if data.is_null() || !(20..=1280).contains(&length) {
        return 0;
    }
    let packet = unsafe { std::slice::from_raw_parts(data, length) };
    match v.rt.submit_tun(packet) {
        Ok(_) => 0,
        Err(e) => -failure_code(&e),
    }
}
/// # Safety
/// Exclusive session and a disjoint output buffer with capacity bytes.
#[no_mangle]
pub unsafe extern "C" fn hr_next(s: *mut Session, out: *mut u8, capacity: usize) -> i32 {
    let Some(v) = (unsafe { s.as_mut() }) else {
        return -1;
    };
    if out.is_null() || capacity < 1280 {
        return -1;
    }
    let Some(p) = v.packets.pop_front() else {
        return 0;
    };
    if !(20..=1280).contains(&p.len()) {
        return -1;
    }
    unsafe { ptr::copy_nonoverlapping(p.as_ptr(), out, p.len()) };
    p.len() as i32
}
/// # Safety
/// Session is live and serialized.
#[no_mangle]
pub unsafe extern "C" fn hr_status(s: *mut Session) -> i32 {
    unsafe { s.as_ref() }
        .and_then(|v| v.rt.exit_status())
        .map_or(-1, |i| i[2] as i32)
}
/// # Safety
/// Session is live. Array points to at least capacity writable elements.
#[no_mangle]
pub unsafe extern "C" fn hr_paths(
    s: *mut Session,
    kind: u8,
    out: *mut u16,
    capacity: usize,
) -> usize {
    let Some(v) = (unsafe { s.as_ref() }) else {
        return 0;
    };
    if out.is_null() {
        return 0;
    }
    let slots = v.rt.paths(kind);
    let n = slots.len().min(capacity);
    unsafe { ptr::copy_nonoverlapping(slots.as_ptr(), out, n) }
    n
}
#[test]
fn invalid_inputs_do_not_connect() {
    let a = c"".as_ptr();
    unsafe {
        let mut status = 0;
        assert!(hr_open(a, a, a, a, a, 0, 0, &mut status).is_null());
        assert_eq!(status, 2);
        assert!(hr_open(ptr::null(), a, a, a, a, 1, 0, &mut status).is_null());
        assert_eq!(status, 2);
        assert!(hr_open(a, a, a, a, a, 1, 0, ptr::null_mut()).is_null());
        assert_eq!(hr_next(ptr::null_mut(), ptr::null_mut(), 1280), -1);
        hr_close(ptr::null_mut())
    }
}

#[test]
fn identity_is_kept_or_refused() {
    let (mut text, mut key, mut again) = ([0; 65], [0; 65], [0; 65]);
    unsafe {
        assert_eq!(hr_new_identity(text.as_mut_ptr(), 64), -1);
        assert_eq!(hr_new_identity(text.as_mut_ptr(), 65), 64);
        assert_eq!(hr_public_key(text.as_ptr(), key.as_mut_ptr(), 65), 64);
        assert_eq!(hr_public_key(text.as_ptr(), again.as_mut_ptr(), 65), 64);
        assert!(key == again && key != text);
        assert_eq!(hr_public_key(c"damaged".as_ptr(), key.as_mut_ptr(), 65), -1);
        assert_eq!(hr_public_key(ptr::null(), key.as_mut_ptr(), 65), -1);
        assert_eq!(hr_learned(ptr::null_mut(), key.as_mut_ptr(), 65), -1);
        assert_eq!(hr_safety(ptr::null_mut(), 2, key.as_mut_ptr(), 65), -1);
        hr_trust(ptr::null_mut(), 2);
    }
}

#[test]
fn stop_retries_for_policy_protocol_and_tls_failures() {
    use std::io::ErrorKind::*;
    for kind in [InvalidData, InvalidInput, PermissionDenied] {
        assert_eq!(failure_code(&kind.into()), 2);
    }
    for kind in [ConnectionReset, TimedOut, NetworkUnreachable] {
        assert_eq!(failure_code(&kind.into()), 1);
    }
}
