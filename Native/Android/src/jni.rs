//! The five array functions of the JNI table that this library uses, and the
//! entry points of link.haha.p2p.NativeMesh. Text crosses as bytes, because
//! JNI strings are not UTF-8.
use crate::{close, engine, open};
use std::ffi::c_void;

type Object = *mut c_void;
type Env = *mut *const [*const c_void; 233];

/// SAFETY: every caller passes the environment of its own native method.
unsafe fn length(env: Env, array: Object) -> i32 {
    if array.is_null() {
        return 0;
    }
    // SAFETY: slot 171 is GetArrayLength in every JNI version.
    unsafe {
        let call: extern "system" fn(Env, Object) -> i32 = std::mem::transmute((**env)[171]);
        call(env, array)
    }
}
/// SAFETY: as above. The range must lie within the array.
unsafe fn read(env: Env, array: Object, n: i32) -> Vec<u8> {
    let mut bytes = vec![0u8; n as usize];
    // SAFETY: slot 200 is GetByteArrayRegion. The buffer holds n bytes.
    unsafe {
        let call: extern "system" fn(Env, Object, i32, i32, *mut u8) =
            std::mem::transmute((**env)[200]);
        call(env, array, 0, n, bytes.as_mut_ptr());
    }
    bytes
}
/// SAFETY: as above. The array must hold at least the given bytes.
unsafe fn write(env: Env, array: Object, bytes: &[u8]) {
    // SAFETY: slot 208 is SetByteArrayRegion.
    unsafe {
        let call: extern "system" fn(Env, Object, i32, i32, *const u8) =
            std::mem::transmute((**env)[208]);
        call(env, array, 0, bytes.len() as i32, bytes.as_ptr());
    }
}
/// SAFETY: as above. Null means that Java already has a pending exception.
unsafe fn text(env: Env, value: Option<String>) -> Object {
    let Some(value) = value else {
        return std::ptr::null_mut();
    };
    // SAFETY: slot 176 is NewByteArray.
    unsafe {
        let call: extern "system" fn(Env, i32) -> Object = std::mem::transmute((**env)[176]);
        let array = call(env, value.len() as i32);
        if !array.is_null() {
            write(env, array, value.as_bytes());
        }
        array
    }
}

#[no_mangle]
extern "system" fn Java_link_haha_p2p_NativeMesh_open(_: Env, _: Object) -> i64 {
    open()
}
#[no_mangle]
extern "system" fn Java_link_haha_p2p_NativeMesh_close(_: Env, _: Object, id: i64) {
    close(id)
}
#[no_mangle]
unsafe extern "system" fn Java_link_haha_p2p_NativeMesh_call(
    env: Env,
    _: Object,
    id: i64,
    line: Object,
) -> Object {
    // SAFETY: the JVM passes a live environment and a byte array.
    unsafe {
        let line = read(env, line, length(env, line));
        let answer = std::str::from_utf8(&line)
            .ok()
            .and_then(|line| engine(id)?.call(line));
        text(env, answer)
    }
}
/// The password stays on this device. The server only receives the result.
#[no_mangle]
unsafe extern "system" fn Java_link_haha_p2p_NativeMesh_proof(
    env: Env,
    _: Object,
    password: Object,
    salt: Object,
) -> Object {
    // SAFETY: the JVM passes a live environment and two byte arrays.
    unsafe {
        let password = read(env, password, length(env, password));
        let salt = read(env, salt, length(env, salt));
        let proof = std::str::from_utf8(&password)
            .ok()
            .zip(std::str::from_utf8(&salt).ok())
            .map(|(password, salt)| hahascale_links::password_proof(password, salt));
        text(env, proof)
    }
}
#[no_mangle]
unsafe extern "system" fn Java_link_haha_p2p_NativeMesh_run(
    env: Env,
    _: Object,
    id: i64,
) -> Object {
    // SAFETY: the JVM passes a live environment.
    unsafe { text(env, engine(id).and_then(|e| e.run())) }
}
#[no_mangle]
unsafe extern "system" fn Java_link_haha_p2p_NativeMesh_directory(
    env: Env,
    _: Object,
    id: i64,
    link: i32,
) -> Object {
    // SAFETY: the JVM passes a live environment.
    unsafe { text(env, engine(id).and_then(|e| e.directory(link))) }
}
#[no_mangle]
unsafe extern "system" fn Java_link_haha_p2p_NativeMesh_feed(
    env: Env,
    _: Object,
    id: i64,
    link: i32,
    data: Object,
    n: i32,
) -> u8 {
    // SAFETY: the JVM passes a live environment and a byte array.
    unsafe {
        if n < 0 || n > length(env, data) {
            return 0;
        }
        let bytes = read(env, data, n);
        u8::from(engine(id).is_some_and(|e| e.feed(link, &bytes)))
    }
}
#[no_mangle]
unsafe extern "system" fn Java_link_haha_p2p_NativeMesh_output(
    env: Env,
    _: Object,
    id: i64,
    link: i32,
    data: Object,
) -> i32 {
    // SAFETY: the JVM passes a live environment and a byte array.
    unsafe {
        let mut bytes = vec![0; length(env, data) as usize];
        let n = engine(id).map_or(0, |e| e.output(link, &mut bytes));
        if n > 0 {
            write(env, data, &bytes[..n]);
        }
        n as i32
    }
}
