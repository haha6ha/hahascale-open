//! Finds, starts and removes the task that holds the approval. Shared with
//! the installer. [`crate::grant`] creates it.
use crate::{
    process::user_sid,
    sys::bad,
};
use std::{io, time::Duration};
use windows::{
    core::{Error, BSTR},
    Win32::System::{
        Com::*,
        Ole::{SafeArrayCreateVector, SafeArrayPutElement},
        TaskScheduler::*,
        Variant::*,
    },
};

/// The copy is kept across updates so they need no new approval. Raise this
/// when the program needs a newer helper, or a helper fix must reach users.
const VERSION: u32 = 2;
pub const REMOVE: &str = "remove";

pub fn name(user: &str) -> String {
    format!("hahascale adapter v{VERSION} {user}")
}
pub fn failed(e: Error) -> io::Error {
    io::Error::other(e.message())
}
pub fn root() -> io::Result<ITaskFolder> {
    // SAFETY: plain COM calls on this thread.
    unsafe {
        // Already initialised in another mode is fine.
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
        let service: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER).map_err(failed)?;
        let none = VARIANT::default();
        service.Connect(&none, &none, &none, &none).map_err(failed)?;
        service.GetFolder(&BSTR::from("\\")).map_err(failed)
    }
}
fn find(name: &str) -> io::Result<IRegisteredTask> {
    // SAFETY: as above.
    unsafe { root()?.GetTask(&BSTR::from(name)).map_err(failed) }
}
fn current() -> io::Result<IRegisteredTask> {
    find(&name(&user_sid(None)?))
}
fn start(task: &IRegisteredTask, args: [&str; 4]) -> io::Result<()> {
    // SAFETY: as above.
    unsafe { task.RunEx(&arguments(&args)?, 0, 0, &BSTR::new()).map(|_| ()).map_err(failed) }
}
/// An older task removes itself and its copy.
pub fn revoke_older(user: &str) {
    for version in 1..VERSION {
        if let Ok(task) = find(&format!("hahascale adapter v{version} {user}")) {
            let _ = start(&task, [REMOVE, "0", "0", "0"]);
        }
    }
}
pub fn exists() -> bool {
    current().is_ok()
}
pub fn arguments(args: &[&str]) -> io::Result<VARIANT> {
    // SAFETY: the array is owned by the returned variant, which frees it.
    unsafe {
        let list = SafeArrayCreateVector(VT_BSTR, 0, args.len() as u32);
        if list.is_null() {
            return Err(bad());
        }
        let mut out = VARIANT::default();
        let inner = &mut *out.Anonymous.Anonymous;
        inner.vt = VARENUM(VT_ARRAY.0 | VT_BSTR.0);
        inner.Anonymous.parray = list;
        for (i, text) in args.iter().enumerate() {
            let text = BSTR::from(*text);
            SafeArrayPutElement(list, &(i as i32), text.as_ptr().cast()).map_err(failed)?;
        }
        Ok(out)
    }
}
pub fn run(args: [&str; 4]) -> io::Result<()> {
    start(&current()?, args)
}
/// The task removes itself, so turning the option off needs no approval.
pub fn revoke() -> bool {
    if let Ok(user) = user_sid(None) {
        revoke_older(&user);
    }
    if !exists() {
        return true;
    }
    let _ = run([REMOVE, "0", "0", "0"]);
    (0..50).any(|_| {
        std::thread::sleep(Duration::from_millis(100));
        !exists()
    })
}
