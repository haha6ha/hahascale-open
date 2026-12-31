//! Starting: one instance per user session, and the events that a second
//! start and the installer use.
use crate::{
    adapter,
    app::App,
    autostart::{Autostart, ARGUMENT},
    gfx, lang,
    lang::l,
    process,
    store::Store,
    sys::{wide, Handle},
    win,
};
use std::{io, ptr::null, sync::atomic::Ordering::Relaxed};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, SECURITY_ATTRIBUTES},
    System::{
        LibraryLoader::{SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32},
        Threading::*,
    },
};

/// The installer asks this one process to end. Only its own user may.
fn quit_event() -> Option<Handle> {
    let name = format!(r"Local\hahascale-Quit-{}-{}", std::process::id(), adapter::own_stamp().ok()?);
    let rights = wide(format!("D:P(A;;0x1f0003;;;{})", process::user_sid(None).ok()?));
    // SAFETY: terminated strings; the descriptor is freed after its use.
    unsafe {
        let mut descriptor = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(rights.as_ptr(), 1, &mut descriptor, std::ptr::null_mut()) == 0 {
            return None;
        }
        let access = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: descriptor, bInheritHandle: 0 };
        let event = CreateEventW(&access, 0, 0, wide(name).as_ptr());
        let fresh = GetLastError() != ERROR_ALREADY_EXISTS;
        LocalFree(descriptor);
        Handle::new(event).ok().filter(|_| fresh)
    }
}
/// Calls `f` each time the event is set.
fn on_event(event: Handle, f: impl Fn() + Send + 'static) {
    std::thread::spawn(move || {
        let event = event;
        // SAFETY: the thread owns the handle.
        while unsafe { WaitForSingleObject(event.0, INFINITE) } == WAIT_OBJECT_0 {
            f();
        }
    });
}
fn app(store: Store) -> Result<App, i32> {
    App::new(store).map_err(|e| e.code().0)
}
fn code(e: io::Error) -> i32 {
    e.raw_os_error().map_or(E_FAIL, |c| if c > 0 { 0x8007_0000u32 as i32 | c & 0xffff } else { c })
}
fn preview() -> Result<(), i32> {
    let mut a = app(Store(None))?;
    a.demo = true;
    win::run(a, l("hahascale · 离线预览", "hahascale · Offline preview"), |a| {
        a.frozen = true;
        a.reveal();
    })
    .map_err(code)
}
fn normal(background: bool) -> Result<(), i32> {
    // SAFETY: terminated names; both handles are owned.
    let (show, one, second) = unsafe {
        let show = CreateEventW(null(), 0, 0, wide(r"Local\P2PLink-Show-731bfa89").as_ptr());
        let one = CreateMutexW(null(), 1, wide(r"Local\P2PLink-Desktop-731bfa89").as_ptr());
        let second = GetLastError() == ERROR_ALREADY_EXISTS;
        (Handle::new(show).map_err(code)?, Handle::new(one).map_err(code)?, second)
    };
    if second {
        if !background {
            // SAFETY: the handle is open.
            unsafe { SetEvent(show.0) };
        }
        return Ok(());
    }
    let mut a = app(Store::open())?;
    a.background = true;
    let ui = a.ui.clone();
    on_event(show, move || ui.post(App::reveal));
    if let Some(event) = quit_event() {
        let ui = a.ui.clone();
        on_event(event, move || {
            ui.post(|a| {
                // A system dialog waits for an answer: the installer asks again.
                if !a.win.blocked() {
                    a.quit();
                }
            })
        });
    }
    if let Some(data) = a.store.folder() {
        crate::update::clean(data);
    }
    crate::console::listen(&a.ui);
    Autostart::new().repair();
    let done = win::run(a, "hahascale", |a| {
        let tip = a.tray_tip();
        a.win.show_tray(&tip);
        if !a.win.has_tray() {
            a.win.title(&format!("hahascale{}", l("   ·   托盘不可用", "   ·   Tray unavailable")));
        }
        a.restore();
        if !background || !a.win.has_tray() {
            a.reveal();
        }
    });
    drop(one);
    done.map_err(code)
}
/// The exit code of the program.
pub fn start() -> i32 {
    // SAFETY: a constant flag.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
    let args: Vec<String> = std::env::args_os().skip(1).map(|v| v.to_string_lossy().into_owned()).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if adapter::is_helper(&args) {
        return adapter::helper(&args);
    }
    if args == [crate::sshd::HELPER] {
        return crate::sshd::helper();
    }
    #[cfg(debug_assertions)]
    if let ["--fixture", address] = args[..] {
        return i32::from(crate::engine::fixture(address).is_err());
    }
    let offline = args.contains(&"--preview");
    let store = if offline { Store(None) } else { Store::open() };
    lang::load(store.folder());
    gfx::SOFTWARE.store(args.contains(&"--software"), Relaxed);
    match if offline { preview() } else { normal(args.contains(&ARGUMENT)) } {
        Ok(()) => 0,
        Err(e) => {
            // Never include account names or paths in a launch error.
            let note = l(
                "无法打开 hahascale。请修复安装或重新完整解压程序包。\n错误码  0x",
                "Could not open hahascale. Repair the installation or extract the full package again.\nError code  0x",
            );
            win::alert(&format!("{note}{e:08X}"));
            1
        }
    }
}
