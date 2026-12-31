#![cfg_attr(not(test), windows_subsystem = "windows")]
//! Installs, updates, repairs and removes hahascale for the current Windows
//! user. Works offline and never asks for administrator rights.
#[allow(dead_code)]
mod bundle;
mod deploy;
mod files;
#[allow(dead_code)]
#[path = "../../client/src/lang.rs"]
mod lang;
#[allow(dead_code)]
#[path = "../../client/src/process.rs"]
mod process;
mod real;
#[path = "../../client/src/registry.rs"]
mod registry;
#[allow(dead_code)]
#[path = "../../client/src/sys.rs"]
mod sys;
#[allow(dead_code)]
#[path = "../../client/src/task.rs"]
mod task;
#[cfg(test)]
mod tests;
mod window;

use bundle::Package;
use deploy::{Action, Deployment, Plan, Version};
use lang::l;
use real::{folder, own_entry, Real};
use std::{io, path::Path};
use sys::{bad, nonce, wide, Handle};
use windows::Win32::UI::Shell::{FOLDERID_Desktop, FOLDERID_LocalAppData, FOLDERID_Programs};
use windows_sys::Win32::{
    Foundation::{GetLastError, ERROR_ALREADY_EXISTS},
    System::{
        LibraryLoader::{SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32},
        Threading::CreateMutexW,
    },
};

/// The installed uninstaller cannot delete itself, so a checked copy runs.
fn relaunch(d: &Deployment<Real>, exe: &Path) -> deploy::Result<()> {
    let e = own_entry(&d.system)?;
    if !process::same_path(exe, &e.remover_path()) {
        return Err(bad().into());
    }
    let copy = std::env::temp_dir().join(format!("HahaRemove-{}.exe", nonce()?));
    bundle::write_new(&copy, &std::fs::read(exe)?)?;
    real::start(&copy, "--confirm")?;
    Ok(())
}
fn run(args: &[String]) -> deploy::Result<i32> {
    let exe = std::env::current_exe()?;
    let package = Package::read(std::fs::read(&exe)?)?;
    if package.version != env!("CARGO_PKG_VERSION") {
        return Err(bad().into());
    }
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    let remover = package.remover_only();
    if args == ["--verify"] {
        if !remover {
            package.unpack(None, &|_| ())?;
        }
        return Ok(0);
    }
    let programs = folder(&FOLDERID_LocalAppData)?.join("Programs");
    let real = Real { programs: programs.clone() };
    let d = Deployment::new(real, programs, folder(&FOLDERID_Programs)?, folder(&FOLDERID_Desktop)?);
    if remover && args.is_empty() {
        return relaunch(&d, &exe).map(|_| 0);
    }
    // The program or its command downloaded this file, and the user has agreed there.
    let update = !remover && args == ["--update"];
    if !update && args != if remover { &["--confirm"][..] } else { &[] } {
        return Ok(2);
    }
    // SAFETY: a terminated name; the handle lives until the window closes.
    let (one, second) = unsafe { (CreateMutexW(std::ptr::null(), 1, wide(r"Local\HahaP2PLinkSetup").as_ptr()), GetLastError() == ERROR_ALREADY_EXISTS) };
    let _one = Handle::new(one)?;
    if second {
        window::alert(l(
            "已有 hahascale 安装或解除安装程序在运行。请先关闭该窗口。",
            "Another hahascale installer or uninstaller is running. Close it before trying again.",
        ));
        return Ok(3);
    }
    let mut plan: Plan = d.detect()?;
    if remover {
        plan.root = own_entry(&d.system)?.root;
        plan.action = Action::Uninstall;
        plan.installed = Some(Version::own());
    }
    let ticked = [d.had_desktop_link(), d.had_path()];
    window::show(d, package, plan, ticked, update)?;
    Ok(0)
}
/// Called by lang.rs.
fn language_changed(_: bool) {}
fn main() {
    // SAFETY: a constant flag.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
    lang::load(None);
    let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let code = run(&args).unwrap_or_else(|e| {
        if args != ["--verify"] {
            window::alert(&window::failure(&e));
        }
        1
    });
    std::process::exit(code);
}
/// Removes the one version that this uninstaller came with.
fn remove_own(d: &Deployment<Real>, package: &Package, progress: &dyn Fn(u32)) -> deploy::Result<deploy::Outcome> {
    use deploy::System;
    let e = own_entry(&d.system)?;
    let exe = std::env::current_exe()?;
    if process::same_path(&exe, &e.remover_path()) || !bundle::matches(&exe, e.remover.as_deref())? {
        return Err(io::Error::from(bad()).into());
    }
    d.system.stop(&[e.app()])?;
    let kept = d.remove(&e, Some(package.files.clone()), progress)?;
    Ok(deploy::Outcome { kept, ..Default::default() })
}
