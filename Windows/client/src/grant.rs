//! One administrator approval for "Always on". A SYSTEM task without any
//! trigger starts a copy of this program kept in Program Files, where only
//! administrators can change it. The task accepts only the helper arguments.
pub use crate::task::{exists, run};
use crate::{
    process::user_sid,
    sys::{self, bad, wide},
    task::{failed, name, root, REMOVE},
    tun,
};
use std::{io, path::Path, ptr::null};
use windows::{
    core::BSTR,
    Win32::System::{
        TaskScheduler::*,
        Variant::*,
    },
};
use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};

pub const TASK: &str = "task";
pub const INSTALL: &str = "install";
const FILE: &str = "hahascale-adapter.exe";

fn xml(user: &str, exe: &str) -> String {
    let exe = exe.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    format!(
        "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\
         <RegistrationInfo><Description>Starts the hahascale virtual adapter on request.</Description></RegistrationInfo>\
         <Principals><Principal id=\"A\"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\
         <Settings><MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>\
         <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\
         <ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>4</Priority></Settings>\
         <Actions Context=\"A\"><Exec><Command>{exe}</Command>\
         <Arguments>{TASK} {user} $(Arg0) $(Arg1) $(Arg2) $(Arg3)</Arguments></Exec></Actions></Task>"
    )
}

/// Runs elevated, once.
pub fn create() -> io::Result<()> {
    let user = user_sid(None)?;
    let exe = std::env::current_exe()?;
    // The checked bytes are written, not the user's file.
    let (_, _, dll) = tun::component(exe.parent().ok_or_else(bad)?)?;
    let program = std::fs::read(&exe)?;
    let base = program_files()?.join("hahascale adapter");
    let folder = base.join(sys::nonce()?);
    std::fs::create_dir_all(&folder)?;
    let done = (|| {
        std::fs::write(folder.join(FILE), program)?;
        std::fs::write(folder.join(tun::DLL), dll)?;
        let none = VARIANT::default();
        // The user may read and start the task, never change it.
        let access = VARIANT::from(BSTR::from(format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;{user})")));
        let text = xml(&user, &folder.join(FILE).to_string_lossy());
        // SAFETY: as above.
        unsafe {
            root()?
                .RegisterTask(
                    &BSTR::from(name(&user)),
                    &BSTR::from(text),
                    TASK_CREATE_OR_UPDATE.0,
                    &none,
                    &none,
                    TASK_LOGON_SERVICE_ACCOUNT,
                    &access,
                )
                .map_err(failed)?;
        }
        Ok(())
    })();
    if done.is_err() {
        let _ = std::fs::remove_dir_all(&folder);
    } else {
        crate::task::revoke_older(&user);
    }
    done
}
// The environment belongs to the user, so ask Windows itself.
fn program_files() -> io::Result<std::path::PathBuf> {
    use windows_sys::Win32::{System::Com::CoTaskMemFree, UI::Shell::*};
    let mut text = std::ptr::null_mut();
    // SAFETY: Windows returns a terminated string that is freed here.
    unsafe {
        if SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, std::ptr::null_mut(), &mut text) != 0 {
            return Err(bad());
        }
        let len = (0..).take_while(|i| *text.add(*i) != 0).count();
        let path = sys::narrow(std::slice::from_raw_parts(text, len)).into();
        CoTaskMemFree(text.cast());
        Ok(path)
    }
}
/// Runs from the task itself. Files still in use go at the next restart.
pub fn remove(user: &str) -> io::Result<()> {
    fn later(path: &Path) {
        // SAFETY: a terminated name.
        unsafe { MoveFileExW(wide(path).as_ptr(), null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
    }
    let exe = std::env::current_exe()?;
    let folder = exe.parent().ok_or_else(bad)?;
    for item in std::fs::read_dir(folder)?.flatten() {
        if std::fs::remove_file(item.path()).is_err() {
            later(&item.path());
        }
    }
    later(folder);
    // Only succeeds when empty.
    folder.parent().into_iter().for_each(later);
    // SAFETY: as above.
    unsafe { root()?.DeleteTask(&BSTR::from(name(user)), 0).map_err(failed) }
}
pub fn is_remove(arg: &str) -> bool {
    arg == REMOVE
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::task::arguments;
    use std::time::Duration;
    // Registers a task that runs as this user, without any elevation, to check
    // the arguments and the definition. It is deleted again at once.
    #[test]
    fn the_task_passes_exactly_the_given_arguments() {
        let folder = sys::scratch("grant");
        std::fs::create_dir_all(&folder).unwrap();
        let (out, id) = (folder.join("out.txt"), format!("hahascale test {}", sys::nonce().unwrap()));
        let user = user_sid(None).unwrap();
        let script = folder.join("echo & test.cmd");
        std::fs::write(&script, format!("@echo %*> \"{}\"", out.display())).unwrap();
        let text = xml(&user, &script.to_string_lossy())
            .replace("<UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel>", &format!("<UserId>{user}</UserId><LogonType>InteractiveToken</LogonType>"));
        let none = VARIANT::default();
        let folder_com = root().unwrap();
        unsafe {
            let task = folder_com
                .RegisterTask(&BSTR::from(id.as_str()), &BSTR::from(text), TASK_CREATE_OR_UPDATE.0, &none, &none, TASK_LOGON_INTERACTIVE_TOKEN, &none)
                .unwrap();
            let ran = task.RunEx(&arguments(&["aa", "1", "2", "10.203.0.7"]).unwrap(), 0, 0, &BSTR::new());
            let found = (0..100).find_map(|_| {
                std::thread::sleep(Duration::from_millis(100));
                std::fs::read_to_string(&out).ok().filter(|t| !t.is_empty())
            });
            folder_com.DeleteTask(&BSTR::from(id.as_str()), 0).unwrap();
            ran.unwrap();
            assert_eq!(found.unwrap().trim(), format!("task {user} aa 1 2 10.203.0.7"));
        }
        std::fs::remove_dir_all(folder).unwrap();
    }
}
