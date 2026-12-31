//! One value in the user's Run key. The installer moves it to the new folder
//! on update and removes it on uninstall.
use crate::registry::{delete, read, text, write};

pub const ARGUMENT: &str = "--background";
const NAME: &str = "hahascale";
const WINDOWS: &str = r"Software\Microsoft\Windows\CurrentVersion";

pub struct Autostart {
    command: String,
    run: String,
    approved: String,
}
impl Autostart {
    pub fn new() -> Autostart {
        Self::at(&std::env::current_exe().unwrap_or_default().to_string_lossy(), WINDOWS)
    }
    fn at(app: &str, root: &str) -> Autostart {
        Autostart {
            command: format!("\"{app}\" {ARGUMENT}"),
            run: format!(r"{root}\Run"),
            approved: format!(r"{root}\Explorer\StartupApproved\Run"),
        }
    }
    pub fn enabled(&self) -> bool {
        // Task Manager turns an entry off here and leaves the Run value.
        let blocked = read(&self.approved, NAME).is_some_and(|v| v.first().is_some_and(|b| b & 1 != 0));
        !blocked && text(&self.run, NAME).is_some_and(|v| v.to_lowercase() == self.command.to_lowercase())
    }
    pub fn set(&self, on: bool) -> bool {
        if on {
            write(&self.run, NAME, &self.command);
            delete(&self.approved, NAME);
        } else {
            delete(&self.run, NAME);
        }
        self.enabled() == on
    }
    /// A portable copy may have moved. A working entry of another copy stays.
    pub fn repair(&self) {
        let Some(saved) = text(&self.run, NAME) else {
            return;
        };
        let parts: Vec<_> = saved.split('"').collect();
        if let ["", path, rest] = parts[..] {
            if rest.trim_start() == ARGUMENT && !std::path::Path::new(path).exists() {
                write(&self.run, NAME, &self.command);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn the_entry_follows_the_user_and_the_folder() {
        let root = format!(r"Software\hahascale-test-{}", crate::sys::nonce().unwrap());
        let exe = std::env::current_exe().unwrap();
        let a = Autostart::at(&exe.to_string_lossy(), &root);
        let moved = Autostart::at(r"C:\gone\hahascale.exe", &root);
        assert!(!a.enabled() && a.set(true) && a.enabled() && !moved.enabled());
        moved.repair();
        assert!(a.enabled());
        assert!(moved.set(true) && !a.enabled());
        a.repair();
        assert!(a.enabled());
        // Off in Task Manager, then on again in the app.
        write(&a.approved, NAME, "\u{3}");
        assert!(!a.enabled() && a.set(true) && a.enabled() && a.set(false) && !a.enabled());
        unsafe { windows_sys::Win32::System::Registry::RegDeleteTreeW(windows_sys::Win32::System::Registry::HKEY_CURRENT_USER, crate::sys::wide(&root).as_ptr()) };
    }
}
