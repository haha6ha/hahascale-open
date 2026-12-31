//! The registry entry, shortcuts and running copies of this Windows user.
use crate::{
    bundle::{matches, safe},
    deploy::{check_parent, Conflict, Entry, Result, System, Version},
    process::{image, same_path, session, stamp, user_sid},
    registry::{delete, read, text, write},
    sys::{bad, last, wide, Handle},
    task,
};
use std::{
    collections::HashMap,
    io,
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows::{
    core::{Interface, GUID, PCWSTR},
    Win32::{
        System::Com::{CoCreateInstance, CoInitializeEx, CoTaskMemFree, IPersistFile, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED},
        UI::Shell::*,
    },
};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, WAIT_TIMEOUT},
    System::{Diagnostics::ToolHelp::*, Registry::*, Threading::*},
    UI::WindowsAndMessaging::{SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE},
};

const UNINSTALL: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const STEM: &str = "hahascale-x64-";
const COMMAND: &str = r"cli\hahascale.exe";
const HASHES: [&str; 4] = ["StartShortcutHash", "DesktopShortcutHash", "RepairCacheHash", "UninstallerHash"];

pub fn folder(id: &GUID) -> io::Result<PathBuf> {
    // SAFETY: Windows returns a terminated string that is freed here.
    let path = unsafe {
        let p = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None).map_err(|_| bad())?;
        let path = p.to_string();
        CoTaskMemFree(Some(p.0.cast()));
        PathBuf::from(path.map_err(|_| bad())?)
    };
    if path.is_absolute() && !path.to_string_lossy().starts_with(r"\\") { Ok(path) } else { Err(bad()) }
}

fn key(version: Version) -> String {
    format!(r"{UNINSTALL}\{STEM}{version}")
}
/// The number of keys below, or None when the key is missing.
fn children(path: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    // SAFETY: the key is closed; the buffer has the given size.
    unsafe {
        let mut h = null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, wide(path).as_ptr(), 0, KEY_READ, &mut h) != ERROR_SUCCESS {
            return None;
        }
        for i in 0.. {
            let (mut name, mut n) = ([0u16; 256], 256);
            match RegEnumKeyExW(h, i, name.as_mut_ptr(), &mut n, null_mut(), null_mut(), null_mut(), null_mut()) {
                ERROR_SUCCESS => out.push(String::from_utf16_lossy(&name[..n as usize])),
                ERROR_NO_MORE_ITEMS => break,
                _ => {}
            }
        }
        RegCloseKey(h);
    }
    Some(out)
}
/// Whether the record describes exactly this installation.
fn owned(e: &Entry) -> bool {
    let key = key(e.version);
    let is = |name: &str, value: String| text(&key, name) == Some(value);
    children(&key).is_some_and(|c| c.is_empty())
        && is("InstallLocation", e.root.to_string_lossy().into())
        && is("UninstallString", format!("\"{}\"", e.remover_path().display()))
        && is("DisplayVersion", e.version.to_string())
}
fn number(key: &str, name: &str, value: u32) -> bool {
    // SAFETY: terminated names and four bytes of data.
    unsafe { RegSetKeyValueW(HKEY_CURRENT_USER, wide(key).as_ptr(), wide(name).as_ptr(), REG_DWORD, (&raw const value).cast(), 4) == 0 }
}
fn drop_key(key: &str) {
    // SAFETY: a terminated name. Fails when the key has others below it.
    unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, wide(key).as_ptr()) };
}
/// The app's own "Start with Windows". Another program's value stays.
fn autostart(from: &Path, to: Option<&Path>) {
    let command = |app: &Path| format!("\"{}\" --background", app.display());
    if text(RUN, "hahascale").is_some_and(|v| v.to_lowercase() == command(from).to_lowercase()) {
        match to {
            Some(app) => _ = write(RUN, "hahascale", &command(app)),
            None => delete(RUN, "hahascale"),
        }
    }
}

/// The user's PATH as it is stored, with its type. Empty when there is none.
pub fn user_path() -> io::Result<(u32, String)> {
    let mut data = vec![0u16; 32768];
    let (mut kind, mut n) = (0, data.len() as u32 * 2);
    // SAFETY: terminated names and a buffer of n bytes.
    let code = unsafe {
        RegGetValueW(HKEY_CURRENT_USER, wide("Environment").as_ptr(), wide("Path").as_ptr(), RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, &mut kind, data.as_mut_ptr().cast(), &mut n)
    };
    match code {
        ERROR_SUCCESS => Ok((kind, String::from_utf16(data.split(|c| *c == 0).next().unwrap_or(&[])).map_err(|_| bad())?)),
        ERROR_FILE_NOT_FOUND => Ok((REG_EXPAND_SZ, String::new())),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}
/// Everything else in the value stays as it is.
pub fn edit_path(value: &str, old: &[PathBuf], new: Option<&Path>) -> String {
    let plain = |v: &str| v.trim().trim_matches('"').trim_end_matches('\\').to_lowercase();
    let old: Vec<_> = old.iter().map(|p| plain(&p.to_string_lossy())).collect();
    let kept: Vec<_> = value.split(';').filter(|v| !old.contains(&plain(v))).collect();
    let mut out = kept.join(";");
    if let Some(new) = new {
        if !out.is_empty() && !out.ends_with(';') {
            out.push(';');
        }
        out += &new.to_string_lossy();
    }
    out
}

pub struct Real {
    pub programs: PathBuf,
}
impl Real {
    /// The recorded folder counts only when it is one the user could choose.
    fn located(&self, version: Version) -> Option<Entry> {
        let standard = Entry::new(&self.programs, version);
        let saved = PathBuf::from(text(&key(version), "InstallLocation")?);
        if saved == standard.root {
            return Some(standard);
        }
        let parent = check_parent(saved.parent()?, &self.programs, &[], &self.reserved()).ok()?;
        Some(Entry::new(&parent, version)).filter(|e| e.root == saved)
    }
}
impl System for Real {
    fn read(&self) -> io::Result<Vec<Entry>> {
        let names = children(UNINSTALL).unwrap_or_default();
        let versions = names.iter().filter_map(|n| Version::parse(n.get(..STEM.len()).filter(|s| s.eq_ignore_ascii_case(STEM)).map(|_| &n[STEM.len()..])?));
        Ok(versions
            .filter_map(|v| self.located(v))
            .filter(owned)
            .map(|mut e| {
                let key = key(e.version);
                [e.start, e.desktop, e.cache, e.remover] = HASHES.map(|n| text(&key, n));
                e
            })
            .collect())
    }
    fn publish(&self, e: &Entry, previous: Option<&Entry>) -> Result<()> {
        let key = key(e.version);
        if previous.map_or(children(&key).is_some(), |p| !owned(p)) {
            return Err(Conflict::Changed.into());
        }
        let path = |p: PathBuf| Some(p.to_string_lossy().into_owned());
        let texts = [
            ("DisplayName", Some("hahascale".to_owned())),
            ("DisplayVersion", Some(e.version.to_string())),
            ("DisplayIcon", path(e.app())),
            ("InstallLocation", path(e.root.clone())),
            ("UninstallString", Some(format!("\"{}\"", e.remover_path().display()))),
            (HASHES[0], e.start.clone()),
            (HASHES[1], e.desktop.clone()),
            (HASHES[2], e.cache.clone()),
            (HASHES[3], e.remover.clone()),
        ];
        let before: Vec<_> = texts.iter().map(|(n, _)| (*n, text(&key, n))).collect();
        let size = read(&key, "EstimatedSize").and_then(|v| Some(u32::from_le_bytes(v.try_into().ok()?)));
        let done = texts.iter().all(|(n, v)| v.as_ref().is_none_or(|v| write(&key, n, v)))
            && [("EstimatedSize", e.size), ("NoModify", 1), ("NoRepair", 1)].iter().all(|(n, v)| number(&key, n, *v));
        if !done {
            let error = last();
            if previous.is_none() {
                drop_key(&key);
            } else {
                for (n, v) in before {
                    match v {
                        Some(v) => _ = write(&key, n, &v),
                        None => delete(&key, n),
                    }
                }
                size.map(|v| number(&key, "EstimatedSize", v));
            }
            return Err(error.into());
        }
        for other in self.read()?.iter().filter(|o| o.version != e.version) {
            autostart(&other.app(), Some(&e.app()));
        }
        Ok(())
    }
    fn forget(&self, e: &Entry) -> Result<()> {
        if !owned(e) {
            return Err(Conflict::Changed.into());
        }
        drop_key(&key(e.version));
        autostart(&e.app(), None);
        if self.read()?.is_empty() {
            task::revoke();
        }
        Ok(())
    }
    fn stop(&self, apps: &[PathBuf]) -> Result<()> {
        stop(apps)
    }
    fn launch(&self, app: &Path) -> bool {
        let Ok(child) = start(app, "") else {
            return false;
        };
        // SAFETY: the process handle is open.
        unsafe { WaitForSingleObject(child.0, 400) == WAIT_TIMEOUT && WaitForInputIdle(child.0, 12000) == 0 && WaitForSingleObject(child.0, 0) == WAIT_TIMEOUT }
    }
    fn write_link(&self, link: &Path, app: &Path) -> io::Result<()> {
        let (link, target, folder) = (wide(link), wide(app), wide(app.parent().ok_or_else(bad)?));
        let name = wide("hahascale");
        let p = |v: &[u16]| PCWSTR(v.as_ptr());
        // SAFETY: terminated strings that live through the calls.
        let done = unsafe {
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            CoCreateInstance::<_, IShellLinkW>(&ShellLink, None, CLSCTX_INPROC_SERVER).and_then(|s| {
                s.SetPath(p(&target))?;
                s.SetWorkingDirectory(p(&folder))?;
                s.SetIconLocation(p(&target), 0)?;
                s.SetDescription(p(&name))?;
                s.cast::<IPersistFile>()?.Save(p(&link), true)
            })
        };
        done.map_err(|e| io::Error::other(e.message()))
    }
    fn on_path(&self, folders: &[PathBuf]) -> bool {
        user_path().is_ok_and(|(_, v)| edit_path(&v, folders, None) != v)
    }
    fn set_path(&self, old: &[PathBuf], new: Option<&Path>) -> io::Result<()> {
        let (kind, before) = user_path()?;
        // The value cannot hold a folder with this character.
        if new.is_some_and(|n| n.to_string_lossy().contains(';')) {
            return Err(bad());
        }
        let after = edit_path(&before, old, new);
        if after == before {
            return Ok(());
        }
        let value = wide(&after);
        let name = wide("Environment");
        // SAFETY: terminated strings; the size is in bytes.
        unsafe {
            let code = RegSetKeyValueW(HKEY_CURRENT_USER, name.as_ptr(), wide("Path").as_ptr(), kind, value.as_ptr().cast(), value.len() as u32 * 2);
            if code != ERROR_SUCCESS {
                return Err(io::Error::from_raw_os_error(code as i32));
            }
            // Programs that start from now on see it.
            SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, name.as_ptr() as isize, SMTO_ABORTIFHUNG, 1000, null_mut());
        }
        Ok(())
    }
    fn reserved(&self) -> Vec<PathBuf> {
        [
            FOLDERID_Windows,
            FOLDERID_ProgramFiles,
            FOLDERID_ProgramFilesX86,
            FOLDERID_ProgramFilesCommon,
            FOLDERID_ProgramFilesCommonX86,
            FOLDERID_ProgramData,
        ]
        .iter()
        .filter_map(|id| folder(id).ok())
        .collect()
    }
}

/// Starts a program in its own folder.
pub fn start(app: &Path, argument: &str) -> io::Result<Handle> {
    let mut line = wide(format!("\"{}\" {argument}", app.display()));
    let folder = wide(app.parent().ok_or_else(bad)?);
    let info = STARTUPINFOW { cb: size_of::<STARTUPINFOW>() as u32, ..Default::default() };
    let mut p = PROCESS_INFORMATION::default();
    // SAFETY: terminated strings; the command line is writable.
    if unsafe { CreateProcessW(wide(app).as_ptr(), line.as_mut_ptr(), null(), null(), 0, 0, null(), folder.as_ptr(), &info, &mut p) } == 0 {
        return Err(last());
    }
    drop(Handle::new(p.hThread));
    Handle::new(p.hProcess)
}
fn running() -> io::Result<Vec<u32>> {
    let mut out = Vec::new();
    // SAFETY: the structure states its size.
    unsafe {
        let list = Handle::new(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0))?;
        let mut p = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut more = Process32FirstW(list.0, &mut p) != 0;
        while more {
            if crate::sys::narrow(&p.szExeFile).eq_ignore_ascii_case("hahascale.exe") {
                out.push(p.th32ProcessID);
            }
            more = Process32NextW(list.0, &mut p) != 0;
        }
    }
    Ok(out)
}
fn program(id: u32) -> Option<PathBuf> {
    // SAFETY: no pointers are passed.
    let p = Handle::new(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, id) }).ok()?;
    image(p.0).ok()
}
fn app_alive() -> bool {
    // SAFETY: a terminated name; the handle is closed at once.
    Handle::new(unsafe { OpenMutexW(PROCESS_SYNCHRONIZE, 0, wide(r"Local\P2PLink-Desktop-731bfa89").as_ptr()) }).is_ok()
}
/// Asks the installed copies to quit and waits. Portable copies and those of
/// other users are never closed.
fn stop(apps: &[PathBuf]) -> Result<()> {
    let refuse = || Err(Conflict::Running.into());
    apps.iter().try_for_each(|a| safe(a))?;
    let end = Instant::now() + Duration::from_secs(30);
    let mut asked: HashMap<u32, Instant> = HashMap::new();
    let user = user_sid(None)?;
    let commands: Vec<_> = apps.iter().filter_map(|a| Some(a.parent()?.join(COMMAND))).collect();
    loop {
        let mut found = running()?;
        // The command line in PATH has the same name. It ends by itself, and
        // only an installed one is in the way.
        let mut busy = false;
        found.retain(|id| match program(*id) {
            Some(file) if file.ends_with(COMMAND) => {
                busy |= commands.iter().any(|c| same_path(c, &file));
                false
            }
            _ => true,
        });
        if found.is_empty() && !busy && !app_alive() {
            return Ok(());
        }
        if Instant::now() > end {
            return refuse();
        }
        let mut events = Vec::new();
        for id in found {
            if session(id) != session(std::process::id()) {
                return refuse();
            }
            // SAFETY: no pointers are passed.
            let Ok(p) = Handle::new(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, id) }) else {
                continue;
            };
            let (Ok(file), Ok(started)) = (image(p.0), stamp(p.0)) else {
                continue;
            };
            if !apps.iter().any(|a| same_path(a, &file)) {
                return refuse();
            }
            // The elevated helper does not show its owner. It ends by itself.
            match user_sid(Some(p.0)) {
                Ok(owner) if owner != user => return refuse(),
                Ok(_) => events.push((id, format!(r"Local\hahascale-Quit-{id}-{started}"))),
                Err(_) => {}
            }
        }
        // All were checked before the first one is asked.
        for (id, name) in events {
            if asked.get(&id).is_some_and(|t| t.elapsed() < Duration::from_secs(5)) {
                continue;
            }
            // SAFETY: a terminated name. 2 is the right to set the event.
            if let Ok(event) = Handle::new(unsafe { OpenEventW(2, 0, wide(name).as_ptr()) }) {
                // SAFETY: the handle is open.
                unsafe { SetEvent(event.0) };
                asked.insert(id, Instant::now());
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}
/// The entry that this uninstaller belongs to, with its file unchanged.
pub fn own_entry(real: &Real) -> Result<Entry> {
    let e = real.read()?.into_iter().find(|e| e.version == Version::own()).ok_or(Conflict::Changed)?;
    if matches(&e.remover_path(), e.remover.as_deref())? { Ok(e) } else { Err(bad().into()) }
}
