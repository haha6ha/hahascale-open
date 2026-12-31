//! Updates from the official site or GitHub, for the window and the command.
use crate::{
    http::{self, Target},
    lang::l,
    sys::{self, bad, hex, last, sha256, wide, Handle},
};
use hahascale_serve::release::{self, Source};
use std::{io, path::{Path, PathBuf}, ptr::{null, null_mut}};
use windows_sys::Win32::{
    System::Threading::{CreateProcessW, PROCESS_INFORMATION, STARTUPINFOW},
    UI::Shell::{FOLDERID_Downloads, SHGetKnownFolderPath},
};

const PLATFORM: &str = "windows";
/// Older installers know no argument and wait for a click.
const SILENT: [u32; 3] = [2, 3, 0];

/// One published version, with the feed that lists its files.
#[derive(Clone)]
pub struct Found {
    pub version: String,
    pub source: Source,
    feed: Vec<u8>,
}
impl Found {
    pub fn numbers(&self) -> (u32, u32, u32) {
        let [a, b, c] = release::numbers(&self.version).unwrap_or_default();
        (a, b, c)
    }
}
/// GitHub sends its files from another host, so its answers may lead on.
fn fetch(url: &str, limit: usize, timeout: u32, progress: &dyn Fn(usize)) -> io::Result<Vec<u8>> {
    let client = http::Client::new()?;
    let mut url = url.to_owned();
    for _ in 0..5 {
        let (host, path) = url.strip_prefix("https://").and_then(|v| v.split_once('/')).ok_or_else(bad)?;
        let to = Target { host, port: 443, secure: true };
        let reply = client.watch(&to, "GET", &format!("/{path}"), &[], None, timeout, limit, progress)?;
        match reply.status {
            200 => return Ok(reply.body),
            301 | 302 | 303 | 307 | 308 if release::follow(&url) && release::follow(&reply.location) => url = reply.location,
            _ => return Err(bad()),
        }
    }
    Err(bad())
}
/// The newest version, or exactly this one. No account data is sent.
pub fn look(source: Source, version: Option<&str>) -> Option<Found> {
    let feed = fetch(&source.feed(version), release::FEED, 15_000, &|_| ()).ok()?;
    let found = release::version(&feed, PLATFORM).filter(|v| version.is_none_or(|w| w == v))?;
    Some(Found { version: found, source, feed })
}

/// Whether the installer made this folder. A copy from the ZIP has no uninstaller.
pub fn installed(root: &Path) -> bool {
    root.join("Uninstall.exe").is_file() && root.join("hahascale-repair.dat").is_file()
}
fn downloads() -> Option<PathBuf> {
    let mut text = null_mut();
    // SAFETY: the text is terminated and freed once.
    unsafe {
        let found = SHGetKnownFolderPath(&FOLDERID_Downloads, 0, null_mut(), &mut text) == 0;
        let path = found.then(|| {
            let len = (0..).take_while(|i| *text.add(*i) != 0).count();
            PathBuf::from(String::from_utf16_lossy(std::slice::from_raw_parts(text, len)))
        });
        windows_sys::Win32::System::Com::CoTaskMemFree(text.cast());
        path
    }
}
/// What happened with a downloaded version.
#[derive(Clone, PartialEq, Debug)]
pub enum Outcome {
    /// The installer runs. It closes this program and starts the new one.
    Started,
    /// The new ZIP of a copy without an installation.
    Saved(PathBuf),
}
/// `root` is the folder of the program and `data` the one of its settings.
pub fn install(found: &Found, root: &Path, data: &Path, progress: impl Fn(u32)) -> Result<Outcome, String> {
    let v = &found.version;
    let setup = installed(root);
    let name = format!("hahascale-Windows-x64-{v}{}", if setup { "-Setup.exe" } else { ".zip" });
    let failed = || l("下载失败，请检查网络后重试。", "Download failed. Check your connection and try again.").to_owned();
    let (size, hash) = release::file(&found.feed, PLATFORM, &name).ok_or_else(failed)?;
    let body = fetch(&found.source.file(v, &name), size, 20 * 60_000, &|n| progress((n * 100 / size) as u32)).map_err(|_| failed())?;
    if body.len() != size || sha256(&body).map(|h| hex(&h)).ok() != Some(hash) {
        return Err(l("文件校验失败，没有更新。", "Checksum mismatch. Nothing was updated.").into());
    }
    let place = if setup { Some(data.join("update")) } else { downloads() };
    let place = place.ok_or_else(failed)?;
    let unsaved = |e: io::Error| format!("{}{e}", l("无法保存安装包：", "Could not save the package: "));
    if setup {
        clean(data);
    }
    std::fs::create_dir_all(&place).map_err(unsaved)?;
    let path = place.join(&name);
    sys::replace(&path, &body).map_err(unsaved)?;
    if !setup {
        return Ok(Outcome::Saved(path));
    }
    let silent = release::numbers(v) >= Some(SILENT);
    start(&path, if silent { "--update" } else { "" })
        .map(|()| Outcome::Started)
        .map_err(|e| format!("{}{e}", l("无法打开安装程序：", "Could not start the installer: ")))
}
/// The installer cannot remove itself, so the next start does.
pub fn clean(data: &Path) {
    let folder = data.join("update");
    if std::fs::symlink_metadata(&folder).is_ok_and(|m| m.is_dir() && !sys::is_link(&m)) {
        let _ = std::fs::remove_dir_all(folder);
    }
}
fn start(app: &Path, argument: &str) -> io::Result<()> {
    let mut line = wide(format!("\"{}\" {argument}", app.display()).trim_end());
    let info = STARTUPINFOW { cb: size_of::<STARTUPINFOW>() as u32, ..Default::default() };
    let mut p = PROCESS_INFORMATION::default();
    // SAFETY: terminated strings; the command line is writable. No handle is inherited.
    if unsafe { CreateProcessW(wide(app).as_ptr(), line.as_mut_ptr(), null(), null(), 0, 0, null(), wide(app.parent().unwrap_or(app)).as_ptr(), &info, &mut p) } == 0 {
        return Err(last());
    }
    let _ = (Handle::new(p.hThread), Handle::new(p.hProcess));
    Ok(())
}
