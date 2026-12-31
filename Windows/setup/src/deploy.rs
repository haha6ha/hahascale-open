//! Install, update, repair and removal as one transaction. Everything that
//! touches the registry, processes or shortcuts goes through [`System`], so
//! the tests run the same code in a temporary folder.
use crate::{
    bundle::{self, digest, exists, safe, target, write_new, Item, Package, CACHE, REMOVER},
    files::{link, remove_empty, remove_known, remove_unchanged, unused, Repair, Shortcut},
    sys::{bad, nonce, wide},
};
use std::{
    fmt, fs, io,
    path::{Path, PathBuf},
};
use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    Install,
    Update,
    Repair,
    Uninstall,
    Downgrade,
}
/// Why nothing was changed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Conflict {
    Location,
    Running,
    Newer,
    Changed,
    DesktopLink,
    StartLink,
    Folder,
}
#[derive(Debug)]
pub enum Fault {
    Conflict(Conflict),
    Io(io::Error),
}
impl From<io::Error> for Fault {
    fn from(e: io::Error) -> Fault {
        Fault::Io(e)
    }
}
impl From<Conflict> for Fault {
    fn from(c: Conflict) -> Fault {
        Fault::Conflict(c)
    }
}
pub type Result<T> = std::result::Result<T, Fault>;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Version([u32; 3]);
impl Version {
    pub fn parse(text: &str) -> Option<Version> {
        let mut parts = text.split('.').map(|p| p.parse::<u32>().ok());
        let v = Version([parts.next()??, parts.next()??, parts.next()??]);
        (v.to_string() == text && v >= Version([1, 1, 0])).then_some(v)
    }
    pub fn own() -> Version {
        Version::parse(env!("CARGO_PKG_VERSION")).unwrap()
    }
}
impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let [a, b, c] = self.0;
        write!(f, "{a}.{b}.{c}")
    }
}
/// One recorded installation. The hashes are those of files it made.
#[derive(Clone, PartialEq, Debug)]
pub struct Entry {
    pub version: Version,
    pub root: PathBuf,
    pub start: Option<String>,
    pub desktop: Option<String>,
    pub remover: Option<String>,
    pub cache: Option<String>,
    pub size: u32,
}
impl Entry {
    pub fn new(parent: &Path, version: Version) -> Entry {
        let root = parent.join(format!("hahascale-{version}"));
        Entry { version, root, start: None, desktop: None, remover: None, cache: None, size: 0 }
    }
    pub fn app(&self) -> PathBuf {
        self.root.join("hahascale.exe")
    }
    /// The folder of the command for PATH.
    pub fn cli(&self) -> PathBuf {
        self.root.join("cli")
    }
    pub fn remover_path(&self) -> PathBuf {
        self.root.join(REMOVER)
    }
    pub fn parent(&self) -> &Path {
        self.root.parent().unwrap_or(&self.root)
    }
}
pub trait System: Send + Sync {
    fn read(&self) -> io::Result<Vec<Entry>>;
    fn publish(&self, entry: &Entry, previous: Option<&Entry>) -> Result<()>;
    fn forget(&self, entry: &Entry) -> Result<()>;
    fn stop(&self, apps: &[PathBuf]) -> Result<()>;
    fn launch(&self, app: &Path) -> bool;
    fn write_link(&self, link: &Path, app: &Path) -> io::Result<()>;
    /// Whether one of these folders is on the user's PATH.
    fn on_path(&self, folders: &[PathBuf]) -> bool;
    /// Takes these folders off the user's PATH, then adds the other one.
    fn set_path(&self, old: &[PathBuf], new: Option<&Path>) -> io::Result<()>;
    /// Folders of Windows and of other users' programs.
    fn reserved(&self) -> Vec<PathBuf>;
}
#[derive(Default, Clone, Copy, PartialEq, Debug)]
pub struct Outcome {
    /// Some files of the previous installation stayed.
    pub kept: bool,
    pub launch_failed: bool,
    pub restarted: bool,
    /// The command is on PATH, or could not be added or removed.
    pub path: Option<bool>,
}

fn within(path: &Path, folder: &Path) -> bool {
    let lower = |p: &Path| PathBuf::from(p.to_string_lossy().to_lowercase());
    lower(path).starts_with(lower(folder))
}
/// A chosen folder must be a plain local one that this account can own.
pub fn check_parent(path: &Path, programs: &Path, entries: &[Entry], reserved: &[PathBuf]) -> Result<PathBuf> {
    let refuse = || Err(Conflict::Location.into());
    let text = path.to_string_lossy();
    if !path.is_absolute() || text.starts_with(r"\\") {
        return refuse();
    }
    let text = text.trim_end_matches('\\');
    // The top of a drive is refused.
    if text.len() < 4 {
        return refuse();
    }
    let full = std::path::absolute(text).map_err(|_| Conflict::Location)?;
    let text = full.to_string_lossy();
    if text.len() < 4 || text.as_bytes()[1..3] != *b":\\" || text.len() > 180 {
        return refuse();
    }
    if text.to_lowercase() == programs.to_string_lossy().to_lowercase() {
        return Ok(full);
    }
    // SAFETY: a terminated name. 2 is removable, 3 is fixed.
    let drive = unsafe { GetDriveTypeW(wide(&text[..3]).as_ptr()) };
    let name = full.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
    if !matches!(drive, 2 | 3)
        || reserved.iter().any(|r| within(&full, r))
        || within(&full, &std::env::temp_dir())
        || name.starts_with("hahascale-")
        || entries.iter().any(|e| within(&full, &e.root))
        || !full.is_dir()
    {
        return refuse();
    }
    safe(&full)?;
    Ok(full)
}

pub struct Deployment<S> {
    pub system: S,
    programs: PathBuf,
    start: PathBuf,
    desktop: PathBuf,
}
/// What the window shows and the user decides on.
#[derive(Clone)]
pub struct Plan {
    pub action: Action,
    pub installed: Option<Version>,
    pub parent: PathBuf,
    pub root: PathBuf,
    seen: Vec<Entry>,
}
fn decide(entries: &[Entry]) -> Action {
    match entries.first() {
        None => Action::Install,
        Some(e) if e.version < Version::own() => Action::Update,
        Some(_) => Action::Repair,
    }
}
impl<S: System> Deployment<S> {
    pub fn new(system: S, programs: PathBuf, start: PathBuf, desktop: PathBuf) -> Self {
        Deployment { system, programs, start, desktop }
    }
    /// The newest first.
    pub fn entries(&self) -> io::Result<Vec<Entry>> {
        let mut out = self.system.read()?;
        out.sort_by(|a, b| b.version.cmp(&a.version));
        Ok(out)
    }
    pub fn detect(&self) -> io::Result<Plan> {
        let seen = self.entries()?;
        let action = decide(&seen);
        let latest = seen.first();
        let parent = latest.map_or(&*self.programs, Entry::parent).to_owned();
        let root = latest.filter(|_| action == Action::Repair).map_or_else(|| Entry::new(&parent, Version::own()).root, |e| e.root.clone());
        Ok(Plan { action, installed: latest.map(|e| e.version), parent, root, seen })
    }
    pub fn choose(&self, plan: &mut Plan, folder: &Path) -> Result<()> {
        let parent = check_parent(folder, &self.programs, &self.entries()?, &self.system.reserved())?;
        plan.root = Entry::new(&parent, Version::own()).root;
        plan.parent = parent;
        Ok(())
    }
    fn known_link(&self, folder: &Path, entries: &[Entry]) -> io::Result<Option<String>> {
        let path = link(folder);
        for hash in entries.iter().filter_map(|e| if folder == self.desktop { &e.desktop } else { &e.start }.as_ref()) {
            if bundle::matches(&path, Some(hash))? {
                return Ok(Some(hash.clone()));
            }
        }
        Ok(None)
    }
    pub fn had_desktop_link(&self) -> bool {
        self.entries().and_then(|e| self.known_link(&self.desktop, &e)).is_ok_and(|h| h.is_some())
    }
    pub fn had_path(&self) -> bool {
        self.entries().is_ok_and(|e| self.system.on_path(&e.iter().map(Entry::cli).collect::<Vec<_>>()))
    }
    fn prepare(&self, folder: &Path, entries: &[Entry], refused: Conflict) -> Result<Shortcut> {
        Shortcut::new(folder, self.known_link(folder, entries)?)?.ok_or(refused.into())
    }
    fn place(&self, link: &mut Shortcut, folder: &Path, app: &Path) -> io::Result<()> {
        safe(folder)?;
        fs::create_dir_all(folder)?;
        let temp = folder.join(format!("haha-{}.lnk", nonce()?));
        let done = self.system.write_link(&temp, app).and_then(|_| link.install(&temp));
        if temp.exists() {
            let _ = fs::remove_file(&temp);
        }
        done
    }
    /// The list and, for current releases, the package an installation keeps.
    fn stored(entry: &Entry) -> io::Result<(Vec<Item>, Option<Package>)> {
        let path = entry.root.join(CACHE);
        safe(&path)?;
        if fs::metadata(&path)?.len() > 512 << 20 {
            return Err(bad());
        }
        let data = fs::read(&path)?;
        if entry.cache.as_ref() != Some(&digest(&data)?) {
            return Err(bad());
        }
        bundle::cached(data)
    }
    /// What may be removed of an installation.
    fn listed(entry: &Entry, own: &Package) -> Option<Vec<Item>> {
        Self::stored(entry).ok().map(|s| s.0).or((own.version == entry.version.to_string()).then(|| own.files.clone()))
    }
    pub fn remove(&self, entry: &Entry, files: Option<Vec<Item>>, progress: &dyn Fn(u32)) -> Result<bool> {
        safe(&entry.root)?;
        match files {
            Some(files) => {
                unused(&entry.root, &files)?;
                remove_unchanged(&entry.root, &files, progress)?;
            }
            None if entry.root.is_dir() => return Err(bad().into()),
            None => {}
        }
        remove_known(&link(&self.start), entry.start.as_deref())?;
        remove_known(&link(&self.desktop), entry.desktop.as_deref())?;
        // Larger than a shortcut, so compared here.
        let cache = entry.root.join(CACHE);
        safe(&cache)?;
        if cache.is_file() && entry.cache.is_some() && entry.cache == Some(bundle::hash_file(&cache)?) {
            fs::remove_file(cache)?;
        }
        remove_known(&entry.remover_path(), entry.remover.as_deref())?;
        // A folder that is left on PATH does no harm.
        let _ = self.system.set_path(&[entry.cli()], None);
        self.system.forget(entry)?;
        remove_empty(&entry.root)?;
        Ok(entry.root.is_dir())
    }
    pub fn uninstall_all(&self, plan: &Plan, own: &Package, progress: &dyn Fn(u32)) -> Result<Outcome> {
        let mut entries = self.entries()?;
        if entries != plan.seen || entries.is_empty() {
            return Err(Conflict::Changed.into());
        }
        // The newest goes last and stays usable until then.
        entries.reverse();
        self.system.stop(&entries.iter().map(Entry::app).collect::<Vec<_>>())?;
        let mut kept = false;
        let mut failed = Ok(());
        for (i, e) in entries.iter().enumerate() {
            match self.remove(e, Self::listed(e, own), &|n| progress((i as u32 * 100 + n) / entries.len() as u32)) {
                Ok(k) => kept |= k,
                Err(f) => failed = failed.and(Err(f)),
            }
        }
        failed?;
        progress(100);
        Ok(Outcome { kept, ..Default::default() })
    }
    pub fn install(&self, plan: &Plan, own: Package, desktop: bool, path: bool, downgrade: bool, progress: &dyn Fn(u32)) -> Result<Outcome> {
        let entries = self.entries()?;
        let newer = entries.first().is_some_and(|e| e.version > Version::own());
        if entries != plan.seen || (downgrade && !newer) {
            return Err(Conflict::Changed.into());
        }
        let action = if downgrade { Action::Downgrade } else { plan.action };
        let latest = entries.first();
        let version = latest.filter(|_| action == Action::Repair).map_or(Version::own(), |e| e.version);
        // After a failed restart both versions are recorded. The wanted one is
        // then repaired in place.
        let previous = entries.iter().find(|e| e.version == version);
        let parent = match previous {
            Some(p) => p.parent().to_owned(),
            None => check_parent(&plan.parent, &self.programs, &entries, &self.system.reserved())?,
        };
        let mut entry = Entry::new(&parent, version);
        safe(&entry.root)?;
        if previous.is_none() && exists(&entry.root)? {
            return Err(Conflict::Folder.into());
        }
        let mut menu = self.prepare(&self.start, &entries, Conflict::StartLink)?;
        let mut desk = desktop.then(|| self.prepare(&self.desktop, &entries, Conflict::DesktopLink)).transpose()?;
        let package = match latest {
            Some(e) if version != Version::own() => Self::stored(e).ok().and_then(|s| s.1).ok_or(Conflict::Newer)?,
            _ => own,
        };
        // Beside the target, so the last move stays on one volume.
        let stage = target(&parent, &format!("HahaStage-{}", nonce()?))?;
        let remover = package.remover()?;
        let mut files = package.files.clone();
        for (name, data) in [(REMOVER, &remover), (CACHE, &package.image)] {
            files.push(Item { name: name.into(), size: data.len() as u64, hash: digest(data)? });
        }
        entry.remover = Some(files[files.len() - 2].hash.clone());
        entry.cache = Some(files[files.len() - 1].hash.clone());
        entry.size = bundle::size(&files).div_ceil(1024) as u32;
        let app = files.iter().find(|f| f.name == "hahascale.exe").ok_or_else(bad)?.hash.clone();

        let mut repair = previous.map(|_| Repair::new(&entry.root, &stage));
        let mut moved = false;
        let done = (|| -> Result<()> {
            fs::create_dir_all(&stage)?;
            // The running client is only asked to end once all is verified.
            package.unpack(Some(&stage), &|n| progress(n * 7 / 10))?;
            write_new(&stage.join(REMOVER), &remover)?;
            write_new(&stage.join(CACHE), &package.image)?;
            if self.entries()? != entries {
                return Err(Conflict::Changed.into());
            }
            if action != Action::Install {
                self.system.stop(&entries.iter().map(Entry::app).collect::<Vec<_>>())?;
            }
            progress(76);
            match &mut repair {
                Some(r) => r.apply(&files)?,
                None => {
                    fs::rename(&stage, &entry.root)?;
                    moved = true;
                }
            }
            progress(86);
            self.place(&mut menu, &self.start, &entry.app())?;
            if let Some(d) = &mut desk {
                self.place(d, &self.desktop, &entry.app())?;
            }
            entry.start = menu.installed.clone();
            entry.desktop = desk.as_ref().map_or_else(|| previous.and_then(|p| p.desktop.clone()), |d| d.installed.clone());
            self.system.publish(&entry, previous)
        })();
        let clean = |folder: &Path| remove_unchanged(folder, &files, &|_| ()).and_then(|_| remove_empty(folder)).is_ok() && !folder.exists();
        if let Err(e) = done {
            // Each step is tried even when another one fails.
            if let Some(d) = &desk {
                let _ = d.undo();
            }
            let _ = menu.undo();
            if let Some(r) = &mut repair {
                let _ = r.undo();
            }
            clean(if moved { &entry.root } else { &stage });
            return Err(e);
        }
        let mut out = Outcome { kept: menu.finish().is_err(), ..Default::default() };
        out.kept |= desk.is_some_and(|d| d.finish().is_err());
        if let Some(r) = repair {
            out.kept |= !r.finish();
            out.kept |= !clean(&stage);
        }
        let mut old: Vec<_> = entries.iter().map(Entry::cli).collect();
        old.push(entry.cli());
        // An older version that is put back may come without the command.
        let command = entry.cli().join("hahascale.exe").is_file();
        let done = self.system.set_path(&old, Some(&*entry.cli()).filter(|_| path && command)).is_ok();
        out.path = (path && command || !done).then_some(done);
        progress(93);
        if action != Action::Install {
            // Older installations stay until the new one has started.
            let intact = safe(&entry.app()).is_ok() && bundle::hash_file(&entry.app()).is_ok_and(|h| h == app);
            if !intact || !self.system.launch(&entry.app()) {
                out.launch_failed = true;
                return Ok(out);
            }
            out.restarted = true;
            for old in entries.iter().filter(|e| e.version != version) {
                out.kept |= self.remove(old, Self::listed(old, &package), &|_| ()).unwrap_or(true);
            }
        }
        progress(100);
        Ok(out)
    }
}
