//! File changes that can be taken back until the installation is recorded.
use crate::{
    bundle::{self, exists, hash_file, matches, move_new, safe, target, Item},
    sys::{bad, nonce},
};
use std::{
    fs, io,
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

/// None when nothing is there.
fn found(path: &Path) -> io::Result<Option<String>> {
    safe(path)?;
    if !exists(path)? {
        return Ok(None);
    }
    if !path.is_file() {
        return Err(io::Error::other("A folder has the name of a program file."));
    }
    hash_file(path).map(Some)
}
pub fn remove_empty(folder: &Path) -> io::Result<()> {
    safe(folder)?;
    if folder.is_dir() && fs::read_dir(folder)?.next().is_none() { fs::remove_dir(folder) } else { Ok(()) }
}
/// Unknown, modified and linked files stay. Returns how many modified ones.
pub fn remove_unchanged(root: &Path, files: &[Item], progress: &dyn Fn(u32)) -> io::Result<usize> {
    let mut kept = 0;
    let mut folders = Vec::new();
    for (i, f) in files.iter().enumerate() {
        let path = target(root, &f.name)?;
        safe(&path)?;
        if path.is_file() {
            if fs::metadata(&path)?.len() == f.size && hash_file(&path)? == f.hash {
                fs::remove_file(&path)?;
            } else {
                kept += 1;
            }
        }
        folders.extend(path.ancestors().skip(1).take_while(|p| *p != root).map(Path::to_owned));
        progress(((i + 1) * 90 / files.len()) as u32);
    }
    folders.sort();
    folders.dedup();
    folders.iter().rev().try_for_each(|f| remove_empty(f))?;
    Ok(kept)
}
/// Fails while a program among them still runs. One that is just ending gets
/// a moment.
pub fn unused(root: &Path, files: &[Item]) -> io::Result<()> {
    for f in files.iter().filter(|f| f.name.to_lowercase().ends_with(".exe")) {
        let path = target(root, &f.name)?;
        safe(&path)?;
        let free = || fs::OpenOptions::new().read(true).share_mode(0).open(&path);
        let mut tries = 0;
        while path.is_file() {
            match free() {
                Ok(_) => break,
                Err(e) if tries == 30 => return Err(e),
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
            tries += 1;
        }
    }
    Ok(())
}

struct Change {
    source: PathBuf,
    target: PathBuf,
    expected: String,
    /// The replaced file: its content and where it is kept.
    old: Option<(String, PathBuf)>,
    placed: bool,
}
/// Puts staged files into an existing installation of the same version.
pub struct Repair {
    root: PathBuf,
    stage: PathBuf,
    changes: Vec<Change>,
    folders: Vec<PathBuf>,
}
impl Repair {
    pub fn new(root: &Path, stage: &Path) -> Repair {
        Repair { root: root.into(), stage: stage.into(), changes: Vec::new(), folders: Vec::new() }
    }
    pub fn apply(&mut self, files: &[Item]) -> io::Result<()> {
        files.iter().try_for_each(|f| self.one(target(&self.stage, &f.name)?, target(&self.root, &f.name)?, &f.hash))
    }
    fn one(&mut self, source: PathBuf, target: PathBuf, expected: &str) -> io::Result<()> {
        if found(&source)?.as_deref() != Some(expected) {
            return Err(bad());
        }
        let old = found(&target)?;
        if old.as_deref() == Some(expected) {
            return Ok(());
        }
        let missing: Vec<_> = target.ancestors().skip(1).take_while(|p| !p.is_dir()).map(Path::to_owned).collect();
        for folder in missing.into_iter().rev() {
            if !folder.starts_with(&self.root) {
                return Err(bad());
            }
            fs::create_dir(&folder)?;
            self.folders.push(folder);
        }
        self.changes.push(Change { source: source.clone(), target: target.clone(), expected: expected.into(), old: None, placed: false });
        let change = self.changes.last_mut().unwrap();
        if let Some(hash) = old {
            let backup = self.stage.join(format!("repair-{}.bak", nonce()?));
            move_new(&target, &backup)?;
            change.old = Some((hash.clone(), backup.clone()));
            if found(&backup)? != Some(hash) {
                return Err(io::Error::other("An installed file changed during repair."));
            }
        }
        move_new(&source, &target)?;
        change.placed = true;
        if found(&target)?.as_deref() == Some(expected) { Ok(()) } else { Err(bad()) }
    }
    /// Restores as much as possible and reports the first problem.
    pub fn undo(&mut self) -> io::Result<()> {
        let mut result = Ok(());
        for c in self.changes.iter_mut().rev() {
            let back = || -> io::Result<()> {
                if c.placed {
                    match found(&c.target)? {
                        Some(h) if h != c.expected => return Err(bad()),
                        Some(_) => move_new(&c.target, &c.source)?,
                        None => {}
                    }
                }
                match &c.old {
                    Some((hash, backup)) if found(backup)?.as_ref() == Some(hash) => move_new(backup, &c.target),
                    Some(_) => Err(bad()),
                    None => Ok(()),
                }
            }();
            result = result.and(back);
        }
        for f in self.folders.iter().rev() {
            result = result.and(remove_empty(f));
        }
        result
    }
    /// Drops the replaced files. False when some had to stay.
    pub fn finish(self) -> bool {
        self.changes.iter().fold(true, |clean, c| {
            let Some((hash, backup)) = &c.old else {
                return clean;
            };
            let same = found(&c.target).is_ok_and(|h| h.as_ref() == Some(&c.expected)) && found(backup).is_ok_and(|h| h.as_ref() == Some(hash));
            same && fs::remove_file(backup).is_ok() && clean
        })
    }
}

/// Replaces a shortcut that a previous installation made, never another one.
pub struct Shortcut {
    path: PathBuf,
    backup: PathBuf,
    known: Option<String>,
    moved: bool,
    pub installed: Option<String>,
}
pub fn link(folder: &Path) -> PathBuf {
    folder.join("hahascale.lnk")
}
impl Shortcut {
    /// None when an unknown file has the name.
    pub fn new(folder: &Path, known: Option<String>) -> io::Result<Option<Shortcut>> {
        let s = Shortcut { path: link(folder), backup: folder.join(format!("haha-{}.bak", nonce()?)), known, moved: false, installed: None };
        safe(&s.path)?;
        Ok(s.free()?.then_some(s))
    }
    fn free(&self) -> io::Result<bool> {
        Ok(!exists(&self.path)? || matches(&self.path, self.known.as_deref())?)
    }
    pub fn install(&mut self, temp: &Path) -> io::Result<()> {
        let hash = bundle::hash_file(temp)?;
        if !self.free()? {
            return Err(io::Error::other("Unknown shortcut."));
        }
        if exists(&self.path)? {
            move_new(&self.path, &self.backup)?;
            self.moved = true;
            if !matches(&self.backup, self.known.as_deref())? {
                return Err(io::Error::other("The shortcut changed."));
            }
        }
        move_new(temp, &self.path)?;
        self.installed = Some(hash);
        Ok(())
    }
    pub fn undo(&self) -> io::Result<()> {
        if matches(&self.path, self.installed.as_deref())? {
            fs::remove_file(&self.path)?;
        }
        if self.moved && !exists(&self.path)? { move_new(&self.backup, &self.path) } else { Ok(()) }
    }
    pub fn finish(&self) -> io::Result<()> {
        if self.moved && matches(&self.path, self.installed.as_deref())? && matches(&self.backup, self.known.as_deref())? {
            fs::remove_file(&self.backup)?;
        }
        Ok(())
    }
}
/// Only while it is exactly the recorded file.
pub fn remove_known(path: &Path, hash: Option<&str>) -> io::Result<()> {
    if matches(path, hash)? { fs::remove_file(path) } else { Ok(()) }
}
