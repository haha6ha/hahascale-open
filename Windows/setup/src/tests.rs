//! The real transaction in a temporary folder. Registry, processes and
//! shortcuts are recorded here instead. Nothing is installed.
use crate::{
    bundle::{self, cached, digest, entry_name, exists, hash_file, pack, parse, Item, Package, CACHE, REMOVER},
    deploy::*,
    files::{link, Repair, Shortcut},
    real::edit_path,
    sys::nonce,
};
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::Mutex,
};

/// Below the build folder, since the temporary folder is refused as a place.
struct Folder(PathBuf);
impl Folder {
    fn new() -> Folder {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(format!("t{}", &nonce().unwrap()[..12]));
        fs::create_dir_all(&dir).unwrap();
        Folder(dir)
    }
}
impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn program() -> Vec<u8> {
    let mut p = vec![0u8; 512];
    p[..2].copy_from_slice(b"MZ");
    p[60] = 64;
    p[64..66].copy_from_slice(b"PE");
    p[70] = 1;
    // One section with 256 bytes at 256.
    p[64 + 24 + 17] = 1;
    p[64 + 24 + 21] = 1;
    p
}
fn package() -> Package {
    let files = ["hahascale.exe", "wintun.dll", "README.md", "cli/hahascale.exe", "Licenses/a/帮助.txt"].map(|n| (n.to_owned(), format!("sample {n}").repeat(99).into_bytes()));
    Package::read(pack(&program(), env!("CARGO_PKG_VERSION"), &files).unwrap()).unwrap()
}
fn version(text: &str) -> Version {
    Version::parse(text).unwrap()
}
#[derive(Default)]
struct State {
    entries: Vec<Entry>,
    stopped: Vec<PathBuf>,
    launched: Vec<PathBuf>,
    reject_publish: bool,
    refuse_stop: bool,
    fail_launch: bool,
    links: u32,
    path: String,
    reject_path: bool,
}
#[derive(Default)]
struct Fake(Mutex<State>);
impl System for Fake {
    fn read(&self) -> io::Result<Vec<Entry>> {
        Ok(self.0.lock().unwrap().entries.clone())
    }
    fn publish(&self, e: &Entry, previous: Option<&Entry>) -> Result<()> {
        let mut s = self.0.lock().unwrap();
        assert_eq!(s.entries.iter().find(|x| x.version == e.version), previous);
        if s.reject_publish {
            return Err(io::Error::other("rejected").into());
        }
        s.entries.retain(|x| x.version != e.version);
        s.entries.push(e.clone());
        Ok(())
    }
    fn forget(&self, e: &Entry) -> Result<()> {
        self.0.lock().unwrap().entries.retain(|x| x.version != e.version);
        Ok(())
    }
    fn stop(&self, apps: &[PathBuf]) -> Result<()> {
        let mut s = self.0.lock().unwrap();
        if s.refuse_stop {
            return Err(Conflict::Running.into());
        }
        s.stopped.extend(apps.iter().cloned());
        Ok(())
    }
    fn launch(&self, app: &Path) -> bool {
        let mut s = self.0.lock().unwrap();
        assert!(!s.stopped.is_empty(), "launched before the old one stopped");
        s.launched.push(app.into());
        !s.fail_launch && app.exists()
    }
    fn write_link(&self, link: &Path, app: &Path) -> io::Result<()> {
        let mut s = self.0.lock().unwrap();
        s.links += 1;
        fs::write(link, format!("link {} {}", s.links, app.display()))
    }
    fn on_path(&self, folders: &[PathBuf]) -> bool {
        let path = &self.0.lock().unwrap().path;
        edit_path(path, folders, None) != *path
    }
    fn set_path(&self, old: &[PathBuf], new: Option<&Path>) -> io::Result<()> {
        let mut s = self.0.lock().unwrap();
        if s.reject_path {
            return Err(io::Error::other("rejected"));
        }
        s.path = edit_path(&s.path, old, new);
        Ok(())
    }
    fn reserved(&self) -> Vec<PathBuf> {
        vec![r"C:\Windows".into(), r"C:\Program Files".into()]
    }
}
struct Bench {
    folder: Folder,
    d: Deployment<Fake>,
}
impl Bench {
    fn new() -> Bench {
        let folder = Folder::new();
        let at = |n: &str| {
            let p = folder.0.join(n);
            fs::create_dir(&p).unwrap();
            p
        };
        let d = Deployment::new(Fake::default(), at("apps"), at("menu"), at("desk"));
        Bench { folder, d }
    }
    fn at(&self, name: &str) -> PathBuf {
        self.folder.0.join(name)
    }
    fn state<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        f(&mut self.d.system.0.lock().unwrap())
    }
    fn only(&self) -> Entry {
        self.state(|s| {
            assert_eq!(s.entries.len(), 1);
            s.entries[0].clone()
        })
    }
    fn go(&self, expected: Action) -> Result<Outcome> {
        let plan = self.d.detect().unwrap();
        if expected != Action::Uninstall && expected != Action::Downgrade {
            assert_eq!(plan.action, expected);
        }
        self.run(&plan, expected)
    }
    fn run(&self, plan: &Plan, action: Action) -> Result<Outcome> {
        self.state(|s| (s.stopped, s.launched) = (vec![], vec![]));
        match action {
            Action::Uninstall => self.d.uninstall_all(plan, &package(), &|_| ()),
            _ => self.d.install(plan, package(), true, true, action == Action::Downgrade, &|_| ()),
        }
    }
    /// Everything recorded for the only entry is on disk, and only that.
    fn verify(&self, v: Version) -> Entry {
        let e = self.only();
        assert_eq!(e.version, v);
        for f in package().files {
            assert_eq!(hash_file(&e.root.join(&f.name)).unwrap(), f.hash, "{}", f.name);
        }
        assert_eq!(Some(hash_file(&e.remover_path()).unwrap()), e.remover);
        assert_eq!(Some(hash_file(&e.root.join(CACHE)).unwrap()), e.cache);
        assert_eq!(Some(hash_file(&link(&self.at("menu"))).unwrap()), e.start);
        assert_eq!(Some(hash_file(&link(&self.at("desk"))).unwrap()), e.desktop);
        let left = |n: &str| fs::read_dir(self.at(n)).unwrap().count();
        assert_eq!((left("menu"), left("desk")), (1, 1));
        assert!(!fs::read_dir(e.parent()).unwrap().flatten().any(|f| f.file_name().to_string_lossy().starts_with("HahaStage")));
        e
    }
    fn gone(&self) {
        assert!(self.state(|s| s.entries.is_empty()));
        assert_eq!(fs::read_dir(self.at("menu")).unwrap().count() + fs::read_dir(self.at("desk")).unwrap().count(), 0);
    }
    /// Turns the installed copy into another version.
    fn rename(&self, v: &str) -> Entry {
        let old = self.only();
        let mut e = Entry::new(old.parent(), version(v));
        fs::rename(&old.root, &e.root).unwrap();
        (e.start, e.desktop, e.remover, e.cache, e.size) = (old.start, old.desktop, old.remover, old.cache, old.size);
        self.state(|s| s.entries = vec![e.clone()]);
        e
    }
}
fn conflict(r: Result<Outcome>) -> Conflict {
    match r {
        Err(Fault::Conflict(c)) => c,
        other => panic!("{other:?}"),
    }
}
fn next() -> String {
    let own = Version::own().to_string();
    let (head, tail) = own.rsplit_once('.').unwrap();
    format!("{head}.{}", tail.parse::<u32>().unwrap() + 1)
}

#[test]
fn install_repair_and_remove() {
    let b = Bench::new();
    assert_eq!(b.go(Action::Install).unwrap(), Outcome { path: Some(true), ..Default::default() });
    let first = b.verify(Version::own());
    assert!(b.state(|s| s.launched.is_empty() && s.stopped.is_empty()));
    let (notes, dll) = (first.root.join("Licenses/notes.txt"), first.root.join("wintun.dll"));
    fs::write(&notes, "mine").unwrap();
    fs::write(first.app(), "broken").unwrap();
    fs::remove_file(&dll).unwrap();
    // The registry refuses: files and shortcuts are as before.
    b.state(|s| s.reject_publish = true);
    assert!(b.go(Action::Repair).is_err());
    assert_eq!(b.only(), first);
    assert!(fs::read(first.app()).unwrap() == b"broken" && !dll.exists());
    assert_eq!(Some(hash_file(&link(&b.at("menu"))).unwrap()), first.start);
    b.state(|s| s.reject_publish = false);
    let out = b.go(Action::Repair).unwrap();
    assert!(out.restarted && !out.kept && !out.launch_failed);
    assert!(b.state(|s| s.launched == [first.app()] && s.stopped == [first.app()]));
    let now = b.verify(Version::own());
    assert!(b.go(Action::Uninstall).unwrap().kept);
    b.gone();
    // Only the user's own file is left.
    assert_eq!(fs::read(&notes).unwrap(), b"mine");
    assert!(!now.app().exists() && !now.remover_path().exists() && !now.root.join(CACHE).exists() && !dll.exists());
}
#[test]
fn a_first_install_that_fails_leaves_nothing() {
    let b = Bench::new();
    b.state(|s| s.reject_publish = true);
    assert!(b.go(Action::Install).is_err());
    b.gone();
    assert_eq!(fs::read_dir(b.at("apps")).unwrap().count(), 0);
    // An unknown folder or shortcut is never taken over.
    b.state(|s| s.reject_publish = false);
    let root = Entry::new(&b.at("apps"), Version::own()).root;
    fs::create_dir(&root).unwrap();
    assert_eq!(conflict(b.go(Action::Install)), Conflict::Folder);
    fs::remove_dir(&root).unwrap();
    fs::write(link(&b.at("menu")), "other").unwrap();
    assert_eq!(conflict(b.go(Action::Install)), Conflict::StartLink);
    fs::rename(link(&b.at("menu")), link(&b.at("desk"))).unwrap();
    assert_eq!(conflict(b.go(Action::Install)), Conflict::DesktopLink);
    assert_eq!(fs::read(link(&b.at("desk"))).unwrap(), b"other");
}
#[test]
fn updates_retire_the_old_version_only_after_a_start() {
    let b = Bench::new();
    b.go(Action::Install).unwrap();
    let old = b.rename("1.9.9");
    b.state(|s| s.refuse_stop = true);
    assert_eq!(conflict(b.go(Action::Update)), Conflict::Running);
    b.verify(old.version);
    b.state(|s| (s.refuse_stop, s.fail_launch) = (false, true));
    let out = b.go(Action::Update).unwrap();
    assert!(out.launch_failed && !out.restarted && old.app().exists() && b.state(|s| s.entries.len() == 2));
    b.state(|s| s.fail_launch = false);
    let stale = b.d.detect().unwrap();
    assert!(b.go(Action::Repair).unwrap().restarted);
    b.verify(Version::own());
    assert!(!old.root.exists());
    assert_eq!(conflict(b.run(&stale, Action::Repair)), Conflict::Changed);
    b.go(Action::Uninstall).unwrap();
    b.gone();
    assert_eq!(b.d.detect().unwrap().action, Action::Install);
    assert_eq!(fs::read_dir(b.at("apps")).unwrap().count(), 0);
}
#[test]
fn a_release_with_a_zip_repair_file_is_replaced() {
    let b = Bench::new();
    let mut old = Entry::new(&b.at("apps"), version("1.9.16"));
    let names = ["hahascale.exe", "hahascale-adapter.exe", "native/hahascale-desk.exe", "README.md"];
    let mut list = format!("{}\r\n", "A".repeat(64));
    for n in names {
        let path = old.root.join(n);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, n).unwrap();
        list += &format!("{}\t{}\t{n}\r\n", digest(n.as_bytes()).unwrap(), n.len());
    }
    let mut zip = b"PK\x03\x04\x14\0\0\0\x08\0".to_vec();
    zip.resize(26, 0);
    zip.extend([8, 0, 0, 0]);
    zip.extend(b"manifest");
    for (kind, part) in [(0, list.as_bytes()), (1, &[])] {
        let n = part.len() as u16;
        zip.push(kind);
        zip.extend(n.to_le_bytes());
        zip.extend((!n).to_le_bytes());
        zip.extend(part);
    }
    fs::write(old.root.join(CACHE), &zip).unwrap();
    fs::write(old.remover_path(), "remover").unwrap();
    fs::write(old.root.join("native/mine.txt"), "mine").unwrap();
    fs::write(link(&b.at("menu")), "old link").unwrap();
    old.start = Some(digest(b"old link").unwrap());
    old.cache = Some(digest(&zip).unwrap());
    old.remover = Some(digest(b"remover").unwrap());
    b.state(|s| s.entries = vec![old.clone()]);
    let out = b.go(Action::Update).unwrap();
    assert!(out.kept && out.restarted);
    b.verify(Version::own());
    let left: Vec<_> = fs::read_dir(&old.root).unwrap().flatten().map(|f| f.file_name()).collect();
    assert_eq!(left, ["native"]);
    assert_eq!(fs::read_dir(old.root.join("native")).unwrap().count(), 1);
}
#[test]
fn a_newer_version_is_repaired_from_its_own_files_or_replaced_on_request() {
    let b = Bench::new();
    b.go(Action::Install).unwrap();
    assert_eq!(conflict(b.go(Action::Downgrade)), Conflict::Changed);
    let newer = b.rename(&next());
    let cache = newer.root.join(CACHE);
    let good = fs::read(&cache).unwrap();
    fs::write(&cache, [&good[..], b"x"].concat()).unwrap();
    assert_eq!(conflict(b.go(Action::Repair)), Conflict::Newer);
    assert!(b.state(|s| s.stopped.is_empty() && s.launched.is_empty()) && newer.app().exists());
    fs::write(&cache, good).unwrap();
    fs::remove_file(newer.app()).unwrap();
    assert!(b.go(Action::Repair).unwrap().restarted);
    b.verify(newer.version);
    fs::write(newer.root.join("mine.txt"), "mine").unwrap();
    let out = b.go(Action::Downgrade).unwrap();
    assert!(out.restarted && out.kept && !newer.app().exists() && newer.root.join("mine.txt").exists());
    b.verify(Version::own());
}
#[test]
fn the_command_is_on_path_only_when_asked() {
    let b = Bench::new();
    let own = r"C:\Tools\;%USERPROFILE%\bin;;";
    b.state(|s| s.path = own.into());
    let install = |path: bool| b.d.install(&b.d.detect().unwrap(), package(), true, path, false, &|_| ()).unwrap();
    assert_eq!((install(false).path, b.d.had_path(), b.state(|s| s.path == own)), (None, false, true));
    assert_eq!((install(true).path, b.d.had_path()), (Some(true), true));
    let cli = |e: &Entry| format!("{own}{}", e.cli().display());
    assert_eq!(b.state(|s| s.path.clone()), cli(&b.only()));
    // An update replaces the folder of the old version.
    let old = b.rename("1.9.9");
    b.state(|s| s.path = format!("{}\\;C:\\more", cli(&old).to_uppercase()));
    assert!(b.d.had_path());
    install(true);
    assert_eq!(b.state(|s| s.path.clone()), format!("{};C:\\more;{}", &own.to_uppercase()[..own.len() - 1], b.only().cli().display()));
    b.state(|s| s.reject_path = true);
    assert_eq!(install(false).path, Some(false));
    b.state(|s| s.reject_path = false);
    b.go(Action::Uninstall).unwrap();
    b.gone();
    assert_eq!(b.state(|s| s.path.clone()), format!("{};C:\\more", &own.to_uppercase()[..own.len() - 1]));
    assert_eq!(edit_path("", &[], Some(Path::new(r"C:\x"))), r"C:\x");
    // The real value can be read. It is not changed here.
    assert!(!crate::real::Real { programs: b.at("apps") }.on_path(&[b.at("apps")]) && crate::real::user_path().is_ok());
}
#[test]
fn the_place_is_chosen_with_care() {
    let b = Bench::new();
    let mut plan = b.d.detect().unwrap();
    let custom = b.at("custom");
    fs::create_dir(&custom).unwrap();
    b.d.choose(&mut plan, &custom).unwrap();
    b.run(&plan, Action::Install).unwrap();
    let first = b.verify(Version::own());
    assert!(first.parent() == custom && fs::read_dir(b.at("apps")).unwrap().count() == 0);
    let before = plan.root.clone();
    let refused: [PathBuf; 9] = [
        first.root.clone(),
        first.root.join("Licenses"),
        b.at("missing"),
        r"C:\Windows".into(),
        r"c:\program files\x".into(),
        std::env::temp_dir(),
        r"D:\".into(),
        r"\\server\share\x".into(),
        "relative".into(),
    ];
    for p in refused {
        assert!(matches!(b.d.choose(&mut plan, &p), Err(Fault::Conflict(Conflict::Location))), "{p:?}");
    }
    assert_eq!(plan.root, before);
    let old = b.rename("1.9.8");
    let moved = b.at("moved");
    fs::create_dir(&moved).unwrap();
    let mut plan = b.d.detect().unwrap();
    assert_eq!(plan.parent, custom);
    b.d.choose(&mut plan, &moved).unwrap();
    assert!(b.run(&plan, Action::Update).unwrap().restarted);
    assert!(b.verify(Version::own()).parent() == moved && !old.root.exists());
}
#[test]
fn shortcuts_and_files_changed_meanwhile_stay() {
    let f = Folder::new();
    let (path, temp) = (link(&f.0), f.0.join("new.lnk"));
    fs::write(&path, "managed").unwrap();
    let known = Some(digest(b"managed").unwrap());
    assert!(Shortcut::new(&f.0, None).unwrap().is_none());
    let mut s = Shortcut::new(&f.0, known.clone()).unwrap().unwrap();
    fs::write(&temp, "new").unwrap();
    fs::write(&path, "edited").unwrap();
    assert!(s.install(&temp).is_err());
    s.undo().unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"edited");
    fs::write(&path, "managed").unwrap();
    s.install(&temp).unwrap();
    s.undo().unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"managed");
    assert_eq!(fs::read_dir(&f.0).unwrap().count(), 1);
    // Repair: a bad staged file stops it, and everything comes back.
    let (root, stage) = (f.0.join("app"), f.0.join("stage"));
    for dir in [&root, &stage.join("bin")] {
        fs::create_dir_all(dir).unwrap();
    }
    fs::write(root.join("a"), "damaged").unwrap();
    fs::write(stage.join("a"), "good").unwrap();
    fs::write(stage.join("bin/b"), "tampered").unwrap();
    let item = |n: &str| Item { name: n.into(), size: 4, hash: digest(b"good").unwrap() };
    let mut r = Repair::new(&root, &stage);
    assert!(r.apply(&[item("a"), item("bin/b")]).is_err());
    assert_eq!(fs::read(root.join("a")).unwrap(), b"good");
    r.undo().unwrap();
    assert!(fs::read(root.join("a")).unwrap() == b"damaged" && !root.join("bin").exists());
}
#[test]
fn packages_are_checked() {
    for bad in ["../a", r"a\..\b", "C:/escape", "/x", "a//x", "x:stream", "a/NUL.exe", "b/LpT1", "x/.. ", "a.", "Uninstall.exe", "uninstall.EXE/child", ""] {
        assert!(entry_name(bad).is_err(), "{bad}");
    }
    let line = |n: &str| format!("{}\t1\t{n}\n", "0".repeat(64));
    assert!(parse(["x\n", &line("a"), &line("A")].concat().as_bytes()).is_err());
    assert!(parse(["x\n", &line("a"), &line("a/b")].concat().as_bytes()).is_err());
    assert!(parse(["x\n", &line("a/b"), &line("a/c")].concat().as_bytes()).is_ok());
    let p = package();
    let remover = Package::read(p.remover().unwrap()).unwrap();
    assert!(remover.remover_only() && !p.remover_only() && remover.files == p.files && remover.remover().unwrap() == remover.image);
    assert!(cached(p.image.clone()).unwrap().1.is_some());
    for at in [0, 80, 520, 540, p.image.len() - 40, p.image.len() - 1] {
        let mut image = p.image.clone();
        image[at] ^= 1;
        assert!(Package::read(image).is_err(), "{at}");
    }
    assert!(Package::read(p.image[..p.image.len() - 9].to_vec()).is_err());
    assert!(!exists(Path::new(r"C:\no such folder\x")).unwrap());
    assert!(bundle::target(Path::new(r"C:\x"), &"a/".repeat(130)).is_err());
    assert_eq!(REMOVER, "Uninstall.exe");
}
/// Reads the repair file of an installed older release. Changes nothing.
#[test]
#[ignore]
fn a_real_older_repair_file() {
    let (files, package) = cached(fs::read(std::env::var("HAHA_OLD_CACHE").unwrap()).unwrap()).unwrap();
    assert!(package.is_none() && files.iter().any(|f| f.name == "native/hahascale-desk.exe"));
    println!("{} files", files.len());
}
#[test]
fn a_real_shortcut_points_to_the_program() {
    let f = Folder::new();
    let (path, app) = (link(&f.0), f.0.join("hahascale.exe"));
    fs::write(&app, "").unwrap();
    crate::real::Real { programs: f.0.clone() }.write_link(&path, &app).unwrap();
    let wide: Vec<u8> = app.to_string_lossy().encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert!(fs::read(&path).unwrap().windows(wide.len()).any(|w| w == wide));
}
