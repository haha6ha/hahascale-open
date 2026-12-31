//! The file list and the packed files that follow the program inside its own
//! file: `[program][mark][sizes][list][packed files][SHA-256 of all before]`.
//! The uninstaller is the same program with the list only.
use crate::sys::{bad, hex, is_link, last, sha256, wide};
use std::{
    collections::HashSet,
    fs, io,
    ops::Range,
    path::{Path, PathBuf},
    ptr::{null, null_mut},
};
use windows_sys::Win32::Storage::{Compression::*, FileSystem::MoveFileExW};

pub const REMOVER: &str = "Uninstall.exe";
pub const CACHE: &str = "hahascale-repair.dat";
const MARK: &[u8; 8] = b"HAHAPKG1";

#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    pub name: String,
    pub size: u64,
    pub hash: String,
}

/// Upper case, as earlier releases recorded it.
pub fn digest(data: &[u8]) -> io::Result<String> {
    Ok(hex(&sha256(data)?).to_uppercase())
}
pub fn hash_file(path: &Path) -> io::Result<String> {
    digest(&fs::read(path)?)
}
pub fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => Ok(false),
        Err(e) => Err(e),
    }
}
/// Fails when the path or a folder above it is a link.
pub fn safe(path: &Path) -> io::Result<()> {
    for p in path.ancestors() {
        if exists(p)? && is_link(&fs::symlink_metadata(p)?) {
            return Err(io::Error::other("Refusing a linked path."));
        }
    }
    Ok(())
}
/// A plain file of at most 1 MiB with this content.
pub fn matches(path: &Path, hash: Option<&str>) -> io::Result<bool> {
    let Some(hash) = hash.filter(|h| !h.is_empty()) else {
        return Ok(false);
    };
    safe(path)?;
    Ok(fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() <= 1 << 20) && hash_file(path)? == hash)
}
/// Never replaces a file that is already there.
pub fn move_new(from: &Path, to: &Path) -> io::Result<()> {
    safe(from)?;
    safe(to)?;
    // SAFETY: terminated names.
    if unsafe { MoveFileExW(wide(from).as_ptr(), wide(to).as_ptr(), 0) } == 0 { Err(last()) } else { Ok(()) }
}
pub fn entry_name(name: &str) -> io::Result<String> {
    let name = name.replace('\\', "/");
    let fine = |part: &str| {
        let device = part.split('.').next().unwrap_or("").trim_end().to_uppercase();
        let numbered = device.strip_prefix("COM").or(device.strip_prefix("LPT")).is_some_and(|r| {
            let mut c = r.chars();
            c.next().is_some_and(|c| "0123456789¹²³".contains(c)) && c.next().is_none()
        });
        !part.is_empty()
            && !part.ends_with(['.', ' '])
            && !part.chars().any(|c| c < ' ' || "<>:\"|?*".contains(c))
            && !["CON", "NUL", "PRN", "AUX", "CONIN$", "CONOUT$"].contains(&device.as_str())
            && !numbered
    };
    let first = name.split('/').next().unwrap_or("");
    if name.len() > 225 || !name.split('/').all(fine) || first.eq_ignore_ascii_case(REMOVER) { Err(bad()) } else { Ok(name) }
}
/// `name` is a checked entry name.
pub fn target(root: &Path, name: &str) -> io::Result<PathBuf> {
    let full = root.join(name.replace('/', "\\"));
    if wide(&full).len() > 260 { Err(io::Error::other("Installation path too long.")) } else { Ok(full) }
}

fn validate(files: &[Item]) -> io::Result<()> {
    let mut names = HashSet::new();
    let good = files.iter().all(|f| {
        f.size <= 512 << 20 && f.hash.len() == 64 && f.hash.bytes().all(|c| c.is_ascii_hexdigit()) && names.insert(f.name.to_lowercase())
    });
    let folders = names.iter().flat_map(|n| n.match_indices('/').map(|(i, _)| &n[..i]));
    if !good || files.is_empty() || files.len() > 15000 || folders.into_iter().any(|f| names.contains(f)) || size(files) > 1 << 30 {
        return Err(bad());
    }
    Ok(())
}
pub fn size(files: &[Item]) -> u64 {
    files.iter().map(|f| f.size).sum()
}
/// One heading line, then `hash <tab> size <tab> name`.
pub fn parse(list: &[u8]) -> io::Result<(String, Vec<Item>)> {
    let mut lines = std::str::from_utf8(list).map_err(|_| bad())?.lines();
    let heading = lines.next().ok_or_else(bad)?.to_owned();
    let mut files = Vec::new();
    for line in lines {
        let [hash, size, name] = line.split('\t').collect::<Vec<_>>()[..] else {
            return Err(bad());
        };
        files.push(Item { name: entry_name(name)?, size: size.parse().map_err(|_| bad())?, hash: hash.into() });
    }
    validate(&files)?;
    Ok((heading, files))
}

/// Where the last section of a program ends.
fn program_end(image: &[u8]) -> Option<usize> {
    let short = |at: usize| Some(u16::from_le_bytes(image.get(at..at + 2)?.try_into().ok()?) as usize);
    let long = |at: usize| Some(u32::from_le_bytes(image.get(at..at + 4)?.try_into().ok()?) as usize);
    let pe = long(60).filter(|p| *p < 4096)?;
    if !image.starts_with(b"MZ") || long(pe)? != 0x4550 {
        return None;
    }
    let sections = pe + 24 + short(pe + 20)?;
    (0..short(pe + 6)?).map(|n| Some(long(sections + 40 * n + 16)? + long(sections + 40 * n + 20)?)).try_fold(0, |a, b| Some(a.max(b?)))
}
fn seal(program: &[u8], list: &[u8], plain: usize, packed: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = [program, MARK].concat();
    for n in [list.len(), plain, packed.len()] {
        out.extend(u32::try_from(n).map_err(|_| bad())?.to_le_bytes());
    }
    out.extend(list);
    out.extend(packed);
    let sum = sha256(&out)?;
    out.extend(sum);
    Ok(out)
}

pub struct Package {
    pub version: String,
    pub files: Vec<Item>,
    pub image: Vec<u8>,
    program: usize,
    list: Range<usize>,
    plain: usize,
    packed: Range<usize>,
}
impl Package {
    pub fn read(image: Vec<u8>) -> io::Result<Package> {
        let program = program_end(&image).ok_or_else(bad)?;
        let head = image.get(program..program + 20).filter(|h| h.starts_with(MARK)).ok_or_else(bad)?;
        let number = |n: usize| u32::from_le_bytes(head[8 + 4 * n..][..4].try_into().unwrap()) as usize;
        let (list, plain) = (program + 20..program + 20 + number(0), number(1));
        let packed = list.end..list.end + number(2);
        if image.get(packed.end..packed.end + 32).ok_or_else(bad)? != sha256(&image[..packed.end])? {
            return Err(bad());
        }
        let (heading, files) = parse(&image[list.clone()])?;
        let version = heading.strip_prefix("hahascale ").ok_or_else(bad)?.to_owned();
        if !packed.is_empty() && size(&files) != plain as u64 {
            return Err(bad());
        }
        Ok(Package { version, files, image, program, list, plain, packed })
    }
    /// Whether this program only removes.
    pub fn remover_only(&self) -> bool {
        self.packed.is_empty()
    }
    pub fn remover(&self) -> io::Result<Vec<u8>> {
        seal(&self.image[..self.program], &self.image[self.list.clone()], 0, &[])
    }
    /// Checks every file. Writes them below `stage` when given.
    pub fn unpack(&self, stage: Option<&Path>, progress: &dyn Fn(u32)) -> io::Result<()> {
        let plain = expand(&self.image[self.packed.clone()], self.plain)?;
        let mut at = 0;
        for f in &self.files {
            let data = &plain[at..at + f.size as usize];
            at += data.len();
            if digest(data)? != f.hash {
                return Err(bad());
            }
            if let Some(stage) = stage {
                let path = target(stage, &f.name)?;
                safe(&path)?;
                fs::create_dir_all(path.parent().ok_or_else(bad)?)?;
                write_new(&path, data)?;
            }
            progress((at * 90 / plain.len().max(1)) as u32);
        }
        Ok(())
    }
}
pub fn write_new(path: &Path, data: &[u8]) -> io::Result<()> {
    safe(path)?;
    io::Write::write_all(&mut fs::OpenOptions::new().write(true).create_new(true).open(path)?, data)
}

/// The list that a repair file holds. `true` when it can also repair.
pub fn cached(data: Vec<u8>) -> io::Result<(Vec<Item>, Option<Package>)> {
    if data.starts_with(b"PK") {
        return Ok((parse(&zipped_list(&data).ok_or_else(bad)?)?.1, None));
    }
    let p = Package::read(data)?;
    Ok((p.files.clone(), Some(p)))
}
/// Releases up to 1.9.16 kept a ZIP file. Its first entry is the list, held
/// in uncompressed blocks, and is all that is needed to remove them.
fn zipped_list(zip: &[u8]) -> Option<Vec<u8>> {
    let short = |at: usize| Some(u16::from_le_bytes(zip.get(at..at + 2)?.try_into().ok()?) as usize);
    let (method, name) = (short(8)?, short(26)?);
    let mut at = 30 + name + short(28)?;
    if zip.get(30..30 + name)? != b"manifest" || method != 8 {
        return None;
    }
    let mut out = Vec::new();
    loop {
        let (kind, n) = (*zip.get(at)?, short(at + 1)?);
        if kind > 1 || short(at + 3)? != n ^ 0xffff {
            return None;
        }
        out.extend(zip.get(at + 5..at + 5 + n)?);
        at += 5 + n;
        if kind == 1 {
            return Some(out);
        }
    }
}

const PACKING: u32 = COMPRESS_ALGORITHM_LZMS | COMPRESS_RAW;
fn expand(packed: &[u8], plain: usize) -> io::Result<Vec<u8>> {
    let mut out = vec![0u8; plain];
    // SAFETY: both buffers have the given sizes. The handle is closed.
    unsafe {
        let mut h = null_mut();
        if CreateDecompressor(PACKING, null(), &mut h) == 0 {
            return Err(last());
        }
        let mut n = 0;
        let ok = Decompress(h, packed.as_ptr().cast(), packed.len(), out.as_mut_ptr().cast(), plain, &mut n);
        CloseDecompressor(h);
        if ok == 0 || n != plain { Err(bad()) } else { Ok(out) }
    }
}

/// Used by the build only: appends `files` to `program`.
pub fn pack(program: &[u8], version: &str, files: &[(String, Vec<u8>)]) -> io::Result<Vec<u8>> {
    if program_end(program) != Some(program.len()) {
        return Err(io::Error::other("The program carries unexpected data."));
    }
    let mut list = format!("hahascale {version}\n");
    let mut plain: Vec<u8> = Vec::new();
    for (name, data) in files {
        list += &format!("{}\t{}\t{}\n", digest(data)?, data.len(), entry_name(name)?);
        plain.extend(data);
    }
    parse(list.as_bytes())?;
    let mut packed = vec![0u8; plain.len() + 65536];
    // SAFETY: as above.
    unsafe {
        let (mut h, mut n) = (null_mut(), 0);
        if CreateCompressor(PACKING, null(), &mut h) == 0 {
            return Err(last());
        }
        // One block. The default size is far too small for it.
        let block = 64u32 << 20;
        SetCompressorInformation(h, COMPRESS_INFORMATION_CLASS_BLOCK_SIZE, (&raw const block).cast(), 4);
        let ok = Compress(h, plain.as_ptr().cast(), plain.len(), packed.as_mut_ptr().cast(), packed.len(), &mut n);
        CloseCompressor(h);
        if ok == 0 {
            return Err(last());
        }
        println!("{} files, {} bytes, packed {n}", files.len(), plain.len());
        packed.truncate(n);
    }
    let out = seal(program, list.as_bytes(), plain.len(), &packed)?;
    Package::read(out.clone())?.unpack(None, &|_| ())?;
    Ok(out)
}
