//! Writes the icon, manifest and version of a program as a linker input.
//! Shared by the build scripts of the client and the installer.
use std::{env, fs, path::Path};

fn pad(out: &mut Vec<u8>) {
    out.resize(out.len().next_multiple_of(4), 0);
}
fn text(out: &mut Vec<u8>, v: &str) {
    v.encode_utf16().chain([0]).for_each(|c| out.extend(c.to_le_bytes()));
}
fn entry(out: &mut Vec<u8>, kind: u16, id: u16, language: u16, data: &[u8]) {
    out.extend((data.len() as u32).to_le_bytes());
    out.extend(32u32.to_le_bytes());
    for v in [0xffff, kind, 0xffff, id, 0, 0, 0x30, language, 0, 0, 0, 0] {
        out.extend(v.to_le_bytes());
    }
    out.extend(data);
    pad(out);
}
/// One block of a version resource: length, value length, type, name, value.
fn block(name: &str, is_text: bool, value: &[u8], units: usize, children: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0, 0];
    out.extend((units as u16).to_le_bytes());
    out.extend(u16::from(is_text).to_le_bytes());
    text(&mut out, name);
    pad(&mut out);
    out.extend(value);
    for c in children {
        pad(&mut out);
        out.extend(c);
    }
    let n = out.len() as u16;
    out[..2].copy_from_slice(&n.to_le_bytes());
    out
}
fn version(number: &str) -> Vec<u8> {
    let mut parts = number.split('.').map(|v| v.parse::<u32>().unwrap()).chain([0]);
    let mut half = || parts.next().unwrap() << 16 | parts.next().unwrap();
    let (high, low) = (half(), half());
    let fixed: Vec<u8> = [0xfeef04bd, 0x10000, high, low, high, low, 0x3f, 0, 0x40004, 1, 0, 0, 0].iter().flat_map(|v: &u32| v.to_le_bytes()).collect();
    let strings: Vec<Vec<u8>> = [("FileDescription", "hahascale"), ("FileVersion", number), ("ProductName", "hahascale"), ("ProductVersion", number)]
        .iter()
        .map(|(name, v)| {
            let mut value = Vec::new();
            text(&mut value, v);
            block(name, true, &value, value.len() / 2, &[])
        })
        .collect();
    let table = block("StringFileInfo", true, &[], 0, &[block("040904B0", true, &[], 0, &strings)]);
    let language = block("VarFileInfo", true, &[], 0, &[block("Translation", false, &[9, 4, 0xb0, 4], 4, &[])]);
    block("VS_VERSION_INFO", false, &fixed, fixed.len(), &[table, language])
}
/// `extra` holds data entries (RT_RCDATA) by number.
pub fn embed(icon: &str, manifest: &str, extra: &[(u16, Vec<u8>)]) {
    let number = env::var("CARGO_PKG_VERSION").unwrap();
    // The first, empty entry marks the 32-bit format.
    let mut out = [[0u32, 32].map(u32::to_le_bytes).concat(), vec![0xff, 0xff, 0, 0, 0xff, 0xff, 0, 0], vec![0; 16]].concat();
    let ico = fs::read(icon).unwrap();
    let count = u16::from_le_bytes([ico[4], ico[5]]);
    let mut group = ico[..6].to_vec();
    for n in 0..count {
        let e = &ico[6 + 16 * n as usize..][..16];
        let at = |i: usize| u32::from_le_bytes(e[i..i + 4].try_into().unwrap()) as usize;
        entry(&mut out, 3, n + 1, 0x409, &ico[at(12)..][..at(8)]);
        group.extend(&e[..12]);
        group.extend((n + 1).to_le_bytes());
    }
    entry(&mut out, 14, 1, 0x409, &group);
    entry(&mut out, 16, 1, 0x409, &version(&number));
    let manifest_text = fs::read_to_string(manifest).unwrap().replace("$VERSION", &format!("{number}.0"));
    entry(&mut out, 24, 1, 0x409, manifest_text.as_bytes());
    for (id, data) in extra {
        entry(&mut out, 10, *id, 0x409, data);
    }
    let file = Path::new(&env::var("OUT_DIR").unwrap()).join("program.res");
    fs::write(&file, out).unwrap();
    println!("cargo:rustc-link-arg-bins={}", file.display());
    // Libraries come only from the Windows system folder.
    println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    // The C runtime is part of Windows 10. Only its small VC++ part is linked in.
    println!("cargo:rustc-link-arg-bins=/NODEFAULTLIB:libucrt.lib");
    println!("cargo:rustc-link-arg-bins=/DEFAULTLIB:ucrt.lib");
    for f in [icon, manifest] {
        println!("cargo:rerun-if-changed={f}");
    }
}
