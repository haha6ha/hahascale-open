//! `pack <program> <folder> <output> <file>...` builds the installer from the
//! program and the listed files below the folder.
#![allow(dead_code)]
#[path = "../src/bundle.rs"]
mod bundle;
#[path = "../../client/src/sys.rs"]
mod sys;

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [program, folder, output, names @ ..] = &args[..] else {
        return Err(sys::bad());
    };
    let files = names.iter().map(|n| Ok((n.clone(), std::fs::read(std::path::Path::new(folder).join(n))?))).collect::<std::io::Result<Vec<_>>>()?;
    std::fs::write(output, bundle::pack(&std::fs::read(program)?, env!("CARGO_PKG_VERSION"), &files)?)
}
