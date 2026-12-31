//! hahascale for Linux: the command line and the background service in one program.
use hahascale::{commands, drive, sshd, text::{self, L}};
use std::{env, os::unix::process::CommandExt, path::PathBuf, process::{Command, ExitCode, Stdio}};

/// Become the window, which is a program of its own because it needs GTK.
fn window(argv: &[String]) -> ExitCode {
    let program = env::current_exe().unwrap_or_default().with_file_name("hahascale-window");
    let works = Command::new(&program).arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status();
    if works.is_ok_and(|s| s.success()) {
        let failed = Command::new(&program).args(argv).exec();
        eprintln!("hahascale: {failed}");
    } else {
        text::load(&text::data_folder());
        eprintln!("{}", L("桌面窗口需要 GTK 3，请用软件管理器安装，包名一般是 libgtk-3-0 或 gtk3。命令不受影响，见 hahascale help。",
            "The window needs GTK 3. Install it with your package manager, usually as libgtk-3-0 or gtk3. The commands work without it, see hahascale help."));
    }
    ExitCode::from(1)
}
/// The programs next to this one. Tests put them elsewhere.
fn engine() -> PathBuf {
    #[cfg(feature = "fixture")]
    if let Some(path) = env::var_os("HAHA_ENGINE") {
        return path.into();
    }
    let program = env::current_exe().unwrap_or_default();
    program.parent().map(|p| p.join("engine")).unwrap_or_default()
}

fn main() -> ExitCode {
    match env::args().nth(1).as_deref() {
        Some(drive::HELPER) => return drive::helper(),
        Some(sshd::HELPER) => return sshd::helper(),
        _ => {}
    }
    // A closed pipe, as in "hahascale status | head", ends the command quietly.
    // SAFETY: restores the default action before any other thread exists.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    let mut argv: Vec<String> = env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    if argv.first().is_some_and(|a| a == "--version") {
        argv[0] = "version".into();
    }
    let desktop = ["DISPLAY", "WAYLAND_DISPLAY"].iter().any(|k| env::var_os(k).is_some_and(|v| !v.is_empty()));
    let asked = argv.first().is_some_and(|a| ["--gui", "--background", "--quit"].contains(&a.as_str()));
    if argv.len() == 1 && argv[0] == "systray" {
        if text::uid() == 0 {
            text::load(&text::data_folder());
            eprintln!("{}", L("请不要加 sudo。", "Run this without sudo."));
            return ExitCode::FAILURE;
        }
        return window(&["--background".into()]);
    }
    if asked || argv.is_empty() && desktop {
        return window(&argv);
    }
    if argv.is_empty() {
        argv.push("help".into());
    }
    if !commands::known(&argv[0]) {
        eprintln!("hahascale {}: ?", argv[0]);
        let _ = commands::main(&["help".into()], engine());
        return ExitCode::from(2);
    }
    commands::main(&argv, engine())
}
