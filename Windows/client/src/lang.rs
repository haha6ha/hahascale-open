//! Interface language. Only text supplied by the application is translated.
use crate::sys;
use std::{path::Path, sync::atomic::{AtomicBool, Ordering::Relaxed}};
use windows_sys::Win32::Globalization::GetUserDefaultUILanguage;

static ENGLISH: AtomicBool = AtomicBool::new(false);
const FILE: &str = "ui-language.txt";

pub fn english() -> bool {
    ENGLISH.load(Relaxed)
}
pub fn l(zh: &'static str, en: &'static str) -> &'static str {
    if english() { en } else { zh }
}
fn system_english() -> bool {
    // SAFETY: no arguments. The low ten bits hold the primary language.
    unsafe { GetUserDefaultUILanguage() & 0x3ff != 0x04 }
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Choice {
    System,
    Chinese,
    English,
}
impl Choice {
    fn apply(self) {
        ENGLISH.store(
            match self {
                Choice::System => system_english(),
                Choice::Chinese => false,
                Choice::English => true,
            },
            Relaxed,
        );
    }
}
pub fn load(folder: Option<&Path>) -> Choice {
    let saved = folder.and_then(|f| sys::read_small(&f.join(FILE), 16).ok()).unwrap_or_default();
    let saved = String::from_utf8_lossy(&saved);
    let choice = match saved.trim_start_matches('\u{feff}').trim() {
        "zh" => Choice::Chinese,
        "en" => Choice::English,
        _ => Choice::System,
    };
    choice.apply();
    choice
}
/// Applies at once. False when it could not be saved for the next start.
pub fn choose(folder: Option<&Path>, choice: Choice) -> bool {
    choice.apply();
    let text = match choice {
        Choice::System => "system",
        Choice::Chinese => "zh",
        Choice::English => "en",
    };
    folder.is_some_and(|f| sys::replace(&f.join(FILE), text.as_bytes()).is_ok())
}
