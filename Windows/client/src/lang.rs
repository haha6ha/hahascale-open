//! Interface language. Only text supplied by the application is translated.
use crate::sys;
use std::{path::Path, sync::atomic::{AtomicBool, Ordering::Relaxed}};
use windows_sys::Win32::Globalization::GetUserDefaultUILanguage;

#[cfg(not(test))]
static ENGLISH: AtomicBool = AtomicBool::new(false);
// Tests run side by side, so each has a language of its own.
#[cfg(test)]
thread_local!(static ENGLISH: AtomicBool = const { AtomicBool::new(false) });
#[cfg(not(test))]
fn state<R>(f: impl FnOnce(&AtomicBool) -> R) -> R {
    f(&ENGLISH)
}
#[cfg(test)]
fn state<R>(f: impl FnOnce(&AtomicBool) -> R) -> R {
    ENGLISH.with(f)
}
const FILE: &str = "ui-language.txt";

pub fn english() -> bool {
    state(|e| e.load(Relaxed))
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
        let english = match self {
            Choice::System => system_english(),
            Choice::Chinese => false,
            Choice::English => true,
        };
        state(|e| e.store(english, Relaxed));
        crate::language_changed(english);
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
