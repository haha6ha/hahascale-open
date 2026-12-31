//! Display language and small helpers.
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static CHINESE: AtomicBool = AtomicBool::new(false);

/// The client says which language its user reads.
pub fn speak_chinese(yes: bool) {
    CHINESE.store(yes, Ordering::Relaxed);
}
pub fn chinese() -> bool {
    CHINESE.load(Ordering::Relaxed)
}
#[allow(non_snake_case)]
pub fn L(zh: &'static str, en: &'static str) -> &'static str {
    if chinese() { zh } else { en }
}
/// One of two format strings.
#[macro_export]
macro_rules! say {
    ($zh:literal, $en:literal $(, $arg:expr)* $(,)?) => {
        if $crate::text::chinese() { format!($zh $(, $arg)*) } else { format!($en $(, $arg)*) }
    };
}
/// Seconds since 1970.
pub fn wall() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub fn random<const N: usize>() -> Option<[u8; N]> {
    let mut bytes = [0; N];
    SystemRandom::new().fill(&mut bytes).ok().map(|()| bytes)
}
