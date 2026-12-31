//! The JNI boundary never receives cookies or account names, and a password only to compute its proof.
//! Integer handles avoid storing or dereferencing Rust pointers in Java.
#![deny(unsafe_op_in_unsafe_fn)]
mod address;
#[cfg(target_os = "android")]
mod adapters;
mod choice;
mod device;
mod engine;
mod jni;
mod offers;

use engine::Engine;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard, OnceLock},
};

#[derive(Default)]
struct Registry {
    last: i64,
    engines: HashMap<i64, Arc<Engine>>,
}
fn registry() -> MutexGuard<'static, Registry> {
    static TABLE: OnceLock<Mutex<Registry>> = OnceLock::new();
    TABLE
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}
fn open() -> i64 {
    let mut table = registry();
    if table.engines.len() >= 16 {
        return 0;
    }
    let Ok(engine) = Engine::new() else {
        return 0;
    };
    table.last += 1;
    let id = table.last;
    table.engines.insert(id, Arc::new(engine));
    id
}
/// The registry lock is never held while an engine works or waits.
fn engine(id: i64) -> Option<Arc<Engine>> {
    registry().engines.get(&id).cloned()
}
fn close(id: i64) {
    let engine = registry().engines.remove(&id);
    if let Some(engine) = engine {
        engine.close();
    }
}
