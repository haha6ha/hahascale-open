#![cfg_attr(all(not(test), not(debug_assertions)), windows_subsystem = "windows")]
mod adapter;
mod api;
mod app;
mod autostart;
mod console;
mod engine;
mod exit;
mod gfx;
mod grant;
mod home;
mod http;
mod json;
mod lang;
mod link;
mod network;
mod nrpt;
mod offers;
mod paths;
mod ping;
mod pipe;
mod prefs;
mod process;
mod registry;
mod remote;
mod route;
mod session;
mod shares;
mod sshd;
mod start;
mod store;
mod sys;
mod task;
mod tls;
mod transfer;
mod tun;
mod ui;
mod update;
mod win;

/// The shared code has its own texts.
fn language_changed(english: bool) {
    hahascale_serve::text::speak_chinese(!english);
}
fn main() {
    std::process::exit(start::start());
}
