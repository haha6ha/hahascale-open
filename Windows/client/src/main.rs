#![cfg_attr(all(not(test), not(debug_assertions)), windows_subsystem = "windows")]
mod adapter;
mod api;
mod app;
mod autostart;
mod engine;
mod exit;
mod gfx;
mod grant;
mod home;
mod http;
mod json;
mod lang;
mod link;
mod paths;
mod ping;
mod pipe;
mod prefs;
mod process;
mod registry;
mod route;
mod session;
mod shares;
mod start;
mod store;
mod sys;
mod task;
mod tls;
mod transfer;
mod tun;
mod ui;
mod win;

fn main() {
    std::process::exit(start::start());
}
