//! The ping page. The service runs the test and reports every reply.
use super::{app, link, live, post, ui::*, App, Tint};
use gtk::prelude::*;
use hahascale::{
    api::Fail,
    say,
    text::{self, L},
};
use serde_json::{json, Value};
use std::{
    collections::VecDeque,
    net::Shutdown,
    os::unix::net::UnixStream,
    path::Path,
    thread,
    time::{Duration, Instant},
};

const COUNT: &str = "haha-ping-count.txt";
#[derive(Default)]
pub struct Ping {
    count: u32,
    run: u64,
    link: Option<UnixStream>,
    ended: Option<Instant>,
    recent: VecDeque<(u64, i64)>,
    last: Value,
    waiting: bool,
}
impl Ping {
    pub fn new(folder: &Path) -> Self {
        let saved = text::read(folder, COUNT, 8).and_then(|v| v.parse().ok());
        Self { count: saved.filter(|n| [0, 10, 30, 100].contains(n)).unwrap_or(10), ..Self::default() }
    }
    fn active(&self) -> bool {
        self.link.is_some() || self.waiting
    }
}

impl App {
    pub fn stop_ping(&self) {
        self.set(|s| {
            s.ping.run += 1;
            s.ping.waiting = false;
            if let Some(link) = s.ping.link.take() {
                let _ = link.shutdown(Shutdown::Both);
                s.ping.ended = Some(Instant::now());
            }
        });
    }
    fn start_ping(&self, ip: &str) {
        self.stop_ping();
        let (run, count, wait) = self.get(|s| {
            (s.ping.run, s.ping.count, s.ping.ended.is_some_and(|at| at.elapsed() < Duration::from_secs(1)))
        });
        self.set(|s| {
            s.ping.recent.clear();
            (s.ping.last, s.ping.waiting) = (Value::Null, true);
        });
        self.message("");
        let ip = ip.to_string();
        thread::spawn(move || {
            if wait {
                thread::sleep(Duration::from_millis(400)); // The service notices the end of the former test first.
            }
            let result = link::connect().and_then(|l| Ok((l.try_clone()?, l)));
            let result = match result {
                Err(_) => Err(Fail::Problem(L("后台服务已停止。", "The background service stopped.").into())),
                Ok((link, other)) => {
                    post(move |app| {
                        if app.get(|s| s.ping.run) == run {
                            app.set(|s| s.ping.link = Some(other));
                        } else {
                            let _ = other.shutdown(Shutdown::Both);
                        }
                    });
                    let request = json!({"do": "ping", "target": ip, "count": count, "until_direct": false});
                    link::follow(&link, &request, &mut |reply| ping_reply(run, reply["ping"].clone()))
                }
            };
            if let Ok(last) = &result {
                ping_reply(run, last["ping"].clone());
            }
            post(move |app| {
                if app.get(|s| s.ping.run) == run {
                    app.set(|s| {
                        (s.ping.link, s.ping.waiting) = (None, false);
                        s.ping.ended = Some(Instant::now());
                    });
                    if let Err(e) = &result {
                        app.fail(e);
                    }
                    app.refresh_live();
                }
            });
        });
        self.refresh_live();
    }
    pub fn show_ping(&self, name: &str, ip: &str) {
        let title = name.to_string();
        let count = self.get(|s| s.ping.count);
        let picks = [10u32, 30, 100, 0].map(|n| {
            let (name, target) = (title.clone(), ip.to_string());
            let words = if n > 0 { n.to_string() } else { L("持续", "Loop").into() };
            small_button(&words, if n == count { "soft pill" } else { "quiet framed pill light c-muted" }, move || {
                let app = app();
                if app.get(|s| s.ping.count != n && s.status.on() && s.status.peer(&target).ping) {
                    app.set(|s| s.ping.count = n);
                    text::write(&app.folder, COUNT, Some(&n.to_string()));
                    app.show_ping(&name, &target);
                }
            }).any()
        });
        let samples = [0; 3].map(|_| (centered("", 13, Tint::Muted, false), centered("—", 16, Tint::Violet, true)));
        let cells = samples.iter().map(|(number, took)| {
            card(stack(vec![number.clone().any(), took.clone().gap(4, 0).any()]).any(), "softcard", 3, 10).any()
        });
        let shared = self.lookup(ip).filter(|d| d.shared);
        let route = label("", 13, Tint::Muted, false);
        let hint = label("", 13, Tint::Muted, false);
        let path = label("", 15, Tint::Muted, true);
        path.show_if(shared.is_none());
        let progress = word("", 13, Tint::Violet, true);
        let stats = label("", 16, Tint::Ink, true);
        let range = label("", 13, Tint::Muted, false);
        let target = ip.to_string();
        let act = main_button("", move || {
            let app = app();
            if app.get(|s| s.ping.active()) {
                app.stop_ping();
                app.refresh_live();
            } else {
                app.start_ping(&target);
            }
        });
        let body = stack(vec![
            single(name, 19, Tint::Ink, true).gap(8, 4).any(),
            route.clone().any(),
            path.clone().gap(8, 0).any(),
            hint.clone().gap(4, 0).any(),
            row(label(L("测试次数", "Ping count"), 13, Tint::Muted, false).any(), vec![progress.clone().any()]).gap(14, 6).any(),
            even(6, picks.into()).gap(0, 12).any(),
            even(7, cells.collect()).gap(0, 14).any(),
            stats.clone().any(),
            range.clone().gap(5, 14).any(),
            act.clone().any(),
        ]);
        if shared.is_some() {
            body.add(&label(L("仅测试对端响应，不会切换出口或开放系统 Ping。每次最多等待 2 秒。",
                              "Tests peer replies only. This does not switch exits or enable system Ping. Each probe waits up to 2 seconds."),
                            13, Tint::Muted, false).gap(8, 0));
        }
        let was = std::cell::Cell::new(true);
        let target = ip.to_string();
        let update = live(move |app| {
            let device = app.lookup(&target);
            let state = device.as_ref().map_or(L("设备离线或暂时不能测试", "The device is offline or cannot be tested now").to_string(), |d| app.availability(d).0);
            match (&shared, &device) {
                (Some(_), Some(d)) => hint.set_text(app.shared_hint(d)),
                (Some(_), None) => hint.set_text(L("分享已变更或列表待刷新。请返回设备列表。", "The share changed or the list needs refreshing. Return to the device list.")),
                _ => {}
            }
            let good = app.get(|s| s.status.on() && !s.stale && s.status.peer(&target).ping);
            if was.replace(good) != good {
                app.stop_ping();
                app.message(if good {
                    L("可以重新测试。", "You can test again.")
                } else {
                    L("当前不可 Ping，设备上线后可重新测试。", "Ping is unavailable. Try again when the device is online.")
                });
            }
            let s = app.s.borrow();
            let (p, peer) = (&s.ping, s.status.peer(&target));
            path.set_text(&if good {
                L("当前路径 · ", "Current path · ").to_string() + &peer.path
            } else {
                state.clone()
            });
            if shared.is_none() {
                hint.set_text(if good { &peer.hint } else { "" });
                hint.show_if(good && !peer.hint.is_empty());
                route.set_text(&format!("{target}  ·  ICMP"));
            } else {
                let measured = if p.last["sent"].as_u64().unwrap_or(0) == 0 { "" } else if p.last["direct"] == true { "DIRECT" } else { "RELAY" };
                route.set_text(&format!("{target}   /   {}   /   {}", L("应用内 Ping", "In-app Ping"), super::home::exit_path(measured)));
            }
            tint(&path, if !good { Tint::Muted } else { route_tint(peer.direct, peer.relayed) });
            let (sent, received) = (p.last["sent"].as_u64().unwrap_or(0), p.last["received"].as_u64().unwrap_or(0));
            let first = p.recent.front().map_or(1, |r| r.0);
            for (i, (number, took)) in samples.iter().enumerate() {
                number.set_text(&say!("第 {} 次", "Ping {}", first + i as u64));
                let (words, color) = match p.recent.get(i) {
                    None => ("—".into(), Tint::Violet),
                    Some((_, ms)) if *ms < 0 => (L("超时", "Timeout").into(), Tint::Amber),
                    Some((_, ms)) => (format!("{ms} ms"), Tint::Green),
                };
                took.set_text(&words);
                tint(took, color);
            }
            let most = if p.count > 0 { p.count.to_string() } else { "∞".into() };
            let done = if p.active() || p.last.is_null() {
                ""
            } else if sent > 0 && sent == u64::from(p.count) {
                L("已完成  ", "Complete  ")
            } else {
                L("已停止  ", "Stopped  ")
            };
            progress.set_text(&format!("{done}{sent} / {most}"));
            let lost = sent.saturating_sub(received);
            let share = (lost * 100 + sent / 2).checked_div(sent).unwrap_or(0);
            stats.set_text(&if sent > 0 {
                say!("成功 {} · 丢包 {}（{}%）", "{} received · {} lost ({}%)", received, lost, share)
            } else if p.active() {
                L("等待设备回应…", "Waiting for the device…").into()
            } else {
                L("没有测试结果", "No samples").into()
            });
            tint(&stats, if sent > 0 && lost == 0 { Tint::Green } else { Tint::Ink });
            let text = |k: &str| p.last[k].as_str().unwrap_or("—").to_string();
            range.set_text(&if received > 0 {
                say!("平均 {} ms · 最短 {} ms · 最长 {} ms", "Avg {} ms · Min {} ms · Max {} ms", text("average"), text("least"), text("most"))
            } else if sent > 0 {
                L("尚未收到回复", "No reply yet").into()
            } else {
                String::new()
            });
            set_title(&act, if p.active() {
                L("停止 Ping", "Stop ping")
            } else {
                L("再次 Ping", "Ping again")
            });
            act.set_sensitive(good || p.active());
        });
        self.open_sheet("ping", L("Ping 这台设备", "Ping device"), body, vec![update], App::home, None);
        self.start_ping(ip);
    }
}
fn ping_reply(run: u64, value: Value) {
    post(move |app| {
        if app.get(|s| s.ping.run) != run || !value.is_object() {
            return;
        }
        app.set(|s| {
            let (sent, last) = (value["sent"].as_u64().unwrap_or(0), value["last"].as_i64().unwrap_or(-1));
            if sent > 0 && s.ping.recent.back().is_none_or(|r| r.0 != sent) {
                s.ping.recent.push_back((sent, last));
                if s.ping.recent.len() > 3 {
                    s.ping.recent.pop_front();
                }
            }
            s.ping.last = value;
        });
        app.refresh_live();
    });
}
pub fn route_tint(direct: bool, relayed: bool) -> Tint {
    if direct {
        Tint::Green
    } else if relayed {
        Tint::Violet
    } else {
        Tint::Muted
    }
}
