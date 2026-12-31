//! Draws the pages without a window. With HAHA_PICTURES set to a folder each
//! one is also written there as a bitmap.
use super::*;
use crate::json::Json;
use windows_sys::Win32::Graphics::Gdi::*;

fn json(t: &str) -> Json {
    Json::parse(t).unwrap()
}
fn device(ip: &str, name: &str, os: &str, online: bool, favorite: bool) -> Device {
    let meta = format!(
        r#"{{"id":"a","ip":"{ip}","owner":"lin","ownerId":"o","name":"{name}","hostname":"{name}-host","version":"1.9.17","lastSeen":"2026-12-29 10:00","labels":["home","nas"],"favorite":{favorite}}}"#
    );
    Device { id: "a".into(), ip: ip.into(), ipv6: "fd7a:115c:a1e0::1".into(), name: name.into(), os: os.into(), favorite, online, blocked: false, meta: json(&meta) }
}
/// Signed in, with some devices, but without a server.
fn sample() -> App {
    let mut a = App::new(Store(None)).unwrap();
    lang::choose(None, lang::Choice::Chinese);
    a.session = Some(Session::new(Store(None), |_| ()));
    a.light = true;
    (a.account, a.my_ip) = ("lin".into(), "10.203.0.7".into());
    a.stale = false;
    a.goal = Goal::None;
    a.devices = vec![
        device("10.203.0.7", "DESKTOP-书房", "Windows", true, false),
        device("10.203.0.9", "nas", "Linux", true, true),
        device("10.203.0.12", "Pixel 9", "Android", false, false),
        Device { blocked: true, ..device("10.203.0.13", "a-really-long-device-name-that-must-shorten", "macOS", false, false) },
    ];
    a.shared = vec![SharedDevice {
        id: "b".into(),
        ip: "10.203.1.4".into(),
        name: "office".into(),
        owner: "chen".into(),
        access: "80,443".into(),
        online: true,
        exit_node: true,
        ..Default::default()
    }];
    a.prefs.loaded = Some(json(r#"{"networkName":"Lin 的网络","receiveInvites":true,"sessionLoginDays":30}"#));
    a.home();
    a
}
impl App {
    /// Acts like a click on the element with this name or text.
    fn tap(&mut self, name: &str) {
        self.rebuild();
        let tree = self.tree.take().unwrap();
        let act = named(&tree, name).unwrap_or_else(|| {
            let (mut all, view) = (Vec::new(), View::default());
            view.stops(&tree, 0., &mut all);
            panic!("no {name} in {:?}", all.iter().map(|s| &s.0.name).collect::<Vec<_>>())
        });
        self.tree = Some(tree);
        act(self);
        self.outside.clear();
    }
}
fn named(n: &Node, name: &str) -> Option<Act> {
    // The upper layers come last.
    let below = n.items().iter().rev().find_map(|k| named(k, name));
    below.or_else(|| n.on.clone().filter(|_| n.name.starts_with(name)))
}
/// The drawn page as rows of BGRA from the top.
fn picture(a: &mut App, w: f32, h: f32, dpi: f32) -> (i32, i32, Vec<u8>) {
    a.size = (w, h);
    a.view.offsets.retain(|_, v| v.is_finite());
    a.rebuild();
    let (pw, ph) = ((w * dpi / 96.) as i32, (h * dpi / 96.) as i32);
    let head = BITMAPINFOHEADER { biSize: 40, biWidth: pw, biHeight: -ph, biPlanes: 1, biBitCount: 32, ..Default::default() };
    let info = BITMAPINFO { bmiHeader: head, ..Default::default() };
    unsafe {
        let dc = CreateCompatibleDC(std::ptr::null_mut());
        let mut bits = std::ptr::null_mut();
        let map = CreateDIBSection(dc, &info, 0, &mut bits, std::ptr::null_mut(), 0);
        let old = SelectObject(dc, map);
        let mut c = Canvas::memory(&a.g, dc, pw, ph).unwrap();
        c.begin(dpi, a.light);
        a.draw(&mut c);
        assert!(c.end());
        drop(c);
        GdiFlush();
        let out = std::slice::from_raw_parts(bits.cast::<u8>(), (pw * ph * 4) as usize).to_vec();
        SelectObject(dc, old);
        DeleteObject(map);
        DeleteDC(dc);
        (pw, ph, out)
    }
}
/// Pictures are made in both languages. Otherwise the language, which all tests
/// share, stays as it is.
fn save(a: &mut App, name: &str, w: f32, h: f32) {
    if std::env::var_os("HAHA_PICTURES").is_some() {
        lang::choose(None, lang::Choice::English);
        write(a, &format!("en-{name}"), w, h);
        lang::choose(None, lang::Choice::Chinese);
    }
    write(a, name, w, h);
}
fn write(a: &mut App, name: &str, w: f32, h: f32) {
    let (pw, ph, bits) = picture(a, w, h, 96.);
    // More than one colour: something was drawn.
    assert!(bits.chunks_exact(4).any(|p| p != &bits[..4]), "{name}");
    let Some(folder) = std::env::var_os("HAHA_PICTURES") else { return };
    let mut out = b"BM".to_vec();
    out.extend((54 + bits.len() as u32).to_le_bytes());
    out.extend([0; 4]);
    for v in [54u32, 40, pw as u32, -ph as u32, 1 | 32 << 16, 0, 0, 0, 0, 0, 0] {
        out.extend(v.to_le_bytes());
    }
    out.extend(bits);
    std::fs::write(std::path::Path::new(&folder).join(format!("{name}.bmp")), out).unwrap();
}
const W: f32 = 452.;
const H: f32 = 691.;

#[test]
fn every_page_draws() {
    let mut a = App::new(Store(None)).unwrap();
    lang::choose(None, lang::Choice::Chinese);
    a.login("");
    a.light = true;
    save(&mut a, "01-login", W, H);
    a.tap("注册");
    save(&mut a, "02-register", W, H);
    a.put("user", "alex");
    a.put("password", "secret1");
    a.tap("注册并连接");
    assert!(!a.agreed && !a.working && a.typed_text("password") == "secret1");
    a.tap("我已阅读");
    assert!(a.agreed);
    save(&mut a, "03-register-agreed", W, H);
    a.tap("已有账号");
    a.tap("注册");
    assert!(!a.agreed);

    let mut a = sample();
    save(&mut a, "10-home", W, H);
    save(&mut a, "11-home-narrow", 380., 441.);
    save(&mut a, "12-home-wide", 1000., 700.);
    save(&mut a, "13-home-low", 700., 420.);
    a.light = false;
    save(&mut a, "14-home-dark", W, H);
    a.light = true;
    a.release = Some(crate::api::Release { version: (9, 9, 9), found: None, words: ["修复断网后无法重连，请尽快更新。".into(), "Fixes reconnecting after a network loss.".into()] });
    save(&mut a, "14-update", W, H);
    a.updating = Some(45);
    save(&mut a, "14-update-download", W, H);
    a.updating = None;
    a.tap("稍后");
    assert!(a.release.is_none());
    a.put("search", "nas");
    save(&mut a, "15-search", W, H);
    a.put("search", "zzz");
    save(&mut a, "16-nothing", W, H);
    a.put("search", "");
    a.tap("筛选设备");
    save(&mut a, "17-filter", W, H);
    a.popup_off();
    a.say("已复制  10.203.0.9");
    save(&mut a, "18-bubble", W, H);
    a.approve("断开网络并清除本机的登录状态？", |_| ());
    save(&mut a, "19-ask", W, H);
    a.popup_off();
    a.say("");
    a.tap("nas  10.203.0.9");
    save(&mut a, "20-details", W, H);
    for changed in [false, true] {
        a.session.as_ref().unwrap().show_key(9, changed);
        save(&mut a, if changed { "20-key-changed" } else { "20-encrypted" }, W, 900.);
    }
    a.tap("编辑资料");
    save(&mut a, "21-edit", W, H);
    a.home();
    a.tap("office  10.203.1.4  查看分享详情");
    save(&mut a, "22-shared", W, H);
    a.home();
    a.choose_exit();
    save(&mut a, "23-exit", W, H);
    a.home();
    let d = a.devices[1].clone();
    a.ping(&d);
    save(&mut a, "24-ping", W, H);
    let id = a.ping.id;
    for (name, count, last, end) in [("run", 1, Some(12), false), ("run", 2, None, false), ("stopped", 3, Some(14), true)] {
        a.ping.running = true;
        let received = if count == 1 { 1 } else { count - 1 };
        a.ping_update(crate::engine::Ping { id, count, received, average: 13, min: 12, max: 14, last, end, direct: None });
        save(&mut a, &format!("24-ping-{name}-{count}"), W, H);
    }
    a.ping.running = true;
    a.ping_update(crate::engine::Ping { id, count: 10, received: 10, average: 13, min: 12, max: 14, last: Some(13), end: true, direct: None });
    save(&mut a, "24-ping-complete", W, H);
    a.ping.shared = a.shared.first().cloned();
    save(&mut a, "24-ping-shared", W, H);
    a.ping.shared = None;
    a.stop_test();
    a.home();
    a.paused = true;
    save(&mut a, "25-paused", W, H);
    a.paused = false;

    a.open_account();
    save(&mut a, "30-settings", W, 1500.);
    a.light = false;
    save(&mut a, "31-settings-dark", W, H);
    a.light = true;
    a.network_settings();
    save(&mut a, "32-network", W, 1000.);
    a.vpn_settings();
    save(&mut a, "33-vpn", W, H);
    a.open_account();
    for (n, name) in ["语言", "主题", "Windows 选项", "网络显示名", "Windows 登录有效期", "更新来源"].iter().enumerate() {
        a.tap(name);
        save(&mut a, &format!("4{n}-option"), W, H);
        a.open_account();
    }
    let rows = json(r#"[{"id":"1","client":"Windows","expiresAt":"2027-01-20T08:00:00Z","current":true},{"id":"2","client":"Android","expiresAt":"2027-01-21T08:00:00Z"}]"#);
    a.show_sessions(Rc::new(rows.list().unwrap().to_vec()), 0);
    save(&mut a, "50-sessions", W, H);
    let rows = json(
        r#"[{"id":"1","state":"accepted","deviceName":"nas","recipient":"chen","owner":"lin","access":"80,443","exitNode":true,"accessUntil":"2027-01-20T08:00:00Z"},{"id":"2","state":"pending","deviceName":"pc","recipient":"wang","owner":"lin","access":"all","expiresAt":"2027-01-20T08:00:00Z"},{"id":"3","state":"revoked","deviceName":"old","recipient":"wu","owner":"lin","access":"22"}]"#,
    );
    a.incoming = false;
    a.draw_shares(Some(Rc::new(rows.list().unwrap().to_vec())), 0);
    save(&mut a, "51-shares", W, H);
    a.tap("接收邀请");
    save(&mut a, "52-invite", W, H);
    a.home();
    a.sheet("transfer", l("设备互传", "Transfers"), None, None, crate::transfer::transfer_page);
    save(&mut a, "60-transfer", W, H);
    for joined in [false, true] {
        a.pair = Some(crate::transfer::Pair::sample(std::sync::Arc::new(crate::api::Api::new().unwrap()), joined));
        save(&mut a, if joined { "62-paired" } else { "61-waiting" }, W, H);
    }
}

/// For trying the pages by hand: a real window with the same devices.
#[test]
#[ignore = "opens a window until it is closed"]
fn a_real_window() {
    let a = sample();
    win::run(a, "hahascale sample", App::reveal).unwrap();
}
