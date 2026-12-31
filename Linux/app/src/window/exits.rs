//! Exit nodes and direct connections with other accounts.
use super::{app, home::exit_path, link, live, ui::*, work, App, Page, Tint};
use gtk::prelude::*;
use hahascale::{say, text::L};
use serde_json::{json, Value};
use std::{cell::Cell, rc::Rc, time::Instant};

pub fn share_choice(mode: &str) -> &'static str {
    match mode {
        "always" => L("始终开启", "Always on"),
        "once" => L("仅本次连接", "This connection only"),
        _ => L("关闭", "Off"),
    }
}
#[derive(Clone)]
struct Offer {
    ip: String,
    name: String,
    found: Instant,
}
fn always_hint() -> gtk::Label {
    label(L("始终开启会记住所选出口或本机提供模式，重连或恢复登录后重新核验。等待期间可能使用本机网络。选「无」停止并忘记。",
            "Always on remembers your exit or sharing mode and checks it again when you reconnect. Local routing may resume while waiting. Select None to stop and forget."),
          13, Tint::Muted, false)
}
fn share_title() -> &'static str {
    L("将此设备用作出口节点", "Run as exit node")
}

impl App {
    pub fn exit_label(&self) -> (String, Tint) {
        let state = self.s.borrow();
        let s = &state.status;
        let name = &s.exit_name;
        let words = match s.exit.as_str() {
            "none" | "" => return (L("无", "None").into(), Tint::Ink),
            "on" => {
                let own = state.rows.iter().any(|d| d.ip == s.exit_ip);
                let first = if own { format!("{name}   ·   ") } else { L("共享出口  ", "Shared exit  ").into() };
                return (format!("{first}{} · {}", s.exit_ip, exit_path(&s.exit_path)), Tint::Violet);
            }
            "share" => return (L("本机正在提供出口", "Sharing this PC").into(), Tint::Violet),
            "changed" => L("出口授权或设备已变更 · 请重新选择", "Exit changed · Select again").into(),
            "revoked" => L("出口已停止 · 选择「无」恢复原网络", "Exit stopped · Select None to restore local routing").into(),
            "paused" => L("出口失联 · 等待重连", "Exit offline · Waiting").into(),
            _ if !s.exit_awaiting => L("正在确认…", "Confirming…").into(),
            "pending" if s.exit_ip != "share" => format!("{name}{}", L(" · 正在恢复…", " · Restoring…")),
            _ if s.exit_ip == "share" => L("等待恢复本机出口", "Waiting to resume sharing").into(),
            _ if s.blocked => format!("{name}{}", L(" · 等待恢复，出口流量已暂停", " · Waiting, exit traffic paused")),
            _ if s.on() && !s.adapter => format!("{name}{}", L(" · 请启用虚拟网卡", " · Enable virtual adapter")),
            _ => format!("{name}{}", L(" · 等待恢复，当前使用本机网络", " · Waiting, using local network")),
        };
        (words, Tint::Amber)
    }
    /// Choose "", "share" or an address, for this connection or for good.
    fn set_exit(&self, target: &str, family: u8, keep: bool) {
        self.request(json!({"do": "set", "exit": target, "family": family, "keep": keep}), "", App::home);
    }
    fn toggle_always(&self, on: bool) {
        self.request(json!({"do": "set", "keep": on}), "", App::choose_exit);
    }

    pub fn choose_exit(&self) {
        if self.get(|s| s.busy) {
            return;
        }
        let now = self.get(|s| s.status.clone());
        if !now.on() {
            if now.exit_keep {
                let words = L("取消始终开启并忘记已选择的出口？", "Turn off Always On and forget the selected exit?");
                self.approve(words, None, |app| app.set_exit("", 0, false));
            }
            return;
        }
        let (none, sharing) = (now.exit == "none", now.exit_ip == "share");
        let pending = !now.exit_awaiting && matches!(now.exit.as_str(), "wait" | "pending");
        let title = label(L("正在检查本账号和已授权的共享出口…", "Checking your devices and shared exits…"), 15, Tint::Ink, true);
        let list = stack(vec![]);
        let body = stack(vec![]);
        if !none {
            let keep = now.exit_keep;
            let state = if keep { L("开启", "On") } else { L("关闭", "Off") };
            let line = row(
                label(L("出口始终开启", "Always On"), 15, Tint::Ink, true).any(),
                vec![word(state, 14, if keep { Tint::Green } else { Tint::Muted }, true).any()],
            );
            let always = button(&line, "always", move || app().toggle_always(!keep)).enabled(!pending && !now.exit_ip.is_empty());
            body.add(&always.named(&format!("{} {state}", L("出口始终开启", "Always On"))).gap(10, 4));
            body.add(&always_hint().gap(0, 10));
        }
        body.add(&choice(L("无 · 使用原网络", "None · Use original network"), none, || app().set_exit("", 0, false)).gap(10, 0));
        let words = if sharing { L("停止提供出口", "Stop sharing") } else { share_title() };
        body.add(&choice(words, sharing, move || {
            if sharing { app().set_exit("", 0, false) } else { app().choose("share", None) }
        }).gap(9, 10));
        body.add(&self.direct_option("exit").gap(0, 12));
        body.add(&title);
        body.add(&list);
        body.add(&label(
            L("使用其他设备的出口需要先启用虚拟网卡。本机作为出口无需网卡。先走 VPS 中继，直连验证通过后自动切换。",
              "Enable the adapter to use a remote exit. Providing one needs no adapter. Traffic starts on the VPS relay and switches to a verified direct path automatically."),
            13, Tint::Muted, false).gap(10, 13));
        body.add(&soft_button(L("重新查找", "Check again"), || app().choose_exit()));
        self.open_sheet("exit", L("出口节点", "Exit node"), body, vec![], App::home, None);
        let visit = self.get(|s| s.visit);
        work(|| link::ask(json!({"do": "exits"})), move |app, reply| {
            if app.get(|s| s.visit) != visit {
                return;
            }
            let rows = reply.as_ref().ok().and_then(|r| r["exits"].as_array().cloned()).unwrap_or_default();
            title.set_text(if rows.is_empty() { L("没有发现可用的出口节点", "No exit nodes found") } else { L("可用的出口节点", "Available exit nodes") });
            for d in &rows {
                list.add(&app.offer_row(d, d["ip"] == now.exit_ip.as_str() && now.exit == "on"));
            }
            list.show_all();
            if let Err(e) = &reply {
                app.fail(e);
            }
        });
    }
    fn offer_row(&self, d: &Value, used: bool) -> gtk::Widget {
        let read = |k: &str| d[k].as_str().unwrap_or_default().to_string();
        let (ip, owner) = (read("ip"), read("owner"));
        let name = if owner.is_empty() { read("name") } else { format!("{} · {owner}", read("name")) };
        let words = stack(vec![
            label(&name, 15, if used { Tint::Plain } else { Tint::Ink }, true).any(),
            label(&format!("{ip} · {}", exit_path(&read("exit_path"))), 13, if used { Tint::Plain } else { Tint::Muted }, false).gap(3, 0).any(),
        ]);
        let offer = Offer { ip: ip.clone(), name: read("name"), found: Instant::now() };
        let pick = button(&words, if used { "main" } else { "soft" }, move || app().choose(&offer.ip, Some(&offer))).named(&name);
        if owner.is_empty() {
            return pick.gap(3, 4).any();
        }
        let i = ip.clone();
        with_menu(&pick, move || app().device_menu(&i));
        let can = self.get(|s| s.status.peer(&ip).ping);
        let ping = icon_button("ping", L("Ping 共享出口", "Ping shared exit"), Tint::Muted, move || {
            if let Some(d) = app().lookup(&ip) {
                app().show_ping(&d.name, &d.ip);
            }
        }).enabled(can);
        row(pick.any(), vec![ping.any()]).gap(3, 4).any()
    }
    /// Explain an exit and ask for how long.
    fn choose(&self, target: &str, offer: Option<&Offer>) {
        let now = self.get(|s| s.status.clone());
        if !now.exit_awaiting && matches!(now.exit.as_str(), "wait" | "pending") {
            return;
        }
        let warning = if offer.is_none() {
            if now.blocked {
                return self.message(L("请先选择「无」，停止使用其他出口。", "Select None before sharing."));
            }
            L("允许同账号设备和获得此出口授权的其他账号使用这台电脑的公网地址？会消耗本机流量，并对外显示本机的公网 IP。",
              "Let your devices and other accounts authorized for this exit use this PC's public IP? This uses your data and exposes your public IP to sites.")
        } else {
            if !now.adapter {
                self.system_vpn("exit");
                return self.message(L("使用其他设备的出口前，请先启用虚拟网卡。", "Enable the adapter before using another device as your exit."));
            }
            L("使用所选设备转发公网流量并设置虚拟网卡 DNS？局域网和更具体的路由仍可能直连，其他网卡可能参与 DNS 解析。仅选择可信设备。",
              "Route public traffic through this exit and set DNS on the adapter? LAN and more specific routes may stay local. Other adapters may resolve DNS. Choose a trusted device.")
        };
        let family = Rc::new(Cell::new(now.exit_family));
        let body = stack(vec![label(warning, 15, Tint::Muted, false).gap(8, 16).any()]);
        if offer.is_some() {
            body.add(&families(&family, !now.blocked));
        }
        let found = offer.map(|o| o.found);
        let apply = {
            let target = target.to_string();
            move |keep: bool| {
                let app = app();
                if found.is_some_and(|at| at.elapsed().as_secs() > 27) {
                    app.choose_exit();
                    return app.message(L("列表已过期，已重新查找，请再次选择。", "List expired. Choose a device again."));
                }
                app.set_exit(&target, family.get(), keep);
            }
        };
        let once = apply.clone();
        body.add(&always_hint().gap(10, 10));
        body.add(&main_button(L("始终开启", "Always on"), move || apply(true)));
        body.add(&soft_button(L("仅本次连接", "This connection only"), move || once(false)).gap(9, 0));
        let title = offer.map_or(share_title().into(), |o| format!("{}  ·  {}", o.name, o.ip));
        self.open_sheet("exit-confirm", &title, body, vec![], App::home, None);
    }

    // -- direct connections --------------------------------------------------
    pub fn direct_option(&self, parent: &'static str) -> gtk::Button {
        let title = format!("{} · {}", L("跨账号直连", "Direct connections for shares"), share_choice(&self.get(|s| s.status.share.clone())));
        soft_button(&title, move || app().direct_sheet(parent)).enabled(self.get(|s| s.status.on() || s.status.share == "always"))
    }
    pub fn direct_sheet(&self, parent: &'static str) {
        let (mode, user, on) = self.get(|s| (s.status.share.clone(), s.status.user.clone(), s.status.on()));
        let body = stack(vec![
            label(&format!("{user} · {}", hahascale::api::SITE), 14, Tint::Violet, true).gap(8, 10).any(),
            label(L("「仅本次连接」在断线时结束。「始终开启」只保存在本机，重连或重新登录此账号时生效。选择「关闭」可取消。",
                    "This connection only ends on disconnect. Always on is saved on this device for this account and server, including after reconnecting or signing in again. Choose Off to revoke it."),
                  13, Tint::Muted, false).any(),
            label(L("开启后，与本机有有效分享关系且双方都同意直连的设备可能看到你的公网 IP。同一网络中的设备还可能看到你的局域网地址。请只对可信账号开启。服务和出口权限仍由控制端决定。",
                    "Devices with an active share to or from this device may see your public IP if both sides agree. Devices on the same network may also see your LAN address. Enable this only for trusted accounts. The controller still enforces service and exit permissions."),
                  13, Tint::Muted, false).gap(10, 0).any(),
        ]);
        for value in ["off", "once", "always"] {
            let user = user.clone();
            body.add(&choice(share_choice(value), mode == value, move || app().choose_direct(value, parent, &user)).least(-1, 46).enabled(on || value == "off").gap(10, 0));
        }
        if !on {
            body.add(&label(L("连接 VPN 后才能开启跨账号直连。", "Connect to the VPN to allow direct connections."), 13, Tint::Muted, false).gap(10, 0));
        } else if mode != "off" {
            body.add(&label(L("已允许尝试直连。对方未同意、网络不通或控制端不允许时使用中继。",
                              "Direct connections are allowed. The relay is used if the other device has not agreed, the network is unreachable or the controller restricts access."),
                            13, Tint::Muted, false).gap(10, 0));
        }
        self.open_sheet("direct", L("跨账号直连", "Direct connections for shares"), body, vec![], move |app| match parent {
            "exit" => app.choose_exit(),
            "network" => app.network_settings(),
            _ => app.close_sheet(),
        }, None);
    }
    fn choose_direct(&self, value: &'static str, parent: &'static str, user: &str) {
        let apply = move |app: &App| {
            app.request(json!({"do": "set", "share": value}), L("正在确认…", "Confirming…"), move |app| {
                app.direct_sheet(parent);
                app.refresh_live();
            });
        };
        if value == "off" {
            return apply(self);
        }
        let scope = if value == "always" {
            say!("在此电脑上为账号 {} 始终开启跨账号 P2P 直连？重连或重启后也会尝试直连，直到你关闭此设置。",
                 "Always allow cross-account P2P for {} on this PC? This applies after reconnecting or restarting until you turn it off.", user)
        } else {
            L("仅本次连接允许跨账号 P2P 直连？断开后自动关闭。", "Allow cross-account P2P for this connection only? Disconnecting turns it off.").into()
        };
        let rest = L("仅限已获授权且双方都同意的现有和新增共享。对方可能看到你的公网和局域网地址。请仅对可信用户开启。服务和出口权限不变。",
                     "Only authorized current and future shares where both sides agree are eligible. Peers may see your public and LAN addresses. Enable only for trusted users. Service and exit permissions stay unchanged.");
        self.approve(&format!("{scope}\n\n{rest}"), None, apply);
    }
    fn network_route(&self) -> String {
        match self.get(|s| s.status.peers.values().filter(|p| p.direct).count()) {
            0 => L("已连接 · 暂无已验证的直连设备", "Connected · No confirmed direct peers").into(),
            n => say!("已连接 · 直连 {} 台", "Connected · Direct peers: {}", n),
        }
    }
    /// The connection at a glance. The main page adds the switches of the settings.
    pub fn network_settings(&self) {
        let now = self.get(|s| s.status.clone());
        let (on, home) = (now.on(), self.get(|s| s.page == Page::Home));
        let state = label("", 17, if on { Tint::Green } else { Tint::Muted }, true);
        let body = stack(vec![state.clone().gap(0, 12).any(), data_row(L("控制端", "Server"), hahascale::api::SITE)]);
        let updates = vec![live(move |app| state.set_text(&if on { app.network_route() } else { L("已断开", "Disconnected").into() }))];
        if on {
            let route = if now.blocked { self.exit_label().0 } else { "10.203.0.0/16".into() };
            body.add(&data_row(L("内网 IP", "Private IP"), &now.ip));
            body.add(&data_row(L("仅路由", "Only route"), &route));
        }
        if home {
            body.add(&self.reconnect_options());
        }
        if on {
            let ip = now.ip.clone();
            body.add(&soft_button(L("复制 IP", "Copy IP"), move || app().copy(&ip)).gap(6, 10));
            body.add(&label(L("长按或右键点击设备可测试延迟。", "Hold or right-click a device to test latency."), 13, Tint::Muted, false));
        }
        body.add(&label(if now.blocked {
            L("出口设备可能看到未加密内容，只选择可信设备。中继服务器不能读取。断开后会恢复原来的网络。",
              "The exit device can see unencrypted traffic. Choose a trusted device. The relay cannot read it. Disconnecting restores the original network.")
        } else {
            L("可访问同账号设备及明确分享的服务。没有选择出口时，其他应用的公网流量不经过 VPS。",
              "Reach devices on your account and services shared with you. Without an exit node, other apps' internet traffic stays off the VPS.")
        }, 13, Tint::Muted, false).gap(16, 0));
        body.add(&label(L("同账号设备会交换网络地址，服务和出口流量优先尝试直连。跨账号默认中继，双方均同意后才尝试直连。设备之间的流量端到端加密，VPS 不能读取。",
                          "Devices on your account exchange network addresses for direct paths, including exit traffic. Shared devices use the relay unless both sides opt in. Traffic between devices is end-to-end encrypted. The VPS cannot read it."),
                        13, Tint::Muted, false).gap(8, 0));
        body.add(&self.direct_option("network").gap(12, 0));
        let title = if on { L("断开连接", "Disconnect") } else { L("重新连接", "Reconnect") };
        body.add(&main_button(title, || app().toggle_connection()).gap(14, 0));
        self.open_sheet("network", L("私人网络", "Private network"), body, updates, App::close_sheet, None);
    }
}
/// Radio buttons for the protocols of an exit.
fn families(family: &Rc<Cell<u8>>, on: bool) -> gtk::Box {
    let body = stack(vec![label(L("出口网络", "Exit network"), 15, Tint::Ink, true).gap(16, 6).any()]);
    let marks: Rc<Vec<(u8, Rc<Cell<bool>>, gtk::DrawingArea)>> = Rc::new([0u8, 4, 6].map(|n| {
        let on = Rc::new(Cell::new(family.get() == n));
        (n, on.clone(), radio(on))
    }).into());
    let titles = [L("自动（IPv4 和 IPv6）", "Automatic (IPv4 and IPv6)"), L("仅 IPv4", "IPv4 only"), L("仅 IPv6", "IPv6 only")];
    for (i, title) in titles.into_iter().enumerate() {
        let line = beside(marks[i].2.clone().any(), label(title, 14, Tint::Ink, false).any());
        let (marks, family) = (marks.clone(), family.clone());
        body.add(&button(&line, "plain", move || {
            family.set(marks[i].0);
            for (n, on, mark) in marks.iter() {
                on.set(*n == family.get());
                mark.queue_draw();
            }
        }).named(title).gap(4, 4).enabled(on));
    }
    body.add(&label(if on {
        L("单选一种协议会阻止另一种的公网流量。IPv6 需要支持它的出口。", "Single-family mode blocks the other family on the exit. IPv6 needs a capable exit.")
    } else {
        L("先选择「无」再更改协议。", "Select None before changing the protocol.")
    }, 13, Tint::Muted, false));
    body
}
