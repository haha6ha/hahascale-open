//! Shares with other accounts and invitations.
use crate::{
    api::Api,
    app::*,
    gfx::Tone,
    json::Json,
    lang::l,
    ping::even,
    prefs::{event_time, group, previous_next, recolor},
    ui::*,
};
use std::rc::Rc;

fn services(access: &str) -> &str {
    match access {
        "all" => l("不限服务", "All services"),
        "none" => l("仅出口节点", "Exit node only"),
        other => other,
    }
}

impl App {
    pub fn open_shares(&mut self) {
        if self.api().is_none() {
            return self.open_web("shares");
        }
        self.share_list(false);
    }
    pub fn share_list(&mut self, incoming: bool) {
        self.incoming = incoming;
        self.draw_shares(None, 0);
        self.read(move |api| api.shares(incoming), |a, rows| a.draw_shares(Some(Rc::new(rows)), 0), |_| ());
    }
    pub fn draw_shares(&mut self, rows: Option<Rc<Vec<Json>>>, start: usize) {
        self.view.offsets.remove("shares");
        let incoming = self.incoming;
        let refresh = act(move |a| a.share_list(incoming));
        self.preference("shares", l("分享", "Sharing"), Some(refresh), move |a| share_page(a, rows.as_ref(), start));
    }
    fn edit_ports(&mut self, share: &Json) {
        let share = share.clone();
        self.put("ports", share.str("access"));
        self.preference("account-share", l("修改端口", "Edit ports"), None, move |_| {
            let row = share.clone();
            col(vec![
                text(format!("{} → {}", share.str("deviceName"), share.str("recipient")), 13., Tone::Muted),
                field("ports", l("允许的服务", "Allowed services"), "", 300, false).margin(0., 12., 0., 8.),
                text(l("例如 tcp:443 或 all（不限服务）。", "Use tcp:443 or all for all services."), 13., Tone::Muted),
                primary(l("保存", "Save"), move |a| a.save_ports(&row)).enter().top(20.),
            ])
        });
    }
    fn save_ports(&mut self, share: &Json) {
        let mut access = self.typed_text("ports").trim().to_owned();
        if access == "none" && !share.yes("exitNode") {
            return self.say(l("仅出口节点可关闭全部服务。", "Only an exit node can disable all services."));
        }
        if access != "all" && access != "none" {
            match crate::api::ports(&access) {
                Ok(v) => access = v,
                Err(e) => return self.say(e.to_string()),
            }
        }
        let id = share.str("id").to_owned();
        let send = move |a: &mut App| {
            let (id, access) = (id.clone(), access.clone());
            a.save(move |api| api.edit_share(&id, &access), |a| a.share_list(false));
        };
        if self.typed_text("ports").trim() == "all" && share.str("access") != "all" {
            self.approve(l("允许访问此设备的所有服务？", "Allow access to all services on this device?"), send);
        } else {
            send(self);
        }
    }
    fn redeem(&mut self) {
        self.put("invite", "");
        self.preference("account-share", l("接收邀请", "Redeem invite"), None, |_| {
            let title = l("分享链接", "Share link");
            col(vec![
                text(title, 15., Tone::Ink).bold(),
                field("invite", title, "", 512, false).margin(0., 8., 0., 16.),
                primary(l("查看邀请", "Review invite"), App::review_invite).enter(),
            ])
        });
    }
    fn review_invite(&mut self) {
        let url = self.typed_text("invite").trim().to_owned();
        let link = url.clone();
        self.read(
            move |api| api.preview_invite(&url),
            move |a, v| {
                a.put("invite", "");
                a.preference("account-share", l("确认接收", "Review invite"), None, move |a| {
                    let mut body = vec![
                        data_row(l("设备", "Device"), v.str("deviceName")),
                        data_row(l("来自", "From"), v.str("owner")),
                        data_row(l("接收账号", "Recipient"), &*a.account),
                        data_row(l("允许的服务", "Allowed services"), services(v.str("access"))),
                    ];
                    if v.yes("exitNode") {
                        body.push(text(
                            l("可使用出口节点，接受邀请不会自动切换出口。", "Exit node allowed. Accepting will not change your current exit."),
                            13.,
                            Tone::Violet,
                        ));
                    }
                    body.push(data_row(l("领取截止", "Claim by"), event_time(v.str("expiresAt"))));
                    let link = link.clone();
                    body.push(
                        primary(l("接受分享", "Accept share"), move |a| {
                            let link = link.clone();
                            a.save(move |api: &Api| api.accept_invite(&link), |a| a.share_list(true));
                        })
                        .top(14.),
                    );
                    col(body)
                });
            },
            |_| (),
        );
    }
}
fn share_page(a: &App, rows: Option<&Rc<Vec<Json>>>, start: usize) -> Node {
    let incoming = a.incoming;
    let tab = |title: &'static str, side: bool| {
        let on = side == incoming;
        let mut n = button(title, move |a| {
            if !on {
                a.share_list(side);
            }
        })
        .min_h(44.)
        .radius(22.);
        if !on {
            n = n.back(Tone::Surface).line(Tone::Stroke);
            recolor(&mut n, Tone::Ink);
        }
        n
    };
    let mut body = vec![
        button(l("设备互传 · 文字与文件", "Transfer text and files"), App::transfer).bottom(12.),
        even(vec![tab(l("我发出的", "Sent"), false), tab(l("我收到的", "Received"), true)], 8.),
        primary(l("接收邀请", "Redeem invite"), App::redeem).margin(0., 12., 0., 10.),
        text(
            if incoming {
                l("接受邀请后，可在设备列表中查看分享给我的设备。", "See accepted shares on the Devices screen.")
            } else {
                l(
                    "同账号设备可直接互传。跨账号分享 VPN 服务或出口节点，请在网页控制台创建邀请。",
                    "Transfer directly between your devices. Use the web console to share VPN services or an exit node with another account.",
                )
            },
            13.,
            Tone::Muted,
        )
        .bottom(14.),
    ];
    match rows {
        None => body.push(text(l("正在同步…", "Syncing…"), 14., Tone::Muted)),
        Some(v) if v.is_empty() => body.push(group(vec![text(
            if incoming { l("暂时还没有收到分享", "No shares received yet") } else { l("暂时还没有发出分享", "No shares sent yet") },
            15.,
            Tone::Muted,
        )])),
        Some(v) => {
            if v.len() > 20 {
                let all = v.clone();
                body.push(even(previous_next(start, v.len(), move |a, n| a.draw_shares(Some(all.clone()), n)), 8.).bottom(10.));
            }
            body.extend(v.iter().skip(start).take(20).map(|s| share_card(s, incoming)));
        }
    }
    if !incoming {
        body.push(button(l("网页控制台", "Web console"), |a| a.open_web("shares")));
    }
    col(body)
}
fn share_card(s: &Json, incoming: bool) -> Node {
    let state = s.str("state");
    let (active, pending) = (state == "accepted", state == "pending");
    let (status, tone) = match state {
        "accepted" if s.yes("suspended") => (l("已暂停", "Suspended"), Tone::Amber),
        "accepted" => (l("已接受", "Accepted"), Tone::Green),
        "pending" => (l("待领取", "Unclaimed"), Tone::Violet),
        "expired" => (l("已过期", "Expired"), Tone::Muted),
        _ => (l("已撤销", "Revoked"), Tone::Muted),
    };
    let name = s.str("deviceName");
    let other = Some(s.str(if incoming { "owner" } else { "recipient" })).filter(|v| !v.is_empty());
    let mut card = vec![
        row(vec![text(name, 17., Tone::Ink).bold().grow(), text(status, 13., tone).bold().left(8.)]).bottom(6.),
        data_row(
            if incoming { l("来自", "From") } else { l("分享给", "Shared with") },
            other.unwrap_or(l("链接领取人", "Link recipient")),
        ),
        data_row(l("允许的服务", "Allowed services"), services(s.str("access"))),
    ];
    if s.yes("exitNode") {
        card.push(data_row(l("出口节点", "Exit node"), l("已授权", "Allowed")));
    }
    if pending {
        card.push(data_row(l("领取截止", "Claim by"), event_time(s.str("expiresAt"))));
    } else if active && !s.str("accessUntil").is_empty() {
        card.push(data_row(l("到期时间", "Expires"), event_time(s.str("accessUntil"))));
    }
    if active || pending {
        let verb = if incoming { l("退出分享", "Leave share") } else { l("撤销分享", "Revoke share") };
        let (ask, id) = (format!("{verb} · {name}?"), s.str("id").to_owned());
        let mut end = button(verb, move |a| {
            let (id, visit) = (id.clone(), a.visit);
            a.approve(&*ask, move |a| {
                let id = id.clone();
                if a.visit == visit && !a.closing {
                    a.save(move |api| api.end_share(&id, incoming), move |a| a.share_list(incoming));
                }
            });
        });
        recolor(&mut end, Tone::Danger);
        let mut buttons = vec![end];
        if !incoming {
            let share = s.clone();
            buttons.insert(0, button(l("修改端口", "Edit ports"), move |a| a.edit_ports(&share)));
        }
        card.push(even(buttons, 8.).top(6.));
    }
    group(card)
}
