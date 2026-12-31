//! Shares with other accounts.
use super::{app, settings::event_time, ui::*, App, Page, Tint};
use gtk::prelude::*;
use hahascale::{
    account::{ports, Invite, Share},
    api::Fail,
    text::L,
};

fn service(access: &str) -> &str {
    match access {
        "all" => L("不限服务", "All services"),
        "none" => L("仅出口节点", "Exit node only"),
        other => other,
    }
}

impl App {
    pub fn open_shares(&self) {
        self.share_list(false);
    }
    pub fn redraw_shares(&self) {
        self.share_list(self.get(|s| s.incoming));
    }
    fn share_list(&self, incoming: bool) {
        self.draw_shares(incoming, None, 0);
        self.read(move |api| api.shares(incoming), move |app, rows| app.draw_shares(incoming, Some(rows), 0));
    }
    fn draw_shares(&self, incoming: bool, rows: Option<Vec<Share>>, first: usize) {
        self.set(|s| s.incoming = incoming);
        let tab = |title: &str, side: bool| {
            let class = if side == incoming { "soft pill" } else { "quiet framed pill c-ink" };
            small_button(title, class, move || {
                if side != incoming {
                    app().share_list(side);
                }
            }).least(-1, 44).any()
        };
        let body = stack(vec![
            soft_button(L("设备互传 · 文字与文件", "Transfer text and files"), || app().transfer()).gap(0, 12).any(),
            even(8, vec![tab(L("我发出的", "Sent"), false), tab(L("我收到的", "Received"), true)]).any(),
            main_button(L("接收邀请", "Redeem invite"), || app().redeem_invite()).gap(12, 10).any(),
            label(if incoming {
                L("接受邀请后，可在设备列表中查看分享给我的设备。", "See accepted shares on the Devices screen.")
            } else {
                L("同账号设备可直接互传。跨账号分享 VPN 服务或出口节点，请在网页控制台创建邀请。",
                  "Transfer directly between your devices. Use the web console to share VPN services or an exit node with another account.")
            }, 13, Tint::Muted, false).gap(0, 14).any(),
        ]);
        match &rows {
            None => body.add(&label(L("正在同步…", "Syncing…"), 14, Tint::Muted, false)),
            Some(rows) if rows.is_empty() => {
                let words = if incoming { L("暂时还没有收到分享", "No shares received yet") } else { L("暂时还没有发出分享", "No shares sent yet") };
                body.add(&group(vec![label(words, 15, Tint::Muted, false).any()]));
            }
            Some(rows) => {
                if rows.len() > 20 {
                    let (total, turn) = (rows.len(), |n: usize| {
                        let all = rows.clone();
                        move || app().draw_shares(incoming, Some(all.clone()), n)
                    });
                    let before = soft_button(L("上一页", "Previous"), turn(first.saturating_sub(20))).enabled(first > 0);
                    let after = soft_button(L("下一页", "Next"), turn(first + 20)).enabled(first + 20 < total);
                    body.add(&even(8, vec![before.any(), after.any()]).gap(0, 10));
                }
                for share in rows.iter().skip(first).take(20) {
                    body.add(&self.share_card(share, incoming));
                }
            }
        }
        if !incoming {
            body.add(&soft_button(L("网页控制台", "Web console"), || app().open_web("/user/#/shares")));
        }
        let refresh = icon_button("refresh", L("刷新", "Refresh"), Tint::Muted, move || app().share_list(incoming));
        self.plain_page(Page::Shares, L("分享", "Sharing"), vec![refresh.any(), self.avatar()], body);
    }
    fn share_card(&self, share: &Share, incoming: bool) -> gtk::Widget {
        let (active, pending) = (share.state == "accepted", share.state == "pending");
        let (state, color) = match share.state.as_str() {
            "accepted" if share.suspended => (L("已暂停", "Suspended"), Tint::Amber),
            "accepted" => (L("已接受", "Accepted"), Tint::Green),
            "pending" => (L("待领取", "Unclaimed"), Tint::Violet),
            "expired" => (L("已过期", "Expired"), Tint::Muted),
            _ => (L("已撤销", "Revoked"), Tint::Muted),
        };
        let other = if incoming { &share.owner } else { &share.recipient };
        let mut items = vec![
            row(label(&share.device, 17, Tint::Ink, true).any(), vec![word(state, 13, color, true).any()]).gap(0, 6).any(),
            data_row(if incoming { L("来自", "From") } else { L("分享给", "Shared with") },
                     if other.is_empty() { L("链接领取人", "Link recipient") } else { other }),
            data_row(L("允许的服务", "Allowed services"), service(&share.access)),
        ];
        if share.exit {
            items.push(data_row(L("出口节点", "Exit node"), L("已授权", "Allowed")));
        }
        if pending {
            items.push(data_row(L("领取截止", "Claim by"), &event_time(&share.expires)));
        } else if active && !share.access_until.is_empty() {
            items.push(data_row(L("到期时间", "Expires"), &event_time(&share.access_until)));
        }
        if active || pending {
            let verb = if incoming { L("退出分享", "Leave share") } else { L("撤销分享", "Revoke share") };
            let (id, words) = (share.id.clone(), format!("{verb} · {}?", share.device));
            let stop = soft_button(verb, move || {
                let id = id.clone();
                app().approve(&words, None, move |app| {
                    let id = id.clone();
                    app.save(move |api| api.end_share(&id, incoming), move |app| app.share_list(incoming));
                });
            }).class("c-danger");
            let mut buttons = vec![];
            if !incoming {
                let copy = share.clone();
                buttons.push(soft_button(L("修改端口", "Edit ports"), move || app().edit_ports(&copy)).any());
            }
            buttons.push(stop.any());
            items.push(even(8, buttons).gap(6, 0).any());
        }
        group(items)
    }
    fn edit_ports(&self, share: &Share) {
        let entry = entry(&share.access, 300, "", false);
        let (e, s) = (entry.clone(), share.clone());
        let save = move || {
            let mut access = e.text().trim().to_lowercase();
            if access == "none" && !s.exit {
                return app().message(L("仅出口节点可关闭全部服务。", "Only an exit node can disable all services."));
            }
            if access != "all" && access != "none" {
                match ports(&access) {
                    Ok(found) => access = found,
                    Err(e) => return app().fail(&e),
                }
            }
            let (id, more) = (s.id.clone(), access == "all" && s.access != "all");
            let apply = move |app: &App| {
                let (id, access) = (id.clone(), access.clone());
                app.save(move |api| api.edit_share(&id, &access), |app| app.share_list(false));
            };
            if more {
                app().approve(L("允许访问此设备的所有服务？", "Allow access to all services on this device?"), None, apply);
            } else {
                apply(&app());
            }
        };
        let body = stack(vec![
            label(&format!("{} → {}", share.device, share.recipient), 13, Tint::Muted, false).any(),
            framed(&entry, vec![], "field").gap(12, 8).any(),
            label(L("例如 tcp:443 或 all（不限服务）。", "Use tcp:443 or all for all services."), 13, Tint::Muted, false).any(),
            main_button(L("保存", "Save"), save).gap(20, 0).any(),
        ]);
        self.open_sheet("ports", L("修改端口", "Edit ports"), body, vec![], App::share_back, None);
    }
    /// Every form of this page goes back to a fresh list.
    fn share_back(&self) {
        self.redraw_shares();
    }
    fn redeem_invite(&self) {
        let link = entry("", 512, "", false);
        let l = link.clone();
        let body = stack(vec![
            label(L("分享链接", "Share link"), 15, Tint::Ink, true).any(),
            framed(&link.clone().named(L("分享链接", "Share link")), vec![], "field").gap(8, 16).any(),
            main_button(L("查看邀请", "Review invite"), move || {
                let url = l.text().trim().to_string();
                app().read(move |api| Ok::<_, Fail>((api.preview(&url)?, url)), |app, (invite, url)| app.review_invite(&invite, url));
            }).any(),
        ]);
        self.open_sheet("invite", L("接收邀请", "Redeem invite"), body, vec![], App::share_back, None);
    }
    fn review_invite(&self, invite: &Invite, url: String) {
        let user = self.get(|s| s.status.user.clone());
        let body = stack(vec![
            data_row(L("设备", "Device"), &invite.device),
            data_row(L("来自", "From"), &invite.owner),
            data_row(L("接收账号", "Recipient"), &user),
            data_row(L("允许的服务", "Allowed services"), service(&invite.access)),
        ]);
        if invite.exit {
            body.add(&label(L("可使用出口节点，接受邀请不会自动切换出口。", "Exit node allowed. Accepting will not change your current exit."), 13, Tint::Violet, false));
        }
        body.add(&data_row(L("领取截止", "Claim by"), &event_time(&invite.expires)));
        body.add(&main_button(L("接受分享", "Accept share"), move || {
            let url = url.clone();
            app().save(move |api| api.accept_invite(&url), |app| app.share_list(true));
        }).gap(14, 0));
        self.open_sheet("review", L("确认接收", "Review invite"), body, vec![], App::share_back, None);
    }
}
