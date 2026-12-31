//! The account pages of the window: password sign-in, settings, sessions and shares.
use crate::{
    api::{flag, invalid, moment, problem, text, Control, Fail, SITE},
    say,
    text::{is_id, L},
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const DURATIONS: [i64; 9] = [1, 3, 7, 14, 30, 90, 180, 365, 730];

pub fn duration_label(days: i64) -> String {
    let months = match days {
        730 => 24,
        365 => 12,
        _ => days / 30,
    };
    let s = |n| if n == 1 { "" } else { "s" };
    if months == 0 {
        say!("{} 天{}", "{} day{}", days, if crate::text::chinese() { "" } else { s(days) })
    } else {
        say!("{} 个月{}", "{} month{}", months, if crate::text::chinese() { "" } else { s(months) })
    }
}

/// The scope of a share, such as tcp:443,8443;udp:19132, in its standard form.
pub fn ports(raw: &str) -> Result<String, Fail> {
    let access: String = raw.trim().to_lowercase().chars().filter(|c| *c != ' ').collect();
    if access.is_empty() || access.len() > 300 {
        return problem(L("请指定协议和具体端口。", "Set a protocol and specific ports."));
    }
    let mut found: BTreeMap<&str, String> = BTreeMap::new();
    for group in access.split(';') {
        let plain = |v: &str| !v.starts_with('0') && (1..=5).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_digit());
        let parts = group.split_once(':').filter(|(kind, list)| {
            matches!(*kind, "tcp" | "udp") && !found.contains_key(kind) && list.split(',').all(plain)
        });
        let Some((kind, list)) = parts else {
            return problem(L(
                "请用 tcp:443,8443;udp:19132 格式，同一协议的端口用逗号分隔。",
                "Use tcp:443,8443;udp:19132. Separate ports for each protocol with commas.",
            ));
        };
        let values: BTreeSet<u32> = list.split(',').filter_map(|v| v.parse().ok()).collect();
        if values.len() > 24 || values.last().is_some_and(|v| *v > 65535) {
            return problem(L(
                "每种协议最多 24 个端口，范围是 1 到 65535。",
                "Use up to 24 ports per protocol in the range 1–65535.",
            ));
        }
        let list: Vec<_> = values.iter().map(u32::to_string).collect();
        found.insert(kind, format!("{kind}:{}", list.join(",")));
    }
    Ok(found.into_values().collect::<Vec<_>>().join(";"))
}

#[derive(Clone, Default)]
pub struct Share {
    pub id: String,
    pub device: String,
    pub recipient: String,
    pub owner: String,
    pub access: String,
    pub state: String,
    pub access_until: String,
    pub expires: String,
    pub suspended: bool,
    pub exit: bool,
}
#[derive(Clone)]
pub struct Invite {
    pub owner: String,
    pub device: String,
    pub access: String,
    pub expires: String,
    pub exit: bool,
}
#[derive(Clone)]
pub struct Preferences {
    pub name: String,
    pub invites: bool,
    /// 0 if the server is too old for this setting.
    pub days: i64,
}

fn token(url: &str) -> Result<&str, Fail> {
    let rest = url.trim().strip_prefix(SITE).and_then(|v| v.strip_prefix('/'));
    let rest = rest.map(|v| v.strip_prefix("user/").or(v.strip_prefix("user")).unwrap_or(v));
    match rest.and_then(|v| v.strip_prefix("#/invite/")) {
        Some(token) if crate::api::is_token(token) => Ok(token),
        _ => problem(L(
            "分享链接来源或格式异常，已拒绝显示。请刷新分享列表确认。",
            "Share link blocked due to an unexpected origin or format. Refresh your shares to verify.",
        )),
    }
}
fn item(id: &str) -> Result<&str, Fail> {
    if is_id(id) {
        return Ok(id);
    }
    problem(L("记录编号无效，请刷新。", "Invalid record ID. Refresh."))
}

impl Control {
    fn change(&self, path: &str, body: Value) -> Result<(), Fail> {
        self.call(path, Some(&body), true).map(drop)
    }
    fn change_device(&self, id: &str, operation: &str, body: Value) -> Result<(), Fail> {
        self.change(&format!("devices/{}/{operation}", crate::api::device_id(id)?), body)
    }
    pub fn favorite(&self, id: &str, on: bool) -> Result<(), Fail> {
        self.change_device(id, "edit", json!({ "favorite": on }))
    }
    pub fn block(&self, id: &str, on: bool) -> Result<(), Fail> {
        self.change_device(id, "block", json!({ "blocked": on }))
    }

    pub fn shares(&self, incoming: bool) -> Result<Vec<Share>, Fail> {
        let reply = self.call(if incoming { "received" } else { "shares" }, None, false)?;
        let rows = reply["shares"].as_array().ok_or_else(invalid)?;
        let rows = rows.iter().map(|row| {
            let share = Share {
                id: text(row, "id"),
                device: text(row, "deviceName"),
                recipient: text(row, "recipient"),
                owner: text(row, "owner"),
                access: text(row, "access"),
                state: text(row, "state"),
                access_until: text(row, "accessUntil"),
                expires: text(row, "expiresAt"),
                suspended: flag(row, "suspended"),
                exit: flag(row, "exitNode"),
            };
            let good = !share.id.trim().is_empty()
                && (!incoming || share.state == "accepted" && !share.owner.is_empty());
            good.then_some(share).ok_or_else(invalid)
        });
        rows.collect()
    }
    /// The owner takes the share back, or the recipient leaves it.
    pub fn end_share(&self, id: &str, incoming: bool) -> Result<(), Fail> {
        self.change(&format!("shares/{}/{}", item(id)?, if incoming { "leave" } else { "revoke" }), json!({}))
    }
    pub fn edit_share(&self, id: &str, access: &str) -> Result<(), Fail> {
        let access = if matches!(access, "all" | "none") { access.into() } else { ports(access)? };
        self.change(&format!("shares/{}/edit", item(id)?), json!({ "access": access }))
    }
    pub fn preview(&self, url: &str) -> Result<Invite, Fail> {
        let reply = self.call("invitations/preview", Some(&json!({ "token": token(url)? })), false)?;
        let invite = Invite {
            owner: text(&reply, "owner"),
            device: text(&reply, "deviceName"),
            access: text(&reply, "access"),
            expires: text(&reply, "expiresAt"),
            exit: flag(&reply, "exitNode"),
        };
        let recipient = text(&reply, "recipient");
        let mine = recipient.is_empty() || recipient == self.username();
        (mine && !invite.owner.is_empty() && !invite.device.is_empty() && !invite.access.is_empty())
            .then_some(invite)
            .ok_or_else(invalid)
    }
    pub fn accept_invite(&self, url: &str) -> Result<(), Fail> {
        self.change("invitations/accept", json!({ "token": token(url)? }))
    }

    pub fn settings(&self) -> Result<Preferences, Fail> {
        let reply = self.call("settings", None, false)?;
        let days = match &reply["sessionLoginDays"] {
            Value::Null => 0,
            value => value.as_i64().filter(|d| *d == 0 || DURATIONS.contains(d)).ok_or_else(invalid)?,
        };
        let name = reply["networkName"].as_str().ok_or_else(invalid)?.into();
        Ok(Preferences { name, invites: flag(&reply, "receiveInvites"), days })
    }
    pub fn set_general(&self, value: Value) -> Result<(), Fail> {
        self.change("settings/general", value)
    }
    /// "sessions" or "logs".
    pub fn list(&self, name: &str) -> Result<Vec<Value>, Fail> {
        let mut reply = self.call(name, None, false)?;
        let rows = reply[name].as_array_mut().ok_or_else(invalid)?;
        Ok(rows.drain(..).filter(Value::is_object).collect())
    }
    /// None ends every other session.
    pub fn end_session(&self, id: Option<&str>) -> Result<(), Fail> {
        match id {
            None => self.change("sessions/revoke-others", json!({})),
            Some(id) => self.change(&format!("sessions/{}/revoke", item(id)?), json!({})),
        }
    }
}

/// UTC seconds, if the controller sent a valid time.
pub fn when(value: &str) -> Option<i64> {
    moment(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn share_ports() {
        assert_eq!(ports(" TCP: 8443 , 443,443; udp:1 ").unwrap(), "tcp:443,8443;udp:1");
        for bad in ["", "tcp", "tcp:", "tcp:0", "tcp:01", "tcp:65536", "tcp:1;tcp:2", "icmp:1", "tcp:1,", "tcp:1;"] {
            assert!(ports(bad).is_err(), "{bad}");
        }
        let many: Vec<_> = (1..=25).map(|n| n.to_string()).collect();
        assert!(ports(&format!("tcp:{}", many.join(","))).is_err());
        assert!(ports(&format!("tcp:{}", many[1..].join(","))).is_ok());
    }
    #[test]
    fn invite_links() {
        let key = "a".repeat(43);
        for path in ["#/invite/", "user#/invite/", "user/#/invite/"] {
            assert_eq!(token(&format!("{SITE}/{path}{key}")).unwrap(), key);
        }
        for bad in [format!("http://evil.test/#/invite/{key}"), format!("{SITE}.evil/#/invite/{key}"), format!("{SITE}/#/invite/{key}a")] {
            assert!(token(&bad).is_err(), "{bad}");
        }
    }
}
