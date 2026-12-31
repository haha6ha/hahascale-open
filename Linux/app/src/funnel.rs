//! Public links: a port of this computer for visitors without hahascale, by way of the server.
use crate::{
    api::{Control, Fail, HOST},
    core, say,
    text::{self, L},
};
use hahascale_links::{target, Agent, Options};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn options(folder: &Path) -> Options {
    #[allow(unused_mut)]
    let mut all = Options { server: HOST.into(), port: 443, folder: folder.join("links"), root: None };
    // Tests only: NAME PORT FILE, with the certificate of another authority.
    #[cfg(feature = "fixture")]
    if let Ok(value) = std::env::var("HAHA_LINKS") {
        let part: Vec<_> = value.split(' ').collect();
        (all.server, all.port, all.root) = (part[0].into(), part[1].parse().unwrap(), Some(std::fs::read(part[2]).unwrap()));
    }
    all
}
fn list(api: &Control) -> Result<Vec<Value>, Fail> {
    Ok(api.call("links", None, false)?["links"].as_array().cloned().unwrap_or_default())
}

/// The links are kept by the server and made in the user center. This computer only keeps
/// whether its user forbade them.
pub struct Funnel {
    folder: PathBuf,
    account: String,
    agent: Agent,
    on: bool,
    /// Links that end with the command that opened them. They are stored, so that none stays open after a crash.
    brief: Vec<String>,
    held: Vec<String>,
}
impl Funnel {
    pub fn new(folder: &Path) -> Self {
        Self::of(folder, "")
    }
    fn file(account: &str) -> String {
        format!("funnel-{account}")
    }
    fn of(folder: &Path, account: &str) -> Self {
        let saved = if account.is_empty() { None } else { text::read(folder, &Self::file(account), 4096) }.unwrap_or_default();
        let mut lines = saved.lines();
        let on = lines.next() != Some("off");
        let place = folder.to_path_buf();
        Self { folder: folder.into(), account: account.into(), agent: Agent::new(move || options(&place)), on, brief: lines.map(Into::into).collect(), held: Vec::new() }
    }
    fn save(&self) -> Result<(), Fail> {
        let raw = [if self.on { "on" } else { "off" }].into_iter().chain(self.brief.iter().map(String::as_str)).collect::<Vec<_>>().join("\n");
        if self.account.is_empty() || text::write(&self.folder, &Self::file(&self.account), (raw != "on").then_some(&raw)) {
            return Ok(());
        }
        Err(Fail::Problem(L("无法保存设置。", "Could not save the setting.").into()))
    }
    fn tell(&self, api: &Control, on: bool) -> Result<Value, Fail> {
        api.call("links/device", Some(&json!({"installation": core::installation(&self.account)?, "allow": on})), true)
    }
    pub fn allow(&mut self, api: &Control, on: bool) -> Result<(), Fail> {
        if on == self.on {
            return Ok(());
        }
        if !on {
            self.agent.set(false); // Whatever the server says.
        }
        let reply = self.tell(api, on);
        if on {
            let reply = reply?;
            self.agent.set(true);
            self.agent.due();
            self.agent.opened(reply["token"].as_str().unwrap_or_default());
        }
        self.on = on;
        self.save()
    }
    /// After every change and poll. Without a connection nothing is offered.
    pub fn sync(&mut self, api: Option<&Control>) {
        let Some(api) = api else { return self.agent.set(false) };
        let account = api.account();
        if account != self.account {
            *self = Self::of(&self.folder, &account);
        }
        let left: Vec<_> = self.brief.iter().filter(|id| !self.held.contains(id)).cloned().collect();
        if !left.is_empty() {
            self.close(api, &left);
        }
        self.agent.set(self.on);
        if self.agent.due() {
            if let Ok(reply) = self.tell(api, true) {
                self.agent.opened(reply["token"].as_str().unwrap_or_default());
            }
        }
    }
    fn close(&mut self, api: &Control, ids: &[String]) {
        let Ok(rows) = list(api) else { return };
        for id in ids {
            let open = rows.iter().any(|r| r["id"] == id.as_str() && r["on"] == true);
            if !open || api.call("links/edit", Some(&json!({"id": id, "on": false})), true).is_ok() {
                self.brief.retain(|b| b != id);
            }
        }
        let _ = self.save();
    }
    /// Every link of the account. Those of this computer also have "mine".
    pub fn status(&self, api: &Control, me: &str, shields: bool) -> Result<Value, Fail> {
        let mut rows = list(api)?;
        for row in rows.iter_mut().filter(|r| r["deviceId"] == me) {
            row["mine"] = true.into();
            row["shields"] = shields.into();
        }
        Ok(rows.into())
    }
    /// One command. The answer is the id of the link that it was about.
    pub fn command(&mut self, api: &Control, me: &str, request: &Value) -> Result<Option<String>, Fail> {
        let edit = |body: Value| api.call("links/edit", Some(&body), true);
        if request["reset"] == true {
            for row in list(api)?.iter().filter(|r| r["deviceId"] == me) {
                api.call("links/remove", Some(&json!({"id": row["id"]})), true)?;
            }
            self.brief.clear();
            return self.save().map(|()| None);
        }
        if let Some(id) = request["id"].as_str() {
            if request["remove"] == true {
                api.call("links/remove", Some(&json!({ "id": id })), true)?;
            } else if let Some(name) = request["rename"].as_str() {
                edit(json!({"id": id, "name": name}))?;
            } else if let Some(on) = request["turn"].as_bool() {
                edit(json!({"id": id, "on": on}))?;
            }
            self.brief.retain(|b| b != id);
            return self.save().map(|()| Some(id.into()));
        }
        let Some(place) = request["target"].as_str() else { return Ok(None) };
        let Some(place) = target(place) else { return Err(Fail::Problem(bad_target().into())) };
        self.allow(api, true)?;
        let kind = &request["kind"];
        let same = list(api)?.into_iter().find(|r| request["name"].is_null() && r["deviceId"] == me && r["kind"] == *kind && r["target"] == place.as_str());
        let link = if let Some(row) = same {
            edit(json!({"id": row["id"], "on": true}))?
        } else {
            let mut body = json!({"deviceId": me, "kind": kind, "target": place});
            if let Some(name) = request["name"].as_str().filter(|v| !v.is_empty()) {
                body["name"] = name.into();
            }
            api.call("links/create", Some(&body), true)?
        };
        let id = link["link"]["id"].as_str().unwrap_or_default().to_string();
        self.brief.retain(|b| *b != id);
        if request["hold"] == true {
            self.brief.push(id.clone());
            self.held.push(id.clone());
        }
        self.save().map(|()| Some(id))
    }
    /// The command that opened it has ended.
    pub fn end(&mut self, api: Option<&Control>, id: &str) {
        self.held.retain(|h| h != id);
        if let Some(api) = api.filter(|_| self.brief.iter().any(|b| b == id)) {
            self.close(api, &[id.into()]);
        }
    }
}

pub fn describe(row: &Value) -> (u8, String) {
    match row["status"].as_str().unwrap_or_default() {
        "blocked" => return (2, L("已被管理员停用", "Blocked by the administrator").into()),
        "expired" => return (2, L("已到期", "Expired").into()),
        "used" => return (2, L("总流量已用完", "The traffic limit is used up").into()),
        "closed" => return (2, L("不在开放时段", "Outside the opening hours").into()),
        _ => {}
    }
    if row["on"] != true {
        return (2, L("已关闭", "Off").into());
    }
    if row["shields"] == true {
        return (2, L("本机拒绝连入，暂停开放", "Paused, because the shields are up").into());
    }
    if row["allowed"] != true {
        return (2, L("设备需要更新到 2.1.0，或已禁止公开链接", "The device needs 2.1.0, or forbids public links").into());
    }
    if row["connected"] != true && row["mine"] != true {
        return (2, L("设备离线", "The device is offline").into());
    }
    match row["state"].as_str().unwrap_or_default() {
        "ready" => (0, L("已开放", "Open").into()),
        "certificate" => (1, L("正在申请证书，约需一分钟", "Getting a certificate. This takes about a minute").into()),
        "limit" => (2, L("证书申请已达本周上限，稍后自动重试", "Too many certificates this week. It is tried again later").into()),
        "failed" => (2, L("证书申请失败，稍后自动重试", "Could not get a certificate. It is tried again later").into()),
        "missing" => (2, say!("{} 没有程序响应", "Nothing answers at {}", row["target"].as_str().unwrap_or_default())),
        _ => (1, L("正在连接…", "Connecting…").into()),
    }
}
pub fn bad_target() -> &'static str {
    L("请填写本机端口，例如 25565，或局域网设备的地址和端口，例如 192.168.1.9:80。",
        "Enter a port of this computer, such as 25565, or the address of a device in your local network, such as 192.168.1.9:80.")
}
pub fn kind(row: &Value) -> &'static str {
    match row["kind"].as_str() {
        Some("web") => L("网页", "Web page"),
        Some("tcp") => "TCP",
        _ => "UDP",
    }
}
