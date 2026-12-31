//! Settings that were asked for in the user center. This computer decides: its policy and the consent of its
//! administrator come first, and the server only learns what is in use.
use crate::text::{self, is_hex};
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const FILE: &str = "remote";
/// These open this computer or its network to others. The first time is confirmed here.
const OPENING: [&str; 4] = ["advertise-connector", "advertise-exit-node", "advertise-routes", "ssh"];
/// Every new entry of these is confirmed here, because each one opens something else.
pub const LISTS: [&str; 2] = ["drive", "serve"];
/// After an answer that says nothing, for example from a server without this feature.
const PAUSE: Duration = Duration::from_secs(300);

fn on(value: &Value) -> bool {
    *value == true || value.as_array().is_some_and(|v| !v.is_empty())
}

#[derive(Default)]
pub struct Remote {
    folder: PathBuf,
    revision: String,
    /// The last report that the server has.
    said: Option<Value>,
    wait: Option<Instant>,
    agreed: BTreeSet<String>,
    /// Why a request is not in use: waiting, fixed or failed.
    pub problems: BTreeMap<String, String>,
    /// The values that wait, for "approve".
    held: BTreeMap<String, Value>,
    /// Applying a setting must not begin another round.
    pub busy: bool,
}
impl Remote {
    pub fn new(folder: &Path) -> Self {
        let saved: Value = text::read(folder, FILE, 1 << 20).and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
        let agreed = saved["agreed"].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(Into::into)).collect();
        let problems = saved["problems"].as_object().into_iter().flatten().filter_map(|(k, v)| Some((k.clone(), v.as_str()?.into()))).collect();
        let held = saved["held"].as_object().into_iter().flatten().map(|(k, v)| (k.clone(), v.clone())).collect();
        Self { folder: folder.into(), agreed, problems, held, ..Self::default() }
    }
    fn save(&self) {
        text::write(&self.folder, FILE, Some(&json!({"agreed": self.agreed, "problems": self.problems, "held": self.held}).to_string()));
    }
    /// A new connection may belong to another account or server.
    pub fn fresh(&mut self) {
        (self.revision, self.said, self.wait) = (String::new(), None, None);
    }
    /// Somebody changed a setting on this computer, which settles what was open.
    pub fn changed_here(&mut self) {
        let before = self.problems.len();
        self.problems.retain(|_, p| p == "waiting");
        if self.problems.len() != before {
            self.save();
        }
        self.wait = None;
    }
    /// The next report, if the server has something to say or does not know this yet. `asked` is the revision in the
    /// own row of the device list, or empty.
    pub fn report(&mut self, device: &str, asked: &str, used: &Map<String, Value>, broken: impl Fn(&str) -> bool) -> Option<Value> {
        let before = (self.agreed.len(), self.problems.len());
        for name in OPENING.iter().filter(|n| used.get(**n).is_some_and(on)) {
            self.agreed.insert((*name).into());
        }
        self.problems.retain(|name, p| p != "waiting" || LISTS.contains(&name.as_str()) || !used.get(name).is_some_and(on));
        self.held.retain(|name, _| self.problems.get(name).is_some_and(|p| p == "waiting"));
        if before != (self.agreed.len(), self.problems.len()) {
            self.save();
        }
        let mut problems = self.problems.clone();
        problems.extend(used.iter().filter(|(name, value)| on(value) && broken(name)).map(|(name, _)| (name.clone(), "failed".into())));
        let body = json!({"deviceId": device, "revision": self.revision, "used": used, "problems": problems});
        let news = !asked.is_empty() && asked != self.revision;
        let quiet = self.wait.is_some_and(|at| at > Instant::now());
        (!quiet && (news || self.said.as_ref() != Some(&body))).then_some(body)
    }
    pub fn failed(&mut self) {
        self.wait = Some(Instant::now() + PAUSE);
    }
    /// What the server wants now. Each one needs `done`, and then another report.
    pub fn answered(&mut self, body: Value, reply: &Value) -> Vec<(String, Value)> {
        let revision = reply["revision"].as_str().filter(|r| r.is_empty() || is_hex(r, 24));
        let (Some(revision), Some(set)) = (revision, reply["set"].as_object()) else {
            self.failed();
            return Vec::new();
        };
        (self.said, self.revision) = (Some(body), revision.into());
        set.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    }
    pub fn needs_consent(&self, name: &str, value: &Value) -> bool {
        OPENING.contains(&name) && on(value) && !self.agreed.contains(name)
    }
    pub fn done(&mut self, name: &str, problem: Option<&str>) {
        match problem {
            Some(p) => self.problems.insert(name.into(), p.into()),
            None => self.problems.remove(name),
        };
        if problem != Some("waiting") {
            self.held.remove(name);
        }
        self.save();
    }
    /// Until somebody answers with a command on this computer.
    pub fn hold(&mut self, name: &str, value: &Value) {
        self.held.insert(name.into(), value.clone());
        self.done(name, Some("waiting"));
    }
    /// A change on this computer makes an older request for the same list pointless.
    pub fn drop_list(&mut self, name: &str) {
        if self.held.contains_key(name) {
            self.done(name, Some("declined"));
        }
    }
    /// What waits for a command on this computer.
    pub fn waiting(&self, used: &Map<String, Value>) -> Vec<(&str, &Value)> {
        let open = |name: &String| LISTS.contains(&name.as_str()) || !used.get(name).is_some_and(on);
        self.held.iter().filter(|(name, _)| self.problems.get(*name).is_some_and(|p| p == "waiting") && open(name)).map(|(name, value)| (name.as_str(), value)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn used(ssh: bool) -> Map<String, Value> {
        json!({"ssh": ssh, "shields-up": false, "advertise-routes": []}).as_object().cloned().unwrap()
    }
    #[test]
    fn asks_only_when_there_is_news_and_confirms_what_it_did() {
        let folder = std::env::temp_dir().join(format!("haha-remote-{}", std::process::id()));
        let mut r = Remote::new(&folder);
        let (a, never) = ("a".repeat(24), |_: &str| false);
        let body = r.report("id", "", &used(false), never).unwrap();
        assert_eq!((&body["revision"], &body["problems"]), (&json!(""), &json!({})));
        assert!(r.answered(body, &json!({"revision": "", "set": {}})).is_empty());
        assert!(r.report("id", "", &used(false), never).is_none());
        // The own row names a new revision.
        let body = r.report("id", &a, &used(false), never).unwrap();
        let set = r.answered(body, &json!({"revision": a, "set": {"ssh": true}}));
        assert_eq!(set, [("ssh".to_string(), json!(true))]);
        assert!(r.needs_consent("ssh", &json!(true)) && !r.needs_consent("ssh", &json!(false)) && !r.needs_consent("shields-up", &json!(true)));
        r.hold("ssh", &json!(true));
        assert_eq!(r.waiting(&used(false)), [("ssh", &json!(true))]);
        assert_eq!(Remote::new(&folder).waiting(&used(false)).len(), 1);
        let body = r.report("id", &a, &used(false), never).unwrap();
        assert_eq!((&body["revision"], &body["problems"]["ssh"]), (&json!(a), &json!("waiting")));
        r.answered(body, &json!({"revision": a, "set": {}}));
        assert!(r.waiting(&used(true)).is_empty());
        assert!(r.report("id", &a, &used(false), never).is_none());
        // The command on this computer is the consent, also after a restart.
        let body = r.report("id", "", &used(true), never).unwrap();
        assert_eq!(body["problems"], json!({}));
        // A list waits although an older entry is in use, until it changes here.
        let mut used = used(true);
        used.insert("serve".into(), json!([{"port": 80}]));
        r.hold("serve", &json!([{"port": 81}]));
        assert_eq!(r.report("id", "", &used, never).unwrap()["problems"]["serve"], "waiting");
        assert_eq!(r.waiting(&used).len(), 1);
        r.drop_list("serve");
        assert!(r.waiting(&used).is_empty() && r.problems["serve"] == "declined");
        let r = Remote::new(&folder);
        assert!(!r.needs_consent("ssh", &json!(true)) && r.needs_consent("advertise-routes", &json!(["192.168.1.0/24"])));
        let _ = std::fs::remove_dir_all(folder);
    }
    #[test]
    fn a_server_without_this_is_left_alone() {
        let mut r = Remote { folder: std::env::temp_dir().join("haha-remote-none"), ..Remote::default() };
        let body = r.report("id", "", &used(false), |_| false).unwrap();
        assert!(r.answered(body, &json!({"ok": true})).is_empty());
        assert!(r.report("id", "", &used(false), |_| false).is_none());
        r.changed_here();
        assert!(r.report("id", "", &used(true), |n| n == "ssh").unwrap()["problems"]["ssh"] == "failed");
        let _ = std::fs::remove_dir_all(&r.folder);
    }
}
