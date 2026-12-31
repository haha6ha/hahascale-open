//! What this phone offers to the other devices and what protects it: ports, one folder, app connectors, the public
//! certificate and the lock. Native/Serve does the work. Its requests to the server go through the service, because the
//! login never enters this library.
use crate::engine::Core;
use hahascale_runtime::{doors::Serve, slot};
use hahascale_serve::{
    serve,
    station::{question, signed, Files, Row, Station},
    text::speak_chinese,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs, io,
    net::IpAddr,
    path::{Component, Path, PathBuf},
    sync::{
        mpsc::{sync_channel, SyncSender},
        Arc, Condvar, Mutex, PoisonError,
    },
    thread,
    time::Duration,
};

const ZONE: &str = "v2.haha2.cc.cd";
const ORDER: Duration = Duration::from_secs(60);
/// A request for the service, and where its answer goes.
pub type Order = (String, SyncSender<Result<Value, String>>);

/// The files of one account, in the private folder of the app.
struct Folder(PathBuf);
impl Files for Folder {
    fn read(&self, name: &str) -> io::Result<Option<String>> {
        match fs::read_to_string(self.0.join(name)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            other => other.map(Some),
        }
    }
    fn write(&self, name: &str, text: &str) -> bool {
        let new = self.0.join(format!("{name}.new"));
        fs::create_dir_all(&self.0).is_ok() && fs::write(&new, text).is_ok() && fs::rename(new, self.0.join(name)).is_ok()
    }
}

#[derive(Clone)]
pub struct Offers {
    station: Arc<Station>,
    core: Arc<Mutex<Core>>,
    fetch: Arc<Condvar>,
    /// The only folder that may be shared. The app has no permission for others, and its own files stay private.
    shared: PathBuf,
    rows: Arc<Mutex<(Vec<Row>, String)>>,
}
impl Offers {
    /// None if the saved lock or key is damaged. Then nothing may connect.
    pub fn open(folder: &str, shared: &str, core: &Arc<Mutex<Core>>, fetch: &Arc<Condvar>) -> Option<Self> {
        let files = Arc::new(Folder(folder.into()));
        signed(&*files).ok()?;
        let station = Station::open(files, &Path::new(folder).join("certificates"), ZONE)?;
        Some(Self { station: Arc::new(station), core: core.clone(), fetch: fetch.clone(), shared: shared.into(), rows: Arc::default() })
    }
    /// Asks the server through the service. Never on a thread that holds the engine.
    fn call(&self) -> impl Fn(&str, &Value) -> Result<Value, String> + Send + 'static {
        let (core, fetch) = (self.core.clone(), self.fetch.clone());
        move |path, body| {
            let (tx, rx) = sync_channel(1);
            {
                let mut core = core.lock().unwrap_or_else(PoisonError::into_inner);
                if !core.connected() {
                    return Err(String::new());
                }
                core.orders.push_back((format!("CALL\t{path}\t{body}"), tx));
            }
            fetch.notify_all();
            rx.recv_timeout(ORDER).unwrap_or_else(|_| Err(String::new()))
        }
    }
    pub fn doors(&self) -> (Vec<u16>, Serve) {
        (self.station.host.ports(), self.station.host.serve())
    }
    pub fn fresh(&self) {
        self.station.fresh();
    }
    pub fn signed(&self) -> hahascale_serve::station::Signed {
        self.station.signed()
    }
    /// Names of certificates and of sites behind other devices.
    pub fn names(&self) -> BTreeMap<String, Vec<IpAddr>> {
        let mut all: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
        for (name, ip) in self.station.names(&self.rows.lock().unwrap_or_else(PoisonError::into_inner).0) {
            all.entry(name).or_default().push(ip.into());
        }
        all
    }
    /// After each list, and after a change here.
    fn sync(&self) {
        {
            let rows = self.rows.lock().unwrap_or_else(PoisonError::into_inner);
            self.station.devices(&rows.0, &rows.1);
        }
        let doors = self.doors();
        self.core.lock().unwrap_or_else(PoisonError::into_inner).set_doors(doors);
        let me = self.clone();
        self.station.renew(self.call(), move || me.sync());
    }
    fn devices(&self, ip: &str, mark: &str, list: &str) -> Option<String> {
        let list: Vec<Value> = serde_json::from_str(list).ok()?;
        let text = |v: &Value, k: &str| v[k].as_str().unwrap_or_default().to_owned();
        let row = |v: &Value| Row { id: text(v, "id"), name: text(v, "name"), ip: text(v, "ip"), ipv6: text(v, "ipv6"), user: text(v, "user"), cert_name: text(v, "cert") };
        let rows: Vec<Row> = list.iter().map(row).collect();
        let own = rows.iter().filter(|r| r.ip != ip).filter_map(|r| slot(&r.ip).ok()).collect();
        self.core.lock().unwrap_or_else(PoisonError::into_inner).set_own(own);
        *self.rows.lock().unwrap_or_else(PoisonError::into_inner) = (rows, ip.into());
        self.sync();
        let (me, mark) = (self.clone(), mark.to_owned());
        thread::spawn(move || {
            if me.station.check_lock(&me.call(), &mark) {
                me.core.lock().unwrap_or_else(PoisonError::into_inner).lock_devices(me.station.signed());
            }
        });
        Some(String::new())
    }
    fn permitted(&self, path: &str) -> bool {
        let path = Path::new(path);
        path.starts_with(&self.shared) && !path.components().any(|c| c == Component::ParentDir) && fs::create_dir_all(path).is_ok()
    }
    fn apply(&self, name: &str, value: &Value) -> Option<String> {
        let items = value.as_array().map(Vec::as_slice).unwrap_or_default();
        let text = |v: &Value, k: &str| v[k].as_str().unwrap_or_default().to_owned();
        match name {
            "cert" => drop(self.station.claim(&self.call(), value.as_str()?).ok()?),
            "serve" => {
                for item in items {
                    let target = serve::target(&text(item, "target"), item["tcp"] == true).ok()?;
                    if target["dir"].as_str().is_some_and(|d| !self.permitted(d)) {
                        return None;
                    }
                }
                self.station.apply(name, value).ok()?;
            }
            "drive" => {
                if items.iter().any(|v| !self.permitted(&text(v, "path"))) {
                    return None;
                }
                self.station.apply(name, value).ok()?;
            }
            "advertise-connector" => self.station.apply(name, value).ok()?,
            _ => return None,
        }
        self.sync();
        Some(String::new())
    }
    /// One request of the service. The outer None is for the engine itself.
    pub fn command(&self, op: &str, args: &[&str]) -> Option<Option<String>> {
        let value = |text: &str| serde_json::from_str::<Value>(text).ok();
        Some(match (op, args) {
            ("DEVICES", [ip, mark, list]) => self.devices(ip, mark, list),
            // Name and value in turn, in the form of PLAIN.
            ("USED", _) => Some(self.station.used().map(|(n, v)| format!("{n}\t{}", plain(v))).join("\t")),
            ("PLAIN", [text]) => value(text).map(plain),
            // What a value would open beside what is open now. Empty if nothing.
            ("QUESTION", [chinese, name, text]) => {
                speak_chinese(*chinese == "1");
                value(text).and_then(|v| self.station.added(name, &v)).map(|new| if new.is_empty() { String::new() } else { question(name, &new) })
            }
            ("APPLY", [name, text]) => value(text).and_then(|v| self.apply(name, &v)),
            // For the report about subnets.
            ("SITES", [shields]) => Some(format!("{}\t{}", u8::from(self.station.connects()), Value::from(self.station.sites(*shields == "1")))),
            ("ROUTED", [accept, reply]) => value(reply).map(|v| {
                self.station.answered(&v, *accept == "1");
                String::new()
            }),
            // Shared addresses, those behind other devices, and the names that belong to them.
            ("NETS", _) => {
                let (given, ways) = self.station.nets();
                let given: Vec<_> = given.iter().map(ToString::to_string).collect();
                let ways: Vec<_> = ways.iter().map(|(net, slot)| format!("{net}@{slot}")).collect();
                Some(format!("{}\t{}\t{:?}", given.join(","), ways.join(","), self.names()))
            }
            _ => return None,
        })
    }
}
/// The same text for the same setting.
fn plain(value: Value) -> String {
    match value {
        Value::Array(mut list) => {
            list.sort_by_key(Value::to_string);
            json!(list).to_string()
        }
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use crate::engine::Engine;
    #[test]
    fn offers_only_the_shared_folder() {
        let base = std::env::temp_dir().join(format!("haha-offers-{}", std::process::id()));
        let (own, shared) = (base.join("own"), base.join("shared"));
        let (own, shared) = (own.to_str().unwrap(), shared.to_str().unwrap().replace('\\', "/"));
        let engine = Engine::new().unwrap();
        let ask = |fields: &[&str]| engine.call(&fields.join("\t"));
        assert_eq!(ask(&["USED"]), None);
        assert!(ask(&["STATION", own, &shared]).is_some());
        assert_eq!(ask(&["USED"]).unwrap(), "advertise-connector\t[]\tcert\t\"\"\tdrive\t[]\tserve\t[]");
        assert_eq!(ask(&["PLAIN", r#"[{"b":1,"a":"/"},{"a":"","b":2}]"#]).unwrap(), r#"[{"a":"","b":2},{"a":"/","b":1}]"#);
        let drive = |path: &str| format!(r#"[{{"name":"a","path":"{path}"}}]"#);
        assert!(ask(&["QUESTION", "0", "drive", &drive(&shared)]).unwrap().contains("folders"));
        for bad in [own.replace('\\', "/"), format!("{shared}/../own"), "/".into(), String::new()] {
            assert_eq!(ask(&["APPLY", "drive", &drive(&bad)]), None, "{bad}");
        }
        assert!(ask(&["APPLY", "drive", &drive(&shared)]).is_some());
        assert_eq!(ask(&["QUESTION", "0", "drive", &drive(&shared)]).unwrap(), "");
        let serve = |target: &str| format!(r#"[{{"port":80,"tls":false,"tcp":false,"path":"/","target":"{target}"}}]"#);
        assert_eq!(ask(&["APPLY", "serve", &serve(".")]), None);
        assert_eq!(ask(&["APPLY", "serve", &serve(&own.replace('\\', "/"))]), None);
        assert!(ask(&["APPLY", "serve", &serve("text:hi")]).is_some());
        assert_eq!(ask(&["APPLY", "ssh", "true"]), None);
        // Without a connection nothing waits for the server.
        assert_eq!(ask(&["APPLY", "cert", "\"nas\""]), None);
        // A damaged lock opens nothing.
        std::fs::write(base.join("own/lock"), "x").unwrap();
        assert_eq!(ask(&["STATION", own, &shared]), None);
        engine.close();
        std::fs::remove_dir_all(base).unwrap();
    }
}
