//! Everything that a device offers and protects, for clients that answer inside of the program: Windows and Android.
//! The Linux service does the same with listeners and firewall rules of the system (Linux/app/src/extras.rs).
use crate::{
    apps::{self, App, Connector},
    cert::{self, Keeper},
    drive,
    host::Host,
    lock::{self, Call, Lock, Me, Signer},
    say, serve, tls,
    text::{hex, random, L},
};
use hahascale_links::{Ready, Store};
use hahascale_runtime::{names, slot, subnet::Net};
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, HashMap},
    io,
    net::Ipv4Addr,
    path::Path,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

/// Where the client keeps the files of one account. "signer" and "serve-cert" are secret.
pub trait Files: Send + Sync {
    /// None if there is no such file.
    fn read(&self, name: &str) -> io::Result<Option<String>>;
    fn write(&self, name: &str, text: &str) -> bool;
}
/// A device as the list shows it.
#[derive(Clone, Debug, Default)]
pub struct Row {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub ipv6: String,
    pub user: String,
    pub cert_name: String,
}
/// Devices with their keys that may speak with this one. None without a lock.
pub type Signed = Option<HashMap<[u8; 12], [u8; 32]>>;

#[derive(Default)]
struct Own {
    id: String,
    cert_name: String,
}
pub struct Station {
    files: Arc<dyn Files>,
    zone: String,
    pub host: Host,
    store: Store,
    keeper: Keeper,
    sites: Mutex<Vec<String>>,
    connector: Mutex<Connector>,
    apps: Mutex<Vec<App>>,
    signer: Signer,
    /// With the mark of the server for this state.
    lock: Mutex<(Lock, String)>,
    acting: Mutex<()>,
    own: Mutex<Own>,
    problems: Mutex<BTreeMap<&'static str, String>>,
}
fn guard<T>(value: &Mutex<T>) -> MutexGuard<'_, T> {
    value.lock().unwrap_or_else(PoisonError::into_inner)
}
fn unsaved() -> String {
    L("无法保存设置。", "Could not save the setting.").into()
}
fn known(files: &dyn Files) -> Option<Lock> {
    files.read("lock").ok()?.map_or(Some(Lock::default()), |v| Lock::load(&v))
}
/// The lock before the first packet. A damaged one must not open the connection for everybody, so that is an error.
pub fn signed(files: &dyn Files) -> Result<Signed, String> {
    known(files).map(|l| l.signed()).ok_or_else(|| L("无法读取设备锁，未连接。", "Could not read the lock, so nothing was connected.").into())
}

impl Station {
    /// certificates is a folder. zone is the host that the client connects to.
    pub fn open(files: Arc<dyn Files>, certificates: &Path, zone: &str) -> Option<Self> {
        let saved = |name: &str| files.read(name).ok().flatten().and_then(|v| serde_json::from_str::<Value>(&v).ok()).unwrap_or_default();
        let host = Host::default();
        *guard(&host.config) = saved("serve").as_object().cloned().unwrap_or_default();
        *guard(&host.shares) = saved("drive").as_object().cloned().unwrap_or_default();
        let sites: Vec<String> = saved("connector").as_array().into_iter().flatten().filter_map(|v| v.as_str()).filter(|v| apps::good(v)).take(apps::MOST).map(Into::into).collect();
        let secret = match files.read("signer").ok()? {
            Some(text) => text,
            None => {
                let new = hex(&random::<32>()?);
                files.write("signer", &new).then_some(new)?
            }
        };
        let mut raw = [0; 32];
        if secret.len() != 64 || !secret.is_ascii() {
            return None;
        }
        for (i, b) in raw.iter_mut().enumerate() {
            *b = u8::from_str_radix(&secret[2 * i..2 * i + 2], 16).ok()?;
        }
        let lock = known(&*files)?;
        Some(Self {
            signer: Signer::new(&raw)?,
            lock: Mutex::new((lock, String::new())),
            files,
            zone: zone.into(),
            host,
            store: Store::new(certificates),
            keeper: Keeper::default(),
            sites: Mutex::new(sites),
            connector: Mutex::default(),
            apps: Mutex::default(),
            acting: Mutex::default(),
            own: Mutex::default(),
            problems: Mutex::default(),
        })
    }
    fn note(&self, name: &'static str, problem: Option<String>) {
        match problem {
            Some(text) => drop(guard(&self.problems).insert(name, text)),
            None => drop(guard(&self.problems).remove(name)),
        }
    }
    /// A new connection asks for the lock again, and routes nothing to a connector yet.
    pub fn fresh(&self) {
        guard(&self.lock).1.clear();
        guard(&self.apps).clear();
        guard(&self.connector).set(&[]);
    }

    // -- settings --------------------------------------------------------------
    /// The values as the user center shows them.
    pub fn used(&self) -> [(&'static str, Value); 4] {
        let label = cert::label(&guard(&self.own).cert_name, &self.zone).unwrap_or_default().to_string();
        [
            ("advertise-connector", guard(&self.sites).clone().into()),
            ("cert", label.into()),
            ("drive", drive::items(&guard(&self.host.shares)).into()),
            ("serve", serve::list(&guard(&self.host.config)).into()),
        ]
    }
    /// What a value would open beside what is open now. None for other settings.
    pub fn added(&self, name: &str, value: &Value) -> Option<Vec<String>> {
        let list = value.as_array().map(Vec::as_slice).unwrap_or_default();
        Some(match name {
            "serve" => serve::added(&guard(&self.host.config), list),
            "drive" => drive::added(&guard(&self.host.shares), list),
            "advertise-connector" => {
                let now = guard(&self.sites);
                list.iter().filter_map(Value::as_str).filter(|v| !now.iter().any(|n| n == v)).map(Into::into).collect()
            }
            _ => return None,
        })
    }
    /// Takes one whole list from the user center or the command line.
    pub fn apply(&self, name: &str, value: &Value) -> Result<(), String> {
        let list = value.as_array().map(Vec::as_slice).unwrap_or_default();
        match name {
            "serve" => {
                let new = serve::wanted(&guard(&self.host.config), list, None)?;
                self.keep_serve(new)
            }
            "drive" => {
                let new = drive::wanted(&guard(&self.host.shares), list, None)?;
                self.keep_drive(new)
            }
            _ => {
                let new = apps::parse(&list.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(","))?;
                if !self.files.write("connector", &Value::from(new.clone()).to_string()) {
                    return Err(unsaved());
                }
                *guard(&self.sites) = new;
                Ok(())
            }
        }
    }
    fn keep_serve(&self, new: serve::Config) -> Result<(), String> {
        if !self.files.write("serve", &Value::from(new.clone()).to_string()) {
            return Err(unsaved());
        }
        *guard(&self.host.config) = new;
        Ok(())
    }
    fn keep_drive(&self, new: drive::Shares) -> Result<(), String> {
        if !self.files.write("drive", &Value::from(new.clone()).to_string()) {
            return Err(unsaved());
        }
        *guard(&self.host.shares) = new;
        Ok(())
    }
    /// The commands "serve" and "drive". With "hold", the port is given back later and not saved.
    pub fn change(&self, name: &str, request: &Value) -> Result<(), String> {
        if name == "serve" {
            let mut new = guard(&self.host.config).clone();
            serve::change(&mut new, request, None)?;
            if request["hold"] == true {
                *guard(&self.host.config) = new;
                return Ok(());
            }
            self.keep_serve(new)
        } else {
            let mut new = guard(&self.host.shares).clone();
            drive::change(&mut new, request, None)?;
            self.keep_drive(new)
        }
    }

    /// What was on a port before a command held it.
    pub fn put_back(&self, port: &str, before: Value) {
        let mut now = guard(&self.host.config);
        if before.is_null() { drop(now.remove(port)) } else { drop(now.insert(port.into(), before)) }
        self.files.write("serve", &Value::from(now.clone()).to_string());
    }

    // -- the other devices -----------------------------------------------------
    /// The own devices, this one by its address, after each list.
    pub fn devices(&self, rows: &[Row], ip: &str) {
        let me = rows.iter().find(|r| r.ip == ip).cloned().unwrap_or_default();
        let who = |r: &Row| Some((slot(&r.ip).ok()?, serve::Who { from: r.ip.clone(), device: r.name.clone(), user: r.user.clone() }));
        *guard(&self.host.people) = rows.iter().filter_map(who).collect();
        let public = if me.cert_name.is_empty() { None } else { self.store.load(&me.cert_name) };
        *guard(&self.own) = Own { id: me.id.clone(), cert_name: me.cert_name.clone() };
        let mut now = guard(&self.host.certificate);
        if !self.host.needs_certificate() {
            *now = None;
            return;
        }
        let name = names::label(&me.name).map(|l| names::encoded(&l));
        let mut all: Vec<String> = name.into_iter().flat_map(|n| [format!("{n}.{}", names::DOMAIN), n]).collect();
        all.extend([ip.to_string(), me.ipv6.clone()].into_iter().filter(|v| !v.is_empty()));
        let public: Option<(&str, Ready)> = public.map(|p| (me.cert_name.as_str(), p));
        if !now.as_ref().is_some_and(|c| c.fits(&all, public.as_ref().map(|p| p.0))) {
            let saved = self.files.read("serve-cert").ok().flatten();
            *now = tls::Identity::load(saved.as_deref(), &all, public)
                .filter(|(_, new)| new.as_ref().is_none_or(|n| self.files.write("serve-cert", n))).map(|(one, _)| one);
        }
    }
    /// Names beside those of the devices: of certificates, and of sites behind other devices.
    pub fn names(&self, rows: &[Row]) -> Vec<(String, Ipv4Addr)> {
        let mut all: Vec<(String, Ipv4Addr)> = rows.iter().filter(|r| cert::label(&r.cert_name, &self.zone).is_some()).filter_map(|r| Some((r.cert_name.clone(), r.ip.parse().ok()?))).collect();
        all.extend(guard(&self.apps).iter().flat_map(|a| a.ips.iter().map(|ip| (a.domain.clone(), *ip))));
        all
    }

    // -- app connectors --------------------------------------------------------
    pub fn connects(&self) -> bool {
        !guard(&self.sites).is_empty()
    }
    /// For the report to the server, after looking the sites up.
    pub fn sites(&self, shields: bool) -> Vec<Value> {
        let sites = if shields { Vec::new() } else { guard(&self.sites).clone() };
        let mut connector = guard(&self.connector);
        connector.set(&sites);
        connector.list()
    }
    pub fn answered(&self, reply: &Value, accept: bool) {
        let own = guard(&self.sites).clone();
        let new = if accept { apps::read(reply, &own, &self.zone) } else { Vec::new() };
        *guard(&self.apps) = new;
    }
    /// Addresses that the others reach through this device, and those reached through the others.
    pub fn nets(&self) -> (Vec<Net>, Vec<(Net, u16)>) {
        let ways = apps::ways(&guard(&self.apps)).into_iter().filter_map(|(net, ip)| Some((net, slot(&ip.to_string()).ok()?)));
        (guard(&self.connector).nets(), ways.collect())
    }

    // -- the public certificate ------------------------------------------------
    /// Takes a name for this device, or gives it back if the label is empty.
    pub fn claim(&self, call: Call, label: &str) -> Result<Option<String>, String> {
        let id = guard(&self.own).id.clone();
        let name = cert::claim(call, &id, &self.zone, label)?;
        guard(&self.own).cert_name = name.clone().unwrap_or_default();
        Ok(name)
    }
    /// Orders the certificate if it is missing or ends soon. done runs after a new one.
    pub fn renew(self: &Arc<Self>, call: impl Fn(&str, &Value) -> Result<Value, String> + Send + 'static, done: impl FnOnce() + Send + 'static) {
        let (id, name) = {
            let own = guard(&self.own);
            (own.id.clone(), own.cert_name.clone())
        };
        let (me, own) = (self.clone(), name.clone());
        let order = move || cert::obtain(&call, &id, &me.zone, &own, &me.store).map(drop);
        self.keeper.check(&self.store, &name, order, move |good| if good { done() });
        self.note("cert", self.keeper.problem());
    }
    /// The command "cert": waits for the certificate and returns it with its key. An empty label gives the name back.
    pub fn certificate(&self, call: Call, label: Option<&str>) -> Result<Value, String> {
        let name = match label {
            Some(label) => self.claim(call, label)?,
            None => Some(guard(&self.own).cert_name.clone()).filter(|n| !n.is_empty()),
        };
        if label == Some("") {
            return Ok(json!({}));
        }
        let name = name.ok_or_else(|| L("还没有证书名称。例如 hahascale cert nas。", "There is no name yet. Try hahascale cert nas."))?;
        if self.store.load(&name).is_none_or(|r| r.renew <= hahascale_links::now()) {
            let id = guard(&self.own).id.clone();
            cert::obtain(call, &id, &self.zone, &name, &self.store)?;
        }
        let (chain, key) = self.store.export(&name).ok_or_else(|| L("无法读取证书。", "Could not read the certificate."))?;
        Ok(json!({"name": name, "certificate": chain, "key": key}))
    }

    // -- the lock --------------------------------------------------------------
    pub fn signed(&self) -> Signed {
        guard(&self.lock).0.signed()
    }
    /// Asks for the lock again if the server says that it changed. Whether something is new.
    pub fn check_lock(&self, call: Call, mark: &str) -> bool {
        let _one = guard(&self.acting);
        let (mut new, old) = guard(&self.lock).clone();
        let id = guard(&self.own).id.clone();
        if old == mark || id.is_empty() {
            return false;
        }
        let result = new.refresh(call, &id);
        let good = result.is_ok();
        self.note("lock", result.err());
        if good {
            self.keep_lock(new, mark);
        }
        good
    }
    fn keep_lock(&self, new: Lock, mark: &str) {
        if !self.files.write("lock", &new.save()) {
            self.note("lock", Some(L("无法保存设备锁。", "Could not save the lock.").into()));
        }
        *guard(&self.lock) = (new, mark.into());
    }
    /// The commands of "lock". key is the public one of the tunnel of this device.
    pub fn act(&self, call: Call, key: &str, request: &Value) -> Result<Value, String> {
        let _one = guard(&self.acting);
        let (mut new, mark) = guard(&self.lock).clone();
        let id = guard(&self.own).id.clone();
        let result = lock::act(call, &mut new, &Me { id: &id, key, signer: &self.signer }, request);
        self.keep_lock(new, &mark);
        result
    }
    /// Devices that this one may sign and that wait for it.
    pub fn unsigned(&self) -> Vec<lock::Device> {
        guard(&self.lock).0.open(&self.signer)
    }

    // -- words -----------------------------------------------------------------
    pub fn status(&self) -> Value {
        let own = guard(&self.connector).list();
        let used: Vec<Value> = guard(&self.apps).iter().map(|a| json!({"domain": a.domain, "ips": a.ips.iter().map(ToString::to_string).collect::<Vec<_>>(), "ip": a.via.to_string()})).collect();
        let certificate = guard(&self.host.certificate).as_ref().map(|c| json!({"names": c.names, "sha256": c.fingerprint}));
        let problems: Map<String, Value> = guard(&self.problems).iter().map(|(k, v)| (k.to_string(), v.clone().into())).collect();
        json!({
            "serve": *guard(&self.host.config), "drive": *guard(&self.host.shares), "certificate": certificate, "cert": guard(&self.own).cert_name,
            "apps": {"own": own, "used": used}, "problems": problems,
            "unsigned": self.unsigned().iter().map(|d| json!({"name": d.name, "ip": d.ip})).collect::<Vec<_>>(),
        })
    }
}
/// The question on this device before a request of the user center opens something.
pub fn question(name: &str, added: &[String]) -> String {
    const SHOWN: usize = 6;
    let mut list = added.iter().take(SHOWN).map(String::as_str).collect::<Vec<_>>().join("\n");
    if added.len() > SHOWN {
        list += &say!("\n另有 {} 项", "\nand {} more", added.len() - SHOWN);
    }
    match name {
        "serve" => say!("用户中心请求向你的其他设备开放本机的这些服务：\n{}\n是否允许？", "The user center asks this device to serve these to your other devices:\n{}\nAllow it?", list),
        "drive" => say!("用户中心请求共享这些文件夹，你的其他设备将能读取、修改和删除其中的文件：\n{}\n是否允许？", "The user center asks this device to share these folders. Your other devices could read, change and delete the files:\n{}\nAllow it?", list),
        _ => say!("用户中心请求让你的其他设备经本机访问这些网站，会使用本机的网络和流量：\n{}\n是否允许？", "The user center asks to let your other devices reach these sites through this one, with its network and data:\n{}\nAllow it?", list),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default)]
    struct Memory(Mutex<HashMap<String, String>>);
    impl Files for Memory {
        fn read(&self, name: &str) -> io::Result<Option<String>> {
            Ok(guard(&self.0).get(name).cloned())
        }
        fn write(&self, name: &str, text: &str) -> bool {
            guard(&self.0).insert(name.into(), text.into());
            true
        }
    }
    fn open(files: &Arc<Memory>) -> Option<Arc<Station>> {
        Station::open(files.clone(), &std::env::temp_dir().join("haha-station"), "v2.example.com").map(Arc::new)
    }
    #[test]
    fn settings_survive_and_only_new_entries_ask() {
        let files = Arc::new(Memory::default());
        let s = open(&files).unwrap();
        let web = json!([{"port": 80, "tls": true, "tcp": false, "path": "/", "target": "http://127.0.0.1:3000/"}]);
        assert_eq!(s.added("serve", &web).unwrap().len(), 1);
        assert!(s.added("accept-dns", &json!(true)).is_none());
        s.apply("serve", &web).unwrap();
        s.apply("advertise-connector", &json!(["example.com"])).unwrap();
        assert!(s.apply("advertise-connector", &json!(["x"])).is_err());
        let s = open(&files).unwrap();
        assert!(s.added("serve", &web).unwrap().is_empty() && s.added("advertise-connector", &json!(["example.com"])).unwrap().is_empty());
        assert_eq!(s.used()[0].1, json!(["example.com"]));
        assert_eq!(s.host.ports(), [80]);
        let rows = [Row { id: "a".repeat(24), name: "PC 1".into(), ip: "10.203.0.5".into(), cert_name: "nas.v2.example.com".into(), ..Row::default() },
            Row { ip: "10.203.0.6".into(), cert_name: "bank.example.com".into(), ..Row::default() }];
        s.devices(&rows, "10.203.0.5");
        assert_eq!(s.status()["certificate"]["names"], json!(["pc-1.haha.internal", "pc-1", "10.203.0.5"]));
        assert_eq!(s.names(&rows), [("nas.v2.example.com".to_string(), Ipv4Addr::new(10, 203, 0, 5))]);
        assert_eq!(s.used()[1].1, "nas");
    }
    #[test]
    fn the_lock_is_kept_and_damage_connects_nobody() {
        let files = Arc::new(Memory::default());
        let s = open(&files).unwrap();
        let (own, key) = ("a".repeat(24), "b".repeat(64));
        s.devices(&[Row { id: own.clone(), ip: "10.203.0.5".into(), ..Row::default() }], "10.203.0.5");
        let server = Mutex::new((Vec::<Value>::new(), json!([{"id": own, "name": "pc", "ip": "10.203.0.5", "key": key}])));
        let call = |_: &str, body: &Value| {
            let mut now = guard(&server);
            if body["add"].is_string() {
                now.0.push(body["add"].clone());
            }
            if let Some(sign) = body["sign"].get(0) {
                (now.1[0]["by"], now.1[0]["sig"]) = (sign["by"].clone(), sign["sig"].clone());
            }
            Ok(json!({"records": now.0, "devices": now.1}))
        };
        assert!(signed(&*files).unwrap().is_none() && s.check_lock(&call, "1") && !s.check_lock(&call, "1"));
        let status = s.act(&call, &key, &json!({"do": "init"})).unwrap();
        assert!(status["on"] == true && s.signed().unwrap().len() == 1 && s.unsigned().is_empty());
        assert_eq!(signed(&*files).unwrap().unwrap().len(), 1);
        assert_eq!(open(&files).unwrap().signed().unwrap().len(), 1);
        files.write("lock", "{");
        assert!(signed(&*files).is_err() && open(&files).is_none());
    }
}
