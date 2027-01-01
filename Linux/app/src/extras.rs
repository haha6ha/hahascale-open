//! The settings and services beside the connection itself: subnets, names, ssh, shared ports and folders.
use crate::{
    api::{address, latest_release, lock, Control, Device, HOST, VERSION},
    door::Door,
    drive, firewall, names, panel,
    peer::{self, Friends},
    route::{self, Net, Plan, Router},
    say,
    serve::{self, Certificate, Config, Names},
    sshd,
    text::{self, L},
    tls,
};
use hahascale_links::Store;
use hahascale_serve::{apps::{self, App, Connector}, drive as shared};
use serde_json::{json, Map, Value};
use std::{
    collections::BTreeMap,
    fs,
    net::IpAddr,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread,
};

/// Name and default of each switch.
pub const SWITCHES: [(&str, bool); 8] = [("accept-dns", true), ("accept-routes", false), ("report-posture", false), ("snat-subnet-routes", true), ("ssh", false),
    ("stateful-filtering", true), ("update-check", true), ("webclient", false)];
/// These belong to the service itself, and a policy can fix them too.
const ALSO: [&str; 2] = ["shields-up", "auto-update"];
const POLICY: &str = "/etc/hahascale/policy.json";

/// Fixed by the administrator of this computer. Only root can write the file.
pub fn policy() -> Result<BTreeMap<String, bool>, String> {
    let path = std::env::var_os("HAHA_POLICY").filter(|_| cfg!(feature = "fixture")).map_or_else(|| PathBuf::from(POLICY), Into::into);
    let Ok(meta) = fs::metadata(&path) else { return Ok(BTreeMap::new()) };
    if meta.uid() != 0 && meta.uid() != text::uid() || meta.mode() & 0o022 != 0 {
        return Err(say!("{} 只能由 root 写入，已忽略。", "{} must be writable by root only. It is ignored.", path.display()));
    }
    let bad = |what: &str| say!("{} 有误，已忽略：{}", "{} is not valid and is ignored: {}", path.display(), what);
    let raw = fs::read_to_string(&path).map_err(|e| bad(&e.to_string()))?;
    let all: Map<String, Value> = serde_json::from_str(&raw).map_err(|e| bad(&e.to_string()))?;
    all.into_iter().map(|(name, value)| {
        let known = SWITCHES.iter().any(|s| s.0 == name) || ALSO.contains(&name.as_str());
        value.as_bool().filter(|_| known).map(|v| (name.clone(), v)).ok_or_else(|| bad(&name))
    }).collect()
}

pub struct Extras {
    folder: PathBuf,
    values: Map<String, Value>,
    pub policy: BTreeMap<String, bool>,
    /// The administrator's file is not usable.
    policy_error: String,
    friends: Friends,
    names: Names,
    ip: String,
    ipv6: String,
    user: String,
    // Subnets
    router: Option<Router>,
    routes_unclean: bool,
    revision: Option<String>,
    subnet_state: &'static str,
    refused: Vec<String>,
    /// Approved in the user center.
    provide: Vec<Net>,
    via: Vec<(Net, std::net::Ipv4Addr)>,
    /// Sites that the other devices reach through this one, and those that it reaches through them.
    connector: Connector,
    apps: Vec<App>,
    // Others
    hosts: bool,
    listed: Vec<(String, String)>,
    config: Arc<Mutex<Config>>,
    doors: BTreeMap<u16, Door>,
    drive: Option<Door>,
    panel: Option<Door>,
    ssh: Option<(Door, bool)>,
    /// Who may sign in, or false while that is not known.
    ssh_rules: Arc<Mutex<Value>>,
    certificate: Certificate,
    /// Certificates of a public authority.
    pub store: Store,
    opened: (Vec<u16>, Vec<u16>),
    problems: BTreeMap<&'static str, String>,
    pub latest: Arc<Mutex<Option<String>>>,
}
/// The number on the case, if the maker stored one.
fn serial() -> Option<String> {
    let files = ["/sys/class/dmi/id/product_serial", "/sys/class/dmi/id/board_serial", "/sys/firmware/devicetree/base/serial-number"];
    files.iter().find_map(|f| {
        let value = fs::read_to_string(f).ok()?.trim_matches(|c: char| c.is_whitespace() || c == '\0').to_string();
        let low = value.to_lowercase();
        let filler = ["", "none", "0", "default string", "not specified", "system serial number", "to be filled by o.e.m.", "not applicable"];
        let good = !filler.contains(&low.as_str()) && value.len() <= 100 && value.bytes().all(|b| (0x20..0x7f).contains(&b));
        good.then_some(value)
    })
}
fn in_use(port: u16, e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::AddrInUse {
        say!("端口 {} 已被其他程序占用。", "Another program uses port {}.", port)
    } else {
        format!("{port}: {e}")
    }
}

impl Extras {
    pub fn new(folder: &Path, friends: Friends) -> Self {
        let read = |name: &str| -> Map<String, Value> { text::read(folder, name, 1 << 20).and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default() };
        let mut new = Self {
            folder: folder.into(),
            values: read("extras"),
            policy: BTreeMap::new(),
            policy_error: String::new(),
            friends,
            names: Names::default(),
            ip: String::new(),
            ipv6: String::new(),
            user: String::new(),
            router: None,
            routes_unclean: true,
            revision: None,
            subnet_state: "off",
            refused: Vec::new(),
            provide: Vec::new(),
            via: Vec::new(),
            connector: Connector::default(),
            apps: Vec::new(),
            hosts: true, // A killed service may have left them.
            listed: Vec::new(),
            config: Arc::new(Mutex::new(read("serve"))),
            doors: BTreeMap::new(),
            drive: None,
            panel: None,
            ssh: None,
            ssh_rules: Arc::new(Mutex::new(false.into())),
            certificate: Certificate::default(),
            store: Store::new(&folder.join("certificates")),
            opened: Default::default(),
            problems: BTreeMap::new(),
            latest: Arc::default(),
        };
        new.load_policy();
        firewall::set_mode(new.netfilter());
        new
    }
    pub fn load_policy(&mut self) {
        match policy() {
            Ok(found) => (self.policy, self.policy_error) = (found, String::new()),
            Err(e) => (self.policy, self.policy_error) = (BTreeMap::new(), e),
        }
    }
    pub fn on(&self, name: &str) -> bool {
        let default = SWITCHES.iter().any(|s| *s == (name, true));
        self.policy.get(name).copied().unwrap_or_else(|| self.values.get(name).and_then(Value::as_bool).unwrap_or(default))
    }
    /// A setting that the administrator fixed to the other value.
    pub fn fixed(&self, name: &str, value: bool) -> Result<(), String> {
        if self.policy.get(name).is_some_and(|v| *v != value) {
            return Err(say!("--{} 由系统策略固定，不能更改。见 hahascale syspolicy list。", "--{} is fixed by the system policy. See hahascale syspolicy list.", name));
        }
        Ok(())
    }
    pub fn netfilter(&self) -> &str {
        self.values.get("netfilter-mode").and_then(Value::as_str).unwrap_or("on")
    }
    pub fn offered(&self) -> Vec<String> {
        self.values.get("advertise-routes").and_then(Value::as_array).into_iter().flatten().filter_map(|v| v.as_str().map(Into::into)).collect()
    }
    /// The sites of --advertise-connector.
    pub fn sites(&self) -> Vec<String> {
        self.values.get("advertise-connector").and_then(Value::as_array).into_iter().flatten().filter_map(|v| v.as_str().map(Into::into)).collect()
    }
    /// Check every value before the first one changes.
    pub fn change(&mut self, request: &Value) -> Result<(), String> {
        let Some(asked) = request.as_object() else { return Ok(()) };
        let mut values = self.values.clone();
        for (name, value) in asked {
            if let (true, Some(on)) = (SWITCHES.iter().any(|s| s.0 == name), value.as_bool()) {
                self.fixed(name, on)?;
            } else if name == "netfilter-mode" && value.as_str().is_some_and(|v| firewall::MODES.contains(&v)) {
                // Checked. The rules change below.
            } else if let ("advertise-routes", Some(list)) = (name.as_str(), value.as_array()) {
                for row in list {
                    let row = row.as_str().unwrap_or_default();
                    if Net::parse(row).is_none() {
                        return Err(say!("子网无效：{}。请填写 IPv4 内网网段，例如 192.168.1.0/24。全部公网流量请用 --advertise-exit-node。",
                            "Invalid subnet: {}. Use a private IPv4 network such as 192.168.1.0/24. For all internet traffic, use --advertise-exit-node.", row));
                    }
                }
                if list.len() > 16 {
                    return Err(L("最多 16 个子网。", "Use up to 16 subnets.").into());
                }
            } else if let ("advertise-connector", Some(list)) = (name.as_str(), value.as_array()) {
                let text = list.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(",");
                values.insert(name.clone(), apps::parse(&text)?.into());
                continue;
            } else {
                return Err(say!("设置无效：{}", "Invalid setting: {}", name));
            }
            values.insert(name.clone(), value.clone());
        }
        if !text::write(&self.folder, "extras", Some(&Value::from(values.clone()).to_string())) {
            return Err(L("无法保存设置。", "Could not save the setting.").into());
        }
        let before = self.netfilter().to_string();
        self.values = values;
        if self.netfilter() != before {
            // What the old mode made must go before the new one begins.
            self.router = None;
            self.close_ssh();
            firewall::open_ports(&[], &[]);
            self.opened = Default::default();
            firewall::set_mode(self.netfilter());
        }
        Ok(())
    }

    // -- the state of the connection -----------------------------------------
    /// Once connected, after every change, and with every new list of devices.
    pub fn sync(&mut self, ip: &str, rows: &[Device], api: Option<&Control>, shields: bool) {
        let ipv6 = rows.iter().find(|d| d.ip == ip).map(|d| d.ipv6.clone()).unwrap_or_default();
        if (self.ip.as_str(), &self.ipv6) != (ip, &ipv6) {
            self.close();
            (self.ip, self.ipv6) = (ip.into(), ipv6);
        }
        self.user = api.map(Control::username).unwrap_or_default();
        *lock(&self.names) = rows.to_vec();
        self.set_certificate(rows);
        self.open_doors();
        self.set_routes(rows, api, shields);
        self.set_names(rows);
        self.open_firewall(shields);
        self.look_for_update();
    }
    /// The adapter is gone, and with it the address.
    pub fn close(&mut self) {
        self.doors.clear();
        (self.drive, self.panel, self.router) = (None, None, None);
        self.close_ssh();
        *lock(&self.ssh_rules) = false.into();
        self.provide.clear();
        self.via.clear();
        self.apps.clear();
        self.connector.set(&[]);
        self.revision = None;
        self.subnet_state = "off";
        if std::mem::take(&mut self.hosts) {
            names::write(Path::new(names::FILE), None, "");
        }
        self.listed.clear();
        if std::mem::take(&mut self.opened) != Default::default() {
            firewall::open_ports(&[], &[]);
        }
        self.problems.clear();
        self.ip.clear();
    }
    pub fn note(&mut self, name: &'static str, problem: Option<String>) {
        match problem {
            Some(text) => self.problems.insert(name, text),
            None => self.problems.remove(name),
        };
    }
    fn set_names(&mut self, rows: &[Device]) {
        let wanted = self.on("accept-dns");
        self.listed = names::list(rows);
        // The whole names of certificates, and sites behind other devices.
        self.listed.extend(rows.iter().filter(|d| !d.cert_name.is_empty() && address(&d.ip)).map(|d| (d.cert_name.clone(), d.ip.clone())));
        self.listed.extend(self.apps.iter().flat_map(|a| a.ips.iter().map(|ip| (a.domain.clone(), ip.to_string()))));
        let path = Path::new(names::FILE);
        let done = if wanted {
            self.hosts = true;
            let all = [&self.listed[..], &names::numbered(rows, &self.listed)].concat();
            names::write(path, Some(&all), &crate::api::host_name())
        } else {
            !std::mem::take(&mut self.hosts) || names::write(path, None, "")
        };
        self.note("accept-dns", (!done).then(|| L("无法写入 /etc/hosts，设备名不能解析。", "Could not write /etc/hosts. Device names do not work.").into()));
    }
    fn set_certificate(&mut self, rows: &[Device]) {
        let mut now = lock(&self.certificate);
        if !lock(&self.config).values().any(|row| row["tls"] == true) {
            *now = None;
            return;
        }
        let names = names::own(rows, &self.ip);
        let public = rows.iter().find(|d| d.ip == self.ip).map(|d| d.cert_name.as_str()).and_then(|n| Some((n, self.store.load(n)?)));
        if !now.as_ref().is_some_and(|c| c.fits(&names, public.as_ref().map(|p| p.0))) {
            let saved = text::read(&self.folder, "serve-cert", 1 << 16);
            *now = tls::Identity::load(saved.as_deref(), &names, public)
                .filter(|(_, new)| new.is_none() || text::write(&self.folder, "serve-cert", new.as_deref())).map(|(one, _)| one);
        }
    }
    fn addresses(&self) -> Vec<IpAddr> {
        [&self.ip, &self.ipv6].into_iter().filter_map(|ip| ip.parse().ok()).collect()
    }
    fn open_doors(&mut self) {
        let ips = self.addresses();
        let ports: Vec<u16> = lock(&self.config).keys().filter_map(|p| p.parse().ok()).collect();
        self.doors.retain(|p, _| ports.contains(p));
        let mut failed = Vec::new();
        for port in ports {
            if self.doors.contains_key(&port) {
                continue;
            }
            let (config, names, certificate, user) = (self.config.clone(), self.names.clone(), self.certificate.clone(), self.user.clone());
            match Door::open(&ips, port, self.friends.clone(), move |link| serve::door(link, port, &config, &names, &certificate, &user)) {
                Ok(door) => drop(self.doors.insert(port, door)),
                Err(e) => failed.push(in_use(port, &e)),
            }
        }
        self.note("serve", (!failed.is_empty()).then(|| failed.join(" ")));
        let mut problem = None;
        if drive::shares(&self.folder).is_empty() {
            self.drive = None;
        } else if self.drive.is_none() {
            let folder = self.folder.clone();
            match Door::open(&ips, drive::PORT, self.friends.clone(), move |link| drive::door(link, &folder)) {
                Ok(door) => self.drive = Some(door),
                Err(e) => problem = Some(in_use(drive::PORT, &e)),
            }
        }
        self.note("drive", problem);
        let mut problem = None;
        if !self.on("webclient") {
            self.panel = None;
        } else if self.panel.is_none() {
            match Door::open(&ips, panel::PORT, self.friends.clone(), |link| panel::door(link, None, true)) {
                Ok(door) => self.panel = Some(door),
                Err(e) => problem = Some(in_use(panel::PORT, &e)),
            }
        }
        self.note("webclient", problem);
        if !self.on("ssh") {
            self.close_ssh();
            self.note("ssh", None);
        } else if self.ssh.is_none() {
            let open = |port| {
                let (folder, rules) = (self.folder.clone(), self.ssh_rules.clone());
                Door::open(&ips, port, self.friends.clone(), move |link| {
                    let rules = lock(&rules).clone();
                    sshd::door(link, &folder, &rules)
                })
            };
            let (door, moved) = match open(22) {
                Ok(door) => (Ok(door), false),
                Err(_) => (open(sshd::PORT), true),
            };
            let problem = match door {
                Err(e) => Some(in_use(sshd::PORT, &e)),
                Ok(_) if moved && !firewall::redirect_ssh(sshd::PORT) => Some(L("22 端口已被系统的 SSH 占用，且没有可用的防火墙。请安装 nftables 或 iptables，并使用 --netfilter-mode=on。",
                    "The SSH server of the system uses port 22 and there is no usable firewall. Install nftables or iptables, and use --netfilter-mode=on.").into()),
                Ok(door) => {
                    self.ssh = Some((door, moved));
                    None
                }
            };
            self.note("ssh", problem);
        }
    }
    fn close_ssh(&mut self) {
        if self.ssh.take().is_some_and(|s| s.1) {
            firewall::restore_ssh();
        }
    }
    fn open_firewall(&mut self, shields: bool) {
        let mut tcp = vec![peer::PORT];
        tcp.extend(self.doors.keys());
        tcp.extend(self.drive.is_some().then_some(drive::PORT));
        tcp.extend(self.panel.is_some().then_some(panel::PORT));
        tcp.extend(self.ssh.as_ref().map(|s| if s.1 { sshd::PORT } else { 22 }));
        let udp = Vec::from_iter(self.router.is_some().then_some(route::PORT));
        // With the shields up nothing may be opened, and their rules might come later.
        let wanted = if shields { Default::default() } else { (tcp, udp) };
        if wanted != self.opened {
            firewall::open_ports(&wanted.0, &wanted.1);
            self.opened = wanted;
        }
    }
    fn set_routes(&mut self, rows: &[Device], api: Option<&Control>, shields: bool) {
        if std::mem::take(&mut self.routes_unclean) {
            route::clean();
        }
        let (offered, accept) = (self.offered(), self.on("accept-routes"));
        let sites = if shields { Vec::new() } else { self.sites() };
        self.connector.set(&sites);
        let posture = self.on("report-posture").then(serial).flatten();
        self.note("report-posture", (self.on("report-posture") && posture.is_none())
            .then(|| L("这台电脑没有可读取的序列号。", "This computer has no serial number that can be read.").into()));
        // The same answer has the rules for ssh.
        let idle = offered.is_empty() && sites.is_empty() && !accept && !self.on("ssh") && posture.is_none();
        let me = rows.iter().find(|d| d.ip == self.ip);
        // Once more after the last setting was turned off, so that the server forgets it.
        if idle && self.revision.is_none() {
            (self.router, self.subnet_state) = (None, "off");
            return self.note("routes", None);
        }
        let last = idle;
        let (Some(api), Some(me)) = (api, me) else { return };
        let mut problem = None;
        // The second time tells the server at once what the first answer changed.
        for _ in 0..2 {
            let state = if shields || last { "off" } else { self.subnet_state };
            let body = json!({"deviceId": me.id, "revision": self.revision, "exitSupported": false, "subnetSupported": true,
                              "exitState": "unsupported", "subnetState": state, "advertise": offered, "posture": posture, "apps": self.connector.list()});
            let reply = match api.call("tunnel/routes", Some(&body), true) {
                Ok(reply) => reply,
                // The last answer stays in use. Approvals end with the account or connection anyway.
                Err(_) => return,
            };
            let list = |key: &str| reply[key].as_array().cloned().unwrap_or_default();
            *lock(&self.ssh_rules) = reply["ssh"].clone();
            self.refused = list("refused").iter().filter_map(|v| v.as_str().map(Into::into)).collect();
            self.provide = list("subnets").iter().filter_map(|v| v.as_str()).filter(|v| offered.iter().any(|o| o == v)).filter_map(Net::parse).collect();
            self.via = list("peers").iter().filter(|_| accept)
                .filter_map(|v| Some((Net::parse(v["cidr"].as_str()?)?, v["ip"].as_str().filter(|ip| address(ip))?.parse().ok()?))).collect();
            self.apps = if accept { apps::read(&reply, &sites, HOST) } else { Vec::new() };
            let revision = reply["revision"].as_str().map(Into::into);
            problem = self.apply_routes(shields);
            let state = if problem.is_some() { "failed" } else if shields || offered.is_empty() { "off" } else if self.provide.is_empty() { "waiting" } else { "on" };
            let same = self.revision == revision && self.subnet_state == state;
            (self.revision, self.subnet_state) = (revision, state);
            if same || last {
                break;
            }
        }
        if last {
            self.revision = None;
        }
        self.note("routes", problem);
    }
    fn apply_routes(&mut self, shields: bool) -> Option<String> {
        let mut provide = if shields { Vec::new() } else { self.provide.clone() };
        provide.extend(self.connector.nets().into_iter().filter_map(Net::site));
        let mut via = self.via.clone();
        via.extend(apps::ways(&self.apps).into_iter().filter_map(|(net, ip)| Some((Net::site(net)?, ip))));
        let Ok(me) = self.ip.parse() else { return None };
        if provide.is_empty() && via.is_empty() {
            self.router = None;
            return None;
        }
        let plan = Plan { me, provide, via, hide: self.on("snat-subnet-routes"), stateful: self.on("stateful-filtering") };
        let failed = || L("无法设置子网路由。需要 iproute2，以及 iptables 或 nftables。", "Could not set up the subnets. This needs iproute2, and iptables or nftables.").to_string();
        if let Some(router) = self.router.as_mut().filter(|r| r.me() == me) {
            if router.change(&plan) {
                return None;
            }
        }
        self.router = None;
        match Router::open(plan, self.friends.clone()) {
            Ok(router) => {
                self.router = Some(router);
                None
            }
            Err(e) => {
                route::clean();
                Some(format!("{} ({e})", failed()))
            }
        }
    }
    /// Once a day. Only the version number is read.
    fn look_for_update(&self) {
        let last = text::read(&self.folder, "check.stamp", 20).and_then(|v| v.parse().ok()).unwrap_or(0);
        let known = !matches!(&*lock(&self.latest), None);
        if !self.on("update-check") || known && (0..86400).contains(&(text::wall() - last)) {
            return;
        }
        if !text::write(&self.folder, "check.stamp", Some(&text::wall().to_string())) {
            return;
        }
        let latest = self.latest.clone();
        *lock(&latest) = Some(VERSION.into());
        thread::spawn(move || {
            if let Some(Some(found)) = latest_release(Default::default()) {
                *lock(&latest) = Some(found);
            }
        });
    }

    // -- commands ------------------------------------------------------------
    pub fn serve(&mut self, request: &Value, uid: u32) -> Result<(), String> {
        let mut config = lock(&self.config).clone();
        serve::change(&mut config, request, Some(uid))?;
        // An entry that ends with its command must not return after a restart.
        if request["hold"] != true && !text::write(&self.folder, "serve", Some(&Value::from(config.clone()).to_string())) {
            return Err(L("无法保存设置。", "Could not save the setting.").into());
        }
        *lock(&self.config) = config;
        Ok(())
    }
    /// None removes the port.
    pub fn put_back(&mut self, port: &str, before: Value) -> bool {
        let mut config = lock(&self.config);
        if before.is_null() {
            config.remove(port);
        } else {
            config.insert(port.into(), before);
        }
        text::write(&self.folder, "serve", Some(&Value::from(config.clone()).to_string()))
    }
    pub fn share(&mut self, request: &Value, uid: u32) -> Result<(), String> {
        let mut shares = drive::shares(&self.folder);
        shared::change(&mut shares, request, Some(uid))?;
        self.save_shares(shares)
    }
    fn save_shares(&self, shares: shared::Shares) -> Result<(), String> {
        let raw = (!shares.is_empty()).then(|| Value::from(shares).to_string());
        if text::write(&self.folder, "drive", raw.as_deref()) { Ok(()) } else { Err(L("无法保存设置。", "Could not save the setting.").into()) }
    }
    /// The lists "serve" and "drive" as the user center shows them.
    pub fn items(&self, name: &str) -> Vec<Value> {
        if name == "serve" { serve::list(&lock(&self.config)) } else { shared::items(&drive::shares(&self.folder)) }
    }
    /// What such a list from the user center would open.
    pub fn added(&self, name: &str, wanted: &[Value]) -> Vec<String> {
        if name == "serve" { serve::added(&lock(&self.config), wanted) } else { shared::added(&drive::shares(&self.folder), wanted) }
    }
    /// uid is the user who reads the new folders.
    pub fn take(&mut self, name: &str, wanted: &[Value], uid: u32) -> Result<(), String> {
        if name == "drive" {
            return self.save_shares(shared::wanted(&drive::shares(&self.folder), wanted, Some(uid))?);
        }
        let config = serve::wanted(&lock(&self.config), wanted, Some(uid))?;
        if !text::write(&self.folder, "serve", Some(&Value::from(config.clone()).to_string())) {
            return Err(L("无法保存设置。", "Could not save the setting.").into());
        }
        *lock(&self.config) = config;
        Ok(())
    }
    pub fn status(&self) -> Value {
        let approved = |cidr: &str| self.provide.iter().any(|n| n.to_string() == cidr);
        let routes: Vec<_> = self.offered().iter().map(|c| {
            let state = if self.refused.contains(c) { "refused" } else if approved(c) { "on" } else { "waiting" };
            json!({"cidr": c, "state": state})
        }).collect();
        let mut all = json!({"routes": routes, "via": self.via.iter().map(|(n, ip)| json!({"cidr": n.to_string(), "ip": ip.to_string()})).collect::<Vec<_>>(),
            "names": self.listed.iter().map(|(n, ip)| json!({"name": n, "ip": ip})).collect::<Vec<_>>(),
            "serve": Value::from(lock(&self.config).clone()), "drive": Value::from(drive::shares(&self.folder)),
            "problems": self.problems, "policy": self.policy, "policy_error": self.policy_error});
        for (name, _) in SWITCHES {
            all[name] = self.on(name).into();
        }
        all["netfilter-mode"] = self.netfilter().into();
        all["certificate"] = lock(&self.certificate).as_ref().map_or(Value::Null, |c| json!({"names": c.names, "sha256": c.fingerprint}));
        all["advertise-connector"] = self.sites().into();
        all["apps"] = json!({"own": self.connector.list(), "used": self.apps.iter().map(|a| json!({"domain": a.domain, "ips": a.ips.iter().map(ToString::to_string).collect::<Vec<_>>(), "ip": a.via.to_string()})).collect::<Vec<_>>()});
        let latest = lock(&self.latest).clone().filter(|v| v != VERSION);
        all["update"] = latest.map_or(Value::Null, Into::into);
        all
    }
    pub fn problem(&self, names: &[&str]) -> Option<String> {
        names.iter().find_map(|n| self.problems.get(n).cloned())
    }
}
