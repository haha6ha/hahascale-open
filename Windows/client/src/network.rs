//! Device names and private subnets, for one account. The runtime carries the packets,
//! the adapter helper only gets the routes. Nothing is shared before the user center approved it.
use crate::{
    adapter::Setup,
    app::*,
    engine::Command,
    exit::address,
    json::{object, Json},
    link::{flow, peer, Tag},
    session::Session,
    sys::lock,
    win::Ui,
};
use hahascale_runtime::{names::Names, subnet::Net};
use std::{collections::BTreeMap, net::IpAddr, sync::Arc};
use windows_sys::Win32::System::SystemInformation::GetSystemFirmwareTable;

/// Name and default of each switch.
const SWITCHES: [(&str, bool); 4] = [("accept-dns", true), ("accept-routes", false), ("report-posture", false), ("ssh", false)];

#[derive(Default)]
pub struct Network {
    account: String,
    values: Json,
    // What the server said last, and what it knows of this device.
    revision: Option<String>,
    state: &'static str,
    provide: Vec<Net>,
    /// Sites behind other devices need a way too, and their names.
    sites: Vec<Net>,
    whole: Vec<String>,
    via: Vec<(Net, u16)>,
    refused: Vec<String>,
    asking: bool,
    // What the adapter with this number has.
    wired: Option<(u64, Setup)>,
    wiring: bool,
    failed: bool,
}
impl Network {
    pub fn on(&self, name: &str) -> bool {
        let standard = SWITCHES.iter().any(|s| s.0 == name && s.1);
        self.values.get(name).bool().unwrap_or(standard)
    }
    pub fn offered(&self) -> Vec<Net> {
        self.values.items("advertise-routes").iter().filter_map(|v| Net::parse(v.text()?)).collect()
    }
    pub fn setup(&self) -> Setup {
        let mut nets: Vec<Net> = self.via.iter().map(|v| v.0).collect();
        nets.dedup();
        nets.extend(&self.sites);
        let names = self.on("accept-dns");
        Setup { names, nets, whole: if names { self.whole.clone() } else { Vec::new() } }
    }
    pub fn wired(&mut self, id: u64, setup: Setup, done: bool) {
        (self.wired, self.failed) = (Some((id, setup)), !done);
    }
    /// A new connection starts without the answers of the last one.
    pub fn fresh(&mut self) {
        (self.revision, self.state) = (None, "off");
        self.provide.clear();
        self.sites.clear();
        self.whole.clear();
        self.via.clear();
        self.refused.clear();
    }
    fn answered(&mut self, reply: &Json, shields: bool) -> bool {
        let offered = self.offered();
        let nets = |key: &str| reply.items(key).iter().filter_map(|v| Net::parse(v.text()?)).collect::<Vec<_>>();
        self.provide = nets("subnets").into_iter().filter(|n| !shields && offered.contains(n)).collect();
        let row = |v: &Json| Some((Net::parse(v.str("cidr"))?, Some(v.str("ip")).filter(|ip| address(ip)).and_then(peer)?));
        // Our own network needs no way through another device.
        self.via = reply.items("peers").iter().filter_map(row).filter(|v| self.on("accept-routes") && !offered.contains(&v.0)).collect();
        self.refused = reply.items("refused").iter().filter_map(|v| v.text().map(Into::into)).collect();
        let state = if shields || offered.is_empty() { "off" } else if self.provide.is_empty() { "waiting" } else { "on" };
        let revision = reply.get("revision").text().map(str::to_owned);
        let same = self.revision == revision && self.state == state;
        (self.revision, self.state) = (revision, state);
        same
    }
}

impl App {
    /// The saved settings belong to the account of this session.
    fn attach_network(&mut self) -> bool {
        let Some(binding) = self.session.as_ref().and_then(|s| s.binding()) else { return false };
        let account = binding.split('/').next().unwrap_or_default();
        if self.network.account != account {
            self.network = Network { account: account.into(), values: self.store.network(account), state: "off", wired: self.network.wired.take(), ..Default::default() };
        }
        true
    }
    pub fn network_values(&mut self) -> Vec<(&'static str, Json)> {
        self.attach_network();
        let nets: Vec<Json> = self.network.offered().iter().map(|n| n.to_string().into()).collect();
        SWITCHES.iter().map(|s| (s.0, self.network.on(s.0).into())).chain([("advertise-routes", nets.into())]).collect()
    }
    /// For the command line: approved subnets, those of others, and problems.
    pub fn network_state(&self) -> Json {
        let v = &self.network;
        let nets = |list: Vec<Net>| list.iter().map(|n| n.to_string().into()).collect::<Vec<Json>>();
        object([
            ("offered", nets(v.offered()).into()),
            ("shared", nets(v.provide.clone()).into()),
            ("used", nets(v.via.iter().map(|v| v.0).collect()).into()),
            ("refused", v.refused.iter().map(|v| v.as_str().into()).collect::<Vec<Json>>().into()),
            ("failed", (v.failed && self.tun.is_some()).into()),
        ])
    }
    pub fn save_network(&mut self, name: &str, value: Json) -> bool {
        if !self.attach_network() {
            return false;
        }
        let mut values = if self.network.values.is_null() { object([]) } else { self.network.values.clone() };
        values.set(name, value);
        if !self.store.save_network(&self.network.account, &values) {
            return false;
        }
        self.network.values = values;
        true
    }
    /// The tunnel and the adapter follow the settings and the last answer.
    fn use_network(&mut self) {
        let station = self.station();
        let mut whole: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
        for (name, ip) in station.as_ref().map(|s| s.names(&self.station_rows())).unwrap_or_default() {
            whole.entry(name).or_default().push(ip.into());
        }
        self.network.whole = whole.keys().cloned().collect();
        let names = self.network.on("accept-dns").then(|| {
            let rows = self.devices.iter().filter(|d| address(&d.ip));
            let ips = |d: &crate::exit::Device| [&d.ip, &d.ipv6].iter().filter_map(|v| v.parse::<IpAddr>().ok()).collect();
            Names::new(&rows.map(|d| (d.name.clone(), ips(d))).collect::<Vec<_>>()).with_whole(whole)
        });
        let (mut provide, mut via) = (self.network.provide.clone(), self.network.via.clone());
        let (given, ways) = station.map(|s| s.nets()).unwrap_or_default();
        provide.extend(given);
        self.network.sites = ways.iter().map(|w| w.0).collect();
        via.extend(ways);
        if self.send(Command::Subnets(provide, via)) && self.send(Command::Names(names)) {
            self.wire();
        }
    }
    fn wire(&mut self) {
        let setup = self.network.setup();
        let Some(t) = self.tun.clone().filter(|t| !self.network.wiring && self.network.wired != Some((t.id, setup.clone()))) else { return };
        self.network.wiring = true;
        flow(&self.ui, move |ui| {
            let done = t.broker.setup(&setup).is_ok();
            ui.call(move |a| {
                a.network.wiring = false;
                a.network.wired(t.id, setup, done);
                // It may have changed again meanwhile.
                a.wire();
            })
        });
    }
    /// Tells the server what this device shares, within its lease of 30 seconds.
    pub fn sync_network(&mut self) {
        let me = self.devices.iter().find(|d| d.ip == self.my_ip).map(|d| d.id.clone());
        let (Some(s), Some(id), true) = (self.session.clone(), me, self.attach_network()) else { return };
        if self.network.asking || self.paused || self.working || self.closing {
            return;
        }
        self.use_network();
        self.network.asking = true;
        let tag = self.tag();
        flow(&self.ui, move |ui| {
            let posture = if ui.call(|a| a.network.on("report-posture"))? { serial() } else { None };
            // The second time tells the server at once what the first answer changed.
            for _ in 0..2 {
                if !ask(ui, &s, &tag, &id, posture.as_deref())? {
                    break;
                }
            }
            ui.call(|a| a.network.asking = false)
        });
    }
}
/// Whether the server should hear about the result.
fn ask(ui: &Ui, s: &Arc<Session>, tag: &Tag, id: &str, posture: Option<&str>) -> Option<bool> {
    let station = s.station();
    let sites = match &station {
        Some(station) => {
            let shields = ui.call(|a| a.store.shields())?;
            station.sites(shields)
        }
        None => Vec::new(),
    };
    let connects = station.as_ref().is_some_and(|s| s.connects());
    let sites: Vec<Json> = sites.iter().map(crate::offers::to_json).collect();
    let (t, id, posture) = (tag.clone(), id.to_owned(), posture.map_or(Json::Null, Into::into));
    let body = ui.call(move |a| {
        let (n, shields) = (&a.network, a.store.shields());
        let offered: Vec<Json> = n.offered().iter().map(|n| n.to_string().into()).collect();
        let idle = offered.is_empty() && !n.on("accept-routes") && posture.is_null() && !connects && !n.on("ssh");
        // Once more after the last setting was turned off, so that the server forgets it.
        (a.still(&t) && !(idle && n.revision.is_none())).then(|| {
            let body = object([
                ("deviceId", id.into()),
                ("revision", n.revision.as_deref().map_or(Json::Null, Into::into)),
                ("exitSupported", false.into()),
                ("subnetSupported", true.into()),
                ("exitState", "unsupported".into()),
                ("subnetState", if shields || idle { "off" } else { n.state }.into()),
                ("advertise", offered.into()),
                ("posture", posture),
                ("apps", sites.into()),
            ]);
            (body, idle, shields, n.on("accept-routes"))
        })
    })?;
    let Some((body, last, shields, accept)) = body else { return Some(false) };
    // The last answer stays in use. Approvals end with the account or connection anyway.
    let Ok(reply) = s.report_routes(&body) else { return Some(false) };
    if let Some(station) = &station {
        station.answered(&crate::offers::to_value(&reply), accept && !last);
    }
    let t = tag.clone();
    ui.call(move |a| {
        if !a.still(&t) {
            return false;
        }
        let same = a.network.answered(&reply, shields);
        *lock(&a.ssh_rules) = if last { false.into() } else { crate::offers::to_value(reply.get("ssh")) };
        if last {
            a.network.fresh();
        }
        a.use_network();
        a.dirty = true;
        !same && !last
    })
}

/// The number on the case, if the maker stored one.
fn serial() -> Option<String> {
    const RSMB: u32 = u32::from_be_bytes(*b"RSMB");
    let mut data = vec![0u8; 256 * 1024];
    // SAFETY: a buffer of the given size.
    let n = unsafe { GetSystemFirmwareTable(RSMB, 0, data.as_mut_ptr().cast(), data.len() as u32) } as usize;
    // Eight bytes about the version and length come first.
    serial_in(data.get(8..n)?)
}
fn serial_in(mut table: &[u8]) -> Option<String> {
    while table.len() > 4 && table[1] >= 4 {
        let (kind, size) = (table[0], table[1] as usize);
        let strings = table.get(size..)?;
        let end = strings.windows(2).position(|w| w == [0, 0])?;
        if kind == 1 {
            let index = (*table[..size].get(7)? as usize).checked_sub(1)?;
            let value = String::from_utf8_lossy(strings[..end].split(|b| *b == 0).nth(index)?).trim().to_owned();
            let filler = ["", "none", "0", "default string", "not specified", "system serial number", "to be filled by o.e.m.", "not applicable"];
            let good = !filler.contains(&value.to_lowercase().as_str()) && value.len() <= 100 && value.bytes().all(|b| (0x20..0x7f).contains(&b));
            return good.then_some(value);
        }
        table = &strings[end + 2..];
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    fn net(v: &str) -> Net {
        Net::parse(v).unwrap()
    }
    #[test]
    fn only_approved_and_wanted_subnets_are_used() {
        let mut n = Network { state: "off", ..Default::default() };
        assert!(n.on("accept-dns") && !n.on("accept-routes") && !n.on("report-posture"));
        let reply = Json::parse(r#"{"revision":"r","subnets":["192.168.1.0/24","192.168.9.0/24"],"refused":[],
            "peers":[{"cidr":"10.0.5.0/24","ip":"10.203.0.4"},{"cidr":"8.8.8.0/24","ip":"10.203.0.4"},{"cidr":"10.0.6.0/24","ip":"1.2.3.4"}]}"#).unwrap();
        n.answered(&reply, false);
        assert!(n.provide.is_empty() && n.via.is_empty() && n.state == "off");
        n.values = Json::parse(r#"{"accept-dns":false,"accept-routes":true,"advertise-routes":["192.168.1.0/24"]}"#).unwrap();
        assert!(!n.answered(&reply, false));
        assert_eq!((n.provide.clone(), n.via.clone(), n.state), (vec![net("192.168.1.0/24")], vec![(net("10.0.5.0/24"), 4)], "on"));
        assert!(n.answered(&reply, false) && n.setup() == Setup { names: false, nets: vec![net("10.0.5.0/24")], whole: vec![] });
        n.answered(&reply, true);
        assert!(n.provide.is_empty() && n.state == "off");
    }
    #[test]
    fn reads_the_serial_number() {
        let table = |s: &str| {
            let mut t = vec![0, 5, 0, 0, 1];
            t.extend(b"Maker\0\0");
            t.extend([1, 8, 1, 0, 1, 2, 3, 3]);
            t.extend(format!("A\0B\0{s}\0\0").bytes());
            t.extend([127, 4, 0, 0, 0, 0]);
            t
        };
        assert_eq!(serial_in(&table("PF-1 23")).as_deref(), Some("PF-1 23"));
        assert_eq!(serial_in(&table("To be filled by O.E.M.")), None);
        assert_eq!(serial_in(&[1, 8, 0]), None);
        let _ = serial();
    }
}
