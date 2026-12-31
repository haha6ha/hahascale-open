//! What this device offers to the others and what protects it, for the account of this session:
//! shared ports and folders, app connectors, the public certificate and the lock.
//! The work is done in Native/Serve. This joins it with the window and the tunnel.
use crate::{
    app::*,
    engine::Command,
    exit::address,
    json::Json,
    lang::english,
    link::flow,
    session::Session,
    sshd,
    sys::lock,
};
use hahascale_serve::{lock::short, station::{Row, Station}};
use serde_json::{json, Value};
use std::sync::Arc;

pub fn to_value(v: &Json) -> Value {
    serde_json::from_str(&v.to_string()).unwrap_or_default()
}
pub fn to_json(v: &Value) -> Json {
    Json::parse(&v.to_string()).unwrap_or_default()
}
/// Lists that replace the one of this device. Every new entry is confirmed here.
pub const LISTS: [&str; 2] = ["drive", "serve"];

impl App {
    pub fn station(&self) -> Option<Arc<Station>> {
        self.session.as_ref()?.station()
    }
    pub fn station_rows(&self) -> Vec<Row> {
        let user = self.session.as_ref().map(|s| s.username()).unwrap_or_default();
        let row = |d: &crate::exit::Device| Row {
            id: d.id.clone(),
            name: d.name.clone(),
            ip: d.ip.clone(),
            ipv6: d.ipv6.clone(),
            user: user.clone(),
            cert_name: d.meta.str("certName").into(),
        };
        self.devices.iter().filter(|d| address(&d.ip)).map(row).collect()
    }
    /// After each list, and after a change here.
    pub fn sync_station(&mut self) {
        let (Some(s), Some(station)) = (self.session.clone(), self.station()) else { return };
        station.devices(&self.station_rows(), &self.my_ip);
        let (mut ports, pages) = (station.host.ports(), station.host.serve());
        if self.network.on("ssh") {
            ports.push(sshd::PORT);
        }
        let (people, rules, session) = (station.host.people.clone(), self.ssh_rules.clone(), s.clone());
        let serve = move |link, port, slot| {
            if port != sshd::PORT {
                return pages(link, port, slot);
            }
            let (from, rules) = (lock(&people).get(&slot).map(|w| w.from.clone()), lock(&rules).clone());
            let session = session.clone();
            std::thread::spawn(move || {
                if let (Some(from), Some(key)) = (from, session.ssh_key()) {
                    sshd::door(link, &from, &key, &rules);
                }
            });
        };
        self.send(Command::Doors(ports, Arc::new(serve)));
        if self.paused || self.working || self.closing {
            return;
        }
        let (order, ui) = (s.clone(), self.ui.clone());
        station.renew(move |path, body| order.ask_server(path, body), move || {
            ui.call(|a| a.sync_station());
        });
        let mark = self.devices.iter().find(|d| d.ip == self.my_ip).map(|d| d.meta.str("lock").to_owned()).unwrap_or_default();
        flow(&self.ui, move |ui| {
            if station.check_lock(&caller(&s), &mark) {
                ui.call(|a| a.use_lock())?;
            }
            Some(())
        });
    }
    pub fn use_lock(&mut self) {
        if let Some(station) = self.station() {
            self.send(Command::Lock(station.signed()));
            self.ask_unsigned();
        }
    }
    /// A signing device asks its user about each new device once per start.
    pub fn ask_unsigned(&mut self) {
        if self.asking() || self.closing || self.paused {
            return;
        }
        let Some(d) = self.station().and_then(|s| s.unsigned().into_iter().find(|d| !self.unsigned_seen.contains(&d.key))) else { return };
        self.unsigned_seen.insert(d.key.clone());
        let (name, ip, code) = (d.name.clone(), d.ip.clone(), short(&d.key));
        let question = if english() {
            format!("The device “{name}” ({ip}) wants to join. The lock keeps it out until you sign it.\nKey: {code}\nCompare the key with hahascale lock status on that device. Sign it?")
        } else {
            format!("新设备“{name}”（{ip}）想要加入。设备锁已开启，签名前它不能与其他设备通信。\n密钥：{code}\n请与那台设备上 hahascale lock status 显示的密钥核对。是否签名？")
        };
        self.ask_either(
            question,
            move |a| {
                let request = json!({"do": "sign", "target": d.id, "key": d.key});
                let Some(s) = a.session.clone() else { return };
                flow(&a.ui, move |ui| {
                    let result = act(&s, &request);
                    ui.call(move |a| {
                        if let Err(e) = result {
                            a.say(e);
                        }
                        a.use_lock();
                        a.refresh_devices();
                    })
                });
            },
            |a| a.ask_unsigned(),
        );
    }
}
pub fn caller(s: &Arc<Session>) -> impl Fn(&str, &Value) -> Result<Value, String> {
    let s = s.clone();
    move |path, body| s.ask_server(path, body)
}
fn offline() -> String {
    crate::lang::l("尚未连接。先运行 hahascale up。", "Not connected. Run hahascale up first.").into()
}
/// A command of "lock". Not on the thread of the window.
pub fn act(s: &Arc<Session>, request: &Value) -> Result<Value, String> {
    let (station, key) = (s.station().ok_or_else(offline)?, s.own_key().ok_or_else(offline)?);
    station.act(&caller(s), &key, request)
}
