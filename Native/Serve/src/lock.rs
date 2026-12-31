//! The lock of an account: with it, devices accept only devices that one of the signing devices signed.
//! The server passes the signed records on, but it cannot add a device by itself. The first records that
//! this device sees are kept, and only what follows from them with a valid signature is believed later.
use crate::{say, text::{hex, random, L}};
use ring::{
    digest::{digest, SHA256},
    signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519},
};
use serde_json::{json, Value};
use std::collections::HashMap;

/// A request to the server: path below /api/ and body. The error is for the user.
pub type Call<'a> = &'a dyn Fn(&str, &Value) -> Result<Value, String>;
const PATH: &str = "tunnel/lock";
/// Signatures in one request.
const BATCH: usize = 64;
const SECRETS: usize = 3;

fn bytes<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != 2 * N || !value.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        return None;
    }
    let mut out = [0; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&value[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}
fn sha256(data: &[u8]) -> String {
    hex(digest(&SHA256, data).as_ref())
}
fn valid(text: &str, by: &str, signature: &str) -> bool {
    let (Some(key), Some(signature)) = (bytes::<32>(by), bytes::<64>(signature)) else { return false };
    UnparsedPublicKey::new(&ED25519, key).verify(text.as_bytes(), &signature).is_ok()
}
fn device_text(id: &str, key: &str) -> String {
    format!("hahascale lock device\n{id}\n{key}\n")
}
/// For a person to compare: the first 80 bits of a key.
pub fn short(key: &str) -> String {
    key.as_bytes().chunks(4).take(5).map(String::from_utf8_lossy).collect::<Vec<_>>().join(" ")
}

/// The same form as on the server.
#[derive(Clone, Default)]
struct Record {
    number: u32,
    before: String,
    signers: Vec<String>,
    off: Vec<String>,
    open: Option<String>,
    body: String,
    by: String,
    signature: String,
}
impl Record {
    fn read(text: &str) -> Option<Self> {
        if text.len() > 8192 || !text.ends_with('\n') || !text.bytes().all(|b| b == b'\n' || (b' '..=b'~').contains(&b)) {
            return None;
        }
        let mut new = Self::default();
        let mut lines = text.split_inclusive('\n');
        if lines.next() != Some("hahascale lock 1\n") {
            return None;
        }
        let number = lines.next()?.trim_end();
        new.number = number.parse().ok().filter(|n: &u32| *n < 1000 && n.to_string() == number)?;
        new.before = lines.next()?.trim_end().into();
        let mut size = text.len();
        for line in lines {
            if !new.by.is_empty() {
                return None;
            }
            let (word, value) = line.strip_suffix('\n')?.split_once(' ')?;
            if word == "by" {
                let (by, signature) = value.split_once(' ')?;
                (new.by, new.signature) = (by.into(), signature.into());
                size -= line.len();
                continue;
            }
            bytes::<32>(value)?;
            match word {
                "signer" => new.signers.push(value.into()),
                "off" => new.off.push(value.into()),
                "open" if new.open.is_none() => new.open = Some(value.into()),
                _ => return None,
            }
        }
        new.body = text[..size].into();
        (new.signers.len() <= 16 && new.off.len() <= 10 && (new.open.is_some() || !new.signers.is_empty())).then_some(new)
    }
    fn hash(&self) -> String {
        sha256(self.body.as_bytes())
    }
    fn follows(&self, last: Option<&Record>) -> bool {
        let place = last.map_or((0, "-".into()), |l| (l.number + 1, l.hash()));
        if (self.number, &self.before) != (place.0, &place.1) {
            return false;
        }
        let locked = last.filter(|l| l.open.is_none());
        if let Some(secret) = &self.open {
            let fits = |l: &Record| bytes::<32>(secret).is_some_and(|raw| l.off.contains(&sha256(&raw)));
            return locked.is_some_and(fits) && self.signers.is_empty() && self.off.is_empty();
        }
        locked.unwrap_or(self).signers.contains(&self.by) && valid(&self.body, &self.by, &self.signature)
    }
    fn write(last: Option<&Record>, signers: &[String], off: &[String], key: &Signer) -> String {
        let (number, before) = last.map_or((0, "-".into()), |l| (l.number + 1, l.hash()));
        let mut body = format!("hahascale lock 1\n{number}\n{before}\n");
        signers.iter().for_each(|s| body += &format!("signer {s}\n"));
        off.iter().for_each(|h| body += &format!("off {h}\n"));
        let signature = key.sign(&body);
        body + &format!("by {} {signature}\n", key.public())
    }
}

/// Signs devices and changes of the lock. The secret stays on this device.
pub struct Signer(Ed25519KeyPair);
impl Signer {
    pub fn new(secret: &[u8; 32]) -> Option<Self> {
        Ed25519KeyPair::from_seed_unchecked(secret).ok().map(Self)
    }
    pub fn public(&self) -> String {
        hex(self.0.public_key().as_ref())
    }
    fn sign(&self, text: &str) -> String {
        hex(self.0.sign(text.as_bytes()).as_ref())
    }
    fn device(&self, id: &str, key: &str) -> Value {
        json!({"id": id, "key": key, "by": self.public(), "sig": self.sign(&device_text(id, key))})
    }
}

/// Another device as the server describes it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Device {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub key: String,
    pub shared: bool,
    pub signed: bool,
}
#[derive(Clone, Default)]
pub struct Lock {
    texts: Vec<String>,
    last: Option<Record>,
    devices: Vec<Value>,
}
impl Lock {
    /// The saved text. None if it is damaged: then nothing can be trusted before a person decides.
    pub fn load(saved: &str) -> Option<Self> {
        let saved: Value = serde_json::from_str(saved).ok()?;
        let mut new = Self::default();
        new.learn(&saved).ok()?;
        Some(new)
    }
    pub fn save(&self) -> String {
        json!({"records": self.texts, "devices": self.devices}).to_string()
    }
    /// The answer of the server. An error keeps what was known.
    pub fn learn(&mut self, reply: &Value) -> Result<(), String> {
        let wrong = || L("服务器给出的设备锁记录与本机保存的不一致，已保留本机的记录。", "The lock that the server sent does not fit the one that this device knows. The known one stays in use.").to_string();
        let texts: Option<Vec<String>> = reply["records"].as_array().and_then(|v| v.iter().map(|v| v.as_str().map(Into::into)).collect());
        let texts = texts.filter(|t| t.len() <= 1000 && t.starts_with(&self.texts)).ok_or_else(wrong)?;
        let mut last = self.last.clone();
        for text in &texts[self.texts.len()..] {
            let next = Record::read(text).filter(|r| r.follows(last.as_ref())).ok_or_else(wrong)?;
            last = Some(next);
        }
        (self.texts, self.last) = (texts, last);
        self.devices = reply["devices"].as_array().into_iter().flatten().take(2048).filter(|d| d["id"].is_string() && d["key"].is_string()).cloned().collect();
        Ok(())
    }
    fn state(&self) -> Option<&Record> {
        self.last.as_ref().filter(|l| l.open.is_none())
    }
    pub fn on(&self) -> bool {
        self.state().is_some()
    }
    /// The devices that may speak with this one, or None without a lock.
    pub fn signed(&self) -> Option<HashMap<[u8; 12], [u8; 32]>> {
        self.state()?;
        Some(self.devices().iter().filter(|d| d.signed).filter_map(|d| Some((bytes(&d.id)?, bytes(&d.key)?))).collect())
    }
    pub fn devices(&self) -> Vec<Device> {
        let signers = self.state().map(|s| s.signers.as_slice()).unwrap_or_default();
        let text = |v: &Value, max: usize| v.as_str().unwrap_or_default().chars().filter(|c| !c.is_control()).take(max).collect::<String>();
        self.devices.iter().map(|d| {
            let (id, key, by) = (text(&d["id"], 24), text(&d["key"], 64), text(&d["by"], 64));
            let signed = signers.contains(&by) && valid(&device_text(&id, &key), &by, d["sig"].as_str().unwrap_or_default());
            Device { id, key, signed, name: text(&d["name"], 100), ip: text(&d["ip"], 45), shared: d["shared"] == true }
        }).collect()
    }
    fn signs(&self, key: &Signer) -> bool {
        self.state().is_some_and(|s| s.signers.contains(&key.public()))
    }
    /// Those that a signing device should ask its user about.
    pub fn open(&self, key: &Signer) -> Vec<Device> {
        if self.signs(key) { self.devices().into_iter().filter(|d| !d.signed && bytes::<32>(&d.key).is_some()).collect() } else { Vec::new() }
    }
    /// For "lock status" and the answers of the other commands.
    pub fn status(&self, own: &str, key: &Signer) -> Value {
        let signers = self.state().map(|s| s.signers.clone()).unwrap_or_default();
        let rows: Vec<_> = self.devices().into_iter().map(|d| json!({"id": d.id, "name": d.name, "ip": d.ip, "key": d.key, "shared": d.shared, "signed": d.signed, "me": d.id == own})).collect();
        json!({"on": self.on(), "signer": self.signs(key), "key": key.public(), "signers": signers, "devices": rows})
    }
    /// Asks the server for what is new.
    pub fn refresh(&mut self, call: Call, own: &str) -> Result<(), String> {
        self.learn(&call(PATH, &json!({ "deviceId": own }))?)
    }
}

/// This device: its id, the public key of its tunnel, and its signer.
pub struct Me<'a> {
    pub id: &'a str,
    pub key: &'a str,
    pub signer: &'a Signer,
}
/// The commands of "hahascale lock". The person has confirmed them already.
pub fn act(call: Call, lock: &mut Lock, me: &Me, request: &Value) -> Result<Value, String> {
    lock.refresh(call, me.id)?;
    let text = |name: &str| request[name].as_str().unwrap_or_default();
    let no = |zh, en| Err(L(zh, en).to_string());
    let action = text("do");
    if action == "status" {
        return Ok(lock.status(me.id, me.signer));
    }
    if action != "init" && !lock.on() {
        return no("设备锁没有开启。见 hahascale lock init。", "There is no lock. See hahascale lock init.");
    }
    let mine = me.signer.public();
    let given: Vec<String> = request["keys"].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(str::to_lowercase)).collect();
    if given.iter().any(|k| bytes::<32>(k).is_none()) {
        return no("密钥无效。应为 64 位十六进制，见 hahascale lock status。", "Invalid key. It has 64 hexadecimal digits, see hahascale lock status.");
    }
    // The server must not hand us another key under the name of this device.
    if lock.devices().iter().any(|d| d.id == me.id && d.key != me.key) {
        return no("服务器记录的本机密钥与本机不符，未更改设备锁。", "The server names another key for this device. The lock was not changed.");
    }
    let last = lock.last.clone();
    let state = lock.state().cloned().unwrap_or_default();
    let (mut record, mut secrets, mut sign) = (None, Vec::new(), Vec::new());
    let ours = |list: &[Device]| list.iter().filter(|d| bytes::<32>(&d.key).is_some()).map(|d| me.signer.device(&d.id, &d.key)).collect::<Vec<_>>();
    if action == "disable" {
        let secret = text("secret").trim().to_lowercase();
        if !bytes::<32>(&secret).is_some_and(|raw| state.off.contains(&sha256(&raw))) {
            return no("解除密钥不正确。", "This is not one of the disablement secrets.");
        }
        let l = last.as_ref().map_or((0, String::new()), |l| (l.number + 1, l.hash()));
        record = Some(format!("hahascale lock 1\n{}\n{}\nopen {secret}\n", l.0, l.1));
    } else if action == "init" {
        if lock.on() {
            return no("设备锁已经开启。", "There is a lock already.");
        }
        let mut signers = vec![mine];
        given.into_iter().for_each(|k| if !signers.contains(&k) { signers.push(k) });
        if signers.len() > 16 {
            return no("最多 16 台签名设备。", "Use up to 16 signing devices.");
        }
        for _ in 0..SECRETS {
            secrets.push(random::<32>().ok_or_else(|| L("无法生成密钥。", "Could not create a key.").to_string())?);
        }
        let off: Vec<_> = secrets.iter().map(|s| sha256(s)).collect();
        record = Some(Record::write(last.as_ref(), &signers, &off, me.signer));
        sign = ours(&lock.devices());
    } else if !lock.signs(me.signer) {
        return no("本机不是签名设备。请在签名设备上操作，或在那里运行 hahascale lock add 加入本机的密钥。",
            "This device does not sign. Use a signing device, or add the key of this device there with hahascale lock add.");
    } else if action == "sign" {
        let target = text("target").to_lowercase();
        let found: Vec<_> = lock.devices().into_iter().filter(|d| !target.is_empty() && [&d.id, &d.ip, &d.name].iter().any(|v| v.to_lowercase() == target)).collect();
        match found.as_slice() {
            [] => return Err(say!("没有找到设备：{}", "No such device: {}", target)),
            // The key that the person saw, if it was asked with one.
            [d] if request["key"].as_str().is_some_and(|k| k != d.key) => return no("设备的密钥已经变化，请重新核对。", "The key of the device has changed. Compare it again."),
            [d] if bytes::<32>(&d.key).is_none() => return no("这台设备更新后还没有连接过，密钥未知。", "This device has not connected since the update, so its key is unknown."),
            [_] => sign = ours(&found),
            _ => return no("有多台同名设备，请改用 IP。", "Several devices have this name. Use the IP address."),
        }
    } else if action == "add" || action == "remove" {
        let add = action == "add";
        let mut signers = state.signers.clone();
        for key in &given {
            match (signers.iter().position(|s| s == key), add) {
                (None, true) => signers.push(key.clone()),
                (Some(at), false) => drop(signers.remove(at)),
                _ => return Err(if add { say!("已经是签名设备：{}", "It signs already: {}", short(key)) } else { say!("不是签名设备：{}", "It does not sign: {}", short(key)) }),
            }
        }
        if given.is_empty() || signers.len() > 16 {
            return no("参数无效。", "Invalid arguments.");
        }
        if !signers.contains(&mine) {
            return no("不能移除本机。请在另一台签名设备上移除，或用解除密钥关闭设备锁。", "This device cannot remove itself. Use another signing device, or turn the lock off with a disablement secret.");
        }
        record = Some(Record::write(last.as_ref(), &signers, &state.off, me.signer));
        if !add {
            // What a removed device had signed stays valid by our signature.
            let gone = |d: &Value| given.iter().any(|k| d["by"] == *k);
            let ids: Vec<_> = lock.devices.iter().filter(|d| gone(d)).map(|d| d["id"].clone()).collect();
            sign = ours(&lock.devices().into_iter().filter(|d| d.signed && ids.iter().any(|i| *i == d.id)).collect::<Vec<_>>());
        }
    } else {
        return no("参数无效。", "Invalid arguments.");
    }
    let mut parts = sign.chunks(BATCH);
    let mut body = json!({"deviceId": me.id, "sign": parts.next().unwrap_or_default()});
    if let Some(record) = record {
        body["add"] = record.into();
    }
    lock.learn(&call(PATH, &body)?)?;
    // The secrets must reach the user even if a later request fails.
    let mut trouble = None;
    for part in parts {
        match call(PATH, &json!({"deviceId": me.id, "sign": part})).and_then(|r| lock.learn(&r)) {
            Ok(()) => {}
            Err(e) => {
                trouble = Some(e);
                break;
            }
        }
    }
    let mut status = lock.status(me.id, me.signer);
    status["secrets"] = secrets.iter().map(|s| hex(s)).collect::<Vec<_>>().into();
    if let Some(e) = trouble {
        status["trouble"] = e.into();
    }
    Ok(status)
}

/// What the commands print.
pub fn describe(status: &Value) -> String {
    let mut out = String::new();
    let list = |key: &str| status[key].as_array().cloned().unwrap_or_default();
    out += if status["on"] == true { L("设备锁：已开启\n", "Lock: on\n") } else { L("设备锁：未开启\n", "Lock: off\n") };
    out += &say!("本机的签名公钥：{}\n", "Signing key of this device: {}\n", status["key"].as_str().unwrap_or_default());
    if status["on"] == true {
        out += if status["signer"] == true { L("本机是签名设备。\n", "This device signs.\n") } else { L("本机不是签名设备。\n", "This device does not sign.\n") };
        out += L("签名设备：\n", "Signing keys:\n");
        for key in list("signers") {
            out += &format!("  {}\n", key.as_str().unwrap_or_default());
        }
    }
    let devices = list("devices");
    if !devices.is_empty() {
        out += L("设备（密钥用于核对）：\n", "Devices, with their keys to compare:\n");
    }
    for d in devices {
        let field = |name: &str| d[name].as_str().unwrap_or_default().to_string();
        let mark = match (status["on"] == true, d["signed"] == true) {
            (false, _) => "",
            (true, true) => L("已签名", "signed"),
            (true, false) => L("未签名", "not signed"),
        };
        let me = if d["me"] == true { L("（本机）", " (this device)") } else { "" };
        out += &format!("  {:<15}  {}  {mark}  {}{me}\n", field("ip"), short(&field("key")), field("name"));
    }
    let secrets = list("secrets");
    if !secrets.is_empty() {
        out += L("\n解除密钥，每个都能关闭设备锁。只显示这一次，请离线保存：\n", "\nDisablement secrets. Each one turns the lock off. They are shown only now, keep them offline:\n");
        for s in secrets {
            out += &format!("  {}\n", s.as_str().unwrap_or_default());
        }
    }
    if let Some(e) = status["trouble"].as_str() {
        out += &say!("\n部分设备尚未签名：{} 请用 hahascale lock sign 补签。\n", "\nSome devices are not signed yet: {} Use hahascale lock sign for them.\n", e);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Keeps what it gets, as the server does, without a check.
    #[derive(Default)]
    struct Server {
        records: Vec<Value>,
        devices: Vec<Value>,
    }
    fn server(all: &RefCell<Server>) -> impl Fn(&str, &Value) -> Result<Value, String> + '_ {
        |path, body| {
            assert_eq!(path, PATH);
            let mut s = all.borrow_mut();
            if body["add"].is_string() {
                s.records.push(body["add"].clone());
            }
            for one in body["sign"].as_array().into_iter().flatten() {
                let d = s.devices.iter_mut().find(|d| d["id"] == one["id"]).unwrap();
                (d["by"], d["sig"]) = (one["by"].clone(), one["sig"].clone());
            }
            Ok(json!({"ok": true, "records": s.records, "devices": s.devices}))
        }
    }
    fn device(n: u8) -> Value {
        json!({"id": hex(&[n; 12]), "key": hex(&[n; 32]), "name": format!("d{n}"), "ip": format!("10.203.0.{n}")})
    }
    fn signer(n: u8) -> Signer {
        Signer::new(&[n; 32]).unwrap()
    }
    #[test]
    fn the_whole_life_of_a_lock() {
        let all = RefCell::new(Server { devices: (1..=80).map(device).collect(), ..Server::default() });
        let (call, one, two) = (server(&all), signer(101), signer(102));
        let (id, key) = (hex(&[1; 12]), hex(&[1; 32]));
        let me = Me { id: &id, key: &key, signer: &one };
        let mut lock = Lock::default();
        assert!(lock.signed().is_none() && act(&call, &mut lock, &me, &json!({"do": "sign", "target": "d2"})).is_err());
        let status = act(&call, &mut lock, &me, &json!({"do": "init"})).unwrap();
        assert!(status["on"] == true && status["signer"] == true && status["secrets"].as_array().unwrap().len() == 3);
        assert_eq!(lock.signed().unwrap().len(), 80);
        // A new device stays outside until it is signed.
        all.borrow_mut().devices.push(device(90));
        lock.refresh(&call, &id).unwrap();
        assert!(lock.open(&one).len() == 1 && lock.open(&two).is_empty() && !lock.signed().unwrap().contains_key(&[90; 12]));
        assert!(act(&call, &mut lock, &me, &json!({"do": "sign", "target": "d90", "key": "x"})).is_err());
        act(&call, &mut lock, &me, &json!({"do": "sign", "target": "D90"})).unwrap();
        assert_eq!(lock.signed().unwrap()[&[90; 12]], [90; 32]);
        // The other key under the same signature is nobody.
        all.borrow_mut().devices[80]["key"] = hex(&[91; 32]).into();
        lock.refresh(&call, &id).unwrap();
        assert!(!lock.signed().unwrap().contains_key(&[90; 12]));
        // A second signer takes over what the first one signed.
        act(&call, &mut lock, &me, &json!({"do": "add", "keys": [two.public()]})).unwrap();
        let mut other = Lock::load(&lock.save()).unwrap();
        let (id2, key2) = (hex(&[2; 12]), hex(&[2; 32]));
        let you = Me { id: &id2, key: &key2, signer: &two };
        assert!(act(&call, &mut lock, &me, &json!({"do": "remove", "keys": [one.public()]})).is_err());
        act(&call, &mut other, &you, &json!({"do": "remove", "keys": [one.public()]})).unwrap();
        assert_eq!(other.signed().unwrap().len(), 80);
        assert!(act(&call, &mut lock, &me, &json!({"do": "sign", "target": "d90"})).is_err());
        assert!(act(&call, &mut other, &you, &json!({"do": "disable", "secret": hex(&[0; 32])})).is_err());
        act(&call, &mut lock, &me, &json!({"do": "disable", "secret": status["secrets"][1]})).unwrap();
        assert!(lock.signed().is_none() && !lock.on());
        // And again from the beginning.
        assert_eq!(act(&call, &mut lock, &me, &json!({"do": "init"})).unwrap()["on"], true);
    }
    #[test]
    fn the_server_cannot_change_it() {
        let all = RefCell::new(Server { devices: vec![device(1), device(2)], ..Server::default() });
        let (call, one, evil) = (server(&all), signer(1), signer(9));
        let (id, key) = (hex(&[1; 12]), hex(&[1; 32]));
        let mut lock = Lock::default();
        act(&call, &mut lock, &Me { id: &id, key: &key, signer: &one }, &json!({"do": "init"})).unwrap();
        let good = lock.save();
        let first = all.borrow().records.clone();
        let last = lock.last.clone();
        // Forgotten, replaced, and continued by a stranger.
        let foreign = Record::write(None, &[evil.public()], &[], &evil);
        let next = Record::write(last.as_ref(), &[evil.public()], &[], &evil);
        let open = format!("hahascale lock 1\n1\n{}\nopen {}\n", last.unwrap().hash(), hex(&[0; 32]));
        for records in [json!([]), json!([foreign]), json!([first[0], next]), json!([first[0], open]), json!(null)] {
            assert!(lock.learn(&json!({"records": records, "devices": []})).is_err());
            assert_eq!(lock.save(), good);
        }
        // A signature by nobody we know.
        let mut d = evil.device(&hex(&[2; 12]), &hex(&[3; 32]));
        d["name"] = "x".into();
        lock.learn(&json!({"records": first, "devices": [d]})).unwrap();
        assert!(lock.signed().unwrap().is_empty());
        assert!(Lock::load("{}").is_none() && Lock::load(&good).unwrap().on());
        // Another key for this device itself.
        let mut lock = Lock::default();
        let empty = RefCell::new(Server { devices: vec![device(1)], ..Server::default() });
        assert!(act(&server(&empty), &mut lock, &Me { id: &id, key: &hex(&[7; 32]), signer: &one }, &json!({"do": "init"})).is_err());
        assert!(describe(&lock.status(&id, &one)).contains("0101 0101"));
    }
}
