//! The commands for what this computer offers, with the words of the Linux command.
use crate::{ask, confirm, emit, interrupted, json::Json, lang::{english, l}, open, put, put_json, stop, talk_until, Args};
use hahascale_serve::{apps, cert as public_cert, drive as folders, kube, lock as locks, serve as shared};
use serde_json::{json, Value};
use std::{
    io,
    path::PathBuf,
};
use windows_sys::Win32::System::Console::STD_OUTPUT_HANDLE;

macro_rules! say {
    ($zh:literal, $en:literal $(, $v:expr)*) => {
        if english() { format!($en $(, $v)*) } else { format!($zh $(, $v)*) }
    };
}


fn value(v: &Json) -> Value {
    serde_json::from_str(&v.to_string()).unwrap_or_default()
}
fn json(v: &Value) -> Json {
    Json::parse(&v.to_string()).unwrap_or_default()
}
fn send(request: Value) -> Value {
    value(&crate::talk(json(&request)))
}
fn state() -> Value {
    value(&ask("status"))
}
fn words<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default()
}
/// Text that has its own line ends.
fn print(text: &str) {
    emit(STD_OUTPUT_HANDLE, &text.replace('\n', "\r\n"));
}
fn show_serve(reply: &Value, as_json: bool) {
    let extra = &reply["extra"];
    let all = extra["serve"].as_object().cloned().unwrap_or_default();
    if as_json {
        return put_json(&json(&all.into()));
    }
    if all.is_empty() {
        put(l("没有共享。例如 hahascale serve 3000。", "Nothing is served. Try hahascale serve 3000."));
    }
    let ip = Some(words(reply, "ip")).filter(|ip| !ip.is_empty()).unwrap_or(l("本机IP", "THIS-DEVICE"));
    print(&shared::describe(&all, ip));
    let (sum, name) = (words(&extra["certificate"], "sha256"), words(extra, "cert"));
    if !name.is_empty() && !sum.is_empty() {
        put(say!("用 https://{} 访问时，证书受浏览器信任。", "Under https://{} browsers trust the certificate.", name));
    }
    if !sum.is_empty() {
        put(format!("{}\n  SHA-256 {sum}", l("HTTPS 使用本机自己生成的证书，浏览器会先提示不安全。继续前可核对指纹：",
            "HTTPS uses a certificate that this device made itself, so a browser warns first. Compare the fingerprint before you continue:")));
    }
    if let Some(e) = extra["problems"]["serve"].as_str() {
        put(e);
    }
}
pub fn serve(args: &Args) -> bool {
    let kinds: Vec<_> = ["http", "https", "tcp", "tls-terminated-tcp"].into_iter().filter_map(|k| Some((k, args.text(k)?))).collect();
    if kinds.len() > 1 {
        stop(l("--http、--https、--tcp 和 --tls-terminated-tcp 只能选一个。", "Use only one of --http, --https, --tcp and --tls-terminated-tcp."));
    }
    let port = |v: &str| v.parse::<u16>().ok().filter(|p| *p > 0).unwrap_or_else(|| stop(l("端口无效。", "Invalid port.")));
    let (kind, number) = kinds.first().map_or(("http", 80), |(k, v)| (*k, port(v)));
    let (tcp, tls) = (kind.ends_with("tcp"), kind.starts_with("https") || kind.starts_with("tls"));
    if tcp && args.text("set-path").is_some() {
        stop(l("--set-path 只用于网页。", "--set-path is for web pages only."));
    }
    let mut request = json!({"do": "serve", "port": number, "tls": tls});
    if let Some(path) = args.text("set-path") {
        request["path"] = path.into();
    }
    match (args.item(0), args.item(1)) {
        (None | Some("status"), None) => {
            show_serve(&state(), args.on("json"));
            return true;
        }
        (Some("reset"), None) => {
            send(json!({"do": "serve", "reset": true}));
            put(l("已停止全部共享。", "Nothing is served any more."));
            return true;
        }
        (Some("off"), None) | (Some(_), Some("off")) => {
            send(request);
            put(l("已停止。", "Stopped."));
            return true;
        }
        (Some(value), None) => request["target"] = shared::target(value, tcp).unwrap_or_else(|e| stop(e)),
        _ => stop(l("用法：hahascale serve [目标 [off] | status | reset]", "Usage: hahascale serve [TARGET [off] | status | reset]")),
    }
    if args.on("bg") {
        show_serve(&send(request), false);
        put(say!("停止：hahascale serve --{}={} off", "To stop it: hahascale serve --{}={} off", kind, number));
        return true;
    }
    request["hold"] = true.into();
    let mut show = |reply: &Json| {
        show_serve(&value(reply), false);
        put(l("按 Ctrl+C 停止。加 --bg 可在后台一直提供。", "Press Ctrl+C to stop. With --bg it stays in the background."));
    };
    talk_until(&open(), json(&request), &mut show);
    true
}
pub fn drive(args: &Args) -> bool {
    let items: Vec<_> = args.items.iter().map(String::as_str).collect();
    let request = match items[..] {
        [] | ["list"] => {
            let reply = state();
            let all = reply["extra"]["drive"].as_object().cloned().unwrap_or_default();
            if args.on("json") {
                put_json(&json(&all.into()));
                return true;
            }
            if all.is_empty() {
                put(l(r"没有共享的文件夹。例如 hahascale drive share 照片 C:\照片。", r"No folders are shared. Try hahascale drive share photos C:\Photos."));
                return true;
            }
            for (name, row) in &all {
                put(format!("{name:<20} {}", words(row, "path")));
            }
            let (ip, place) = (words(&reply, "ip"), folders::PORT);
            if !ip.is_empty() {
                put(format!("\n{}", l("在同账号的其他设备上打开：", "Open it on another device of this account:")));
                put(format!("  Windows  \\\\{ip}@{place}\\DavWWWRoot\n  Linux    dav://{ip}:{place}/\n  macOS    http://{ip}:{place}/"));
            }
            return true;
        }
        ["share", name, path] => {
            let Some(path) = std::fs::canonicalize(path).ok().filter(|p| p.is_dir()) else {
                stop(say!("不是文件夹：{}", "Not a folder: {}", path));
            };
            json!({"do": "drive", "name": name, "path": shared::plain_path(&path.to_string_lossy())})
        }
        ["rename", old, new] => json!({"do": "drive", "name": old, "rename": new}),
        ["unshare", name] => json!({"do": "drive", "name": name, "remove": true}),
        _ => stop(l("用法：hahascale drive [list | share 名称 路径 | rename 旧名称 新名称 | unshare 名称]", "Usage: hahascale drive [list | share NAME PATH | rename OLD NEW | unshare NAME]")),
    };
    send(request);
    put(match items[0] {
        "share" => l("已共享。同账号的设备可以读取和修改这个文件夹，打开方法见 hahascale drive list。", "Shared. The devices of this account can read and change this folder. See hahascale drive list for how to open it."),
        "rename" => l("已改名。", "Renamed."),
        _ => l("已停止共享。", "No longer shared."),
    });
    true
}
/// The answer to the user center, on this computer only.
pub fn approve(args: &Args) -> bool {
    let all = state()["extra"]["remote"].as_array().cloned().unwrap_or_default();
    if all.is_empty() {
        put(l("没有待批准的请求。", "Nothing is waiting."));
        return true;
    }
    put(l("用户中心请求在本机开启：", "The user center asks this computer for:"));
    for row in &all {
        put(format!("  {}", words(row, "name")));
        row["adds"].as_array().into_iter().flatten().for_each(|v| put(format!("    {}", v.as_str().unwrap_or_default())));
    }
    let yes = !args.on("deny") && (args.on("yes") || confirm(l("只批准你自己刚才提出的请求。全部批准？[y/N] ", "Approve only what you asked for yourself. Approve all of it? [y/N] ")));
    if !yes && !args.on("deny") {
        put(l("没有批准，请求仍在等待。拒绝请运行 hahascale approve --deny。", "Not approved. The request still waits. To refuse it, run hahascale approve --deny."));
        return false;
    }
    send(json!({"do": "approve", "requests": all, "yes": yes}));
    put(if yes { l("已批准。", "Approved.") } else { l("已拒绝。", "Refused.") });
    true
}
pub fn sites(args: &Args) -> bool {
    let all = state()["extra"]["apps"].take();
    if args.on("json") {
        put_json(&json(&all));
        return true;
    }
    let list = |key: &str| all[key].as_array().cloned().unwrap_or_default();
    print(&apps::describe(&list("own"), &list("used")));
    true
}
pub fn lock(args: &Args) -> bool {
    let action = args.item(0).unwrap_or("status");
    let rest = args.items.get(1..).unwrap_or_default();
    let act = match (action, rest) {
        ("status", []) => json!({ "do": action }),
        ("init", _) | ("add" | "remove", [_, ..]) => json!({"do": action, "keys": rest}),
        ("sign", [one]) => json!({"do": action, "target": one}),
        ("disable", [one]) => json!({"do": action, "secret": one}),
        _ => stop(l("用法：hahascale lock [status | init 密钥… | sign 设备 | add 密钥… | remove 密钥… | disable 解除密钥]", "Usage: hahascale lock [status | init KEY… | sign DEVICE | add KEY… | remove KEY… | disable SECRET]")),
    };
    let ask = |mut act: Value, key: &str| {
        if !key.is_empty() {
            act["key"] = key.into();
        }
        send(json!({"do": "lock", "act": act}))["lock"].take()
    };
    let mut key = String::new();
    if action == "init" && !args.on("yes") {
        print(&locks::describe(&ask(json!({"do": "status"}), "")));
        put(l("\n开启后，只有签过名的设备能互访。上面的设备会全部签名，请先核对。旧版客户端不会执行设备锁。",
            "\nWith the lock, only signed devices can connect. All devices above will be signed, so look at them first. Older clients do not enforce the lock."));
        if !confirm(l("开启设备锁？[y/N] ", "Turn the lock on? [y/N] ")) {
            return false;
        }
    }
    if action == "sign" && !args.on("yes") {
        let status = ask(json!({"do": "status"}), "");
        let target = rest[0].to_lowercase();
        let found: Vec<_> = status["devices"].as_array().into_iter().flatten().filter(|d| ["id", "ip", "name"].iter().any(|k| words(d, k).to_lowercase() == target)).collect();
        if let [d] = found[..] {
            key = words(d, "key").into();
            put(format!("{}  {}\n{}{}", words(d, "name"), words(d, "ip"), l("密钥  ", "Key  "), locks::short(&key)));
            put(l("请在那台设备上运行 hahascale lock 或查看它的设备锁信息，确认密钥相同。", "On that device, run hahascale lock and check that it shows the same key."));
            if !confirm(l("密钥一致，允许这台设备？[y/N] ", "Are the keys the same? Allow this device? [y/N] ")) {
                return false;
            }
        }
    }
    let status = ask(act, &key);
    if args.on("json") {
        put_json(&json(&status));
    } else {
        print(&locks::describe(&status));
    }
    true
}
fn note(text: impl AsRef<str>) {
    emit(windows_sys::Win32::System::Console::STD_ERROR_HANDLE, &format!("{}\r\n", text.as_ref()));
}
pub fn cert(args: &Args) -> bool {
    if args.item(0) == Some("off") {
        send(json!({"do": "cert", "name": ""}));
        put(l("已释放证书名称。已经签发的证书在到期前仍然有效。", "The name is given back. A certificate that was issued stays valid until it ends."));
        return true;
    }
    let old = send(json!({"do": "cert", "look": true}))["name"].take();
    let old = old.as_str().unwrap_or_default();
    if args.item(0).is_none() && old.is_empty() {
        stop(l("还没有证书名称。例如 hahascale cert nas。", "There is no name yet. Try hahascale cert nas."));
    }
    let zone = crate::HOST;
    let mut request = json!({ "do": "cert" });
    if let Some(name) = args.item(0).map(str::to_lowercase) {
        let label = public_cert::label(&name, zone).map(Into::into).unwrap_or(name);
        let full = format!("{label}.{zone}");
        if old != full {
            note(public_cert::warning(&full));
            request["name"] = label.into();
        }
    }
    note(l("正在申请证书，第一次需要几分钟…", "Getting the certificate. The first time takes a few minutes…"));
    let reply = send(request);
    if interrupted() {
        return false;
    }
    let name = words(&reply, "name");
    for (option, end, key) in [("cert-file", "crt", "certificate"), ("key-file", "key", "key")] {
        let file = args.text(option).map_or_else(|| format!("{name}.{end}"), Into::into);
        if file == "-" {
            print(words(&reply, key));
            continue;
        }
        let path = std::path::absolute(&file).unwrap_or_else(|e| stop(format!("{file}: {e}")));
            // The folder decides who can read the key, as for any other file here.
        if let Err(e) = std::fs::write(&path, words(&reply, key)) {
            stop(say!("无法写入 {}：{}", "Could not write {}: {}", path.display(), e));
        }
        note(format!("{}{}", l("已保存 ", "Saved "), path.display()));
    }
    true
}
pub fn configure(args: &Args) -> bool {
    let (Some("kubeconfig"), Some(name), Some(from)) = (args.item(0), args.item(1), args.text("from")) else {
        stop(l("用法：hahascale configure kubeconfig 设备 --from 文件", "Usage: hahascale configure kubeconfig DEVICE --from FILE"));
    };
    let row = crate::device(&ask("status"), name);
    let yaml = std::fs::read_to_string(from).unwrap_or_else(|e| stop(format!("{from}: {e}")));
    let new = kube::rewrite(&yaml, row.str("ip")).unwrap_or_else(|e| stop(e));
    let safe: String = row.str("name").chars().map(|c| if c.is_alphanumeric() { c } else { '-' }).collect();
    let folder = std::env::var_os("USERPROFILE").map(PathBuf::from).unwrap_or_default().join(".kube");
    let file = folder.join(format!("hahascale-{safe}.yaml"));
    if let Err(e) = std::fs::create_dir_all(&folder).and_then(|_| std::fs::write(&file, new)) {
        stop(say!("无法写入 {}：{}", "Could not write {}: {}", file.display(), e));
    }
    print(&kube::describe(row.str("name"), &file.to_string_lossy()));
    true
}
pub fn ssh(argv: &[String]) -> i32 {
    let Some(at) = argv.first().filter(|a| !a.starts_with('-')) else {
        note(l("用法：hahascale ssh [用户@]设备 [ssh 的参数或命令]", "Usage: hahascale ssh [USER@]DEVICE [ARGUMENTS OR COMMAND FOR SSH]"));
        return 2;
    };
    let (user, name) = at.rsplit_once('@').map_or(("", at.as_str()), |(u, n)| (u, n));
    let row = crate::device(&ask("status"), name);
    let mut command = std::process::Command::new("ssh");
    // The name in known_hosts stays the same when the address changes.
    command.arg("-o").arg(format!("HostKeyAlias=hahascale-{}", row.str("id")));
    if !user.is_empty() {
        command.arg("-l").arg(user);
    }
    match command.arg(row.str("ip")).args(&argv[1..]).status() {
        Ok(status) => status.code().unwrap_or(255),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            stop(l("没有找到 ssh 程序。请在 Windows 设置的“可选功能”中添加 OpenSSH 客户端。", "The ssh program is missing. Add OpenSSH Client under Optional features in the Windows settings."))
        }
        Err(e) => stop(format!("ssh: {e}")),
    }
}
/// The lines of "status" for what is in use.
pub fn show_status(reply: &Json) {
    let more = value(reply.get("extra"));
    let count = |v: &Value| v.as_object().map_or(0, |v| v.len()) + v.as_array().map_or(0, Vec::len);
    for (n, zh, en) in [
        (count(&more["serve"]), "网页共享  {} 个端口，见 hahascale serve status", "Serving   {} ports. See hahascale serve status"),
        (count(&more["drive"]), "共享文件夹  {} 个，见 hahascale drive list", "Folders   {} shared. See hahascale drive list"),
        (count(&more["apps"]["own"]) + count(&more["apps"]["used"]), "应用连接器  {} 个网站，见 hahascale appc-routes", "Sites     {} through a connector. See hahascale appc-routes"),
    ] {
        if n > 0 {
            put(l(zh, en).replace("{}", &n.to_string()));
        }
    }
    if value(reply.get("settings"))["ssh"] == true {
        put(format!("SSH       {}", l("同账号的设备可免密码登录本机", "devices of this account can sign in without a password")));
    }
    for (_, text) in more["problems"].as_object().into_iter().flatten() {
        put(text.as_str().unwrap_or_default());
    }
    if !words(&more, "cert").is_empty() {
        put(format!("{}https://{}", l("证书名称  ", "Name      "), words(&more, "cert")));
    }
    for d in more["unsigned"].as_array().into_iter().flatten() {
        put(say!("新设备 {} 还没有签名，不能互访。核对后运行 hahascale lock sign {}", "The new device {} is not signed and cannot connect. To allow it, run hahascale lock sign {}", words(d, "name"), words(d, "ip")));
    }
    for row in more["remote"].as_array().into_iter().flatten() {
        put(say!("用户中心请求开启 {}。查看并决定：hahascale approve", "The user center asks for {}. To look and decide: hahascale approve", words(row, "name")));
    }
}
