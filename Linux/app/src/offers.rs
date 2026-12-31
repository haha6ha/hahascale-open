//! The commands for what this computer offers: serve, drive, web, and the names and policy.
use crate::{
    api::SITE,
    commands::{ask, caller, catch_interrupt, confirm, interrupted, open_service, print_json, stop, talk, talk_until, words, Args},
    extras, funnel as public, http, names, panel, say, serve as shared,
    text::{self, L},
};
use hahascale_serve::{apps, cert as public_cert, lock as locks};
use serde_json::{json, Value};
use std::{
    io::Write,
    net::{TcpListener, ToSocketAddrs},
    process::exit,
    sync::Arc,
    thread,
};

fn port(value: &str) -> u16 {
    value.parse().ok().filter(|p| *p > 0).unwrap_or_else(|| stop(L("端口无效。", "Invalid port.")))
}
fn config(reply: &Value) -> shared::Config {
    reply["extra"]["serve"].as_object().cloned().unwrap_or_default()
}
fn show_serve(reply: &Value, json: bool) {
    let all = config(reply);
    if json {
        return print_json(&all.into());
    }
    if all.is_empty() {
        println!("{}", L("没有共享。例如 hahascale serve 3000。", "Nothing is served. Try hahascale serve 3000."));
    }
    let ip = Some(words(reply, "ip")).filter(|ip| !ip.is_empty()).unwrap_or(L("本机IP", "THIS-DEVICE"));
    print!("{}", shared::describe(&all, ip));
    let certificate = &reply["extra"]["certificate"];
    let name = words(&reply["extra"], "cert");
    if !name.is_empty() && certificate["sha256"].is_string() {
        println!("{}", say!("用 https://{} 访问时，证书受浏览器信任。", "Under https://{} browsers trust the certificate.", name));
    }
    if certificate["sha256"].is_string() {
        println!("{}\n  SHA-256 {}", L("HTTPS 使用本机自己生成的证书，浏览器会先提示不安全。继续前可核对指纹：",
            "HTTPS uses a certificate that this device made itself, so a browser warns first. Compare the fingerprint before you continue:"), words(certificate, "sha256"));
    }
    if let Some(e) = reply["extra"]["problems"]["serve"].as_str() {
        println!("{e}");
    }
}
pub(crate) fn serve(args: &Args) -> bool {
    let (first, second) = (args.item(0), args.item(1));
    let kinds: Vec<_> = ["http", "https", "tcp", "tls-terminated-tcp"].into_iter().filter_map(|k| Some((k, args.text(k)?))).collect();
    if kinds.len() > 1 {
        stop(L("--http、--https、--tcp 和 --tls-terminated-tcp 只能选一个。", "Use only one of --http, --https, --tcp and --tls-terminated-tcp."));
    }
    let (kind, number) = kinds.first().map_or(("http", 80), |(k, v)| (*k, port(v)));
    let (tcp, tls) = (kind.ends_with("tcp"), kind.starts_with("https") || kind.starts_with("tls"));
    if tcp && args.text("set-path").is_some() {
        stop(L("--set-path 只用于网页。", "--set-path is for web pages only."));
    }
    let mut request = json!({"do": "serve", "port": number, "tls": tls});
    if text::uid() == 0 {
        request["owner"] = caller().into();
    }
    if let Some(path) = args.text("set-path") {
        request["path"] = path.into();
    }
    match (first, second) {
        (None | Some("status"), None) => {
            show_serve(&ask("status"), args.on("json"));
            return true;
        }
        (Some("reset"), None) => {
            talk(&open_service(false), json!({"do": "serve", "reset": true}));
            println!("{}", L("已停止全部共享。", "Nothing is served any more."));
            return true;
        }
        (Some("off"), None) | (Some(_), Some("off")) => {
            talk(&open_service(false), request);
            println!("{}", L("已停止。", "Stopped."));
            return true;
        }
        (Some(value), None) => request["target"] = shared::target(value, tcp).unwrap_or_else(|e| stop(e)),
        _ => stop(L("用法：hahascale serve [目标 [off] | status | reset]", "Usage: hahascale serve [TARGET [off] | status | reset]")),
    }
    let link = open_service(false);
    if args.on("bg") {
        let reply = talk(&link, request);
        if words(&reply, "ip").is_empty() {
            println!("{}", L("已保存，连接后开始提供。", "Saved. It starts once connected."));
        }
        show_serve(&reply, false);
        println!("{}", say!("停止：hahascale serve --{}={} off", "To stop it: hahascale serve --{}={} off", kind, number));
        return true;
    }
    request["hold"] = true.into();
    catch_interrupt();
    let _ = link.set_read_timeout(Some(std::time::Duration::from_millis(200)));
    let mut show = |reply: &Value| {
        if words(reply, "ip").is_empty() {
            stop(L("尚未连接。", "Not connected."));
        }
        show_serve(reply, false);
        println!("{}", L("按 Ctrl+C 停止。加 --bg 可在后台一直提供。", "Press Ctrl+C to stop. With --bg it stays in the background."));
    };
    talk_until(&link, request, &mut show);
    println!();
    true
}

// -- public links ------------------------------------------------------------
fn links(reply: &Value) -> Vec<Value> {
    reply["links"].as_array().cloned().unwrap_or_default()
}
fn show_link(row: &Value) {
    let place = if row["mine"] == true { words(row, "target") } else { words(row, "device") };
    println!("{}\n  {} · {place} · {}", words(row, "address"), public::kind(row), public::describe(row).1);
}
pub(crate) fn funnel(args: &Args) -> bool {
    let send = |request: Value| talk(&open_service(false), request);
    let all = || send(json!({"do": "funnel"}));
    let find = |name: &str| -> Value {
        let found = links(&all()).into_iter().find(|r| words(r, "name") == name || words(r, "address") == name);
        found.unwrap_or_else(|| stop(say!("没有这个公开链接：{}", "No such public link: {}", name)))["id"].take()
    };
    let words_given: Vec<_> = args.items.iter().map(String::as_str).collect();
    let target = match words_given[..] {
        [] | ["status"] => {
            let rows = links(&all());
            if args.on("json") {
                print_json(&rows.into());
                return true;
            }
            if rows.is_empty() {
                println!("{}", L("没有公开链接。例如 hahascale funnel 3000。", "No public links. Try hahascale funnel 3000."));
            }
            rows.iter().for_each(show_link);
            return true;
        }
        ["reset"] => {
            send(json!({"do": "funnel", "reset": true}));
            println!("{}", L("已删除本机的全部公开链接。", "Every public link of this device is deleted."));
            return true;
        }
        [verb @ ("allow" | "deny")] => {
            send(json!({"do": "funnel", "allow": verb == "allow"}));
            println!("{}", if verb == "allow" {
                L("已允许在网页用户中心开放本机端口：", "Ports of this device can now be opened in the user center: ").to_string() + SITE + "/user/#/links"
            } else {
                L("已禁止网页开放本机端口，公开链接暂停。", "The web can no longer open ports of this device. Its public links are paused.").into()
            });
            return true;
        }
        [verb @ ("on" | "off" | "remove"), name] => {
            let id = find(name);
            send(if verb == "remove" { json!({"do": "funnel", "id": id, "remove": true}) } else { json!({"do": "funnel", "id": id, "turn": verb == "on"}) });
            println!("{}", match verb {
                "on" => L("已开放。", "Open."),
                "off" => L("已关闭，地址保留。", "Closed. The address is kept."),
                _ => L("已删除。", "Deleted."),
            });
            return true;
        }
        ["rename", name, new] => {
            let id = find(name);
            let reply = send(json!({"do": "funnel", "id": id, "rename": new}));
            links(&reply).iter().filter(|r| r["id"] == id).for_each(show_link);
            return true;
        }
        [target] => target,
        _ => stop(L("用法：hahascale funnel [目标 | status | allow | deny | on 名称 | off 名称 | remove 名称 | rename 名称 新名称 | reset]",
            "Usage: hahascale funnel [TARGET | status | allow | deny | on NAME | off NAME | remove NAME | rename NAME NEW | reset]")),
    };
    if args.on("tcp") && args.on("udp") {
        stop(L("--tcp 和 --udp 只能选一个。", "Use only one of --tcp and --udp."));
    }
    let kind = if args.on("tcp") { "tcp" } else if args.on("udp") { "udp" } else { "web" };
    if hahascale_links::target(target).is_none() {
        stop(public::bad_target());
    }
    let mut request = json!({"do": "funnel", "target": target, "kind": kind, "name": args.text("name")});
    println!("{}", L("任何知道地址的人都能访问这个端口，请确认它自己有登录或白名单。", "Anyone who knows the address can reach this port. Make sure that it has its own sign-in or allowlist."));
    if kind != "web" {
        println!("{}", L("数据是否加密取决于这个程序自己。", "Whether the data is encrypted depends on the program itself."));
    }
    let brief = !args.on("bg");
    request["hold"] = brief.into();
    catch_interrupt();
    // The first certificate takes a while.
    let settle = |first: &Value| {
        let id = &first["id"];
        let mut rows = links(first);
        for turn in 0..60 {
            let Some(row) = rows.iter().find(|r| r["id"] == *id) else { return };
            let (state, _) = public::describe(row);
            if turn == 0 || state != 1 {
                println!();
                show_link(row);
            }
            if state != 1 || interrupted() {
                return;
            }
            thread::sleep(std::time::Duration::from_secs(2));
            rows = links(&all());
        }
    };
    if !brief {
        settle(&talk(&open_service(false), request));
        println!("\n{}", L("已在后台开放。关闭：hahascale funnel off 名称", "It stays open in the background. To close it: hahascale funnel off NAME"));
        return true;
    }
    let link = open_service(false);
    let _ = link.set_read_timeout(Some(std::time::Duration::from_millis(200)));
    talk_until(&link, request, &mut |reply| {
        settle(reply);
        println!("\n{}", L("按 Ctrl+C 关闭，地址会保留。加 --bg 可在后台一直开放。", "Press Ctrl+C to close it. The address is kept. With --bg it stays open in the background."));
    });
    println!();
    true
}

pub(crate) fn drive(args: &Args) -> bool {
    let items: Vec<_> = args.items.iter().map(String::as_str).collect();
    let request = match items[..] {
        [] | ["list"] => {
            let reply = ask("status");
            let all = reply["extra"]["drive"].as_object().cloned().unwrap_or_default();
            if args.on("json") {
                print_json(&all.into());
                return true;
            }
            if all.is_empty() {
                println!("{}", L("没有共享的文件夹。例如 hahascale drive share 照片 ~/Pictures。", "No folders are shared. Try hahascale drive share photos ~/Pictures."));
                return true;
            }
            for (name, row) in &all {
                println!("{name:<20} {}", words(row, "path"));
            }
            let ip = words(&reply, "ip");
            if !ip.is_empty() {
                let place = crate::drive::PORT;
                println!("\n{}", L("在同账号的其他设备上打开：", "Open it on another device of this account:"));
                println!("  Windows  \\\\{ip}@{place}\\DavWWWRoot\n  Linux    dav://{ip}:{place}/\n  macOS    http://{ip}:{place}/");
            }
            if let Some(e) = reply["extra"]["problems"]["drive"].as_str() {
                println!("{e}");
            }
            return true;
        }
        ["share", name, path] => {
            let Some(path) = std::fs::canonicalize(path).ok().filter(|p| p.is_dir()) else {
                stop(say!("不是文件夹：{}", "Not a folder: {}", path));
            };
            let mut request = json!({"do": "drive", "name": name, "path": path.to_string_lossy()});
            if text::uid() == 0 {
                request["owner"] = caller().into();
            }
            request
        }
        ["rename", old, new] => json!({"do": "drive", "name": old, "rename": new}),
        ["unshare", name] => json!({"do": "drive", "name": name, "remove": true}),
        _ => stop(L("用法：hahascale drive [list | share 名称 路径 | rename 旧名称 新名称 | unshare 名称]", "Usage: hahascale drive [list | share NAME PATH | rename OLD NEW | unshare NAME]")),
    };
    talk(&open_service(false), request);
    println!("{}", match items[0] {
        "share" => L("已共享。同账号的设备可以读取和修改这个文件夹，打开方法见 hahascale drive list。", "Shared. The devices of this account can read and change this folder. See hahascale drive list for how to open it."),
        "rename" => L("已改名。", "Renamed."),
        _ => L("已停止共享。", "No longer shared."),
    });
    true
}

/// The answer to the user center, on this computer only.
pub(crate) fn approve(args: &Args) -> bool {
    let all = ask("status")["extra"]["remote"].as_array().cloned().unwrap_or_default();
    if all.is_empty() {
        println!("{}", L("没有待批准的请求。", "Nothing is waiting."));
        return true;
    }
    println!("{}", L("用户中心请求在本机开启：", "The user center asks this computer for:"));
    for row in &all {
        println!("  {}", words(row, "name"));
        row["adds"].as_array().into_iter().flatten().for_each(|v| println!("    {}", v.as_str().unwrap_or_default()));
    }
    if text::uid() != 0 {
        stop(L("批准需要 sudo hahascale approve。", "To answer, run sudo hahascale approve."));
    }
    let yes = !args.on("deny") && (args.on("yes") || confirm(L("只批准你自己刚才提出的请求。全部批准？[y/N] ", "Approve only what you asked for yourself. Approve all of it? [y/N] ")));
    if !yes && !args.on("deny") {
        println!("{}", L("没有批准，请求仍在等待。拒绝请运行 sudo hahascale approve --deny。", "Not approved. The request still waits. To refuse it, run sudo hahascale approve --deny."));
        return false;
    }
    talk(&open_service(false), json!({"do": "approve", "requests": all, "yes": yes, "owner": caller()}));
    println!("{}", if yes { L("已批准。", "Approved.") } else { L("已拒绝。", "Refused.") });
    true
}
pub(crate) fn sites(args: &Args) -> bool {
    let all = ask("status")["extra"]["apps"].take();
    if args.on("json") {
        print_json(&all);
        return true;
    }
    let list = |key: &str| all[key].as_array().cloned().unwrap_or_default();
    print!("{}", apps::describe(&list("own"), &list("used")));
    true
}
pub(crate) fn lock(args: &Args) -> bool {
    let action = args.item(0).unwrap_or("status");
    let rest = args.items.get(1..).unwrap_or_default();
    let act = match (action, rest) {
        ("status", []) => json!({ "do": action }),
        ("init", _) | ("add" | "remove", [_, ..]) => json!({"do": action, "keys": rest}),
        ("sign", [one]) => json!({"do": action, "target": one}),
        ("disable", [one]) => json!({"do": action, "secret": one}),
        _ => stop(L("用法：hahascale lock [status | init 密钥… | sign 设备 | add 密钥… | remove 密钥… | disable 解除密钥]", "Usage: hahascale lock [status | init KEY… | sign DEVICE | add KEY… | remove KEY… | disable SECRET]")),
    };
    let send = |mut act: Value, key: &str| {
        if !key.is_empty() {
            act["key"] = key.into();
        }
        talk(&open_service(false), json!({"do": "lock", "act": act}))["lock"].take()
    };
    let mut key = String::new();
    if action == "init" && !args.on("yes") {
        print!("{}", locks::describe(&send(json!({"do": "status"}), "")));
        println!("{}", L("\n开启后，只有签过名的设备能互访。上面的设备会全部签名，请先核对。旧版客户端不会执行设备锁。",
            "\nWith the lock, only signed devices can connect. All devices above will be signed, so look at them first. Older clients do not enforce the lock."));
        if !confirm(L("开启设备锁？[y/N] ", "Turn the lock on? [y/N] ")) {
            return false;
        }
    }
    if action == "sign" && !args.on("yes") {
        let status = send(json!({"do": "status"}), "");
        let target = rest[0].to_lowercase();
        let found: Vec<_> = status["devices"].as_array().into_iter().flatten().filter(|d| ["id", "ip", "name"].iter().any(|k| words(d, k).to_lowercase() == target)).collect();
        if let [d] = found[..] {
            key = words(d, "key").into();
            println!("{}  {}\n{}{}", words(d, "name"), words(d, "ip"), L("密钥  ", "Key  "), locks::short(&key));
            println!("{}", L("请在那台设备上运行 hahascale lock 或查看它的设备锁信息，确认密钥相同。", "On that device, run hahascale lock and check that it shows the same key."));
            if !confirm(L("密钥一致，允许这台设备？[y/N] ", "Are the keys the same? Allow this device? [y/N] ")) {
                return false;
            }
        }
    }
    let status = send(act, &key);
    if args.on("json") {
        print_json(&status);
    } else {
        print!("{}", locks::describe(&status));
    }
    true
}
pub(crate) fn cert(args: &Args) -> bool {
    if args.item(0) == Some("off") {
        talk(&open_service(false), json!({"do": "cert", "name": ""}));
        println!("{}", L("已释放证书名称。已经签发的证书在到期前仍然有效。", "The name is given back. A certificate that was issued stays valid until it ends."));
        return true;
    }
    let old = talk(&open_service(false), json!({"do": "cert", "look": true}))["name"].take();
    if args.item(0).is_none() && old.is_null() {
        stop(L("还没有证书名称。例如 hahascale cert nas。", "There is no name yet. Try hahascale cert nas."));
    }
    let zone = crate::api::HOST;
    let wanted = args.item(0).map(|n| n.to_lowercase()).map(|n| public_cert::label(&n, zone).map(Into::into).unwrap_or(n));
    let full = wanted.as_ref().map(|n| format!("{n}.{zone}"));
    let mut request = json!({ "do": "cert" });
    if let (Some(label), Some(full)) = (&wanted, &full) {
        if old != full.as_str() {
            eprintln!("{}", public_cert::warning(full));
            request["name"] = label.as_str().into();
        }
    }
    eprintln!("{}", L("正在申请证书，第一次需要几分钟…", "Getting the certificate. The first time takes a few minutes…"));
    let reply = talk(&open_service(false), request);
    let name = words(&reply, "name");
    for (option, end, key) in [("cert-file", "crt", "certificate"), ("key-file", "key", "key")] {
        let file = args.text(option).map_or_else(|| format!("{name}.{end}"), Into::into);
        if file == "-" {
            print!("{}", words(&reply, key));
            continue;
        }
        let path = std::path::absolute(&file).unwrap_or_else(|e| stop(format!("{file}: {e}")));
        let (Some(folder), Some(short)) = (path.parent(), path.file_name()) else { stop(file) };
        if !text::write(folder, &short.to_string_lossy(), Some(words(&reply, key))) {
            stop(say!("无法写入 {}", "Could not write {}", path.display()));
        }
        eprintln!("{}{}", L("已保存 ", "Saved "), path.display());
    }
    true
}

pub(crate) fn web(args: &Args) -> bool {
    let listen = args.text("listen").unwrap_or("localhost:8088");
    let listen = if listen.starts_with(':') { format!("localhost{listen}") } else { listen.into() };
    let place = listen.to_socket_addrs().ok().and_then(|mut a| a.next()).unwrap_or_else(|| stop(say!("地址无效：{}", "Invalid address: {}", listen)));
    // The connection is not encrypted, and the key gives control.
    if !place.ip().is_loopback() {
        stop(L("只能监听本机地址，例如 localhost:8088。要在其他设备上查看，请用 hahascale set --webclient。", "Only an address of this computer works, such as localhost:8088. To look from another device, use hahascale set --webclient."));
    }
    ask("status");
    let server = TcpListener::bind(place).unwrap_or_else(|e| stop(format!("{listen}: {e}")));
    let key: Arc<str> = http::token().unwrap_or_else(|| exit(1)).into();
    let port = server.local_addr().map_or(0, |a| a.port());
    println!("{}\n\n    http://localhost:{port}/#{key}\n\n{}", L("在本机浏览器打开：", "Open this in a browser on this computer:"), L("不要把这个网址发给别人。按 Ctrl+C 停止。", "Keep this address private. Press Ctrl+C to stop."));
    let _ = std::io::stdout().flush();
    let readonly = args.on("readonly");
    for link in server.incoming().flatten() {
        let key = key.clone();
        thread::spawn(move || panel::door(link, Some(&key), readonly));
    }
    true
}

pub(crate) fn dns(args: &Args) -> bool {
    match (args.item(0), args.item(1)) {
        (None | Some("status"), None) => {
            let reply = ask("status");
            let more = &reply["extra"];
            let servers = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
            let servers: Vec<_> = servers.lines().filter_map(|l| l.strip_prefix("nameserver")).map(str::trim).collect();
            if args.on("json") {
                print_json(&json!({"accept-dns": more["accept-dns"], "domain": names::DOMAIN, "names": more["names"], "nameservers": servers}));
                return true;
            }
            println!("{}{}", L("设备名解析  ", "Device names  "), if more["accept-dns"] == true { L("已开启", "on") } else { L("已关闭。运行 hahascale set --accept-dns 开启", "off. Run hahascale set --accept-dns") });
            println!("{}{}", L("系统 DNS    ", "System DNS    "), servers.join(", "));
            for row in more["names"].as_array().into_iter().flatten() {
                let name = words(row, "name");
                println!("  {:<22}  {name}{}", words(row, "ip"), if name.contains('.') { String::new() } else { format!(".{}", names::DOMAIN) });
            }
            println!("{}", L("名称取自设备名，空格和符号变成减号，中文名可以直接使用。重名的设备没有名称，可用 hahascale set --hostname 改名。",
                "Names come from the device names, with hyphens for spaces and symbols. Devices with the same name have none. Rename them with hahascale set --hostname."));
            true
        }
        (Some("query"), Some(name)) => {
            let kind = args.item(2).unwrap_or("").to_uppercase();
            if !matches!(kind.as_str(), "" | "A" | "AAAA") {
                stop(L("只支持 A 和 AAAA。", "Only A and AAAA are supported."));
            }
            let found = (name, 0).to_socket_addrs().map_or(Vec::new(), |a| a.map(|a| a.ip()).collect());
            let mut found: Vec<_> = found.into_iter().filter(|ip| kind.is_empty() || ip.is_ipv4() == (kind == "A")).collect();
            found.dedup();
            if found.is_empty() {
                stop(say!("没有找到：{}", "Not found: {}", name));
            }
            for ip in found {
                println!("{ip}");
            }
            true
        }
        _ => stop(L("用法：hahascale dns [status | query 名称 [A|AAAA]]", "Usage: hahascale dns [status | query NAME [A|AAAA]]")),
    }
}

pub(crate) fn policy(args: &Args) -> bool {
    let reply = match args.item(0) {
        None | Some("list") => ask("status"),
        Some("reload") => talk(&open_service(false), json!({"do": "policy"})),
        _ => stop(L("用法：hahascale syspolicy [list | reload]", "Usage: hahascale syspolicy [list | reload]")),
    };
    let more = &reply["extra"];
    let rows = more["policy"].as_object().cloned().unwrap_or_default();
    if args.on("json") {
        print_json(&rows.into());
        return true;
    }
    if let Some(e) = more["policy_error"].as_str().filter(|e| !e.is_empty()) {
        println!("{e}");
    } else if rows.is_empty() {
        println!("{}", L("没有系统策略。管理员可在 /etc/hahascale/policy.json 固定设置，例如 {\"shields-up\": true}，然后运行 sudo hahascale syspolicy reload。",
            "There is no system policy. An administrator can fix settings in /etc/hahascale/policy.json, for example {\"shields-up\": true}, and run sudo hahascale syspolicy reload."));
        println!("{}{}", L("可用的名称：", "Known names: "), extras::SWITCHES.iter().map(|s| s.0).chain(["shields-up", "auto-update"]).collect::<Vec<_>>().join(", "));
    }
    for (name, value) in rows {
        println!("{name:<20} {value}");
    }
    true
}

/// The lines of "status" for what is in use.
pub(crate) fn show_status(more: &Value) {
    let list = |key: &str| more[key].as_array().cloned().unwrap_or_default();
    for row in list("routes") {
        let state = match words(&row, "state") {
            "on" => L("正在共享", "shared"),
            "refused" => L("未被接受，可能与其他设备的子网重叠", "refused. It may overlap a subnet of another device"),
            _ => L("等待在用户中心批准（设备 → 网络）", "waiting for approval in the user center (device, network)"),
        };
        println!("{}{}  {state}", L("共享子网  ", "Subnet    "), words(&row, "cidr"));
    }
    for row in list("via") {
        println!("{}{}  {} {}", L("可用子网  ", "Reachable "), words(&row, "cidr"), L("经由", "through"), words(&row, "ip"));
    }
    if more["ssh"] == true {
        println!("SSH       {}", L("同账号的设备可免密码登录本机", "devices of this account can sign in without a password"));
    }
    let count = more["serve"].as_object().map_or(0, |s| s.len());
    if count > 0 {
        println!("{}", say!("网页共享  {} 个端口，见 hahascale serve status", "Serving   {} ports. See hahascale serve status", count));
    }
    let count = more["drive"].as_object().map_or(0, |s| s.len());
    if count > 0 {
        println!("{}", say!("共享文件夹  {} 个，见 hahascale drive list", "Folders   {} shared. See hahascale drive list", count));
    }
    for (_, text) in more["problems"].as_object().into_iter().flatten() {
        println!("{}", text.as_str().unwrap_or_default());
    }
    let sites = more["apps"]["own"].as_array().map_or(0, Vec::len) + more["apps"]["used"].as_array().map_or(0, Vec::len);
    if sites > 0 {
        println!("{}", say!("应用连接器  {} 个网站，见 hahascale appc-routes", "Sites     {} through a connector. See hahascale appc-routes", sites));
    }
    if !words(more, "cert").is_empty() {
        println!("{}https://{}", L("证书名称  ", "Name      "), words(more, "cert"));
    }
    for d in list("unsigned") {
        println!("{}", say!("新设备 {} 还没有签名，不能互访。核对后运行 sudo hahascale lock sign {}", "The new device {} is not signed and cannot connect. To allow it, run sudo hahascale lock sign {}", words(&d, "name"), words(&d, "ip")));
    }
    for row in list("remote") {
        println!("{}", say!("用户中心请求开启 {}。查看并决定：sudo hahascale approve", "The user center asks for {}. To look and decide: sudo hahascale approve", words(&row, "name")));
    }
    if let Some(version) = more["update"].as_str() {
        println!("{}", say!("有新版本 {}，运行 sudo hahascale update 更新。", "Version {} is available. Run sudo hahascale update.", version));
    }
}

/// Two rows of the code share one line of text. Light on dark terminals and dark on light ones both scan.
pub(crate) fn qr(value: &str) -> String {
    let Ok(code) = qrcodegen::QrCode::encode_text(value, qrcodegen::QrCodeEcc::Low) else { return String::new() };
    let mut out = String::new();
    let size = code.size();
    for y in (-2..size + 2).step_by(2) {
        out += "\x1b[30;47m";
        for x in -2..size + 2 {
            out.push(match (code.get_module(x, y), code.get_module(x, y + 1)) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        out += "\x1b[0m\n";
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn codes() {
        let code = qr("https://haha2.cc.cd/user/#/device");
        let rows: Vec<_> = code.lines().collect();
        assert!(rows.len() >= 14 && rows.iter().all(|r| r.chars().count() == rows[0].chars().count()));
    }
}
