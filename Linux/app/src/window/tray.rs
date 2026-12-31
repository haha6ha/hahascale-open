//! The tray icon: StatusNotifierItem with a menu over D-Bus, which GNOME extensions, KDE and other desktops show.
use super::{app, post, ui, App};
use gtk::{gio, glib, prelude::*};
use hahascale::text::L;
use glib::{Variant, VariantDict, variant::ObjectPath, ToVariant};
use std::{cell::RefCell, sync::{atomic::{AtomicBool, AtomicU32, Ordering}, Mutex}};

const ITEM: &str = "/StatusNotifierItem";
const MENU: &str = "/MenuBar";
const WATCHER: &str = "org.kde.StatusNotifierWatcher";
const XML: &str = r#"<node>
<interface name="org.kde.StatusNotifierItem">
 <property name="Category" type="s" access="read"/><property name="Id" type="s" access="read"/>
 <property name="Title" type="s" access="read"/><property name="Status" type="s" access="read"/>
 <property name="WindowId" type="i" access="read"/><property name="IconName" type="s" access="read"/>
 <property name="IconPixmap" type="a(iiay)" access="read"/><property name="ToolTip" type="(sa(iiay)ss)" access="read"/>
 <property name="ItemIsMenu" type="b" access="read"/><property name="Menu" type="o" access="read"/>
 <method name="Activate"><arg type="i" direction="in"/><arg type="i" direction="in"/></method>
 <method name="SecondaryActivate"><arg type="i" direction="in"/><arg type="i" direction="in"/></method>
 <method name="ContextMenu"><arg type="i" direction="in"/><arg type="i" direction="in"/></method>
 <method name="Scroll"><arg type="i" direction="in"/><arg type="s" direction="in"/></method>
 <signal name="NewToolTip"/><signal name="NewTitle"/>
</interface>
<interface name="com.canonical.dbusmenu">
 <property name="Version" type="u" access="read"/><property name="TextDirection" type="s" access="read"/>
 <property name="Status" type="s" access="read"/><property name="IconThemePath" type="as" access="read"/>
 <method name="GetLayout"><arg type="i" direction="in"/><arg type="i" direction="in"/><arg type="as" direction="in"/>
  <arg type="u" direction="out"/><arg type="(ia{sv}av)" direction="out"/></method>
 <method name="GetGroupProperties"><arg type="ai" direction="in"/><arg type="as" direction="in"/><arg type="a(ia{sv})" direction="out"/></method>
 <method name="GetProperty"><arg type="i" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="out"/></method>
 <method name="Event"><arg type="i" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="in"/><arg type="u" direction="in"/></method>
 <method name="EventGroup"><arg type="a(isvu)" direction="in"/><arg type="ai" direction="out"/></method>
 <method name="AboutToShow"><arg type="i" direction="in"/><arg type="b" direction="out"/></method>
 <method name="AboutToShowGroup"><arg type="ai" direction="in"/><arg type="ai" direction="out"/><arg type="ai" direction="out"/></method>
 <signal name="LayoutUpdated"><arg type="u"/><arg type="i"/></signal>
</interface></node>"#;

/// An empty title is a separator.
#[derive(Clone, PartialEq)]
struct Item {
    id: i32,
    title: String,
    on: bool,
}
static ITEMS: Mutex<Vec<Item>> = Mutex::new(Vec::new());
static REVISION: AtomicU32 = AtomicU32::new(1);
static SHOWN: AtomicBool = AtomicBool::new(false);
thread_local!(static BUS: RefCell<Option<gio::DBusConnection>> = const { RefCell::new(None) });

pub fn shown() -> bool {
    SHOWN.load(Ordering::Relaxed)
}

fn title(app: &App) -> String {
    app.get(|s| match s.status.state.as_str() {
        _ if s.busy => L("正在更新连接…", "Updating…").into(),
        "on" => format!("{}  ·  {}", L("已连接", "Connected"), s.status.ip),
        "waiting" | "connecting" => L("等待重连", "Reconnecting").into(),
        "down" => L("已断开", "Disconnected").into(),
        "login" => L("正在登录…", "Signing in…").into(),
        _ => L("未登录", "Signed out").into(),
    })
}
fn items(app: &App) -> Vec<Item> {
    let (signed, state, busy) = app.get(|s| (s.status.signed() && s.status.mine(), s.status.state.clone(), s.busy));
    let item = |id, title: &str, on| Item { id, title: title.into(), on };
    let mut all = vec![item(1, &format!("hahascale   ·   {}", title(app)), false), item(2, L("打开 hahascale", "Open hahascale"), true)];
    if signed {
        all.push(item(90, "", false));
        all.push(item(3, if state == "on" { L("断开连接", "Disconnect") } else { L("重新连接", "Reconnect") }, !busy));
        if state == "waiting" {
            all.push(item(7, L("停止自动重连", "Stop retrying"), !busy));
        }
        if state == "on" {
            all.push(item(4, L("复制本机 IP", "Copy local IP"), !busy));
            all.push(item(5, &(L("出口节点    ", "Exit node    ").to_string() + &app.exit_label().0), !busy));
        }
        all.push(item(6, L("设置", "Settings"), !busy));
    }
    all.push(item(91, "", false));
    all.push(item(9, L("退出程序", "Quit hahascale"), true));
    all
}
fn choose(app: &App, id: i32) {
    match id {
        2 => app.reveal(),
        3 => {
            // Leaving an exit asks first, which needs the window.
            app.toggle_connection();
        }
        7 => app.stop_retry(),
        4 => app.copy(&app.get(|s| s.status.ip.clone())),
        5 => {
            app.reveal();
            app.home();
            app.choose_exit();
        }
        6 => {
            app.reveal();
            app.show_account();
        }
        9 => app.quit(),
        _ => {}
    }
}

fn properties(item: &Item) -> Variant {
    let all = VariantDict::new(None);
    if item.title.is_empty() {
        all.insert("type", "separator");
    } else {
        all.insert("label", item.title.replace('_', "__"));
        all.insert("enabled", item.on);
    }
    all.end()
}
fn layout() -> Variant {
    let children: Vec<Variant> = hahascale::api::lock(&ITEMS)
        .iter()
        .map(|i| Variant::tuple_from_iter([i.id.to_variant(), properties(i), Vec::<Variant>::new().to_variant()]))
        .collect();
    let root = VariantDict::new(None);
    root.insert("children-display", "submenu");
    let root = Variant::tuple_from_iter([0i32.to_variant(), root.end(), children.to_variant()]);
    Variant::tuple_from_iter([REVISION.load(Ordering::Relaxed).to_variant(), root])
}
fn pixmap() -> Variant {
    let mut all = Vec::new();
    for size in [22i32, 32, 64] {
        let Some(mut surface) = ui::app_icon(size) else { continue };
        let stride = surface.stride() as usize;
        let Ok(data) = surface.data() else { continue };
        let mut bytes = Vec::with_capacity((size * size * 4) as usize);
        for line in data.chunks(stride).take(size as usize) {
            for p in line[..size as usize * 4].chunks_exact(4) {
                let value = u32::from_ne_bytes([p[0], p[1], p[2], p[3]]);
                // Cairo stores the colours multiplied by the opacity.
                let a = value >> 24;
                let part = |shift: u32| if a == 0 { 0 } else { ((value >> shift & 255) * 255 / a).min(255) as u8 };
                bytes.extend([a as u8, part(16), part(8), part(0)]);
            }
        }
        all.push((size, size, bytes));
    }
    all.to_variant()
}
fn property(name: &str) -> Variant {
    let status = hahascale::api::lock(&ITEMS).first().map(|i| i.title.clone()).unwrap_or_default();
    match name {
        "Category" => "ApplicationStatus".to_variant(),
        "Id" => "hahascale".to_variant(),
        "Title" => "hahascale".to_variant(),
        "Status" => "Active".to_variant(),
        "WindowId" => 0i32.to_variant(),
        "IconPixmap" => pixmap(),
        "ToolTip" => (String::new(), Vec::<(i32, i32, Vec<u8>)>::new(), status, String::new()).to_variant(),
        "ItemIsMenu" => false.to_variant(),
        "Menu" => ObjectPath::try_from(MENU.to_string()).map_or_else(|_| "".to_variant(), |p| p.to_variant()),
        "Version" => 3u32.to_variant(),
        "TextDirection" => "ltr".to_variant(),
        "IconThemePath" => Vec::<String>::new().to_variant(),
        _ => "".to_variant(),
    }
}
fn call(method: &str, args: &Variant) -> Option<Variant> {
    let found = |id: i32| hahascale::api::lock(&ITEMS).iter().find(|i| i.id == id).cloned();
    let clicked = |id: i32, event: &str| {
        if event == "clicked" && found(id).is_some_and(|i| i.on) {
            post(move |app| choose(app, id));
        }
    };
    match method {
        "Activate" | "SecondaryActivate" => post(App::reveal),
        "GetLayout" => return Some(layout()),
        "GetGroupProperties" => {
            let ids: Vec<i32> = args.child_value(0).get().unwrap_or_default();
            let all: Vec<Variant> = hahascale::api::lock(&ITEMS).iter().filter(|i| ids.is_empty() || ids.contains(&i.id))
                .map(|i| Variant::tuple_from_iter([i.id.to_variant(), properties(i)])).collect();
            let kind = glib::VariantTy::new("(ia{sv})").ok()?;
            return Some(Variant::tuple_from_iter([Variant::array_from_iter_with_type(kind, all)]));
        }
        "GetProperty" => {
            let (id, name): (i32, String) = args.get()?;
            let value = found(id).and_then(|i| VariantDict::new(Some(&properties(&i))).lookup_value(&name, None));
            return Some(Variant::tuple_from_iter([value.unwrap_or("".to_variant()).to_variant()]));
        }
        "Event" => clicked(args.child_value(0).get()?, &args.child_value(1).get::<String>()?),
        "EventGroup" => {
            for event in args.child_value(0).iter() {
                clicked(event.child_value(0).get()?, &event.child_value(1).get::<String>()?);
            }
            return Some((Vec::<i32>::new(),).to_variant());
        }
        "AboutToShow" => return Some((false,).to_variant()),
        "AboutToShowGroup" => return Some((Vec::<i32>::new(), Vec::<i32>::new()).to_variant()),
        _ => {}
    }
    Some(().to_variant())
}

pub fn update(app: &App) {
    let now = items(app);
    let changed = {
        let mut old = hahascale::api::lock(&ITEMS);
        let changed = *old != now;
        *old = now;
        changed
    };
    if !changed {
        return;
    }
    let revision = REVISION.fetch_add(1, Ordering::Relaxed) + 1;
    BUS.with_borrow(|bus| {
        if let Some(bus) = bus {
            let _ = bus.emit_signal(None, MENU, "com.canonical.dbusmenu", "LayoutUpdated", Some(&(revision, 0i32).to_variant()));
            let _ = bus.emit_signal(None, ITEM, "org.kde.StatusNotifierItem", "NewToolTip", None);
        }
    });
}
pub fn start() {
    update(&app());
    let Ok(bus) = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE) else { return };
    let Ok(node) = gio::DBusNodeInfo::for_xml(XML) else { return };
    for (path, name) in [(ITEM, "org.kde.StatusNotifierItem"), (MENU, "com.canonical.dbusmenu")] {
        let Some(interface) = node.lookup_interface(name) else { return };
        let done = bus.register_object(
            path, &interface,
            |_, _, _, _, method, args, answer| {
                if let Some(reply) = call(method, &args) {
                    answer.return_value(Some(&reply));
                } else {
                    answer.return_value(None);
                }
            },
            |_, _, _, _, name| property(name),
            |_, _, _, _, _, _| false,
        );
        if done.is_err() {
            return;
        }
    }
    // The panel may start later than this window, or start again.
    gio::bus_watch_name_on_connection(
        &bus, WATCHER, gio::BusNameWatcherFlags::NONE,
        |bus, _, _| {
            let own = bus.unique_name().map(|n| n.to_string()).unwrap_or_default();
            bus.call(Some(WATCHER), "/StatusNotifierWatcher", WATCHER, "RegisterStatusNotifierItem", Some(&(own,).to_variant()), None,
                     gio::DBusCallFlags::NONE, 5000, gio::Cancellable::NONE, |done| {
                SHOWN.store(done.is_ok(), Ordering::Relaxed);
            });
        },
        |_, _| {
            SHOWN.store(false, Ordering::Relaxed);
            // A hidden window without a tray could not be opened again.
            post(|app| {
                if app.window.is_visible() {
                    return;
                }
                glib::timeout_add_local_once(std::time::Duration::from_secs(8), || {
                    if !shown() && !crate::app().window.is_visible() {
                        crate::app().window.iconify();
                        crate::app().window.show();
                    }
                });
            });
        },
    );
    BUS.set(Some(bus));
}
