//! Widget kit. Sizes and colours follow the Windows client. The CSS below replaces the theme of the desktop.
use super::app;
use gtk::{cairo, gdk, glib, prelude::*, Orientation, Widget};
use hahascale::text::L;
use std::{cell::Cell, f64::consts::PI, rc::Rc, time::Instant};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Tint {
    Bg,
    Surface,
    Accent,
    Soft,
    Ink,
    Muted,
    Violet,
    Stroke,
    Green,
    Amber,
    Danger,
    /// For pausing a device.
    Halt,
    Idle,
    /// The colour of the button around it.
    Plain,
}
use Tint::*;
/// Name, dark and light.
const TINTS: [(Tint, &str, &str, &str); 13] = [
    (Bg, "bg", "#131217", "#F7F7FA"),
    (Surface, "surface", "#201F26", "#FFFFFF"),
    (Accent, "accent", "#A71AFF", "#A71AFF"),
    (Soft, "soft", "#392449", "#F4E8FF"),
    (Ink, "ink", "#F7F5FA", "#211D28"),
    (Muted, "muted", "#B3B0BF", "#66616F"),
    (Violet, "violet", "#DBA5FF", "#8720CD"),
    (Stroke, "stroke", "#37343F", "#E7E4EC"),
    (Green, "green", "#62D7AD", "#087754"),
    (Amber, "amber", "#FBC670", "#986103"),
    (Danger, "danger", "#FF8F9F", "#B53941"),
    (Halt, "halt", "#FF9297", "#B53941"),
    (Idle, "idle", "#686570", "#686570"),
];
const CSS: &str = "
.haha, .haha * { all: unset; }
.haha, menu.haha { font-family: 'hahascale UI', sans-serif; }
.haha { color: @ink; font-size: 14px; }
.haha.view { background-color: @bg; }
.haha .mono { font-weight: 400; font-family: Consolas, 'DejaVu Sans Mono', 'Noto Sans Mono', 'Liberation Mono', 'Ubuntu Mono', monospace; }
.haha label.n { font-weight: 400; }
.haha label.b { font-weight: 700; }
.haha .bubble { background-color: #3B3844; border-radius: 22px; padding: 11px 20px 12px 20px; }
.haha .bubble label { color: white; font-size: 14px; }
.haha .card { background-color: @surface; border: 1px solid @stroke; border-radius: 16px; }
.haha .card.exit { border-radius: 15px; }
.haha .card.side { border-radius: 18px; }
.haha .card.rail { border-radius: 20px; }
.haha .plaincard { background-color: @surface; border-radius: 12px; }
.haha .softcard { background-color: @soft; border-radius: 12px; }
.haha .sheet { background-color: @surface; border-radius: 22px 22px 0 0; }
.haha .sheet.wide { border-radius: 22px; }
.haha .badge { background-color: @soft; border-radius: 14px; }
.haha .scrim { background-color: alpha(black, @scrim); }
.haha .line { border-bottom: 1px solid @stroke; }
.haha .picked { background-color: @soft; border-radius: 12px; }
.haha button { border-radius: 13px; outline-offset: 1px; -gtk-outline-radius: 8px; outline-color: @accent; }
.haha button:focus { outline-style: solid; outline-width: 2px; }
.haha button:hover { opacity: 0.82; }
.haha button:active { opacity: 0.68; }
.haha button:disabled { opacity: 0.48; }
.haha button.main { background-color: @accent; color: white; padding: 11px 12px; font-size: 15px; font-weight: 700; }
.haha button.soft { background-color: @soft; color: @violet; padding: 11px 12px; font-size: 15px; font-weight: 700; }
.haha button.always { padding: 11px 12px; }
.haha button.option { padding: 9px 0; }
.haha button.switch { padding: 8px 0; }
.haha button.soft.tab { padding: 0; }
.haha button.quiet { background-color: @surface; padding: 11px 12px; font-size: 15px; font-weight: 700; }
.haha button.framed { border: 1px solid @stroke; }
.haha button.small { padding: 5px 10px; font-size: 14px; }
.haha button.small.pill { padding: 6px 2px; }
.haha button.light { font-weight: 400; }
.haha button.icon.picked { background-color: @soft; border-radius: 24px; }
.haha button.pill { border-radius: 22px; }
.haha button.icon { border-radius: 24px; }
.haha button.icon:hover { background-color: alpha(@violet, 0.12); }
.haha button.device { padding: 8px 5px 8px 6px; border-radius: 12px; }
.haha .avatar { background-color: @soft; border-radius: 20px; color: @violet; font-size: 16px; font-weight: 700; }
.haha .field { background-color: @surface; border: 1px solid @stroke; border-radius: 12px; }
.haha .field.search { border-radius: 26px; }
.haha .field.focused { border-color: @accent; }
.haha entry { color: @ink; font-size: 16px; padding: 0 12px; caret-color: @ink; }
.haha entry selection, .haha textview text selection, .haha label selection { background-color: @accent; color: white; }
.haha textview, .haha textview text { color: @ink; }
.haha scrollbar { padding: 1px 1px 1px 3px; }
.haha scrollbar slider { min-width: 13px; min-height: 24px; border-radius: 3px; background-color: @handle; }
.haha scrollbar slider:hover { background-color: #8C829C; }
.haha scrollbar slider:active { background-color: #C990ED; }
.haha.night { background-color: #131217; color: #F7F5FA; }
.haha.night .plaincard { background-color: #201F26; }
.haha.night .field { background-color: #131217; border: 1px solid #37343F; border-radius: 6px; }
.haha.night entry { color: #F7F5FA; caret-color: #F7F5FA; font-size: 14px; }
.haha.night textview, .haha.night textview text { color: #F7F5FA; }
.haha.night button.soft { background-color: #392449; color: #DBA5FF; }
.haha.night button.small { padding: 7px 12px; }
menu.haha { background-color: @surface; border: 1px solid @stroke; border-radius: 10px; padding: 5px; }
menu.haha menuitem { padding: 0 15px 0 10px; min-width: 175px; min-height: 42px; border-radius: 6px; font-size: 15px; }
menu.haha menuitem:hover { background-color: @soft; }
menu.haha menuitem:disabled { opacity: 0.48; }
tooltip, tooltip * { all: unset; }
tooltip, tooltip.background { background-color: #F1F2F7; border: 1px solid #767676; font-family: 'hahascale UI', sans-serif; }
tooltip label { color: #575757; font-size: 12px; }
";

thread_local! {
    static LIGHT: Cell<bool> = const { Cell::new(false) };
    static STYLE: gtk::CssProvider = gtk::CssProvider::new();
}
pub fn set_light(light: bool) {
    LIGHT.set(light);
    let mut css = String::new();
    for (_, name, dark, bright) in TINTS {
        let value = if light { bright } else { dark };
        css += &format!("@define-color {name} {value};\n.haha .c-{name}, .haha button.c-{name} {{ color: {value}; }}\n");
    }
    css += if light { "@define-color placeholder_text_color #66616F;\n" } else { "@define-color placeholder_text_color #B3B0BF;\n" };
    // Named colours come first and the classes for text last, so that they win.
    let (names, classes): (Vec<_>, Vec<_>) = css.lines().partition(|l| l.starts_with('@'));
    let night: String = TINTS.iter().map(|(_, name, dark, _)| format!(".haha.night .c-{name} {{ color: {dark}; }}\n")).collect();
    let handle = if light { "#C9C5D1" } else { "#4A4754" };
    let sizes: String = (12..=30).map(|n| format!(".haha .s{n} {{ font-size: {n}px; }}\n")).collect();
    let rules = CSS.replace("@scrim", if light { "0.32" } else { "0.5" }).replace("@handle", handle);
    let all = format!("{}\n{rules}\n{sizes}{}{night}", names.join("\n"), classes.join("\n"));
    STYLE.with(|style| {
        if let Err(e) = style.load_from_data(all.as_bytes()) {
            eprintln!("hahascale: {e}");
        }
        if let Some(screen) = gdk::Screen::default() {
            gtk::StyleContext::add_provider_for_screen(&screen, style, gtk::STYLE_PROVIDER_PRIORITY_USER + 1);
        }
    });
}
/// The value of a colour in the theme now, from 0 to 1.
pub fn rgb(tint: Tint) -> [f64; 3] {
    let light = LIGHT.get();
    let value = TINTS.iter().find(|t| t.0 == tint).map_or("#000000", |t| if light { t.3 } else { t.2 });
    [1, 3, 5].map(|at| u8::from_str_radix(&value[at..at + 2], 16).map_or(0.0, |v| f64::from(v) / 255.0))
}
fn paint(cr: &cairo::Context, tint: Tint, alpha: f64) {
    let [r, g, b] = rgb(tint);
    cr.set_source_rgba(r, g, b, alpha);
}

// -- layout ------------------------------------------------------------------
pub trait Look: IsA<Widget> + Sized {
    fn gap(self, top: i32, bottom: i32) -> Self {
        self.set_margin_top(top);
        self.set_margin_bottom(bottom);
        self
    }
    fn side(self, x: i32) -> Self {
        self.set_margin_start(x);
        self.set_margin_end(x);
        self
    }
    fn after(self, x: i32) -> Self {
        self.set_margin_end(x);
        self
    }
    fn class(self, names: &str) -> Self {
        for name in names.split(' ') {
            self.style_context().add_class(name);
        }
        self
    }
    fn switch_class(&self, name: &str, on: bool) {
        let style = self.style_context();
        if on {
            style.add_class(name);
        } else {
            style.remove_class(name);
        }
    }
    fn least(self, width: i32, height: i32) -> Self {
        self.set_size_request(width, height);
        self
    }
    fn middle(self) -> Self {
        self.set_valign(gtk::Align::Center);
        self
    }
    fn enabled(self, on: bool) -> Self {
        self.set_sensitive(on);
        self
    }
    /// Name for screen readers, and the hint under the pointer.
    fn hint(self, text: &str) -> Self {
        self.set_tooltip_text(Some(text));
        self.named(text)
    }
    fn named(self, text: &str) -> Self {
        if let Some(a) = self.accessible() {
            a.set_name(text);
        }
        self
    }
    /// Shown only while on. show_all does not change it.
    fn show_if(&self, on: bool) {
        self.set_no_show_all(true);
        if on {
            // show_all skips this widget, so its children need their own.
            if let Some(c) = self.dynamic_cast_ref::<gtk::Container>() {
                c.foreach(|w| w.show_all());
            }
        }
        self.set_visible(on);
    }
    fn any(self) -> Widget {
        self.upcast()
    }
}
impl<W: IsA<Widget>> Look for W {}

pub fn stack(items: Vec<Widget>) -> gtk::Box {
    let all = gtk::Box::new(Orientation::Vertical, 0);
    for item in items {
        all.pack_start(&item, false, false, 0);
    }
    all
}
/// The first item takes the free width.
pub fn row(first: Widget, others: Vec<Widget>) -> gtk::Box {
    let all = gtk::Box::new(Orientation::Horizontal, 0);
    all.pack_start(&first, true, true, 0);
    for item in others {
        all.pack_start(&item, false, false, 0);
    }
    all
}
/// The second item takes the free width.
pub fn beside(first: Widget, rest: Widget) -> gtk::Box {
    let all = gtk::Box::new(Orientation::Horizontal, 0);
    all.pack_start(&first, false, false, 0);
    all.pack_start(&rest, true, true, 0);
    all
}
pub fn even(gap: i32, items: Vec<Widget>) -> gtk::Box {
    let all = gtk::Box::new(Orientation::Horizontal, gap);
    all.set_homogeneous(true);
    for item in items {
        all.pack_start(&item, true, true, 0);
    }
    all
}
pub fn clear(holder: &impl IsA<gtk::Container>) {
    for child in holder.children() {
        // SAFETY: nothing keeps a page that was left. A late update of a destroyed label does nothing.
        unsafe { child.destroy() };
    }
}
/// A box with padding and a background.
pub fn card(child: Widget, class: &str, x: i32, y: i32) -> gtk::Box {
    let all = gtk::Box::new(Orientation::Vertical, 0).class(class);
    all.pack_start(&child.side(x).gap(y, y), true, true, 0);
    all
}
pub fn group(items: Vec<Widget>) -> Widget {
    card(stack(items).any(), "card", 16, 12).gap(0, 12).any()
}
pub fn scroll(child: &impl IsA<Widget>) -> gtk::ScrolledWindow {
    let view = gtk::ScrolledWindow::new(gtk::Adjustment::NONE, gtk::Adjustment::NONE);
    view.set_policy(gtk::PolicyType::Never, gtk::PolicyType::Automatic);
    view.set_overlay_scrolling(false);
    view.add(child);
    drag_scroll(&view);
    view
}
/// The position of a list. None once its page is closed, which delayed work may meet.
pub fn bar(view: &gtk::ScrolledWindow) -> Option<gtk::Adjustment> {
    view.vscrollbar()?;
    Some(view.vadjustment())
}
pub fn scroll_to(view: &gtk::ScrolledWindow, offset: f64) {
    if let Some(bar) = bar(view) {
        bar.set_value(offset);
    }
}
/// Start a new list at this position. It has a height, and so positions, only after its first layout.
pub fn start_at(view: &gtk::ScrolledWindow, offset: f64) {
    let offset = Cell::new(Some(offset).filter(|v| *v > 0.0));
    view.vadjustment().connect_changed(move |bar| {
        if bar.page_size() > 1.0 {
            if let Some(offset) = offset.take() {
                bar.set_value(offset);
            }
        }
    });
}
/// Drag a list with the mouse, as on a touch screen. It coasts after the release.
fn drag_scroll(view: &gtk::ScrolledWindow) {
    #[derive(Clone, Copy)]
    struct Drag {
        from: f64,
        last: f64,
        speed: f64,
        at: Instant,
        moving: bool,
    }
    let state = Rc::new(Cell::new(Drag { from: 0.0, last: 0.0, speed: 0.0, at: Instant::now(), moving: false }));
    let coast: Rc<Cell<Option<gtk::TickCallbackId>>> = Rc::default();
    let stop = |coast: &Cell<Option<gtk::TickCallbackId>>| {
        if let Some(id) = coast.take() {
            id.remove();
        }
    };
    let drag = gtk::GestureDrag::new(view);
    drag.set_propagation_phase(gtk::PropagationPhase::Capture);
    let (s, c, v) = (state.clone(), coast.clone(), view.downgrade());
    drag.connect_drag_begin(move |drag, _, _| {
        stop(&c);
        let Some(bar) = v.upgrade().and_then(|v| bar(&v)) else { return };
        let mut event = drag.last_event(drag.current_sequence().as_ref());
        let under = event.as_mut().and_then(|e| gtk::event_widget(e));
        // Text is selected and the scroll bar moved with the same button. A touch screen scrolls by itself.
        let touch = event.as_ref().is_some_and(|e| e.event_type() == gdk::EventType::TouchBegin);
        let own = under.is_some_and(|w| w.is::<gtk::Entry>() || w.is::<gtk::TextView>() || w.is::<gtk::Scrollbar>());
        if own || touch || bar.upper() <= bar.page_size() {
            drag.set_state(gtk::EventSequenceState::Denied);
        }
        s.set(Drag { from: bar.value(), last: 0.0, speed: 0.0, at: Instant::now(), moving: false });
    });
    let (s, v) = (state.clone(), view.downgrade());
    drag.connect_drag_update(move |drag, x, y| {
        let Some(bar) = v.upgrade().and_then(|v| bar(&v)) else { return };
        let mut now = s.get();
        if !now.moving {
            if x * x + y * y < 64.0 {
                return;
            }
            // The button below is not clicked any more.
            drag.set_state(gtk::EventSequenceState::Claimed);
            now.moving = true;
        }
        let elapsed = now.at.elapsed().as_secs_f64() * 1000.0;
        let next = (now.from - y).clamp(0.0, bar.upper() - bar.page_size());
        let rate = (now.last - y) / elapsed.max(8.0);
        let inside = next > 0.0 && next < bar.upper() - bar.page_size();
        now.speed = if inside { (now.speed * 0.45 + rate * 0.55).clamp(-3.0, 3.0) } else { 0.0 };
        bar.set_value(next);
        (now.last, now.at) = (y, Instant::now());
        s.set(now);
    });
    let (s, c, v) = (state, coast, view.downgrade());
    drag.connect_drag_end(move |_, _, _| {
        let now = s.get();
        if !now.moving || now.at.elapsed().as_millis() > 85 || now.speed.abs() < 0.12 {
            return;
        }
        let Some(view) = v.upgrade() else { return };
        let (speed, last) = (Cell::new(now.speed), Cell::new(Instant::now()));
        c.set(Some(view.add_tick_callback(move |view, _| {
            let elapsed = (last.replace(Instant::now()).elapsed().as_secs_f64() * 1000.0).min(48.0);
            speed.set(speed.get() * (-elapsed / 190.0).exp());
            let Some(bar) = bar(view) else { return glib::ControlFlow::Break };
            let (most, next) = (bar.upper() - bar.page_size(), bar.value() + speed.get() * elapsed);
            bar.set_value(next.clamp(0.0, most));
            if speed.get().abs() < 0.025 || next <= 0.0 || next >= most {
                return glib::ControlFlow::Break;
            }
            glib::ControlFlow::Continue
        })));
    });
    // The gesture lives as long as its list.
    let keep = Cell::new(Some(drag));
    view.connect_destroy(move |_| drop(keep.take()));
}

// -- text --------------------------------------------------------------------
pub fn tint(label: &gtk::Label, value: Tint) {
    for (t, name, ..) in TINTS {
        label.switch_class(&format!("c-{name}"), t == value);
    }
}
fn plain(text: &str, size: u32, color: Tint, strong: bool) -> gtk::Label {
    let label = gtk::Label::new(Some(text)).class(&format!("s{size}"));
    label.style_context().add_class(if strong { "b" } else { "n" });
    tint(&label, color);
    label.set_xalign(0.0);
    label
}
/// Text that wraps. It never makes its page wider.
pub fn label(text: &str, size: u32, color: Tint, strong: bool) -> gtk::Label {
    let label = plain(text, size, color, strong);
    label.set_line_wrap(true);
    label.set_line_wrap_mode(gtk::pango::WrapMode::WordChar);
    label.set_max_width_chars(1);
    label.set_hexpand(true);
    label
}
/// One line, shortened if there is no room.
pub fn single(text: &str, size: u32, color: Tint, strong: bool) -> gtk::Label {
    let label = plain(text, size, color, strong);
    label.set_ellipsize(gtk::pango::EllipsizeMode::End);
    label
}
/// One line at its full width, for short words beside other text.
pub fn word(text: &str, size: u32, color: Tint, strong: bool) -> gtk::Label {
    plain(text, size, color, strong)
}
pub fn centered(text: &str, size: u32, color: Tint, strong: bool) -> gtk::Label {
    let label = label(text, size, color, strong);
    label.set_justify(gtk::Justification::Center);
    label.set_xalign(0.5);
    label
}

// -- buttons -----------------------------------------------------------------
pub fn button(child: &impl IsA<Widget>, class: &str, action: impl Fn() + 'static) -> gtk::Button {
    let b = gtk::Button::new().class(class);
    b.add(child);
    b.connect_clicked(move |_| action());
    b.connect_button_press_event(|b, _| {
        // The mouse hides the frame of the keyboard focus, as on Windows.
        if let Some(window) = b.toplevel().and_then(|w| w.downcast::<gtk::Window>().ok()) {
            window.set_focus_visible(false);
        }
        glib::Propagation::Proceed
    });
    b.connect_enter_notify_event(|b, _| {
        let hand = gdk::Cursor::from_name(&b.display(), "pointer");
        if let Some(w) = b.window() {
            w.set_cursor(hand.as_ref());
        }
        glib::Propagation::Proceed
    });
    b.connect_leave_notify_event(|b, _| {
        if let Some(w) = b.window() {
            w.set_cursor(None);
        }
        glib::Propagation::Proceed
    });
    b
}
fn titled(title: &str, class: &str, action: impl Fn() + 'static) -> gtk::Button {
    let words = gtk::Label::new(Some(title));
    words.set_line_wrap(true);
    words.set_justify(gtk::Justification::Center);
    button(&words, class, action).named(title)
}
pub fn main_button(title: &str, action: impl Fn() + 'static) -> gtk::Button {
    titled(title, "main", action).least(-1, 48)
}
pub fn soft_button(title: &str, action: impl Fn() + 'static) -> gtk::Button {
    titled(title, "soft", action).least(-1, 48)
}
pub fn small_button(title: &str, class: &str, action: impl Fn() + 'static) -> gtk::Button {
    titled(title, &format!("{class} small"), action).least(-1, 48)
}
/// A button of the page, like the others but with its own colours.
pub fn wide_button(title: &str, class: &str, action: impl Fn() + 'static) -> gtk::Button {
    titled(title, class, action).least(-1, 48)
}
pub fn choice(title: &str, on: bool, action: impl Fn() + 'static) -> gtk::Button {
    if on { main_button(title, action) } else { soft_button(title, action) }
}
pub fn icon_button(glyph: &'static str, title: &str, color: Tint, action: impl Fn() + 'static) -> gtk::Button {
    button(&icon(glyph, color, 21), "icon", action).least(48, 48).middle().hint(title)
}
pub fn set_title(b: &gtk::Button, title: &str) {
    if let Some(words) = b.child().and_then(|c| c.downcast::<gtk::Label>().ok()) {
        words.set_text(title);
    }
    if let Some(a) = b.accessible() {
        a.set_name(title);
    }
}
/// Right click, a long press and the menu key open a menu.
pub fn with_menu(target: &gtk::Button, make: impl Fn() -> gtk::Menu + 'static) {
    let make = Rc::new(make);
    let m = make.clone();
    target.connect_button_press_event(move |_, event| {
        if event.button() != 3 {
            return glib::Propagation::Proceed;
        }
        m().popup_at_pointer(Some(event));
        glib::Propagation::Stop
    });
    let m = make.clone();
    target.connect_popup_menu(move |b| {
        m().popup_at_widget(b, gdk::Gravity::SouthWest, gdk::Gravity::NorthWest, None);
        true
    });
    let press = gtk::GestureLongPress::new(target);
    press.set_propagation_phase(gtk::PropagationPhase::Capture);
    press.connect_pressed(move |press, _, _| {
        press.set_state(gtk::EventSequenceState::Claimed);
        let event = press.last_event(press.last_updated_sequence().as_ref());
        let menu = make();
        // Letting go would close the menu at once.
        let held = Cell::new(true);
        menu.connect_button_release_event(move |_, _| if held.replace(false) { glib::Propagation::Stop } else { glib::Propagation::Proceed });
        menu.popup_at_pointer(event.as_ref());
    });
    // The gesture lives as long as its button.
    let keep = Cell::new(Some(press));
    target.connect_destroy(move |_| drop(keep.take()));
}
pub struct Entry {
    pub title: String,
    pub on: bool,
    pub glyph: &'static str,
    pub color: Tint,
    pub action: Box<dyn Fn()>,
}
pub fn item(title: &str, glyph: &'static str, on: bool, action: impl Fn() + 'static) -> Entry {
    Entry { title: title.into(), on, glyph, color: Ink, action: Box::new(action) }
}
pub fn menu(items: Vec<Entry>) -> gtk::Menu {
    let menu = gtk::Menu::new().class("haha");
    menu.set_reserve_toggle_size(false);
    for Entry { title, on, glyph, color, action } in items {
        let words = word(&title, 15, color, false);
        let item = gtk::MenuItem::new().named(&title);
        if glyph.is_empty() {
            item.add(&words);
        } else {
            let line = beside(icon(glyph, Muted, 20).side(2).any(), words.any());
            line.set_spacing(12);
            item.add(&line);
        }
        item.set_sensitive(on);
        item.connect_activate(move |_| action());
        menu.append(&item);
    }
    menu.set_attach_widget(Some(&app().window));
    menu.connect_selection_done(|m| {
        let m = m.clone();
        // SAFETY: the menu is closed and the chosen action has run.
        glib::idle_add_local_once(move || unsafe { m.destroy() });
    });
    menu.show_all();
    menu
}

// -- pictures ----------------------------------------------------------------
fn glyph(name: &str) -> &'static str {
    match name {
        "device" => "M4,4 H20 Q22,4 22,6 V15 Q22,17 20,17 H4 Q2,17 2,15 V6 Q2,4 4,4 Z M12,17 V20 M8,20 H16",
        "mobile" => "M8,2 H16 Q18,2 18,4 V20 Q18,22 16,22 H8 Q6,22 6,20 V4 Q6,2 8,2 Z M11,19 H13",
        "server" => "M5,4 H19 Q21,4 21,6 V9 Q21,11 19,11 H5 Q3,11 3,9 V6 Q3,4 5,4 Z M5,13 H19 Q21,13 21,15 V18 Q21,20 19,20 H5 Q3,20 3,18 V15 Q3,13 5,13 Z M6,7.5 H7 M6,16.5 H7",
        "settings" => "M9,12 A3,3 0 1 0 15,12 A3,3 0 1 0 9,12 M4,12 A8,8 0 1 0 20,12 A8,8 0 1 0 4,12 M12,2 V4 M12,20 V22 M2,12 H4 M20,12 H22 M5,5 L6.4,6.4 M17.6,17.6 L19,19 M19,5 L17.6,6.4 M6.4,17.6 L5,19",
        "star" => "M12,2 L14.94,7.95 21.51,8.91 16.76,13.55 17.88,20.09 12,17 6.12,20.09 7.24,13.55 2.49,8.91 9.06,7.95 Z",
        "next" => "M9,6 L15,12 9,18",
        "web" => "M2.5,12 A9.5,9.5 0 1 0 21.5,12 A9.5,9.5 0 1 0 2.5,12 Z M2.5,12 H21.5 M8,12 A4,9.5 0 1 0 16,12 A4,9.5 0 1 0 8,12",
        "refresh" => "M18,6.65 A8,8 0 1 1 11.3,4 M20,3 V9 H14",
        "share" => "M7.6,10.5 L15.8,5.8 M7.6,13.5 L15.8,18.2 M2,12 A3,3 0 1 1 8,12 A3,3 0 1 1 2,12 M15,5 A3,3 0 1 1 21,5 A3,3 0 1 1 15,5 M15,19 A3,3 0 1 1 21,19 A3,3 0 1 1 15,19",
        "filter" => "M3,5 H21 M6,12 H18 M9,19 H15",
        "copy" => "M10,8 H19 Q21,8 21,10 V19 Q21,21 19,21 H10 Q8,21 8,19 V10 Q8,8 10,8 Z M4,15 L3,14 V4 L4,3 H14 L15,4",
        "pin" => "M7,3 H17 M8,3 V11 L5,15 H19 L16,11 V3 M12,15 V22",
        "ping" => "M4.5,4.7 A10.5,10.5 0 0 0 4.5,19.3 M19.5,4.7 A10.5,10.5 0 0 1 19.5,19.3 M8,8 A6,6 0 0 0 8,16 M16,8 A6,6 0 0 1 16,16 M10.8,12 A1.2,1.2 0 1 0 13.2,12 A1.2,1.2 0 1 0 10.8,12",
        "back" => "M20,12 H4 M11,5 L4,12 11,19",
        "close" => "M6,6 L18,18 M6,18 L18,6",
        "search" => "M3,10 A7,7 0 1 0 17,10 A7,7 0 1 0 3,10 M15,15 L21,21",
        "arrow" => "M7,7.8 H17 L12,16.8 Z",
        _ => "",
    }
}
/// An SVG arc as in the implementation notes of SVG 1.1. The shapes above never rotate it.
fn arc(cr: &cairo::Context, (x1, y1): (f64, f64), rx: f64, ry: f64, large: bool, sweep: bool, x2: f64, y2: f64) {
    let (dx, dy) = ((x1 - x2) / 2.0 / rx, (y1 - y2) / 2.0 / ry);
    let half = dx * dx + dy * dy;
    let k = if half >= 1.0 { 0.0 } else { ((1.0 - half) / half).sqrt() };
    let k = if large == sweep { -k } else { k };
    let (cx, cy) = (k * dy, -k * dx);
    let (from, to) = ((dy - cy).atan2(dx - cx), (-dy - cy).atan2(-dx - cx));
    let _ = cr.save();
    cr.translate((x1 + x2) / 2.0 + cx * rx, (y1 + y2) / 2.0 + cy * ry);
    cr.scale(rx, ry);
    if sweep {
        cr.arc(0.0, 0.0, half.sqrt().max(1.0), from, to);
    } else {
        cr.arc_negative(0.0, 0.0, half.sqrt().max(1.0), from, to);
    }
    let _ = cr.restore();
}
fn trace(cr: &cairo::Context, path: &str) {
    let numbers = |v: &str| -> Vec<f64> { v.split([' ', ',']).filter_map(|n| n.parse().ok()).collect() };
    let mut rest = path;
    while let Some(kind) = rest.chars().next() {
        let end = rest[1..].find(|c: char| c.is_ascii_uppercase()).map_or(rest.len(), |n| n + 1);
        let values = numbers(&rest[1..end]);
        rest = &rest[end..];
        let now = cr.current_point().unwrap_or_default();
        match (kind, &values[..]) {
            ('M', [x, y]) => cr.move_to(*x, *y),
            ('L', all) => all.chunks_exact(2).for_each(|p| cr.line_to(p[0], p[1])),
            ('H', [x]) => cr.line_to(*x, now.1),
            ('V', [y]) => cr.line_to(now.0, *y),
            ('Q', [a, b, x, y]) => {
                let near = |from: f64, to: f64| from + (to - from) * 2.0 / 3.0;
                cr.curve_to(near(now.0, *a), near(now.1, *b), near(*x, *a), near(*y, *b), *x, *y);
            }
            ('A', [rx, ry, _, large, sweep, x, y]) => arc(cr, now, *rx, *ry, *large != 0.0, *sweep != 0.0, *x, *y),
            ('Z', _) => cr.close_path(),
            _ => {}
        }
    }
}
fn drawing(width: i32, height: i32, draw: impl Fn(&cairo::Context) + 'static) -> gtk::DrawingArea {
    let area = gtk::DrawingArea::new().least(width, height).middle();
    area.set_halign(gtk::Align::Center);
    area.connect_draw(move |_, cr| {
        draw(cr);
        glib::Propagation::Proceed
    });
    area
}
pub fn icon(name: &'static str, color: Tint, size: i32) -> gtk::DrawingArea {
    drawing(size, size, move |cr| {
        cr.scale(f64::from(size) / 24.0, f64::from(size) / 24.0);
        trace(cr, glyph(name));
        paint(cr, color, 1.0);
        cr.set_line_width(1.85);
        cr.set_line_cap(cairo::LineCap::Round);
        cr.set_line_join(cairo::LineJoin::Round);
        let _ = if matches!(name, "star" | "arrow") { cr.fill() } else { cr.stroke() };
    })
}
pub fn dot(color: Tint) -> gtk::DrawingArea {
    drawing(9, 9, move |cr| {
        cr.arc(4.5, 4.5, 4.5, 0.0, 2.0 * PI);
        paint(cr, color, 1.0);
        let _ = cr.fill();
    })
    .after(11)
}
pub fn radio(on: Rc<Cell<bool>>) -> gtk::DrawingArea {
    drawing(16, 16, move |cr| {
        cr.arc(8.0, 8.0, 7.0, 0.0, 2.0 * PI);
        paint(cr, if on.get() { Accent } else { Muted }, 1.0);
        cr.set_line_width(1.5);
        let _ = cr.stroke();
        if on.get() {
            cr.arc(8.0, 8.0, 3.5, 0.0, 2.0 * PI);
            let _ = cr.fill();
        }
    })
    .after(9)
}
/// A thin track with a larger knob.
pub fn switch(on: bool) -> gtk::DrawingArea {
    drawing(46, 28, move |cr| {
        cr.arc(12.0, 14.0, 7.0, PI / 2.0, 1.5 * PI);
        cr.arc(34.0, 14.0, 7.0, 1.5 * PI, PI / 2.0);
        cr.close_path();
        if on {
            paint(cr, Accent, 0.5);
        } else {
            let (r, g, b) = if LIGHT.get() { (0.71, 0.702, 0.745) } else { (0.369, 0.357, 0.408) };
            cr.set_source_rgb(r, g, b);
        }
        let _ = cr.fill();
        let x = if on { 35.0 } else { 11.0 };
        for (spread, alpha) in [(1.5, 0.07), (0.8, 0.12), (0.2, 0.16)] {
            cr.arc(x, 15.0, 11.0 + spread, 0.0, 2.0 * PI);
            cr.set_source_rgba(0.0, 0.0, 0.0, alpha);
            let _ = cr.fill();
        }
        cr.arc(x, 14.0, 11.0, 0.0, 2.0 * PI);
        let (r, g, b) = if on { (1.0, 1.0, 1.0) } else if LIGHT.get() { (0.945, 0.941, 0.957) } else { (0.725, 0.714, 0.761) };
        cr.set_source_rgb(r, g, b);
        let _ = cr.fill();
    })
}
/// The mark on a 32 unit square.
pub fn draw_mark(cr: &cairo::Context, size: f64) {
    cr.scale(size / 32.0, size / 32.0);
    for (x, y, turn) in [(24.0, 8.0, -0.5), (24.0, 24.0, 0.0), (8.0, 24.0, 0.5), (8.0, 8.0, 1.0)] {
        cr.arc(x, y, 8.0, turn * PI, (turn + 0.5) * PI);
    }
    cr.close_path();
    cr.set_source_rgb(0.655, 0.102, 1.0);
    let _ = cr.fill();
    trace(cr, "M8.5,10 L23,7.5 23.5,22 8.5,24.5 8.5,10 M8.5,24.5 L23,7.5");
    cr.set_source_rgb(1.0, 1.0, 1.0);
    cr.set_line_width(2.0);
    cr.set_line_join(cairo::LineJoin::Round);
    let _ = cr.stroke();
    for (x, y) in [(8.5, 10.0), (23.0, 7.5), (23.5, 22.0), (8.5, 24.5)] {
        cr.arc(x, y, 3.2, 0.0, 2.0 * PI);
        let _ = cr.fill();
    }
}
pub fn mark(size: i32) -> gtk::DrawingArea {
    drawing(size, size, move |cr| draw_mark(cr, f64::from(size)))
}
/// The pixels of the app icon.
pub fn app_icon(size: i32) -> Option<cairo::ImageSurface> {
    let surface = cairo::ImageSurface::create(cairo::Format::ARgb32, size, size).ok()?;
    let cr = cairo::Context::new(&surface).ok()?;
    draw_mark(&cr, f64::from(size));
    drop(cr);
    surface.flush();
    Some(surface)
}

// -- entries -----------------------------------------------------------------
pub fn entry(text: &str, limit: i32, prompt: &str, secret: bool) -> gtk::Entry {
    let entry = gtk::Entry::new().least(-1, 48);
    entry.set_max_length(limit);
    entry.set_text(text);
    entry.set_placeholder_text(Some(prompt));
    entry.set_width_chars(4);
    if secret {
        entry.set_visibility(false);
        entry.set_input_purpose(gtk::InputPurpose::Password);
    }
    entry
}
pub fn framed(entry: &gtk::Entry, others: Vec<Widget>, class: &str) -> gtk::Box {
    let frame = row(entry.clone().any(), others).class(class);
    let f = frame.clone();
    entry.connect_has_focus_notify(move |e| f.switch_class("focused", e.has_focus()));
    frame
}
pub fn field(title: &str, entry: &gtk::Entry) -> Widget {
    let entry = entry.clone().named(title);
    stack(vec![label(title, 13, Muted, true).gap(15, 6).any(), framed(&entry, vec![], "field").any()]).any()
}

// -- common rows -------------------------------------------------------------
pub fn data_row(title: &str, value: &str) -> Widget {
    data_label(title, &label(value, 14, Ink, false))
}
pub fn data_label(title: &str, value: &gtk::Label) -> Widget {
    value.set_xalign(1.0);
    value.set_justify(gtk::Justification::Right);
    beside(word(title, 13, Muted, false).after(12).any(), value.clone().any()).side(4).gap(9, 9).any()
}
/// A line that opens another page.
pub fn option(title: &str, detail: &str, action: impl Fn() + 'static) -> gtk::Button {
    let mut words = vec![label(title, 15, Ink, true).any()];
    if !detail.is_empty() {
        words.push(label(detail, 13, Muted, false).gap(4, 0).any());
    }
    let line = row(stack(words).middle().any(), vec![icon("next", Muted, 16).any()]);
    button(&line, "option", action).least(-1, 54).named(title)
}
/// A box to tick, and whether it is ticked.
pub fn tick(text: &str) -> (gtk::Button, Rc<Cell<bool>>) {
    let on = Rc::new(Cell::new(false));
    let state = on.clone();
    let mark = drawing(22, 22, move |cr| {
        for (x, y, turn) in [(16.0, 6.0, 1.5), (16.0, 16.0, 0.0), (6.0, 16.0, 0.5), (6.0, 6.0, 1.0)] {
            cr.arc(x, y, 5.0, turn * PI, (turn + 0.5) * PI);
        }
        cr.close_path();
        paint(cr, if state.get() { Accent } else { Surface }, 1.0);
        let _ = cr.fill_preserve();
        paint(cr, if state.get() { Accent } else { Muted }, 1.0);
        cr.set_line_width(1.0);
        let _ = cr.stroke();
        if state.get() {
            cr.move_to(6.0, 11.5);
            cr.line_to(9.5, 15.0);
            cr.line_to(16.0, 7.5);
            cr.set_source_rgb(1.0, 1.0, 1.0);
            cr.set_line_width(1.85);
            let _ = cr.stroke();
        }
    });
    let name = |on: bool| format!("{text} {}", if on { L("已勾选", "Ticked") } else { L("未勾选", "Not ticked") });
    let names = [name(false), name(true)];
    let line = beside(mark.clone().any(), label(text, 14, Ink, false).side(10).any());
    let (state, first) = (on.clone(), names[0].clone());
    let b = button(&line, "switch", || ()).least(-1, 48).named(&first);
    b.connect_clicked(move |b| {
        state.set(!state.get());
        mark.queue_draw();
        b.clone().named(&names[usize::from(state.get())]);
    });
    (b, on)
}
pub fn switch_row(title: &str, detail: &str, on: bool, action: impl Fn() + 'static) -> gtk::Button {
    let words = stack(vec![label(title, 15, Ink, true).any(), label(detail, 13, Muted, false).gap(4, 0).any()]);
    let state = if on { L("已开启", "On") } else { L("已关闭", "Off") };
    button(&row(words.any(), vec![switch(on).any()]), "switch", action).least(-1, 48).named(&format!("{title} {state}"))
}

// -- font --------------------------------------------------------------------
#[link(name = "fontconfig")]
extern "C" {
    fn FcConfigAppFontAddFile(config: *mut std::ffi::c_void, file: *const u8) -> i32;
}
/// The same font on every desktop, with the line height of Windows. Must run before GTK starts.
pub fn bring_font() {
    let own = std::env::current_exe().unwrap_or_default().with_file_name("hahascale-ui.otf");
    if let Some(file) = own.to_str().map(|p| format!("{p}\0")) {
        // SAFETY: the string ends with a zero byte, and the null config is the current one.
        unsafe { FcConfigAppFontAddFile(std::ptr::null_mut(), file.as_ptr()) };
    }
}
