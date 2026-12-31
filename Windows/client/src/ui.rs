//! A small tree of boxes: built from the state, laid out once, drawn and
//! searched for the element under the pointer.
use crate::{
    app::App,
    gfx::{Canvas, Font, Gfx, Rect, Tone},
};
use std::{collections::HashMap, rc::Rc};
use windows::Win32::Graphics::DirectWrite::IDWriteTextLayout;

pub type Act = Rc<dyn Fn(&mut App)>;
pub fn act(f: impl Fn(&mut App) + 'static) -> Act {
    Rc::new(f)
}
/// Opens a menu at the pointer.
pub type Menu = Rc<dyn Fn(&App) -> Vec<Item>>;
pub struct Item {
    pub text: String,
    pub enabled: bool,
    pub act: Act,
    pub icon: Option<&'static str>,
    pub current: bool,
}
impl Item {
    pub fn on(mut self, enabled: bool) -> Item {
        self.enabled = enabled;
        self
    }
    pub fn icon(mut self, name: &'static str) -> Item {
        self.icon = Some(name);
        self
    }
}
pub fn item(text: impl Into<String>, f: impl Fn(&mut App) + 'static) -> Item {
    Item { text: text.into(), enabled: true, act: act(f), icon: None, current: false }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Side {
    Start,
    Center,
    End,
    Stretch,
}
pub enum Kind {
    Col(Vec<Node>),
    Row(Vec<Node>),
    /// Children on top of each other; the last is in front.
    Layers(Vec<Node>),
    /// Breaks into lines.
    Wrap(Vec<Node>),
    /// One tall child, moved by the offset kept under this name.
    Scroll(String, Box<Node>),
    Text { text: String, font: Font, tone: Tone, layout: Option<IDWriteTextLayout>, found: Option<(u32, u32)> },
    Icon(&'static str, Tone),
    Mark,
    Switch(bool),
    Field { key: &'static str, prompt: String, limit: u32, secret: bool },
    Space,
}
pub struct Node {
    pub kind: Kind,
    /// left, top, right, bottom
    pub margin: [f32; 4],
    pub pad: [f32; 4],
    pub back: Option<Tone>,
    pub line: Option<Tone>,
    pub radius: f32,
    /// Round only the upper corners.
    pub upper: bool,
    pub width: Option<f32>,
    pub height: Option<f32>,
    pub min_h: f32,
    pub min_w: f32,
    pub max_w: f32,
    pub grow: bool,
    pub h: Side,
    pub v: Side,
    pub on: Option<Act>,
    pub menu: Option<Menu>,
    /// Name for tooltips and the keyboard focus.
    pub name: String,
    pub off: bool,
    /// Shows its name when the pointer rests on it.
    pub tip: bool,
    /// Runs when Enter is pressed in a field.
    pub enter: bool,
    /// Behind the element while the pointer is on it, instead of dimming.
    pub hot: Option<Tone>,
    pub alpha: f32,
    /// Lets the pointer reach what is behind.
    pub ghost: bool,
    pub rect: Rect,
    size: (f32, f32),
    wide: f32,
}
fn node(kind: Kind) -> Node {
    Node {
        kind,
        margin: [0.; 4],
        pad: [0.; 4],
        back: None,
        line: None,
        radius: 0.,
        upper: false,
        width: None,
        height: None,
        min_h: 0.,
        min_w: 0.,
        max_w: f32::MAX,
        grow: false,
        h: Side::Stretch,
        v: Side::Center,
        on: None,
        menu: None,
        name: String::new(),
        off: false,
        tip: false,
        enter: false,
        hot: None,
        alpha: 1.,
        ghost: false,
        rect: Rect::default(),
        size: (0., 0.),
        wide: 0.,
    }
}
pub fn col(items: Vec<Node>) -> Node {
    node(Kind::Col(items))
}
pub fn row(items: Vec<Node>) -> Node {
    node(Kind::Row(items))
}
pub fn layers(items: Vec<Node>) -> Node {
    node(Kind::Layers(items))
}
pub fn wrap(items: Vec<Node>) -> Node {
    node(Kind::Wrap(items))
}
pub fn space() -> Node {
    node(Kind::Space)
}
pub fn scroll(key: impl Into<String>, mut body: Node) -> Node {
    if body.v == Side::Center {
        body.v = Side::Start;
    }
    node(Kind::Scroll(key.into(), Box::new(body))).grow().v(Side::Stretch)
}
pub fn text(text: impl Into<String>, size: f32, tone: Tone) -> Node {
    let font = Font { size, bold: false, mono: false, center: false, single: false };
    node(Kind::Text { text: text.into(), font, tone, layout: None, found: None })
}
pub fn icon(name: &'static str, tone: Tone, size: f32) -> Node {
    node(Kind::Icon(name, tone)).size(size, size)
}
pub fn mark() -> Node {
    node(Kind::Mark).size(30., 30.)
}
pub fn switch(on: bool) -> Node {
    node(Kind::Switch(on)).size(46., 28.)
}
pub fn field(key: &'static str, name: impl Into<String>, prompt: impl Into<String>, limit: u32, secret: bool) -> Node {
    let mut n = node(Kind::Field { key, prompt: prompt.into(), limit, secret });
    n.name = name.into();
    n.min_h(50.).pad(13., 0.).back(Tone::Surface).line(Tone::Stroke).radius(12.)
}
impl Node {
    fn font(mut self, f: impl FnOnce(&mut Font)) -> Node {
        if let Kind::Text { font, .. } = &mut self.kind {
            f(font);
        }
        self
    }
    pub fn bold(self) -> Node {
        self.font(|f| f.bold = true)
    }
    pub fn mono(self) -> Node {
        self.font(|f| f.mono = true)
    }
    pub fn centered(self) -> Node {
        self.font(|f| f.center = true)
    }
    pub fn single(self) -> Node {
        self.font(|f| f.single = true)
    }
    /// Highlights a part, counted in UTF-16 units.
    pub fn found(mut self, part: Option<(u32, u32)>) -> Node {
        if let Kind::Text { found, .. } = &mut self.kind {
            *found = part;
        }
        self
    }
    pub fn tip(mut self) -> Node {
        self.tip = true;
        self
    }
    pub fn enter(mut self) -> Node {
        self.enter = true;
        self
    }
    pub fn margin(mut self, l: f32, t: f32, r: f32, b: f32) -> Node {
        self.margin = [l, t, r, b];
        self
    }
    pub fn top(mut self, v: f32) -> Node {
        self.margin[1] = v;
        self
    }
    pub fn bottom(mut self, v: f32) -> Node {
        self.margin[3] = v;
        self
    }
    pub fn left(mut self, v: f32) -> Node {
        self.margin[0] = v;
        self
    }
    pub fn right(mut self, v: f32) -> Node {
        self.margin[2] = v;
        self
    }
    pub fn pad(mut self, x: f32, y: f32) -> Node {
        self.pad = [x, y, x, y];
        self
    }
    pub fn pads(mut self, l: f32, t: f32, r: f32, b: f32) -> Node {
        self.pad = [l, t, r, b];
        self
    }
    pub fn back(mut self, t: Tone) -> Node {
        self.back = Some(t);
        self
    }
    pub fn line(mut self, t: Tone) -> Node {
        self.line = Some(t);
        self
    }
    pub fn radius(mut self, r: f32) -> Node {
        self.radius = r;
        self
    }
    pub fn size(mut self, w: f32, h: f32) -> Node {
        (self.width, self.height) = (Some(w), Some(h));
        self
    }
    pub fn width(mut self, w: f32) -> Node {
        self.width = Some(w);
        self
    }
    pub fn height(mut self, h: f32) -> Node {
        self.height = Some(h);
        self
    }
    pub fn min_h(mut self, h: f32) -> Node {
        self.min_h = h;
        self
    }
    pub fn max_w(mut self, w: f32) -> Node {
        self.max_w = w;
        self
    }
    pub fn grow(mut self) -> Node {
        self.grow = true;
        self
    }
    pub fn h(mut self, s: Side) -> Node {
        self.h = s;
        self
    }
    pub fn v(mut self, s: Side) -> Node {
        self.v = s;
        self
    }
    pub fn on(mut self, f: impl Fn(&mut App) + 'static) -> Node {
        self.on = Some(act(f));
        self
    }
    pub fn menu(mut self, f: impl Fn(&App) -> Vec<Item> + 'static) -> Node {
        self.menu = Some(Rc::new(f));
        self
    }
    pub fn name(mut self, n: impl Into<String>) -> Node {
        self.name = n.into();
        self
    }
    pub fn off(mut self, off: bool) -> Node {
        self.off = off;
        self
    }
    pub fn alpha(mut self, a: f32) -> Node {
        self.alpha = a;
        self
    }
    pub fn ghost(mut self) -> Node {
        self.ghost = true;
        self
    }

    pub fn items(&self) -> &[Node] {
        match &self.kind {
            Kind::Col(v) | Kind::Row(v) | Kind::Layers(v) | Kind::Wrap(v) => v,
            Kind::Scroll(_, v) => std::slice::from_ref(v),
            _ => &[],
        }
    }
    fn frame(&self) -> (f32, f32) {
        (self.pad[0] + self.pad[2], self.pad[1] + self.pad[3])
    }
    /// The outer size for the offered width, including the margin.
    fn measure(&mut self, g: &Gfx, offer: f32) -> (f32, f32) {
        let (mx, my) = (self.margin[0] + self.margin[2], self.margin[1] + self.margin[3]);
        let (px, py) = self.frame();
        let outer = self.width.unwrap_or((offer - mx).min(self.max_w)).max(0.);
        let room = (outer - px).max(0.);
        self.wide = room;
        let (w, h) = match &mut self.kind {
            Kind::Col(v) => v.iter_mut().map(|n| n.measure(g, room)).fold((0f32, 0.), |a, b| (a.0.max(b.0), a.1 + b.1)),
            Kind::Layers(v) => v.iter_mut().map(|n| n.measure(g, room)).fold((0f32, 0f32), |a, b| (a.0.max(b.0), a.1.max(b.1))),
            Kind::Row(v) => {
                let (mut left, mut w, mut h) = (room, 0., 0f32);
                for n in v.iter_mut().filter(|n| !n.grow) {
                    let s = n.measure(g, left);
                    left = (left - s.0).max(0.);
                    (w, h) = (w + s.0, h.max(s.1));
                }
                let share = left / v.iter().filter(|n| n.grow).count().max(1) as f32;
                for n in v.iter_mut().filter(|n| n.grow) {
                    let s = n.measure(g, share);
                    (w, h) = (w + s.0, h.max(s.1));
                }
                (w, h)
            }
            Kind::Wrap(v) => {
                let (mut x, mut w, mut y, mut line) = (0., 0f32, 0., 0f32);
                for n in v {
                    let s = n.measure(g, room);
                    if x > 0. && x + s.0 > room {
                        (x, y, line) = (0., y + line, 0.);
                    }
                    x += s.0;
                    (w, line) = (w.max(x), line.max(s.1));
                }
                (w, y + line)
            }
            Kind::Scroll(_, n) => n.measure(g, room),
            Kind::Text { text, font, layout, .. } => match g.text(text, *font, room) {
                Ok((l, w, h)) => {
                    *layout = Some(l);
                    (w, h)
                }
                Err(_) => (0., 0.),
            },
            _ => (0., 0.),
        };
        self.size = (
            self.width.unwrap_or((w + px).max(self.min_w).min(self.max_w)),
            self.height.unwrap_or((h + py).max(self.min_h)),
        );
        (self.size.0 + mx, self.size.1 + my)
    }
    fn place(&mut self, slot: Rect) {
        let m = self.margin;
        let r = Rect::new(slot.x + m[0], slot.y + m[1], slot.w - m[0] - m[2], slot.h - m[1] - m[3]);
        let fit = |side, from: f32, room: f32, own: f32, max: f32| {
            let size = if side == Side::Stretch { room.min(max) } else { own.min(room) };
            let gap = room - size;
            match side {
                Side::Start => (from, size),
                Side::End => (from + gap, size),
                _ => (from + gap / 2., size),
            }
        };
        let h = if self.width.is_some() && self.h == Side::Stretch { Side::Center } else { self.h };
        let v = if self.height.is_some() && self.v == Side::Stretch { Side::Center } else { self.v };
        let (x, w) = fit(h, r.x, r.w, self.size.0, self.max_w);
        let (y, h) = fit(v, r.y, r.h, self.size.1, f32::MAX);
        self.rect = Rect::new(x, y, w, h);
        let p = self.pad;
        let inner = Rect::new(x + p[0], y + p[1], w - p[0] - p[2], h - p[1] - p[3]);
        match &mut self.kind {
            Kind::Col(v) => {
                let total: f32 = v.iter().map(Node::outer_h).sum();
                let share = (inner.h - total) / v.iter().filter(|n| n.grow).count().max(1) as f32;
                let mut y = inner.y;
                for n in v {
                    let h = (n.outer_h() + if n.grow { share } else { 0. }).max(0.);
                    n.place(Rect::new(inner.x, y, inner.w, h));
                    y += h;
                }
            }
            Kind::Row(v) => {
                let fixed: f32 = v.iter().filter(|n| !n.grow).map(Node::outer_w).sum();
                let share = ((inner.w - fixed) / v.iter().filter(|n| n.grow).count().max(1) as f32).max(0.);
                let mut x = inner.x;
                for n in v {
                    let w = if n.grow { share } else { n.outer_w() };
                    n.place(Rect::new(x, inner.y, w, inner.h));
                    x += w;
                }
            }
            Kind::Wrap(v) => {
                let (mut x, mut y, mut line) = (0., 0., 0f32);
                for n in v {
                    let (w, h) = (n.outer_w(), n.outer_h());
                    if x > 0. && x + w > inner.w {
                        (x, y, line) = (0., y + line, 0.);
                    }
                    n.place(Rect::new(inner.x + x, inner.y + y, w, h));
                    (x, line) = (x + w, line.max(h));
                }
            }
            Kind::Layers(v) => v.iter_mut().for_each(|n| n.place(inner)),
            Kind::Scroll(_, n) => {
                let h = n.outer_h().max(inner.h);
                n.place(Rect::new(inner.x, inner.y, inner.w, h));
            }
            _ => (),
        }
    }
    fn outer_w(&self) -> f32 {
        self.size.0 + self.margin[0] + self.margin[2]
    }
    fn outer_h(&self) -> f32 {
        self.size.1 + self.margin[1] + self.margin[3]
    }
    pub fn layout(&mut self, g: &Gfx, width: f32, height: f32) {
        self.measure(g, width);
        self.place(Rect::new(0., 0., width, height));
    }
}

/// What the pointer and keyboard are doing, and scroll offsets by name.
#[derive(Default)]
pub struct View {
    pub offsets: HashMap<String, f32>,
    pub hover: Option<Rect>,
    pub pressed: Option<Rect>,
    pub focus: Option<Rect>,
    /// The field that has a live input control draws nothing itself.
    pub editing: Option<&'static str>,
}
/// The scroll handle of an area, when its content is taller.
pub fn handle(area: &Rect, content: f32, offset: f32) -> Option<Rect> {
    (content > area.h + 1.).then(|| {
        let h = (area.h * area.h / content).max(32.);
        let y = area.y + (area.h - h) * offset / (content - area.h);
        Rect::new(area.x + area.w + 2., y, 4., h)
    })
}
impl View {
    pub fn offset(&self, key: &str, area: &Rect, content: f32) -> f32 {
        self.offsets.get(key).copied().unwrap_or(0.).clamp(0., (content - area.h).max(0.))
    }
    pub fn draw(&self, c: &mut Canvas, g: &Gfx, n: &Node, texts: &HashMap<&'static str, String>, clip: Rect, dy: f32, alpha: f32) {
        let r = Rect { y: n.rect.y - dy, ..n.rect };
        if r.meet(&clip).h <= 0. {
            return;
        }
        let state = match () {
            _ if n.off => 0.48,
            _ if n.on.is_none() || n.hot.is_some() => 1.,
            _ if self.pressed == Some(n.rect) => 0.68,
            _ if self.hover == Some(n.rect) => 0.82,
            _ => 1.,
        };
        let alpha = alpha * n.alpha * state;
        c.alpha(alpha);
        if let Some(t) = n.hot.filter(|_| !n.off && [self.hover, self.focus].contains(&Some(n.rect))) {
            c.fill(&r, n.radius, t);
        }
        if let Some(t) = n.back {
            if n.upper {
                c.clip(&r.meet(&clip));
                c.fill(&Rect { h: r.h + n.radius, ..r }, n.radius, t);
                c.unclip();
            } else {
                c.fill(&r, n.radius, t);
            }
        }
        if let Some(t) = n.line {
            let live = matches!(&n.kind, Kind::Field { key, .. } if self.editing == Some(key));
            c.border(&r, n.radius, if live { Tone::Accent } else { t }, if live { 1.5 } else { 1. });
        }
        if n.on.is_some() && n.hot.is_none() && self.focus == Some(n.rect) {
            c.border(&Rect::new(r.x - 3., r.y - 3., r.w + 6., r.h + 6.), n.radius.max(8.), Tone::Accent, 2.);
        }
        match &n.kind {
            Kind::Text { layout: Some(l), tone, found, .. } => {
                let (x, mut y) = (r.x + n.pad[0], r.y + n.pad[1]);
                // Text in a taller box, such as a button, sits in its middle.
                y += (r.h - n.size.1.max(0.)) / 2. + (n.size.1 - n.frame().1 - self.line_height(l)) / 2.;
                if let Some((start, len)) = *found {
                    c.color_part(l, start, len, Tone::Violet);
                }
                c.text(x + self.shift(n, l), y, l, *tone);
            }
            Kind::Icon(name, tone) => c.icon(g, &r, name, *tone),
            Kind::Mark => c.mark(g, &r),
            Kind::Switch(on) => {
                let track = Rect::new(r.x + 5., r.y + 7., 36., 14.);
                c.alpha(if *on { alpha * 0.5 } else { alpha });
                c.fill(&track, 7., if *on { Tone::Accent } else { Tone::Track });
                let x = if *on { r.x + 22. } else { r.x + 2. };
                c.alpha(alpha * 0.2);
                c.fill(&Rect::new(x - 0.5, r.y + 3.5, 23., 23.), 11.5, Tone::Shade);
                c.alpha(alpha);
                c.fill(&Rect::new(x, r.y + 3., 22., 22.), 11., if *on { Tone::White } else { Tone::Knob });
            }
            Kind::Field { key, prompt, secret, .. } if self.editing != Some(key) => {
                let value = texts.get(key).map_or("", String::as_str);
                let (shown, tone) = match (value.is_empty(), secret) {
                    (true, _) => (prompt.clone(), Tone::Muted),
                    (_, true) => ("●".repeat(value.chars().count()), Tone::Ink),
                    _ => (value.to_owned(), Tone::Ink),
                };
                let font = Font { size: 16., bold: false, mono: false, center: false, single: true };
                if let Ok((l, _, h)) = g.text(&shown, font, r.w - n.frame().0) {
                    c.text(r.x + n.pad[0], r.y + (r.h - h) / 2., &l, tone);
                }
            }
            Kind::Scroll(key, body) => {
                let content = body.outer_h();
                let offset = self.offset(key, &n.rect, content);
                let area = r.meet(&clip);
                c.clip(&area);
                self.draw(c, g, body, texts, area, dy + offset, alpha);
                c.alpha(alpha);
                c.unclip();
                // In the margin, so that it never covers the content.
                if let Some(h) = handle(&r, content, offset) {
                    c.fill(&h, 2., Tone::Handle);
                }
            }
            _ => n.items().iter().for_each(|i| self.draw(c, g, i, texts, clip, dy, alpha)),
        }
    }
    fn line_height(&self, l: &IDWriteTextLayout) -> f32 {
        metrics(l).height.ceil()
    }
    // A centred text was laid out for the offered width, not its own.
    fn shift(&self, n: &Node, l: &IDWriteTextLayout) -> f32 {
        let Kind::Text { font: Font { center: true, .. }, .. } = &n.kind else {
            return 0.;
        };
        // SAFETY: a plain getter.
        let laid = unsafe { l.GetMaxWidth() };
        (n.rect.w - n.frame().0 - laid) / 2.
    }
    /// Visits what is visible at the point, front first. `true` ends it.
    pub fn hit<'a>(&self, n: &'a Node, x: f32, y: f32, see: &mut dyn FnMut(&'a Node, f32) -> bool) -> bool {
        self.find(n, x, y, 0., see)
    }
    fn find<'a>(&self, n: &'a Node, x: f32, y: f32, dy: f32, see: &mut dyn FnMut(&'a Node, f32) -> bool) -> bool {
        let r = Rect { y: n.rect.y - dy, ..n.rect };
        if n.ghost || !r.has(x, y) {
            return false;
        }
        if n.off {
            return true;
        }
        let inner = match &n.kind {
            Kind::Scroll(key, body) => dy + self.offset(key, &n.rect, body.outer_h()),
            _ => dy,
        };
        for i in n.items().iter().rev() {
            if self.find(i, x, y, inner, see) {
                return true;
            }
        }
        // A surface hides whatever lies behind it.
        see(n, dy) || n.back.is_some() && n.radius >= 22.
    }
    /// Everything the Tab key reaches, in order, with its scroll shift.
    pub fn stops<'a>(&self, n: &'a Node, dy: f32, out: &mut Vec<(&'a Node, f32)>) {
        if n.ghost || n.off {
            return;
        }
        let inner = match &n.kind {
            Kind::Scroll(key, body) => dy + self.offset(key, &n.rect, body.outer_h()),
            _ => dy,
        };
        if n.on.is_some() && !n.name.is_empty() || matches!(n.kind, Kind::Field { .. }) {
            out.push((n, dy));
        }
        n.items().iter().for_each(|i| self.stops(i, inner, out));
    }
}
fn metrics(l: &IDWriteTextLayout) -> windows::Win32::Graphics::DirectWrite::DWRITE_TEXT_METRICS {
    let mut m = Default::default();
    // SAFETY: m is writable.
    let _ = unsafe { l.GetMetrics(&mut m) };
    m
}
/// An element where it is drawn, the part that shows, and its scrolling
/// area: name, height and height of the content.
pub struct Found<'a> {
    pub node: &'a Node,
    pub rect: Rect,
    pub clip: Rect,
    pub scroll: Option<(String, f32, f32)>,
}
/// The first element that satisfies the test.
pub fn seek<'a>(view: &View, n: &'a Node, dy: f32, clip: Rect, scroll: Option<(String, f32, f32)>, test: &dyn Fn(&Node) -> bool) -> Option<Found<'a>> {
    if n.ghost {
        return None;
    }
    let rect = Rect { y: n.rect.y - dy, ..n.rect };
    if test(n) {
        return Some(Found { node: n, rect, clip, scroll });
    }
    if let Kind::Scroll(key, body) = &n.kind {
        let content = body.outer_h();
        let dy = dy + view.offset(key, &n.rect, content);
        return seek(view, body, dy, rect.meet(&clip), Some((key.clone(), rect.h, content)), test);
    }
    n.items().iter().find_map(|i| seek(view, i, dy, clip, scroll.clone(), test))
}
pub fn content_height(n: &Node) -> f32 {
    n.items().first().map_or(0., Node::outer_h)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn boxes_share_and_shrink() {
        let g = Gfx::new().unwrap();
        let mut page = col(vec![
            row(vec![text("name", 14., Tone::Ink).single().grow().name("a"), space().size(40., 40.)]),
            scroll("s", col((0..50).map(|_| space().height(20.)).collect())),
            space().height(30.).name("foot"),
        ])
        .v(Side::Stretch);
        page.layout(&g, 300., 400.);
        let v = page.items();
        assert_eq!((v[0].rect.h, v[1].rect.y, v[1].rect.h), (40., 40., 330.));
        assert_eq!((v[2].rect.y, v[0].items()[1].rect.x, v[0].items()[0].rect.w), (370., 260., 260.));
        assert_eq!(content_height(&v[1]), 1000.);
        let mut view = View::default();
        view.offsets.insert("s".into(), 9999.);
        assert_eq!(view.offset("s", &v[1].rect, 1000.), 670.);
        let bar = handle(&v[1].rect, 1000., 670.).unwrap();
        assert!((bar.y + bar.h - 370.).abs() < 0.01 && handle(&v[1].rect, 300., 0.).is_none());
    }
    #[test]
    fn a_short_sheet_keeps_its_height_and_a_long_one_scrolls() {
        let g = Gfx::new().unwrap();
        for (rows, height) in [(3, 100.), (100, 500.)] {
            let body = col((0..rows).map(|_| space().height(20.)).collect());
            let mut page = layers(vec![col(vec![space().height(40.), scroll("b", body)]).max_w(490.).v(Side::End)]).v(Side::Stretch);
            page.layout(&g, 600., 500.);
            let sheet = &page.items()[0];
            assert_eq!((sheet.rect.h, sheet.rect.y, sheet.rect.w, sheet.rect.x), (height, 500. - height, 490., 55.));
        }
    }
    #[test]
    fn the_front_layer_gets_the_click() {
        let g = Gfx::new().unwrap();
        let mut page = layers(vec![
            space().height(100.).name("behind").on(|_| ()).v(Side::Stretch),
            space().height(100.).name("glass").ghost().v(Side::Stretch),
            col(vec![space().height(50.).name("front").on(|_| ())]).back(Tone::Surface).radius(22.).v(Side::Start).pad(10., 10.),
        ])
        .v(Side::Stretch);
        page.layout(&g, 100., 100.);
        let hit = |x, y| {
            let mut found = String::new();
            View::default().hit(&page, x, y, &mut |n, _| {
                if n.on.is_some() {
                    found = n.name.clone();
                }
                n.on.is_some()
            });
            found
        };
        assert_eq!([hit(50., 30.), hit(3., 3.), hit(50., 90.)], ["front", "", "behind"]);
    }
}
