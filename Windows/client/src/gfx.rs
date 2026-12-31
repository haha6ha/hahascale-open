//! Drawing through Direct2D and DirectWrite, in units of 1/96 inch.
use crate::store::Theme;
use std::{cell::RefCell, collections::HashMap};
use windows::{
    core::{w, Interface, Result, HSTRING},
    Win32::{
        Foundation::{D2DERR_RECREATE_TARGET, HWND, RECT},
        Graphics::{
            Direct2D::{Common::*, *},
            DirectWrite::*,
            Dxgi::Common::DXGI_FORMAT_UNKNOWN,
        },
    },
};
use windows_numerics::{Matrix3x2, Vector2};

/// Colours by purpose. Each has a dark and a light value, as on Android.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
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
    White,
    Bubble,
    Handle,
    Scrim,
    Track,
    Knob,
    Shade,
    Away,
    PauseText,
}
impl Tone {
    /// 0xAARRGGBB
    pub fn argb(self, light: bool) -> u32 {
        let (dark, bright) = match self {
            Tone::Bg => (0xff131217, 0xfff7f7fa),
            Tone::Surface => (0xff201f26, 0xffffffff),
            Tone::Accent => (0xffa71aff, 0xffa71aff),
            Tone::Soft => (0xff392449, 0xfff4e8ff),
            Tone::Ink => (0xfff7f5fa, 0xff211d28),
            Tone::Muted => (0xffb3b0bf, 0xff66616f),
            Tone::Violet => (0xffdba5ff, 0xff8720cd),
            Tone::Stroke => (0xff37343f, 0xffe7e4ec),
            Tone::Green => (0xff62d7ad, 0xff087754),
            Tone::Amber => (0xfffbc670, 0xff986103),
            Tone::Danger => (0xffff8f9f, 0xffb53941),
            Tone::White => (0xffffffff, 0xffffffff),
            Tone::Bubble => (0xff3b3844, 0xff3b3844),
            Tone::Handle => (0xff4a4754, 0xffc9c5d1),
            Tone::Scrim => (0x80000000, 0x52000000),
            Tone::Track => (0xff5e5b68, 0xffb5b3be),
            Tone::Knob => (0xffb9b6c2, 0xfff1f0f4),
            Tone::Shade => (0xff000000, 0xff000000),
            Tone::Away => (0xff686570, 0xff686570),
            Tone::PauseText => (0xffff9297, 0xffb53941),
        };
        if light { bright } else { dark }
    }
    pub fn colorref(self, light: bool) -> u32 {
        let c = self.argb(light);
        (c & 255) << 16 | c & 0xff00 | c >> 16 & 255
    }
}
pub fn is_light(theme: Theme) -> bool {
    match theme {
        Theme::Light => true,
        Theme::Dark => false,
        Theme::System => {
            let key = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";
            crate::registry::read(key, "AppsUseLightTheme").is_some_and(|v| v.first() == Some(&1))
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Rect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}
impl Rect {
    pub fn new(x: f32, y: f32, w: f32, h: f32) -> Rect {
        Rect { x, y, w: w.max(0.), h: h.max(0.) }
    }
    pub fn has(&self, x: f32, y: f32) -> bool {
        x >= self.x && y >= self.y && x < self.x + self.w && y < self.y + self.h
    }
    pub fn meet(&self, o: &Rect) -> Rect {
        let (x, y) = (self.x.max(o.x), self.y.max(o.y));
        Rect::new(x, y, (self.x + self.w).min(o.x + o.w) - x, (self.y + self.h).min(o.y + o.h) - y)
    }
    fn d2d(&self) -> D2D_RECT_F {
        D2D_RECT_F { left: self.x, top: self.y, right: self.x + self.w, bottom: self.y + self.h }
    }
}
fn at(x: f32, y: f32) -> Vector2 {
    Vector2 { X: x, Y: y }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Font {
    pub size: f32,
    pub bold: bool,
    pub mono: bool,
    pub center: bool,
    /// One line, shortened with an ellipsis.
    pub single: bool,
}

pub struct Gfx {
    d2d: ID2D1Factory,
    write: IDWriteFactory,
    round: ID2D1StrokeStyle,
    formats: RefCell<HashMap<[u32; 2], IDWriteTextFormat>>,
    icons: RefCell<HashMap<&'static str, ID2D1PathGeometry>>,
}
impl Gfx {
    pub fn new() -> Result<Gfx> {
        // SAFETY: single-threaded factories used only on the window's thread.
        unsafe {
            let d2d: ID2D1Factory = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None)?;
            let style = D2D1_STROKE_STYLE_PROPERTIES {
                startCap: D2D1_CAP_STYLE_ROUND,
                endCap: D2D1_CAP_STYLE_ROUND,
                dashCap: D2D1_CAP_STYLE_ROUND,
                lineJoin: D2D1_LINE_JOIN_ROUND,
                miterLimit: 10.,
                ..Default::default()
            };
            Ok(Gfx {
                round: d2d.CreateStrokeStyle(&style, None)?,
                write: DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED)?,
                d2d,
                formats: RefCell::default(),
                icons: RefCell::default(),
            })
        }
    }
    fn format(&self, f: Font) -> Result<IDWriteTextFormat> {
        let key = [f.size.to_bits(), f.bold as u32 | (f.mono as u32) << 1 | (f.center as u32) << 2 | (f.single as u32) << 3];
        if let Some(v) = self.formats.borrow().get(&key) {
            return Ok(v.clone());
        }
        // SAFETY: constant names; the format is kept for the program's life.
        let out = unsafe {
            let out = self.write.CreateTextFormat(
                if f.mono { w!("Consolas") } else { w!("Segoe UI") },
                None,
                if f.bold { DWRITE_FONT_WEIGHT_SEMI_BOLD } else { DWRITE_FONT_WEIGHT_NORMAL },
                DWRITE_FONT_STYLE_NORMAL,
                DWRITE_FONT_STRETCH_NORMAL,
                f.size,
                // Picks the Chinese forms among fonts of the same script.
                w!("zh-CN"),
            )?;
            if f.center {
                out.SetTextAlignment(DWRITE_TEXT_ALIGNMENT_CENTER)?;
            }
            if f.single {
                out.SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP)?;
                let sign = self.write.CreateEllipsisTrimmingSign(&out)?;
                let trim = DWRITE_TRIMMING { granularity: DWRITE_TRIMMING_GRANULARITY_CHARACTER, ..Default::default() };
                out.SetTrimming(&trim, &sign)?;
            }
            out
        };
        self.formats.borrow_mut().insert(key, out.clone());
        Ok(out)
    }
    /// The laid out text with its width and height.
    pub fn text(&self, text: &str, font: Font, width: f32) -> Result<(IDWriteTextLayout, f32, f32)> {
        let units = HSTRING::from(text);
        // SAFETY: the text is copied by the layout.
        unsafe {
            let layout = self.write.CreateTextLayout(&units, &self.format(font)?, width.max(1.), 1e6)?;
            let mut m = DWRITE_TEXT_METRICS::default();
            layout.GetMetrics(&mut m)?;
            Ok((layout, m.widthIncludingTrailingWhitespace.min(width).ceil(), m.height.ceil()))
        }
    }
    fn path(&self, text: &'static str) -> Result<ID2D1PathGeometry> {
        if let Some(v) = self.icons.borrow().get(text) {
            return Ok(v.clone());
        }
        // SAFETY: the sink is closed before the geometry is used.
        let out = unsafe {
            let out = self.d2d.CreatePathGeometry()?;
            let sink = out.Open()?;
            let mut open = false;
            for (cmd, v) in segments(text) {
                match (cmd, &v[..]) {
                    ('M', [x, y]) => {
                        if open {
                            sink.EndFigure(D2D1_FIGURE_END_OPEN);
                        }
                        sink.BeginFigure(at(*x, *y), D2D1_FIGURE_BEGIN_FILLED);
                        open = true;
                    }
                    ('L', [x, y]) => sink.AddLine(at(*x, *y)),
                    ('Q', [a, b, x, y]) => {
                        sink.AddQuadraticBezier(&D2D1_QUADRATIC_BEZIER_SEGMENT { point1: at(*a, *b), point2: at(*x, *y) })
                    }
                    ('A', [rx, ry, turn, large, sweep, x, y]) => sink.AddArc(&D2D1_ARC_SEGMENT {
                        point: at(*x, *y),
                        size: D2D_SIZE_F { width: *rx, height: *ry },
                        rotationAngle: *turn,
                        sweepDirection: if *sweep != 0. { D2D1_SWEEP_DIRECTION_CLOCKWISE } else { D2D1_SWEEP_DIRECTION_COUNTER_CLOCKWISE },
                        arcSize: if *large != 0. { D2D1_ARC_SIZE_LARGE } else { D2D1_ARC_SIZE_SMALL },
                    }),
                    _ => {
                        sink.EndFigure(D2D1_FIGURE_END_CLOSED);
                        open = false;
                    }
                }
            }
            if open {
                sink.EndFigure(D2D1_FIGURE_END_OPEN);
            }
            sink.Close()?;
            out
        };
        self.icons.borrow_mut().insert(text, out.clone());
        Ok(out)
    }
}
/// Path data with absolute M, L, H, V, Q, A and Z. H and V become L.
fn segments(text: &str) -> Vec<(char, Vec<f32>)> {
    let mut out = Vec::new();
    let mut rest = text;
    let (mut x, mut y) = (0., 0.);
    while let Some(cmd) = rest.chars().next() {
        let end = rest[1..].find(|c: char| c.is_ascii_uppercase()).map_or(rest.len(), |i| i + 1);
        let v: Vec<f32> = rest[1..end].split([' ', ',']).filter_map(|n| n.parse().ok()).collect();
        rest = &rest[end..];
        let step = match cmd {
            'H' | 'V' => 1,
            'M' | 'L' => 2,
            'Q' => 4,
            'A' => 7,
            _ => {
                out.push(('Z', Vec::new()));
                continue;
            }
        };
        for part in v.chunks_exact(step) {
            match cmd {
                'H' => x = part[0],
                'V' => y = part[0],
                _ => (x, y) = (part[step - 2], part[step - 1]),
            }
            out.push(if step == 1 { ('L', vec![x, y]) } else { (cmd, part.to_vec()) });
        }
    }
    out
}

pub fn symbol(name: &str) -> &'static str {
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
        "check" => "M5,12.5 L10,17.5 L19.5,7",
        "back" => "M20,12 H4 M11,5 L4,12 11,19",
        "down" => "M6,9 L12,15 18,9",
        "close" => "M6,6 L18,18 M6,18 L18,6",
        "search" => "M3,10 A7,7 0 1 0 17,10 A7,7 0 1 0 3,10 M15,15 L21,21",
        _ => "M11,5 H13 M11,12 H13 M11,19 H13",
    }
}
const MARK: [&str; 2] = [
    "M8,0 H24 Q32,0 32,8 V24 Q32,32 24,32 H8 Q0,32 0,24 V8 Q0,0 8,0 Z",
    "M8.5,10 L23,7.5 L23.5,22 L8.5,24.5 V10 M8.5,24.5 L23,7.5",
];

/// Set at start for computers whose graphics driver draws wrongly.
pub static SOFTWARE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The picture of one window. Lost devices are replaced on the next frame.
pub struct Canvas {
    target: ID2D1RenderTarget,
    window: Option<ID2D1HwndRenderTarget>,
    brush: ID2D1SolidColorBrush,
    light: bool,
    alpha: f32,
}
impl Canvas {
    pub fn new(g: &Gfx, window: isize, width: u32, height: u32) -> Result<Canvas> {
        let hwnd = D2D1_HWND_RENDER_TARGET_PROPERTIES {
            hwnd: HWND(window as _),
            pixelSize: D2D_SIZE_U { width, height },
            presentOptions: D2D1_PRESENT_OPTIONS_NONE,
        };
        let kind = if SOFTWARE.load(std::sync::atomic::Ordering::Relaxed) { D2D1_RENDER_TARGET_TYPE_SOFTWARE } else { D2D1_RENDER_TARGET_TYPE_DEFAULT };
        let format = D2D1_RENDER_TARGET_PROPERTIES {
            r#type: kind,
            pixelFormat: D2D1_PIXEL_FORMAT { format: DXGI_FORMAT_UNKNOWN, alphaMode: D2D1_ALPHA_MODE_IGNORE },
            ..Default::default()
        };
        // SAFETY: the window belongs to this thread and outlives the target.
        unsafe {
            let window = g.d2d.CreateHwndRenderTarget(&format, &hwnd)?;
            Self::on(window.cast()?, Some(window))
        }
    }
    fn on(target: ID2D1RenderTarget, window: Option<ID2D1HwndRenderTarget>) -> Result<Canvas> {
        // SAFETY: a plain structure.
        let brush = unsafe { target.CreateSolidColorBrush(&D2D1_COLOR_F::default(), None)? };
        Ok(Canvas { target, window, brush, light: false, alpha: 1. })
    }
    /// A picture in memory, for the tests.
    #[cfg(test)]
    pub fn memory(g: &Gfx, dc: windows_sys::Win32::Graphics::Gdi::HDC, w: i32, h: i32) -> Result<Canvas> {
        let format = D2D1_RENDER_TARGET_PROPERTIES {
            pixelFormat: D2D1_PIXEL_FORMAT {
                format: windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM,
                alphaMode: D2D1_ALPHA_MODE_IGNORE,
            },
            ..Default::default()
        };
        // SAFETY: the caller keeps the device context alive.
        unsafe {
            let target = g.d2d.CreateDCRenderTarget(&format)?;
            target.BindDC(windows::Win32::Graphics::Gdi::HDC(dc), &RECT { left: 0, top: 0, right: w, bottom: h })?;
            Self::on(target.cast()?, None)
        }
    }
    pub fn resize(&self, width: u32, height: u32) -> bool {
        // SAFETY: a plain structure.
        self.window.as_ref().is_some_and(|w| unsafe { w.Resize(&D2D_SIZE_U { width, height }).is_ok() })
    }
    pub fn color_part(&self, layout: &IDWriteTextLayout, start: u32, length: u32, tone: Tone) {
        // SAFETY: the layout keeps its own reference to the brush.
        unsafe {
            if let Ok(brush) = self.target.CreateSolidColorBrush(&color(tone.argb(self.light), self.alpha), None) {
                let _ = layout.SetDrawingEffect(&brush, DWRITE_TEXT_RANGE { startPosition: start, length });
            }
        }
    }
    pub fn begin(&mut self, dpi: f32, light: bool) {
        (self.light, self.alpha) = (light, 1.);
        // SAFETY: paired with end.
        unsafe {
            self.target.SetDpi(dpi, dpi);
            self.target.BeginDraw();
            self.target.SetTransform(&Matrix3x2::identity());
            self.target.Clear(Some(&color(Tone::Bg.argb(light), 1.)));
        }
    }
    /// False when the target must be created again.
    pub fn end(&self) -> bool {
        // SAFETY: paired with begin.
        unsafe { !matches!(self.target.EndDraw(None, None), Err(e) if e.code() == D2DERR_RECREATE_TARGET) }
    }
    pub fn alpha(&mut self, alpha: f32) {
        self.alpha = alpha;
    }
    fn paint(&self, tone: Tone) -> &ID2D1SolidColorBrush {
        // SAFETY: a plain structure.
        unsafe { self.brush.SetColor(&color(tone.argb(self.light), self.alpha)) };
        &self.brush
    }
    pub fn clip(&self, r: &Rect) {
        // SAFETY: paired with unclip.
        unsafe { self.target.PushAxisAlignedClip(&r.d2d(), D2D1_ANTIALIAS_MODE_PER_PRIMITIVE) }
    }
    pub fn unclip(&self) {
        // SAFETY: paired with clip.
        unsafe { self.target.PopAxisAlignedClip() }
    }
    fn rounded(r: &Rect, radius: f32) -> D2D1_ROUNDED_RECT {
        let radius = radius.min(r.h / 2.).min(r.w / 2.);
        D2D1_ROUNDED_RECT { rect: r.d2d(), radiusX: radius, radiusY: radius }
    }
    pub fn fill(&self, r: &Rect, radius: f32, tone: Tone) {
        // SAFETY: drawing between begin and end.
        unsafe { self.target.FillRoundedRectangle(&Self::rounded(r, radius), self.paint(tone)) }
    }
    pub fn border(&self, r: &Rect, radius: f32, tone: Tone, width: f32) {
        let half = width / 2.;
        let r = Rect::new(r.x + half, r.y + half, r.w - width, r.h - width);
        // SAFETY: as above.
        unsafe { self.target.DrawRoundedRectangle(&Self::rounded(&r, radius), self.paint(tone), width, None) }
    }
    pub fn text(&self, x: f32, y: f32, layout: &IDWriteTextLayout, tone: Tone) {
        // SAFETY: as above.
        unsafe {
            self.target.DrawTextLayout(at(x, y), layout, self.paint(tone), D2D1_DRAW_TEXT_OPTIONS_ENABLE_COLOR_FONT | D2D1_DRAW_TEXT_OPTIONS_CLIP)
        }
    }
    fn inside(&self, r: &Rect, units: f32, draw: impl FnOnce(&ID2D1RenderTarget)) {
        let s = r.w / units;
        // SAFETY: the transform is restored.
        unsafe {
            self.target.SetTransform(&Matrix3x2 { M11: s, M12: 0., M21: 0., M22: s, M31: r.x, M32: r.y });
            draw(&self.target);
            self.target.SetTransform(&Matrix3x2::identity());
        }
    }
    pub fn icon(&self, g: &Gfx, r: &Rect, name: &str, tone: Tone) {
        let Ok(path) = g.path(symbol(name)) else {
            return;
        };
        let brush = self.paint(tone);
        // SAFETY: as above.
        self.inside(r, 24., |t| unsafe {
            if name == "star" { t.FillGeometry(&path, brush, None) } else { t.DrawGeometry(&path, brush, 1.85, &g.round) }
        });
    }
    pub fn mark(&self, g: &Gfx, r: &Rect) {
        let (Ok(back), Ok(net)) = (g.path(MARK[0]), g.path(MARK[1])) else {
            return;
        };
        // SAFETY: as above.
        self.inside(r, 32., |t| unsafe {
            t.FillGeometry(&back, self.paint(Tone::Accent), None);
            let white = self.paint(Tone::White);
            t.DrawGeometry(&net, white, 2., &g.round);
            for (x, y) in [(8.5, 10.), (23., 7.5), (23.5, 22.), (8.5, 24.5)] {
                t.FillEllipse(&D2D1_ELLIPSE { point: at(x, y), radiusX: 3.2, radiusY: 3.2 }, white);
            }
        });
    }
}
fn color(argb: u32, alpha: f32) -> D2D1_COLOR_F {
    let part = |s: u32| (argb >> s & 255) as f32 / 255.;
    D2D1_COLOR_F { r: part(16), g: part(8), b: part(0), a: part(24) * alpha }
}
pub fn client(window: isize) -> (u32, u32) {
    let mut r = RECT::default();
    // SAFETY: r is writable.
    unsafe { windows_sys::Win32::UI::WindowsAndMessaging::GetClientRect(window as _, (&raw mut r).cast()) };
    (r.right.max(1) as u32, r.bottom.max(1) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_symbol_becomes_a_shape() {
        let g = Gfx::new().unwrap();
        for name in ["device", "mobile", "server", "settings", "star", "next", "web", "refresh", "share", "filter", "copy", "pin", "ping", "back", "down", "close", "search", "more"] {
            let shape = g.path(symbol(name)).unwrap();
            let box_ = unsafe { shape.GetBounds(None) }.unwrap();
            assert!(box_.left >= 0. && box_.top >= 0. && box_.right <= 24. && box_.bottom <= 24. && box_.right > box_.left, "{name}");
        }
        assert_eq!(segments("M9,6 L15,12 9,18").len(), 3);
    }
    #[test]
    fn text_wraps_and_shortens() {
        let g = Gfx::new().unwrap();
        let f = Font { size: 14., bold: false, mono: false, center: false, single: false };
        let (_, w1, h1) = g.text("设备 device", f, 1000.).unwrap();
        let (_, _, h2) = g.text("设备 device", f, 40.).unwrap();
        let (_, w3, h3) = g.text("设备 device", Font { single: true, ..f }, 40.).unwrap();
        assert!(w1 > 40. && h2 > h1 && h3 == h1 && w3 <= 40.);
    }
}
