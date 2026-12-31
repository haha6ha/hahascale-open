//! The native window: messages, timers, the live input field, the tray icon
//! and system dialogs. Everything that Windows may answer by calling back
//! runs while the application state is not borrowed.
use crate::{
    app::App,
    gfx::{self, Rect, Tone},
    lang::l,
    sys::{last, narrow, wide},
};
use std::{
    cell::RefCell,
    collections::HashMap,
    io,
    ptr::{null, null_mut},
    sync::{
        atomic::{AtomicIsize, AtomicU32, Ordering::Relaxed},
        mpsc, Arc, Mutex,
    },
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Graphics::Gdi::*,
    System::{DataExchange::*, LibraryLoader::GetModuleHandleW, Memory::*, Ole::CF_UNICODETEXT},
    UI::{
        Controls::{Dialogs::*, EM_LIMITTEXT, EM_SETPASSWORDCHAR, EM_SETSEL, WM_MOUSELEAVE},
        HiDpi::*,
        Input::{Ime::*, KeyboardAndMouse::*},
        Shell::*,
        WindowsAndMessaging::*,
    },
};

type Job = Box<dyn FnOnce(&mut App) + Send>;
/// Lets other threads change the application on its own thread.
#[derive(Clone, Default)]
pub struct Ui(Arc<(Mutex<Option<Vec<Job>>>, AtomicIsize)>);
impl Ui {
    pub fn new() -> Ui {
        Ui(Arc::new((Mutex::new(Some(Vec::new())), AtomicIsize::new(0))))
    }
    pub fn post(&self, f: impl FnOnce(&mut App) + Send + 'static) {
        if let Some(q) = crate::api::lock(&self.0 .0).as_mut() {
            q.push(Box::new(f));
        }
        let window = self.0 .1.load(Relaxed);
        if window != 0 {
            // SAFETY: a closed window only makes this fail.
            unsafe { PostMessageW(window as _, WM_JOBS, 0, 0) };
        }
    }
    /// Runs on the application's thread and waits. None once it has ended.
    /// Must not be used from that thread.
    pub fn call<R: Send + 'static>(&self, f: impl FnOnce(&mut App) -> R + Send + 'static) -> Option<R> {
        let (tx, rx) = mpsc::channel();
        self.post(move |a| drop(tx.send(f(a))));
        rx.recv().ok()
    }
    pub fn take(&self) -> Vec<Job> {
        crate::api::lock(&self.0 .0).as_mut().map(std::mem::take).unwrap_or_default()
    }
    /// Drops everything waiting, so that no thread waits for an answer.
    pub fn end(&self) {
        *crate::api::lock(&self.0 .0) = None;
    }
}

pub type Outside = Box<dyn FnOnce(HWND)>;
const WM_JOBS: u32 = WM_APP + 1;
const WM_TRAY: u32 = WM_APP + 2;
const WM_SHOWN: u32 = WM_APP + 3;
const EDIT: usize = 100;
/// Colours of the input field: text, background and its brush.
static INK: AtomicU32 = AtomicU32::new(0);
static PAPER: AtomicU32 = AtomicU32::new(0);
static BRUSH: AtomicIsize = AtomicIsize::new(0);
static TASKBAR: AtomicU32 = AtomicU32::new(0);

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
}
/// Runs with the state, then what it asked to run without it.
fn with<R>(f: impl FnOnce(&mut App) -> R) -> Option<R> {
    let (out, later, window) = APP.with(|cell| {
        let mut slot = cell.try_borrow_mut().ok()?;
        let app = slot.as_mut()?;
        let out = f(app);
        app.settle();
        Some((out, std::mem::take(&mut app.outside), app.win.window))
    })?;
    later.into_iter().for_each(|job| job(window));
    Some(out)
}

/// What the application keeps about its window. Without one, as in tests,
/// all of these do nothing.
pub struct Win {
    pub window: HWND,
    edit: HWND,
    font: HFONT,
    placed: Option<(&'static str, [i32; 4])>,
    timers: HashMap<&'static str, (Instant, Box<dyn FnOnce(&mut App)>)>,
    icon: HICON,
    pub tray: bool,
}
impl Win {
    pub fn none() -> Win {
        Win { window: null_mut(), edit: null_mut(), font: null_mut(), placed: None, timers: HashMap::new(), icon: null_mut(), tray: false }
    }
    pub fn dpi(&self) -> f32 {
        if self.window.is_null() {
            return 96.;
        }
        // SAFETY: a live window.
        unsafe { GetDpiForWindow(self.window) as f32 }
    }
    /// Shown and not minimized.
    pub fn visible(&self) -> bool {
        // SAFETY: a live window or null.
        self.window.is_null() || unsafe { IsWindowVisible(self.window) != 0 && IsIconic(self.window) == 0 }
    }
    pub fn after(&mut self, name: &'static str, time: Duration, f: impl FnOnce(&mut App) + 'static) {
        self.timers.insert(name, (Instant::now() + time, Box::new(f)));
        self.arm();
    }
    pub fn cancel(&mut self, name: &str) {
        self.timers.remove(name);
    }
    pub fn waiting(&self, name: &str) -> bool {
        self.timers.contains_key(name)
    }
    fn arm(&self) {
        if let (false, Some(next)) = (self.window.is_null(), self.timers.values().map(|t| t.0).min()) {
            let ms = next.saturating_duration_since(Instant::now()).as_millis() as u32 + 1;
            // SAFETY: a live window; the same number replaces the timer.
            unsafe { SetTimer(self.window, 1, ms, None) };
        }
    }
    fn due(&mut self) -> Vec<Box<dyn FnOnce(&mut App)>> {
        let now = Instant::now();
        let names: Vec<_> = self.timers.iter().filter(|t| t.1 .0 <= now).map(|t| *t.0).collect();
        names.iter().filter_map(|n| self.timers.remove(n)).map(|t| t.1).collect()
    }
    pub fn redraw(&self) {
        if !self.window.is_null() {
            // SAFETY: a live window.
            unsafe { InvalidateRect(self.window, null(), 0) };
        }
    }
    pub fn title(&self, text: &str) {
        if !self.window.is_null() {
            // SAFETY: terminated text.
            unsafe { SetWindowTextW(self.window, wide(text).as_ptr()) };
        }
    }

    // ---- the live input field ----

    pub fn colors(&self, light: bool) {
        INK.store(Tone::Ink.colorref(light), Relaxed);
        PAPER.store(Tone::Surface.colorref(light), Relaxed);
        // SAFETY: the previous brush is no longer used by this thread.
        unsafe {
            let old = BRUSH.swap(CreateSolidBrush(Tone::Surface.colorref(light)) as isize, Relaxed);
            if old != 0 {
                DeleteObject(old as _);
            }
        }
    }
    /// Starts typing into a field.
    pub fn edit(&mut self, key: &'static str, text: &str, limit: u32, secret: bool) {
        if self.edit.is_null() {
            return;
        }
        self.placed = Some((key, [0; 4]));
        // SAFETY: a live child window of this thread.
        unsafe {
            SendMessageW(self.edit, EM_LIMITTEXT, limit as usize, 0);
            SendMessageW(self.edit, EM_SETPASSWORDCHAR, if secret { '●' as usize } else { 0 }, 0);
            // Never let a composition or prediction popup reveal a password.
            ImmAssociateContextEx(self.edit, null_mut(), if secret { 0 } else { IACE_DEFAULT });
            SetWindowTextW(self.edit, wide(text).as_ptr());
            let end = text.encode_utf16().count();
            SendMessageW(self.edit, EM_SETSEL, end, end as isize);
        }
    }
    /// Moves the input over its field, or hides it when the field is covered.
    pub fn place(&mut self, at: Option<Rect>, scale: f32) {
        let Some((_, old)) = self.placed.as_mut().filter(|_| !self.edit.is_null()) else {
            return;
        };
        let new = at.map_or([0; 4], |r| [r.x, r.y, r.w, r.h].map(|v| (v * scale).round() as i32));
        if *old == new {
            return;
        }
        let first = *old == [0; 4];
        *old = new;
        // SAFETY: as above.
        unsafe {
            if at.is_none() {
                ShowWindow(self.edit, SW_HIDE);
                SetFocus(self.window);
                return;
            }
            SetWindowPos(self.edit, null_mut(), new[0], new[1], new[2], new[3], SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW);
            if first {
                SetFocus(self.edit);
            }
        }
    }
    pub fn stop_edit(&mut self) {
        if self.placed.take().is_some() && !self.edit.is_null() {
            // SAFETY: as above. The text may be a password.
            unsafe {
                let focused = GetFocus() == self.edit;
                ShowWindow(self.edit, SW_HIDE);
                SetWindowTextW(self.edit, wide("").as_ptr());
                if focused {
                    SetFocus(self.window);
                }
            }
        }
    }
    pub fn set_text(&self, text: &str) {
        if !self.edit.is_null() {
            // SAFETY: as above.
            unsafe { SetWindowTextW(self.edit, wide(text).as_ptr()) };
        }
    }
    fn typed(&self) -> Option<(&'static str, String)> {
        let (key, _) = self.placed?;
        // SAFETY: the buffer has room for the terminator.
        let text = unsafe {
            let mut units = vec![0u16; GetWindowTextLengthW(self.edit) as usize + 1];
            let n = GetWindowTextW(self.edit, units.as_mut_ptr(), units.len() as i32);
            narrow(&units[..n as usize])
        };
        Some((key, text))
    }
    pub fn rescale(&mut self) {
        let height = -(16. * self.dpi() / 96.).round() as i32;
        // SAFETY: the input drops the old font before it is deleted.
        unsafe {
            let font = CreateFontW(height, 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET as u32, 0, 0, CLEARTYPE_QUALITY as u32, 0, wide("Segoe UI").as_ptr());
            SendMessageW(self.edit, WM_SETFONT, font as usize, 1);
            let old = std::mem::replace(&mut self.font, font);
            if !old.is_null() {
                DeleteObject(old);
            }
        }
        if let Some(p) = &mut self.placed {
            p.1 = [0; 4];
        }
    }

    // ---- tray ----

    fn note(&self, flags: u32) -> NOTIFYICONDATAW {
        NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.window,
            uID: 1,
            uFlags: flags,
            uCallbackMessage: WM_TRAY,
            hIcon: self.icon,
            ..Default::default()
        }
    }
    pub fn show_tray(&mut self, tip: &str) {
        let mut n = self.note(NIF_MESSAGE | NIF_ICON | NIF_TIP);
        put(&mut n.szTip, tip);
        // SAFETY: a complete structure.
        self.tray = !self.window.is_null() && unsafe { Shell_NotifyIconW(NIM_ADD, &n) != 0 };
    }
    pub fn tray_tip(&self, tip: &str) {
        if self.tray {
            let mut n = self.note(NIF_TIP);
            put(&mut n.szTip, tip);
            // SAFETY: as above.
            unsafe { Shell_NotifyIconW(NIM_MODIFY, &n) };
        }
    }
    pub fn balloon(&self, text: &str) {
        if self.tray {
            let mut n = self.note(NIF_INFO);
            put(&mut n.szInfo, text);
            put(&mut n.szInfoTitle, "hahascale");
            n.dwInfoFlags = NIIF_INFO;
            // SAFETY: as above.
            unsafe { Shell_NotifyIconW(NIM_MODIFY, &n) };
        }
    }
    /// While a system dialog is open.
    pub fn blocked(&self) -> bool {
        // SAFETY: a live window or null.
        unsafe { IsWindowEnabled(self.window) == 0 }
    }
    pub fn has_tray(&self) -> bool {
        self.tray
    }
    pub fn hide_tray(&mut self) {
        if std::mem::take(&mut self.tray) {
            // SAFETY: as above.
            unsafe { Shell_NotifyIconW(NIM_DELETE, &self.note(0)) };
        }
    }
}
/// Copies as much as fits, with the terminator and without half a character.
fn put(to: &mut [u16], text: &str) {
    let mut n = 0;
    for c in text.chars() {
        if n + c.len_utf16() >= to.len() {
            break;
        }
        n += c.encode_utf16(&mut to[n..]).len();
    }
    to[n] = 0;
}

pub fn hide(window: HWND) {
    // SAFETY: a live window.
    unsafe { ShowWindow(window, SW_HIDE) };
}
pub fn reveal(window: HWND) {
    // SAFETY: a live window.
    unsafe {
        ShowWindow(window, if IsIconic(window) != 0 { SW_RESTORE } else { SW_SHOW });
        SetForegroundWindow(window);
    }
}
pub fn close(window: HWND) {
    // SAFETY: a live window of this thread.
    unsafe { DestroyWindow(window) };
}
/// A last resort before there is a window to draw in.
pub fn alert(text: &str) {
    // SAFETY: terminated text.
    unsafe { MessageBoxW(null_mut(), wide(text).as_ptr(), wide("hahascale").as_ptr(), MB_OK) };
}
pub fn copy(text: &str) -> bool {
    let units = wide(text);
    // SAFETY: the clipboard owns the block once it accepted it.
    unsafe {
        if (0..10).all(|_| OpenClipboard(null_mut()) == 0 && { std::thread::sleep(Duration::from_millis(10)); true }) {
            return false;
        }
        EmptyClipboard();
        let block = GlobalAlloc(GMEM_MOVEABLE, units.len() * 2);
        let to = GlobalLock(block);
        let mut ok = false;
        if !to.is_null() {
            to.cast::<u16>().copy_from_nonoverlapping(units.as_ptr(), units.len());
            GlobalUnlock(block);
            ok = !SetClipboardData(CF_UNICODETEXT as u32, block).is_null();
        }
        if !ok && !block.is_null() {
            GlobalFree(block);
        }
        CloseClipboard();
        ok
    }
}
pub fn browse(url: &str) -> bool {
    // SAFETY: terminated text. Only addresses of the own site are opened.
    unsafe { ShellExecuteW(null_mut(), wide("open").as_ptr(), wide(url).as_ptr(), null(), null(), SW_SHOWNORMAL) as isize > 32 }
}
/// Asks for a file. `save` is the proposed name.
pub fn pick(window: HWND, save: Option<&str>, title: &str) -> Option<String> {
    let mut name = vec![0u16; 32768];
    put(&mut name, save.unwrap_or(""));
    let (title, filter) = (wide(title), wide(format!("{}\0*.*\0", l("所有文件", "All files"))));
    let mut o = OPENFILENAMEW {
        lStructSize: size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: window,
        lpstrFilter: filter.as_ptr(),
        lpstrFile: name.as_mut_ptr(),
        nMaxFile: name.len() as u32,
        lpstrTitle: title.as_ptr(),
        Flags: OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST | OFN_DONTADDTORECENT | if save.is_some() { 0 } else { OFN_FILEMUSTEXIST },
        ..Default::default()
    };
    // SAFETY: every pointer outlives the call.
    let ok = unsafe { if save.is_some() { GetSaveFileNameW(&mut o) } else { GetOpenFileNameW(&mut o) } } != 0;
    ok.then(|| narrow(&name[..name.iter().position(|c| *c == 0).unwrap_or(0)]))
}
/// A plain system menu for the tray. None is a line, false a disabled row.
fn tray_menu(window: HWND, rows: &[Option<(String, bool)>]) -> Option<usize> {
    // SAFETY: the menu is destroyed before returning.
    unsafe {
        let menu = CreatePopupMenu();
        for (i, row) in rows.iter().enumerate() {
            match row {
                None => AppendMenuW(menu, MF_SEPARATOR, 0, null()),
                Some((text, on)) => {
                    AppendMenuW(menu, if *on { MF_STRING } else { MF_STRING | MF_GRAYED }, i + 1, wide(text.replace('&', "&&")).as_ptr())
                }
            };
        }
        let mut p = POINT::default();
        GetCursorPos(&mut p);
        SetForegroundWindow(window);
        let id = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON, p.x, p.y, 0, window, null());
        PostMessageW(window, WM_NULL, 0, 0);
        DestroyMenu(menu);
        (id as usize).checked_sub(1)
    }
}

fn point(lp: LPARAM) -> (f32, f32) {
    ((lp & 0xffff) as i16 as f32, (lp >> 16 & 0xffff) as i16 as f32)
}
fn held(key: VIRTUAL_KEY) -> bool {
    // SAFETY: no pointers.
    unsafe { GetKeyState(key as i32) < 0 }
}
unsafe extern "system" fn proc(window: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let scaled = |a: &App, p: (f32, f32)| {
        let s = 96. / a.win.dpi();
        (p.0 * s, p.1 * s)
    };
    match msg {
        WM_PAINT => {
            let mut p = PAINTSTRUCT::default();
            BeginPaint(window, &mut p);
            with(App::paint);
            EndPaint(window, &p);
            return 0;
        }
        WM_ERASEBKGND => return 1,
        WM_SIZE => {
            InvalidateRect(window, null(), 0);
            PostMessageW(window, WM_SHOWN, wp, 0);
            return 0;
        }
        WM_SHOWWINDOW | WM_ACTIVATE => {
            PostMessageW(window, WM_SHOWN, usize::MAX, 0);
        }
        WM_SHOWN => {
            with(|a| a.shown(wp == SIZE_MINIMIZED as usize));
            return 0;
        }
        WM_SETFOCUS => {
            with(|a| {
                if let Some((_, at)) = &mut a.win.placed {
                    // Placing it again returns the keyboard to the input.
                    *at = [0; 4];
                    a.dirty = true;
                }
            });
        }
        WM_DPICHANGED => {
            let r = &*(lp as *const RECT);
            SetWindowPos(window, null_mut(), r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOACTIVATE);
            with(|a| {
                a.win.rescale();
                a.dirty = true;
            });
            return 0;
        }
        WM_GETMINMAXINFO => {
            let s = GetDpiForWindow(window) as f32 / 96.;
            (*(lp as *mut MINMAXINFO)).ptMinTrackSize = POINT { x: (396. * s) as i32, y: (480. * s) as i32 };
            return 0;
        }
        WM_SETTINGCHANGE => {
            with(App::retint);
        }
        WM_MOUSEMOVE => {
            let mut t = TRACKMOUSEEVENT { cbSize: size_of::<TRACKMOUSEEVENT>() as u32, dwFlags: TME_LEAVE, hwndTrack: window, dwHoverTime: 0 };
            TrackMouseEvent(&mut t);
            with(|a| {
                let p = scaled(a, point(lp));
                a.moved(p.0, p.1);
            });
            return 0;
        }
        WM_MOUSELEAVE => {
            with(|a| a.moved(-1., -1.));
            return 0;
        }
        WM_LBUTTONDOWN => {
            SetCapture(window);
            with(|a| {
                let p = scaled(a, point(lp));
                a.down(p.0, p.1);
            });
            return 0;
        }
        WM_LBUTTONUP => {
            with(|a| {
                let p = scaled(a, point(lp));
                a.up(p.0, p.1);
            });
            ReleaseCapture();
            return 0;
        }
        WM_CAPTURECHANGED => {
            with(App::lost);
            return 0;
        }
        WM_RBUTTONUP => {
            with(|a| {
                let p = scaled(a, point(lp));
                a.context(p.0, p.1);
            });
            return 0;
        }
        WM_MOUSEWHEEL => {
            let (x, y) = point(lp);
            let mut p = POINT { x: x as i32, y: y as i32 };
            ScreenToClient(window, &mut p);
            let turn = (wp >> 16) as i16 as f32 / 120.;
            with(|a| {
                let p = scaled(a, (p.x as f32, p.y as f32));
                a.wheel(p.0, p.1, -turn * 48.);
            });
            return 0;
        }
        WM_SETCURSOR if lp as u32 & 0xffff == HTCLIENT && wp == window as usize => {
            let hand = with(|a| a.hand).unwrap_or(false);
            SetCursor(LoadCursorW(null_mut(), if hand { IDC_HAND } else { IDC_ARROW }));
            return 1;
        }
        WM_KEYDOWN | WM_SYSKEYDOWN => {
            if with(|a| a.key(wp as u16, held(VK_SHIFT))) == Some(true) {
                return 0;
            }
        }
        WM_COMMAND if wp & 0xffff == EDIT && (wp >> 16) as u32 == EN_CHANGE => {
            with(|a| {
                if let Some((key, text)) = a.win.typed() {
                    a.typed(key, text);
                }
            });
            return 0;
        }
        WM_CTLCOLOREDIT => {
            SetTextColor(wp as _, INK.load(Relaxed));
            SetBkColor(wp as _, PAPER.load(Relaxed));
            return BRUSH.load(Relaxed);
        }
        WM_TIMER => {
            KillTimer(window, 1);
            with(|a| {
                a.win.due().into_iter().for_each(|f| f(a));
                a.win.arm();
            });
            return 0;
        }
        WM_JOBS => {
            with(|a| a.ui.take().into_iter().for_each(|f| f(a)));
            return 0;
        }
        WM_TRAY => {
            match lp as u32 & 0xffff {
                WM_LBUTTONUP | NIN_BALLOONUSERCLICK => {
                    with(App::reveal);
                }
                WM_RBUTTONUP | WM_CONTEXTMENU => {
                    // The menu blocks here, so the state must be free.
                    if let Some(items) = with(|a| a.tray_items()) {
                        let rows: Vec<_> = items.iter().map(|i| i.as_ref().map(|i| (i.text.clone(), i.enabled))).collect();
                        if let Some(Some(item)) = tray_menu(window, &rows).and_then(|i| items.into_iter().nth(i)) {
                            with(|a| (item.act)(a));
                        }
                    }
                }
                _ => (),
            }
            return 0;
        }
        WM_CLOSE => {
            with(App::close_window);
            return 0;
        }
        WM_ENDSESSION if wp != 0 => {
            with(|a| a.win.hide_tray());
        }
        WM_DESTROY => {
            let app = APP.with(|cell| cell.borrow_mut().take());
            if let Some(mut a) = app {
                a.win.hide_tray();
                a.ui.end();
            }
            PostQuitMessage(0);
            return 0;
        }
        m if m == TASKBAR.load(Relaxed) && m != 0 => {
            with(|a| {
                if a.win.tray {
                    let tip = a.tray_tip();
                    a.win.show_tray(&tip);
                }
            });
        }
        _ => (),
    }
    DefWindowProcW(window, msg, wp, lp)
}

/// Opens the window and serves it until it closes.
pub fn run(mut app: App, title: &str, start: impl FnOnce(&mut App)) -> io::Result<()> {
    // SAFETY: standard window creation; every string outlives its call.
    unsafe {
        let module = GetModuleHandleW(null());
        let class = wide("hahascale");
        let load = |cx, cy| LoadImageW(module, 1 as _, IMAGE_ICON, GetSystemMetrics(cx), GetSystemMetrics(cy), 0);
        let icon = load(SM_CXSMICON, SM_CYSMICON);
        RegisterClassExW(&WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(proc),
            hInstance: module,
            hIcon: load(SM_CXICON, SM_CYICON),
            hIconSm: icon,
            lpszClassName: class.as_ptr(),
            ..Default::default()
        });
        TASKBAR.store(RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()), Relaxed);
        let mut area = RECT::default();
        SystemParametersInfoW(SPI_GETWORKAREA, 0, (&raw mut area).cast(), 0);
        let s = GetDpiForSystem() as f32 / 96.;
        let (w, h) = ((468. * s) as i32, ((730. * s) as i32).min(area.bottom - area.top));
        let (x, y) = ((area.left + area.right - w) / 2, (area.top + area.bottom - h) / 2);
        let style = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN;
        let window = CreateWindowExW(0, class.as_ptr(), wide(title).as_ptr(), style, x, y, w, h, null_mut(), null_mut(), module, null());
        if window.is_null() {
            return Err(last());
        }
        let style = WS_CHILD | ES_AUTOHSCROLL as u32;
        let edit = CreateWindowExW(0, wide("EDIT").as_ptr(), null(), style, 0, 0, 1, 1, window, EDIT as _, module, null());
        // Touch then arrives as the mouse, so a finger can drag the list.
        let all = windows_sys::Win32::UI::Input::Touch::GESTURECONFIG { dwID: 0, dwWant: 0, dwBlock: 1 };
        windows_sys::Win32::UI::Input::Touch::SetGestureConfig(window, 0, 1, &all, size_of_val(&all) as u32);
        app.win = Win { window, edit, icon, ..Win::none() };
        app.win.rescale();
        app.ui.0 .1.store(window as isize, Relaxed);
        app.retint();
        APP.with(|cell| *cell.borrow_mut() = Some(app));
        with(start);
        // Anything posted before the window existed.
        PostMessageW(window, WM_JOBS, 0, 0);
        let mut m = MSG::default();
        while GetMessageW(&mut m, null_mut(), 0, 0) > 0 {
            // The input keeps its own keys, except those that belong to the page.
            if m.hwnd == edit
                && m.message == WM_KEYDOWN
                && matches!(m.wParam as u16, VK_TAB | VK_RETURN | VK_ESCAPE | VK_F5)
                && with(|a| a.key(m.wParam as u16, held(VK_SHIFT))) == Some(true)
            {
                continue;
            }
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
    Ok(())
}
pub fn client(window: HWND) -> (u32, u32) {
    gfx::client(window as isize)
}
