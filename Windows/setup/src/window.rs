//! The one window: what is installed, what will happen, and the buttons.
use crate::{
    bundle::{self, Package},
    deploy::{Action, Conflict, Deployment, Fault, Outcome, Plan, Result, Version},
    lang::{self, l},
    real::Real,
    sys::{last, wide},
};
use std::{cell::RefCell, io, path::PathBuf, ptr::null, ptr::null_mut, sync::Arc};
use windows::{
    core::{HSTRING, PCWSTR},
    Win32::{
        System::Com::{CoCreateInstance, CoInitializeEx, CoTaskMemFree, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED},
        UI::Shell::{FileOpenDialog, IFileOpenDialog, IShellItem, SHCreateItemFromParsingName, FOS_FORCEFILESYSTEM, FOS_PICKFOLDERS, SIGDN_FILESYSPATH},
    },
};
use windows_sys::Win32::{
    Foundation::*,
    Graphics::Gdi::*,
    System::LibraryLoader::GetModuleHandleW,
    UI::{Controls::*, HiDpi::*, Input::KeyboardAndMouse::*, Shell::ShellExecuteW, WindowsAndMessaging::*},
};

const fn rgb(r: u32, g: u32, b: u32) -> COLORREF {
    r | g << 8 | b << 16
}
const WHITE: COLORREF = rgb(255, 255, 255);
const PURPLE: COLORREF = rgb(167, 26, 255);
const INK: COLORREF = rgb(38, 30, 60);
const GREY: COLORREF = rgb(98, 90, 118);
const LINE: COLORREF = rgb(222, 208, 237);
const CARD: COLORREF = rgb(247, 245, 252);

const PROGRESS: u32 = WM_APP;
const DONE: u32 = WM_APP + 1;
/// The control numbers. 1 and 2 are what Enter and Escape press.
const ACCEPT: usize = 1;
const CANCEL: usize = 2;
const LANGUAGE: usize = 3;
const PLACE: usize = 4;
const OLDER: usize = 5;
const REMOVE: usize = 6;
const DESKTOP: usize = 7;
const TERMS: usize = 8;
const COMMAND: usize = 9;
/// Left, top, width and height at 96 dots per inch.
const BUTTONS: [(usize, [i32; 4]); 8] = [
    (DESKTOP, [33, 221, 495, 24]),
    (COMMAND, [33, 245, 495, 24]),
    (PLACE, [422, 172, 106, 36]),
    (OLDER, [32, 318, 182, 42]),
    (REMOVE, [222, 318, 146, 42]),
    (ACCEPT, [382, 318, 146, 42]),
    (LANGUAGE, [432, 30, 96, 32]),
    (TERMS, [26, 366, 508, 26]),
];
const SIZE: [i32; 2] = [560, 400];

#[derive(Clone)]
struct Ui {
    job: Option<Arc<(Deployment<Real>, Package)>>,
    plan: Plan,
    action: Action,
    bytes: u64,
    busy: Option<u32>,
    done: Option<Outcome>,
    /// Started by the program: no click, and no window left behind.
    update: bool,
    dpi: i32,
}
thread_local!(static UI: RefCell<Option<Ui>> = const { RefCell::new(None) });
fn ui<R>(f: impl FnOnce(&mut Ui) -> R) -> Option<R> {
    UI.with_borrow_mut(|u| u.as_mut().map(f))
}

fn name(action: Action) -> String {
    match action {
        Action::Install => l("安装", "Install").into(),
        Action::Update => l("更新", "Update").into(),
        Action::Repair => l("修复", "Repair").into(),
        Action::Uninstall => l("解除安装", "Uninstall").into(),
        Action::Downgrade => format!("{}{}", l("安装旧版 ", "Install "), Version::own()),
    }
}
impl Ui {
    fn idle(&self) -> bool {
        self.busy.is_none() && self.done.is_none()
    }
    fn heading(&self) -> &'static str {
        match (self.action, self.done.is_some()) {
            (Action::Install, true) => l("安装完成", "Installation complete"),
            (Action::Install, false) => l("为当前 Windows 账户安装 hahascale", "Install hahascale for this Windows account"),
            (Action::Update, true) => l("更新完成", "Update complete"),
            (Action::Update, false) => l("有新版本可用", "An update is available"),
            (Action::Downgrade, true) => l("旧版安装完成", "Earlier version installed"),
            (Action::Downgrade, false) => l("正在安装旧版", "Installing an earlier version"),
            (Action::Repair, true) => l("修复完成", "Repair complete"),
            (Action::Repair, false) => l("已安装 hahascale", "hahascale is already installed"),
            (Action::Uninstall, true) => l("解除安装完成", "Uninstall complete"),
            (Action::Uninstall, false) => l("解除安装 hahascale", "Uninstall hahascale"),
        }
    }
    fn target(&self) -> Version {
        self.plan.installed.filter(|_| self.action == Action::Repair).unwrap_or(Version::own())
    }
    fn versions(&self) -> String {
        let removing = self.action == Action::Uninstall;
        let shown = if self.done.is_some() && !removing { Some(self.target()) } else { self.plan.installed };
        let shown = shown.map_or(l("未安装", "Not installed").into(), |v| v.to_string());
        if self.done.is_some() && removing {
            return format!("{}{shown}", l("已移除版本  ", "Removed version  "));
        }
        let mut out = format!("{}{shown}", l("当前版本  ", "Current version  "));
        if !removing && self.done.is_none() {
            out += &format!("         {}{}", l("目标版本  ", "Target version  "), self.target());
        }
        out
    }
    fn note(&self) -> String {
        if self.busy.is_some() {
            return l("正在处理，请稍候…", "Please wait…").into();
        }
        if let Some(o) = self.done {
            let mut out = if self.action == Action::Uninstall {
                l("已保留个人设置和账户数据。", "Your personal settings and account data were kept.")
            } else if o.launch_failed {
                l("未能自动启动 hahascale，请从开始菜单手动打开。", "hahascale could not start. Open it from the Start menu.")
            } else if o.restarted {
                l("hahascale 已重新启动。", "hahascale has restarted.")
            } else {
                l("请从开始菜单打开 hahascale。", "Open hahascale from the Start menu.")
            }
            .to_owned();
            match o.path {
                Some(true) => out += l("新打开的命令行窗口可以使用 hahascale 命令。", " The hahascale command works in new command prompts."),
                Some(false) => out += l("未能更改 PATH，请在 Windows 的环境变量设置中手动更改。", " PATH could not be changed. Change it in the environment variables of Windows."),
                None => {}
            }
            if o.kept {
                out += "\n";
                out += l("保留了原安装目录中的部分文件。", "Some files from the previous installation were kept.");
            }
            return out;
        }
        match self.action {
            Action::Install => l("安装完成后，请从开始菜单打开 hahascale。", "After installation, open hahascale from the Start menu."),
            Action::Update => l(
                "更新时将关闭 hahascale，完成后会自动重启应用。网络连接可能会短暂中断。",
                "Updating will close and automatically restart hahascale. Your network connection may be interrupted briefly.",
            ),
            Action::Repair if self.newer() => l(
                "已安装的版本较新。将使用本机缓存修复并重启应用，保留当前版本。",
                "Repair uses the installed version’s local files and restarts hahascale without downgrading.",
            ),
            Action::Repair => l(
                "修复将还原程序文件，完成后会自动重启 hahascale。网络连接可能会短暂中断。",
                "Repairing will restore app files and automatically restart hahascale. Your network connection may be interrupted briefly.",
            ),
            _ => l("将保留个人设置、账户数据和修改过的文件。", "Personal settings, account data and modified files will be kept."),
        }
        .into()
    }
    fn newer(&self) -> bool {
        self.plan.installed.is_some_and(|v| v > Version::own())
    }
    fn label(&self, id: usize) -> String {
        match id {
            ACCEPT if self.done.is_some() => l("完成", "Done").into(),
            ACCEPT => name(self.action),
            LANGUAGE => l("English", "简体中文").into(),
            PLACE => l("更改位置", "Change…").into(),
            OLDER => name(Action::Downgrade),
            REMOVE => name(Action::Uninstall),
            TERMS => l("安装或更新即表示同意用户协议和隐私政策（点此查看）", "By installing you accept the terms and privacy policy (view)").into(),
            COMMAND => l("添加到 PATH，可在 cmd 和 PowerShell 中使用 hahascale 命令", "Add hahascale to PATH, for cmd and PowerShell").into(),
            _ => l("创建或更新 hahascale 桌面快捷方式", "Create or update the hahascale desktop shortcut").into(),
        }
    }
    fn visible(&self, id: usize) -> bool {
        let plan = self.plan.action;
        match id {
            ACCEPT | LANGUAGE => true,
            PLACE | TERMS => self.idle() && matches!(plan, Action::Install | Action::Update),
            OLDER => self.idle() && plan == Action::Repair && self.newer(),
            REMOVE => self.idle() && matches!(plan, Action::Update | Action::Repair),
            _ => self.idle() && plan != Action::Uninstall,
        }
    }
    fn px(&self, v: i32) -> i32 {
        (v * self.dpi + 48) / 96
    }
    fn rect(&self, [x, y, w, h]: [i32; 4]) -> RECT {
        RECT { left: self.px(x), top: self.px(y), right: self.px(x + w), bottom: self.px(y + h) }
    }
    fn font(&self, points: i32, bold: bool) -> HFONT {
        let weight = if bold { FW_BOLD } else { FW_NORMAL } as i32;
        // SAFETY: a terminated name.
        unsafe { CreateFontW(-points * self.dpi / 72, 0, 0, 0, weight, 0, 0, 0, DEFAULT_CHARSET as u32, 0, 0, CLEARTYPE_QUALITY as u32, 0, wide("Segoe UI").as_ptr()) }
    }
    /// Draws with a font that is freed afterwards.
    fn text(&self, dc: HDC, text: &str, area: RECT, (points, bold): (i32, bool), color: COLORREF, flags: u32) {
        let (units, mut area) = (wide(text), area);
        // SAFETY: the text is terminated and the font is deselected first.
        unsafe {
            let font = self.font(points, bold);
            let old = SelectObject(dc, font);
            SetBkMode(dc, TRANSPARENT as i32);
            SetTextColor(dc, color);
            if flags & DT_WORDBREAK != 0 {
                // Centred by hand: Windows only centres single lines.
                let mut need = area;
                DrawTextW(dc, units.as_ptr(), -1, &mut need, flags | DT_CALCRECT);
                area.top += ((area.bottom - area.top) - (need.bottom - need.top)).max(0) / 2;
            }
            DrawTextW(dc, units.as_ptr(), -1, &mut area, flags | DT_NOPREFIX);
            SelectObject(dc, old);
            DeleteObject(font);
        }
    }
    /// A rounded area with smooth corners: drawn four times larger, then reduced.
    fn rounded(&self, dc: HDC, r: RECT, fill: COLORREF, border: COLORREF, radius: i32) {
        const N: i32 = 4;
        let (w, h) = (r.right - r.left, r.bottom - r.top);
        let line = self.px(1);
        // SAFETY: every object is deselected before it is deleted.
        unsafe {
            let big = CreateCompatibleDC(dc);
            let bitmap = CreateCompatibleBitmap(dc, w * N, h * N);
            let (brush, pen) = (CreateSolidBrush(fill), CreatePen(PS_INSIDEFRAME, line * N, border));
            let old = [bitmap, brush, pen].map(|o| SelectObject(big, o));
            PatBlt(big, 0, 0, w * N, h * N, WHITENESS);
            let d = self.px(radius) * 2 * N;
            RoundRect(big, 0, 0, w * N, h * N, d, d);
            SetStretchBltMode(dc, HALFTONE);
            StretchBlt(dc, r.left, r.top, w, h, big, 0, 0, w * N, h * N, SRCCOPY);
            for o in old {
                SelectObject(big, o);
            }
            for o in [bitmap, brush, pen] {
                DeleteObject(o);
            }
            DeleteDC(big);
        }
    }
    fn button(&self, d: &DRAWITEMSTRUCT) {
        let id = d.CtlID as usize;
        let on = |state: u32| d.itemState & state != 0;
        let main = id == ACCEPT;
        let (fill, border, color) = match (main, on(ODS_SELECTED)) {
            (true, true) => (rgb(123, 10, 194), rgb(123, 10, 194), WHITE),
            (true, false) if on(ODS_DISABLED) => (LINE, LINE, WHITE),
            (true, false) => (PURPLE, PURPLE, WHITE),
            (false, down) => (if down { CARD } else { WHITE }, if id == PLACE || id == REMOVE { LINE } else { WHITE }, if on(ODS_DISABLED) { LINE } else { PURPLE }),
        };
        // SAFETY: the context belongs to this message.
        unsafe { PatBlt(d.hDC, 0, 0, d.rcItem.right, d.rcItem.bottom, WHITENESS) };
        let focus = on(ODS_FOCUS) && !on(ODS_NOFOCUSRECT);
        self.rounded(d.hDC, d.rcItem, fill, if focus { if main { INK } else { PURPLE } } else { border }, 12);
        self.text(d.hDC, &self.label(id), d.rcItem, (if id == TERMS { 9 } else { 10 }, main), color, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
    fn paint(&self, dc: HDC) {
        let line = DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS;
        // SAFETY: the brush is freed; the icon belongs to the program.
        unsafe {
            let all = self.rect([0, 0, SIZE[0], SIZE[1]]);
            PatBlt(dc, 0, 0, all.right, all.bottom, WHITENESS);
            let brush = CreateSolidBrush(PURPLE);
            FillRect(dc, &self.rect([0, 0, SIZE[0], 4]), brush);
            DeleteObject(brush);
            let icon = LoadImageW(GetModuleHandleW(null()), 1 as _, IMAGE_ICON, self.px(36), self.px(36), 0);
            DrawIconEx(dc, self.px(32), self.px(29), icon, self.px(36), self.px(36), 0, null_mut(), DI_NORMAL);
            DestroyIcon(icon);
        }
        let failed = self.done.is_some_and(|o| o.launch_failed);
        self.text(dc, "hahascale", self.rect([81, 21, 342, 33]), (16, true), INK, line);
        let size = format!("Windows  x64     •     {}.{} MiB", self.bytes >> 20, (self.bytes & 0xfffff) * 10 >> 20);
        self.text(dc, &size, self.rect([83, 55, 330, 22]), (9, false), GREY, line);
        self.text(dc, self.heading(), self.rect([32, 87, 496, 36]), (14, true), if self.done.is_some() { PURPLE } else { INK }, line);
        self.text(dc, &self.versions(), self.rect([32, 124, 496, 26]), (10, false), GREY, line);
        let whole = !self.visible(PLACE);
        self.rounded(dc, self.rect([32, 162, if whole { 496 } else { 382 }, 56]), CARD, CARD, 12);
        let folder = self.plan.root.to_string_lossy();
        self.text(dc, &folder, self.rect([44, 162, if whole { 472 } else { 358 }, 56]), (9, false), GREY, DT_VCENTER | DT_SINGLELINE | DT_PATH_ELLIPSIS);
        self.text(dc, &self.note(), self.rect([32, 271, 496, 44]), (9, false), if failed { rgb(158, 70, 0) } else { GREY }, DT_WORDBREAK);
        if let Some(n) = self.busy {
            self.rounded(dc, self.rect([32, 236, 496, 8]), LINE, LINE, 4);
            if n > 1 {
                self.rounded(dc, self.rect([32, 236, 496 * n.min(100) as i32 / 100, 8]), PURPLE, PURPLE, 4);
            }
        }
    }
}

/// Applies the state to the controls and draws again.
fn refresh(window: HWND) {
    let Some(state) = ui(|u| u.clone()) else {
        return;
    };
    // SAFETY: calls on this window's own controls, with terminated texts. The
    // state is a copy, so messages sent from here may read it again.
    unsafe {
        let font = state.font(10, false);
        for (id, area) in BUTTONS {
            let b = GetDlgItem(window, id as i32);
            let r = state.rect(area);
            SetWindowTextW(b, wide(state.label(id)).as_ptr());
            EnableWindow(b, state.busy.is_none().into());
            let show = if state.visible(id) { SWP_SHOWWINDOW } else { SWP_HIDEWINDOW };
            SetWindowPos(b, null_mut(), r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOACTIVATE | show);
            if matches!(id, DESKTOP | COMMAND) {
                let old = SendMessageW(b, WM_GETFONT, 0, 0);
                SendMessageW(b, WM_SETFONT, font as usize, 0);
                if old != 0 {
                    DeleteObject(old as _);
                }
            }
            InvalidateRect(b, null(), 0);
        }
        InvalidateRect(window, null(), 0);
    }
}
fn message(window: HWND, title: &str, text: &str, kind: u32) -> i32 {
    // SAFETY: terminated texts.
    unsafe { MessageBoxW(window, wide(text).as_ptr(), wide(title).as_ptr(), kind) }
}
pub fn alert(text: &str) {
    message(null_mut(), "hahascale", text, MB_ICONINFORMATION);
}
pub fn failure(e: &Fault) -> String {
    match e {
        Fault::Conflict(c) => match c {
            Conflict::Location => l(
                "请选择本机磁盘上属于你的文件夹。不能使用系统目录、Program Files、网络路径、磁盘根目录、链接文件夹或已有的 hahascale 文件夹。",
                "Choose a folder on a local drive that you own. System folders, Program Files, network paths, drive roots, linked folders and existing hahascale folders cannot be used.",
            ),
            Conflict::Running => l(
                "无法关闭正在运行的 hahascale。请从系统托盘退出所有版本，包括免安装版，然后重试。",
                "Close every running copy of hahascale, including portable copies, by choosing Quit from its tray menu. Then try again.",
            ),
            Conflict::Newer => l(
                "当前安装包缺少新版的修复文件。请使用对应版本或更高版本的安装包，不会降级。",
                "This package lacks repair files for the newer installation. Use a matching or newer installer. No downgrade was performed.",
            ),
            Conflict::Changed => l(
                "安装状态已变化。请关闭并重新打开安装包，再选择操作。",
                "The installed version has changed. Close and reopen the installer to refresh the available actions.",
            ),
            Conflict::DesktopLink => l(
                "无法确认 hahascale 桌面快捷方式归属，已保留原文件。请取消勾选桌面快捷方式，或重命名原快捷方式后重试。",
                "The desktop shortcut could not be verified. It was left unchanged. Uncheck the desktop shortcut option or rename the existing shortcut and try again.",
            ),
            Conflict::StartLink => l(
                "无法确认 hahascale 开始菜单快捷方式归属，已保留原文件。请核对它指向的程序，重命名原快捷方式后重试。",
                "The Start menu shortcut could not be verified. It was left unchanged. Check its target and rename the shortcut before trying again.",
            ),
            Conflict::Folder => l(
                "安装目录或安装记录存在冲突。请核对 hahascale 的安装状态后重试。",
                "Check the existing hahascale folder and installation record before trying again.",
            ),
        }
        .into(),
        Fault::Io(e) => format!(
            "{}\n{e}",
            l("请关闭 hahascale，并检查磁盘空间、目录权限和安装包完整性。", "Close hahascale and check free space, folder permissions and the integrity of the package.")
        ),
    }
}
fn pick(window: HWND, start: &std::path::Path) -> Option<PathBuf> {
    // SAFETY: plain COM calls on the window's thread; the text is freed.
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let d: IFileOpenDialog = CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER).ok()?;
        d.SetOptions(FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM).ok()?;
        let title = format!("{}{}{}", l("选择安装位置。将在其中创建 hahascale-", "Choose the folder for hahascale. It will hold a new folder hahascale-"), Version::own(), l(" 文件夹。", "."));
        d.SetTitle(&HSTRING::from(title)).ok()?;
        if let Ok(item) = SHCreateItemFromParsingName::<_, _, IShellItem>(&HSTRING::from(start), None) {
            let _ = d.SetFolder(&item);
        }
        d.Show(Some(windows::Win32::Foundation::HWND(window))).ok()?;
        let text = d.GetResult().ok()?.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
        let path = PCWSTR(text.0).to_string();
        CoTaskMemFree(Some(text.0.cast()));
        path.ok().map(PathBuf::from)
    }
}
fn place(window: HWND) {
    let Some((Some(job), mut plan)) = ui(|u| (u.job.clone(), u.plan.clone())) else {
        return;
    };
    let Some(folder) = pick(window, &plan.parent) else {
        return;
    };
    match job.0.choose(&mut plan, &folder) {
        Ok(()) => _ = ui(|u| u.plan = plan),
        Err(e) => _ = message(window, "hahascale", &failure(&e), MB_ICONWARNING),
    }
    refresh(window);
}
fn confirmed(window: HWND, action: Action, plan: &Plan) -> bool {
    let installed = plan.installed.map_or(String::new(), |v| v.to_string());
    let (text, icon) = match action {
        Action::Downgrade => (
            format!(
                "{}\n{}",
                if lang::english() { format!("Replace hahascale {installed} with {}?", Version::own()) } else { format!("确认从 hahascale {installed} 换回 {}？", Version::own()) },
                l("将保留个人设置，重启应用时连接会短暂中断。旧版可能缺少部分功能。", "The app will restart and briefly disconnect. Settings are kept. Some features may be unavailable.")
            ),
            MB_ICONQUESTION,
        ),
        Action::Uninstall => (
            format!(
                "{}\n{}",
                if plan.action != Action::Uninstall {
                    l("确认解除安装当前 Windows 用户下所有已验证的 hahascale 版本？", "Uninstall all verified hahascale versions for this Windows account?").into()
                } else if lang::english() {
                    format!("Uninstall hahascale {installed}?")
                } else {
                    format!("确认解除安装 hahascale {installed}？")
                },
                l("这将关闭应用并断开网络连接。个人设置和账户数据会保留。", "This closes the app and disconnects the network. Your personal settings and account data will be kept.")
            ),
            MB_ICONWARNING,
        ),
        _ => return true,
    };
    message(window, "hahascale", &text, MB_YESNO | icon | MB_DEFBUTTON2) == IDYES
}
fn apply(window: HWND, action: Action, asked: bool) {
    let Some((Some(job), plan, true)) = ui(|u| (u.job.clone(), u.plan.clone(), u.idle())) else {
        return;
    };
    if asked && !confirmed(window, action, &plan) {
        return;
    }
    // SAFETY: a control of this window.
    let [desktop, path] = [DESKTOP, COMMAND].map(|id| unsafe { IsDlgButtonChecked(window, id as i32) == BST_CHECKED });
    ui(|u| (u.action, u.busy) = (action, Some(0)));
    refresh(window);
    let to = window as usize;
    std::thread::spawn(move || {
        // SAFETY: the window stays open while this runs. It takes the box.
        let post = |kind, a, b| unsafe { PostMessageW(to as HWND, kind, a, b) };
        let progress = |n: u32| _ = post(PROGRESS, n as usize, 0);
        let (d, package) = &*job;
        let result: Result<Outcome> = match action {
            Action::Uninstall if package.remover_only() => crate::remove_own(d, package, &progress),
            Action::Uninstall => d.uninstall_all(&plan, package, &progress),
            _ => Package::read(package.image.clone()).map_err(Fault::from).and_then(|p| d.install(&plan, p, desktop, path, action == Action::Downgrade, &progress)),
        };
        post(DONE, 0, Box::into_raw(Box::new(result)) as isize);
    });
}
fn done(window: HWND, result: Result<Outcome>) {
    let error = ui(|u| {
        u.busy = None;
        match result {
            Ok(o) => {
                u.done = Some(o);
                None
            }
            Err(e) => {
                let title = format!("{}{}", name(u.action), l("失败", " failed"));
                u.action = u.plan.action;
                Some((title, failure(&e)))
            }
        }
    });
    refresh(window);
    // SAFETY: a control of this window.
    unsafe { SetFocus(GetDlgItem(window, ACCEPT as i32)) };
    if let Some(Some((title, text))) = error {
        message(window, &title, &text, MB_ICONWARNING);
    } else if ui(|u| u.update && u.done.is_some_and(|o| o.restarted && !o.launch_failed)) == Some(true) {
        // SAFETY: this window. Its loop ends.
        unsafe { DestroyWindow(window) };
    }
}
fn terms(window: HWND) {
    let url = "https://haha2.cc.cd/terms.html";
    // SAFETY: a terminated address. The browser is a program of its own.
    let opened = unsafe { ShellExecuteW(null_mut(), null(), wide(url).as_ptr(), null(), null(), SW_SHOWNORMAL) };
    if opened as usize <= 32 {
        message(window, "hahascale", &format!("{}{url}", l("无法打开浏览器，请访问 ", "Could not open browser. Visit ")), MB_ICONINFORMATION);
    }
}
fn command(window: HWND, id: usize) {
    let Some((idle, busy, action)) = ui(|u| (u.idle(), u.busy.is_some(), u.plan.action)) else {
        return;
    };
    match id {
        _ if busy => {}
        // SAFETY: this window. Its loop ends.
        CANCEL => _ = unsafe { DestroyWindow(window) },
        ACCEPT if !idle => _ = unsafe { DestroyWindow(window) },
        ACCEPT => apply(window, action, true),
        OLDER => apply(window, Action::Downgrade, true),
        REMOVE => apply(window, Action::Uninstall, true),
        PLACE => place(window),
        TERMS => terms(window),
        LANGUAGE => {
            lang::choose(None, if lang::english() { lang::Choice::Chinese } else { lang::Choice::English });
            refresh(window);
        }
        _ => {}
    }
}
unsafe extern "system" fn on(window: HWND, kind: u32, a: WPARAM, b: LPARAM) -> LRESULT {
    match kind {
        WM_COMMAND if a >> 16 == BN_CLICKED as usize => command(window, a & 0xffff),
        // Default button changes would take the look of the drawn buttons.
        DM_GETDEFID => return (DC_HASDEFID << 16 | ACCEPT as u32) as isize,
        PROGRESS => {
            ui(|u| u.busy = u.busy.map(|_| a as u32));
            InvalidateRect(window, null(), 0);
        }
        DONE => done(window, *Box::from_raw(b as *mut Result<Outcome>)),
        WM_DRAWITEM => _ = ui(|u| u.button(&*(b as *const DRAWITEMSTRUCT))),
        WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => {
            SetTextColor(a as HDC, INK);
            return GetStockObject(WHITE_BRUSH) as isize;
        }
        WM_ERASEBKGND => return 1,
        WM_PAINT => {
            let mut p = PAINTSTRUCT::default();
            let dc = BeginPaint(window, &mut p);
            let mut r = RECT::default();
            GetClientRect(window, &mut r);
            let mut memory = null_mut();
            let buffer = BeginBufferedPaint(dc, &r, BPBF_COMPATIBLEBITMAP, null(), &mut memory);
            ui(|u| u.paint(if buffer == 0 { dc } else { memory }));
            if buffer != 0 {
                EndBufferedPaint(buffer, 1);
            }
            EndPaint(window, &p);
        }
        WM_DPICHANGED => {
            ui(|u| u.dpi = (a & 0xffff) as i32);
            let r = &*(b as *const RECT);
            SetWindowPos(window, null_mut(), r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOACTIVATE);
            refresh(window);
        }
        WM_CLOSE => command(window, CANCEL),
        WM_DESTROY => PostQuitMessage(0),
        _ => return DefWindowProcW(window, kind, a, b),
    }
    0
}
fn state(job: Option<Arc<(Deployment<Real>, Package)>>, plan: Plan, bytes: u64) -> Ui {
    Ui { job, action: plan.action, plan, bytes, busy: None, done: None, update: false, dpi: 96 }
}
pub fn show(d: Deployment<Real>, package: Package, plan: Plan, ticked: [bool; 2], update: bool) -> io::Result<()> {
    let bytes = bundle::size(&package.files);
    open(Ui { update, ..state(Some(Arc::new((d, package))), plan, bytes) }, ticked)
}
fn open(mut state: Ui, ticked: [bool; 2]) -> io::Result<()> {
    // SAFETY: the class and names live through the calls. All messages are
    // handled on this thread.
    unsafe {
        let instance = GetModuleHandleW(null());
        let class = wide("hahascale setup");
        let icon = |w, h| LoadImageW(instance, 1 as _, IMAGE_ICON, GetSystemMetrics(w), GetSystemMetrics(h), LR_SHARED);
        RegisterClassExW(&WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(on),
            hInstance: instance,
            hIcon: icon(SM_CXICON, SM_CYICON),
            hIconSm: icon(SM_CXSMICON, SM_CYSMICON),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            lpszClassName: class.as_ptr(),
            ..Default::default()
        });
        let style = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
        let window = CreateWindowExW(WS_EX_CONTROLPARENT, class.as_ptr(), wide("hahascale").as_ptr(), style, CW_USEDEFAULT, CW_USEDEFAULT, 100, 100, null_mut(), null_mut(), instance, null());
        if window.is_null() {
            return Err(last());
        }
        state.dpi = GetDpiForWindow(window) as i32;
        let mut r = state.rect([0, 0, SIZE[0], SIZE[1]]);
        let first = state.plan.action != Action::Uninstall;
        AdjustWindowRectExForDpi(&mut r, style, 0, WS_EX_CONTROLPARENT, state.dpi as u32);
        UI.set(Some(state));
        BufferedPaintInit();
        for (id, _) in BUTTONS {
            let look = if matches!(id, DESKTOP | COMMAND) { BS_AUTOCHECKBOX } else { BS_OWNERDRAW } as u32;
            CreateWindowExW(0, wide("BUTTON").as_ptr(), null(), WS_CHILD | WS_TABSTOP | look, 0, 0, 0, 0, window, id as _, instance, null());
        }
        for (id, on) in [DESKTOP, COMMAND].into_iter().zip(ticked) {
            CheckDlgButton(window, id as i32, if on { BST_CHECKED } else { BST_UNCHECKED });
        }
        refresh(window);
        let mut m = MONITORINFO { cbSize: size_of::<MONITORINFO>() as u32, ..Default::default() };
        GetMonitorInfoW(MonitorFromWindow(window, MONITOR_DEFAULTTOPRIMARY), &mut m);
        let (w, h) = (r.right - r.left, r.bottom - r.top);
        let (x, y) = ((m.rcWork.left + m.rcWork.right - w) / 2, (m.rcWork.top + m.rcWork.bottom - h) / 2);
        SetWindowPos(window, null_mut(), x, y, w, h, SWP_NOZORDER | SWP_SHOWWINDOW);
        // Removing is never one accidental Enter away.
        SetFocus(GetDlgItem(window, if first { ACCEPT } else { LANGUAGE } as i32));
        if let Some(plan) = ui(|u| (u.update && u.plan.action != Action::Uninstall).then(|| u.plan.clone())).flatten() {
            let older = plan.installed.is_some_and(|v| v > Version::own());
            apply(window, if older { Action::Downgrade } else { plan.action }, false);
        }
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            if IsDialogMessageW(window, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        UI.set(None);
    }
    Ok(())
}
