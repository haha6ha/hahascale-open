"""Drives the real installer, under another name, with a stand-in client: install, move, update,
repair, downgrade, failures and removal. Run Pack-XP.py first.
Refuses to run when a copy of an earlier test is still there."""
from pathlib import Path
import ctypes as C
import ctypes.wintypes as W
import os
import shutil
import struct
import subprocess
import sys
import time
import winreg

HERE = Path(__file__).resolve().parent
CACHE = HERE.parents[1] / ".tools/windows/native-net"
WORK = CACHE / "setup-test"
TOOL = next(CACHE.glob("llvm-mingw*/bin"))
U, K = C.windll.user32, C.windll.kernel32
U.SetProcessDPIAware()  # whole pictures
K.OpenProcess.restype = K.VirtualAllocEx.restype = C.c_void_p
UNINSTALL = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\hahascale test"
PATHS = r"Software\hahascale test"  # instead of Environment
HOME = Path(os.environ["LOCALAPPDATA"]) / "Programs/hahascale test"
SHELL = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders")
DESK, MENU = (Path(winreg.QueryValueEx(SHELL, n)[0]) / "hahascale test.lnk" for n in ("Desktop", "Programs"))
ACCEPT, CANCEL, LANGUAGE, PLACE, OLDER, REMOVE, DESKTOP, TERMS, ADAPTER, COMMAND = range(1, 11)
SHOTS = Path(sys.argv[1]) if len(sys.argv) > 1 else None

STUB = r"""
#include <windows.h>
static const char version[]="stub " STUB_VERSION;
static LRESULT CALLBACK f(HWND w,UINT m,WPARAM a,LPARAM b) {
    if (m==WM_ENDSESSION) { CloseHandle(CreateFileW(L"ended",GENERIC_WRITE,0,0,CREATE_ALWAYS,0,0)); return 0; }
    return DefWindowProcW(w,m,a,b);
}
int WINAPI wWinMain(HINSTANCE h,HINSTANCE x,WCHAR *l,int s) {
    WNDCLASSW c={0}; MSG m; c.lpfnWndProc=f; c.hInstance=h; c.lpszClassName=L"hahascale"; RegisterClassW(&c);
    CreateWindowW(c.lpszClassName,L"stub",WS_OVERLAPPEDWINDOW,0,0,99,99,0,0,h,0);
    while (GetMessageW(&m,0,0,0)>0) DispatchMessageW(&m);
    return version[0]==0;
}
"""

opened = []


def tool(name, *args):
    subprocess.run([TOOL / f"i686-w64-mingw32-{name}.exe", *map(str, args)], cwd=WORK, check=True)


def build(version, files):
    (WORK / "stub.c").write_text(STUB)
    tool("clang", "-municode", "-mwindows", "-s", f'-DSTUB_VERSION="{version}"', "stub.c", "-o", "stub.exe")
    data = {"hahascale.exe": (WORK / "stub.exe").read_bytes(), "START-HERE.txt": version.encode(), "cli\\hahascale.exe": b"command", **files}
    (WORK / "names.txt").write_bytes("".join(n + "\n" for n in data).encode())
    rc = [f'1 ICON "{(HERE.parent / "native/link-xp.ico").as_posix()}"', f'1 24 "{(HERE / "setup.manifest").as_posix()}"', '1 RCDATA "names.txt"']
    for i, d in enumerate(data.values()):
        (WORK / f"{i}.bin").write_bytes(d)
        rc.append(f'{100 + i} RCDATA "{i}.bin"')
    (WORK / "t.rc").write_text("\n".join(rc) + "\n")
    tool("windres", "-i", "t.rc", "-o", "t.o", "-O", "coff")
    out = WORK / f"{version}.exe"
    tool("clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-DUNICODE", "-D_UNICODE", "-D_WIN32_WINNT=0x0501", f'-DVERSION="{version}"', '-DTEST_NAME="hahascale test"', "-DFONT_AT=0",
         "-DFONT_SIZE=0", "-municode", "-mwindows", HERE / "setup.c", "t.o", "-lole32", "-luuid", "-lshell32", "-ladvapi32", "-lgdi32", "-o", out)
    out.chmod(0o444)  # as on a CD
    return out


def until(f, seconds=20):
    end = time.time() + seconds
    while time.time() < end:
        r = f()
        if r:
            return r
        time.sleep(0.05)
    raise AssertionError("timed out")


def windows(pid):
    out = []

    @C.WINFUNCTYPE(C.c_bool, W.HWND, W.LPARAM)
    def each(h, _):
        p = W.DWORD()
        U.GetWindowThreadProcessId(W.HWND(h), C.byref(p))
        if p.value == pid and U.IsWindowVisible(W.HWND(h)):
            out.append(h)
        return True

    U.EnumWindows(each, 0)
    return out


def text(h):
    b = C.create_unicode_buffer(900)
    U.SendMessageW(W.HWND(h), 13, 900, b)
    return b.value


class GUITHREADINFO(C.Structure):
    _fields_ = [("cbSize", W.DWORD), ("flags", W.DWORD)] + [(n, W.HWND) for n in ("hwndActive", "hwndFocus", "hwndCapture", "hwndMenuOwner", "hwndMoveSize", "hwndCaret")] + [("rcCaret", W.RECT)]


class Setup:
    def __init__(self, exe, *args):
        self.p = subprocess.Popen([str(exe), *args])
        opened.append(self.p)
        self.w = until(lambda: windows(self.p.pid))[0]

    def item(self, i):
        return U.GetDlgItem(W.HWND(self.w), i)

    def focus(self):
        info = GUITHREADINFO(C.sizeof(GUITHREADINFO))
        U.GetGUIThreadInfo(U.GetWindowThreadProcessId(W.HWND(self.w), None), C.byref(info))
        return info.hwndFocus

    def shown(self):
        return {i: text(self.item(i)) for i in range(1, 11) if i != CANCEL and U.IsWindowVisible(self.item(i))}

    def press(self, i):
        U.PostMessageW(W.HWND(self.w), 0x111, i, self.item(i))

    def box(self):
        return until(lambda: [h for h in windows(self.p.pid) if h != self.w])[0]

    def answer(self, button):
        h = self.box()
        t = text(U.GetDlgItem(W.HWND(h), 0xFFFF))
        U.PostMessageW(W.HWND(h), 0x111, button, 0)
        until(lambda: h not in windows(self.p.pid))
        return t

    def picture(self, name):
        if not SHOTS:
            return
        from PIL import Image
        r = W.RECT()
        U.GetClientRect(W.HWND(self.w), C.byref(r))
        g = C.windll.gdi32
        for f in (U.GetDC, g.CreateCompatibleDC, g.CreateCompatibleBitmap):
            f.restype = C.c_void_p
        dc = C.c_void_p(U.GetDC(None))
        m = C.c_void_p(g.CreateCompatibleDC(dc))
        b = C.c_void_p(g.CreateCompatibleBitmap(dc, r.right, r.bottom))
        g.SelectObject(m, b)
        U.PrintWindow(W.HWND(self.w), m, 1)
        info = C.create_string_buffer(struct.pack("<IiiHH5I", 40, r.right, -r.bottom, 1, 32, 0, 0, 0, 0, 0))
        data = C.create_string_buffer(r.right * r.bottom * 4)
        g.GetDIBits(dc, b, 0, r.bottom, data, info, 0)
        Image.frombuffer("RGB", (r.right, r.bottom), data, "raw", "BGRX", 0, 1).save(SHOTS / f"{name}.png")

    def choose(self, folder):
        """The folder dialog reads the path from its own process."""
        self.press(PLACE)
        h = self.box()
        time.sleep(1)
        p = C.c_void_p(K.OpenProcess(0x38, False, self.p.pid))
        raw = (str(folder) + "\0").encode("utf-16-le")
        at = C.c_void_p(K.VirtualAllocEx(p, None, len(raw), 0x3000, 4))
        assert K.WriteProcessMemory(p, at, raw, len(raw), None)
        U.SendMessageW(W.HWND(h), 0x400 + 103, 1, at)
        time.sleep(1)
        U.PostMessageW(W.HWND(h), 0x111, 1, 0)
        until(lambda: h not in windows(self.p.pid))
        time.sleep(0.3)

    def done(self):
        until(lambda: self.shown() == {ACCEPT: "Done", LANGUAGE: "简体中文"} and U.IsWindowEnabled(self.item(ACCEPT)))

    def close(self):
        self.press(CANCEL)
        assert self.p.wait(20) == 0


def record():
    try:
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, UNINSTALL)
    except OSError:
        return None
    return {n: v for n, v, _ in (winreg.EnumValue(k, i) for i in range(winreg.QueryInfoKey(k)[1]))}


def path(value=None, kind=winreg.REG_SZ):
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, PATHS) as k:
        if value is not None:
            winreg.SetValueEx(k, "Path", 0, kind, value)
        try:
            return winreg.QueryValueEx(k, "Path")
        except OSError:
            return None


def stubs():
    s = subprocess.run(["wmic", "process", "where", "name='hahascale.exe'", "get", "ExecutablePath,ProcessId", "/format:csv"], capture_output=True, text=True).stdout
    return [line.split(",")[1:] for line in s.splitlines() if "hahascale test" in line]


def quit_stubs():
    for _, pid in stubs():
        subprocess.run(["taskkill", "/f", "/pid", pid], capture_output=True)
    until(lambda: not stubs())


def installed(root, version, running):
    r = record()
    assert r and r["DisplayVersion"] == version and Path(r["InstallLocation"]) == root, r
    assert r["UninstallString"] == f'"{root}\\Uninstall.exe"', r
    assert (root / "START-HERE.txt").read_text() == version
    assert not list(root.rglob("*.haha-*")), list(root.rglob("*"))
    assert not (root / "Uninstall.exe").stat().st_file_attributes & 1
    assert [Path(p) for p, _ in stubs()] == ([root / "hahascale.exe"] if running else []), stubs()
    target = subprocess.run(["powershell", "-NoProfile", "-c", f"(New-Object -ComObject WScript.Shell).CreateShortcut('{MENU}').TargetPath"], capture_output=True, text=True).stdout.strip()
    assert Path(target) == root / "hahascale.exe", target


def main():
    if WORK.exists():
        for f in WORK.rglob("*"):
            f.chmod(0o666)
        shutil.rmtree(WORK)
    WORK.mkdir()
    old, own, new = build("2.1.0-r3", {"Only\\old.txt": b"old"}), build("2.2.0-r1", {}), build("2.2.0-r2", {"Only\\new.txt": b"new"})
    other = WORK / "place 中"
    other.mkdir()

    s = Setup(old)
    assert set(s.shown()) == {ACCEPT, LANGUAGE, PLACE, DESKTOP, TERMS, COMMAND} and s.shown()[ACCEPT] == "Install", s.shown()
    s.picture("install")
    for bad in (os.environ["WINDIR"], os.environ["ProgramFiles(x86)"], os.environ["ProgramW6432"], "C:\\"):
        s.choose(bad)
        assert "local drive" in s.answer(2)
    s.press(ACCEPT); s.done(); s.picture("installed"); s.close()
    installed(HOME, "2.1.0-r3", False)
    assert DESK.exists()
    assert path() in (None, ("", winreg.REG_EXPAND_SZ)), path()
    print("install")

    (HOME / "mine.txt").write_text("mine")
    s = Setup(own)
    assert set(s.shown()) == {ACCEPT, LANGUAGE, PLACE, REMOVE, DESKTOP, TERMS, COMMAND} and s.shown()[ACCEPT] == "Update", s.shown()
    s.picture("update")
    s.press(ACCEPT); s.done(); s.close()
    installed(HOME, "2.2.0-r1", True)
    assert not (HOME / "Only").exists() and (HOME / "mine.txt").exists()
    print("update in place")

    (HOME / "START-HERE.txt").unlink()
    s = Setup(own)
    assert set(s.shown()) == {ACCEPT, LANGUAGE, REMOVE, DESKTOP, COMMAND} and s.shown()[ACCEPT] == "Repair", s.shown()
    s.press(LANGUAGE); time.sleep(0.3); s.picture("repair-zh"); assert s.shown()[ACCEPT] == "修复"; s.press(LANGUAGE)
    # Enter presses the button with the keyboard, not the main one.
    for _ in range(9):
        if s.focus() == s.item(REMOVE): break
        U.PostMessageW(W.HWND(s.focus()), 0x100, 9, 0); time.sleep(0.2)
    U.PostMessageW(W.HWND(s.focus()), 0x100, 13, 0)
    assert s.answer(7).startswith("Uninstall")
    s.press(ACCEPT); s.done(); s.picture("repaired"); s.close()
    installed(HOME, "2.2.0-r1", True)
    assert (HOME / "ended").exists(), "the client was not asked to end"
    print("repair, running client closed and restarted")

    cli = rf"{HOME}\cli"
    for before, after in (("", cli), (r"%X%\a;;C:\b;", rf"%X%\a;;C:\b;{cli}"), (rf'C:\b;"{cli.upper()}\";D:\c', rf"C:\b;D:\c;{cli}")):
        path(before, winreg.REG_SZ)
        s = Setup(own)
        ticked = U.SendMessageW(W.HWND(s.item(COMMAND)), 0xF0, 0, 0)
        assert ticked == (cli.lower() in before.lower()), before
        if not ticked:
            U.SendMessageW(W.HWND(s.item(COMMAND)), 0xF5, 0, 0)
        s.press(ACCEPT); s.done(); s.picture("command"); s.close()
        assert path() == (after, winreg.REG_SZ), path()
    s = Setup(own)
    U.SendMessageW(W.HWND(s.item(COMMAND)), 0xF5, 0, 0)
    s.press(ACCEPT); s.done(); s.close()
    assert path()[0] == r"C:\b;D:\c", path()
    path(rf"%X%\a;{cli}", winreg.REG_EXPAND_SZ)
    print("PATH: added once, kept as it was otherwise, taken off")

    (HOME / "ended").unlink(); (HOME / "mine.txt").unlink()
    s = Setup(new)
    s.choose(other); s.press(ACCEPT); s.done(); s.close()
    installed(other / "hahascale test", "2.2.0-r2", True)
    assert not (HOME / "hahascale.exe").exists()
    assert path() == (rf"%X%\a;{other}\hahascale test\cli", winreg.REG_EXPAND_SZ), path()
    print("update to another folder; left behind:", [p.name for p in HOME.rglob("*")] if HOME.exists() else "nothing")
    shutil.rmtree(HOME, ignore_errors=True)
    root = other / "hahascale test"

    (root / "Only/new.txt").write_text("broken")
    s = Setup(own)
    assert set(s.shown()) == {ACCEPT, LANGUAGE, OLDER, REMOVE, DESKTOP, COMMAND} and s.shown()[OLDER] == "Install 2.2.0-r1", s.shown()
    s.picture("newer")
    s.press(ACCEPT); s.done(); s.close()
    installed(root, "2.2.0-r2", True)
    assert (root / "Only/new.txt").read_text() == "new"
    print("repair of a newer version from its own copy")

    # A file that cannot be replaced: everything stays as it was.
    quit_stubs()
    before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    K.CreateFileW.restype = C.c_void_p
    hold = C.c_void_p(K.CreateFileW(str(root / "START-HERE.txt"), 0x80000000, 1, None, 3, 0, None))
    s = Setup(own)
    s.press(OLDER); assert "Replace hahascale 2.2.0-r2 with 2.2.0-r1" in s.answer(6)
    message = s.answer(2)
    assert "(32)" in message, message
    K.CloseHandle(hold); s.close()
    installed(root, "2.2.0-r2", False)
    assert before == {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    print("failure undone")

    s = Setup(own)
    s.press(OLDER); s.answer(7); assert OLDER in s.shown()
    s.press(OLDER); s.answer(6); s.done(); s.close()
    installed(root, "2.2.0-r1", True)
    assert not (root / "Only").exists()
    print("downgrade")

    s = Setup(new, "--update")
    assert s.p.wait(40) == 0  # without a click
    installed(root, "2.2.0-r2", True)
    s = Setup(old, "--update")
    assert s.p.wait(40) == 0
    installed(root, "2.1.0-r3", True)
    hold = C.c_void_p(K.CreateFileW(str(root / "START-HERE.txt"), 0x80000000, 1, None, 3, 0, None))
    s = Setup(own, "--update")
    message = s.answer(2)
    assert "(32)" in message, message
    K.CloseHandle(hold)
    assert s.shown()[ACCEPT] == "Update", s.shown()  # can be tried again
    s.press(ACCEPT); until(lambda: s.p.poll() is not None, 40)
    installed(root, "2.2.0-r1", True)
    print("update started by the app: no click, closes itself, a failure stays open")

    (root / "START-HERE.txt").write_text("changed by the user")
    s = Setup(own)
    s.press(REMOVE); assert "Uninstall hahascale 2.2.0-r1" in s.answer(6); s.done(); s.picture("removed"); s.close()
    assert record() is None and not DESK.exists() and not MENU.exists() and not stubs()
    assert sorted(p.name for p in root.iterdir()) == ["START-HERE.txt", "ended"], list(root.iterdir())
    assert path() == (r"%X%\a", winreg.REG_EXPAND_SZ), path()
    print("uninstall from the installer keeps changed files")

    s = Setup(own)
    s.choose(other); s.press(ACCEPT); assert "folder and installation record" in s.answer(2); s.close()
    shutil.rmtree(root)
    s = Setup(own)
    s.choose(other); s.press(ACCEPT); s.done(); s.close()
    s = Setup(root / "Uninstall.exe")
    assert set(s.shown()) == {ACCEPT, LANGUAGE} and s.shown()[ACCEPT] == "Uninstall", s.shown()
    s.press(ACCEPT); s.answer(7); s.press(ACCEPT); s.answer(6); s.done(); s.close()
    until(lambda: not root.exists())
    assert record() is None and not DESK.exists() and not MENU.exists()
    print("Uninstall.exe removes everything")
    print("OK")


if record() or HOME.exists():
    raise SystemExit("An earlier test left files. Remove 'hahascale test' first.")
try:
    main()
finally:
    for p in opened:
        p.kill()
    quit_stubs()
    if record():
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UNINSTALL)
    path()
    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, PATHS)
    shutil.rmtree(HOME, ignore_errors=True)
    DESK.unlink(True)
    MENU.unlink(True)
