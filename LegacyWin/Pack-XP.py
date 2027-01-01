"""Build the installer for Windows XP to 10, 32 and 64 bit, from a build of native/build.py --cpu x86."""
from hashlib import sha256
from pathlib import Path
from runpy import run_path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE / "native"))
from build import CACHE, TLS, TOOL


def readme(source):
    return source.read_text(encoding="utf-8-sig").replace("\n", "\r\n").encode("utf-8-sig")


release = (HERE / "native/release.h").read_text(encoding="utf-8")
VERSION = re.search(r'CLASSIC_VERSION "([\d.]+)"', release)[1] + "-r" + re.search(r"CLASSIC_REVISION (\d+)", release)[1]

exe = (CACHE / "build-x86/hahascale-classic.exe").read_bytes()
cli = (CACHE / "build-x86/hahascale-cli.exe").read_bytes()
for program in (exe, cli):
    pe = struct.unpack_from("<I", program, 60)[0]
    if program[:2] != b"MZ" or program[pe:pe + 4] != b"PE\0\0" or struct.unpack_from("<H", program, pe + 4)[0] != 0x014C:
        raise ValueError("Not a 32-bit Windows program")
if b"haha2.cc.cd" not in exe or b"classic.example.test" in exe or VERSION.encode() not in exe:
    raise ValueError("Not a current production build")
if b"haha2.cc.cd" not in cli or b"HAHASCALE_TEST" in cli or "HAHASCALE_TEST".encode("utf-16-le") in cli or VERSION.encode() not in cli:
    raise ValueError("Not a current production build of the command")
font = (CACHE / "hahascale-xp.ttf").read_bytes()
files = {
    "hahascale.exe": exe,
    "cli/hahascale.exe": cli,
    "START-HERE.txt": readme(HERE / "XP.md"),
    **run_path(str(HERE / "driver_files.py"))["driver_files"](),
    "Licenses/MbedTLS.txt": (CACHE / TLS / "LICENSE").read_bytes(),
    "Licenses/cJSON.txt": (CACHE / "cJSON-LICENSE").read_bytes(),
    "Licenses/NotoSansSC-OFL.txt": (ROOT / "Fonts/OFL.txt").read_bytes(),
    "Licenses/LLVM-MinGW.txt": (CACHE / TOOL / "LICENSE.TXT").read_bytes(),
    "Licenses/cacert.pem": (CACHE / "cacert.pem").read_bytes(),
}
work = CACHE / "setup-xp"
work.mkdir(exist_ok=True)
(work / "names.txt").write_bytes("".join(n.replace("/", "\\") + "\n" for n in files).encode("ascii"))
rc = [f'1 ICON "{(HERE / "native/link-xp.ico").as_posix()}"',
      f'1 24 "{(HERE / "setup/setup.manifest").as_posix()}"', '1 RCDATA "names.txt"']
for i, data in enumerate(files.values()):
    (work / f"{i}.bin").write_bytes(data)
    rc.append(f'{100 + i} RCDATA "{i}.bin"')
(work / "setup.rc").write_text("\n".join(rc) + "\n", encoding="utf-8")
tools = CACHE / TOOL / "bin"
(ROOT / "dist").mkdir(exist_ok=True)
target = ROOT / f"dist/hahascale-Windows-UltraCompat-{VERSION}-Setup.exe"
subprocess.run([tools / "i686-w64-mingw32-windres.exe", "-i", "setup.rc", "-o", "setup.res.o", "-O", "coff"], cwd=work, check=True)
subprocess.run([tools / "i686-w64-mingw32-clang.exe", "-std=c11", "-Os", "-Wall", "-Wextra", "-Werror", "-DUNICODE", "-D_UNICODE",
                "-D_WIN32_WINNT=0x0501", "-DWINVER=0x0501", f'-DVERSION="{VERSION}"', f"-DFONT_AT={exe.index(font)}", f"-DFONT_SIZE={len(font)}", "-march=i686", "-mno-sse", "-mno-sse2",
                "-municode", "-mwindows", "-s", HERE / "setup/setup.c", "setup.res.o", "-lole32", "-luuid", "-lshell32", "-ladvapi32", "-lgdi32",
                "-Wl,--gc-sections,--no-insert-timestamp,--nxcompat,--dynamicbase,--major-os-version,5,--minor-os-version,1,"
                "--major-subsystem-version,5,--minor-subsystem-version,1", "-o", target], cwd=work, check=True)
imports = subprocess.check_output([tools / "llvm-readobj.exe", "--coff-imports", target], text=True)
dlls = {d.lower() for d in re.findall(r"Name: ([\w.-]+\.dll)", imports, re.I)}
if dlls - {"kernel32.dll", "user32.dll", "shell32.dll", "advapi32.dll", "ole32.dll", "gdi32.dll", "msvcrt.dll"}:
    raise RuntimeError("Unexpected runtime dependency: " + str(dlls))
if re.search(r"\b[xyz]mm[0-9]+", subprocess.check_output([tools / "llvm-objdump.exe", "-d", target], text=True)):
    raise RuntimeError("Unexpected SIMD dependency")
print(target, target.stat().st_size, sha256(target.read_bytes()).hexdigest())
