"""Build XP SP3 / Server 2003 / Vista clients with MinGW and statically linked TLS.
Use Python 3.12+ on Windows. --fetch retrieves pinned public build inputs.
"""
import argparse
import concurrent.futures
from hashlib import sha256
from pathlib import Path
import os
import re
import subprocess
import tarfile
import tempfile
import urllib.request
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CACHE = ROOT / ".tools/windows/native-net"
TOOL = "llvm-mingw-20261215-msvcrt-x86_64"
TLS = "mbedtls-3.6.8"
CJSON = "https://raw.githubusercontent.com/DaveGamble/cJSON/v1.7.19/"
SOURCES = {
    TOOL + ".zip": ("https://github.com/mstorsjo/llvm-mingw/releases/download/20261215/" + TOOL + ".zip",
                    "e390be04258b2d8b18d9c62b4cbdca0e91cc590201f4a3ecf0572a14d5c14278"),
    TLS + ".tar.bz2": ("https://github.com/Mbed-TLS/mbedtls/releases/download/" + TLS + "/" + TLS + ".tar.bz2",
                       "bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b"),
    "cJSON.c": (CJSON + "cJSON.c", "298581a04a36c0165da4b0aade235c23088cb2faa58651d720ea2f3706ed0b0d"),
    "cJSON.h": (CJSON + "cJSON.h", "25b0145150d500498e4d209cec69c18c42cf818bffcc54690be3b895a2a16dee"),
    "cJSON-LICENSE": (CJSON + "LICENSE", "a36dda207c36db5818729c54e7ad4e8b0c6fba847491ba64f372c1a2037b6d5c"),
    "cacert.pem": ("https://curl.se/ca/cacert.pem", "e356a5219f234da64b8589947e3a6f1ed9fc0906358c8d354d804bf3c0ff2f12"),
}


def prepare(fetch):
    CACHE.mkdir(exist_ok=True, parents=True)
    for name, (url, expected) in SOURCES.items():
        path = CACHE / name
        if fetch and not path.exists():
            with urllib.request.urlopen(url, timeout=150) as result:
                data = result.read(220_000_000)
                if not result.geturl().startswith("https://") or sha256(data).hexdigest() != expected:
                    raise ValueError("Update the reviewed dependency lock before using new content: " + name)
                path.write_bytes(data)
        if not path.exists() or sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError("Missing or unverified input: " + name)
    if not (CACHE / TOOL).exists():
        with zipfile.ZipFile(CACHE / (TOOL + ".zip")) as z:
            z.extractall(CACHE)
    if not (CACHE / TLS).exists():
        with tarfile.open(CACHE / (TLS + ".tar.bz2")) as tar:
            tar.extractall(CACHE, filter="data")


def check(tools, exe, cpu, minor, work):
    imports = subprocess.check_output([tools / "llvm-readobj.exe", "--coff-imports", "--file-headers", exe], text=True)
    dlls = re.findall(r"Name: ([\w.-]+\.dll)", imports, re.I)
    banned = ("FlsAlloc", "FlsSetValue", "InitializeCriticalSectionEx", "GetTickCount64", "WSAPoll",
              "GetThreadId", "K32EnumProcessModules", "InitOnceExecuteOnce", "GetSystemTimePreciseAsFileTime",
              "GetFinalPathNameByHandle", "CompareStringEx", "LCMapStringEx", "SRWLock", "BCrypt", "InetPton",
              "_vsnprintf_s", "_snprintf_s", "_vsnwprintf_s", "_snwprintf_s")
    if (not dlls or any(s in imports for s in banned) or "MajorSubsystemVersion: 5" not in imports
            or ("MinorSubsystemVersion: " + minor) not in imports
            or set(s.lower() for s in dlls) - set("kernel32.dll user32.dll imm32.dll gdi32.dll comctl32.dll shell32.dll "
                                                 "advapi32.dll crypt32.dll comdlg32.dll gdiplus.dll ws2_32.dll iphlpapi.dll msvcrt.dll".split())):
        (work / "imports.txt").write_text(imports)
        raise RuntimeError("Check runtime dependencies: " + str(dlls))
    print(cpu, dlls, sha256(exe.read_bytes()).hexdigest())
    if cpu == "x86":
        code = subprocess.check_output([tools / "llvm-objdump.exe", "-d", exe], text=True)
        if re.search(r"\b[xyz]mm[0-9]+", code):
            raise RuntimeError("Unexpected SIMD dependency in XP x86 client")


def build(cpu, deps, integration):
    work = CACHE / ("build-" + cpu)
    work.mkdir(exist_ok=True)
    triplet, minor = ("i686", "1") if cpu == "x86" else ("x86_64", "2")
    tools = CACHE / TOOL / "bin"
    compiler = tools / (triplet + "-w64-mingw32-clang.exe")
    include = [CACHE, HERE, CACHE / TLS / "include", CACHE / TLS / "library",
               CACHE / TLS / "3rdparty/everest/include", CACHE / TLS / "3rdparty/p256-m",
               CACHE / TLS / "3rdparty/p256-m/p256-m"]
    common = [compiler, "-std=c11", "-Os", "-fdata-sections", "-ffunction-sections", "-DUNICODE", "-D_UNICODE",
              "-D_WIN32_WINNT=0x0501", "-DWINVER=0x0501", "-DMBEDTLS_NO_PLATFORM_ENTROPY",
              "-DMBEDTLS_ENTROPY_HARDWARE_ALT", "-DMBEDTLS_THREADING_C", "-DMBEDTLS_THREADING_ALT", "-D__USE_MINGW_ANSI_STDIO=0",
              "-DMBEDTLS_PLATFORM_VSNPRINTF_MACRO=mbedtls_platform_win32_vsnprintf",
              "-DMBEDTLS_PLATFORM_SNPRINTF_MACRO=mbedtls_platform_win32_snprintf",
              *["-I" + str(p) for p in include]]
    if cpu == "x86":
        common += ["-march=i686", "-mno-sse", "-mno-sse2", '-DMBEDTLS_USER_CONFIG_FILE="xp-x86.h"']
    rebuild = max(p.stat().st_mtime for p in (Path(__file__), HERE / "xp-stdio.h", HERE / "xp-x86.h", HERE / "threading_alt.h"))
    def compile_one(src):
        obj = work / (src.stem + ".o")
        if not obj.exists() or obj.stat().st_mtime < max(src.stat().st_mtime, rebuild):
            flags = ["-include", HERE / "xp-stdio.h"] if src.name in ("platform.c", "cJSON.c") else []
            subprocess.run([*common, *flags, "-w", "-c", src, "-o", obj], cwd=work, check=True)
        return obj
    sources = [CACHE / "cJSON.c", *sorted((CACHE / TLS / "library").glob("*.c"))]
    with concurrent.futures.ThreadPoolExecutor(min(os.cpu_count() or 2, 8)) as pool:
        objects = list(pool.map(compile_one, sources))
    archive = work / "net.a"
    subprocess.run([tools / "llvm-ar.exe", "rcs", archive, *objects], cwd=work, check=True)
    print(cpu, "TLS and JSON compiled", flush=True)
    if deps:
        return
    application = [HERE / n for n in ("classic.c", "wire.c", "game.c", "direct.c", "preferences.c", "store.c", "secure.c", "wg.c", "transfer.c", "release.c", "password.c",
                                      "network.c", "packets.c", "exit_client.c", "exit_host.c", "sign.c", "lock.c", "lan.c", "hosts.c", "nets.c", "provider_tcp.c")]
    application.append(HERE / ("tests/card_mock.c" if integration else "tap.c"))
    if not integration:
        application.append(HERE / "provider.c")
    else:
        application.append(HERE / "tests/provider_mock.c")
    window = [HERE / n for n in ("gfx.c", "view.c", "app.c", "home.c", "pages.c", "prefs.c", "peer.c", "settings.c", "session.c", "remote.c", "offer.c", "serve.c", "web.c", "folder.c", "pipe.c", "console.c", "window.c")]
    resource = work / ("test.rc" if integration else "classic.rc")
    cert = (work / "test-ca.pem" if integration else CACHE / "cacert.pem")
    resource.write_text('1 24 "' + (HERE / "classic.manifest").as_posix() +
                        '"\n1 ICON "' + (HERE / "link-xp.ico").as_posix() +
                        '"\n10 RCDATA "' + cert.as_posix() + '"\n11 RCDATA "' + (CACHE / "hahascale-xp.ttf").as_posix() + '"\n', encoding="utf8")
    res = resource.with_suffix(".res.o")
    subprocess.run([tools / (triplet + "-w64-mingw32-windres.exe"), "-i", resource, "-o", res, "-O", "coff"],
                   cwd=work, check=True)
    exe = work / ("test-peer.exe" if integration else "hahascale-classic.exe")
    # The command has no use for the font.
    small = work / (resource.stem + "-cli.rc")
    small.write_text("\n".join(s for s in resource.read_text(encoding="utf8").split("\n") if not s.startswith("11 ")), encoding="utf8")
    small_res = small.with_suffix(".res.o")
    subprocess.run([tools / (triplet + "-w64-mingw32-windres.exe"), "-i", small, "-o", small_res, "-O", "coff"], cwd=work, check=True)
    def link(sources, options, out, res=res):
        subprocess.run([*common, *options, "-Wall", "-Wextra", "-Werror", *sources, res, archive,
                        "-lws2_32", "-luser32", "-limm32", "-lgdi32", "-ladvapi32", "-lshell32", "-lcomctl32", "-lcrypt32", "-lcomdlg32", "-liphlpapi", "-lgdiplus",
                        "-Wl,--gc-sections,--no-insert-timestamp,--nxcompat,--dynamicbase,--major-os-version,5,--minor-os-version," + minor +
                        ",--major-subsystem-version,5,--minor-subsystem-version," + minor, "-s", "-o", out],
                       cwd=work, check=True)
    command = [*application, HERE / "pipe.c", HERE / "offer.c", HERE / "cli.c"]
    if integration:
        link([*application, HERE / "test_peer.c"], ["-DCLASSIC_LOOPBACK_TEST"], exe)
        link([*application, *window, HERE / "tests/window_drive.c"],
             ["-DCLASSIC_LOOPBACK_TEST", "-municode", "-mwindows"], work / "test-window.exe")
        link(command, ["-DCLASSIC_LOOPBACK_TEST", "-municode"], work / "test-cli.exe", small_res)
    else:
        link([*application, *window], ["-municode", "-mwindows"], exe)
        link(command, ["-municode"], work / "hahascale-cli.exe", small_res)
    for made in [exe] if integration else [exe, work / "hahascale-cli.exe"]:
        check(tools, made, cpu, minor, work)
    if not integration:
        subprocess.run([exe, "--self-test"], check=True, timeout=30, creationflags=subprocess.CREATE_NO_WINDOW)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--fetch", action="store_true")
    parser.add_argument("--deps", action="store_true")
    parser.add_argument("--integration", action="store_true")
    parser.add_argument("--cpu", choices=["x86", "x64"])
    args = parser.parse_args()
    prepare(args.fetch)
    for cpu in [args.cpu] if args.cpu else ["x86", "x64"]:
        build(cpu, args.deps, args.integration)
