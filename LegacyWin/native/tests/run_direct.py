"""Run the HDP1 fixture on Windows, using loopback UDP only.

From the repository root, prepare the native dependencies once with
    python LegacyWin/native/build.py --fetch --deps
then run
    python LegacyWin/native/tests/run_direct.py

The fixture compiles separately from both the client and test_peer.c.
--build-only leaves the two local test executables in the build cache.
"""
import argparse
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from build import CACHE, TLS, TOOL, prepare


def run(cpu, build_only):
    work = CACHE / ("build-" + cpu)
    archive = work / "net.a"
    if not archive.is_file():
        raise SystemExit("Run python LegacyWin/native/build.py --deps first")
    triplet = "i686" if cpu == "x86" else "x86_64"
    compiler = CACHE / TOOL / "bin" / (triplet + "-w64-mingw32-clang.exe")
    exe = work / "direct-loopback.exe"
    opts = ["-std=c11", "-Os", "-ffunction-sections", "-fdata-sections", "-Wall", "-Wextra", "-Werror",
            "-D_WIN32_WINNT=0x0501", "-DWINVER=0x0501", "-DUNICODE", "-D_UNICODE",
            "-DMBEDTLS_NO_PLATFORM_ENTROPY", "-DMBEDTLS_ENTROPY_HARDWARE_ALT",
            "-I" + str(CACHE / TLS / "include")]
    if cpu == "x86":
        opts.extend(["-march=i686", "-mno-sse", "-mno-sse2", "-I" + str(HERE.parent),
                     '-DMBEDTLS_USER_CONFIG_FILE="xp-x86.h"'])
    subprocess.run([compiler, *opts, HERE / "direct_loopback.c", archive, "-lws2_32", "-ladvapi32",
                    "-Wl,--gc-sections", "-o", exe], cwd=work, check=True)
    if build_only:
        print(exe)
    else:
        subprocess.run([exe], cwd=work, timeout=15, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cpu", choices=["x86", "x64"])
    parser.add_argument("--build-only", action="store_true")
    args = parser.parse_args()
    prepare(False)
    for arch in [args.cpu] if args.cpu else ["x86", "x64"]:
        run(arch, args.build_only)
