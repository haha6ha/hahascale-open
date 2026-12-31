"""The end-to-end tunnel of the XP client (C) against the Rust core. No network.
Run python -B LegacyWin/native/tests/secure_interop.py [seconds]. Requires build.py --deps.
200 seconds or more also cover the key change.
"""
from pathlib import Path
from subprocess import run
import os
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CACHE = ROOT / ".tools/windows/native-net"
TOOLS = CACHE / "llvm-mingw-20261215-msvcrt-x86_64/bin"
TLS = CACHE / "mbedtls-3.6.8"

work = CACHE / "secure-interop"
work.mkdir(exist_ok=True)
peer = work / "secure-peer.exe"
run([TOOLS / "i686-w64-mingw32-clang.exe", "-std=c11", "-Os", "-march=i686", "-mno-sse", "-mno-sse2",
     "-DUNICODE", "-D_UNICODE", "-D_WIN32_WINNT=0x0501", "-DWINVER=0x0501", "-D__USE_MINGW_ANSI_STDIO=0",
     "-Wall", "-Wextra", "-Werror", "-I" + str(CACHE), "-I" + str(HERE.parent), "-I" + str(TLS / "include"),
     '-DMBEDTLS_USER_CONFIG_FILE="xp-x86.h"', HERE / "secure_peer.c", HERE.parent / "secure.c", HERE.parent / "wg.c",
     CACHE / "build-x86/net.a", "-lws2_32", "-ladvapi32", "-lcrypt32", "-Wl,--gc-sections", "-o", peer], check=True)
env = dict(os.environ, CARGO_HOME=str(ROOT / ".tools/cargo"), RUSTUP_HOME=str(ROOT / ".tools/rustup"),
           RUSTUP_TOOLCHAIN="stable-x86_64-pc-windows-msvc", CARGO_TARGET_DIR=str(work / "target"))
run([ROOT / ".tools/cargo/bin/cargo.exe", "run", "--quiet", "--offline", "--manifest-path",
     HERE / "secure_interop/Cargo.toml", "--", peer, *sys.argv[1:]], check=True, env=env)
