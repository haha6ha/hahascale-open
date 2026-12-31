"""Compile and exercise the provider and consumer in memory. Requires cached build.py --deps."""
from pathlib import Path
from subprocess import check_output, run
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
CACHE = HERE.parents[2] / ".tools/windows/native-net"
BIN = CACHE / "llvm-mingw-20261215-msvcrt-x86_64/bin"


def check():
    with TemporaryDirectory(prefix="exit-host-", dir=HERE) as folder:
        work = Path(folder)
        for cpu, target in (("x86", "i686"), ("x64", "x86_64")):
            cc = BIN / (target + "-w64-mingw32-clang.exe")
            options = ["-std=c11", "-Os", "-Wall", "-Wextra", "-Werror",
                       "-fdata-sections", "-ffunction-sections", "-D_WIN32_WINNT=0x0501",
                       "-DWINVER=0x0501", "-DUNICODE", "-D_UNICODE", "-D__USE_MINGW_ANSI_STDIO=0",
                       "-I" + str(CACHE), "-I" + str(HERE.parent)]
            if cpu == "x86":
                options += ["-march=i686", "-mno-sse", "-mno-sse2"]
            exe = work / ("exit-host-" + cpu + ".exe")
            run([cc, *options, "-c", HERE.parent / "exit_host.c", "-o", work / "host.o"],
                cwd=work, check=True)
            run([cc, *options, HERE / "exit_host_test.c", CACHE / ("build-" + cpu) / "net.a",
                 "-Wl,--gc-sections", "-o", exe], cwd=work, check=True)
            imports = check_output([BIN / "llvm-readobj.exe", "--coff-imports", exe], text=True)
            if any(dll in imports.lower() for dll in ("ws2_32.dll", "wininet.dll", "winhttp.dll")):
                raise ValueError("Provider fixture must not depend on network APIs")
            run([exe], cwd=work, timeout=15, check=True)
            print(cpu, "PASS ExitWire provider and consumer, both grant directions, leases and revocation")


if __name__ == "__main__":
    check()
