"""Compile and run offline provider UDP fixtures only. No network or device required."""
from pathlib import Path
import re
import subprocess

HERE = Path(__file__).resolve().parent
CACHE = HERE.parents[2] / ".tools/windows/native-net"
TOOLS = CACHE / "llvm-mingw-20261215-msvcrt-x86_64/bin"
OUT = CACHE / "provider-udp-check"


def check(cpu):
    flags = ["-std=c11", "-Os", "-DUNICODE", "-D_UNICODE", "-D_WIN32_WINNT=0x0501",
             "-DWINVER=0x0501", "-I" + str(CACHE), "-Wall", "-Wextra", "-Werror"]
    if cpu == "i686":
        flags.extend(["-march=i686", "-mno-sse", "-mno-sse2"])
    compiler = TOOLS / (cpu + "-w64-mingw32-clang.exe")
    exe = OUT / ("provider-udp-offline-" + cpu + ".exe")
    subprocess.run([compiler, *flags, "-fsyntax-only", HERE.parent / "provider.c"], check=True)
    subprocess.run([compiler, *flags, HERE / "provider_udp_fake.c", HERE.parent / "packets.c", "-o", exe], check=True)
    imports = subprocess.check_output([TOOLS / "llvm-readobj.exe", "--coff-imports", exe], text=True)
    forbidden = (r"ws2_32|iphlpapi|advapi32|CreateFile[AW]|DeviceIoControl|GetAdaptersAddresses|"
                 r"GetBestRoute|(?:Add|Delete)IPAddress|IpForward|ShellExecute|CreateProcess|"
                 r"\b(?:connect|socket|bind|sendto|WSASocket[AW])\b")
    if re.search(forbidden, imports, re.I):
        raise RuntimeError("Unexpected hardware, network or registry import in test binary")
    print(cpu, "mock verification", flush=True)
    subprocess.run([exe], check=True, timeout=10, cwd=OUT)


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    for target in ["i686", "x86_64"]:
        check(target)
