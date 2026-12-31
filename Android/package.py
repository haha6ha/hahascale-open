"""Java sources, notices and checks for the Android app. build.ps1 calls this file, then builds and signs the APK."""
import argparse
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
TOOLS = ROOT / ".tools/android"
SDK = TOOLS / "sdk"
BT = SDK / "build-tools/35.0.0"
MAIN = ROOT / "Android/app/src/main"
SRC = MAIN / "java/link/haha/p2p"
NATIVE = ROOT / "Native/Android"
ABIS = {"arm64-v8a": (2, 183), "armeabi-v7a": (1, 40), "x86": (1, 3), "x86_64": (2, 62)}
VERSION = "2.2.0"
CODE = 2200
OFFICIAL = "link.haha.p2p.app"


def run(*args, env=None, capture=False):
    return subprocess.run([str(x) for x in args], cwd=ROOT, check=True, env=env,
                          stdout=subprocess.PIPE if capture else None).stdout


def sources(path, release=False):
    """Copy the sources to the build directory and add the build flag."""
    for src in SRC.glob("*.java"):
        if src.name == "ReleaseCheck.java" and f'CURRENT="{VERSION}"' not in src.read_text("utf-8"):
            raise RuntimeError("Release versions must agree")
        shutil.copyfile(src, path / src.name)
    (path / "BuildFlags.java").write_text(
        "package link.haha.p2p; final class BuildFlags { static final boolean RELEASE="
        + str(release).lower() + "; }", "utf-8")


def notices():
    """The notices of every crate in the native library. Equal texts are written once."""
    def cargo(cmd, *args):
        return run(shutil.which("cargo", path=env["PATH"]), cmd, "--manifest-path", NATIVE / "Cargo.toml", "--locked", "--offline", *args,
                   env=env, capture=True).decode("utf-8")

    env = dict(os.environ)
    if (ROOT / ".tools/cargo/bin/cargo.exe").exists():
        env.update(CARGO_HOME=str(ROOT / ".tools/cargo"), RUSTUP_HOME=str(ROOT / ".tools/rustup"),
                   PATH=str(ROOT / ".tools/cargo/bin") + os.pathsep + env["PATH"])
    target = "aarch64-linux-android"
    used = {line.removesuffix(" (*)") for line in cargo(
        "tree", "--target", target, "--prefix", "none", "--edges", "normal,build", "--format", "{p}").splitlines()}
    crates, texts = [], {}
    for p in json.loads(cargo("metadata", "--format-version", "1", "--filter-platform", target))["packages"]:
        if not p["source"] or f"{p['name']} v{p['version']}" not in used:
            continue
        name = f"{p['name']} {p['version']}"
        crates.append(f"{name}  {p['license']}  {p['repository']}")
        files = [f for f in Path(p["manifest_path"]).parent.iterdir()
                 if f.is_file() and re.match("LICENSE|COPYING|UNLICENSE|NOTICE", f.name, re.I)]
        if not files:  # A crate that comes without one.
            files = [ROOT / f"Native/licenses/{p['name']}-{p['version']}.txt"]
        for f in files:
            texts.setdefault(f.read_text("utf-8").strip(), set()).add(name)
    line = "\n" + "=" * 72 + "\n"
    return "\n".join(sorted(crates)) + "\n" + "".join(
        line + ", ".join(sorted(names)) + line + "\n" + text + "\n" for text, names in sorted(texts.items()))


def verify_payload(signed, app):
    desc = run(BT / "aapt.exe", "dump", "badging", signed, capture=True)
    for field in ("package: name='" + app + "'", f"versionCode='{CODE}' versionName='{VERSION}'",
                  "sdkVersion:'21'", "targetSdkVersion:'35'", "launchable-activity: name='link.haha.p2p.MainActivity'"):
        if field.encode() not in desc:
            raise RuntimeError(field)
    with ZipFile(signed) as z:
        if b"smoltcp" not in z.read("assets/THIRD-PARTY.txt"):
            raise RuntimeError("Missing third-party notices")
        if z.testzip() or not all(s in z.read("classes.dex") for s in
                                 [b"NativeMesh;", b"hahascale_net", b"MeshVpn;",
                                  VERSION.encode(), b"/downloads.html#android",
                                  b"clientVersion", b"versionName", b"getPackageInfo"]):
            raise RuntimeError("Missing native entry point or release version")
        for abi, (size, arch) in ABIS.items():
            blob = z.read(f"lib/{abi}/libhahascale_net.so")
            if blob[:6] != b"\x7fELF" + bytes([size,1]) or int.from_bytes(blob[18:20],"little") != arch:
                raise RuntimeError("Wrong ABI " + abi)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--parts", type=Path)
    mode.add_argument("--check", type=Path)
    parser.add_argument("--release", action="store_true")
    args = parser.parse_args()
    if args.parts:
        sources(args.parts, release=args.release)
        (args.parts / "THIRD-PARTY.txt").write_text(notices(), "utf-8")
    else:
        verify_payload(args.check, OFFICIAL if args.release else "link.haha.p2p")
