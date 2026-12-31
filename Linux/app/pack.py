"""Build the Linux packages: DEB, RPM and tar.gz with the programs of build.py and Native/Runtime.

python pack.py builds dist/hahascale-VERSION-linux. python pack.py check reads the packages back.
"""
import collections
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TOOLS = ROOT / ".tools"
sys.path.insert(0, str(TOOLS / "linuxpkg/libs"))
V = re.search(r'^version = "([0-9.]+)"', (HERE / "Cargo.toml").read_text("utf-8"), re.M).group(1)
OUT = ROOT / f"dist/hahascale-{V}-linux"
BUILT = int(time.time())
# Processor: ELF machine and class, static target, window target, names in DEB and RPM.
ARCHES = {
    "x86_64": (62, 2, "x86_64-unknown-linux-musl", "x86_64-unknown-linux-gnu", "amd64", True),
    "aarch64": (183, 2, "aarch64-unknown-linux-musl", "aarch64-unknown-linux-gnu", "arm64", True),
    "armv7": (40, 1, "armv7-unknown-linux-musleabihf", "armv7-unknown-linux-gnueabihf", "armhf", False),
    "i686": (3, 1, "i686-unknown-linux-musl", "i686-unknown-linux-gnu", "i386", False),
}
FONT = "e6efe4568f170bfeb2d09313a0cbfeaad780434ff7aa693a18d0928de21d13d5"
FONT_LICENSE = "6a73f9541c2de74158c0e7cf6b0a58ef774f5a780bf191f2d7ec9cc53efe2bf2"
NOTICE = """hahascale contains these components, each under its own license:

Noto Sans SC, reduced to common characters, with changed metrics and renamed. SIL Open Font License 1.1. See Font.txt.
Rust components. See Rust.txt.

The window uses the GTK 3 libraries of the system, which are not part of this package.
"""
# "hahascale up" enables the service. Installing a package does not start it.
SCRIPTS = dict(postinstall="""#!/bin/sh
[ -d /run/systemd/system ] || exit 0
systemctl daemon-reload || :
systemctl try-restart hahascaled.service || :
""", preremove="""#!/bin/sh
case "$1" in 0|remove) [ ! -d /run/systemd/system ] || systemctl disable --now hahascaled.service || : ;; esac
""", postremove="""#!/bin/sh
[ ! -d /run/systemd/system ] || systemctl daemon-reload || :
[ "$1" != purge ] || rm -rf /var/lib/hahascale /var/cache/hahascale
""")


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def checked(path, sha):
    blob = path.read_bytes()
    if digest(blob) != sha:
        raise ValueError(f"Checksum mismatch: {path}")
    return blob


def text(name, folder=""):
    return (HERE / "package" / name).read_text("utf-8").replace("@FOLDER@", folder).encode()


def missing(package, name):
    """The text for a crate that comes without a license file."""
    folder = Path(package["manifest_path"]).parent
    if package["license"] in ("Apache-2.0", "MIT OR Apache-2.0"):
        return (folder.parent / "aead-0.6.1/LICENSE-APACHE").read_text("utf-8")
    if package["name"] == "qrcodegen":  # In the head of its source.
        return re.match(r"/\*(.*?)\*/", (folder / "src/lib.rs").read_text("utf-8"), re.S).group(1)
    if package["name"] == "boringtun":
        return (ROOT / f"Native/licenses/{name}.txt").read_text("utf-8")
    raise ValueError("No license text: " + name)


def licenses():
    """The license texts of every crate, each text once."""
    texts = collections.defaultdict(set)
    about = {}
    env = dict(os.environ, RUSTUP_HOME=str(TOOLS / "rustup"), CARGO_HOME=str(TOOLS / "cargo"), RUSTUP_TOOLCHAIN="stable-x86_64-pc-windows-msvc")
    for folder, features in ((HERE, ["--features", "window"]), (ROOT / "Native/Runtime", [])):  # The app and its engine.
        found = json.loads(subprocess.run([TOOLS / "cargo/bin/cargo.exe", "metadata", "--offline", "--format-version", "1", *features,
                                           "--filter-platform", "x86_64-unknown-linux-gnu"], cwd=folder, env=env, check=True, stdout=subprocess.PIPE).stdout)
        packages = {p["id"]: p for p in found["packages"]}
        nodes = {n["id"]: n for n in found["resolve"]["nodes"]}
        queue, seen = [found["resolve"]["root"]], set()
        while queue:  # Not the build tools, which are in none of the programs.
            node = queue.pop()
            if node in seen:
                continue
            seen.add(node)
            queue += [d["pkg"] for d in nodes[node]["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]
        for node in seen - {found["resolve"]["root"]}:
            p = packages[node]
            if not p["source"]:  # Our own.
                continue
            name = f"{p['name']}-{p['version']}"
            about[name] = f"{p.get('repository') or ''} · {p.get('license') or 'see text'}"
            files = [f for f in Path(p["manifest_path"]).parent.iterdir() if f.is_file() and re.match("licen[cs]e|copying|copyright|notice", f.name, re.I)]
            if not files and name not in {n for names in texts.values() for n in names}:
                texts[missing(p, name).replace("\r\n", "\n").strip()].add(name)
            for file in files:
                texts[file.read_text("utf-8", "replace").replace("\r\n", "\n").strip()].add(name)
    parts = ["Rust components\n\n" + "\n".join(f"{n}  {about.get(n, '')}" for n in sorted(about))]
    for body, names in sorted(texts.items(), key=lambda t: sorted(t[1])):
        parts.append("For " + ", ".join(sorted(names)) + ":\n\n" + body)
    return ("\n\n" + "=" * 100 + "\n\n").join(parts).encode() + b"\n"


def program(arch, crates):
    machine, bits, static, window = ARCHES[arch][:4]
    engine = ROOT / f"Native/Runtime/target/{static}/release"
    files = {"hahascale": HERE / f"target/{static}/release/hahascale", "hahascale-window": HERE / f"target/{window}/release/hahascale-window",
             "engine/hahascale-desk": engine / "hahascale-desk", "engine/hahascale-adapter": engine / "hahascale-adapter"}
    source = max(f.stat().st_mtime for folder in ("src", "Runtime/src") for f in (ROOT / "Native" / folder).rglob("*.rs"))
    if any((engine / name).stat().st_mtime < source for name in ("hahascale-desk", "hahascale-adapter")):
        raise ValueError("Build the engine again: " + static)
    files = {name: (path.read_bytes(), 0o755) for name, path in files.items()}
    for name, (blob, _) in files.items():
        if blob[:5] != b"\x7fELF" + bytes([bits]) or struct.unpack_from("<H", blob, 18)[0] != machine:
            raise ValueError("Wrong architecture: " + name)
        if b"HAHA_FOLDER" in blob:
            raise ValueError("This program is for tests: " + name)
    files.update({name: (blob, 0o644) for name, blob in {
        "hahascale-ui.otf": checked(HERE / "target/hahascale-ui.otf", FONT), "Licenses/Rust.txt": crates, "Licenses/NOTICE.txt": NOTICE.encode(),
        "Licenses/Font.txt": checked(ROOT / "Fonts/OFL.txt", FONT_LICENSE)}.items()})
    return files


def system(files, icon):
    """Every file of the DEB and RPM."""
    home = "/usr/lib/hahascale"
    return {**{f"{home}/{n}": f for n, f in files.items()},
            "/usr/share/applications/hahascale.desktop": (text("hahascale.desktop"), 0o644),
            "/usr/lib/systemd/system/hahascaled.service": (text("hahascaled.service", home), 0o644),
            "/usr/share/icons/hicolor/scalable/apps/hahascale.svg": (icon, 0o644),
            "/usr/share/polkit-1/actions/cc.cd.haha2.hahascale.policy": (text("hahascale.policy", home), 0o644)}


def portable(files, icon):
    """Every file of the tar.gz."""
    home = "/opt/hahascale"
    return {**files, "hahascale.svg": (icon, 0o644), "install.sh": (text("install.sh"), 0o755), "hahascale.desktop": (text("hahascale.desktop"), 0o644),
            "hahascale.policy": (text("hahascale.policy", home), 0o644), "hahascaled.service": (text("hahascaled.service", home), 0o644),
            "hahascaled.openrc": (text("hahascaled.openrc"), 0o644), "README.md": (text("INSTALL.md"), 0o644)}


def names(arch):
    deb, rpm = ARCHES[arch][4:]
    return f"hahascale_{V}_{deb}.deb", f"hahascale-{V}-1.{arch}.rpm" if rpm else None, f"hahascale-{V}-linux-{arch}.tar.gz"


def build(work, dest, arch, files, icon):
    deb, rpm, tar = names(arch)
    stage = work / arch
    stage.mkdir()
    contents = [dict(src="/usr/lib/hahascale/hahascale", dst="/usr/bin/hahascale", type="symlink")]
    contents += [dict(dst="/usr/lib/hahascale" + f, type="dir", file_info=dict(mode=0o755)) for f in ("", "/engine", "/Licenses")]
    for i, (path, (blob, mode)) in enumerate(sorted(system(files, icon).items())):
        (stage / str(i)).write_bytes(blob)
        os.utime(stage / str(i), (BUILT, BUILT))
        contents.append(dict(src=str(i), dst=path, file_info=dict(mode=mode, owner="root", group="root")))
    for name, body in SCRIPTS.items():
        (stage / name).write_bytes(body.encode())
    # The commands need nothing. The window needs GTK, and pkexec to start the service.
    config = dict(name="hahascale", arch=ARCHES[arch][4], platform="linux", version=V, release="1", maintainer="hahascale",
                  homepage="https://haha2.cc.cd", section="net", license="Apache-2.0", description="hahascale private network",
                  contents=contents, scripts={n: n for n in SCRIPTS}, overrides={
                      "deb": dict(recommends=["libgtk-3-0t64 | libgtk-3-0", "pkexec | policykit-1", "xdg-utils"]),
                      # Fedora, RHEL and openSUSE name the package differently, but not the file.
                      "rpm": dict(recommends=["libgtk-3.so.0()(64bit)", "polkit", "xdg-utils"])},
                  deb=dict(compression="xz"), rpm=dict(compression="xz"))
    (stage / "nfpm.yaml").write_text(json.dumps(config), encoding="utf-8")
    nfpm = next((TOOLS / "linuxpkg").rglob("nfpm.exe"))
    for kind, name in (("deb", deb), ("rpm", rpm)):
        if name:
            subprocess.run([nfpm, "package", "-p", kind, "-t", dest / name], cwd=stage, check=True, stdout=subprocess.DEVNULL)
    with tarfile.open(dest / tar, "w:gz", format=tarfile.GNU_FORMAT) as out:
        for name, (blob, mode) in sorted(portable(files, icon).items()):
            info = tarfile.TarInfo(f"hahascale-{V}/{name}")
            info.size, info.mode, info.mtime = len(blob), mode, BUILT
            out.addfile(info, io.BytesIO(blob))


def unpacked(path):
    result = {}
    if path.suffix == ".rpm":
        import rpmfile
        with rpmfile.open(str(path)) as rpm:
            for m in rpm.getmembers():
                if not m.isdir and m.name.removeprefix("./") != "usr/bin/hahascale":
                    result["/" + m.name.removeprefix("./")] = rpm.extractfile(m).read(), m.mode & 0o777
        return result
    if path.suffix == ".deb":
        from debian.debfile import DebFile
        tar, prefix = DebFile(str(path)).data.tgz(), "."
    else:
        tar, prefix = tarfile.open(path), f"hahascale-{V}/"
    with tar:
        for m in tar:
            assert m.uid == 0 and (m.issym() or not m.mode & 0o022), m.name
            if m.isfile():
                result[m.name.removeprefix(prefix)] = tar.extractfile(m).read(), m.mode & 0o777
    return result


def check(crates, icon):
    listed = dict(reversed(line.split("  ")) for line in (OUT / "SHA256SUMS.txt").read_text().splitlines())
    assert set(listed) == {p.name for p in OUT.iterdir()} - {"SHA256SUMS.txt"}
    assert all(digest((OUT / name).read_bytes()) == sha for name, sha in listed.items())
    script = (OUT / "install.sh").read_text("utf-8")
    for arch in ARCHES:
        files = program(arch, crates)
        deb, rpm, tar = names(arch)
        for name, expected in ((deb, system(files, icon)), (rpm, system(files, icon)), (tar, portable(files, icon))):
            if name:
                assert unpacked(OUT / name) == expected, name
                assert f"{listed[name]}  {name}" in script, name
                print("OK", (OUT / name).stat().st_size, name)


def main():
    icon = (HERE / "package/hahascale.svg").read_bytes()
    crates = licenses()
    if sys.argv[1:] == ["check"]:
        return check(crates, icon)
    (ROOT / "dist").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "dist") as tmp:
        work, dest = Path(tmp), Path(tmp) / "out"
        dest.mkdir()
        for arch in ARCHES:
            build(work, dest, arch, program(arch, crates), icon)
        sums = "".join(f"{digest(p.read_bytes())}  {p.name}\n" for p in sorted(dest.iterdir()))
        script = text("get.sh").decode().replace("@VERSION@", V).replace("@SUMS@", sums.strip()).encode()
        # The second stays online for "hahascale update --version".
        for name in ("install.sh", f"install-{V}.sh"):
            (dest / name).write_bytes(script)
        (dest / "INSTALL.md").write_bytes(text("INSTALL.md"))
        (dest / "SHA256SUMS.txt").write_bytes("".join(f"{digest(p.read_bytes())}  {p.name}\n" for p in sorted(dest.iterdir())).encode())
        shutil.rmtree(OUT, ignore_errors=True)
        shutil.copytree(dest, OUT)
    check(crates, icon)


if __name__ == "__main__":
    main()
