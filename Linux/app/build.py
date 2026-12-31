"""Build the Linux programs on Windows: python build.py [check|build|test] [x86_64 aarch64 i686 armv7] [--fixture] [--debug]

hahascale is static (musl). hahascale-window uses the GTK 3 of the system: zig links it against glibc 2.17 and
stub libraries made from gtk-symbols.txt, the functions of GTK 3.22 (Ubuntu 18.04). A newer function fails to link.
"""
import os
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
TOOLS = HERE.parent.parent / ".tools"
ZIG = TOOLS / "zig-cross/ziglang/zig.exe"
HEADERS = TOOLS / "zig-cross/ziglang/lib/libc/include"
OUT = HERE / "target/link"
#        static target, its headers, window target, zig target
ARCHES = {
    "x86_64": ("x86_64-unknown-linux-musl", "x86_64-linux-musl", "x86_64-unknown-linux-gnu", "x86_64-linux-gnu.2.17"),
    "aarch64": ("aarch64-unknown-linux-musl", "aarch64-linux-musl", "aarch64-unknown-linux-gnu", "aarch64-linux-gnu.2.17"),
    "i686": ("i686-unknown-linux-musl", "x86-linux-musl", "i686-unknown-linux-gnu", "x86-linux-gnu.2.17"),
    "armv7": ("armv7-unknown-linux-musleabihf", "arm-linux-musl", "armv7-unknown-linux-gnueabihf", "arm-linux-gnueabihf.2.17"),
}
# What the -sys crates would ask pkg-config for.
PACKAGES = {"GTK_3_0": "gtk-3 gdk-3 atk-1.0 cairo-gobject cairo gio-2.0 gobject-2.0 glib-2.0 pango-1.0 gdk_pixbuf-2.0",
            "GDK_3_0": "gdk-3", "ATK": "atk-1.0", "CAIRO": "cairo", "CAIRO_GOBJECT": "cairo-gobject", "GIO_2_0": "gio-2.0",
            "GIO_UNIX_2_0": "gio-2.0", "GOBJECT_2_0": "gobject-2.0", "GLIB_2_0": "glib-2.0", "GMODULE_2_0": "glib-2.0",
            "PANGO": "pango-1.0", "PANGOCAIRO": "pangocairo-1.0", "GDK_PIXBUF_2_0": "gdk_pixbuf-2.0"}


def linker():
    """rustc calls this file again as the linker, through a one-line batch file."""
    args = []
    for value in sys.argv[3:]:
        args += pathlib.Path(value[1:]).read_text("utf-8").splitlines() if value.startswith("@") else [value]
    args = [a.strip('"').replace("\\\\", "\\") for a in args]
    # zig brings its own unwinder and start files, and names targets differently.
    args = ["-lunwind" if a in ("-lgcc_s", "-lgcc_eh") else a for a in args
            if a != "-lgcc" and not a.startswith(("--target=", "-m32", "-march=", "-mfix-cortex", "-Wl,--disable-new-dtags"))]
    answers = OUT / ("args-%d.rsp" % os.getpid())
    answers.write_text("\n".join('"%s"' % a.replace("\\", "/") for a in args), "utf-8")
    try:
        return subprocess.run([ZIG, "cc", "-target", sys.argv[2], "@" + str(answers)]).returncode
    finally:
        answers.unlink()


def stubs(arch, target):
    folder = OUT / arch
    folder.mkdir(parents=True, exist_ok=True)
    source = HERE / "gtk-symbols.txt"
    for part in source.read_text("utf-8").split("# ")[1:]:
        name, *symbols = part.split()
        library = folder / (name.split(".so")[0] + ".so")
        if library.exists() and library.stat().st_mtime > source.stat().st_mtime:
            continue
        code = folder / "stub.c"
        code.write_text("".join("void %s(void){}\n" % s for s in symbols if not s.startswith("_")), "utf-8")
        subprocess.run([ZIG, "cc", "-target", target, "-shared", "-nostdlib", "-fno-builtin", "-w", "-Wl,-soname," + name,
                        "-o", library, code], check=True)
    return folder


def main():
    words = [a for a in sys.argv[1:] if not a.startswith("--")]
    action = words.pop(0) if words and words[0] not in ARCHES else "build"
    env = dict(os.environ, RUSTUP_HOME=str(TOOLS / "rustup"), CARGO_HOME=str(TOOLS / "cargo"),
               RUSTUP_TOOLCHAIN="stable-x86_64-pc-windows-msvc", TARGET_CC="clang", TARGET_AR="llvm-ar")
    clang = next((TOOLS / "windows/native-net").glob("*/bin"))
    env["PATH"] = os.pathsep.join([str(TOOLS / "cargo/bin"), str(clang), env["PATH"]])
    options = ["--offline"] + ([] if "--debug" in sys.argv or action != "build" else ["--release"])
    features = ["fixture"] if "--fixture" in sys.argv else []
    for arch in words or ARCHES:
        static, headers, window, zig = ARCHES[arch]
        generic = {"x86_64": "x86-linux-any", "i686": "x86-linux-any", "aarch64": "aarch64-linux-any", "armv7": "arm-linux-any"}[arch]
        for target, libc in ((static, "musl"), (window, "glibc")):
            key = target.replace("-", "_")
            folder = headers if libc == "musl" else zig.rsplit(".", 2)[0]
            env["CFLAGS_" + key] = " ".join("-isystem %s" % (HEADERS / f).as_posix() for f in
                                            (folder, "generic-" + libc, generic, "any-linux-any"))
        wrapper = OUT / (arch + ".cmd")
        libraries = stubs(arch, zig)
        wrapper.write_text('@"%s" "%s" --link %s %%*\n' % (sys.executable, __file__, zig), "utf-8")
        env["CARGO_TARGET_%s_LINKER" % static.upper().replace("-", "_")] = "rust-lld"
        env["CARGO_TARGET_%s_LINKER" % window.upper().replace("-", "_")] = str(wrapper)
        for name, names in PACKAGES.items():
            env.update({"SYSTEM_DEPS_%s_NO_PKG_CONFIG" % name: "1", "SYSTEM_DEPS_%s_LIB" % name: names,
                        "SYSTEM_DEPS_%s_SEARCH_NATIVE" % name: str(libraries)})
        for target, extra, program in ((static, [], "hahascale"), (window, ["window"], "hahascale-window")):
            command = [TOOLS / "cargo/bin/cargo.exe", action, "--target", target, *options, "--features", ",".join(features + extra), "--bin", program]
            if action == "test":
                command += ["--lib", "--no-run"]
            done = subprocess.run(command, cwd=HERE, env=env)
            if done.returncode:
                return done.returncode
    return 0


if __name__ == "__main__":
    sys.exit(linker() if sys.argv[1:2] == ["--link"] else main())
