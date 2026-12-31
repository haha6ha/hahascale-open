# 构建 / Building

[中文](#中文) · [English](#english)

## 中文

现有脚本都在 Windows 10 / 11 x64 上运行，包括 Linux 和 Android 的构建。工具放在仓库根目录的 `.tools`，不会提交，脚本也不改动系统设置。

### 共用工具

- Rust stable（MSVC）、`rust-src` 组件、Visual Studio 的 C++ 生成工具。装在系统中，或放在 `.tools\cargo` 和 `.tools\rustup`。Linux 的脚本只用 `.tools` 中的。
- PowerShell 7.4 或更新，Python 3.12 或更新。

构建使用 `--offline`。首次构建前，对要用的每个 `Cargo.toml` 下载依赖：

```powershell
cargo fetch --locked --manifest-path Native\Runtime\Cargo.toml
```

标准库按体积重新编译，还需要它自己的依赖：

```powershell
cargo fetch --manifest-path "$(rustc --print sysroot)\lib\rustlib\src\rust\library\Cargo.toml"
```

### 核心测试

在 Windows、macOS 和 Linux 上都可以运行：

```
cargo test --locked --manifest-path Native/Cargo.toml --features modern,pair
cargo test --locked --manifest-path Native/Runtime/Cargo.toml
cargo test --locked --manifest-path Native/Links/Cargo.toml
cargo test --locked --manifest-path Native/Serve/Cargo.toml
cargo test --locked --manifest-path Native/Apple/Cargo.toml
```

### Windows

```powershell
pwsh Windows\build-rust.ps1 -CheckOnly
```

只编译和测试。去掉 `-CheckOnly` 会在 `dist` 生成安装包和免安装 ZIP。

### Windows 极致兼容版

```powershell
python LegacyWin\native\build.py --fetch --deps --cpu x86
python LegacyWin\native\xp-font.py
python LegacyWin\native\build.py --cpu x86
python LegacyWin\Pack-XP.py
```

- `--fetch` 下载 LLVM-MinGW、Mbed TLS、cJSON 和 CA 证书，并核对脚本中写明的 SHA-256。
- 字体脚本需要 `pip install fonttools`。
- 打包还需要两个 OpenVPN TAP 安装程序和源码包，放到 `.tools\tmp\legacy-tap-verification`。文件名、来源和校验值见 `LegacyWin/driver_files.py`。
- `LegacyWin/native/tests` 中的测试需要先运行一次 `build.py --deps`，编译 32 位和 64 位的依赖库。
- `--integration` 需要完整的服务器，不能使用。

### Android

准备 JDK 17、Android SDK platform 35、build-tools 35.0.0 和 NDK r30。NDK 放到 `.tools\android\android-ndk-r30`，或设置 `ANDROID_NDK_HOME`。

```powershell
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
.\Android\Setup.ps1 -JdkSource 'D:\JDK17' -SdkSource 'D:\AndroidSDK'
pwsh Android\build.ps1
```

生成的调试 APK 在 `Android\bin`，使用自动创建的调试签名。发布版用自己的 PKCS12 密钥库：设置 `HAHA_KEYSTORE`（文件路径）和 `HAHA_SIGN_RELEASE`（密码），再加 `-Release`。你的签名与官方不同，不能覆盖安装官方版本。

### Linux

除 `.tools\cargo` 和 `.tools\rustup` 外，还需要：

- Zig 的 Windows 版，放到 `.tools\zig-cross\ziglang`（可用 `pip install ziglang --target .tools\zig-cross`）
- LLVM-MinGW，由极致兼容版的 `build.py --fetch --deps` 下载
- 打包用的 nfpm，放到 `.tools\linuxpkg`；Python 包 `python-debian` 和 `rpmfile` 装到 `.tools\linuxpkg\libs`

```powershell
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl i686-unknown-linux-musl armv7-unknown-linux-musleabihf
rustup target add x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu i686-unknown-linux-gnu armv7-unknown-linux-gnueabihf
python Linux\app\build.py build
python Linux\app\font.py
python Linux\app\pack.py
```

`pack.py` 还要用 `Native/Runtime` 的 `hahascale-desk` 和 `hahascale-adapter`，需按四个 musl 目标以 release 编译。`Native\Runtime\build-hosts.ps1` 里有所需的编译器设置，把其中的 `--bin` 换成这两个名称即可。

在 Linux 本机，安装 GTK 3 开发包后应可直接 `cargo build`，但没有验证过。

## English

The scripts run on Windows 10 / 11 x64, also for Linux and Android. Tools go into `.tools` in the root of the repository. It is never committed, and the scripts do not change system settings.

### Shared tools

- Rust stable (MSVC), the `rust-src` component and the Visual Studio C++ build tools. Install Rust on the system or in `.tools\cargo` and `.tools\rustup`. The Linux script uses only those in `.tools`.
- PowerShell 7.4 or later and Python 3.12 or later.

Builds use `--offline`. Before the first one, download the dependencies of each `Cargo.toml` that you need:

```powershell
cargo fetch --locked --manifest-path Native\Runtime\Cargo.toml
```

The standard library is rebuilt for size and needs its own dependencies too:

```powershell
cargo fetch --manifest-path "$(rustc --print sysroot)\lib\rustlib\src\rust\library\Cargo.toml"
```

### Tests of the core

These run on Windows, macOS and Linux:

```
cargo test --locked --manifest-path Native/Cargo.toml --features modern,pair
cargo test --locked --manifest-path Native/Runtime/Cargo.toml
cargo test --locked --manifest-path Native/Links/Cargo.toml
cargo test --locked --manifest-path Native/Serve/Cargo.toml
cargo test --locked --manifest-path Native/Apple/Cargo.toml
```

### Windows

```powershell
pwsh Windows\build-rust.ps1 -CheckOnly
```

This only compiles and tests. Without `-CheckOnly` it creates the installer and the portable ZIP in `dist`.

### Windows Ultra Compatible

```powershell
python LegacyWin\native\build.py --fetch --deps --cpu x86
python LegacyWin\native\xp-font.py
python LegacyWin\native\build.py --cpu x86
python LegacyWin\Pack-XP.py
```

- `--fetch` downloads LLVM-MinGW, Mbed TLS, cJSON and the CA certificates and checks the SHA-256 values in the script.
- The font script needs `pip install fonttools`.
- Packaging also needs two OpenVPN TAP installers and their sources in `.tools\tmp\legacy-tap-verification`. `LegacyWin/driver_files.py` lists the names, sources and checksums.
- Run `build.py --deps` once before the tests in `LegacyWin/native/tests`. It compiles the libraries for both 32-bit and 64-bit.
- `--integration` needs the complete server and cannot be used.

### Android

You need JDK 17, Android SDK platform 35, build-tools 35.0.0 and NDK r30. Put the NDK in `.tools\android\android-ndk-r30` or set `ANDROID_NDK_HOME`.

```powershell
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
.\Android\Setup.ps1 -JdkSource 'D:\JDK17' -SdkSource 'D:\AndroidSDK'
pwsh Android\build.ps1
```

The debug APK is in `Android\bin`, signed with a debug key made for you. For a release, use your own PKCS12 keystore: set `HAHA_KEYSTORE` (its path) and `HAHA_SIGN_RELEASE` (its password) and add `-Release`. Your signature differs from the official one, so the result cannot update an official installation.

### Linux

Besides `.tools\cargo` and `.tools\rustup` you need:

- Zig for Windows in `.tools\zig-cross\ziglang` (for example `pip install ziglang --target .tools\zig-cross`)
- LLVM-MinGW, downloaded by `build.py --fetch --deps` of the Ultra Compatible edition
- For packaging, nfpm in `.tools\linuxpkg`, and the Python packages `python-debian` and `rpmfile` in `.tools\linuxpkg\libs`

```powershell
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl i686-unknown-linux-musl armv7-unknown-linux-musleabihf
rustup target add x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu i686-unknown-linux-gnu armv7-unknown-linux-gnueabihf
python Linux\app\build.py build
python Linux\app\font.py
python Linux\app\pack.py
```

`pack.py` also takes `hahascale-desk` and `hahascale-adapter` from `Native/Runtime`, compiled as release for the four musl targets. `Native\Runtime\build-hosts.ps1` has the compiler settings for this. Replace its `--bin` names with these two.

On Linux itself, a plain `cargo build` should work with the GTK 3 development package installed. This has not been verified.
