# hahascale 客户端 / hahascale clients

[中文](#中文) · [English](#english)

## 中文

hahascale 把你的设备连成一个私人网络。设备之间的内容端到端加密，能直连时直连，否则经服务器中继。这里是各平台客户端的源代码，以及供检查的服务器核心代码。

| 目录 | 内容 | 版本 |
| --- | --- | --- |
| [Windows](Windows/README.md) | Windows 10 / 11 x64 客户端和安装程序，Rust | 2.4.0 |
| [LegacyWin](LegacyWin/XP.md) | Windows 极致兼容版，XP SP3 至 Windows 10，C | 2.4.0-r1 |
| `Android` | Android 5.0 及以上，Java 界面和 Rust 引擎 | 2.4.0 |
| [Linux/app](Linux/app/package/INSTALL.md) | Linux 命令、后台服务和桌面窗口，Rust。支持 x86_64、aarch64、armv7、i686 | 2.4.0 |
| `Native` | 各平台共用的 Rust 网络核心 | |
| [Server](Server/README.md) | 服务器的中继、互传、密码和注销代码，供检查，不能单独运行 | 2.3.0 |
| `Fonts` | Linux 和极致兼容版使用的中文字体 | |

### 代码结构

各平台是一层外壳，负责界面、系统网卡和权限。加密、直连和访问规则都在共用的 `Native` 里，只写一次。

```
界面和命令            Windows/client    Linux/app    Android (Java)    LegacyWin (C)
                            │               │              │                │
设备提供的功能        Native/Serve ─────────┴──────────────┘           自己的实现
                            │
连接和设备身份        Native/Runtime（Android 经 Native/Android 调用）
                            │
加密、直连、规则      Native/src
```

一个数据包的路径：系统网卡 → 外壳 → `Native/Runtime` → `Native/src/secure.rs` 加密 → UDP 直连，或 WebSocket 经服务器中继 → 对方按相反顺序解开。

| 目录 | 作用 | 从哪里看起 |
| --- | --- | --- |
| `Native/src` | 加密（WireGuard）、P2P 直连、访问规则、设备配对 | `secure.rs`、`direct.rs`、`policy.rs` |
| `Native/Runtime` | 与服务器的连接、设备身份、出口、设备名、子网。附带 `hahascale-server`，用于在无桌面的 Linux 或 Windows 上提供出口 | `lib.rs`、`identity.rs` |
| `Native/Serve` | 设备提供给其他设备的功能：`serve`、`drive`、证书、设备锁、应用连接器，以及查找新版本 | `lock.rs`、`serve.rs`、`release.rs` |
| `Native/Links` | 公开链接和密码证明 | `password.rs` |
| `Native/Android` | 给 Android 的 JNI 库 | `engine.rs` |
| `Native/Apple` | 给 macOS、iOS 的 C 接口。尚未随正式版发布，也未在真机验收 | |
| `Windows/client` | 窗口（`app.rs`、`prefs.rs`、`ui.rs`）、隧道线程（`engine.rs`）、虚拟网卡（`tun.rs`）、命令行（`cli.rs`） | `main.rs` |
| `Windows/setup` | 安装、更新、修复和卸载 | `deploy.rs` |
| `Linux/app` | 后台服务（`service.rs`）、命令行（`commands.rs`）、GTK 窗口（`window/`）、打包（`pack.py`） | `main.rs` |
| `Android/app` | 界面（`Shell.java`、`MainActivity.java`）、VpnService（`MeshVpn.java`） | `MainActivity.java` |

### 文档

- [服务器能看到什么](docs/PRIVACY.md)
- [设备锁](docs/LOCK.md)
- [构建说明](docs/BUILD.md)
- [macOS 和 iOS 开发参考](docs/APPLE.md)，也说明了服务器接口和协议

### 说明

- 客户端固定连接 `haha2.cc.cd` 和 `v2.haha2.cc.cd`，需要该网站的账号。服务器只公开了核心部分，换成自己的服务器需要自行实现接口。
- 需要完整服务器才能运行的联调测试没有放进来，其他单元测试都在。
- 2.0 及以上不能与 1.9 及更早的设备互访。旧的 1.9 Linux 客户端（Python、Java）不在这里。
- 请勿提交签名文件、密码、登录 Cookie 或隧道票据。

### 许可

本项目使用 [Apache License 2.0](LICENSE)。许可不包括使用 hahascale 的名称和标志。第三方组件使用各自的许可：

| 组件 | 许可 |
| --- | --- |
| boringtun | BSD-3-Clause，见 [Native/licenses](Native/licenses/boringtun-0.7.1.txt) |
| Wintun 0.14.1（官方预编译 DLL） | 见 [Windows/Wintun/LICENSE.txt](Windows/Wintun/LICENSE.txt) |
| Noto Sans SC | SIL OFL 1.1，见 [Fonts/OFL.txt](Fonts/OFL.txt) |
| Mbed TLS、cJSON、TAP-Windows | 构建极致兼容版时下载，不在此仓库。分别为 Apache-2.0 或 GPL-2.0、MIT、GPL-2.0 |
| 其他 Rust 组件 | 见各 `Cargo.lock`。打包时自动收集许可全文 |

## English

hahascale joins your devices into one private network. Traffic between devices is end-to-end encrypted. It goes directly when possible and through the server's relay otherwise. This is the source code of the clients, with the core of the server for inspection.

| Folder | Contents | Version |
| --- | --- | --- |
| [Windows](Windows/README.md) | Client and installer for Windows 10 / 11 x64, in Rust | 2.4.0 |
| [LegacyWin](LegacyWin/XP.md) | Windows Ultra Compatible, for XP SP3 to Windows 10, in C | 2.4.0-r1 |
| `Android` | Android 5.0 and later, a Java interface with a Rust engine | 2.4.0 |
| [Linux/app](Linux/app/package/INSTALL.md) | Linux commands, background service and desktop window, in Rust. x86_64, aarch64, armv7 and i686 | 2.4.0 |
| `Native` | The Rust network core shared by all platforms | |
| [Server](Server/README.md) | The relay, transfer, password and account closing code of the server, for inspection. It does not run on its own | 2.3.0 |
| `Fonts` | Chinese fonts for Linux and the Ultra Compatible edition | |

### Code structure

Each platform is a shell for the interface, the system's network adapter and permissions. Encryption, direct paths and access rules are written once, in the shared `Native` folder.

```
Interface, commands   Windows/client    Linux/app    Android (Java)    LegacyWin (C)
                            │               │              │                │
What a device offers  Native/Serve ─────────┴──────────────┘           its own code
                            │
Connection, identity  Native/Runtime (Android calls it through Native/Android)
                            │
Encryption, paths,    Native/src
rules
```

The way of a packet: network adapter → shell → `Native/Runtime` → encrypted in `Native/src/secure.rs` → direct UDP, or a WebSocket through the server's relay → the other device undoes this in reverse.

| Folder | Purpose | Start with |
| --- | --- | --- |
| `Native/src` | Encryption (WireGuard), direct P2P paths, access rules, device pairing | `secure.rs`, `direct.rs`, `policy.rs` |
| `Native/Runtime` | The connection to the server, device identity, exit nodes, device names and subnets. Includes `hahascale-server`, which offers an exit node on Linux or Windows without a desktop | `lib.rs`, `identity.rs` |
| `Native/Serve` | What a device offers to others: `serve`, `drive`, certificates, the device lock and app connectors. Also finds new versions | `lock.rs`, `serve.rs`, `release.rs` |
| `Native/Links` | Public links and the password proof | `password.rs` |
| `Native/Android` | The JNI library for Android | `engine.rs` |
| `Native/Apple` | A C interface for macOS and iOS. Not part of a release yet and not verified on real devices | |
| `Windows/client` | Window (`app.rs`, `prefs.rs`, `ui.rs`), tunnel thread (`engine.rs`), virtual adapter (`tun.rs`), command line (`cli.rs`) | `main.rs` |
| `Windows/setup` | Installing, updating, repairing and uninstalling | `deploy.rs` |
| `Linux/app` | Background service (`service.rs`), command line (`commands.rs`), GTK window (`window/`), packaging (`pack.py`) | `main.rs` |
| `Android/app` | Interface (`Shell.java`, `MainActivity.java`), VpnService (`MeshVpn.java`) | `MainActivity.java` |

### Documents

- [What the server can see](docs/PRIVACY.md)
- [Device lock](docs/LOCK.md)
- [Building](docs/BUILD.md)
- [Reference for macOS and iOS](docs/APPLE.md), which also describes the server API and the protocol

### Notes

- The clients connect only to `haha2.cc.cd` and `v2.haha2.cc.cd` and need an account there. Only the core of the server is published. To use your own server you have to implement its API.
- Integration tests that need the complete server are left out. All other unit tests are here.
- Version 2.0 and later cannot reach devices on 1.9 or earlier. The old 1.9 Linux clients (Python and Java) are not included.
- Never commit signing files, passwords, sign-in cookies or tunnel tickets.

### License

This project is under the [Apache License 2.0](LICENSE). It does not grant the use of the hahascale name and logo. Third-party components keep their own licenses:

| Component | License |
| --- | --- |
| boringtun | BSD-3-Clause, see [Native/licenses](Native/licenses/boringtun-0.7.1.txt) |
| Wintun 0.14.1 (official prebuilt DLL) | See [Windows/Wintun/LICENSE.txt](Windows/Wintun/LICENSE.txt) |
| Noto Sans SC | SIL OFL 1.1, see [Fonts/OFL.txt](Fonts/OFL.txt) |
| Mbed TLS, cJSON, TAP-Windows | Downloaded to build the Ultra Compatible edition, not in this repository. Apache-2.0 or GPL-2.0, MIT, and GPL-2.0 |
| Other Rust crates | See each `Cargo.lock`. Packaging collects the full license texts |
