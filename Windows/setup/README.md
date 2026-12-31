# hahascale · Windows x64 安装程序 / Installer

[中文](#中文) · [English](#english)

## 中文

一个 Rust 程序，兼作安装和卸载。由 `Windows/build-rust.ps1` 编译和打包，不单独发布。

安装包依次为程序、文件清单、压缩数据和 SHA-256。压缩使用 Windows 自带的 LZMS。安装目录中的 Uninstall.exe 是同一个程序，只带清单。hahascale-repair.dat 是整个安装包的副本，供离线修复。

### 行为

| 当前 Windows 用户的安装状态 | 按钮 |
| --- | --- |
| 未安装 | 安装 |
| 低于安装包版本 | 更新、解除安装 |
| 相同版本 | 修复、解除安装 |
| 高于安装包版本 | 修复、解除安装、安装旧版 |

先校验并解压，再请求客户端退出，任一步失败都会还原。只删除内容与清单一致的文件，用户自己放入或改过的文件保留。注册项、快捷方式和安装目录与 1.9.16 及更早版本相同，可以直接更新。

### PATH 和更新

命令行程序安装在 `cli\hahascale.exe`。勾选「添加到 PATH」后，这个文件夹会加到当前用户的 PATH，不改动系统 PATH 和其中的其他内容。取消勾选或卸载时移除。带 `--update` 启动时直接安装，成功后自动关闭。

### 检查

`cargo test` 在 `target` 下的临时目录完成安装、更新、修复、换回旧版、卸载和失败回滚。注册表和进程操作使用替身，不改动本机安装。`Setup.exe --verify` 只校验安装包，正常时退出码为 0。安装包没有 Authenticode 签名。

## English

One Rust program that both installs and uninstalls. `Windows/build-rust.ps1` compiles and packs it. It is not released on its own.

The installer consists of the program, the list of files, the compressed data and a SHA-256, in this order. Compression uses LZMS, which is part of Windows. Uninstall.exe in the installation folder is the same program with only the list. hahascale-repair.dat is a copy of the whole installer for offline repair.

### Behavior

| Installation of the current Windows user | Buttons |
| --- | --- |
| None | Install |
| Older than the installer | Update, Uninstall |
| Same version | Repair, Uninstall |
| Newer than the installer | Repair, Uninstall, Install older version |

It verifies and extracts first and then asks the client to quit. If any step fails, everything is restored. It removes only files that still match the list, so files that the user added or changed stay. Registry entries, shortcuts and the folder are the same as in 1.9.16 and earlier, which can be updated directly.

### PATH and updates

The command line is installed as `cli\hahascale.exe`. Ticking "Add hahascale to PATH" adds this folder to the PATH of the current user and leaves the system PATH and all other entries alone. Clearing the box or uninstalling removes it. Started with `--update`, it installs at once and closes itself on success.

### Checks

`cargo test` installs, updates, repairs, downgrades, uninstalls and rolls back failures in a temporary folder below `target`. The registry and processes are replaced by stand-ins, so the installation on this PC is not touched. `Setup.exe --verify` only verifies the installer and exits with 0 if it is intact. The installer has no Authenticode signature.
