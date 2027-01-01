# hahascale 2.4.0 · Windows x64

[中文](#中文) · [English](#english)

## 中文

适用于 64 位 Windows 10 和 11。程序用 Rust 编写，不需要安装运行库。更早的系统请用 Windows 极致兼容版。

### 安装

- 安装版：运行 Setup.exe。同一个安装包可以安装、更新、修复和解除安装，更新时会自动关闭并重新打开程序。
- 免安装版：完整解压后运行 hahascale.exe，wintun.dll 要放在同一文件夹。更新前先从托盘退出旧版。

安装包没有数字签名，请用下载页的 SHA-256 核对。

### 使用

1. 用账号密码登录，或选「通过浏览器登录」，在用户中心输入显示的登录码。不要批准别人发来的登录码。
2. 单击设备查看详情，长按或右键打开菜单，可以 Ping、复制地址和置顶。
3. 首次连接时 Windows 会询问一次管理员授权，用来创建虚拟网卡。拒绝后仍可在程序内 Ping 和互传，但其他程序不能访问组网地址。
4. 要让这台电脑通过另一台设备上网，在「出口节点」中选择它。要把本机的网络提供给别人，选「将本机用作出口节点」。获准的设备会使用你的公网 IP 和流量，请只对信任的设备开启。
5. 关闭窗口后程序留在托盘。右键托盘图标可以退出。

### 命令行

安装时勾选「添加到 PATH」，就可以在 cmd 和 PowerShell 中使用 `hahascale`。名称和选项与 Linux 一致，`hahascale help` 列出全部命令。免安装版的命令在 `cli` 文件夹里。

### 更新

点提示卡片上的「立即更新」即可，也可以运行 `hahascale update`。设置里的「更新来源」可选官网（默认）或 GitHub。`hahascale update --version 2.2.0` 安装指定版本。免安装版只把 ZIP 存到「下载」文件夹。

### 安全

- 设备之间的内容端到端加密，服务器不能读取。设备详情中的安全码可与对方核对，对方的密钥变化时会先停止互访。
- 出口设备能看到你访问的地址和未加密的内容，请使用 HTTPS。
- 登录信息由 Windows 为当前用户加密保存。退出登录会清除。
- 使用出口时，局域网和部分 DNS 仍可能直接走本机网络。
- 不能与 1.9 及更早版本的设备互访。

第三方组件的许可在安装包的 Licenses 文件夹中。

## English

For 64-bit Windows 10 and 11. The app is written in Rust and needs no runtime. Use Windows Ultra Compatible on older systems.

### Installing

- Installer: run Setup.exe. The same file installs, updates, repairs and uninstalls. An update closes and reopens the app by itself.
- Portable: extract everything and run hahascale.exe. Keep wintun.dll in the same folder. Quit the old version from the tray before updating.

The installer has no digital signature. Compare its SHA-256 with the download page.

### Using it

1. Sign in with your username and password, or choose browser sign-in and enter the code shown in the user center. Never approve a code that someone sent you.
2. Click a device for details. Hold or right-click it for a menu with Ping, copying the address and pinning.
3. On the first connection Windows asks once for administrator approval, to create the virtual adapter. If you decline, Ping and transfers inside the app still work, but other programs cannot reach the private addresses.
4. To send this PC's Internet traffic through another device, select it under Exit node. To offer this PC's network, choose Run as exit node. Permitted devices then use your public IP and bandwidth, so do this only for devices you trust.
5. Closing the window keeps the app in the tray. Right-click the tray icon to quit.

### Command line

Tick "Add hahascale to PATH" in the installer to use `hahascale` in cmd and PowerShell. Names and options match Linux, and `hahascale help` lists every command. In the portable copy the command is in the `cli` folder.

### Updating

Choose "Update now" on the notice, or run `hahascale update`. "Update source" in Settings is the official website (default) or GitHub. `hahascale update --version 2.2.0` installs that version. The portable copy only saves the ZIP to Downloads.

### Security

- Traffic between devices is end-to-end encrypted and the server cannot read it. Compare the safety code in the device details with the other person. If a device's key changes, access stops first.
- An exit device can see the addresses you visit and unencrypted content. Use HTTPS.
- Windows encrypts the saved sign-in for the current user. Signing out removes it.
- With an exit node, the local network and some DNS requests may still use this PC's own network.
- Devices on 1.9 or earlier cannot be reached.

The licenses of third-party components are in the Licenses folder of the package.
