# hahascale Linux 安装说明 / Installation

[中文](#中文) · [English](#english)

## 中文

### 一条命令安装

```
curl -fsSL https://haha2.cc.cd/install.sh | sh
sudo hahascale up
```

第一条自动识别系统，核对 SHA-256 后安装，约 4 MB。第二条显示登录码，在任意设备的浏览器打开提示的网址，登录后输入登录码并允许即可。之后连接在后台保持，重启后自动恢复，服务器没有桌面也能用。

| 命令 | 作用 |
| --- | --- |
| `sudo hahascale up` | 登录并连接 |
| `hahascale status` | 查看连接、本机 IP 和设备 |
| `hahascale ping 设备` | 测试延迟，填 IP 或名称 |
| `hahascale down` | 断开，保留登录 |
| `hahascale logout` | 断开并退出登录 |
| `hahascale set --exit-node=设备` | 整机通过这台设备上网，`--exit-node=` 停用 |
| `hahascale set --advertise-exit-node` | 把本机用作出口节点 |
| `hahascale exit-node list` | 列出可用的出口节点 |
| `hahascale login`、`hahascale switch` | 登录另一个账号、切换账号 |
| `hahascale ip`、`hahascale whois IP` | 显示本机 IP、查看 IP 属于哪台设备 |
| `hahascale netcheck` | 检查本机网络 |
| `hahascale file cp 文件 设备:`、`hahascale file get 目录` | 直接发文件给同账号的 Linux 设备，对方取出文件。不限大小 |
| `hahascale file cp 文件`、`hahascale file get 配对码 目录` | 用配对码与其他系统互传，每个最多 1 MiB |
| `hahascale ssh 设备`、`hahascale nc 设备 端口` | 用系统的 ssh 登录设备、连接设备的端口 |
| `hahascale get`、`hahascale whoami` | 查看当前设置、本机账号和地址 |
| `hahascale set --shields-up` | 拒绝其他设备主动连入本机 |
| `hahascale set --auto-update` | 每天检查并自动更新 |
| `hahascale serve 3000`、`hahascale serve 文件夹` | 把本机的网页服务或文件夹提供给自己的其他设备，加 `--bg` 在后台保持 |
| `hahascale serve --https=443 3000` | 同上，改用 HTTPS。证书由本机生成，浏览器会先提示不安全，可核对命令显示的指纹 |
| `hahascale funnel 3000` | 给本机的网页一个公开网址，没有 hahascale 的人也能打开。其他程序加 `--tcp` 或 `--udp`，例如 `hahascale funnel --tcp 25565`，加 `--bg` 在后台保持 |
| `hahascale funnel status`、`hahascale funnel off 名称` | 查看、关闭公开链接。时限、开放时段、人数和流量限制在用户中心的“公开链接”设置 |
| `hahascale funnel deny` | 禁止任何人为本机创建公开链接，`allow` 恢复 |
| `hahascale drive share 名称 文件夹` | 共享文件夹，其他设备用文件管理器打开、修改 |
| `hahascale set --ssh` | 让同账号设备免密码登录本机的终端，默认不能登录 root。谁能登录哪些用户，在用户中心的“访问控制 → SSH 登录规则”中设置 |
| `hahascale set --advertise-routes=192.168.1.0/24` | 把本机所在的局域网共享给其他设备，需在用户中心批准。对方运行 `hahascale set --accept-routes` |
| `sudo hahascale up --auth-key=hskey-…` | 用授权密钥登录，不需要浏览器。密钥在用户中心的设置里创建 |
| `hahascale up --qr` | 登录时显示二维码 |
| `hahascale web` | 在本机浏览器中管理 |
| `hahascale dns status` | 查看设备名解析，例如 `http://设备名.haha.internal`，中文名也可以用 |
| `hahascale set --netfilter-mode=off` | 不让 hahascale 改动防火墙，默认 `on` |
| `sudo hahascale syspolicy list` | 查看管理员固定的设置 |
| `hahascale bugreport` | 在当前目录生成诊断报告，不会上传 |
| `hahascale completion bash` | 输出命令补全脚本，也支持 zsh、fish |
| `hahascale cert 名称` | 取得浏览器信任的证书，供 `serve --https` 使用。`cert off` 停用 |
| `hahascale lock` | 要求新设备先由已有设备签名才能互访 |
| `hahascale appc-routes`、`hahascale set --advertise-connector=example.com` | 让其他设备经本机访问指定网站。对方需开启 `--accept-routes` |
| `hahascale configure kubeconfig 名称 --from 文件` | 生成访问另一台设备上 Kubernetes 的配置 |
| `hahascale version`、`sudo hahascale update` | 显示版本、更新。`--version 2.2.0` 安装指定版本，`--source github` 从 GitHub 下载 |

命令和选项尽量与 Tailscale 同名。`--relay-server-port` 暂不支持，`--login-server` 不开放，运行时会明确提示。直接发文件要求两台都是 1.9.5 或更新的 Linux 版，并启用虚拟网卡。`hahascale 命令 --help` 查看全部选项。

- 首次运行 `up` 的用户之后不需要 sudo，其他用户只能查看状态和 Ping。
- 能登录你账号的人都可以在用户中心为本机创建公开链接，把填写的端口开放到互联网。不需要时运行 `hahascale funnel deny`。
- `drive` 对同账号的所有设备开放，请只在信任这些设备时开启。
- 在用户中心关闭“自有设备互访”后，设备仍可连接，但只放行“设备间规则”列出的访问，全部经中继。规则可以按设备或标签（例如 `tag:server`）设置。
- 通过公网 SSH 使用出口节点时，SSH 很可能断开，需要加 `--yes` 确认。

### 桌面窗口

在应用菜单打开 hahascale，或运行 `hahascale`。窗口的功能和布局与 Windows 版相同，与命令共用同一个后台连接。

- 首次登录时系统会弹出密码框，允许启动后台服务，之后不再询问。
- 关闭窗口会收进托盘，连接保持。没有托盘的桌面会直接关闭窗口，连接也保持。GNOME 默认没有托盘图标，需要 AppIndicator 扩展（Ubuntu 已自带）。
- 在托盘菜单选“退出程序”会断开连接，下次打开时恢复。
- 窗口需要 glibc 2.17 和 GTK 3.22 或更新，桌面系统一般已有。命令和后台服务不需要任何其他软件。

### 手动选择安装包

| 系统 | 选择 | 安装 |
| --- | --- | --- |
| Ubuntu、Debian、Mint、麒麟、统信、树莓派等 | `.deb` | 双击用软件中心安装，或 `sudo apt install ./文件名.deb` |
| Fedora、RHEL 系、CentOS、openSUSE | `.rpm` | 双击安装，或 `sudo dnf install ./文件名.rpm`、`sudo zypper install ./文件名.rpm` |
| Arch、Void、Gentoo、Alpine 和其他系统 | `.tar.gz` | 解压后运行 `sudo ./install.sh` |

| 处理器 | 文件名 |
| --- | --- |
| Intel / AMD 64 位 | `amd64` 或 `x86_64` |
| ARM 64 位 | `arm64` 或 `aarch64` |
| Intel / AMD 32 位 | `i386` 或 `i686` |
| ARMv7 32 位 | `armhf` 或 `armv7` |

- 不支持 ARMv6 及更旧的 ARM 处理器（树莓派 1 和 Zero）。
- Alpine 等 musl 系统只能使用命令和后台服务，没有窗口。
- 后台服务名为 `hahascaled`，支持 systemd 和 OpenRC。其他系统上 `sudo hahascale up` 会直接启动它，但重启后需要再运行一次，也可以让启动管理器运行 `hahascale service`。
- 卸载：用系统的软件管理器；`.tar.gz` 安装的运行 `sudo /opt/hahascale/install.sh --uninstall`。
- `SHA256SUMS.txt` 可核对文件是否完整。

## English

### Install with one command

```
curl -fsSL https://haha2.cc.cd/install.sh | sh
sudo hahascale up
```

The first command detects the system, checks the SHA-256 and installs about 4 MB. The second shows a sign-in code. Open the address it prints in a browser on any device, sign in, enter the code and approve it. The connection then stays in the background and returns after a restart. A server without a desktop works too.

| Command | Purpose |
| --- | --- |
| `sudo hahascale up` | Sign in and connect |
| `hahascale status` | Show the connection, this device's IP and the devices |
| `hahascale ping DEVICE` | Test the latency, by IP or name |
| `hahascale down` | Disconnect and stay signed in |
| `hahascale logout` | Disconnect and sign out |
| `hahascale set --exit-node=DEVICE` | Send all Internet traffic through this device. `--exit-node=` turns it off |
| `hahascale set --advertise-exit-node` | Offer this device as an exit node |
| `hahascale exit-node list` | List the available exit nodes |
| `hahascale login`, `hahascale switch` | Sign in to another account, switch accounts |
| `hahascale ip`, `hahascale whois IP` | Show this device's IP, find the device of an IP |
| `hahascale netcheck` | Check the local network |
| `hahascale file cp FILE DEVICE:`, `hahascale file get FOLDER` | Send files directly to a Linux device of the same account, which then collects them. No size limit |
| `hahascale file cp FILE`, `hahascale file get CODE FOLDER` | Exchange files with other systems by pairing code, up to 1 MiB each |
| `hahascale ssh DEVICE`, `hahascale nc DEVICE PORT` | Sign in with the system's ssh, connect to a port of a device |
| `hahascale get`, `hahascale whoami` | Show the current settings, the account and the addresses |
| `hahascale set --shields-up` | Refuse connections that other devices open to this one |
| `hahascale set --auto-update` | Check every day and update automatically |
| `hahascale serve 3000`, `hahascale serve FOLDER` | Offer a local web service or a folder to your own devices. Add `--bg` to keep it running in the background |
| `hahascale serve --https=443 3000` | The same over HTTPS. This device makes the certificate, so browsers warn first. Compare the fingerprint that the command shows |
| `hahascale funnel 3000` | Give a local web page a public address that works without hahascale. Add `--tcp` or `--udp` for other programs, for example `hahascale funnel --tcp 25565`, and `--bg` for the background |
| `hahascale funnel status`, `hahascale funnel off NAME` | Show or close public links. Set time limits, hours, visitor and traffic limits under Public links in the user center |
| `hahascale funnel deny` | Forbid public links to this device. `allow` permits them again |
| `hahascale drive share NAME FOLDER` | Share a folder that other devices open and change in their file manager |
| `hahascale set --ssh` | Let devices of the same account sign in to a terminal here without a password. root is not allowed by default. The SSH sign-in rules under Access control in the user center say who may sign in as which user |
| `hahascale set --advertise-routes=192.168.1.0/24` | Share the local network of this device. Approve it in the user center. The other side runs `hahascale set --accept-routes` |
| `sudo hahascale up --auth-key=hskey-…` | Sign in with an auth key and without a browser. Create the key in the settings of the user center |
| `hahascale up --qr` | Show a QR code to sign in |
| `hahascale web` | Manage this device in a local browser |
| `hahascale dns status` | Show the device names, for example `http://NAME.haha.internal`. Chinese names work too |
| `hahascale set --netfilter-mode=off` | Keep hahascale from changing the firewall. The default is `on` |
| `sudo hahascale syspolicy list` | Show the settings fixed by the administrator |
| `hahascale bugreport` | Write a diagnostic report to the current folder. Nothing is uploaded |
| `hahascale completion bash` | Print the completion script. zsh and fish work too |
| `hahascale cert NAME` | Get a certificate that browsers trust, used by `serve --https`. `cert off` stops using it |
| `hahascale lock` | Require an existing device to sign new ones before they can connect |
| `hahascale appc-routes`, `hahascale set --advertise-connector=example.com` | Let other devices reach these websites through this one. They need `--accept-routes` |
| `hahascale configure kubeconfig NAME --from FILE` | Write a config for Kubernetes on another device |
| `hahascale version`, `sudo hahascale update` | Show the version, update. `--version 2.2.0` installs that version and `--source github` downloads from GitHub |

Commands and options use the names of Tailscale where possible. `--relay-server-port` is not supported yet and `--login-server` is not available. The program says so when you use them. Sending files directly needs Linux version 1.9.5 or later and the virtual adapter on both devices. `hahascale COMMAND --help` lists all options.

- The user who first runs `up` does not need sudo afterwards. Other users can only see the status and ping.
- Anyone who can sign in to your account can create public links to this device in the user center, which open the chosen port to the Internet. Run `hahascale funnel deny` if you do not need them.
- `drive` is open to all devices of the account. Use it only if you trust them.
- If you turn off access between your own devices in the user center, devices still connect, but only access listed in the rules between devices is allowed, and all of it is relayed. Rules can name devices or tags, for example `tag:server`.
- Selecting an exit node over a public SSH connection will probably end that connection, so it needs `--yes`.

### Desktop window

Open hahascale from the application menu or run `hahascale`. The window has the functions and layout of the Windows version and shares one background connection with the commands.

- At the first sign-in the system asks for a password, to start the background service. It does not ask again.
- Closing the window moves it to the tray and the connection stays. Without a tray the window simply closes, and the connection stays too. GNOME has no tray icons by default and needs the AppIndicator extension, which Ubuntu includes.
- Quit in the tray menu disconnects. The connection returns when you open the app again.
- The window needs glibc 2.17 and GTK 3.22 or later, which most desktops have. The commands and the service need no other software.

### Choosing a package yourself

| System | Package | Installation |
| --- | --- | --- |
| Ubuntu, Debian, Mint, Kylin, UOS, Raspberry Pi OS and similar | `.deb` | Double-click it, or `sudo apt install ./FILE.deb` |
| Fedora, RHEL and its relatives, CentOS, openSUSE | `.rpm` | Double-click it, or `sudo dnf install ./FILE.rpm`, `sudo zypper install ./FILE.rpm` |
| Arch, Void, Gentoo, Alpine and others | `.tar.gz` | Extract it and run `sudo ./install.sh` |

| Processor | File name |
| --- | --- |
| Intel / AMD 64-bit | `amd64` or `x86_64` |
| ARM 64-bit | `arm64` or `aarch64` |
| Intel / AMD 32-bit | `i386` or `i686` |
| ARMv7 32-bit | `armhf` or `armv7` |

- ARMv6 and older processors (Raspberry Pi 1 and Zero) are not supported.
- On Alpine and other musl systems only the commands and the service work, without a window.
- The service is named `hahascaled` and supports systemd and OpenRC. On other systems `sudo hahascale up` starts it directly, and you have to run it again after a restart, or let your init system run `hahascale service`.
- To uninstall, use the package manager. After installing the `.tar.gz`, run `sudo /opt/hahascale/install.sh --uninstall`.
- `SHA256SUMS.txt` lets you check that the files are complete.
