# hahascale 2.2.0-r1 - Windows Ultra Compatible

For Windows XP SP3 to Windows 10, 32-bit and 64-bit. One installer for all of them. It looks and works like the Windows 2.2.0 client, is written in C and has no animations. Test version: tried on Windows XP SP3 32-bit, other versions are not verified yet.

1. Check the date, time and time zone first. A wrong clock makes sign-in fail.
2. Run the installer to install, update, repair or uninstall, or to choose another folder. By default it goes to the programs folder of the current user (Local Settings\Application Data\Programs\hahascale on XP and Server 2003, AppData\Local\Programs\hahascale on Vista and later). It closes and restarts hahascale itself. You can also uninstall from the Control Panel.
3. Open hahascale and sign in with your username and password. The Internet Explorer of Windows XP cannot open the hahascale site.
4. Signing in, the device list, Ping, transfers and offering an exit node work without a driver. Other Windows programs that use 10.203.x.x addresses and remote exit nodes need the TAP virtual adapter. If the PC already has another TAP adapter, for example from OpenVPN, the installer leaves it alone. See Drivers\README.txt for manual setup. The virtual adapter must be named hahascale in lowercase. The installer adds the right driver and does this. On Windows Vista and later it asks for administrator rights.
5. On Windows Vista and later, turning the virtual adapter on needs administrator rights too. hahascale then offers to restart as administrator.
6. The language is English. Switch to Chinese at the top right of the sign-in page. A Chinese font is included.

IPv4 only, also for exit nodes. No public links. Devices on 1.9 and earlier cannot be reached. Do not install it beside the regular Windows client in one user account, because both use the same sign-in. Windows encrypts the sign-in and keeps it in the P2PLink folder of the current user. Windows XP to 8.1 no longer get security updates: use them on trusted networks only.

---

# hahascale 2.2.0-r1 · Windows 极致兼容版

适用于 Windows XP SP3 到 Windows 10，32 位和 64 位通用同一个安装包。界面和功能照 Windows 2.2.0 客户端制作，用 C 编写，没有动画。这是测试版：安装程序和界面在 XP SP3 32 位试过，其他系统尚未验收。

1. 先核对系统日期、时间和时区，时间错误会导致证书检查失败。
2. 运行安装包。默认装到当前用户自己的程序文件夹，可点「更改位置」换文件夹：
   - XP、Server 2003：`Local Settings\Application Data\Programs\hahascale`
   - Vista 及以上：`AppData\Local\Programs\hahascale`
   更新、修复和卸载都用同一个安装包，它会自己关闭并重启 hahascale。也可在控制面板卸载。
3. 界面默认英语，可在登录页右上角切换中文，自带中文字体。
4. 打开 hahascale，用账号密码登录。XP 自带的 IE 打不开 hahascale 网站。
5. 登录、设备列表、应用内 Ping、设备互传和提供出口不需要安装驱动。
6. 让其他 Windows 程序访问 10.203.x.x，或使用远端出口时，需要 TAP 虚拟网卡。安装包里的「安装虚拟网卡驱动」会按系统选驱动并命名好，Vista 及以上会弹出管理员确认。这台电脑已有别的 TAP 网卡（例如 OpenVPN）时不会自动安装，以免换掉它的驱动。手动安装见 Drivers\README.txt。
7. Vista 及以上启用虚拟网卡需要管理员权限，hahascale 会询问是否以管理员身份重新启动。

与 Windows 2.2.0 的差别：

- 只用 IPv4。出口不支持 IPv6。
- 不能提供公开链接服务。
- 不能与 1.9 及更早的版本互访。
- 不要和正式的 Windows 客户端装在同一个账户里，两者使用同一份登录信息。

登录信息用 Windows 加密后保存在本机当前用户目录的 P2PLink 文件夹。

Windows XP 到 8.1 早已停止安全更新，请只在可信网络中使用。
