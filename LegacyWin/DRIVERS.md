# TAP 虚拟网卡驱动 / TAP virtual adapter driver

[中文](#中文) · [English](#english)

## 中文

安装程序会按系统自动选择并安装驱动，一般不必看这里：

| 系统 | 安装包 | 类型 |
| --- | --- | --- |
| Windows XP SP3、Server 2003 SP2 | tap-windows-9.9.2_3.exe | NDIS 5 |
| Windows Vista SP2 至 Windows 10 | tap-windows-9.21.2.exe | NDIS 6 |

只有让其他 Windows 程序访问组网地址，或使用远端出口时才需要它。登录、应用内 Ping、互传和提供出口都不需要。

这两个文件是 OpenVPN 发布的原始安装包，未作修改。驱动和旧版 Windows 都已过时，签名有效不代表设备安全。Server 2003 和 Vista 尚未验收。

电脑上已有其他 TAP 网卡（例如 OpenVPN）时，需要手动设置：

1. 不要改动其他 VPN 正在使用的网卡。准备一张专供 hahascale 使用的 TAP-Windows Adapter V9。
2. 需要安装驱动时，先核对数字签名的发布者为 OpenVPN Technologies, Inc.，并比对下方的 SHA-256。只装适合本系统的一种。验证失败或系统拒绝时请停止，不要关闭驱动签名保护。
3. 在「网络连接」中把这张网卡改名为小写的 hahascale，并确保已启用。IPv4 地址和 DNS 都保持自动获取。显示「网络电缆被拔出」是正常现象。
4. 打开 hahascale，启用虚拟网卡。退出程序会撤销临时网络设置，驱动会保留。

## English

The installer picks and installs the right driver itself, so you normally do not need this:

| System | Package | Type |
| --- | --- | --- |
| Windows XP SP3, Server 2003 SP2 | tap-windows-9.9.2_3.exe | NDIS 5 |
| Windows Vista SP2 to Windows 10 | tap-windows-9.21.2.exe | NDIS 6 |

It is needed only for other Windows programs to reach the private addresses, and to use a remote exit node. Signing in, Ping inside the app, transfers and offering an exit node work without it.

Both files are unmodified OpenVPN installers. The drivers and the old Windows versions are obsolete, and a valid signature does not make a device safe. Server 2003 and Vista have not been verified.

If the PC already has another TAP adapter, for example from OpenVPN, set it up by hand:

1. Leave adapters used by other VPNs alone. Prepare a separate TAP-Windows Adapter V9 for hahascale.
2. Before installing a driver, check that its digital signature is from OpenVPN Technologies, Inc. and compare the SHA-256 below. Install only the one for your system. Stop if a check fails or Windows refuses it. Do not turn off driver signature enforcement.
3. In Network Connections, rename this adapter to hahascale in lowercase and make sure it is enabled. Leave its IPv4 address and DNS on automatic. "Network cable unplugged" is normal.
4. Open hahascale and turn on the virtual adapter. Quitting removes the temporary network settings. The driver stays.

## 文件校验与来源 / Checksums and provenance

SHA-256

    02e1013ee8d548edc3fbafab672977ea8c677cf1f0b57018652fcf2a2411cbfb  tap-windows-9.9.2_3.exe
    645bee92ba4e9f32ddfdd9f8519dc1b9f9ff0b0a8e87e342f08d39da77e499a9  tap-windows-9.21.2.exe

- OpenVPN 驱动选型 / Driver versions
  https://community.openvpn.net/Pages/Getting%20tap-windows
- 官方安装包归档 / Upstream installers
  https://build.openvpn.net/downloads/releases/
- 9.9.2_3 的源码版本字段为 9.9.2。The 9.9.2_3 installer revision uses source version 9.9.2.
  https://github.com/OpenVPN/tap-windows/tree/5342f32f75b1b3544d55f5db9cd6715576ce2842
- 9.21.2 的版本提交于 2016 年 5 月 5 日入库。The 9.21.2 version commit entered the repository on May 5, 2016.
  https://github.com/OpenVPN/tap-windows6/tree/ca0247030861b78f8de75898bcb6c0a86a842659

Drivers/Source/ 保留上述上游源码和构建脚本原包。Drivers/Licenses/ 按版本收录原始 COPYING 声明及 GPL 第 2 版全文。版本与提交记录见 Source/versions.json，文件摘要见 SHA256SUMS.txt。未做二进制可复现构建验证。

Drivers/Source/ contains the upstream source snapshots with build scripts. Drivers/Licenses/ includes the original COPYING notices and the full GPL version 2 text for each release. See Source/versions.json for the revisions and SHA256SUMS.txt for file digests. Binary reproducibility has not been verified.
