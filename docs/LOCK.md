# 设备锁 / Device lock

[中文](#中文) · [English](#english)

## 中文

公钥由服务器分发，所以被入侵的服务器理论上可以把一台陌生设备加进你的账号。开启设备锁后，新设备要由你已有的设备签名，其他设备才会与它通信。默认关闭，2.3.0 起提供。

在 Windows 或 Linux 上使用 `hahascale lock`，`hahascale lock --help` 列出子命令。开启时会显示恢复码，请离线保存。网页只显示状态，不能批准，因为网页来自服务器。

### 原理

- 每台设备有一把单独的 Ed25519 签名密钥，私钥不离开设备。
- 账号的记录是一串文本。每条包含序号、上一条的 SHA-256、签名者（最多 16 个）和关闭码的哈希（最多 10 个），由当时有效的签名者签名。
- 设备的签名内容是 `hahascale lock device\n{id}\n{key}\n`，不能挪给另一台设备或另一把密钥。
- 服务器只保存和转发。每台设备自己校验，并记住见过的最新一条，拒绝倒退、分叉或签名错误的记录。

代码在 [Native/Serve/src/lock.rs](../Native/Serve/src/lock.rs)。

### 局限

- Android 会执行设备锁，但不能签名。
- 2.2.0 及更早的客户端（包括 Windows 极致兼容版 2.2.0-r1）不执行，仍会与未签名的设备通信。
- 新设备信任它第一次看到的记录。
- 别人分享给你的设备也要由你签名。
- 它不隐藏设备列表和在线状态，也不能防止服务器停止服务。

## English

The server hands out the public keys, so a compromised server could in theory add a foreign device to your account. With the device lock, a new device has to be signed by one of your existing devices before the others talk to it. It is off by default and available from 2.3.0.

Use `hahascale lock` on Windows or Linux. `hahascale lock --help` lists the subcommands. Turning it on shows recovery codes. Keep them offline. The website only shows the status and cannot approve anything, because the website comes from the server.

### How it works

- Every device has a separate Ed25519 signing key that never leaves it.
- The record of an account is a chain of texts. Each contains a number, the SHA-256 of the one before, the signers (up to 16) and the hashes of the codes that turn the lock off (up to 10). A signer that is valid at that point signs it.
- The signature for a device covers `hahascale lock device\n{id}\n{key}\n`, so it does not fit another device or key.
- The server only stores the records and passes them on. Every device verifies them itself, remembers the latest one it has seen, and refuses records that go back, branch off or have a wrong signature.

The code is in [Native/Serve/src/lock.rs](../Native/Serve/src/lock.rs).

### Limits

- Android enforces the lock but cannot sign.
- Clients up to 2.2.0, including Windows Ultra Compatible 2.2.0-r1, do not enforce it and still talk to unsigned devices.
- A new device trusts the first record that it sees.
- Devices that others share with you need your signature too.
- It does not hide the list of devices or when they are online, and it cannot keep the server from denying service.
