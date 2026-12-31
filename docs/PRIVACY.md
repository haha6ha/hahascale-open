# 服务器能看到什么 / What the server can see

[中文](#中文) · [English](#english)

## 中文

这里从技术上说明连接时的情况。完整的隐私政策见 [用户协议和隐私政策](https://haha2.cc.cd/terms.html)，两者不一致时以政策为准。

### 看不到

- 2.0.0 及以上设备之间互访的内容，无论直连还是中继。私钥只在你的设备上。
- 2.0.0 及以上用配对码互传的文字、文件和文件名。服务器只收到由配对码算出的房间号。
- 2.2.0 及以上客户端和网页中输入的密码。

### 看得到

- 用户名、设备名称、系统、客户端版本、公钥和组网地址。
- 设备的 IP 地址、上线和下线时间。
- 哪些设备有权互访，以及经中继互相发送了多少数据。直连时，客户端也会上报流量大小。
- 你设置的分享、访问规则和公开链接。
- 各设备的设置：是否用作出口、共享的网段，以及 `serve` 和 `drive` 的端口、名称和文件夹路径，供你在网页上查看和更改。看不到文件内容。
- 互传的时间和大致大小。
- 登录的时间、IP 地址和客户端类型。

### 需要你留意

- **公钥由服务器分发。** 要确认没有被调换，请与对方核对设备详情中的安全码。对方密钥变化时，客户端会先停止互访。也可以开启[设备锁](LOCK.md)。
- **网页可以更改设备设置。** 能登录你账号的人也能提出更改。共享网段、文件夹或端口、允许 SSH 登录、用作出口，都要在设备本机同意。
- **证书名称是公开的。** `hahascale cert` 取得的证书会记录在公开的证书日志中，任何人都能看到其中的名称。
- **旧客户端保护较少。** 2.0.0 之前没有端到端加密。2.2.0 之前的客户端登录时，会经 HTTPS 把密码发给服务器，服务器计算后不保存原文。请更新到最新版本。
- **网页由服务器提供。** 在浏览器中登录时，你需要信任服务器发来的网页。
- **TCP 和 UDP 公开链接按原样转发。** 其中没有另外加密的内容，服务器可以看到。
- **网页公开链接** 由你的设备加密，服务器转发时不解密。但域名由本站管理，因此这依赖于你对本站的信任。
- **直连的双方** 能看到对方的 IP 地址。
- **出口节点** 能看到你访问的地址和没有加密的内容。
- **注销** 后，信息在 30 天后删除，但可能仍留在旧的备份中。

### 怎样自己检查

- 加密：[Native/src/secure.rs](../Native/src/secure.rs)，私钥和已知设备：[Native/Runtime/src/identity.rs](../Native/Runtime/src/identity.rs)
- 互传加密：[Native/src/pair.rs](../Native/src/pair.rs)
- 密码证明：[Native/Links/src/password.rs](../Native/Links/src/password.rs)
- 服务器一侧：[Server](../Server/README.md)

## English

This describes the technical side of a connection. The full policy is in the [terms and privacy policy](https://haha2.cc.cd/terms.html), which applies if the two differ.

### What it cannot see

- The content between devices on 2.0.0 or later, direct or relayed. The private keys stay on your devices.
- Text, files and file names sent with a pairing code on 2.0.0 or later. The server gets only a room number computed from the code.
- The password that you enter in a client from 2.2.0 or on the website.

### What it can see

- Your username and the names, systems, client versions, public keys and private addresses of your devices.
- The IP addresses of your devices and when they go online and offline.
- Which devices may reach each other and how much data they relay. Clients also report the amount of direct traffic.
- The shares, access rules and public links that you set up.
- The settings of each device, so that you can see and change them on the website: whether it is an exit node, shared networks, and the ports, names and folder paths of `serve` and `drive`. It cannot see the files.
- When you transfer something with a pairing code, and its approximate size.
- The time, IP address and type of client of each sign-in.

### What to keep in mind

- **The server hands out the public keys.** To make sure that none was replaced, compare the safety code in the device details with the other person. If a device's key changes, the client stops access first. You can also turn on the [device lock](LOCK.md).
- **The website can change device settings.** Anyone who can sign in to your account can ask for a change. Sharing a network, folder or port, allowing SSH and acting as an exit node need consent on the device itself.
- **Certificate names are public.** A certificate from `hahascale cert` is recorded in public certificate logs, where anyone can see its name.
- **Old clients protect less.** There is no end-to-end encryption before 2.0.0. Clients before 2.2.0 send the password to the server over HTTPS when signing in. The server uses it for the computation and does not store it. Update to the latest version.
- **The website comes from the server.** When you sign in with a browser, you trust the page that the server sends.
- **TCP and UDP public links are passed on as they are.** The server can see content in them that has no encryption of its own.
- **Web public links** are encrypted by your device and the server does not decrypt them. But this site controls the domain name, so this depends on your trust in the site.
- **Devices that connect directly** can see each other's IP address.
- **An exit node** can see the addresses you visit and unencrypted content.
- **After you close your account**, its information is erased after 30 days but may remain in older backups.

### How to check for yourself

- Encryption: [Native/src/secure.rs](../Native/src/secure.rs), private key and known devices: [Native/Runtime/src/identity.rs](../Native/Runtime/src/identity.rs)
- Encryption of transfers: [Native/src/pair.rs](../Native/src/pair.rs)
- Password proof: [Native/Links/src/password.rs](../Native/Links/src/password.rs)
- The server side: [Server](../Server/README.md)
