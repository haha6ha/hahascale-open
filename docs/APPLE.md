# macOS 和 iOS 开发参考 / Reference for macOS and iOS

[中文](#中文) · [English](#english)

## 中文

### 从哪里看起

| 要做的事 | 参考 |
| --- | --- |
| VPN 扩展中的网络引擎 | `Native/Android/src/engine.rs`，最接近手机 VPN 扩展的结构 |
| 现成的 C 接口 | `Native/Apple/include/bridge.h`、`Native/Apple/src/lib.rs` |
| 登录、票据、重连流程 | `Windows/client/src/api.rs`、`link.rs`、`session.rs` |
| 界面布局和文字 | `Windows/client/src/home.rs`、`prefs.rs`、`route.rs`、`shares.rs`、`lang.rs` |
| 没有桌面时的命令和服务 | `Linux/app/src/commands.rs`、`service.rs` |
| 设备互传 | `Native/src/pair.rs`、`Windows/client/src/transfer.rs` |
| 手机界面 | `Android/app/src/main/java/link/haha/p2p` |

网络协议、加密和访问规则都在 `Native`，请直接使用，不要用 Swift 重写。App 只负责界面、登录、系统权限和保存数据。

有两种接法：

1. **`Native/Apple`**：Rust 自己建立 TLS 连接，Swift 调用 `hr_*` 函数。这份代码已通过 macOS 目标的编译检查，也测试过输入检查和身份处理。库文件要在 Mac 上生成，还没有在真机上验收。
2. **`hosted` 功能**：由系统的 Network.framework 建立 TLS 连接，把字节交给 `Native/Runtime/src/hosted.rs`。Android 和 Windows 用的就是这种，库更小，但要自己写一层 C 接口。

建议先用第 1 种跑通。iOS 的网络扩展有内存上限，请在真机上测量后再决定是否换成第 2 种。

### 服务器接口

- 连接用 `https://v2.haha2.cc.cd`，要求客户端版本至少 2.0.0。网站是 `https://haha2.cc.cd`。
- 路径都是 `/api/` 开头。有内容时用 POST（JSON），否则用 GET。
- 拒绝任何重定向。回复上限 16 MiB，超时 15 秒。
- 401 表示登录已失效。`me` 返回 409 也按失效处理。

| 请求头 | 值 |
| --- | --- |
| `X-P2P-Link` | `1` |
| `X-P2P-Client` | `macos` 或 `ios` |
| `X-P2P-Version` | 例如 `2.2.0` |
| `X-P2P-Account` | 登录后的账号 ID |
| `Accept-Language` | `zh` 或 `en` |
| `Cookie` | `__Host-p2plink=<登录令牌>` |

登录 Cookie 必须带 `Secure`、`HttpOnly`、`Path=/`，且没有 `Domain`，否则拒绝。它只保存在 Keychain。

#### 密码登录

客户端不发送密码，只发送由密码算出的证明（服务器仍接受 2.2.0 之前的客户端发来的密码，新客户端不要这样做）：

1. `POST salt`，内容 `{"username":…}`，得到 `salt`。
2. 计算 `proof`：scrypt，密码和 `salt` 文本都按 UTF-8 输入，N=32768，r=8，p=3，输出 32 字节，写成小写十六进制。
3. `POST login`，内容 `{"username":…,"proof":…}`。注册用 `register`，可另带邀请码 `code`。注册前要让用户同意协议和隐私政策。

实现见 `Native/Links/src/password.rs`。核对用的例子：

```
密码   密码 secret1
salt   c2FsdC1vZi10aGUtYWNjb3VudC0wMTIzNDU2Nzg5YWI
proof  6925a9780bade6d50896b39193e4e5e6977d0b44351c6a2cc262c31fbec85b02
```

修改密码时发送 `currentProof` 和 `newProof`。回复中有 `user`（`id`、`username`、`role`），`mode` 应为 `local`。

#### 浏览器登录

1. `POST device-login/start`，内容 `{"deviceName":…}`，得到 `deviceCode`、`userCode`、`interval`、`expiresIn`。
2. 显示 `userCode`，用户在网站的用户中心输入并允许。
3. 每隔 `interval` 秒 `POST device-login/poll`，内容 `{"deviceCode":…}`。`status` 为 `pending`、`approved`、`denied` 或 `expired`。
4. 放弃时调用 `device-login/cancel`。

#### 连接票据

`POST tunnel/ticket`：

```json
{"installation":"…","name":"我的 iPhone","os":"iOS","clientVersion":"2.2.0","meshIPv6":true,"publicKey":"…"}
```

`os` 用 `macOS`、`iOS` 或 `iPadOS`。`publicKey` 和 `meshIPv6` 必须同时提供。回复有 `token`、`id`、`ip` 和 `mtu`（1280）。版本太旧时返回 426 和 `UPDATE_REQUIRED`。

随后用 `Authorization: Bearer <token>` 打开 WebSocket `/api/tunnel/socket`。`hr_open` 会完成这一步。票据只留在内存，不写入磁盘或日志。

#### 其他接口

| 用途 | 路径 |
| --- | --- |
| 账号 | `me`、`logout`、`settings`、`settings/general`、`logs` |
| 登录会话 | `sessions`、`sessions/{id}/revoke`、`sessions/revoke-others` |
| 设备 | `devices`、`devices/{id}/edit`、`devices/{id}/block`、`tunnel/exit-peers?deviceId=` |
| 分享 | `shares`、`received`、`shares/{id}/edit`、`shares/{id}/revoke`、`shares/{id}/leave`、`invitations/preview`、`invitations/accept` |
| 公开链接 | `links/device` |
| 互传 | `peer` |
| 更新说明 | `release-notice` |
| 网页提出的设置 | `tunnel/settings` |
| 子网、应用连接器、设备锁、证书 | `tunnel/routes`、`tunnel/lock`、`tunnel/certificate` |

字段以 `Windows/client/src/api.rs` 的检查为准。

### 设备身份和安全码

- 每个账号在每台设备上有一个身份：第一行是 64 位十六进制密钥，之后每行是一台已知设备（24 位 ID、空格、64 位公钥）。
- 用 `hr_new_identity` 创建一次，存入 Keychain，永不发送。只把 `hr_public_key` 的结果放进票据请求。
- `hr_public_key` 返回 -1 表示身份已损坏。告诉用户，不要悄悄新建，否则其他设备会看到密钥变化的警告。
- 连接期间反复调用 `hr_learned`，把每一行追加到保存的身份中。
- 设备详情显示 `hr_safety` 给出的安全码。返回 1 表示对方的密钥变了，互访已停止。用户核对后才能调用 `hr_trust`。

### 使用 C 接口

所有调用都放在扩展的同一个串行队列上，只有 `hr_open` 会阻塞，放在工作线程。

1. `hr_open(origin, token, device_id, ip, identity, shared, exit_slot, &failure)`。`shared` 为 1 时允许跨账号直连。`exit_slot` 为 0 时不用出口。失败时 `failure` 为 1 表示稍后重试，2 表示停止。
2. 用 `hr_fd` 取得描述符（0 是服务器连接，1 是 IPv4 UDP，2 是 IPv6 UDP），用 `DispatchSource` 监听读取。描述符归 Rust 所有，不要关闭。
3. 有数据可读时，以及定时（Android 每秒一次），调用 `hr_poll`。返回待取数据包的数量，-1 表示可重试的错误，-2 表示停止。
4. 每次 `hr_poll` 后，用 `hr_next` 取完所有数据包（缓冲区至少 1280 字节），交给 `packetFlow`。没有取完就再次 `hr_poll` 会得到 -1。
5. 从 `packetFlow` 读到的数据包交给 `hr_submit`，长度 20 至 1280 字节。
6. `hr_status` 是出口状态：0 正在连接，1 经中继，2 直连，3 超过 6 秒没有回应，-1 没有选择出口。
7. `hr_paths` 的 `kind` 为 0 时返回可直连的设备，1 为其中经局域网的，2 为最近 15 秒经中继的。
8. 先取消 `DispatchSource`，再调用 `hr_close`。

网络设置：MTU 1280，组网地址 `10.203.0.0/16` 和 `fd73:6861:6861::/48`。只有选择出口后才接管默认路由，此时服务器地址要走原网络。

### 设备互传

配对码为 16 个字符。服务器只收到由配对码算出的房间号，内容用 AES-256-GCM 加密。实现和测试都在 `Native/src/pair.rs`，它需要 `pair` 功能，`Native/Apple` 目前没有导出，需要另加接口。

### 编译 Apple 库

```
rustup target add aarch64-apple-darwin x86_64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim
cargo build --release --locked --manifest-path Native/Apple/Cargo.toml --target aarch64-apple-ios
```

生成 `libhahascale_apple.a`。真机和模拟器的库不要合并，请分别打进 XCFramework。

### 还需要完成的事

- 密码证明：`Native/Apple` 没有导出，需要加一个函数调用 `hahascale-links` 的 `password_proof`。
- 公开链接、设备互传、应用内 Ping 和提供出口的接口。
- 界面、Keychain、网络扩展的权限（Network Extension entitlement）和签名。
- 在 Mac、iPhone 和 iPad 真机上验收：切换 Wi-Fi 和蜂窝网络、睡眠唤醒、内存、与 Windows、Android、Linux 互访。

## English

### Where to start

| Task | Reference |
| --- | --- |
| Network engine in the VPN extension | `Native/Android/src/engine.rs`, the closest match for a mobile VPN extension |
| Existing C interface | `Native/Apple/include/bridge.h`, `Native/Apple/src/lib.rs` |
| Sign-in, tickets and reconnecting | `Windows/client/src/api.rs`, `link.rs`, `session.rs` |
| Layout and wording | `Windows/client/src/home.rs`, `prefs.rs`, `route.rs`, `shares.rs`, `lang.rs` |
| Commands and a service without a desktop | `Linux/app/src/commands.rs`, `service.rs` |
| Transfers between devices | `Native/src/pair.rs`, `Windows/client/src/transfer.rs` |
| Phone interface | `Android/app/src/main/java/link/haha/p2p` |

The network protocol, the encryption and the access rules are all in `Native`. Use them as they are and do not rewrite them in Swift. The app handles only the interface, sign-in, system permissions and stored data.

There are two ways to connect them:

1. **`Native/Apple`**: Rust makes the TLS connection and Swift calls the `hr_*` functions. This code passes the compile check for macOS, and its input checks and identity handling are tested. The library itself has to be built on a Mac. It has not been verified on a real device.
2. **The `hosted` feature**: Network.framework makes the TLS connection and passes the bytes to `Native/Runtime/src/hosted.rs`. Android and Windows work this way. The library is smaller, but you have to write a C interface for it.

Start with the first. Network extensions on iOS have a memory limit, so measure on a real device before deciding whether to move to the second.

### Server API

- Connect to `https://v2.haha2.cc.cd`, which needs client version 2.0.0 or later. The website is `https://haha2.cc.cd`.
- Every path starts with `/api/`. Use POST (JSON) with a body and GET without one.
- Refuse every redirect. Replies are limited to 16 MiB and 15 seconds.
- 401 means that the sign-in has ended. Treat 409 from `me` the same way.

| Header | Value |
| --- | --- |
| `X-P2P-Link` | `1` |
| `X-P2P-Client` | `macos` or `ios` |
| `X-P2P-Version` | For example `2.2.0` |
| `X-P2P-Account` | The account ID, after sign-in |
| `Accept-Language` | `zh` or `en` |
| `Cookie` | `__Host-p2plink=<sign-in token>` |

Refuse a sign-in cookie without `Secure`, `HttpOnly` and `Path=/`, or with a `Domain`. Keep it only in the Keychain.

#### Password sign-in

The client does not send the password, only a proof computed from it. The server still accepts a password from clients before 2.2.0, but new clients must not send one:

1. `POST salt` with `{"username":…}` returns `salt`.
2. Compute `proof` with scrypt. The password and the `salt` text are both UTF-8 input, N=32768, r=8, p=3, 32 bytes of output in lowercase hex.
3. `POST login` with `{"username":…,"proof":…}`. To create an account use `register`, with an optional invitation `code`. The person has to accept the terms and the privacy policy first.

See `Native/Links/src/password.rs`. An example to check against:

```
password  密码 secret1
salt      c2FsdC1vZi10aGUtYWNjb3VudC0wMTIzNDU2Nzg5YWI
proof     6925a9780bade6d50896b39193e4e5e6977d0b44351c6a2cc262c31fbec85b02
```

Changing the password sends `currentProof` and `newProof`. The reply contains `user` (`id`, `username`, `role`), and `mode` has to be `local`.

#### Browser sign-in

1. `POST device-login/start` with `{"deviceName":…}` returns `deviceCode`, `userCode`, `interval` and `expiresIn`.
2. Show `userCode`. The person enters and approves it in the user center of the website.
3. Every `interval` seconds, `POST device-login/poll` with `{"deviceCode":…}`. `status` is `pending`, `approved`, `denied` or `expired`.
4. Call `device-login/cancel` to give up.

#### Connection ticket

`POST tunnel/ticket`:

```json
{"installation":"…","name":"My iPhone","os":"iOS","clientVersion":"2.2.0","meshIPv6":true,"publicKey":"…"}
```

`os` is `macOS`, `iOS` or `iPadOS`. `publicKey` and `meshIPv6` have to be sent together. The reply contains `token`, `id`, `ip` and `mtu` (1280). A version that is too old gets 426 with `UPDATE_REQUIRED`.

Then open the WebSocket `/api/tunnel/socket` with `Authorization: Bearer <token>`. `hr_open` does this for you. Keep the ticket in memory. Never write it to disk or a log.

#### Other calls

| Purpose | Path |
| --- | --- |
| Account | `me`, `logout`, `settings`, `settings/general`, `logs` |
| Sign-in sessions | `sessions`, `sessions/{id}/revoke`, `sessions/revoke-others` |
| Devices | `devices`, `devices/{id}/edit`, `devices/{id}/block`, `tunnel/exit-peers?deviceId=` |
| Shares | `shares`, `received`, `shares/{id}/edit`, `shares/{id}/revoke`, `shares/{id}/leave`, `invitations/preview`, `invitations/accept` |
| Public links | `links/device` |
| Transfers | `peer` |
| Release note | `release-notice` |
| Settings asked for on the website | `tunnel/settings` |
| Subnets, app connectors, device lock, certificate | `tunnel/routes`, `tunnel/lock`, `tunnel/certificate` |

The checks in `Windows/client/src/api.rs` define the fields.

### Device identity and safety code

- Each account has one identity per device. The first line is a secret of 64 hex digits. Each further line is a known device: a 24-digit ID, a space and a 64-digit public key.
- Create it once with `hr_new_identity`, keep it in the Keychain and never send it. Only the result of `hr_public_key` goes into the ticket request.
- If `hr_public_key` returns -1, the identity is damaged. Tell the person. Do not silently make a new one, because the other devices would warn about a changed key.
- While connected, keep calling `hr_learned` and append each line to the stored identity.
- Show the safety code from `hr_safety` in the device details. A result of 1 means that the other key has changed and access has stopped. Call `hr_trust` only after the person has compared the code.

### Using the C interface

Make all calls on one serial queue of the extension. Only `hr_open` blocks, so run it on a worker.

1. `hr_open(origin, token, device_id, ip, identity, shared, exit_slot, &failure)`. `shared` is 1 to allow direct paths with other accounts. `exit_slot` is 0 for no exit node. On failure, `failure` is 1 to retry later and 2 to stop.
2. Get the descriptors with `hr_fd` (0 is the server connection, 1 is IPv4 UDP, 2 is IPv6 UDP) and watch them with a `DispatchSource`. They belong to Rust. Do not close them.
3. Call `hr_poll` when data is readable and also on a timer (Android uses one second). It returns the number of waiting packets, -1 for an error worth a retry, or -2 to stop.
4. After every `hr_poll`, take all packets with `hr_next` (a buffer of at least 1280 bytes) and pass them to `packetFlow`. Another `hr_poll` with packets left returns -1.
5. Pass packets read from `packetFlow` to `hr_submit`. They have 20 to 1280 bytes.
6. `hr_status` is the state of the exit node: 0 connecting, 1 relayed, 2 direct, 3 no answer for more than 6 seconds, -1 none selected.
7. `hr_paths` with `kind` 0 returns the devices with a direct path, 1 those of them on the local network, and 2 those relayed within the last 15 seconds.
8. Cancel the `DispatchSource`s first, then call `hr_close`.

Network settings: MTU 1280, private addresses `10.203.0.0/16` and `fd73:6861:6861::/48`. Take over the default route only when an exit node is selected. The server's address has to stay on the original network then.

### Transfers between devices

A pairing code has 16 characters. The server gets only a room number derived from it, and the content is encrypted with AES-256-GCM. The implementation and its tests are in `Native/src/pair.rs`. It needs the `pair` feature. `Native/Apple` does not export it yet, so an interface has to be added.

### Building the Apple library

```
rustup target add aarch64-apple-darwin x86_64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim
cargo build --release --locked --manifest-path Native/Apple/Cargo.toml --target aarch64-apple-ios
```

This creates `libhahascale_apple.a`. Do not merge the device and simulator libraries. Put them into an XCFramework separately.

### What is left to do

- The password proof: `Native/Apple` does not export it. Add a function that calls `password_proof` of `hahascale-links`.
- Interfaces for public links, transfers, in-app Ping and offering an exit node.
- The user interface, the Keychain, the Network Extension entitlement and signing.
- Verification on a real Mac, iPhone and iPad: switching between Wi-Fi and cellular, sleep and wake, memory, and access to and from Windows, Android and Linux.
