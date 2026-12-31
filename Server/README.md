# 服务器核心代码 / Server core

[中文](#中文) · [English](#english)

## 中文

这里是服务器中处理用户连接、互传、密码和注销的代码，供你检查。它不是完整的服务器，不能单独启动。管理后台、注册限制、公开链接和部署脚本没有公开。

代码取自 2.2.0。服务器能看到什么，见 [隐私说明](../docs/PRIVACY.md)。

| 文件 | 作用 | 与服务器源代码的关系 |
| --- | --- | --- |
| `secure.mjs` | 分发公钥和访问规则，转发加密数据 | 源文件原样 |
| `tunnel.mjs` | 连接票据、组网地址、设备接入，以及 2.0 之前客户端的转发 | 源文件原样 |
| `tunnel-wire.mjs` | WebSocket 数据格式 | 源文件原样 |
| `direct.mjs` | 帮助设备直连 | 源文件原样 |
| `peers.mjs` | 用配对码互传文字和文件 | 源文件原样 |
| `account.mjs` | 注销和 30 天后删除 | 源文件原样 |
| `password.mjs` | 检查和保存密码证明 | 从较大的文件中摘出 |
| `password-page.mjs` | 网页计算密码证明 | 只替换了一行翻译函数的引用 |

### 从哪里看起

- 中继能不能读取内容：`secure.mjs` 的 `forward`。它只检查长度和编号，改写发送者编号，然后转发。
- 服务器保存什么密码信息：`password.mjs` 的 `seal`。
- 文件是否写入硬盘：`peers.mjs` 的 `rooms`，它只是内存中的一个 Map。
- 票据能否重复使用：`tunnel.mjs` 的 `upgrade`，读取后立即删除。

### 测试

需要 Node.js 24 或更新，不需要安装其他组件：

```
cd Server
node --test
```

部分测试是为这份公开代码写的，用简单的替身代替数据库中的其他部分。

### 局限

公开代码不能证明服务器运行的就是它。端到端加密不依赖这一点：私钥只在你的设备上，加密由开源的客户端完成。请核对安全码，确认公钥没有被调换。

## English

This is the server code that handles connections, transfers, passwords and closing an account, published for inspection. It is not a complete server and does not start on its own. The admin pages, registration limits, public links and deployment scripts are not published.

The code is from 2.2.0. The [privacy notes](../docs/PRIVACY.md) list what the server can see.

| File | Purpose | Compared with the server source |
| --- | --- | --- |
| `secure.mjs` | Hands out public keys and access rules, relays encrypted data | Source file, unchanged |
| `tunnel.mjs` | Connection tickets, private addresses, device connections, and relaying for clients before 2.0 | Source file, unchanged |
| `tunnel-wire.mjs` | WebSocket framing | Source file, unchanged |
| `direct.mjs` | Helps devices to connect directly | Source file, unchanged |
| `peers.mjs` | Sends text and files with a pairing code | Source file, unchanged |
| `account.mjs` | Closes an account and erases it after 30 days | Source file, unchanged |
| `password.mjs` | Checks and stores the password proof | Taken out of a larger file |
| `password-page.mjs` | Computes the password proof in the web page | Only the line that imports the translation function differs |

### Where to look

- Whether the relay can read content: `forward` in `secure.mjs`. It checks only the length and the number, replaces the number of the sender and passes the data on.
- What is stored for a password: `seal` in `password.mjs`.
- Whether files are written to disk: `rooms` in `peers.mjs`, which is just a Map in memory.
- Whether a ticket works twice: `upgrade` in `tunnel.mjs` deletes it as soon as it is read.

### Tests

You need Node.js 24 or later and nothing else:

```
cd Server
node --test
```

Some tests were written for this published part and replace the rest of the database with simple stand-ins.

### Limits

Published code cannot prove that the server runs it. End-to-end encryption does not depend on that: the private keys stay on your devices, and the open-source clients do the encryption. Compare safety codes to make sure that no public key was replaced.
