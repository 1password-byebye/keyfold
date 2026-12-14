# Keyfold for Chrome (Manifest V3)

Keyfold Chrome 扩展提供类似 1Password 的浏览器内联自动填充、强密码生成、智能登录捕获（保存/更新）与实时 6 位 TOTP 验证码，同时围绕**端到端通讯安全**与**防页面劫持隔离**进行深度加固。

## 通讯与隔离安全架构

1. **Chrome ↔ 本地 Rust 核心端到端加密隧道（`KFNM1`）**：
   - 使用 Chrome 原生 `Native Messaging` 匿名标准输入/输出管道连接本地零 `unsafe` Rust 宿主进程（[`core/native-host`](../../../core/native-host/)），**绝不在 `localhost` 开放任何 HTTP/WebSocket 端口**，彻底杜绝 DNS Rebinding 与本机恶意进程探测。
   - 在 OS 管道之上额外建立 **Ephemeral ECDH P-256 + HKDF-SHA-256 + AES-256-GCM** 双向加密隧道（前向保密），双向独立计算 6 位会话核对码（SAS），并在每帧 AES-GCM AAD 中绑定**严格单调递增 64-bit 序号**（重放、乱序或篡改立即熔断隧道并自动锁定保险库）。
   - 直接复用共享 Rust 核心 `keyfold-crypto`（64 MiB `Argon2id`、`KFW1`、`KFR1`、`RFC 6238 TOTP`、`CSPRNG`）与 `keyfold-sync` 历史状态机，零明文磁盘格式与 macOS / iOS / Android / 群晖同步中心完全互通。
2. **源站权威校验与防钓鱼**：
   - 内容脚本永远不具备域名裁决权；Background Service Worker 直接从 Chrome 可信的 `sender.tab.url` 与 `sender.url` 校验源站。
   - 强制 **HTTPS 精确域名全等匹配**（拒绝非 HTTPS 明文页、阻断跨源 `<iframe>`、阻断 Punycode `xn--` 与非 ASCII 同形字钓鱼域名）。
3. **Closed Shadow DOM 与防脚本劫持**：
   - 网页内的 21 号靛蓝锁孔图标、账号下拉选择器与右上角「保存/更新密码」卡片均渲染于 **`attachShadow({ mode: 'closed' })`**，网页 JS 无法窥探或修改。
   - **禁止页面加载静默自动填充**；内容脚本列表仅接收非敏感元数据，实际密码与 TOTP 仅在校验 `event.isTrusted === true` 真实用户点击后下发并填充。
4. **即装即用的零明文本地加密回退**：
   - 未安装 Native Host 时自动启用 Web Crypto（`PBKDF2-SHA-256` 600,000 轮 + `AES-256-GCM`）浏览器本地零明文模式，解密状态仅存内存并支持定时空闲自动锁定。

## 加载与安装本地加密桥接

1. 打开 Chrome 访问 `chrome://extensions/`，开启右上角 **开发者模式**。
2. 点击 **加载已解压的扩展程序**，选择目录 `apps/browser/chrome/`，记下生成的 32 位扩展 ID。
3. （推荐）安装本地 Rust `keyfold-native-host`，与桌面端共享加密保险库并启用 `KFNM1` 隧道：
   - macOS / Linux：
     ```bash
     ./scripts/install-chrome-native-host.sh <你的32位Chrome扩展ID>
     ```
   - Windows (PowerShell)：
     ```powershell
     .\scripts\install-chrome-native-host.ps1 <你的32位Chrome扩展ID>
     ```
4. 回到 `chrome://extensions/` 点击刷新扩展即可看到顶栏显示 `🔐 Rust Native Host · KFNM1`。

## 扩展权限最小化说明（Manifest V3）

- `nativeMessaging`：与本地 Rust `keyfold-native-host` 建立零端口 `KFNM1` 加密管道。
- `activeTab`：仅在用户点击扩展图标时校验当前活动标签页的精确 HTTPS 域名，并用于「扫当前网页二维码」时在内存中截取当前可见页离线识别 TOTP 二维码（不申请 `<all_urls>` 广域主机权限）。
- `clipboardRead` / `clipboardWrite`：仅在用户主动点击「读剪贴板（文字/图片）」时离线读取 TOTP 密钥或二维码截图，以及复制密码/验证码。
- `storage` / `alarms`：仅保存无明文的加密密文块与空闲自动锁定定时器。
