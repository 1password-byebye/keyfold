# Keyfold for Chrome (Manifest V3)

Keyfold Chrome 扩展支持多账号选择、分步登录、6 位 TOTP 填写、强密码生成和登录信息保存。

## 使用顶部账号栏

- 点击登录框，网页顶部会显示匹配的账号和当前域名。点击 **填写** 使用推荐账号，或点账号名展开列表，选择其他账号。输入框旁的 Keyfold 图标可直接打开列表。方向键可在列表中选择，Enter 确认，Esc 关闭。
- 同一表单中的用户名、密码和明确标记的验证码框可一次填写。分步登录时，每页都要点击确认。扩展不会代为提交表单。
- 在同一标签页、同一来源的后续密码页或验证码页，扩展会优先显示上一步选择的账号。这个提示只在后台内存里保留账号 ID 和来源，有效期最多两分钟，不改变默认账号。切换标签页不会带入另一个标签页的选择。
- 验证码页只列出配置了 TOTP 的账号。点击后实时取码，不会自动写入剪贴板。优先使用标准的 `autocomplete="one-time-code"` 或明确的 OTP/TOTP 字段。遇到无法识别的控件，可打开工具栏中的账号详情手动复制。

## 通讯与隔离安全架构

1. **Chrome ↔ 本地 Rust 核心端到端加密隧道（`KFNM1`）**：
   - 使用 Chrome 原生 `Native Messaging` 匿名标准输入/输出管道连接本地零 `unsafe` Rust 宿主进程（[`core/native-host`](../../../core/native-host/)），**绝不在 `localhost` 开放任何 HTTP/WebSocket 端口**，彻底杜绝 DNS Rebinding 与本机恶意进程探测。
   - 在 OS 管道之上额外建立 **Ephemeral ECDH P-256 + HKDF-SHA-256 + AES-256-GCM** 双向加密隧道（前向保密），双向独立计算 6 位会话核对码（SAS），并在每帧 AES-GCM AAD 中绑定**严格单调递增 64-bit 序号**（重放、乱序或篡改立即熔断隧道并自动锁定保险库）。
   - 直接复用共享 Rust 核心 `keyfold-crypto`（64 MiB `Argon2id`、`KFW1`、`KFR1`、`RFC 6238 TOTP`、`CSPRNG`）与 `keyfold-sync` 历史状态机，零明文磁盘格式与 macOS / iOS / Android / 群晖同步中心完全互通。
2. **源站权威校验与防钓鱼**：
   - 内容脚本永远不具备域名裁决权；Background Service Worker 直接从 Chrome 可信的 `sender.tab.url` 与 `sender.url` 校验源站。
   - 按完整域名匹配 HTTPS 页面。仅为本地开发允许 `http://127.0.0.1` 和 `http://localhost`，这两个主机名分别匹配。扩展不会向跨源 iframe 填写凭据。
3. **Closed Shadow DOM 与防脚本劫持**：
   - 输入框旁的图标、顶部账号栏与保存提示均渲染在 `attachShadow({ mode: 'closed' })` 中。填写后，目标网页可读取表单中的值。
   - **禁止页面加载静默自动填充**；内容脚本列表仅接收非敏感元数据，实际密码与 TOTP 仅在校验 `event.isTrusted === true` 真实用户点击后下发并填充。
4. **即装即用的零明文本地加密回退**：
   - 未安装 Native Host 时自动启用 Web Crypto（`PBKDF2-SHA-256` 600,000 轮 + `AES-256-GCM`）浏览器本地零明文模式，解密状态仅存内存并支持定时空闲自动锁定。

## 从桌面端安装

- **Windows** 解锁后打开 **浏览器扩展**，选择浏览器并点击 **开始安装**。桌面端会准备内置扩展，为所选浏览器注册连接组件，并打开离线指南和选中扩展文件夹的资源管理器窗口。参见 [Windows 安装步骤](../../windows/README.md#安装浏览器扩展)。
- **macOS** 在侧栏选择 **浏览器扩展**。Safari 可直接启用系统自动填充。Chrome、Edge、Brave 和 Chromium 可打开内置安装指南，访达会选中应用包内的扩展文件夹。此扩展默认使用独立的浏览器保险库，无法直接读取 Mac 应用的钥匙串。
- 未发布到商店时，按指南打开浏览器扩展页，开启开发者模式并拖入选中的 **Keyfold** 文件夹。若浏览器禁用开发者模式，需等待商店版本或联系设备管理员。不要通过搜索同名产品安装扩展。

## 商店发布配置

两个桌面端均读取 [distribution.json](../distribution.json)。上架后填入经过核对的 32 位官方 ID 并重新构建桌面端。未配置的字段保留 `null`。

| 字段 | 用途 |
| --- | --- |
| `chromeWebStoreId` | Chrome、Brave、Chromium 直达 Chrome 网上应用店详情页。Edge 没有独立上架时也可使用此项。 |
| `edgeAddonsId` | Edge 优先直达 Microsoft Edge 加载项详情页。 |
| `unpackedKey` | 仅注入随桌面端提供的本地副本。请保留此公钥以稳定开发版扩展 ID，避免变更浏览器存储空间。 |

商店模式会跳过开发者模式和本地目录步骤。Windows 会按商店 ID 配置所选浏览器的 Native Messaging 白名单。浏览器仍会要求用户确认，请勿将本地副本的 ID 当成商店 ID。不同 ID 对应的浏览器独立库彼此隔离，切换前应妥善保留原数据。

## 开发者从源码加载与手动注册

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

## 本地登录回归测试

在 macOS 上从仓库根目录运行。测试会构建 Windows 桌面端的 macOS 预览版，并加载它释放的扩展与 Native Messaging 组件。需要可用的 `sandbox-exec`、Rust 和 Node.js 22 或更新版本。

```sh
cargo build --manifest-path core/Cargo.toml -p keyfold-native-host --release --locked
KEYFOLD_BUNDLED_HOST="$PWD/core/target/release/keyfold-native-host" cargo build --manifest-path apps/windows/Cargo.toml --release --locked
npm install --prefix dist/verification/extension --no-save --no-package-lock playwright@1.66.0
dist/verification/extension/node_modules/.bin/playwright install chromium
NODE_PATH="$PWD/dist/verification/extension/node_modules" node apps/browser/chrome/tests/e2e_autofill_test.mjs
```

测试在随机回环端口启动临时登录服务，为同一站点创建三个虚构账号。服务端独立计算当前 TOTP，按顺序校验每页提交。覆盖同页、两种两页流程、三页流程、未配置 TOTP、过期重试、账号切换、标签页隔离、域名不符和锁库。脚本会等待真实的换码周期，结束后清理浏览器配置、测试保险库和服务。可设置 `KEYFOLD_TEST_SCREENSHOTS` 指定截图输出目录。
