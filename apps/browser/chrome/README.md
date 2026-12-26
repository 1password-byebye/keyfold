# Keyfold for Chrome (Manifest V3)

Keyfold Chrome 扩展支持多账号选择、分步登录、6 位 TOTP 填写、强密码生成和登录信息保存。

## 使用顶部账号栏

- 点击登录框，网页顶部会显示匹配的账号和当前域名。点击 **填写** 使用推荐账号，或点账号名，账号栏会展开成列表，可选择其他账号。输入框旁的 Keyfold 图标可直接打开列表。方向键可在列表中选择，Enter 确认，Esc 关闭。
- 账号栏不带关闭按钮。在输入框里开始打字、点击页面其他位置或按 Esc，它就会收起。在同一个表单的登录框之间切换时，它会留在原处。
- 填写后，被写入的输入框会短暂着色，顶部显示一条确认。系统开启「减弱动态效果」时，所有过渡动画都会关闭。
- 同一表单中的用户名、密码和明确标记的验证码框可一次填写。分步登录时，每页都要点击确认。扩展不会代为提交表单。
- 在同一标签页、同一来源的后续密码页或验证码页，扩展会优先显示上一步选择的账号。这个提示只在后台内存里保留账号 ID 和来源，有效期最多两分钟，不改变默认账号。切换标签页不会带入另一个标签页的选择。
- 验证码页只列出配置了 TOTP 的账号。点击后实时取码，不会自动写入剪贴板。优先使用标准的 `autocomplete="one-time-code"` 或明确的 OTP/TOTP 字段。遇到无法识别的控件，可打开工具栏中的账号详情手动复制。

## 保存和更新登录信息

- 提交登录表单后，如果保险库里没有这个账号，网页右上角会询问是否保存。名称和用户名可以直接点击修改，按 Enter 或点 **保存** 确认。
- 账号已存在但密码不同时，提示会改为 **更新**。更新只替换密码，名称和用户名保持不变。
- 登录后页面通常会跳转。待保存的密码只留在扩展后台的内存里，跳转后的页面会继续显示这条提示，网页只收到名称、用户名和域名。保存的域名以提交时的页面为准。
- 点 **暂不** 或按 Esc 后，同一标签页不会再为这次登录询问。锁定保险库、关闭标签页，或提示离开屏幕两分钟后，待保存的密码会被丢弃。
- 保存失败时提示会保留，可以直接重试。

## 锁定和解锁

工具栏图标显示当前状态：

| 图标 | 含义 |
| --- | --- |
| 完整的 Keyfold 徽标 | 已解锁。角标显示当前网站的账号数 |
| 带锁的灰色徽标 | 保险库已锁定、桌面端没有运行或尚未连接。悬停可查看原因 |

- 锁定时打开扩展，或在网页登录框旁点 **解锁 Keyfold**，桌面端会弹出 Touch ID、Windows Hello 等系统验证。没有开启快速解锁时，桌面端会打开并等待输入主密码。也可以点 **用主密码解锁**。
- 扩展不接收主密码。解锁后会回到浏览器，继续显示账号。Chrome 127 或更新版本会重新打开扩展弹窗，旧版本需再点一次图标。
- 空闲自动锁定由桌面端统一计时。在扩展中的操作也会重新计时，到时两边一起锁定。时长在桌面端的 **身份与安全** 中修改。

## 连接桌面端

1. 安装 Keyfold 扩展。安装完成后会自动打开连接页，查找同一台电脑上的 Keyfold。也可以从浏览器工具栏重新打开扩展。
2. 打开并解锁桌面端。先安装扩展或先启动桌面端都可以。桌面端还没启动时，保留连接页即可。
3. 在扩展中输入桌面端显示的 **6 位连接码**，点 **连接**。连接码 2 分钟内有效，连续输错 3 次需等待 30 秒。只在 Keyfold 扩展中输入此码，切勿在普通网页上输入。连接时无需输入主密码或恢复密钥。
4. 以后只要桌面端运行，同一个浏览器配置会自动重连，锁定时可直接从扩展请求解锁。锁定、退出或关闭共享即停止访问。在桌面端的 **浏览器扩展** 页可以撤销授权。

当前使用桌面端随附的开发版。若还没装扩展，在桌面端选择 **浏览器扩展 → 浏览器名称 → 开始安装**，按指南加载选中的文件夹。Mac 上 Safari 使用系统自动填充。旧用户请保留原扩展和浏览器配置，更新桌面端与扩展文件后，在浏览器扩展管理页点一次 **重新加载**。已授权的配置会沿用原有授权。

### 导入原浏览器记录

如果旧版曾在浏览器中建立独立保险库，请保留原浏览器配置、扩展和扩展 ID。解锁要导入的桌面身份并连接后，点击 **导入这个浏览器以前保存的记录**，选择旧身份，输入旧浏览器保险库的主密码。这个密码只在导入页面使用。导入会保留原件，跳过重复项，报告成功、重复和失败数量。关闭插件弹窗会中断导入，重新操作可以跳过已导入的记录。请先核对桌面记录，再考虑卸载旧扩展。

## 本机通信和数据范围

- Windows 在启动时为当前用户准备 [Native Messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging) 配置，连接程序通过本机命名管道转发密文。手动指定的有效连接程序、关闭共享和移除注册的选择会被保留。
- Mac 保留已配置的 Native Messaging 和沙盒内的 Unix 套接字。没有可用配置时，扩展通过 [WebSocket](https://developer.chrome.com/docs/extensions/how-to/web-platform/websockets) 连接固定的 `127.0.0.1:42851`。桌面端只监听本机回环地址，并检查扩展来源和协议。此入口只处理 KFNM1 握手和加密消息，不提供 HTTP 密码接口。端口被占用时，可从 **浏览器扩展** 页按提示授予一次文件夹访问权限，启用备用连接。
- 桌面端为本次请求生成独立的随机连接码，和协议握手中兼容旧版的核对数字分开。双方用本次会话密钥和连接码计算配对密钥，分别验证对方的证明。扩展不会将连接码发给桌面端。请求被拒绝、过期、断开或桌面端锁定后失效。
- 插件与桌面端建立 KFNM1 会话，使用临时 P-256 密钥、HKDF-SHA-256 和 AES-256-GCM。两个方向使用独立密钥和递增序号。首次获准后，桌面端在 Windows DPAPI 或 Mac 钥匙串中保存配对密钥，插件在当前浏览器配置中保存不可导出的 CryptoKey。重连时双方用 HMAC 验证新会话，配对密钥不能用于解锁保险库。
- 页面只获取当前域名的候选账号信息。用户点击填充并通过域名检查后，桌面端仅返回当前步骤请求的用户名、密码或即时验证码。查看详情是插件弹窗中的单独操作。填入网页后，目标网页能读取这些字段。
- 连接中断时停止取用密码，写入操作不会在另一份保险库重试。原浏览器独立库仅作为用户主动导入的来源。

## 商店发布配置

两个桌面端均读取 [distribution.json](../distribution.json)。上架后填入经过核对的 32 位官方 ID 并重新构建桌面端。未配置的字段保留 `null`。

| 字段 | 用途 |
| --- | --- |
| `chromeWebStoreId` | Chrome、Brave、Chromium 直达 Chrome 网上应用店详情页。Edge 没有独立上架时也可使用此项。 |
| `edgeAddonsId` | Edge 优先直达 Microsoft Edge 加载项详情页。 |
| `unpackedKey` | 仅注入随桌面端提供的本地副本。请保留此公钥以稳定开发版扩展 ID，避免变更浏览器存储空间。 |

商店模式会跳过开发者模式和本地目录步骤。Windows 会按商店 ID 为各浏览器设置 Native Messaging 白名单。浏览器仍会要求用户确认，请勿将本地副本的 ID 当成商店 ID。不同 ID 对应的浏览器独立库彼此隔离，切换前应妥善保留原数据。

## 开发者安装

开发版桌面端自带 **Keyfold Debug** 扩展，ID、配对信息和连接通道都与正式版分开，只会连接开发版桌面端。从开发版的 **浏览器扩展** 页安装即可。

请为它新建一个浏览器配置（Profile）。两个扩展装在同一个配置里时，会在同一个网页上各自显示账号栏、询问保存，还会同时响应通行密钥请求，真实密码可能被存进开发版。扩展弹窗顶部会显示 **Keyfold Debug**，方便区分。

直接加载仓库中的 `apps/browser/chrome` 会得到正式版扩展。调试扩展脚本时，修改后重新构建桌面端，再在扩展管理页点 **重新加载**。Windows 需要再点一次 **开始安装**，更新已释放的文件。

Mac 请使用 Xcode 构建 KeyfoldMac，并从应用内安装随包提供的扩展。使用内置扩展的稳定 ID 自动连接，无需写入浏览器设置目录。仓库里的 Rust 宿主安装脚本适用于 Windows 客户端及其开发预览版，无法连接到 Swift 版 Mac 客户端。

Windows 开发者可以从源码加载扩展，并通过桌面端高级设置注册对应的扩展 ID。若将来改用商店版，旧浏览器数据应先通过原扩展导入桌面端。

## 扩展权限最小化说明（Manifest V3）

- `nativeMessaging`：使用本机连接程序与桌面端建立加密会话。
- `activeTab`：仅在用户点击扩展图标时校验当前活动标签页的精确 HTTPS 域名，并用于「扫当前网页二维码」时在内存中截取当前可见页离线识别 TOTP 二维码（不申请 `<all_urls>` 广域主机权限）。
- `clipboardRead` / `clipboardWrite`：仅在用户主动点击「读剪贴板（文字/图片）」时离线读取 TOTP 密钥或二维码截图，以及复制密码/验证码。
- `storage`：保存连接桌面端用的配对信息，以及升级前留下的浏览器加密记录。不保存密码明文。

## 本地登录回归测试

在 macOS 上从仓库根目录运行。测试会构建 Windows 桌面端的 macOS 预览版，并加载它释放的扩展与 Native Messaging 组件。测试覆盖首次拒绝、输错连接码、授权、自动重连、锁定、从网页和弹窗请求解锁、工具栏图标、空闲锁定和关闭桌面端。其中空闲锁定会实际等待约 2 分钟。需要可用的 `sandbox-exec`、Rust 和 Node.js 22 或更新版本。

```sh
cargo build --manifest-path core/Cargo.toml -p keyfold-native-host --release --locked
KEYFOLD_BUNDLED_HOST="$PWD/core/target/release/keyfold-native-host" cargo build --manifest-path apps/windows/Cargo.toml --release --locked
npm install --prefix dist/verification/extension --no-save --no-package-lock playwright@1.66.0
dist/verification/extension/node_modules/.bin/playwright install chromium
NODE_PATH="$PWD/dist/verification/extension/node_modules" node apps/browser/chrome/tests/e2e_autofill_test.mjs
```

测试在随机回环端口启动临时登录服务，为同一站点创建三个虚构账号。服务端独立计算当前 TOTP，按顺序校验每页提交。覆盖同页、两种两页流程、三页流程、未配置 TOTP、过期重试、账号切换、标签页隔离、域名不符和锁库。还会手动登录保险库里没有的账号，确认跳转后出现保存提示，保存、更新密码后能填回并通过校验，拒绝后不再询问。脚本会等待真实的换码周期，结束后清理浏览器配置、测试保险库和服务。可设置 `KEYFOLD_TEST_SCREENSHOTS` 指定截图输出目录。

### Mac 原生端回归

在仓库根目录使用同一份 Playwright 安装。此测试专用的未签名构建使用临时目录、测试钥匙串替身和随机测试保险库。它会启动真实的 Chromium、随包扩展和 Mac 连接进程，测试无配置自动发现、回环地址限制、网页拒绝、连接码验证、重连、旧库导入、填充与撤销授权。实际钥匙串权限仍需在签名版本上确认。

```sh
xcodebuild -project apps/apple/Keyfold.xcodeproj -scheme KeyfoldMac -configuration Debug \
  -destination 'platform=macOS,arch=arm64' -derivedDataPath "$PWD/dist/verification/mac" \
  CODE_SIGNING_ALLOWED=NO build
KEYFOLD_TEST_MAC_APP="$PWD/dist/verification/mac/Build/Products/Debug/KeyfoldMac.app" \
  NODE_PATH="$PWD/dist/verification/extension/node_modules" \
  swift test --package-path apps/apple --filter macBrowser
```
