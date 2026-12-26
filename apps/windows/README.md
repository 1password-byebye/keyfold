# Keyfold for Windows

原生 Rust 驱动的 Windows 桌面端密码管理器（参考 macOS 端完整三栏工作台与 21 号靛蓝设计语言），直接复用共享抗量子密码核心（`core/crypto` + `core/sync`），与 iOS、macOS、Android、群晖套件及 Chrome/Edge 扩展 100% 协议互通。

## 完整功能一览（对标 macOS 端 + Windows 专属安全增强）

- 点击左栏底部的「设置」或按 `Ctrl+,` 打开**[设置](../../docs/product.md#桌面快捷键)**，在主窗口管理使用偏好、同步与安全、扩展与迁移。可为锁定、快速搜索、显示窗口和打开设置指定全局快捷键。
- **多身份隔离保险库**：独立随机 `VaultRootKey` + 256-bit Secret Key（Windows DPAPI `KFDP1` 当前用户绑定保护）+ Argon2id 64 MiB + `KFW1` 封装；切换身份或锁定立即清零内存密钥；支持修改主密码与 14 组离线应急卡（`KF1-...`）恢复。
- **5 类结构化凭据 + 8 类自定义字段**：
  - 网站登录（精确域名多账号聚合、默认填充账号、防重名保护）
  - API 密钥 / AK-SK（一键复制 `export` 环境变量）
  - 服务器 / SSH（默认隐藏 PEM 私钥、一键复制 `ssh` 命令）
  - 数据库（PostgreSQL / MySQL / Redis / MongoDB 一键复制 DSN）
  - 安全笔记（`.env` / PEM / JSON / YAML / 文本多行加密正文）
  - 8 类自定义字段（安全问题、密码、RFC 6238 动态验证码 TOTP、文本、网址、邮箱、电话、地址）与折叠分组 + Rust CSPRNG 密码/词组生成器。
- **Windows 安全剪贴板**：复制密码/AK/SSH 私钥时自动写入 `ExcludeClipboardContentFromMonitorProcessing`、`CanIncludeInClipboardHistory = 0`、`CanUploadToCloudClipboard = 0`（屏蔽 Windows 10/11 `Win+V` 剪贴板历史与云同步），45 秒后校验序列号自动清空。
- **双通道端到端加密同步**：
  - **局域网直连（`KFS1` TCP）**：与 macOS / iOS / Android 字节级互通，支持检查点双向核验。
  - **面对面 X-Wing HPKE（ML-KEM-768 + X25519）配对**：3 分钟单次会话 + 跨端一致的 6 组指纹核对。
  - **群晖 / 自建 `keyfold-syncd` 中心**：盲密文同步、私网/VPN 安全分级、诚实标注「未独立核验」、历史缺口（`MissingParent`）自动暂停。
  - **双父并发冲突合并工作台**：并排比对离线分支并写入真实 2-parent merge 密文对象收敛至 `SingleHead`。
- **Windows Chrome / Edge / Brave 加密桥接（零 localhost 端口暴露）**：
  - 桌面端内置每用户隔离 **Windows 命名管道 (`\\.\pipe\keyfold-desktop-v1-<user>`, `PIPE_REJECT_REMOTE_CLIENTS`)**，采用 `KFNM1`（ECDH P-256 + HKDF-SHA-256 + AES-256-GCM + 6 位 SAS + 单调递增 64-bit 序号）与 `keyfold-native-host.exe` 通讯。
  - 开启「允许 Chrome 扩展共享桌面已解锁会话」后，在 Windows 桌面端解锁一次即可在 Chrome / Edge 直接自动填充；点击锁定立即同步锁定浏览器。锁定时可从扩展请求 Windows Hello 或主密码解锁，桌面端与浏览器共用一个空闲计时。
  - 桌面端关闭时停止访问。连接组件只转发加密消息，不会直接读取密码库。每个浏览器配置首次连接时，需要在扩展中输入桌面端显示的 6 位连接码，之后可自动重连。
  - 从左栏进入 **设置 → 浏览器扩展**，选择 Google Chrome、Microsoft Edge、Brave 或 Chromium。桌面端启动时自动为当前用户配置连接，无需管理员权限。

## 安装浏览器扩展

1. 运行 `keyfold-windows.exe`，解锁后点 **安装浏览器扩展**。在中间栏选择浏览器，再点 **开始安装**。
2. 在打开的本地指南中复制扩展页地址，新建标签页粘贴并打开。开启 **开发者模式**，将资源管理器选中的 **Keyfold** 文件夹拖入扩展页并按提示确认。无法拖放时，选择 **加载已解压的扩展程序**，粘贴指南提供的文件夹路径。
3. 安装后会自动打开连接页。解锁电脑上的 Keyfold，在扩展中输入桌面端显示的 **6 位连接码**。保留原有扩展，旧记录可通过插件中的[导入入口](../browser/chrome/README.md)复制到桌面端。在 **浏览器扩展** 中可关闭共享或撤销授权。

单文件发布版包含插件和连接组件。点击安装后，Keyfold 在 `%LOCALAPPDATA%\Keyfold\browser` 准备内置扩展和离线指南。连接组件和各浏览器的配置保存在 `native-host` 中。使用期间请保留这些目录。高级设置用于手动注册自定义 ID 或移除全部连接注册。卸载扩展请在对应浏览器中操作。

## 构建与运行（Windows 10 / 11）

```powershell
# 1. 构建单文件桌面端及可选的开发工具
.\scripts\build-windows.ps1

# 2. 运行桌面端
.\dist\windows\keyfold-windows.exe
```

日常开发请加 `-Dev`，输出到 `dist\windows-debug`。开发版的窗口标题是 **Keyfold Debug for Windows**，[数据、扩展和命令行都与正式版分开](../../docs/architecture.md#开发版与正式版)，可以同时运行。不加 `-Dev` 的构建会打开正式版数据。

```powershell
.\scripts\build-windows.ps1 -Dev
.\dist\windows-debug\keyfold-windows.exe
```

构建会把 [Keyfold 多尺寸图标](keyfold.ico) 嵌入主程序。在 Windows 上使用 Windows SDK 的资源编译器。交叉编译 GNU 目标时，请安装对应架构的 MinGW `windres`，也可通过 `RC` 指定资源编译器。若在 Apple Silicon 上使用 LLVM 构建 x64 版本，需为 `llvm-windres` 指定 `--target=pe-x86-64`。

单独运行 `cargo build` 时不会自动编译连接组件。可将 `keyfold-native-host.exe` 放在主程序旁，或在构建时将 `KEYFOLD_BUNDLED_HOST` 指向对应架构的组件文件。上架后的切换方式见[扩展发布配置](../browser/chrome/README.md#商店发布配置)。
