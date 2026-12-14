# Keyfold for Windows

原生 Rust 驱动的 Windows 桌面端密码管理器（参考 macOS 端完整三栏工作台与 21 号靛蓝设计语言），直接复用共享抗量子密码核心（`core/crypto` + `core/sync`），与 iOS、macOS、Android、群晖套件及 Chrome/Edge 扩展 100% 协议互通。

## 完整功能一览（对标 macOS 端 + Windows 专属安全增强）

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
  - 开启「允许 Chrome 扩展共享桌面已解锁会话」后，在 Windows 桌面端解锁一次即可在 Chrome / Edge 直接自动填充；点击锁定立即同步锁定浏览器。
  - 桌面端关闭时，`keyfold-native-host.exe` 自动回退直读 `%LOCALAPPDATA%\Keyfold`（共享同一 DPAPI Secret Key 与 `.kfobj` 密文目录，支持热重载）。
  - 桌面端内置 **HKCU 注册表一键注册/卸载**（无需管理员权限），支持 Google Chrome、Microsoft Edge、Brave、Chromium。

## 构建与运行（Windows 10 / 11）

```powershell
# 1. 一键构建便携包（输出至 dist\windows\）
.\scripts\build-windows.ps1

# 2. 运行桌面端
.\dist\windows\keyfold-windows.exe

# 3. 注册 Chrome / Edge Native Messaging Host（或在桌面端「Chrome 浏览器桥接」面板一键注册）
.\scripts\install-chrome-native-host.ps1 <YOUR_32_CHAR_EXTENSION_ID>
```
