# Keyfold Apple (iOS / iPadOS / macOS)

基于 Swift 6、SwiftUI 与 Rust 共享密码核心（`core/crypto` + `core/sync` + `core/ffi`）构建。

## 模块结构

- `Frameworks/KeyfoldCoreFFI.xcframework`：由 [scripts/build-apple-core.sh](../../scripts/build-apple-core.sh) 编译的跨架构 Rust 静态库（`macos-arm64`、`ios-arm64`、`ios-arm64-simulator`）。
- `Sources/KeyfoldTransport/`：密文传输接口 `CiphertextTransport`、长度与 SHA-256 摘要校验。
- `Sources/KeyfoldCore/`：Swift 6 薄适配与安全封装层，包含 `RustCryptoCore`（Argon2id / HKDF / AES-256-GCM / X-Wing HPKE / ML-DSA-65 / `KFS1` 帧协议编解码 / 密码生成 / TOTP）、`RustSyncHistory`、`SyncEngine`（5 步端到端认证同步、并发冲突保留与双父合并、`MissingParent` 暂停保护）、`LANPeerSyncServer` / `LANPeerTransport`（Bonjour `_keyfold._tcp` + `Network.framework`）、`SynologyHubClient`、`AppleKeychainStore`、`DeviceP256Signer`、`EncryptedVaultStorage` 与多身份控制器 `VaultController`。
- `Sources/KeyfoldUI/`：采用 **Indigo 21（21 号靛蓝）**视觉体系、[冰瓷白指纹锁孔徽标](../../brand/)与原色本地平台图标构建的双平台 SwiftUI 界面，同时提供 iOS 移动端壳（`KeyfoldRootView` + 底部浮动磨砂底栏）、macOS 原生三栏桌面壳（`KeyfoldMacRootView` + 并排双父冲突合并工作台 + 双通道同步中心 + 45 秒临时剪贴板自动清空）与双端 AutoFill 扩展界面（`AutoFillProviderView`）。
- `Keyfold.xcodeproj`（由 `project.yml` 通过 `xcodegen` 生成）：统一 Apple 双端工程，内置 `KeyfoldiOS`（含真钥匙串测试 `KeyfoldiOSTests`）与 `KeyfoldMac` 两个 Target，在 Xcode 顶部直接切换 Scheme 即可在 iOS 与 macOS 间一键运行调试。
- `KeyfoldiOS/App/`：iPhone / iPad 入口与权限配置。
- `KeyfoldMac/App/`：macOS 原生三栏桌面端入口与权限配置（支持快捷键 `⌘N` / `⌘L` / `⌘⇧S` 与局域网直连监听）。

## Mac 浏览器扩展

在主窗口侧栏选择 **浏览器扩展**。Safari 通过系统自动填充使用 Mac 保险库。选择 Chrome、Edge、Brave 或 Chromium 后，点击 **开始安装**，浏览器打开离线指南，访达会选中随应用提供的 Keyfold 扩展文件夹。无法拖放时，可在浏览器选择加载已解压的扩展程序，按 `⌘⇧G` 粘贴已复制的文件夹路径。

Chromium 系扩展默认使用独立的浏览器保险库。此入口不会修改其他应用的配置目录，也不会自动共享 Mac 钥匙串。Xcode 只为 KeyfoldMac 主应用打包内置扩展。商店链接见[扩展发布配置](../browser/chrome/README.md#商店发布配置)。

## 构建与测试

在 Apple 芯片 Mac 上选择 `KeyfoldMac` 和 `My Mac`，按 `⌘R` 启动。iOS 和 macOS 的主应用与 AutoFill 扩展在 Run（`Debug`）和 Profile（`Release`）时使用自动开发签名。只有 Archive 使用 `AppStore` 配置和对应的发布描述文件。请在 `project.yml` 中按配置修改签名，避免在 Xcode 的 All 选项下将发布描述文件应用到调试构建。

```sh
# 1. 从 Rust 源码重新编译 Apple 全架构 XCFramework（修改 core/ 后执行）
../../scripts/build-apple-core.sh

# 2. 运行全部 Swift 单元测试（含 Rust <-> Apple CryptoKit X-Wing HPKE 与 ML-DSA-65 双向互操作测试）
swift test

# 3. 重新生成统一工程并分别构建 macOS / iOS 目标
xcodegen generate
xcodebuild -project Keyfold.xcodeproj -scheme KeyfoldMac -sdk macosx -destination 'platform=macOS,arch=arm64' build
xcodebuild -project Keyfold.xcodeproj -scheme KeyfoldiOS -sdk iphonesimulator -destination 'generic/platform=iOS Simulator' ARCHS=arm64 ONLY_ACTIVE_ARCH=YES CODE_SIGNING_ALLOWED=NO build
```

> 安全提示：当前工程已接入真实 Rust 加密核心与多身份零明文落盘，但尚未完成真实局域网对等协议帧传输、系统自动填充扩展目标（Credential Provider Extension）以及独立安全审计。上线前请仅使用测试数据，勿存入真实生产密码。
