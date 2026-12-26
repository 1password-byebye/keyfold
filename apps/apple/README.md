# Keyfold Apple (iOS / iPadOS / macOS)

基于 Swift 6、SwiftUI 与 Rust 共享密码核心（`core/crypto` + `core/sync` + `core/ffi`）构建。

## 模块结构

- `Frameworks/KeyfoldCoreFFI.xcframework`：由 [scripts/build-apple-core.sh](../../scripts/build-apple-core.sh) 编译的跨架构 Rust 静态库（`macos-arm64`、`ios-arm64`、`ios-arm64-simulator`）。
- `Sources/KeyfoldTransport/`：密文传输接口 `CiphertextTransport`、长度与 SHA-256 摘要校验。
- `Sources/KeyfoldCore/`：Swift 6 薄适配与安全封装层，包含 `RustCryptoCore`（Argon2id / HKDF / AES-256-GCM / X-Wing HPKE / ML-DSA-65 / `KFS1` 帧协议编解码 / 密码生成 / TOTP）、`RustSyncHistory`、`SyncEngine`（5 步端到端认证同步、并发冲突保留与双父合并、`MissingParent` 暂停保护）、`LANPeerSyncServer` / `LANPeerTransport`（Bonjour `_keyfold._tcp` + `Network.framework`）、`SynologyHubClient`、`AppleKeychainStore`、`DeviceP256Signer`、`EncryptedVaultStorage` 与多身份控制器 `VaultController`。
- `Sources/KeyfoldUI/`：采用 **Indigo 21（21 号靛蓝）**视觉体系、[冰瓷白指纹锁孔徽标](../../brand/)与原色本地平台图标构建的双平台 SwiftUI 界面，同时提供 iOS 移动端壳（`KeyfoldRootView` + 底部浮动磨砂底栏）、macOS 原生三栏桌面壳（`KeyfoldMacRootView` + 并排双父冲突合并工作台 + 双通道同步中心 + 45 秒临时剪贴板自动清空）与双端 AutoFill 扩展界面（`AutoFillProviderView`）。
- `Keyfold.xcodeproj`（由 `project.yml` 通过 `xcodegen` 生成）：统一 Apple 双端工程，内置 `KeyfoldiOS`（含真钥匙串测试 `KeyfoldiOSTests`）与 `KeyfoldMac` 两个 Target，在 Xcode 顶部直接切换 Scheme 即可在 iOS 与 macOS 间一键运行调试。
- `KeyfoldiOS/App/`：iPhone / iPad 入口与权限配置。
- `KeyfoldMac/App/` 提供原生三栏桌面端入口、权限配置和局域网直连监听。点击左栏底部的「设置」或按 `⌘,` 打开[设置](../../docs/product.md#桌面快捷键)，在主窗口管理使用偏好、同步与安全、扩展与迁移。

## Mac 浏览器扩展

打开 **浏览器扩展**。Safari 可直接开启系统自动填充。Chrome、Edge、Brave 或 Chromium 用户请选择对应的浏览器并点 **开始安装**。按内置指南加载访达选中的扩展文件夹。

扩展安装后会自动查找本机的 Keyfold。解锁桌面端，把 Mac 上显示的 **6 位连接码** 输入扩展。保持 Keyfold 运行，以后会自动连接，锁定时可从扩展请求 Touch ID 或主密码解锁。浏览器连接和密码填充均在本机完成。升级用户请保留原扩展，按[连接与旧数据导入说明](../browser/chrome/README.md)操作。

## 构建与测试

在 Apple 芯片 Mac 上选择 `KeyfoldMac` 和 `My Mac`，按 `⌘R` 启动。iOS 和 macOS 的主应用与 AutoFill 扩展在 Run（`Debug`）和 Profile（`Release`）时使用自动开发签名。只有 Archive 使用 `AppStore` 配置和对应的发布描述文件。

Run 使用[独立的开发版标识和数据](../../docs/architecture.md#开发版与正式版)，应用显示为 **Keyfold Debug**，首次启动是空的。Profile 和 Archive 使用正式版标识，会打开真实数据。首次运行时需要登录开发者账号，由 Xcode 为 `app.keyfold.debug` 和 `app.keyfold.debug.autofill` 创建描述文件，iOS 还会登记 `group.app.keyfold.debug`。

请在 `project.yml` 中按配置修改签名，避免在 Xcode 的 All 选项下将发布描述文件应用到调试构建。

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
