# Keyfold Apple (iOS / iPadOS / macOS)

基于 Swift 6、SwiftUI 与 Rust 共享密码核心（`core/crypto` + `core/sync` + `core/ffi`）构建。

## 模块结构

- `Frameworks/KeyfoldCoreFFI.xcframework`：由 [scripts/build-apple-core.sh](../../scripts/build-apple-core.sh) 编译的跨架构 Rust 静态库（`macos-arm64`、`ios-arm64`、`ios-arm64-simulator`）。
- `Sources/KeyfoldTransport/`：密文传输接口 `CiphertextTransport`、长度与 SHA-256 摘要校验。
- `Sources/KeyfoldCore/`：Swift 6 薄适配与安全封装层，包含 `RustCryptoCore`（Argon2id / HKDF / AES-256-GCM / X-Wing HPKE / ML-DSA-65 / `KFS1` 帧协议编解码 / 密码生成 / TOTP）、`RustSyncHistory`、`SyncEngine`（5 步端到端认证同步、并发冲突保留与双父合并、`MissingParent` 暂停保护）、`LANPeerSyncServer` / `LANPeerTransport`（Bonjour `_keyfold._tcp` + `Network.framework`）、`SynologyHubClient`、`AppleKeychainStore`、`DeviceP256Signer`、`EncryptedVaultStorage` 与多身份控制器 `VaultController`。
- `Sources/KeyfoldUI/`：严格按 [docs/design/ios/](../../docs/design/ios/)（**21 号靛蓝**色系、三层等距折纸锁孔徽标、原色本地平台图标）构建的双平台 SwiftUI 界面，同时提供 iOS 移动端壳（`KeyfoldRootView` + 底部浮动磨砂底栏）与 macOS 原生三栏桌面壳（`KeyfoldMacRootView` + 并排双父冲突合并工作台 + 双通道同步中心 + 45 秒临时剪贴板自动清空）。
- `KeyfoldiOS/`：iPhone / iPad 客户端工程（由 `project.yml` 通过 `xcodegen` 生成，含真钥匙串集成测试 `KeyfoldiOSTests`）。
- `KeyfoldMac/`：macOS 原生三栏客户端工程（由 `project.yml` 通过 `xcodegen` 生成，支持快捷键 `⌘N` / `⌘L` / `⌘⇧S` 与局域网直连监听）。

## 构建与测试

```sh
# 1. 从 Rust 源码重新编译 Apple 全架构 XCFramework（修改 core/ 后执行）
../../scripts/build-apple-core.sh

# 2. 运行全部 Swift 单元测试（含 Rust <-> Apple CryptoKit X-Wing HPKE 与 ML-DSA-65 双向互操作测试）
swift test

# 3. 生成或构建 iOS App 工程
(cd KeyfoldiOS && xcodegen generate)
xcodebuild -project KeyfoldiOS/KeyfoldiOS.xcodeproj -scheme KeyfoldiOS -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO build
```

> 安全提示：当前工程已接入真实 Rust 加密核心与多身份零明文落盘，但尚未完成真实局域网对等协议帧传输、系统自动填充扩展目标（Credential Provider Extension）以及独立安全审计。上线前请仅使用测试数据，勿存入真实生产密码。
