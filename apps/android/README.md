# Keyfold for Android

Keyfold Android 客户端基于 **Kotlin + Jetpack Compose** 构建，通过 **C JNI + NDK CMake** 直接调用共享 Rust 安全核心（`core/crypto`、`core/sync`、`core/ffi`），与 iOS、macOS 及自建 `keyfold-syncd` 共用同一套密文格式与同步协议。

## 核心安全与架构特性

- **共享 Rust 密码学核心（JNI 桥接）**：
  - `Argon2id`（64 MiB）+ 256-bit 本地 `Secret Key` 组合解包 `KFW1` 根密钥信封（115 字节）
  - 独立条目密钥派生（`HKDF-SHA-256`）与全头认证 `AES-256-GCM`（`KFR1`），内容寻址 `SHA-256`（`.kfobj`）
  - 混合抗量子 `X-Wing HPKE`（`ML-KEM-768 + X25519`）局域网当面配对与 6 组双向指纹核对
  - `FIPS 204 ML-DSA-65` 抗量子签名、`RFC 6238` 本地实时 TOTP、`CSPRNG` 随机密码/易记词组生成
  - 共享 `core/sync::History` DAG 状态机与跨平台统一的 `KFS1` 局域网帧封装
- **Android 系统安全边界**：
  - `AndroidKeystoreSecretStore`：使用硬件支持（StrongBox 优先，自动回退 TEE）的 `AndroidKeyStore` `AES-256-GCM` 密钥封装每个身份的 `Secret Key`
  - `allowBackup="false"` 与 `data_extraction_rules.xml` 彻底排除 Google 云端备份与设备迁移明文泄露
  - `network_security_config.xml` 全局禁止明文 HTTP（仅允许本机回环开发调试，远端自建中心强制 HTTPS）
  - `WindowManager.LayoutParams.FLAG_SECURE` 防止截屏与多任务预览泄露，应用进入后台（`onStop`）立即清零内存根密钥并激活隐私遮罩
  - 临时敏感剪贴板标记 `ClipDescription.EXTRA_IS_SENSITIVE = true` 并于 45 秒后自动清空
- **完整功能**：
  - 本地多身份完全隔离与无云账号离线解锁
  - 3 步创建身份与 14 组 `KF1-...` 离线应急卡（含 24-bit 校验码离线核对）及全设备丢失应急卡恢复
  - 通过系统文件界面导出 `.kfbackup` 加密备份，并恢复任一平台导出的备份文件
  - 精确域名多账号收纳、默认账号切换与 8 类自定义字段及分组（安全问题、密码、一次性密码、文本、网址、电子邮件、电话、地址）
  - 局域网 mDNS（`_keyfold._tcp`）+ `KFS1` TCP 点对点直连同步、真实双分支冲突保留（`PreserveBranches`）与手动双父合并（`SingleHead`）
  - 可选群晖 / 自建 `keyfold-syncd` Protocol v0 盲密文同步与诚实状态标注（`未独立核验` / `历史缺口已暂停`）

## 构建与测试

1. **重新编译 Rust 跨架构静态库（`arm64-v8a`、`x86_64`）与本机单测 JNI 动态库**：
   ```bash
   ./scripts/build-android-core.sh
   ```
2. **运行直连真实 Rust 核心的全链路单元测试**：
   ```bash
   cd apps/android
   ./gradlew testDebugUnitTest
   ```
3. **编译调试 APK**：
   ```bash
   cd apps/android
   ./gradlew assembleDebug
   ```
   生成的 APK 位于 `apps/android/app/build/outputs/apk/debug/app-debug.apk`。

正式版可以[自己检查和下载更新](../../docs/product.md#软件更新)。Google Play 不允许这样做，构建上架版本时加上 `-PkeyfoldStoreBuild=true`，去掉这项功能和安装应用的权限。
