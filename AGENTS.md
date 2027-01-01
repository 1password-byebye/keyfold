# Keyfold 开发约定

## 按任务查文档

| 要回答的问题 | 阅读和更新 |
| --- | --- |
| 用户能做什么，如何验收？ | [产品说明与验收场景](docs/product.md) |
| 逻辑放在哪里，模块怎么协作？ | [技术设计](docs/architecture.md) |
| 哪些数据要保护，何时必须拒绝操作？ | [安全规则](docs/security.md) |

改动前先读相关章节。行为、设计或安全约束有变化时，只在对应文档维护细节。遇到反复出现的问题，先查共同原因，考虑能否简化产品规则。需要取舍时尽早说明对用户的影响。

## 写代码

- **跨平台规则只在 Rust `core/` 实现一次。** 解析、校验、匹配、冲突处理和安全判断写成纯函数，配单元测试。平台负责界面和系统 API，按 core 的结果执行，不重复判断。迁入 core 时删掉平台副本。
- Windows 直接调用 Rust crate，Apple 和 Android 通过 `core/ffi` 调用。平台测试覆盖桥接和系统行为。
- 检查输入是否处理完整时，用声明式规则表和覆盖表中每个字段的测试。导入示例见[技术设计](docs/architecture.md#导入流程)和[安全规则](docs/security.md#导入与导出)。
- 新增提示或错误码时同步更新 `locales/*.json` 的五种语言。
- core 不新增外部 crate，保持离线构建。`core/crypto` 和 `core/migration` 保持 `#![forbid(unsafe_code)]`。测试只用合成数据，凭据不得进入日志或 `Debug` 输出。

## 构建与检查

从仓库根目录按改动范围执行。调试构建[使用独立数据](docs/architecture.md#开发版与正式版)，不要用 Release 配置做日常测试。修改 core 后先重建 Apple 和 Android 预编译库，再跑平台测试。Windows 在编译时嵌入扩展，改扩展脚本后也要重跑 Windows 测试。

```bash
# Rust core
cargo test --offline --manifest-path core/Cargo.toml --workspace
cargo clippy --offline --manifest-path core/Cargo.toml --workspace -- -D warnings

# Apple 和 Android（Android 需要 ANDROID_HOME 指向 SDK）
./scripts/build-apple-core.sh
./scripts/build-android-core.sh
swift test --package-path apps/apple
(cd apps/android && ./gradlew :app:testDebugUnitTest :app:assembleDebug --offline)

# Windows
node --test apps/windows/tests/cli_approval_test.mjs apps/windows/tests/otp_copy_test.mjs apps/windows/tests/migration_preview_test.mjs
cargo test --offline --manifest-path apps/windows/Cargo.toml
cargo clippy --offline --manifest-path apps/windows/Cargo.toml -- -D warnings

# 浏览器扩展与多语言
node apps/browser/chrome/tests/e2e_security_test.mjs
node scripts/sync-locales.mjs --check

# 发布编号、更新清单与官网更新信息
node --test scripts/tests/*.mjs
```

Clippy 不加 `--all-targets`。仓库尚未统一格式，不要运行 `cargo fmt`，以免产生无关改动。
