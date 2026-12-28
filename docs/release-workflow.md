# Keyfold 自动发版与 GitHub Pages 工作流说明

## 总体架构

- **打 Tag 自动发版**（[`.github/workflows/release.yml`](../.github/workflows/release.yml)）：推送 `v*` 标签（如 `v0.1.0`、`v1.0.0`、`v1.1.0-beta.1`）或在 Actions 页面手动触发 `workflow_dispatch`，自动并行打包全平台产物，签好更新清单，发布到 **GitHub Releases**，随后重新构建并部署 **GitHub Pages**。
- **GitHub Pages 独立更新**（[`.github/workflows/pages.yml`](../.github/workflows/pages.yml)）：修改 `site/` 或官网生成脚本并推送到 `main`，或在网页端发布、撤下、编辑、删除 Release 时，自动重新部署官网。已安装的客户端从官网获取[更新信息](#应用内更新)。
- **日常 CI**（[`.github/workflows/ci.yml`](../.github/workflows/ci.yml)）：每次推送或 PR 到 `main` 时运行词库一致性、Chrome 扩展安全测试、发布编号和更新清单测试、Rust `core` / `server/syncd` / `apps/windows` 单元测试与 Clippy、同步中心容器测试，以及静态站构建冒烟检查。

### 存储与限额设计（免费个人账号 + 公开仓库）

- **安装包托管在 GitHub Releases**：公开仓库的 GitHub Releases **无总空间上限、无流量上限**（仅单文件 `< 2 GiB`，单次最多 1,000 个附件），因此保留全部历史 Release 归档。
- **官网托管在 GitHub Pages**：Pages 有 **1 GB 站点硬上限**与 **100 GB/月流量软上限**，因此不把二进制提交到分支或打包进 Pages；`scripts/build-pages.mjs` 仅拉取 Release 的元数据、最近 3 个版本的 `SHA256SUMS.txt` 和最新版本的 `update.json`，生成纯静态下载页（直链 Releases）和更新信息，同时完整保留 iOS App Store 审核所需的**技术支持**与 **`privacy.html` 隐私政策**。
- **Actions 临时构建缓存**：各平台 Job 上传的中间 Artifact 均设为 `retention-days: 1`，发布完成后自动过期。

---

## 官网结构与多语言

官网由 `scripts/build-pages.mjs` 按语言生成静态页面，包含产品介绍、工作原理、安全方案、下载、技术支持和隐私政策。

- **默认语言是简体中文**，发布在站点根目录（`index.html`、`privacy.html`）。繁體中文、English、日本語、Русский 分别发布在 `zh-Hant/`、`en/`、`ja/`、`ru/`。
- **文案在 `site/locales/<语言>.json`**。以 `zh-Hans.json` 为准，其他语言缺少键、多出键或占位符（如 `{tag}`）不一致时，构建直接失败。
- **样式和脚本**在 `site/style.css` 与 `site/site.js`。页面不依赖脚本也能完整浏览，脚本只负责记住访客选过的语言、复制校验值和标出当前设备对应的安装包。
- **旧链接仍然有效**：`privacy.html#en` 和 `./#en` 会跳转到英文页面。App Store Connect 里的英文链接可以直接改填 `en/privacy.html` 和 `en/#support`。
- **iPhone / iPad 的下载链接**：默认展示公开 TestFlight 测试链接（可通过 `--testflight-url` 或 `KEYFOLD_TESTFLIGHT_URL` 覆盖，传空值可隐藏）；正式上架后通过 `--app-store-url` 或环境变量 `KEYFOLD_APP_STORE_URL` 传入 App Store 链接。使用自定义域名时用 `--site-url` 或 `KEYFOLD_SITE_URL` 指定站点地址。

本地预览（不访问 GitHub API，用一份 Release 样例数据）：

```bash
node scripts/build-pages.mjs --out dist/pages --fixtures path/to/releases.json
python3 -m http.server --directory dist/pages 8080
```

## 产物清单（CLI 与浏览器扩展随 PC 安装包分发）

每次打 Tag（如 `v0.1.0`）会在 GitHub Release 上传以下文件：

| 文件 | 平台 | 包含内容 |
| :--- | :--- | :--- |
| `Keyfold-<ver>-macOS-arm64.dmg` | macOS (Apple Silicon) | 非 App Store 直发 DMG；`Keyfold.app` 内置 Chrome/Edge/Brave 扩展与 `Contents/Resources/bin/kfold` CLI |
| `Keyfold-Windows-x64.exe` | Windows 10/11 (x64) | 单文件便携程序，更新时在原位置替换自己，所以文件名不带版本号；内嵌浏览器扩展、`keyfold-native-host.exe` 与 `kfold.exe` CLI（应用内一键安装） |
| `Keyfold-<ver>-Android.apk` | Android 8.0+ | 正式签名的通用 APK（含 `arm64-v8a` + `x86_64` Rust JNI 核心） |
| `keyfold-sync-<ver>-<build>-x86_64.spk` | 群晖 DSM 7.x (Intel/AMD) | 零明文盲密文同步中心套件 |
| `keyfold-sync-<ver>-<build>-armv8.spk` | 群晖 DSM 7.x (ARM64) | 零明文盲密文同步中心套件 |
| `SHA256SUMS.txt` | 全平台 | 本次发版全部产物的 SHA-256 校验值 |
| `update.json` | 全平台 | 签过名的更新清单，供客户端检查更新，不需要用户下载 |

同步中心的容器镜像（`amd64` 和 `arm64`）发布到 `ghcr.io/<仓库所有者>/keyfold-syncd:<ver>`，正式版同时更新 `latest`。推送使用工作流自带的 `GITHUB_TOKEN`，无需另配 Secret。首次发布后，请在 GitHub 的软件包设置中把 `keyfold-syncd` 改为公开，否则用户无法下载。

---

## 版本号

标签只接受 `v1.2.3`、`v1.2.3-alpha.1`、`v1.2.3-beta.1` 和 `v1.2.3-rc.1` 这几种写法，其他写法在第一步就会失败。各平台的编号都由 [`scripts/release.mjs`](../scripts/release.mjs) 从标签算出，不用运行次数。重新构建旧标签，或为旧版本发布修复版，都不会排到新版本前面。

| 标签 | 内部编号（Android `versionCode`、Mac `CFBundleVersion`） | 群晖套件版本 |
| :--- | :--- | :--- |
| `v0.1.0-beta.3` | `100203` | `0.1.0-0203` |
| `v0.1.0` | `100999` | `0.1.0-0999` |
| `v1.2.3-rc.1` | `10203401` | `1.2.3-0401` |

内部编号 = 主版本 × 10,000,000 + 次版本 × 100,000 + 修订号 × 1,000 + 阶段。`alpha.N` 的阶段是 N，`beta.N` 是 200 + N，`rc.N` 是 400 + N，正式版是 999。因此次版本和修订号最大 99，预览序号最大 199。

---

## 应用内更新

`publish-release` 任务为全部安装包生成签过名的 `update.json`，随 Release 一起发布。官网构建从中生成以下文件，客户端和 DSM 都从官网读取。更新规则见[技术设计](architecture.md#软件更新)，信任边界见[安全规则](security.md#软件更新)。

| 官网文件 | 读取方 |
| :--- | :--- |
| `update/preview.json`、`update/stable.json` | Windows、Android 和同步中心管理台 |
| `update/preview.xml`、`update/stable.xml` | Mac（Sparkle） |
| `synology/<preview 或 stable>/<x86_64 或 armv8>.json` | DSM 套件中心的[套件来源](../deploy/synology/README.md#更新) |

`preview` 指向编号最大的版本，`stable` 指向编号最大的正式版。还没有对应版本时不生成文件。这些地址写在已安装的客户端里，不能改名。

- **全部产物就绪后才通知用户**：官网在安装包和容器镜像都发布后才部署。其中一步失败时，已安装的客户端不会收到提示。重新运行失败的任务即可继续。
- **撤下有问题的版本**：在网页端删除这个 Release，官网自动重新部署并指回上一个版本。已经装上的设备不会降级，需要再发布一个编号更大的版本。
- **不要重新构建 `v0.1.0-beta.1` 和 `v0.1.0-beta.2`**。这两个标签没有上述脚本，它们的工作流会用旧官网覆盖现在的官网，更新信息随之消失。如果已经发生，手动运行一次 `Deploy GitHub Pages` 即可恢复。这两个版本也没有更新功能，用户需要手动安装一次新版本。

---

## GitHub Secrets 配置

在仓库 **Settings → Secrets and variables → Actions** 中配置以下 Secret（或使用 `gh secret set`）：

### 1. 更新签名（必需）

客户端只接受用 `KEYFOLD_UPDATE_SIGNING_SEED` 签名的更新清单。公钥在 [`core/update/public-keys.json`](../core/update/public-keys.json)，编译进每个客户端。密钥已经生成，正常情况下不需要再执行：

```bash
node scripts/release.mjs keygen --backup ~/.keyfold-secrets/update/credentials.env
gh secret set -f ~/.keyfold-secrets/update/credentials.env
```

GitHub 不能读出已保存的 Secret，请把备份文件另存一份到其他安全的地方，切勿提交到 Git。私钥丢失后，已安装的客户端收不到任何更新，用户只能手动安装换过公钥的版本。私钥泄露时也要更换并通知用户。

### 2. Android 签名（必需）

Android Release APK 必须使用固定密钥库签名才能安装和无缝覆盖升级；缺少任一 Secret 时，`build-android` 任务会立即报错提示。

如尚未生成发布密钥库，可在本机执行一次并妥善离线备份 `.jks` 文件（切勿提交到 Git）：

```bash
keytool -genkeypair -v \
  -keystore keyfold-release.jks \
  -alias keyfold \
  -keyalg RSA \
  -keysize 4096 \
  -validity 10000

base64 -i keyfold-release.jks | tr -d '\n' | gh secret set ANDROID_KEYSTORE_BASE64
gh secret set ANDROID_KEY_ALIAS --body "keyfold"
gh secret set ANDROID_KEYSTORE_PASSWORD
gh secret set ANDROID_KEY_PASSWORD
```

| Secret 名称 | 必需 | 说明 |
| :--- | :--- | :--- |
| `ANDROID_KEYSTORE_BASE64` | 是 | `.jks` / `.keystore` 文件的 Base64 单行字符串 |
| `ANDROID_KEYSTORE_PASSWORD` | 是 | Keystore 密码 |
| `ANDROID_KEY_ALIAS` | 是 | Key alias（如 `keyfold`） |
| `ANDROID_KEY_PASSWORD` | 是 | Key 密码 |

### 3. macOS Developer ID 签名与 Apple 公证（必需）

发布任务使用 GitHub 的 `xcode-27` ARM64 构建机和 Xcode 27.2。SwiftPM 测试和 DMG 构建使用同一套工具链，具体版本见任务日志。手动重建已存在的标签时，从 `main` 运行发布工作流并填写标签名，所有平台均检出该标签的源码。

macOS 不上架 Mac App Store，采用 DMG 直接分发。应用内更新要求新旧版本由同一个团队签名，所以缺少下列任一必需的 Secret 时，`build-macos` 任务会在开始时报错。两份描述文件也是必需的：保险库存放在 App Group 里，没有描述文件的版本读不到它，更新后看起来就像数据全部丢失。

| Secret 名称 | 必需 | 说明 |
| :--- | :--- | :--- |
| `MACOS_CERT_P12_BASE64` | 是 | `Developer ID Application` 证书导出的 `.p12`（Base64 单行） |
| `MACOS_CERT_PASSWORD` | 是 | `.p12` 导出密码 |
| `MACOS_SIGN_IDENTITY` | 是 | 证书完整名称，如 `Developer ID Application: Your Name (K92KF5CD2Z)` |
| `MACOS_APPLE_TEAM_ID` | 否 | Apple 团队 ID（默认 `K92KF5CD2Z`） |
| `MACOS_PROVISION_PROFILE_BASE64` | 是 | Developer ID 主应用描述文件（Base64） |
| `MACOS_AUTOFILL_PROVISION_PROFILE_BASE64` | 是 | Developer ID AutoFill 扩展描述文件（Base64） |
| `APPLE_NOTARY_API_KEY_BASE64` | 是 | App Store Connect API `.p8` 私钥（Base64） |
| `APPLE_NOTARY_KEY_ID` | 是 | App Store Connect API Key ID |
| `APPLE_NOTARY_ISSUER_ID` | 是 | App Store Connect Issuer ID |

在本机运行 `scripts/build-mac-dmg.sh` 时不要求这些，未设置证书时使用 ad-hoc 签名。

安装窗口的大小、图标位置和背景由 [`scripts/dmg-layout.mjs`](../scripts/dmg-layout.mjs) 写入 DMG，需要 Node.js。它不经过 Finder，构建机无需登录桌面或授权控制。背景图的设计和生成见[品牌说明](../brand/README.md)。

---

## 发版操作步骤

```bash
# 1. 确保 main 分支已同步并推送
git checkout main
git pull

# 2. 打语义化版本标签并推送（自动触发全平台打包 + Release + Pages 更新）
git tag -a v0.1.0 -m "Release v0.1.0"
git push origin v0.1.0
```

发布测试版时使用带连字符后缀的标签。工作流会标记为 GitHub Pre-release，并公开安装包。官网优先推荐稳定版。尚无稳定版时，预发布版会进入主下载区，首屏和下载区会提示只用虚构数据体验。历史列表中其他预发布版的下载链接前也会显示提示。

```bash
git tag -a v0.2.0-beta.1 -m "Beta release v0.2.0-beta.1"
git push origin v0.2.0-beta.1
```

---

## iOS TestFlight 构建与上传（本机脚本）

iPhone / iPad 通过 App Store Connect / TestFlight 分发，使用 [`scripts/upload-ios-testflight.sh`](../scripts/upload-ios-testflight.sh) 一键完成 Rust `KeyfoldCoreFFI.xcframework` 重建、iOS Release/AppStore 归档签名、校验主应用与 AutoFill 扩展版本号一致，以及上传到 App Store Connect。

### 首次配置凭证

参考 [`.env.example`](../.env.example)，将 App Store Connect API 凭证保存到仓库根目录 `.env`（已在 `.gitignore` 忽略）或本机共享位置 `~/.config/keyfold/appstore-connect.env`（`chmod 600`，多 worktree 共用）：

```bash
ASC_API_KEY_ID=<Key ID>
ASC_API_ISSUER_ID=<Issuer ID>
ASC_API_KEY_PATH=~/.appstoreconnect/private_keys/AuthKey_<Key ID>.p8
```

脚本按以下顺序查找凭证：已导出的环境变量 → `KEYFOLD_ASC_ENV_FILE` → 当前仓库 `.env` → 主仓库 `.env` → `~/.config/keyfold/appstore-connect.env` → `~/.agents/skills/appstore-connect/env.sh`。

### 日常上传

```bash
# 直接构建并上传（自动查询 App Store Connect 同版本最大构建号并 +1，首次使用项目默认 1）
./scripts/upload-ios-testflight.sh

# 上传并等待 Apple 处理完成，查看最终状态
./scripts/upload-ios-testflight.sh --wait

# 仅本地归档与导出 IPA（不上传，适合排查签名与打包）
./scripts/upload-ios-testflight.sh --skip-upload

# 指定版本号或跳过 Rust 核心重建，并在处理完成后写入测试说明/加入指定测试组
./scripts/upload-ios-testflight.sh --version 1.0 --skip-core --whats-new "修复同步与备份问题" --group "Public Beta"
```

归档、导出产物与日志保存在 `dist/ios/`（已忽略提交）。如要长期提升 `MARKETING_VERSION`，请修改 `apps/apple/project.yml` 后在 `apps/apple/` 执行 `xcodegen generate`。
