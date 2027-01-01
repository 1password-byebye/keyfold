# Keyfold 技术设计

本文说明模块分工、数据流和实现入口。用户能观察到的行为见[产品说明](product.md)，数据保护和拒绝条件见[安全规则](security.md)。构建命令见[开发约定](../AGENTS.md#构建与检查)。

## 模块分工

平台收集输入，Rust core 返回判断结果或下一步操作，平台调用系统 API 执行并回报结果。平台把默认保险库名、验证码标签和无标题条目的名称作为本地化输入传给 core。

| 模块 | 职责 |
| --- | --- |
| [core/crypto](../core/crypto/src/) | 密钥派生、密钥包装、对象加密、设备配对、签名、通行密钥与验证码 |
| [core/sync](../core/sync/src/) | 跟踪已认证的版本和父版本，识别历史缺口、重复版本和并发分支 |
| [core/shortcuts](../core/shortcuts/src/) | 桌面快捷键的默认组合、保留键和跨操作冲突校验 |
| [core/migration](../core/migration/src/) | 格式转换、网址和连接参数解析、命令行编辑规则、导入预览、判重、提交及源文件校验 |
| [core/update](../core/update/src/) | 版本比较、更新清单验签、安装包核对和自动检查的间隔 |
| [core/ffi](../core/ffi/include/keyfold_ffi.h) | 为 Apple 的 Swift 和 Android 的 JNI 封装提供 C 接口 |
| [Apple](../apps/apple/) · [Android](../apps/android/) · [Windows](../apps/windows/) | 界面、本地化、钥匙串或系统密钥存储、生物识别、凭据提供方、文件选择、持久化和生命周期。Windows 直接依赖 core crate |
| [浏览器扩展](../apps/browser/chrome/) · [本机消息宿主](../core/native-host/src/) · [命令行](../core/cli/src/) | 扩展经本机消息宿主转发，命令行用独立的本地通道。两者的授权与凭据操作由桌面端处理 |
| [同步中心](../server/syncd/README.md) | 通过[密文交换接口](../protocol/README.md)列出、读取、追加对象。部署见[群晖](../deploy/synology/README.md)和[容器](../deploy/container/README.md) |

### 开发版与正式版

调试构建使用一套独立的名称，可以和正式版装在同一台设备上同时运行，互相看不到数据。名称在编译时确定，运行时无法切换。正式版沿用原有名称，已有数据不迁移。

| 项目 | 正式版 | 开发版 |
| --- | --- | --- |
| 判断依据 | Xcode `Release`、`AppStore`，Cargo `--release`，Gradle `release` | Xcode `Debug`，Cargo 默认配置，Gradle `debug` |
| 应用 ID | `app.keyfold` | `app.keyfold.debug` |
| Apple App Group 与钥匙串组 | 以 `app.keyfold` 结尾 | 以 `app.keyfold.debug` 结尾 |
| Windows 数据目录 | `%LOCALAPPDATA%\Keyfold` | `%LOCALAPPDATA%\Keyfold Debug` |
| 浏览器扩展 ID | `iiadcfjnhmhmbjamboifjhnkagcefpgm` | `pcjamkpedlooankhfnbdjpgpailiijhn` |
| Native Messaging 名称 | `app.keyfold.native_host` | `app.keyfold.debug.native_host` |
| Mac 自动发现端口 | `42851` | `42852` |
| 局域网服务 | `_keyfold._tcp` | `_keyfold-debug._tcp` |
| 安装的命令行 | `kfold` | `kfold-debug` |

名称定义在 [KeyfoldBuild.swift](../apps/apple/Sources/KeyfoldCore/KeyfoldBuild.swift)、[project.yml](../apps/apple/project.yml)、[native-host/lib.rs](../core/native-host/src/lib.rs)、[platform_win.rs](../apps/windows/src/platform_win.rs) 和 [build.gradle.kts](../apps/android/app/build.gradle.kts)，修改时一起核对。Windows 的桌面端、连接组件和 `kfold` 须用同一种配置构建，否则互相找不到。

默认的全局快捷键两版相同，同时运行时会互相争用，可在开发版设置中改用其他组合。

两版扩展的脚本相同，只有清单不同。打包开发版时换用 [distribution.debug.json](../apps/browser/distribution.debug.json) 中的公钥，并写入带 `-debug` 后缀的 `version_name`，扩展据此选择要连接的桌面端。

### 本机快速解锁

[共享策略](../core/crypto/src/quick_unlock.rs) 定义验证方式、可选时长、到期判断和本机授权格式。Windows 直接调用，Apple 使用 C ABI，Android 经 JNI 调用同一组 `keyfold_quick_info` 和 `keyfold_quick_action`。设置由控制器按库和本机读取。同步、导出和网页前端不接收快速解锁密钥。

首次启用时把根密钥与随机授权标识交给系统保护。另存带认证标签的本机授权记录，包含同一标识、验证方式、时长和上次主密码验证时间。主密码开库后只能为匹配的记录续期，无需重新访问系统保护的秘密。系统验证后使用当前密码封装和授权记录在 core 取回根密钥，复用主密码开库的状态重建与会话安装流程。

| 端 | 系统接口和存储 |
| --- | --- |
| [Apple](../apps/apple/Sources/KeyfoldCore/KeychainStore.swift) | 共享钥匙串访问组，分开存放本机授权记录与受访问控制的秘密。新建 `LAContext` 读取秘密。主应用和自动填充使用同一控制器逻辑 |
| [Android](../apps/android/app/src/main/java/app/keyfold/android/core/DeviceUnlock.kt) | Android Keystore 的每次认证 AES-GCM 密钥，`BiometricPrompt.CryptoObject` 绑定加解密操作。授权记录、密钥别名标识、IV 和密文用 `AtomicFile` 存在 `noBackupFilesDir` |
| [Windows](../apps/windows/src/device_unlock.rs) | Microsoft Passport 密钥存储提供程序管理本机 RSA 密钥。CNG 用 OAEP-SHA256 保护秘密。桌面服务只向界面提供设置状态，用当前身份与会话编号约束设置和解锁请求 |

桌面解锁窗口只在前台显示、切回前台或更换身份时请求自动验证。窗口在调用系统前记下本次锁定会话，避免系统弹窗交还焦点时重复验证。刷新、主动锁定、打开偏好设置均不发起验证。手动提交时，已输入的主密码优先，空输入可重试有效的系统验证。

桌面锁屏和休眠走现有锁库逻辑。Mac 监听工作区与锁屏通知，Windows 的原生消息线程接收会话和电源消息并通知窗口清空显示。

### 桌面空闲锁定与浏览器解锁请求

[共享规则](../core/crypto/src/session_lock.rs) 定义可选时长、剩余时间，以及收到浏览器的解锁请求时等待、弹出系统验证还是打开主密码窗口。Windows 直接调用，Mac 使用 `keyfold_auto_lock` 和 `keyfold_unlock_action`。时长保存在本机，不同步。

计时只在桌面进程中进行，扩展不设定时器。两端都保存最近一次操作的时刻，时钟计入睡眠时间。[Mac](../apps/apple/Sources/KeyfoldCore/MacSessionLock.swift) 用一次性定时器复核剩余时间，并监听本应用的键盘、点击和滚动事件。[Windows](../apps/windows/src/shortcuts.rs) 的服务线程每秒检查一次，网页界面最多每 10 秒上报一次真实输入。处理浏览器和命令行请求前先检查是否到期，迟到的请求不能续期。

扩展与桌面端在原有的加密请求上增加以下字段：

| 字段 | 方向 | 含义 |
| --- | --- | --- |
| `active: true` | 扩展 → 桌面端 | 本次请求来自用户操作，重新计时。轮询和候选账号查询不带此字段 |
| `unlock: "device" \| "password"` | 扩展 → 桌面端 | 在 `connect` 中请求系统验证或主密码窗口。仅在桌面端已锁定且配对证明有效时处理 |
| `unlock: "prompting" \| "window"` | 桌面端 → 扩展 | 正在等待系统验证，或主密码窗口已打开。立即回复，扩展随后每秒查询一次，最长 2 分钟 |
| `autoLockMinutes` | 桌面端 → 扩展 | `status` 中的当前时长，扩展只读显示 |

桌面端在验证结束并打开保险库之前持续回复 `prompting`。不再回复时表示用户已取消。取消后的 15 秒内，新请求改为打开主密码窗口。解锁成功后把前台还给发起请求的浏览器。扩展弹窗会因失去焦点而关闭，后台服务继续跟踪请求，解锁后重新打开弹窗或刷新网页中的账号列表。Windows 从后台显示窗口受系统前台权限限制，被拒绝时任务栏按钮会闪烁。

### 移动端设置

[iOS](../apps/apple/Sources/KeyfoldUI/RootAppView.swift) 在每个标签的 `NavigationStack` 根页显示底栏。「设置」和保险库状态入口分别压入同一个 `SyncHubView`。[Android](../apps/android/app/src/main/java/app/keyfold/android/ui/KeyfoldAndroidApp.kt) 在当前标签内用 `SettingsNavigation` 保存子页路径，锁定或切换身份时重置。系统返回和页头返回共用同一路径。两端的设置页面都从当前身份和控制器读取状态，外观偏好只写入本机。

### 桌面快捷键

[Mac](../apps/apple/Sources/KeyfoldUI/MacAppViews.swift) 的 `NavigationSplitView` 和 [Windows](../apps/windows/ui/app.js) 的 `workspace` 复用主窗口的中栏和详情栏。左栏入口、应用菜单和快捷键共用设置导航。Mac 用 [MacSettingsPage](../apps/apple/Sources/KeyfoldUI/MacSettingsView.swift) 表示分类，Windows 用 `settingsGroups` 声明可选页面。同步与迁移的直达入口指定对应分类。锁定时清空上次选择，欢迎页和解锁页只能进入本机偏好。切换分类时取消快捷键录入，导入期间继续使用原有操作限制。

语言和外观只写入本机偏好，Mac 使用用户默认设置，Windows 经已认证的 `/api/preferences` 写入 `ui-preferences.json`，避免本地服务重启换端口后丢失选择。

[Mac](../apps/apple/Sources/KeyfoldCore/MacShortcuts.swift) 通过 FFI、[Windows](../apps/windows/src/shortcuts.rs) 直接调用共享规则。窗口内的设置键由 core 保留。全局打开设置的绑定追加在 v1 的末尾，读取旧配置时保留已有按键和清除状态。两端把按键组合保存在本机偏好中，和身份、同步数据分开。录入时只在当前窗口接收按键。系统全局热键由 Mac 的 `RegisterEventHotKey` 和 Windows 的 `RegisterHotKey` 注册。更换绑定时先尝试注册新键，成功后释放旧键。

全局锁定直接调用桌面端已有的会话锁定入口。Windows 原生线程执行锁定后，通过现有桌面服务的已认证长轮询通知各窗口清空界面。浏览器扩展使用 `_execute_action` 打开当前站点的选择界面，按键分配由浏览器管理。

### 软件更新

[发布流程](release-workflow.md#应用内更新)为每个版本生成一份签名清单，官网按频道发布。[共享规则](../core/update/src/lib.rs)决定去哪里检查、清单是否可信、能不能换成新版本，以及下载的文件是否完整。平台只负责下载、显示进度和安装。

- **频道由当前版本决定。** `0.2.0-beta.1` 这类预览版读取 `preview`，它包含所有版本。正式版读取 `stable`，只含正式版。自行构建的程序没有发布版本号，`manifest_url` 返回空，因此从不联网检查。
- **清单**是 `{"payload", "p256", "mldsa65"}`。`payload` 是一段 JSON 文本，两枚签名都覆盖收到的原文，验签通过后才解析。里面有版本号、内部编号、发布说明地址，以及各安装包的地址、大小和 SHA-256。
- **密钥**由同一个 32 字节种子派生出 P-256、ML-DSA-65 和 Ed25519 三把。前两把签清单，Ed25519 只给 Mac 的 Sparkle 使用。
- **状态**保存在本机：是否自动检查、上次检查时间和已经发现的新版本。重启后不需要再次联网就能继续提示。Windows 和 Android 保存的是整份清单，读取时重新验签。Mac 只保存用于显示的信息，点下载时重新检查。

| 端 | 下载与安装 |
| --- | --- |
| [Windows](../apps/windows/src/update.rs) | [自带的 HTTPS 下载](../apps/windows/src/https.rs)使用系统代理。校验后把运行中的程序改名，新程序放到原来的路径并启动，快捷方式继续有效。新程序没有启动时换回旧程序。每次启动时，把已经释放的扩展和 `kfold` 更新到同一版本 |
| [Mac](../apps/apple/KeyfoldMac/App/SparkleUpdates.swift) | 使用 Sparkle，由它的安装服务在沙盒外替换应用。[界面](../apps/apple/Sources/KeyfoldUI/MacUpdates.swift)仍是 Keyfold 自己的。Sparkle 读取同频道的 `.xml`，内容取自清单的 `appcast`，另有 Ed25519 签名。已下载的更新在重启或退出时安装 |
| [Android](../apps/android/app/src/main/java/app/keyfold/android/core/AppUpdater.kt) | 下载到缓存目录，校验后交给系统安装器。用 `-PkeyfoldStoreBuild=true` 构建应用商店版本时，去掉这项功能和安装权限 |
| [同步中心](../server/syncd/web/console.js) | 服务从不联网。打开管理台的浏览器读取清单，只比较内部编号并显示版本号。DSM 套件由套件中心按[套件来源](../deploy/synology/README.md#更新)更新，容器由用户拉取镜像 |

## 保险库与同步

[加密与设备解锁设计](cryptography.md)将开库、内容加密和设备授权分开。主密码与 Secret Key 用于解开根密钥包，根密钥按用途和版本派生内容密钥。平台负责系统密钥存储与解锁交互。

同步采用不可变的逐版本密文对象。设备离线时也能各自写入新版本，局域网直连与自建中心可以交换同一批对象。切换传输途径无需重建保险库。早期评估过 [KDBX 4.1](https://keepass.info/help/kb/kdbx.html) 整库快照。为支持多端分支和密钥轮换，日常同步以版本为单位，KDBX 仅作为兼容格式候选。

1. 本机保存加密版本并记录待发送对象。重传沿用同一份密文和对象标识。
2. 直连通过 Bonjour 或 NSD 定位设备，发现结果不授予信任。握手与重连见[局域网同步设计](lan-sync.md)。中心通过分页列出候选对象，传输游标与本机可信进度分开保存。
3. 收到对象后先查长度和摘要，再按[同步校验规则](security.md#设备信任与同步)认证。历史模块只接收已认证版本。缺少父版本时先补取或暂停。
4. 并发修改保留各自分支，包括删除与编辑的冲突。需要用户选择的版本由 [core/sync](../core/sync/src/lib.rs) 的 `conflict_choices` 判断，已永久删除的版本不在其中。用户解决冲突后，新版本引用双方父版本。本机持久化版本关系和可信进度后再确认。

### 记录格式、历史与批次提交

- 新写入的条目和保险库负载带 `schemaVersion=1`、`minWriterVersion=1`。两项都缺省的旧记录按原格式读取。[记录格式检查](../core/migration/src/stored.rs)在解密后、平台解码前执行。未知顶层字段、未知记录或条目类型、版本缺项或不支持时停止重建，保留原密文。嵌套结构扩展也必须提升版本，不能依赖旧模型保留未知字段。该保护只适用于已升级的写入端。
- [历史重建](../core/sync/src/graph.rs)按同一实体收集已认证版本，从所有起点逐个消除父依赖。缺父返回所缺的版本，环、重复版本号、重复父版本均拒绝。同一密文的重传须先按对象标识去重。已认证的并发版本按更新时间倒序、原始 32 字节版本号升序选择展示项。条目保留各分支。保险库保存当前版本标识集合，尚无独立的库名冲突选择页。多个默认库按创建时间、规范化 ID 确定顺序。
- 客户端拉取一批密文时先写到 `objects/.batch-<UUID>/`。未写入 `commit` 的目录不参与清单。整批就绪后原子写入[带校验和的对象清单](../core/crypto/src/batch.rs)，逐一核对文件摘要并移动到对象目录，最后移除提交标记。下次严格枚举先补齐已提交的批次，重复对象可重试。锁定时只进行密文收发，解锁后仍须认证内容。同步状态另行保存，不能代替对象校验。此流程不涵盖多进程同时提交、系统掉电耐久性或多项导入整体回滚。
- 中心使用每页至多 100 个对象的全量清单。客户端每轮最多 512 页和 50,000 个历史对象，重试时重新枚举并只取缺失对象。详情见[密文交换接口](../protocol/README.md)。

### 主密码要求

规则和建议词组都在 [master_password.rs](../core/crypto/src/master_password.rs)。它把密码拆成已知片段和单个字符，取猜测成本最低的拆法，再换算成 0 到 4 级，2 级及以上可以使用。各端只按级别和缺少的字符数显示提示，创建和改密的入口再调用同一函数检查。Windows 界面经本机接口 `/api/master-password/assess` 取得结果。

调整最少字符数时，同时修改 `locales/*.json` 中写明字数的文案。

### 单文件备份

`.kfbackup` 的格式、校验、文件名和提醒规则都在 [backup.rs](../core/crypto/src/backup.rs)。Windows 直接调用，Mac、iPhone 和 iPad 经 [VaultBackup.swift](../apps/apple/Sources/KeyfoldCore/VaultBackup.swift)、Android 经 [VaultBackup.kt](../apps/android/app/src/main/java/app/keyfold/android/core/VaultBackup.kt) 调用同一实现。

文件依次为格式标识、版本、随机备份编号、`KFW1` 密钥包、带长度的 `KFR1` 记录，最后是加密的导出时间、身份名称和图标。最后这段以前面全部字节的摘要作为附加认证数据，密钥由根密钥按备份编号派生，因此增删或改动任何记录都会在恢复前被发现。记录原样复制，恢复后历史和对象编号不变，之后仍可与其他设备合并。

恢复沿用[批次提交](#记录格式历史与批次提交)写入记录，重建成功后才登记身份。各端在空间目录的 `backup-state.json` 保存上次备份时间，以及对象清单和密钥包的摘要，用来判断之后是否有改动。

移动端在打开系统文件界面之前就生成完整的密文，只在内存中暂存。界面打开期间应用可能锁定，之后写入文件不再需要根密钥。导出入口因此放在应用最外层，不随解锁页面销毁。Android 先由系统建立空文件再写入，写入后读回核对，失败或中断时删除空文件。恢复开始时记下当前会话，写入身份前再核对一次，期间锁定过就撤销已写入的内容。

[backup-v1.kfbackup](../core/crypto/tests/backup-v1.kfbackup) 是 Windows 端导出的合成样本，core、Apple 和 Android 测试都会恢复它。修改格式时提高版本号，不要重新生成这个文件。

## 凭据接入

- **浏览器。** [页面脚本](../apps/browser/chrome/src/webauthn_page.js)只能决定是否接管、转发请求和还原结果，无法确定时交回浏览器。后台核对请求上下文，桌面端调用 core 处理来源、`rpId` 和签名。命令行走[独立的本地通道](cli-architecture.md)。
- **Android 系统自动填充与凭据提供方。** [KeyfoldAutofillService.kt](../apps/android/app/src/main/java/app/keyfold/android/core/KeyfoldAutofillService.kt) 接入 `AutofillService`（含 Android 11+ 键盘内联建议、登录保存/更新确认与单次内存令牌交接），[KeyfoldCredentialProviderService.kt](../apps/android/app/src/main/java/app/keyfold/android/core/KeyfoldCredentialProviderService.kt) 在 Android 14+ 同时声明 `TYPE_PUBLIC_KEY_CREDENTIAL` 与 `TYPE_PASSWORD_CREDENTIAL`；锁定时均不向系统暴露明文元数据。
- **单条验证码。** [parse_single_otp_import](../core/crypto/src/totp.rs) 最多剥离一对匹配的外层分隔符（`<...>`、`"..."`、`'...'`、`(...)`、`[...]`），复用无损解析并要求恰好一条 TOTP。Apple 系统凭据导出通过 `keyfold_parse_exchange_otps` 解析，`PasskeySupport.swift` 负责转换系统对象。

以下两处仍有平台实现，改动时要一起核对。

| 逻辑 | 实现位置 |
| --- | --- |
| `otpauth://` 解析 | Rust `totp.rs`、Apple `OTPAuthParser.swift`、Android `OtpImportHelper.kt` |
| 新注册的通行密钥存到哪个登录项 | Apple `PasskeySupport.swift`、Android `VaultController.kt`、Windows `vault.rs`。三端共用[用户名比较规则](security.md#凭据与自动填充) |

## 导入流程

来源文件或系统凭据 → 来源转换器 → 预览条目 → 选择目标库与重复策略 → core 生成操作 → 平台写入并返回结果。

转换器决定一份来源能生成哪些预览条目。提交引擎以每条预览记录为单位处理，字段、星标和通行密钥随所属记录一起写入。用户选择与计数口径见[迁移流程](product.md#从预览到写入)，拒收和文件处理见[导入与导出](security.md#导入与导出)。

### 从来源到预览

- [来源转换器](../core/migration/src/providers/)共用网址、凭据和连接参数处理。直接导入 1Password 时，平台给每份 `op item get` 原始输出加上 U+001E 前缀后依次拼接。core 逐份校验，任一份无效就拒绝整批预览。平台先解析再编码会丢失重复成员信息。
- [CXF 结构表](../core/migration/src/providers/cxf/schema.rs)声明可识别的字段及类型。扩展表时同时更新转换器和 `strict_table_*` 测试，逐个验证数据字段能在预览中找回。
- [CXF 凭据转换](../core/migration/src/providers/cxf/credentials.rs)先暂存包装层和审计字段。`try_absorb_credential` 成功后才写入 `ItemDraft`，失败时丢弃暂存字段，标记不完整并返回具体原因。
- [提示生成](../core/migration/src/providers/mod.rs)用 `InputIssue` 区分需核对、未读取和实际跳过。`preview_warnings` 生成跨平台提示。审计信息也可能描述已保留的内容，不能用提示数推算丢失数。

### CXF 条目装配

[convert_cxf_item](../core/migration/src/providers/cxf/item.rs)按来源条目独立处理。`userName`、`userHandle` 和 `hmacSecret` 不从其他条目补齐。文档级只跨条目检查[通行密钥私钥冲突](security.md#通行密钥冲突)。

| 阶段 | 处理 |
| --- | --- |
| 读作用域和凭据 | `read_item_scope` 和 `absorb_credential` 收集候选值。首份有效 `basic-auth` 对应主账号，后续账号保存在受保护的 `Additional Login N` 字段中 |
| 确定凭据归属 | `fold_api_and_ssh_keys` 归置 API 和 SSH 密钥。`place_passkeys_of_*` 处理登录项。其他账号或非登录项附带的通行密钥连同恢复字段按 `(rpId, exact_user_name)` 单独分组 |
| 分配地址并输出 | `hand_out_item_addresses` 处理网址。附加账号不扩大主账号的 `domains`，TOTP 不跨账号重分配。确定主条目类型后，输出主条目和 `emit_passkey_accounts` 产生的独立登录项 |

### 网址与连接参数

所有来源使用 [providers/urls.rs](../core/migration/src/providers/urls.rs)。[数据库参数解析](../core/migration/src/providers/database.rs)与 [CXF 地址归属](../core/migration/src/providers/cxf/endpoints.rs)区分主连接、备用地址和保留字段。字段角色随条目保存，连接行为见[服务器和数据库](product.md#服务器和数据库)。

| 任务 | 共用入口 |
| --- | --- |
| 拆分地址 | `address_lines` 按行展开，包括 CXF 的 `urls` 数组元素。仅 1Password 使用 `split_url_list` 识别逗号和分号，跳过用户信息、查询和片段。扫描次数保持固定，避免反复扫描剩余文本 |
| 提取站点 | `WholeUrls::read` 对同一段输入先保留原值再取站点。只取站点列表用 `read_sites`，判断是否有额外内容用 `WholeUrls::says_more` |
| 处理原文 | `url_has_embedded_userinfo`、`url_has_query_or_fragment`、`strip_url_userinfo`、`url_location_only` 接受多行输入，也处理 `@` 后缺主机的情况 |
| 生成可见值 | 写入 `Additional URL`、`Server URL` 等明文字段用 `WholeUrls::show`。从网址提取主机或标题用 `shown_host`。来源直接提供的主机、端点和跳板机分别用 `shown_location`、`shown_endpoint`、`shown_jump_host`。原值交给 `keep`，重复字段也走同一路径 |

### 预览与提交

[提交引擎](../core/migration/src/merge/)由三个平台共用。导入只新增，代码中的 `merge` 指预览提交引擎。

1. 按目标库构造保存内容。预览和提交都调用 [content_key](../core/migration/src/merge/dedup.rs)，比较目标库与完整内容，忽略随机 ID 和版本，保留字段角色。预览重复标记由 `keyfold_merge_duplicate_flags` 返回。
2. 写入前先检查私钥冲突。`skip` 只跳过确定相同的记录，`keep_both` 全部新增。拒绝未知策略。新增请求使用 `purpose=create` 和 `allowDuplicateUsername=true`，平台拒绝已有条目 ID。
3. 平台只响应五种操作，即 `load`、`checkpoint`、`createVault`、`saveItem` 和对新条目执行的 `setFavorite`。创建来源库失败时相关条目计为失败，不改投默认库。写入过期不重试，星标失败也计入失败。
4. core 返回计数和稳定的错误码。`merge.passkey_conflict`、`merge.target_changed`、`merge.target_missing`、`merge.store_unreadable` 和 `merge.session_closed` 由平台映射到 `locales/*.json` 中的 `migrate.err*`。

Windows 的 [migration_bridge.rs](../apps/windows/src/migration_bridge.rs) 直接实现 `MergeStore`。Apple 的 [MigrationBridge.swift](../apps/apple/Sources/KeyfoldCore/MigrationBridge.swift) 和 Android 的 [MigrationMergeStore.kt](../apps/android/app/src/main/java/app/keyfold/android/core/MigrationMergeStore.kt) 通过 `keyfold_merge_begin`、`keyfold_merge_step`、`keyfold_merge_free` 用 JSON 驱动同一引擎。Android 系统凭据交换（CXP）由 [AndroidCredentialExchange.kt](../apps/android/app/src/main/java/app/keyfold/android/core/AndroidCredentialExchange.kt) 接入 `androidx.credentials.providerevents`，收到的 CXF 报文直接交由同一套 Rust 预览与提交引擎处理。操作与回复格式见 [FFI 头文件](../core/ffi/include/keyfold_ffi.h)。

### 写入独占与测试

平台在写入总入口落实[会话独占](security.md#导入与导出)，忙时提示 `migrate.busy`。导入遮罩只保留锁定入口。Apple 自动填充扩展是独立进程，每次比对或写入前通过 `absorbForeignWritesDuringDeferredBatch` 读入外部写入。检查点比对条目状态、保险库 ID 与名称、默认库选择，变化时交给 core 处理。

提交规则的测试集中在 [merge/tests.rs](../core/migration/src/merge/tests.rs) 和[配套用例](../core/migration/src/merge/tests/)。平台验证五种操作、写入独占、锁定中止与手动粉碎，无需重测整套判重规则。

## 相关文档

[加密流程图](encryption-flow.html)和[早期原型验证记录](cryptography.md#validation)说明设计背景。上线前检查见[安全验证](security.md#上线前验证)，打包与发布见[发布流程](release-workflow.md)。
