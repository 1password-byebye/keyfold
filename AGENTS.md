# Keyfold 开发约定

面向在本仓库里写代码的人和 AI 助手。产品行为与验收场景见 [docs/product.md](docs/product.md)，安全设计见 `docs/architecture.md`、`docs/cryptography.md`。

## 首要规则：能下沉到 core 的，尽量下沉到 core

同一条规则只写一次，写在 `core/`（Rust）。各平台（`apps/apple`、`apps/windows`、`apps/android`、`apps/browser`）只做 core 做不了的事。

**动手前先问一句：这段逻辑换一个平台是不是还得再写一遍？** 如果是，它就属于 core。

属于 core 的：

- 解析、校验、规范化、格式转换（导入导出、OTP、URL / 域名、凭据结构）。
- 决策与判定：合并、去重、匹配、冲突处理、是否允许某个危险操作（例如是否允许粉碎源文件）。
- 安全相关的判断与上限：预算、长度限制、脱敏、哪些字段算敏感。
- 加密、密钥派生、密文格式、同步版本关系。

留在平台的：

- 界面与交互、本地化文案的展示。
- 操作系统能力：钥匙串 / Keystore / DPAPI、生物识别、系统自动填充与凭据提供方、文件选择、通知、后台生命周期。
- 把 core 给出的结果落库、把系统事件转成 core 的输入。

平台代码应当是"取输入 → 调 core → 按结果执行"。平台不自己重新推导结论，也不在 core 的结论上再加一层自己的判断。

### 怎么下沉

1. 在 core 里写成**不依赖平台的纯函数**（输入输出都是数据），配单元测试。
2. Windows 直接依赖 core 的 crate。Apple、Android 通过 `core/ffi` 暴露，再由 Swift / JNI 薄封装调用。
3. 平台改为调用 core，**同时删掉本地那份实现**。不保留"以防万一"的副本，两份实现迟早会不一致。
4. 改了 core 之后重编预编译库（见下方"构建与检查"），否则 Apple、Android 跑的还是旧逻辑。

### 确实下沉不了的情况

- 浏览器页面脚本（`apps/browser/chrome/src/webauthn_page.js`）运行在网页环境里，调不到 core。这类代码只做最少的事：判断是否接管、转发、还原结果。它不模拟浏览器内部算法，拿不准就原样交回浏览器。真正的校验（来源、rpId、签名）在后台和桌面端的 core 里做。
- 必须贴着系统 API 写的逻辑留在平台，但其中与系统无关的判定部分仍然拆出来放进 core。

### 迁移合并：已经下沉完的样板

"把预览里的条目合并进保险库"只有一份实现，在 `core/migration/src/merge/`。三个平台都不再自己判断：

- **core 决定一切**：条目落在哪个保险库、是否重复、跳过 / 覆盖 / 并存、没有标题时叫什么、带损坏凭据的条目禁止覆盖既有健康记录、中途中止时算多少条失败。
- **条目是最小单位**（与 1Password 的导入一致）：导入的一条条目不会被拆开，它的通行密钥、备注、自定义字段、星标都不会落到保险库里别的条目上。每条只有四种结果：保险库里没有“同一条”→ 整条新增；有“同一条”且策略是跳过 → 什么都不写；有“同一条”且策略是覆盖 → 若导入条目自身带损坏凭据（`hasDamagedCredentials`）则拒绝覆盖并保留既有健康条目（`merge.damaged_source_item`），否则写到那一条上（登录项保留已有的通行密钥并加入新来的）；策略是并存 → 永远新增。
- **“同一条”的判定**只有一份（`merge/dedup.rs` 的 `MigrationDedupKey`）：同保险库、同类型、同站点范围、同用户名（逐字相同；首尾空白不算，因为三端保存条目时都会去掉）、同标题（不分大小写，任何文字都一样：`Почта` 与 `почта`、`Straße` 与 `STRASSE` 是同一个标题）。**只有通行密钥、没有密码也没有验证码的登录项，和带密码的登录项永远不是同一条**，所以两者并排各存一条，不互相合并。提交和预览里的“重复数”用的是同一个判定。
- **导入不因为“同站点已有同用户名的登录项”而拒绝写入**：导入的保存请求一律带 `allowDuplicateUsername = true`。这条限制只用于用户手动新建和编辑。
- **平台只执行 core 点名的五个操作**：读取保险库、检查点（期间是否被别人改过）、新建保险库、保存条目（带期望版本，版本对不上就回答"已过期"）、加星标。平台必须在**写入的同一个临界区里**核对期望版本，不能先读后写。
- **导出源文件改为导入后手动粉碎（1Password 对齐）**：合并引擎不再自动粉碎源文件，也不再保留自动粉碎前的全字段无损证明逻辑。导入完成后在结果摘要区提供独立的「安全粉碎原导出文件」按钮（需二次确认，且仅对当前未锁定会话中刚完成提交的本地源文件生效），由平台通过单文件句柄 SHA-256 校验（`secure_shred_verified_export_file`）执行零覆盖并删除；锁定、切换身份、清预览、发起新预览或文件在预览后被改动时均拒绝粉碎。
- **交互式单条验证码导入只接受独立 URI 或原始 Base32 种子**：`core/crypto/src/totp.rs::parse_single_otp_import` 只剥离最多一层成对外围分隔符（`<...>`、`"..."`、`'...'`、`(...)`、`[...]`），直接复用无损解析且要求恰好 1 条 TOTP，不再从任意自然语言句子中猜测截取。
- **导入期间保险库归导入独占**：从开始提交到提交结束，平台拒绝其他一切写入（编辑、新建、删除、移动、另一次导入，提示文案用 `migrate.busy`），同步推迟到导入结束后再做。锁定和切换身份随时可用，并会中止这次导入；只读操作不受影响。独占状态在提交结束、失败、中止时都必须释放。拦截点放在各平台写入的总入口，不要逐个界面去挡。界面在导入期间用整屏遮罩盖住窗口，只留"锁定"。Apple 的自动填充扩展是独立进程，不受这条约束：导入在每次比对和写入之前先把它写下的内容读进来（`absorbForeignWritesDuringDeferredBatch`），再由下一条的兜底处理。
- 因此"检查点"和"已过期"只是兜底：它们只在某个平台没守住独占时才会触发，不是和别的写入方做合并的手段。检查点要同时比对条目和保险库（id、名称、默认保险库）。
- **写不成就算失败，不换个地方写**：来源保险库建不出来，那个保险库的条目计为失败，不改投默认保险库；任何一次保存遇到"已过期"都不重发，计为失败；星标写不进去也计入失败。
- **同一个通行密钥（同站点、同凭据 ID）私钥不同时，保留保险库里已有的**：这项检查覆盖所有保险库，并且在写入之前做。“已有的”包括已存档的条目、最近删除（还能恢复）的条目、未解决同步冲突的每一个版本上的通行密钥：平台在“读取保险库”的回答里用 `setAsidePasskeys` 把它们交给 core（这一项必须给，没有就给空数组；缺了 core 不读这份状态）。它们只用于这项检查，不是合并的目标。永久删除的不算。不论策略是跳过、覆盖还是并存，那一条整条不写入，计为失败（`merge.passkey_conflict`）。同一批导入自己带着同一个通行密钥的两把私钥时（在同一条上，或分在两条上，包括一条来源条目按账号拆成的两条），转换器不替它选，都交给引擎；引擎把带着这个通行密钥的每一条都拒绝，谁排在前面不影响结果。哪一把私钥网站还认，从文件里看不出来，换掉可能让能用的通行密钥失效。
- **外部工具的输出原样交给 core**：平台不要先解析再重新编码，那样会先替 core 决定重复成员取哪一个。实时 `op` CLI 导入把每份 `op item get` 的输出以 U+001E 开头依次拼接后交给 core，任何一份被拒，整个预览被拒。
- **功能之间互相打架时，先看能不能用产品规则把它们错开**（比如上面的独占），再考虑写代码去处理两者同时发生的每一种组合。需要定产品规则的，尽早问。
- Windows 直接实现 `MergeStore` trait（`apps/windows/src/migration_bridge.rs`）。Apple、Android 通过 `keyfold_merge_begin / step / free` 用 JSON 一问一答驱动同一个引擎，协议写在 `core/ffi/include/keyfold_ffi.h` 里。适配代码分别在 `MigrationBridge.swift` 和 `MigrationMergeStore.kt`。
- 预览里的"重复数"同样由 core 给出（`keyfold_merge_duplicate_flags`）。
- **core 的拒绝原因是稳定的代码**（`merge.passkey_conflict`、`merge.damaged_source_item`、`merge.target_changed`、`merge.target_missing`、`merge.store_unreadable`、`merge.session_closed`），平台在显示前换成当前语言的文案（`locales/*.json` 里的 `migrate.err*`）。新增代码时同时加五种语言的文案，不要在平台代码里写死某一种语言。

**改合并语义只改 core，并在 `merge/tests.rs` 里加测试。** 平台测试只验证平台自己做的事（五个操作是否照做、独占、锁定中止、手动粉碎），不要在三个平台的测试里各自再断言一遍合并规则。平台适配层里不要出现"如果 core 返回 X 就再改成 Y"这种补丁；发现平台之间行为不一致，就把那条规则收进 core，由请求参数带入平台才知道的东西（默认保险库名、默认验证码标签、无标题条目的名字）。

### 已知还没下沉完的部分

- **验证码解析**：Apple 的 `OTPAuthParser.swift` 和 Android 各有一份 `otpauth://` 解析，与 `core/crypto/src/totp.rs` 并存。改解析规则时三处都要看。Apple 系统凭据导出已通过 `keyfold_parse_exchange_otps` 复用 core 的无损解析，`PasskeySupport.swift` 只做系统对象转换。Base32 种子按字节读、只认 ASCII（与 core 的 `decode_base32_secret` 一致），不要先做 Unicode 大小写转换（`ß` 会变成 `SS`）。
- **新注册的通行密钥挂到哪个登录项**：Apple（`PasskeySupport.swift`）、Android（`VaultController.kt`）、Windows（`vault.rs`）各写了一遍，只共用了用户名比较规则。
- **Windows 的预览重复标记**在解析文件时就算好，那时用户还没选保险库模式，所以不分保险库；Apple 是按所选模式算的。

## core 的硬约束

- `core/crypto`、`core/migration` 保持 `#![forbid(unsafe_code)]`。
- 不新增外部 crate；必须能 `--offline` 构建。
- 通行密钥私钥只存在于密文里，不出现在明文落盘、日志、`Debug` 输出、系统自动填充索引、扩展存储或界面中。导入时判断“这份凭据其实带着通行密钥私钥”，标记和私钥都在整份凭据上查（含包装对象里与 `_0` 并列的成员，深度以 JSON 解析器的上限为准），不要按位置或层数另设范围。

## 以"表"代替"逐项补丁"

需要回答"这个输入是否被完整处理"时，用声明式的白名单表加一个闭合测试，而不是在各条解析路径里各自决定要不要告警。例子：`core/migration/src/providers/cxf/schema.rs` 的结构表，配套测试保证表里每个成员都确实被转换器带进了结果。给表加成员时必须同时让转换器处理它，否则测试会失败。

## 导入代码的两条固定做法

- **成倍复制前先计预算。** 把同一段源文本复制进多个派生条目之前（一个外层发行方配多个 OTP 种子、一组域名配多个拆分账号），先调用预算入口：凭据处理函数用 `ItemDraft::charge_expansion`，装配段用 `charge_cxf_metadata_budget`。只复制一次的值不用计，它受源文件大小约束。
- **用户名要么逐字比较，要么只按 ASCII 折叠大小写。** 合并引擎判断“同一条”时用户名逐字比较。需要不分大小写的地方（转换器判断通行密钥属于条目里的哪个账号、平台决定新注册的通行密钥挂到哪个登录项）只折叠 A–Z：core 里用 `eq_ignore_ascii_case`，平台上对应 `foldUserAscii` / `foldUserASCII`，不要直接用 `lowercase()`、`equals(ignoreCase)`、`lowercased()`、`caseInsensitiveCompare`：它们对 `ı`、`ſ`、`İ` 这类字符结论互不相同，三个平台会得出不同答案。
- **把网址读成站点时，不能丢掉网址里别的内容，也不能把它明文显示出来。** 这件事只有一处实现：`core/migration/src/providers/urls.rs`，所有导入来源共用。
  - **读网址用 `WholeUrls::read`**（只要站点列表时用 `read_sites`）。它在一次调用里先保全、再取站点：带用户名密码的网址整条另存为受保护字段 `URL Credentials`（并告警，告警会留住源文件）；带 `?参数` 或 `#片段` 的整条另存为受保护字段 `Original URL`。**读不出有效站点的网址也整条另存为 `Original URL`**，不论它有没有密码或参数：站点读不出来时，这是它唯一留下的地方。“这条网址除了站点还说了别的吗”只问 `WholeUrls::says_more`。不要自己先校验再保全，也不要对一段文字取站点、对另一段文字保全。
  - **几个基础判断（`url_has_embedded_userinfo`、`url_has_query_or_fragment`、`strip_url_userinfo`、`url_location_only`）对任何一段文字都成立**：多行就逐行看；`@` 后面没有主机的坏网址，前面的用户名密码照样算。调用方不需要、也不应该为了得到正确答案先自己拆。
  - 一段文字有多行时，每行是一个网址（`address_lines`）。CXF 的 `urls` 数组元素在收进来时就按行展开。逗号、分号只有 1Password 的网址值才当分隔符（`split_url_list`，它不在 `?`、`#` 之后拆，也不在用户名密码中间拆；它对整段文字只扫固定几遍，改它时不要在循环里再去扫后面的文字）；其他来源里逗号、分号是网址的一部分。
  - 把网址抄进明文字段（`Additional URL`、`Server URL` 等）用 `WholeUrls::show`；把网址当主机名或标题显示用 `shown_host`。**来源把一个值给成主机或端点时**（1Password 和 CXF 的服务器 / 数据库主机、API 端点）用 `shown_location` / `shown_endpoint`，跳板机用 `shown_jump_host`（保留 `用户@主机:端口`，去掉密码、参数、片段）：明文位置只放可显示的部分，原值记下来交给 `keep`。分组里同一个位置出现第二次、落回普通字段的主机值也要过这一道。
  - 来源里本来就是独立 URL 字段的（自定义字段），保持原样整条保存；只有带用户名密码时改为受保护。
- **CXF 转换的边界原则（与 1Password / Apple Passwords 对齐，不堆复杂兼容猜测）**（`providers/cxf`）：
  - **跨条目互相独立**：每个 CXF 条目独立转换，不做跨条目的 passkey `userName` / `userHandle` / `hmacSecret` 互相回填。文档级唯一跨条目检查是通行密钥私钥冲突（同 `(rpId, credentialId)` 不同私钥），标脏并告警，最终由合并引擎（`merge/passkeys.rs`）统一拦截。
  - **一条 CXF 条目对应一个主账号**：不再把单条条目里的多个 `basic-auth` 拆成多个登录项，也不做域名反扣与 TOTP 跨账号重分配；第 2 个及之后的 `basic-auth` 作为受保护字段（`Additional Login N ...`）留在主条目上，其 URL 不拓宽主条目的自动填充 `domains`。只有一份账号且同站点只有一个通行密钥用户名时允许别名。有多份账号时，即使只有一个具名的通行密钥，也要核对主账号，其他账号的通行密钥与其恢复字段一起拆出。
  - **通行密钥归属与冲突即拒收**：非登录项或混合条目（Server / Database / API Key / SSH Key / Secure Note）携带通行密钥时，始终把通行密钥按 `(rpId, exact_user_name)` 拆成独立 Passkey Login，不与非登录主条目混用。单凭据内 HMAC 别名冲突、或同条目重复通行密钥在 `userHandle` / `userName` / HMAC / 无名 `userDisplayName` 上冲突时，整组原子拒收（连同其 `own_fields` 丢弃、标 `has_damaged_credentials = true` 并告警）；私钥冲突证据在过滤损坏组前记录，即使该组没有产出条目，其他受影响条目仍带 `hasPasskeyConflict` 交给合并引擎整条拒绝（`merge.passkey_conflict`）。
  - **不识别的第三方凭据类型直接跳过**：10 种标准 CXF 凭据类型之外的未知类型不猜测字段类型、不递归扁平化展开，直接原子跳过并记录 `unsupported_credential_skipped` 告警 + 置 `has_damaged_credentials = true`（仍拦截含通行密钥私钥材料的载荷）。
  - **凭据处理采用原子暂存提交**：包装层/审计字段先写入局部暂存区，各 `absorb_*` 返回 `Result<(), ()>`；仅 `Ok(())` 才提交到 `ItemDraft`，`Err(())` 自动丢弃全部暂存字段、零副作用，并置 `d.item_had_damaged_cred = true`。通行密钥 `key` 以外的成员出现私钥材料时整份拒收。
  - **`convert_cxf_item` 阶段清晰**：读作用域（`read_item_scope`）→ 读凭据（`absorb_credential`）→ API / SSH 密钥归位（`fold_api_and_ssh_keys`）→ 通行密钥归位（`place_passkeys_of_*` / 非登录直接拆分）→ 网址归位（`hand_out_item_addresses`）→ 判定主条目类型 → 产出（主条目 + `emit_passkey_accounts`）。

## 构建与检查

```bash
# Rust 核心
cargo test   --offline --manifest-path core/Cargo.toml --workspace
cargo clippy --offline --manifest-path core/Cargo.toml --workspace -- -D warnings

# Windows
node --test apps/windows/tests/otp_copy_test.mjs
cargo test   --offline --manifest-path apps/windows/Cargo.toml
cargo clippy --offline --manifest-path apps/windows/Cargo.toml -- -D warnings

# 改过 core 后重编预编译库
./scripts/build-apple-core.sh
./scripts/build-android-core.sh

# Apple
swift test --package-path apps/apple

# Android（需要 ANDROID_HOME 指向 SDK）
cd apps/android && ./gradlew :app:testDebugUnitTest :app:assembleDebug --offline

# Chrome 扩展与多语言
node apps/browser/chrome/tests/e2e_security_test.mjs
node scripts/sync-locales.mjs --check
```

- clippy 只检查库代码，不加 `--all-targets`（测试代码里有既有告警）。
- 代码没有统一跑过 `rustfmt`，不要执行 `cargo fmt`，否则会产生大量无关改动。
- Windows 在编译期把扩展文件嵌进程序，改了扩展脚本后要重跑 Windows 测试。
