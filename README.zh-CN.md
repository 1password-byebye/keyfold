[English](README.md) · **简体中文** · [繁體中文](README.zh-TW.md) · [日本語](README.ja.md) · [Русский](README.ru.md)

# <img src="brand/keyfold.svg" alt="" width="40" height="40" align="absmiddle"> Keyfold

> **All your keys. One fold.**
> **所有钥匙，一处收纳。**

Keyfold 是一款**本地优先（Local-First）、零云账号、端到端加密**的个人密码、动态验证码与开发者密钥管理器。

所有密码学核心、修订历史状态机、跨平台线缆协议与数据迁移引擎均由共享 Rust 核心（`#![forbid(unsafe_code)]`）实现，统一服务于 **iOS、macOS、Android、Windows 桌面端与 Chrome 扩展**。你的密码永远先在本机加密后才离开内存——无论保存在系统沙盒、局域网设备直连、桥接至浏览器，还是经由群晖 NAS / 自建服务器异步中继，外部始终只能看到经过完整性认证的不可变密文。

---

## 核心安全原则

- **无云账号、无中心托管**：离线即可创建多个相互隔离的本机身份，随时解锁与管理凭据；主密码与密钥绝不上传到任何第三方服务。
- **双因子解锁缺一不可（`P + K`）**：解包根密钥必须同时提供**主密码（`P`）**与本机 256-bit **独立密钥（`Secret Key / K`）**，单凭主密码或单凭磁盘密文都无法脱机暴力破解。
- **逐条独立子密钥 + 磁盘零明文**：绝不用根密钥直接加密密码条目；每次保存都会生成新 32B `revision_id` 并通过 HKDF 派生专属子密钥，连网站域名、标题、用户名、密码、TOTP 种子、API 密钥、SSH 私钥、备注与自定义字段也一并密封为内容寻址 `<sha256>.kfobj` 密文对象。
- **后量子混合配对与双签名**：面对面跨设备配对采用 **X-Wing HPKE（`ML-KEM-768 + X25519`）**，设备授权与检查点采用 **ECDSA P-256 + FIPS 204 ML-DSA-65 双签名**，抵御“先截获、后量子解密”威胁。
- **诚实的同步状态与确定性历史**：群晖或自建同步中心仅作为不可信的只追加盲密文中继，同步后**绝不宣称“已验证最新”**；多端离线并发编辑完整保留所有分支（`PreserveBranches`），绝不按设备时钟静默覆盖；历史缺口（`MissingParent`）立即暂停同步并保护本机已验证副本。
- **开发者凭据严格隔离自动填充**：API 密钥（`AK/SK`）、服务器 / SSH 私钥、数据库连接与安全笔记严格不参与浏览器网页自动填充，彻底防止误填泄露。
- **内存安全与失败闭环**：核心 crate 强制 `#![forbid(unsafe_code)]` 且禁止 `unwrap` / `expect` / `panic`；所有敏感缓冲区实现 `ZeroizeOnDrop`，切后台、锁定或切换身份立即清零内存根密钥；所有认证失败统一返回 `AuthenticationFailed`。

---

## 全端覆盖矩阵

| 端 | 核心能力 | 本机安全存储与系统防护 |
| :--- | :--- | :--- |
| **iOS / iPadOS**（`apps/apple/KeyfoldiOS`） | 多身份隔离、5 类凭据、8 类自定义字段、TOTP（相机扫码 / 剪贴板文图 / ReplayKit 与截屏屏幕窗口扫码）、Bonjour 局域网与群晖双通道同步、双父冲突合并 | Apple Keychain（`kSecAttrSynchronizable = false`、`WhenPasscodeSetThisDeviceOnly` / Face ID）+ `.completeFileProtection` + 排除 iCloud 整机备份 |
| **macOS**（`apps/apple/KeyfoldMac`，DMG 直接分发） | 原生三栏桌面端、5 类凭据、TOTP（剪贴板文图 + 交互式截屏扫码）、局域网与群晖同步、**内置 `kf` 命令行与 Agent 安全桥接（`KFCLI1`）**、**1Password 一键迁移（`.1pux` / `.csv` / `op` CLI 零落盘直连）** | Apple Keychain（`ThisDeviceOnly`）+ 零明文 `.kfobj` 本地存储 + DMG 内置 `kf`（非 App Store） |
| **Android**（`apps/android`） | Jetpack Compose 原生客户端、Rust JNI 核心（`arm64-v8a` / `x86_64`）、5 类凭据、TOTP（Camera2 + ZXing 扫码 / 剪贴板文图 / MediaProjection 屏幕窗口扫码）、局域网与群晖同步 | Android Keystore 硬件 AES-256-GCM 封装 + `FLAG_SECURE` 防截屏 + `allowBackup=false` |
| **Windows**（`apps/windows`） | 原生 Rust 桌面端、加固本地 UI 服务（一次性引导令牌、`HttpOnly` Cookie、CSRF、严格 Host/CSP）、TOTP 剪贴板文本与 DIB 位图识别、**Chrome 命名管道加密桥接（`KFNM1`）**、**内置 `kf.exe` 命令行与一键加 PATH（`KFCLI1`）**、**1Password 一键迁移** | Windows DPAPI（`CryptProtectData`，`KFDP1`）+ OS 隔离命名管道（零 localhost 端口暴露） |
| **Chrome / Edge MV3**（`apps/browser/chrome`） | 严格精确 HTTPS 域名自动填充（阻断明文 HTTP、Punycode 同形异义与跨源 iframe）、Closed Shadow DOM 隔离 UI、智能保存/更新捕获、TOTP 剪贴板与当前标签页扫码、本机桌面授权与旧库导入 | 原生消息 stdio + **`KFNM1`（ECDH P-256 + HKDF-SHA-256 + AES-256-GCM）**加密隧道与 6 位 SAS 核对码 |
| **群晖 DSM 7.x / 自建中心**（`server/syncd`、`deploy/synology`） | Protocol v0 只追加盲密文同步中心 + 群晖 DSM 7.x 原生 `.spk` 套件与 Docker Compose | 仅存储匿名 `sp_...` 空间与不可变 `.kfobj` 密文，绝不接触主密码、Secret Key 与根密钥 |

全端原生支持 **5 种语言**（`English`、`简体中文`、`繁體中文`、`日本語`、`Русский`）及「跟随系统」，由统一权威词库（[`locales/`](locales/)）同步生成。

---

## 安全算法体系

全部密码学原语统一收口在 [`core/crypto`](core/crypto/) 与 [`core/sync`](core/sync/)，经 [`core/ffi`](core/ffi/) 暴露给各端，并与 Apple CryptoKit 及 Web Crypto 通过双向逐字节互操作测试。

| 算法与标准 | 用途类别 | 加密 / 签名侧 | 解密 / 验签侧 | 关键规格与防降级边界 |
| :--- | :--- | :--- | :--- | :--- |
| **Argon2id v1.3**<br>RFC 9106 | 双因子主密钥派生（KDF） | `UTF-8 NFC(P)` + 256-bit `Secret Key (K)` + 16B 随机盐 → 32B 临时 `UnlockKey` | 解包前强制校验参数在安全区间内，再以相同盐与 `P + K` 重算 `UnlockKey` | 默认 `64 MiB · 3 iter · 4 lanes`<br>硬下限 `64 MiB / 3 iter`，上限 `512 MiB / 16 iter` |
| **AES-256-GCM**<br>NIST SP 800-38D | 认证加密（AEAD） | ① 用 `UnlockKey` 封装 32B 随机 `VaultRootKey`（115B `KFW1`）<br>② 用单条 `SubKey` 密封条目载荷（`KFR1`） | 重建完整结构化 AAD 并验证 128-bit GHASH 标签，**先验后解**，失败不输出明文 | 256-bit 密钥 · 12B 新 CSPRNG Nonce · 16B Tag<br>AAD 绑定版本、库 ID、代次、参数/父历史与作者设备 |
| **HKDF-SHA-256**<br>RFC 5869 | 密钥层级与域隔离派生 | 从 `VaultRootKey` 按 `Salt(vault_id ‖ gen)` 与 `Info(用途 ‖ rev_id)` 为每次写入派生独立 32B `SubKey` | 读取已认证 `KFR1` 头部 `rev_id`，确定性重算对应 `SubKey`，用完即清零 | 4 类显式用途域隔离：`ItemRevision` / `AttachmentChunk` / `LocalIndex` / `BackupArchive` |
| **X-Wing HPKE**<br>ML-KEM-768 + X25519 + SHA3-256 | 后量子混合非对称配对 | 面对面配对时，旧设备用新设备一次性公钥单次封装 `Secret Key` 与 `KFW1` | 新设备校验 TTL 未过期且未被重放，解封后**立即销毁**临时私钥种子 | PK `1216 B` · Enc `1120 B`<br>与 Apple CryptoKit `XWingMLKEM768X25519` 逐字节互通 |
| **ECDSA P-256 + ML-DSA-65**<br>FIPS 186 / FIPS 204 | 经典 + 后量子双签名 | 设备授权、成员变更与检查点证明同时由 P-256 与 ML-DSA-65 签名 | 必须**两枚签名同时验过**且域分离 `context` 逐字节一致，缺一即拒 | P-256 支持 Secure Enclave / StrongBox / TPM<br>ML-DSA-65 PK `1952 B` · Sig `3309 B` |
| **`KFNM1` 桥接隧道**<br>ECDH P-256 + HKDF + AES-256-GCM | 浏览器 ↔ 原生宿主 / 桌面端 | 通过 OS stdio / 命名管道建立临时 P-256 加密会话 + 单调递增 64-bit `seq` | 校验防重放序号、精确域名匹配与 6 位 SAS 核对码 | 浏览器通信零 localhost TCP 端口暴露 |
| **SHA-256**<br>FIPS 180-4 | 内容寻址、校验和与会话指纹 | ① 计算 `KFR1` 密文的对象 ID<br>② 应急卡 24-bit 校验和<br>③ 6 组配对会话指纹 | 拉取密文先行核对 `SHA-256(bytes) == ObjectId`；应急卡错 1 字符即检出 | 32B 摘要；应急卡 32 字符无歧义表（去 `0/O/1/I/L`）编码为 14 组 `KF1-XXXX-...` |
| **TOTP (HMAC-SHA1/256)**<br>RFC 6238 | 离线动态验证码 | Base32 种子随条目字段加密进 `KFR1` | 解锁后仅在本机内存离线计算 6 位动态验证码 | 周期 `30s`，零网络请求 |
| **OS CSPRNG**<br>`getrandom` | 真随机与无偏密码生成 | 生成密钥、盐、Nonce、修订号、随机强密码与易记词组 | — | 拒绝采样消除模偏差 |

---

## 数据如何安全保存

Keyfold 把“钥匙”与“保险箱密文”在存储介质与内存生命周期上彻底拆离，任何单一存储介质被读取都不会泄露明文。

```mermaid
flowchart LR
    subgraph Input["本机瞬态输入（仅内存）"]
        P["主密码 P (UTF-8 NFC)"]
        K["256-bit Secret Key (K)"]
        REC["登录 / AK-SK / SSH / 数据库 / TOTP / 自定义字段 JSON"]
    end

    subgraph Core["Rust 共享加密核心 core/crypto（ZeroizeOnDrop）"]
        A2["Argon2id v1.3<br/>64 MiB · 3 iter · 4 lanes · 16B Salt"]
        W["AES-256-GCM Seal<br/>AAD 绑定 vault_id / gen / KDF 参数"]
        VRK["VaultRootKey (32B 随机根密钥)<br/>仅解锁态驻留内存"]
        HK["HKDF-SHA-256<br/>Salt=vault_id‖gen · Info=rev_id"]
        S["AES-256-GCM Seal<br/>12B 新 Nonce · AAD 绑定父版本与作者"]
    end

    subgraph Storage["本机隔离持久化"]
        KC["系统硬件安全存储（仅本机）<br/>Apple Keychain / Android Keystore / Windows DPAPI"]
        WRAP["spaces/sp_.../root-key.kfwrap<br/>115B KFW1 密文包"]
        OBJ["spaces/sp_.../objects/&lt;sha256&gt;.kfobj<br/>不可变 KFR1 密文对象"]
        KIT["离线纸质应急卡<br/>14 组 KF1-XXXX-... (含 24-bit 校验)"]
    end

    P --> A2
    K --> A2
    K --> KC
    K --> KIT
    A2 -->|UnlockKey 32B| W
    VRK --> W
    W --> WRAP
    VRK --> HK
    HK -->|单次修订 SubKey 32B| S
    REC --> S
    S -->|SHA-256 内容寻址| OBJ
```

1. **根密钥与主密码解耦（`KFW1` 定长 115 字节）**：真正保护保险库的是 256-bit 随机 `VaultRootKey (VRK)`，由 `Argon2id(NFC(P), K, salt)` 派生的临时 `UnlockKey` 经 AES-256-GCM 封装。修改主密码时仅重包 115B `KFW1`，无需重写历史密文对象，且任何降低 KDF 参数的篡改都会被下限检查与 GCM AAD 验签拦截。
2. **逐条独立子密钥与不可变密文对象（`KFR1`）**：每次新增、编辑或合并都会生成新 32B `revision_id` 并派生独立 HKDF `SubKey`，落盘路径为 `spaces/sp_<32-hex>/objects/<sha256>.kfobj`，不含域名、用户名或类型特征。
3. **本机多身份隔离与内存清零**：每个本地身份拥有独立 `vault_id`、系统安全存储槽位与密文目录；同一时刻最多仅一个身份的 `VaultRootKey` 驻留内存，切换身份、锁定或切后台立即清零根密钥与明文列表。

---

## 数据如何安全传递

1. **面对面新设备配对（抗量子 X-Wing HPKE）**：新设备生成带短时 TTL（默认 3 分钟）和单次消费锁的一次性 `ML-KEM-768 + X25519` 密钥对；双方分别计算 **6 组会话指纹**并经人工核对一致后，旧设备才单次封装发送 `Secret Key (K)` 与 `KFW1`——**全程绝不传输主密码**。新设备解封后立即擦除临时种子，并保持锁定态等待本机输入主密码。
2. **跨平台统一线缆帧（`KFS1`）**：局域网直连采用 [`core/sync/src/wire.rs`](core/sync/src/wire.rs) 长度前缀帧（单帧负载 `<= 4 MiB`、头信息 `<= 32 KiB`），与群晖 / 自建中心交换**逐字节完全相同的不可变 `.kfobj` 密文**。Bonjour（`_keyfold._tcp`）仅用于局域网定位，绝不作为信任锚点。
3. **浏览器加密桥接（`KFNM1`）**：Chrome / Edge 扩展与本地 `keyfold-native-host` 及 Windows 桌面端命名管道间建立临时 ECDH P-256 + HKDF-SHA-256 + AES-256-GCM 隧道，零明文 localhost 端口暴露。

---

## 多设备如何保证同步安全

Keyfold 同时支持**局域网设备直连**与**可选群晖 / 自建同步中心（`server/syncd`）**双通道，所有入站密文均须通过同一套 **5 步客户端校验管线**：

```mermaid
flowchart TB
    subgraph Channels["双通道密文传输（携带同一份不可变 .kfobj）"]
        LAN["通道 A：局域网设备直连<br/>Bonjour / TCP + Rust KFS1 帧 + 检查点核对"]
        HUB["通道 B：群晖 / 自建 keyfold-syncd<br/>Protocol v0 只追加盲密文中继 · 独立设备令牌"]
    end

    subgraph Verify["客户端 5 步安全接收管线（core/crypto + core/sync）"]
        S1["1. 传输限额与摘要校验<br/>流式限制 &lt;= 4 MiB · 核对 SHA-256(bytes) == ObjectId"]
        S2["2. 端到端 AEAD 密码认证<br/>校验 vault_id / key_gen / AAD / AES-256-GCM Tag（失败拒收）"]
        S3["3. 修订历史 DAG 状态机<br/>校验父版本连续性，拒绝重放旧版本覆盖新状态"]
        S4{"历史分支判断"}
        GAP["MissingParent 缺失前序版本<br/>立刻暂停同步 · 保留本机已验证副本"]
        CONF["PreserveBranches 并发多分支<br/>完整保留所有修改 · 手动核对后写入双父合并 Merge(revA, revB)"]
        OK["SingleHead 收敛落盘<br/>原子写入 .kfobj 与不透明同步进度"]
    end

    subgraph Honest["诚实同步状态显示"]
        H1["直连核对检查点一致 → 已与设备直连核验"]
        H2["仅经群晖/自建中心 → 群晖已同步 · 未独立核验"]
    end

    LAN --> S1
    HUB --> S1
    S1 --> S2 --> S3 --> S4
    S4 -->|缺父版本| GAP
    S4 -->|并发冲突| CONF
    S4 -->|单头收敛| OK
    OK -->|来自直连且检查点一致| H1
    OK -->|仅来自中继中心| H2
```

- **群晖 / 自建中心被攻破也无法泄密、篡改或静默藏匿**：`server/syncd` 仅校验独立设备令牌（常量时间比较），只提供 `LIST` / `FETCH` / `PUT`（只追加、拒绝覆写与删除），无主密码、无 Secret Key、无根密钥；篡改会被 `SHA-256` 或 GCM 拒收；藏匿中间历史会触发 `MissingParent`；仅靠中继同步永远诚实显示为「未独立核验」，直至与另一台可信设备直连核对检查点一致。
- **拒绝按设备时钟静默覆盖（无 LWW 丢数）**：多端离线修改同一条目后，无论同步先后顺序如何，状态机必然返回 `PreserveBranches`，在冲突合并工作台完整保留双分支并写入双父合并密文（`parents = [revA, revB]`）。

---

## 威胁模型与安全边界

| 攻击场景 / 单点失守 | 攻击者实际拿到什么 | 为什么仍然无法获取明文或破坏数据 |
| :--- | :--- | :--- |
| **本地沙盒 / 保险库目录被拷贝** | `root-key.kfwrap`、`objects/<sha256>.kfobj`、本地显示名 | 全部为 AES-256-GCM 密文与哈希文件名；同时缺少主密码 `P` 与系统保护的 `Secret Key (K)` |
| **群晖 NAS / 自建中心被攻破** | 匿名空间 `sp_...`、不可变 `.kfobj`、独立设备接入令牌 | 中心无 `P`、无 `K`、无 `VRK`；篡改被 GCM 拦截；漏发/藏匿被 `MissingParent` 与直连检查点识破 |
| **局域网流量被窃听或重放** | `KFS1` 密文帧、一次性 `X-Wing HPKE` 密文 | 端到端加密；配对有 6 组指纹防中间人、短时 TTL、单次消费锁与抗量子封装 |
| **仅主密码 `P` 泄露或被猜出** | 主密码 `P` | 缺少 256-bit `Secret Key (K)` 无法派生 `UnlockKey` |
| **仅纸质应急卡（`KF1-...`）遗失** | 256-bit `Secret Key (K)` | 不含主密码 `P` 也不含密文库，单独无法解密 |
| **仅系统钥匙串 / DPAPI / Keystore 被读取** | 本机 `Secret Key (K)` | 不存主密码 `P`，仍需通过 Argon2id 校验主密码 |

---

## 一键迁移中心（1Password 立即可用 + 多平台预留）

由共享无依赖 Rust crate [`core/migration`](core/migration/) 驱动（`#![forbid(unsafe_code)]`、`ZeroizeOnDrop`），已在 **macOS** 与 **Windows** 桌面端上线：

- **1Password（现已支持）**：
  - **`.1pux`（1Password 8 官方导出 ZIP）与 `.csv`（1Password 7/8）拖放导入**：完整映射网站登录、API 密钥（`AK/SK`）、服务器、SSH 密钥（PEM 私钥与公钥）、数据库、安全笔记、TOTP `otpauth://`、收藏与自定义分组字段；支持重复项策略（跳过 / 覆盖 / 全部保留）与**导入成功后零字节覆写安全粉碎临时明文导出文件**。
  - **1Password 桌面端 CLI (`op`) 零落盘直连**：开启 1Password 8 CLI 集成后，通过 Touch ID / Windows Hello 直接经内存管道读取并加密入库，硬盘零明文残留。
- **预留多平台扩展槽（即将支持）**：`Apple 密码（CSV / Apple CXF）`、`Chrome / Edge 密码`、`Bitwarden / Vaultwarden`、`KeePass / KeePassXC` 已按统一 `VaultImporter` 接口注册在 `MigrationRegistry` 中。

---

## 仓库结构

```text
keyfold/
├── core/                        # 跨平台共享 Rust 工作区（#![forbid(unsafe_code)]）
│   ├── crypto/                  # Argon2id、HKDF、AES-256-GCM (KFW1/KFR1)、X-Wing HPKE、P-256 + ML-DSA-65、TOTP
│   ├── sync/                    # 修订历史 DAG（PreserveBranches / MissingParent）与 KFS1 线缆协议
│   ├── migration/               # 可扩展零依赖迁移引擎（1Password .1pux/.csv/op CLI + 预留多平台）
│   ├── ffi/                     # 防 Panic、释放前清零的 C ABI 桥接层（Apple XCFramework / Android JNI）
│   └── native-host/             # KFNM1 端到端加密 Chrome Native Messaging 与 Windows 命名管道桥接
├── server/
│   └── syncd/                   # 可选单二进制 Rust 盲密文同步中心（Protocol v0）
├── deploy/
│   ├── container/               # 多阶段非 root 容器构建
│   └── synology/                # 群晖 DSM 7.x 原生 .spk 套件与 Container Manager Compose
├── apps/
│   ├── apple/                   # Swift 6 + SwiftUI 共享包（KeyfoldTransport/Core/UI）+ KeyfoldiOS + KeyfoldMac
│   ├── android/                 # Kotlin + Jetpack Compose + Rust JNI（Camera2/ZXing/MediaProjection TOTP 与同步）
│   ├── windows/                 # 原生 Rust Windows 桌面端（DPAPI + KFNM1 Chrome 桥接 + 1Password 迁移）
│   └── browser/chrome/          # Chrome / Edge MV3 扩展（Closed Shadow DOM + KFNM1 + 5 语种 _locales）
├── locales/                     # 5 语种单一权威词库（zh-Hans、zh-Hant、en、ja、ru）
├── protocol/                    # Protocol v0 密文同步契约与客户端接收校验顺序
├── docs/                        # 系统架构与密码学技术规范
└── scripts/                     # 全端构建与词库同步脚本（Apple XCFramework / Android JNI / 群晖 SPK / Windows / locales）
```

---

## 快速构建与验证

```bash
# 1. 校验 5 语种词库与全端 31 份原生多语言文件完整性
node scripts/sync-locales.mjs --check

# 2. Rust 核心（crypto / sync / migration / ffi / native-host）测试与严格 Clippy
cd core
cargo test --offline
cargo clippy --workspace --all-targets -- -D warnings

# 3. 盲密文同步中心（server/syncd）测试
cd ../server/syncd
cargo test --offline
cargo clippy --all-targets -- -D warnings

# 4. Windows 桌面端 + Chrome KFNM1 命名管道 + 1Password 迁移端到端测试
cd ../../apps/windows
cargo test --offline
cargo clippy --all-targets -- -D warnings
cargo build --release --offline

# 5. Chrome MV3 扩展安全、KFNM1 跨语言互通与 5 语种 E2E 测试
cd ../..
node apps/browser/chrome/tests/e2e_security_test.mjs

# 6. Apple（iOS + macOS）：重建 XCFramework、SwiftPM 测试与统一工程双端构建
./scripts/build-apple-core.sh
cd apps/apple && swift test
xcodebuild -project Keyfold.xcodeproj -scheme KeyfoldMac -sdk macosx ARCHS=arm64 ONLY_ACTIVE_ARCH=YES CODE_SIGNING_ALLOWED=NO build
xcodebuild -project Keyfold.xcodeproj -scheme KeyfoldiOS -sdk iphonesimulator ARCHS=arm64 ONLY_ACTIVE_ARCH=YES CODE_SIGNING_ALLOWED=NO build

# 7. Android：单元测试与 Debug APK 构建
cd ../android && ./gradlew testDebugUnitTest assembleDebug --offline
```

---

## 文档与安全状态

- 架构设计与信任边界：[`docs/architecture.md`](docs/architecture.md)
- 密码学方案与安全不变量：[`docs/cryptography.md`](docs/cryptography.md)
- 密文同步传输契约 v0：[`protocol/README.md`](protocol/README.md)

> **安全状态提示**：Keyfold 已完成共享 Rust 核心、群晖 `syncd` 以及 iOS、macOS、Android、Windows 与 Chrome MV3 扩展的端到端实现与自动化测试验证，但尚未完成独立第三方密码学安全审计。在完成独立审计前，请勿将其作为不可替代的高价值生产密钥的唯一保管方式。
