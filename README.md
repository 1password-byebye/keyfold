# Keyfold

> **All your keys. One fold.**
> **所有钥匙，一处收纳。**

Keyfold 是一款**本地优先（Local-First）、零云账号、端到端加密**的个人密码与密钥管理器。

所有密码学核心、修订历史状态机与跨平台线缆协议均由共享 Rust 核心（`#![forbid(unsafe_code)]`）实现，供 iOS、macOS 以及后续 Android、Windows 统一调用。你的密码永远先在本机加密后才离开内存——无论存储在手机沙盒、在局域网设备间直连传输，还是通过自建服务器 / 群晖 NAS 异步中继，外部始终只能看到经过完整性认证的不可变密文。

---

## 核心安全原则

- **无云账号、无中心托管**：离线即可创建多个相互隔离的本机身份，随时解锁与管理凭据；主密码与密钥绝不上传到任何第三方服务。
- **双因子解锁缺一不可**：解锁根密钥必须同时提供**主密码（`P`）**与本机 256-bit **独立密钥（`Secret Key / K`）**，单凭主密码或单凭磁盘密文都无法脱机暴力破解。
- **逐条独立子密钥 + 磁盘零明文**：绝不用根密钥直接加密密码条目；每次保存都会生成新修订号并通过 HKDF 派生专属子密钥，连网站域名、标题、备注、TOTP 种子与自定义字段也一并加密，磁盘文件名仅为密文的 SHA-256 哈希。
- **后量子混合配对与双签名**：跨设备当面配对采用 **X-Wing HPKE（`ML-KEM-768 + X25519`）**，设备授权与检查点采用 **ECDSA P-256 + FIPS 204 ML-DSA-65 双签名**，抵御“先截获、后量子解密”威胁。
- **诚实的同步状态与确定性历史**：自建中心或群晖仅作为不可信的盲密文只追加中继，同步后**绝不宣称“已验证最新”**；多端离线并发编辑完整保留所有分支，绝不按设备时钟静默覆盖；历史缺口立即暂停同步并保留本机副本。
- **内存安全与失败闭环**：密码核心 crate 强制 `#![forbid(unsafe_code)]` 且禁止 `unwrap` / `expect` / `panic`；所有密钥与明文缓冲区实现 `ZeroizeOnDrop`，切后台或切换身份立即擦除内存根密钥并清空明文列表；所有认证失败统一返回 `AuthenticationFailed` 防旁路探测。

---

## 安全算法体系

Keyfold 的全部密码学原语统一收口在 [`core/crypto`](core/crypto/) 与 [`core/sync`](core/sync/)，经 [`core/ffi`](core/ffi/) 暴露给各端，并与 Apple CryptoKit 通过双向逐字节互操作测试。

| 算法与标准 | 用途类别 | 加密 / 签名侧 | 解密 / 验签侧 | 关键规格与防降级边界 |
| :--- | :--- | :--- | :--- | :--- |
| **Argon2id v1.3**<br>RFC 9106 | 双因子主密钥派生（KDF） | 输入 `UTF-8 NFC(主密码 P)` + 强制 256-bit `Secret Key (K)` + 16B 随机盐，派生 32B 临时 `UnlockKey` | 解包前强制校验参数在安全区间内，再以相同盐与 `P + K` 重算 `UnlockKey` | 默认 `64 MiB · 3 iter · 4 lanes`<br>硬下限 `64 MiB / 3 iter`，上限 `512 MiB / 16 iter`（防降级与 DoS） |
| **AES-256-GCM**<br>NIST SP 800-38D | 认证加密（AEAD） | ① 用 `UnlockKey` 封装 32B 随机 `VaultRootKey`（`KFW1`）<br>② 用单条 `SubKey` 密封账号载荷（`KFR1`） | 重建完整结构化 AAD 并验证 128-bit GHASH 标签，**先验后解**，失败不输出任何明文 | 256-bit 密钥 · 12B 每次新 CSPRNG Nonce · 16B Tag<br>AAD 绑定版本、库 ID、代次、参数/父历史与作者设备 |
| **HKDF-SHA-256**<br>RFC 5869 | 密钥层级与域隔离派生 | 从 `VaultRootKey` 按 `Salt(vault_id ‖ key_gen)` 与 `Info(用途 ‖ revision_id)` 为每次写入派生独立 32B `SubKey` | 读取已认证 `KFR1` 头部 `revision_id`，确定性重算对应 `SubKey`，用完即清零 | 4 类显式用途域隔离：`ItemRevision` / `AttachmentChunk` / `LocalIndex` / `BackupArchive` |
| **X-Wing HPKE**<br>ML-KEM-768 + X25519 + SHA3-256 + RFC 9180 | 后量子混合非对称密钥封装 | 面对面配对时，旧设备用新设备一次性公钥单次封装 `Secret Key` 与 `KFW1` | 新设备校验 TTL 未过期且未被重放，解封后**立即销毁**临时私钥种子 | PK `1216 B` · Enc `1120 B`<br>`kem=0x647a` · `kdf=0x0001` · `aead=0x0002`（与 Apple CryptoKit 逐字节互通） |
| **ECDSA P-256 + ML-DSA-65**<br>FIPS 186 / FIPS 204 | 经典 + 后量子双签名 | 设备授权、成员变更与检查点证明同时由硬件安全芯片 P-256 与 ML-DSA-65 签名 | 必须**两枚签名同时验过**且域分离 `context` 逐字节一致，缺一即拒 | P-256 支持 Secure Enclave / StrongBox / TPM<br>ML-DSA-65 PK `1952 B` · Sig `3309 B`（与 Apple CryptoKit 互通） |
| **SHA-256**<br>FIPS 180-4 | 内容寻址、校验和与会话指纹 | ① 计算 `KFR1` 密文的对象 ID（64 位十六进制）<br>② 应急卡 24-bit 校验和<br>③ 6 组配对会话指纹 | 拉取密文时先行核对 `SHA-256(bytes) == ObjectId`；输入应急卡错 1 字符即检出 | 摘要 `32 B`；应急卡采用 32 字符无歧义表（去 `0/O/1/I/L`）编码为 14 组 `KF1-XXXX-...` |
| **TOTP (HMAC-SHA1/256)**<br>RFC 6238 | 离线动态验证码 | Base32 种子随账号字段一并加密进 `KFR1` | 解锁后仅在本地内存中离线计算 6 位动态验证码 | 周期 `30s`，零网络请求 |
| **OS CSPRNG**<br>`getrandom` | 真随机与无偏密码生成 | 生成 `vault_id`、`SecretKey`、`VaultRootKey`、盐、Nonce、`revision_id`、随机强密码与易记词组 | — | 拒绝采样消除模偏差 |

---

## 数据如何安全保存

Keyfold 把“钥匙”与“保险箱密文”在存储介质与内存生命周期上彻底拆离，任何单一存储介质被读取都不会泄露明文。

```mermaid
flowchart LR
    subgraph Input["本机瞬态输入（仅内存）"]
        P["主密码 P (UTF-8 NFC)"]
        K["256-bit Secret Key (K)"]
        REC["账号 + 域名 + TOTP + 8 类扩展字段 JSON"]
    end

    subgraph Core["Rust 共享加密核心 core/crypto（ZeroizeOnDrop）"]
        A2["Argon2id v1.3<br/>64 MiB · 3 iter · 4 lanes · 16B Salt"]
        W["AES-256-GCM Seal<br/>AAD 绑定 vault_id / gen / KDF 参数"]
        VRK["VaultRootKey (32B 随机根密钥)<br/>仅解锁态驻留内存"]
        HK["HKDF-SHA-256<br/>Salt=vault_id‖gen · Info=rev_id"]
        S["AES-256-GCM Seal<br/>12B 新 Nonce · AAD 绑定父版本与作者"]
    end

    subgraph Storage["本机隔离持久化"]
        KC["系统钥匙串（仅本机 · 不进云同步）<br/>存 Secret Key (K)"]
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

### 1. 根密钥与主密码解耦（`KFW1` 定长 115 字节）
- 真正保护保险库的是 256-bit 随机根密钥 **`VaultRootKey (VRK)`**，而非主密码本身。
- `VRK` 由 `Argon2id(NFC(P), K, salt)` 派生的临时 `UnlockKey` 经 AES-256-GCM 封装为 115 字节 `root-key.kfwrap`（魔数 `KFW1`），并在 AAD 中完整绑定 `vault_id`、`key_generation`、`memory_kib`、`iterations`、`lanes` 和 `salt`。
- **优势**：修改主密码时只需使用新盐与新 Nonce 重新封装 115 字节的 `KFW1`，无需重写成百上千条历史密文对象；同时攻击者若试图篡改文件头降低 Argon2id 迭代参数，会立即被参数下限校验与 GCM AAD 验签拦截。

### 2. 逐条独立子密钥与不可变密文对象（`KFR1`）
- 每次新增、编辑或收藏账号，都会生成全新的 32 字节随机 `revision_id`，并记录父版本谱系（`0 = 新建`、`1 = 编辑`、`2 = 冲突合并`）。
- 平台标题、精确域名、用户名、密码、备注、TOTP 种子以及全部 8 类自定义字段（安全问题、额外密码、一次性密码、文本、网址、邮箱、电话、地址）和分组名称统一序列化后，用该修订版专属的 HKDF `SubKey` 与新 12 字节随机 Nonce 密封为 `KFR1`。
- 落盘路径为 `spaces/sp_<32-hex>/objects/<sha256>.kfobj`——**不含用户名、不含网站域名、不含任何明文特征**；iOS 端同时开启 `.completeFileProtection` 并设置 `isExcludedFromBackup = true`（排除 iCloud/iTunes 整机备份）。

### 3. 本机多身份隔离与内存生命周期保护
- 同一台设备支持多个独立本机身份（如个人、工作），各自拥有独立的匿名 `vault_id`、独立钥匙串槽位与独立密文目录；同一时刻最多仅有一个身份的 `VaultRootKey` 位于解锁态内存。
- 切换身份、主动锁定或 App 退入后台时，立即调用 `wipe()` 覆写内存根密钥、清空内存中的明文条目列表并覆盖隐私遮挡层；复制的密码与验证码通过临时剪贴板（仅本机、45 秒自动过期清空）防止跨设备剪贴板留痕。
- `Secret Key (K)` 存于系统硬件/钥匙串隔离区（`kSecAttrSynchronizable = false`，真机启用 `WhenPasscodeSetThisDeviceOnly` 及已录入生物识别时的 `.biometryCurrentSet`），绝不进入 iCloud Keychain。

---

## 数据如何安全传递

Keyfold 将**设备配对（传递密钥材料）**与**日常同步（传递密文对象）**完全解耦，并用共享 Rust 底层锁定跨平台线缆格式，避免各端各自实现导致协议分叉。

### 1. 面对面新设备配对（抗量子 X-Wing HPKE）
1. 新设备在本机生成一次性 **X-Wing（`ML-KEM-768 + X25519`）** 临时密钥对与 16 字节会话随机数，开启带短时 TTL（默认 3 分钟）和单次消费锁的接收会话。
2. 旧设备拉取新设备临时公钥后，双方分别通过 Rust `keyfold_session_fingerprint` 计算 **6 组会话指纹**（绑定公钥、挑战、空间标识与过期时间）。
3. **人工核对指纹一致后**，旧设备才用 `X-Wing HPKE` 将当前身份的 `Secret Key (K)` 与已加密的 `KFW1` 根密钥包单次封装发送——**全程绝不发送主密码**。
4. 新设备单次解封后立即擦除临时 X-Wing 私钥种子，将 `K` 写入本机钥匙串并保持该身份处于**锁定状态**，用户必须在新设备本机重新输入主密码才能解锁。若指纹不一致或超时，会话立即销毁且不影响原设备离线使用。

### 2. 跨平台统一线缆帧（`KFS1`）与通道无关密文
- 局域网直连采用 [`core/sync/src/wire.rs`](core/sync/src/wire.rs) 定义的 **`KFS1`** 长度前缀帧：`[4B total_len][4B "KFS1"][1B ver=1][4B header_len][JSON header][raw payload]`，硬限制单帧负载 `<= 4 MiB`、头信息 `<= 32 KiB`。
- 无论是局域网直连还是 HTTP/HTTPS 自建中心，传输的都是**逐字节完全相同的不可变 `.kfobj` 密文对象**（内容寻址 `SHA-256` 标识，重复传输天然幂等，不因通道不同重新加密）。
- 局域网 Bonjour（`_keyfold._tcp`）**仅用于网络发现定位，绝不作为信任锚点**。

---

## 多设备如何保证同步安全

Keyfold 同时支持**局域网设备直连**与**可选自建 / 群晖同步中心（`server/syncd`）**两条可交替使用的通道，所有入站密文必须通过同一套严格的 **5 步客户端接收与历史校验流程**。

```mermaid
flowchart TB
    subgraph Channels["双通道密文传输（携带同一份不可变 .kfobj）"]
        LAN["通道 A：局域网设备直连<br/>Bonjour 定位 + Rust KFS1 帧 + 检查点核对"]
        HUB["通道 B：群晖 / 自建 keyfold-syncd<br/>Protocol v0 只追加盲密文中继 · 独立设备令牌"]
    end

    subgraph Verify["客户端 5 步安全接收管线（SyncEngine + core/crypto + core/sync）"]
        S1["1. 传输层限额与摘要校验<br/>流式限制 &lt;= 4 MiB · 核对 SHA-256(bytes) == ObjectId"]
        S2["2. 端到端密码认证（core/crypto）<br/>校验 vault_id / key_gen / AAD / AES-256-GCM Tag（失败拒收不落盘）"]
        S3["3. 修订历史 DAG 状态机（core/sync::History）<br/>校验父版本连续性，拒绝重放旧版本覆盖新状态"]
        S4{"历史分支判断"}
        GAP["MissingParent 缺失前序版本<br/>立刻暂停同步 · 保留本机已验证副本"]
        CONF["PreserveBranches 并发多分支<br/>完整保留所有修改 · 手动核对后写入双父合并 Merge(revA, revB)"]
        OK["SingleHead 收敛落盘<br/>原子写入 .kfobj 与不透明同步进度"]
    end

    subgraph Honest["诚实同步状态显示"]
        H1["经直连核对检查点 → 已与设备直连核验"]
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

### 1. 为什么自建中心 / 群晖被攻破也无法作恶？
- **零信任盲中继**：[`server/syncd`](server/syncd/) 只验证独立的设备接入令牌（常量时间比较，不记录令牌与请求体），绝不接收主密码、Secret Key 或根密钥；仅提供 `LIST`、`FETCH`、`PUT`（追加写入，拒绝覆写与删除），无远程清空或解锁接口。
- **篡改拦截**：任何 1 bit 密文修改或跨库调包都会在步骤 1（`SHA-256`）或步骤 2（`AES-256-GCM AAD` / `ScopeMismatch`）被立即拒收。
- **隐藏更新拦截（诚实状态机）**：因为不可信中继可能故意隐瞒最新对象，客户端在仅通过群晖同步后只会显示**「群晖已同步 · 未独立核验」**；如果中继漏发中间历史导致新版本找不到父版本，`core/sync` 会立即触发 `MissingParent` 暂停同步并保护本机副本；只有与另一台可信设备直连核对检查点一致后，状态才会升级为「已与设备直连核验」。

### 2. 多端离线同时修改同一账号怎么处理？
- 绝不使用“最后修改时间胜出（LWW）”——设备时钟不可信，静默覆盖会导致密码永久丢失。
- 当 Mac 与 iPhone 离线各自修改同一条账号的密码并随后同步时，`core/sync::History` 无论以何种到达顺序都会返回 `PreserveBranches`，在内存中同时保留全部冲突分支供用户逐字段对比。
- 用户确认保留或组合内容后，客户端写入一条同时引用两个父版本（`parents = [revA, revB]`）的不可变合并密文，历史状态机随即收敛为 `SingleHead`，并可无缝同步至其他设备。

---

## 安全边界与威胁模型

| 攻击场景 / 单点失守 | 攻击者实际拿到什么 | 为什么仍然无法获取明文或破坏数据 |
| :--- | :--- | :--- |
| **本地沙盒文件被拷贝** | `root-key.kfwrap`、`objects/<sha256>.kfobj`、本地身份显示名 | 全部为 AES-256-GCM 密文与哈希文件名；同时缺少主密码 `P` 与钥匙串 `Secret Key (K)` 无法解开 |
| **群晖 NAS / 自建服务器被完全攻破** | 匿名空间 `sp_...`、不可变 `.kfobj`、独立设备接入令牌 | 中心无 `P`、无 `K`、无 `VRK`；篡改密文被 GCM 拒绝；漏发/藏匿版本被 `MissingParent` 与直连检查点识破 |
| **局域网流量被窃听或重放** | `KFS1` 密文帧、一次性 `X-Wing HPKE` 密文 | 数据本身端到端加密；配对会话有 6 组指纹防中间人、TTL 过期、单次防重放且具备抗量子保密性 |
| **仅主密码被偷窥或暴力猜出** | 主密码 `P` | 缺少 256-bit `Secret Key (K)` 无法通过 Argon2id 派生 `UnlockKey` |
| **仅纸质离线应急卡丢失** | 14 组 `KF1-XXXX-...`（即 `K`） | 应急卡不含主密码 `P` 也不含密文库，单独无法解密任何账号 |
| **仅系统钥匙串被读取** | 本机 `Secret Key (K)` | 钥匙串不存主密码 `P`，仍需通过 Argon2id 验证主密码才能解包 `VaultRootKey` |

---

## 仓库结构

```text
keyfold/
├── core/                      # 跨平台共享 Rust 核心（#![forbid(unsafe_code)]）
│   ├── crypto/                # Argon2id、HKDF、AES-256-GCM (KFW1/KFR1)、X-Wing HPKE、P-256 + ML-DSA-65、TOTP
│   ├── sync/                  # 修订历史 DAG 状态机（PreserveBranches / MissingParent）与 KFS1 线缆协议
│   └── ffi/                   # 防 Panic、释放前清零的 C ABI 封装层
├── server/
│   └── syncd/                 # 可选单二进制 Rust 盲密文同步中心（Protocol v0，供自建与群晖复用）
├── deploy/
│   ├── container/             # 多阶段非 root 容器构建 Dockerfile
│   └── synology/              # 群晖 DSM Container Manager Compose 配置与套件规划
├── apps/
│   ├── apple/                 # Swift 6 + SwiftUI 双端共享包与原生 App 工程
│   │   ├── Frameworks/        # 预构建三架构 KeyfoldCoreFFI.xcframework (macOS / iOS / iOS Sim)
│   │   ├── Sources/
│   │   │   ├── KeyfoldTransport/  # 通道无关密文传输抽象与 SHA-256 校验
│   │   │   ├── KeyfoldCore/       # Rust FFI 桥接、SyncEngine、Bonjour LAN 直连、Syncd 客户端、Keychain
│   │   │   └── KeyfoldUI/         # iOS 与 macOS 原生三栏界面、冲突合并工作台、双通道同步中心
│   │   ├── KeyfoldiOS/        # iPhone / iPad Xcode 工程与真钥匙串模拟器集成测试
│   │   └── KeyfoldMac/        # macOS 原生三栏 Xcode 工程
│   ├── android/               # Android 端规划（复用 core/ Rust .so）
│   └── windows/               # Windows 端规划（复用 core/ Rust .dll）
├── protocol/                  # Protocol v0 密文交换契约与客户端接收顺序规范
├── docs/
│   ├── architecture.md        # 系统架构、信任边界与同步状态规范
│   └── cryptography.md        # 密码学方案、密钥层级与安全不变量
└── scripts/
    └── build-apple-core.sh    # 一键编译 macOS / iOS / iOS Simulator 三架构 XCFramework
```

---

## 快速构建与验证

### 1. 运行 Rust 加密核心、同步协议与 `syncd` 测试
```bash
# 加密核心 + 修订历史状态机 + KFS1 线缆协议 + 严格 Clippy 检查
cd core
cargo test -p keyfold-crypto -p keyfold-sync
cargo clippy --workspace --all-targets -- -D warnings

# 盲密文同步中心（Protocol v0）测试
cd ../server/syncd
cargo test
cargo clippy --all-targets -- -D warnings
```

### 2. 启动可选本地 / 群晖同步中心（`keyfold-syncd`）
```bash
cd server/syncd
KEYFOLD_BIND=127.0.0.1:8443 \
KEYFOLD_AUTH_TOKEN="replace-with-independent-device-token" \
KEYFOLD_DATA_DIR="./syncd-data" \
cargo run --release
```
群晖 DSM / Docker 部署见 [`deploy/synology/docker-compose.yml`](deploy/synology/docker-compose.yml)（建议仅在家庭内网或 WireGuard / Tailscale VPN 内配合反向代理 HTTPS 使用）。

### 3. 运行 Apple 全栈单测与双端 App（iOS + macOS）
```bash
# （仅修改 Rust core/ 后执行）重新编译三架构 XCFramework
./scripts/build-apple-core.sh

# 运行 Swift 全量测试（含 Rust <-> Apple CryptoKit X-Wing / ML-DSA-65 互通、
# 真实 TCP 双端 KFS1 配对与直连同步、并发冲突双父合并、缺失父版本暂停与离线应急恢复）
cd apps/apple
swift test

# 构建 macOS 原生客户端
xcodebuild -project KeyfoldMac/KeyfoldMac.xcodeproj -scheme KeyfoldMac -destination 'platform=macOS,arch=arm64' build

# 构建 iOS 客户端（真机通用架构编译检查）
xcodebuild -project KeyfoldiOS/KeyfoldiOS.xcodeproj -scheme KeyfoldiOS -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO build
```

---

## 文档与当前状态

- 架构设计与信任边界：[`docs/architecture.md`](docs/architecture.md)
- 密码学方案与安全不变量：[`docs/cryptography.md`](docs/cryptography.md)
- 密文同步传输契约 v0：[`protocol/README.md`](protocol/README.md)

> **安全状态提示**：Keyfold 已完成共享 Rust 密码核心、修订历史引擎、`KFS1` 线缆协议、`server/syncd` 同步中心以及 iOS / macOS 双端客户端实现与自动化测试验证；但系统自动填充扩展（Credential Provider Extension）、Android / Windows 客户端以及独立第三方密码学安全审计尚未完成。正式发布前请勿导入真实生产环境的高价值主密码。
