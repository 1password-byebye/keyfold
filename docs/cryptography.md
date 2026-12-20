# Keyfold 保险库加密与设备解锁设计

本文解释密钥层次、设备授权与平台选型。用户操作见[开库与恢复](product.md#开库与恢复)和[首次配对](product.md#首次配对)。落盘边界、设备撤销和上线验证统一见[安全规则](security.md)。下文的选型和参数仍需跨平台验证与独立评审。

## 1. 密钥层次

建库时分别随机生成 256 位 Secret Key 和 256 位保险库根密钥。主密码和 Secret Key 参与派生解锁密钥，解锁密钥只保护根密钥。

```text
主密码（仅本机输入） + Secret Key（256 位独立随机数）
                         │
             Argon2id（独立随机盐、参数）
                         │
               解锁密钥，仅短时存在
                         │  解开经过认证的密钥包
                         ▼
               随机保险库根密钥
                         │
           按用途、密钥代次和对象版本派生
             ┌───────────┼───────────┐
             ▼           ▼           ▼
         条目版本密钥   附件分块密钥   本机索引密钥
```

## 2. 解锁与内容加密

- **借鉴范围。** [1Password 的公开设计](https://support.1password.com/1password-security/)把账户密码与独立的 128 位 Secret Key 结合，使用 PBKDF2-HMAC-SHA256 和 AES-256-GCM。Keyfold 建议使用 Argon2id 与 256 位独立随机秘密。这里没有复刻其内部协议，也不能仅按位数判定整个产品的强弱。
- **主密码只在本机计算。** 建议以 [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html) 的 Argon2id v1.3 为基础。主密码作为 P，Secret Key 通过标准可选秘密输入 K 传入，另用至少 16 字节随机盐。各端统一使用 NFC 归一化和 UTF-8 编码，参数边界见 [kdf.rs](../core/crypto/src/kdf.rs)。输出 32 字节解锁密钥。先在最低支持机型和自动填充扩展测量 64 MiB、3 轮、4 路，评估可承受的更强配置。解析前检查参数范围，超限或低于安全下限均拒绝，禁止静默省略 K。
- **保护根密钥。** 用 AES-256-GCM 包装随机根密钥。每次重新包装使用新盐和新 nonce，把格式版本、库标识、算法、参数与密钥代次绑定到认证数据。客户端以解包认证结果判断是否成功，无需额外存一份主密码哈希。同步服务可持有加密的密钥包，不能持有解锁密钥或明文根密钥。参考 [OWASP 密钥分层建议](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)。
- **保护每条内容。** 使用 [HKDF-SHA-256](https://www.rfc-editor.org/rfc/rfc5869.html) 做用途隔离。每次新写入使用新的随机版本标识，为每个版本和附件块派生独立密钥，使用 AES-256-GCM 认证加密。对同一密钥不得复用 nonce。对象身份、用途、版本、库与密钥代次须受认证。冲突分支独立加密，重传复用已生成的密文。中心只需识别不透明对象。
- **改密和撤销。** 日常改主密码可重新包装根密钥并更新各端的可信状态。旧备份仍受旧凭据保护。怀疑解锁材料泄露时，仅重新包装无法撤销已有副本，需要按[密钥轮换规则](security.md#数据存储与密钥)处理。

## 3. 配对和设备身份

混合密钥封装用于传递设备授权材料，双签名用于确认设备身份和变更。实现入口见 [pairing.rs](../core/crypto/src/pairing.rs) 和 [signing.rs](../core/crypto/src/signing.rs)。[NIST 对 AES 的评估](https://csrc.nist.gov/projects/post-quantum-cryptography/faqs)仍支持使用 AES-256。

| 层次 | 建议 | 独立验证点 |
| --- | --- | --- |
| 加入设备 | 采用 [X-Wing HPKE](https://developer.apple.com/documentation/cryptokit/hpke/ciphersuite/xwingmlkem768x25519_sha256_aes_gcm_256)，结合 X25519 与 ML-KEM-768。新设备生成短期接收密钥，已授权设备加密交付 Secret Key | 对端公钥必须由独立配对步骤确认，传输端提供的公钥不能直接作为信任根。完成后销毁短期私钥。首版优先面对面直连授权，不在中心长期存放配对包 |
| 确认设备身份与变更 | P-256 与 ML-DSA-65 双签名。高安全策略要求两份均通过，签名密钥与解密密钥分开 | 对同一份有明确用途和规范编码的数据签名。覆盖协议版本、算法、双方身份、收件公钥、随机挑战、库、密钥代次、权限、有效期和密文。设备成员清单与历史也须认证 |
| 传输通道 | HTTPS 或已认证的 TLS 1.3 会话。额外评估可协商的混合密钥交换 | [1Password 的后量子 TLS](https://1password.com/blog/post-quantum-tls-without-code-changes)使用 X25519MLKEM768。TLS 在服务器终止，应用层密文必须继续保密。TLS 的混合组与应用层 X-Wing 格式不可互换 |

[NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)标准化 ML-KEM，[FIPS 204](https://doi.org/10.6028/NIST.FIPS.204)标准化 ML-DSA。两项标准均不为 Keyfold 整体协议背书。[HPKE 的安全边界](https://www.rfc-editor.org/rfc/rfc9180.html#section-9.7)要求应用另行处理来源认证、防重放和降级。新设备只接受本地待处理、未过期、尚未消费的授权，成功后持久化作废标记。初次配对通过扫码或双方比对完整会话指纹确认，公钥与能力协商必须纳入验证。

**兼容策略。** Apple 原生 X-Wing 与 ML-DSA 接口从 iOS、iPadOS 和 macOS 26 起可用。建议首版高安全配对仅在原生支持或已独立审计且通过跨平台互操作测试时开放。旧系统明确提示不支持。Android 和 Windows 复用同一套协议测试向量，冻结套件标识、密钥表示和序列化规则前验证互通。[Apple 官方说明](https://developer.apple.com/videos/play/wwdc2025/314/)

## 4. 本机保护与恢复边界

- [SQLCipher](https://www.zetetic.net/sqlcipher/design/) 可作为数据库页及日志页的额外保护。评估时一起检查 WAL、回滚日志、全文索引和临时文件。内容加密在写盘前完成。
- iPhone 和 iPad 上优先评估 [WhenPasscodeSetThisDeviceOnly](https://developer.apple.com/documentation/security/ksecattraccessiblewhenpasscodesetthisdeviceonly) 与 [biometryCurrentSet](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset)，Mac 使用 Data Protection Keychain。设备密码移除或生物识别重录可能使本机副本失效。设备密钥在支持时使用硬件保护。
- 中心访问凭据只用于服务鉴权。仅有中心副本和主密码仍缺 Secret Key。若 Secret Key 也泄露，密钥包可能被用于离线验证主密码，风险取决于主密码强度和派生成本。主密码、Secret Key 和对应的加密备份齐全即可恢复。已解锁设备上的明文还依赖本机运行环境的安全。

<a id="validation"></a>

## 5. 早期原型验证记录

以下结果仅描述早期合成数据测试。当时 Swift 和 Rust 尚未集成。当前实现与验收要求分别见[技术设计](architecture.md)和[上线前验证](security.md#上线前验证)。

| 验证项 | 结果与范围 |
| --- | --- |
| Argon2id | 在本机用 OpenSSL 复算 [RFC 9106 §5.3](https://www.rfc-editor.org/rfc/rfc9106.html#section-5.3) 的公开向量，输出吻合。另以 64 MiB、3 轮、4 路生成三组公开样本，分别替换主密码或独立秘密。Swift 用这些预计算结果验证解包成功与失败。当时客户端尚未集成 Argon2id。 |
| Apple 平台 | macOS 27.2、iPhone 模拟器 iOS 27.0 和 iPad 模拟器 iPadOS 27.2 上各通过相同的 8 项 Swift 测试。覆盖 X-Wing HPKE 错误接收者、上下文不匹配、密文篡改、双签名错误、错误解锁密钥和密文传输。使用临时软件密钥，未验证 Secure Enclave 或真机。 |
| 写盘 | 将合成标题、域名、用户名、密码和备注打包后加密写入临时文件，读回后未找到上述明文标记，认证解密后内容一致。该结果仅覆盖此测试文件，未覆盖完整数据库、WAL、备份或崩溃日志。 |
| Rust 历史模块 | 6 项测试覆盖输入已认证时的版本关系处理。 |
| 当时未覆盖 | 正式密码库读写、钥匙串策略、真实扫码配对、成员变更、重放防护、密钥轮换、同步中心、跨平台互通和独立审计。 |
