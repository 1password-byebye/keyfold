[English](README.md) · [简体中文](README.zh-CN.md) · **繁體中文** · [日本語](README.ja.md) · [Русский](README.ru.md)

# <img src="brand/keyfold.svg" alt="" width="40" height="40" align="absmiddle"> Keyfold

> **All your keys. One fold.**
> **所有鑰匙，一處收納。**

Keyfold 是一款**本機優先（Local-First）、零雲端帳號、端對端加密**的個人密碼、動態驗證碼與開發者金鑰管理器。

所有密碼學核心、修訂歷史狀態機、跨平台通訊協定與資料遷移引擎均由共享 Rust 核心（`#![forbid(unsafe_code)]`）實作，統一服務於 **iOS、macOS、Android、Windows 桌面端與 Chrome 擴充功能**。你的密碼永遠先在本機加密後才離開記憶體——無論儲存在系統沙盒、區域網路裝置直連、橋接至瀏覽器，或透過群暉 NAS / 自建伺服器非同步中繼，外部始終只能看見經過完整性驗證的不可變密文。

---

## 核心安全原則

- **無雲端帳號、無中心託管**：離線即可建立多個相互隔離的本機身分，隨時解鎖與管理憑證；主密碼與金鑰絕不上傳至任何第三方服務。
- **雙因子解鎖缺一不可（`P + K`）**：解包根金鑰必須同時提供**主密碼（`P`）**與本機 256-bit **獨立金鑰（`Secret Key / K`）**，單憑主密碼或單憑磁碟密文皆無法離線暴力破解。
- **逐筆獨立子金鑰 + 磁碟零明文**：絕不使用根金鑰直接加密項目；每次儲存都會產生全新 32B `revision_id` 並透過 HKDF 衍生專屬子金鑰，網站網域、標題、使用者名稱、密碼、TOTP 種子、API 金鑰、SSH 私鑰、備註與自訂欄位均密封於內容定址的 `<sha256>.kfobj` 密文物件中。
- **後量子混合配對與雙簽章**：面對面跨裝置配對採用 **X-Wing HPKE（`ML-KEM-768 + X25519`）**，裝置授權與檢查點採用 **ECDSA P-256 + FIPS 204 ML-DSA-65 雙簽章**，抵禦「先攔截、後量子解密」威脅。
- **誠實的同步狀態與確定性歷史**：群暉或自建同步中心僅作為不可信的只追加盲密文中繼，同步後**絕不宣稱「已驗證最新」**；多端離線並行編輯完整保留所有分支（`PreserveBranches`），絕不依裝置時鐘靜默覆寫；歷史缺口（`MissingParent`）立即暫停同步並保留本機已驗證副本。
- **開發者憑證嚴格隔離自動填寫**：API 金鑰（`AK/SK`）、伺服器 / SSH 私鑰、資料庫連線與安全筆記嚴格排除於瀏覽器網頁自動填寫之外，徹底防止誤填外洩。
- **記憶體安全與失敗閉環**：核心 crate 強制 `#![forbid(unsafe_code)]` 且禁止 `unwrap` / `expect` / `panic`；敏感緩衝區實作 `ZeroizeOnDrop`，退至背景、鎖定或切換身分立即清零記憶體根金鑰；所有驗證失敗統一回傳 `AuthenticationFailed`。

---

## 全端覆蓋矩陣

| 平台 | 核心能力 | 本機安全儲存與系統防護 |
| :--- | :--- | :--- |
| **iOS / iPadOS**（`apps/apple/KeyfoldiOS`） | 多身分隔離、5 類憑證、8 類自訂欄位、TOTP（相機掃碼 / 剪貼簿文圖 / ReplayKit 與截圖螢幕視窗掃碼）、Bonjour 區網與群暉雙通道同步、雙父衝突合併 | Apple Keychain（`kSecAttrSynchronizable = false`、`WhenPasscodeSetThisDeviceOnly` / Face ID）+ `.completeFileProtection` + 排除 iCloud 整機備份 |
| **macOS**（`apps/apple/KeyfoldMac`） | 原生三欄桌面端、5 類憑證、TOTP（剪貼簿文圖 + 互動截圖掃碼）、區網與群暉同步、**1Password 一鍵遷移（`.1pux` / `.csv` / `op` CLI 零落盤直連）** | Apple Keychain（`ThisDeviceOnly`）+ 零明文 `.kfobj` 本機儲存 |
| **Android**（`apps/android`） | Jetpack Compose 原生客戶端、Rust JNI 核心（`arm64-v8a` / `x86_64`）、5 類憑證、TOTP（Camera2 + ZXing 掃碼 / 剪貼簿文圖 / MediaProjection 螢幕視窗掃碼）、區網與群暉同步 | Android Keystore 硬體 AES-256-GCM 封裝 + `FLAG_SECURE` 防截圖 + `allowBackup=false` |
| **Windows**（`apps/windows`） | 原生 Rust 桌面端、強化本機 UI 服務（一次性引導權杖、`HttpOnly` Cookie、CSRF、嚴格 Host/CSP）、TOTP 剪貼簿文字與 DIB 點陣圖解析、**Chrome 具名管道加密橋接（`KFNM1`）**、**1Password 一鍵遷移** | Windows DPAPI（`CryptProtectData`，`KFDP1`）+ OS 隔離具名管道（零 localhost 埠口暴露） |
| **Chrome / Edge MV3**（`apps/browser/chrome`） | 嚴格精確 HTTPS 網域自動填寫（阻擋明文 HTTP、Punycode 混淆網域與跨源 iframe）、Closed Shadow DOM 隔離 UI、智慧儲存/更新擷取、TOTP 剪貼簿與目前分頁掃碼、本機桌面授權與舊資料匯入 | 原生訊息 stdio + **`KFNM1`（ECDH P-256 + HKDF-SHA-256 + AES-256-GCM）**加密通道與 6 位 SAS 核對碼 |
| **群暉 DSM 7.x / 自建中心**（`server/syncd`、`deploy/synology`） | Protocol v0 只追加盲密文同步中心 + 群暉 DSM 7.x 原生 `.spk` 套件與 Docker Compose | 僅儲存匿名 `sp_...` 空間與不可變 `.kfobj` 密文，絕不接觸主密碼、Secret Key 與根金鑰 |

全端原生支援 **5 種語言**（`English`、`简体中文`、`繁體中文`、`日本語`、`Русский`）及「跟隨系統」，由單一權威詞庫（[`locales/`](locales/)）自動同步生成。

---

## 安全演算法體系

全部密碼學原語統一實作於 [`core/crypto`](core/crypto/) 與 [`core/sync`](core/sync/)，透過 [`core/ffi`](core/ffi/) 暴露給各端，並與 Apple CryptoKit 與 Web Crypto 通過雙向逐位元組互通測試。

| 演算法與標準 | 用途類別 | 加密 / 簽章端 | 解密 / 驗簽端 | 關鍵規格與防降級邊界 |
| :--- | :--- | :--- | :--- | :--- |
| **Argon2id v1.3**<br>RFC 9106 | 雙因子主金鑰衍生（KDF） | `UTF-8 NFC(P)` + 256-bit `Secret Key (K)` + 16B 隨機鹽 → 32B 暫時 `UnlockKey` | 解包前強制驗證參數落於安全區間，再重算 `UnlockKey` | 預設 `64 MiB · 3 iter · 4 lanes`<br>硬下限 `64 MiB / 3 iter`，上限 `512 MiB / 16 iter` |
| **AES-256-GCM**<br>NIST SP 800-38D | 認證加密（AEAD） | ① 以 `UnlockKey` 封裝 32B `VaultRootKey`（115B `KFW1`）<br>② 以單筆 `SubKey` 密封項目載荷（`KFR1`） | 重建完整結構化 AAD 並驗證 128-bit GHASH 標籤，**先驗後解** | 256-bit 金鑰 · 12B 新 Nonce · 16B Tag<br>AAD 綁定版本、庫 ID、代次、參數/父歷史與作者 |
| **HKDF-SHA-256**<br>RFC 5869 | 金鑰階層與域隔離衍生 | 自 `VaultRootKey` 以 `Salt(vault_id ‖ gen)` 與 `Info(用途 ‖ rev_id)` 衍生獨立 32B `SubKey` | 讀取已驗證 `KFR1` 標頭 `rev_id` 確定性重算並於使用後清零 | 4 類顯式域隔離：`ItemRevision` / `AttachmentChunk` / `LocalIndex` / `BackupArchive` |
| **X-Wing HPKE**<br>ML-KEM-768 + X25519 + SHA3-256 | 後量子混合非對稱配對 | 舊裝置以新裝置一次性公鑰單次封裝 `Secret Key` 與 `KFW1` | 新裝置檢查 TTL 與單次消費鎖，解封後**立即銷毀**暫時私鑰種子 | PK `1216 B` · Enc `1120 B`<br>與 Apple CryptoKit 逐位元組互通 |
| **ECDSA P-256 + ML-DSA-65**<br>FIPS 186 / FIPS 204 | 經典 + 後量子雙簽章 | 裝置授權、成員變更與檢查點同時以 P-256 與 ML-DSA-65 簽章 | 必須**兩枚簽章同時通過**且 `context` 逐位元組一致 | P-256 支援硬體安全晶片；ML-DSA-65 PK `1952 B` · Sig `3309 B` |
| **`KFNM1` 橋接通道**<br>ECDH P-256 + HKDF + AES-256-GCM | 瀏覽器 ↔ 原生宿主 / 桌面端 | 經 OS stdio / 具名管道建立暫時 P-256 加密會話 + 遞增 64-bit `seq` | 驗證防重放序號、精確網域比對與 6 位 SAS 核對碼 | 零 localhost TCP 埠口暴露 |
| **SHA-256**<br>FIPS 180-4 | 內容定址、校驗和與指紋 | ① 計算 `KFR1` 物件 ID<br>② 應急卡 24-bit 校驗和<br>③ 6 組配對會話指紋 | 先核對 `SHA-256(bytes) == ObjectId`；應急卡錯 1 字即檢出 | 32B 摘要；14 組無歧義 `KF1-XXXX-...` |
| **TOTP (HMAC-SHA1/256)**<br>RFC 6238 | 離線動態驗證碼 | Base32 種子加密於 `KFR1` 內 | 解鎖後僅於本機記憶體離線計算 6 位動態碼 | 週期 `30s`，零網路請求 |
| **OS CSPRNG**<br>`getrandom` | 真隨機與無偏密碼產生 | 產生金鑰、鹽、Nonce、修訂號、強密碼與詞組 | — | 拒絕採樣消除模偏差 |

---

## 資料如何安全保存與傳遞

```mermaid
flowchart LR
    subgraph Input["本機暫態輸入（僅記憶體）"]
        P["主密碼 P (UTF-8 NFC)"]
        K["256-bit Secret Key (K)"]
        REC["登入 / AK-SK / SSH / 資料庫 / TOTP / 自訂欄位 JSON"]
    end

    subgraph Core["Rust 共享加密核心 core/crypto（ZeroizeOnDrop）"]
        A2["Argon2id v1.3<br/>64 MiB · 3 iter · 4 lanes · 16B Salt"]
        W["AES-256-GCM Seal<br/>AAD 綁定 vault_id / gen / KDF 參數"]
        VRK["VaultRootKey (32B 隨機根金鑰)<br/>僅解鎖態駐留記憶體"]
        HK["HKDF-SHA-256<br/>Salt=vault_id‖gen · Info=rev_id"]
        S["AES-256-GCM Seal<br/>12B 新 Nonce · AAD 綁定父版本與作者"]
    end

    subgraph Storage["本機隔離持久化"]
        KC["系統硬體安全儲存（僅本機）<br/>Apple Keychain / Android Keystore / Windows DPAPI"]
        WRAP["spaces/sp_.../root-key.kfwrap<br/>115B KFW1 密文包"]
        OBJ["spaces/sp_.../objects/&lt;sha256&gt;.kfobj<br/>不可變 KFR1 密文物件"]
        KIT["離線紙本應急卡<br/>14 組 KF1-XXXX-... (含 24-bit 校驗)"]
    end

    P --> A2
    K --> A2
    K --> KC
    K --> KIT
    A2 -->|UnlockKey 32B| W
    VRK --> W
    W --> WRAP
    VRK --> HK
    HK -->|單次修訂 SubKey 32B| S
    REC --> S
    S -->|SHA-256 內容定址| OBJ
```

- **本機保存**：`VaultRootKey` 與主密碼解耦（修改主密碼僅重封裝 115B `KFW1`）；每筆項目以獨立 `SubKey` 寫入 `<sha256>.kfobj`，不含任何網域或帳號明文；鎖定或退至背景立即覆寫清零記憶體。
- **跨裝置傳遞**：面對面配對使用一次性 **X-Wing HPKE** 與 6 組人工核對指紋，全程絕不傳送主密碼；日常同步使用跨平台統一 `KFS1` 框架，區網直連與群暉中繼傳輸完全相同的不可變 `.kfobj` 密文。

---

## 多裝置如何保證同步安全

```mermaid
flowchart TB
    subgraph Channels["雙通道密文傳輸（同一份不可變 .kfobj）"]
        LAN["通道 A：區網裝置直連<br/>Bonjour / TCP + Rust KFS1 + 檢查點核對"]
        HUB["通道 B：群暉 / 自建 keyfold-syncd<br/>Protocol v0 只追加盲密文中繼 · 獨立裝置權杖"]
    end

    subgraph Verify["客戶端 5 步安全接收管線（core/crypto + core/sync）"]
        S1["1. 限額與摘要校驗（&lt;= 4 MiB · SHA-256 == ObjectId）"]
        S2["2. 端對端 AEAD 認證（vault_id / key_gen / AAD / GCM Tag）"]
        S3["3. 修訂歷史 DAG 狀態機（拒絕舊版重放覆蓋）"]
        S4{"歷史分支判斷"}
        GAP["MissingParent 缺父版本 → 立即暫停並保護本機副本"]
        CONF["PreserveBranches 並行衝突 → 完整保留並寫入雙父合併 Merge(revA, revB)"]
        OK["SingleHead 收斂落盤"]
    end

    LAN --> S1
    HUB --> S1
    S1 --> S2 --> S3 --> S4
    S4 --> GAP
    S4 --> CONF
    S4 --> OK
```

- 群暉 / 自建同步中心即使完全失陷也無主密碼、無 Secret Key、無根金鑰；僅經中繼同步時誠實標示為「未獨立核驗」，唯與另一台可信裝置直連核對檢查點一致後才升級為「已直連核驗」。
- 拒絕依裝置時鐘「最後寫入勝出（LWW）」；多端離線編輯完整保留所有分支供逐欄比對後進行雙父合併。

---

## 移轉密碼與通行密鑰

[共用移轉引擎](core/migration/)支援 1Password 的 `.1pux` 和 CSV、Apple「密碼」的 CSV，以及 FIDO CXF v1 檔案。先檢查預覽和警告，再選擇略過、覆寫或保留所有重複項目。

- 在 macOS 和 Windows 上可以拖入檔案，也可以透過 1Password CLI（`op`）直接讀取，無須先匯出檔案。`.1pux` 可保留登入項目、API 憑證、伺服器、SSH 金鑰、資料庫、安全備忘錄、動態驗證碼、收藏和自訂欄位。
- 移轉通行密鑰時，iOS、iPadOS 和 macOS 26 以上版本可透過系統憑證交換（CXP）與相容的 App 直接傳輸，也可以使用 CXF 檔案。**CXF 檔案未加密，可能含有私密金鑰。** 匯入後會保留原始檔。桌面版使用者可在核對結果後另行確認，以零覆寫並刪除原始檔。

Chrome / Edge、Bitwarden / Vaultwarden 和 KeePass / KeePassXC 的專用匯入功能仍在規劃中。詳見[產品說明與驗收情境（簡體中文）](docs/product.md)。

---

## 快速建置與驗證

```bash
# 校验 5 語種詞庫與全端 31 份原生本地化檔案
node scripts/sync-locales.mjs --check

# Rust 核心（crypto / sync / migration / ffi / native-host）與 Windows 桌面端
(cd core && cargo test --offline && cargo clippy --workspace --all-targets -- -D warnings)
(cd apps/windows && cargo test --offline && cargo clippy --all-targets -- -D warnings && cargo build --release --offline)

# Chrome MV3 擴充安全、KFNM1 互通與 5 語種 E2E
node apps/browser/chrome/tests/e2e_security_test.mjs

# Apple (macOS + iOS) 與 Android
./scripts/build-apple-core.sh
(cd apps/apple && swift test)
(cd apps/android && ./gradlew testDebugUnitTest assembleDebug --offline)
```

---

## 文件與安全提示

- 系統架構與信任邊界：[`docs/architecture.md`](docs/architecture.md)
- 密碼學技術規範：[`docs/cryptography.md`](docs/cryptography.md)
- 密文同步契約 v0：[`protocol/README.md`](protocol/README.md)

> **安全狀態提示**：Keyfold 已完成共享 Rust 核心、群暉 `syncd` 及 iOS、macOS、Android、Windows、Chrome 擴充的實作與自動化測試，但尚未完成獨立第三方密碼學安全稽核。正式稽核完成前請勿作為不可替代高價值金鑰的唯一備份。
