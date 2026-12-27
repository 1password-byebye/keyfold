[English](README.md) · [简体中文](README.zh-CN.md) · [繁體中文](README.zh-TW.md) · **日本語** · [Русский](README.ru.md)

# <img src="brand/keyfold.svg" alt="" width="40" height="40" align="absmiddle"> Keyfold

> **All your keys. One fold.**
> **すべての鍵を、ひとつに折りたたむ。**

Keyfold は**ローカルファースト・クラウドアカウント不要・エンドツーエンド暗号化**のパスワード・2FA・開発者向けシークレットマネージャーです。

すべての暗号プリミティブ、履歴 DAG ステートマシン、クロスプラットフォーム通信プロトコル、移行パーサーは共有 Rust コア（`#![forbid(unsafe_code)]`）に実装され、**iOS・macOS・Android・Windows・Chrome 拡張機能**で共通利用されます。秘密情報はメモリを出る前に必ず端末内で暗号化されるため、OS サンドボックス保存・LAN 直接同期・ブラウザ連携・Synology NAS / 自前サーバー経由の非同期リレーのいずれでも、外部に見えるのは改ざん検知付きの不変暗号文のみです。

---

## コアセキュリティ原則

- **クラウドアカウント不要・中央管理なし**：完全オフラインで複数の分離されたローカルアイデンティティを作成・管理でき、マスターパスワードや秘密鍵を外部サーバーへ一切送信しません。
- **必須 2 要素ロック解除（`P + K`）**：ルート鍵の復号には**マスターパスワード（`P`）**と端末固有 256-bit **Secret Key（`K`）**の両方が必要です。どちらか一方や暗号文だけではオフライン総当たり復号できません。
- **リビジョン毎の独立サブ鍵・ディスク上ゼロ平文**：ルート鍵で項目を直接暗号化せず、保存ごとに新規 32B `revision_id` から HKDF で専用サブ鍵を導出します。サイト名・ドメイン・ユーザー名・パスワード・TOTP・API キー・SSH 秘密鍵・メモ・カスタム項目まですべて `<sha256>.kfobj` に密封します。
- **新しい端末のペアリング** ペアリングには X-Wing HPKE を使用します。鍵を転送する前に、両方の端末でフィンガープリントを照合してください。
- サーバーには暗号文を保存します。端末は受信した履歴を検証し、親が欠けている場合は同期を停止します。分岐全体が欠けると検出できないことがあります。別の信頼できる端末やバックアップと照合してください。
- **開発者認証情報の自動入力完全分離**：API キー（`AK/SK`）、サーバー / SSH 秘密鍵、DB 接続、セキュアノートはブラウザ Web 自動入力から完全に隔離されます。
- **メモリ衛生とフェイルクローズ**：コア crate は `#![forbid(unsafe_code)]` および `unwrap`/`expect`/`panic` 禁止を強制。機密バッファは `ZeroizeOnDrop` を実装し、ロック・バックグラウンド移行時に即座に RAM をゼロ消去します。

---

## マルチプラットフォーム対応

| プラットフォーム | 主な機能 | ローカル鍵保護と隔離 |
| :--- | :--- | :--- |
| **iOS / iPadOS**（`apps/apple/KeyfoldiOS`） | マルチアイデンティティ、5 種別、8 種カスタム項目、TOTP（カメラ QR / クリップボード文・画像 / ReplayKit・スクリーンショット画面ウィンドウ QR）、LAN Bonjour & Synology 同期、2 親マージ | Apple Keychain（`ThisDeviceOnly` / Face ID、iCloud 同期無効）+ `.completeFileProtection` + iCloud バックアップ除外 |
| **macOS**（`apps/apple/KeyfoldMac`） | ネイティブ 3 カラム UI、5 種別、TOTP（クリップボード文・画像 + インタラクティブ画面 QR 取得）、LAN & Synology 同期、**1Password ワンクリック移行（`.1pux` / `.csv` / `op` CLI ゼロディスク直結）** | Apple Keychain（`ThisDeviceOnly`）+ ゼロ平文 `.kfobj` |
| **Android**（`apps/android`） | Jetpack Compose、Rust JNI（`arm64-v8a` / `x86_64`）、5 種別、TOTP（Camera2 + ZXing / クリップボード文・画像 / MediaProjection 画面ウィンドウ QR）、LAN & Synology 同期 | Android Keystore ハードウェア AES-256-GCM + `FLAG_SECURE` + `allowBackup=false` |
| **Windows**（`apps/windows`） | ネイティブ Rust デスクトップ、強化ローカル UI（単回ブートストラップ / `HttpOnly` Cookie / CSRF / 厳格 Host・CSP）、TOTP クリップボード文・DIB 画像解析、**Chrome 暗号化名前付きパイプ（`KFNM1`）**、**1Password ワンクリック移行** | Windows DPAPI（`CryptProtectData`, `KFDP1`）+ OS 隔離名前付きパイプ（Chrome 向け localhost ポート露出ゼロ） |
| **Chrome / Edge MV3**（`apps/browser/chrome`） | 厳格完全一致 HTTPS 自動入力（HTTP / Punycode 偽装 / クロスオリジン iframe 遮断）、Closed Shadow DOM UI、スマート保存/更新検知、TOTP クリップボード・現在タブ QR 読取 | Native Messaging stdio + **`KFNM1`（ECDH P-256 + HKDF-SHA-256 + AES-256-GCM）** + 6 桁 SAS |
| **Synology DSM 7.x / 自前サーバー**（`server/syncd`, `deploy/synology`） | Protocol v0 追記専用ブラインド暗号文リレー + DSM 7.x `.spk` パッケージ & Docker Compose | 匿名 `sp_...` 空間と不変 `.kfobj` のみ保管（マスターパスワード・Secret Key・ルート鍵は一切受信せず） |

全クライアントは **5 言語**（`English`、`简体中文`、`繁體中文`、`日本語`、`Русский`）およびシステム追従に対応（単一ソース [`locales/`](locales/) より同期生成）。

---

## 暗号アルゴリズム体系

| アルゴリズム / 規格 | 用途 | 暗号化 / 署名 | 復号 / 検証 | 仕様とダウングレード防止 |
| :--- | :--- | :--- | :--- | :--- |
| **Argon2id v1.3** (RFC 9106) | 2 要素 KDF | `NFC(P)` + 256-bit `K` + 16B Salt → 32B `UnlockKey` | 安全範囲パラメータ検証後に `UnlockKey` を再計算 | 標準 `64 MiB · 3 iter · 4 lanes`（下限 `64 MiB / 3`、上限 `512 MiB / 16`） |
| **AES-256-GCM** (SP 800-38D) | 認証付き暗号 | ① `VaultRootKey` を 115B `KFW1` にラップ<br>② 項目ペイロードを `KFR1` に密封 | 構造化 AAD と 128-bit タグ検証を先に行い失敗時は平文非出力 | 256-bit 鍵・毎回新規 12B Nonce・16B Tag |
| **HKDF-SHA-256** (RFC 5869) | 鍵階層・用途分離 | `Salt(vault_id ‖ gen)` + `Info(purpose ‖ rev_id)` で毎回独立 32B `SubKey` | 認証済みヘッダから決定的に再導出し使用後ゼロ消去 | `ItemRevision` / `AttachmentChunk` / `LocalIndex` / `BackupArchive` の 4 領域分離 |
| **X-Wing HPKE** | 耐量子ハイブリッドペアリング | 旧端末が新端末の一時公開鍵へ `K` + `KFW1` を単回封入 | TTL・単回消費を検証し開封後に一時シードを即破棄 | ML-KEM-768 + X25519 + SHA3-256（Apple CryptoKit 互換） |
| **ECDSA P-256 + ML-DSA-65** | コアの二重署名検証 | 検証関数は両方の署名とコンテキストを確認します。 | 端末の認可とチェックポイントの全経路で検証が必須かどうかは、引き続き確認が必要です。 | ハードウェア P-256 + FIPS 204 ML-DSA-65 |
| **`KFNM1` トンネル** | ブラウザ ↔ デスクトップ連携 | OS stdio / 名前付きパイプ上で ECDH P-256 + HKDF + AES-256-GCM | 64-bit 単調増加 `seq`・完全一致ドメイン・6 桁 SAS | localhost TCP ポート非公開 |
| **SHA-256 / RFC 6238 TOTP / CSPRNG** | 内容アドレス・検証・2FA | `ObjectId = SHA-256(KFR1)`、24-bit 緊急カード検証、オフライン 30 秒 TOTP | 復号前にダイジェスト一致確認・1 文字誤入力検知 | ゼロネットワーク TOTP・バイアス排除乱数生成 |

---

## データ保護・転送・複数端末同期の仕組み

```mermaid
flowchart LR
    P["マスターパスワード P"] --> A2["Argon2id v1.3"]
    K["256-bit Secret Key K"] --> A2
    K --> OS["OS セキュアストレージ (端末限定)"]
    A2 -->|UnlockKey| KFW["KFW1 (115B) ⇄ VaultRootKey (RAM のみ)"]
    KFW -->|HKDF-SHA-256 per revision| KFR["KFR1 不変暗号文 <sha256>.kfobj"]
    KFR -->|LAN KFS1 直結 / Synology 盲リレー| DAG["5 段階検証 + 履歴 DAG (SingleHead / PreserveBranches / MissingParent)"]
```

- **保存時**：ルート鍵とマスターパスワードを分離しているため、パスワード変更時は 115B `KFW1` の再ラップのみで完結します。ディスク上にはハッシュ名の暗号文オブジェクトのみが存在します。
- **バックアップ**：どのクライアントでも、1 つの ID を履歴ごと暗号化した `.kfbackup` ファイルに書き出せます。別のプラットフォームで作ったファイルも、同期サーバーなしで復元できます。復元にはファイル、マスターパスワード、緊急キットがすべて必要です。書き出しは手動です。ファイルはこの端末や緊急キットとは別の場所に保管してください。
- **転送時**：対面ペアリングは 6 グループ指紋確認付きの単回 X-Wing HPKE（マスターパスワード非送信）。日常同期は LAN 直結・Synology ハブともに同一の不変 `.kfobj` を `SHA-256` と GCM AAD で検証します。
- **更新前**にデータをバックアップし、同期サーバーから更新してください。この端末でのパスワード変更に由来しない鍵の相違があると、同期を一時停止します。パスワードの変更だけでは端末の権限は失効しません。[オフラインでのバックアップと復元](server/syncd/README.md)も参照してください。
- 同じ項目への並行編集は分岐として保持します。更新時刻が等しい場合はリビジョン ID のバイト順で初期表示を決め、確認後にマージします。

---

## パスワードとパスキーの移行

[共通の移行エンジン](core/migration/)は、1Password の `.1pux` と CSV、Apple の「パスワード」の CSV、FIDO CXF v1 ファイルに対応しています。プレビューと警告を確認してから、重複する項目をスキップするか、上書きするか、両方残すかを選べます。

- macOS と Windows では、ファイルをドラッグして読み込めます。1Password CLI（`op`）を使えば、ファイルを書き出さずに直接読み込めます。`.1pux` にはログイン、API 認証情報、サーバー、SSH 鍵、データベース、セキュアノート、ワンタイムコード、お気に入り、カスタムフィールドを含めることができます。
- パスキーの移行には、iOS、iPadOS、macOS のバージョン 26 以降で対応アプリ間の資格情報交換（CXP）を利用できます。CXF ファイルでの移行も可能です。**CXF ファイルは暗号化されておらず、秘密鍵が含まれる場合があります。** 読み込み後も元のファイルは残ります。デスクトップ版では結果を確認した後、別途確認操作を行うと、元のファイルをゼロで上書きして削除できます。

Chrome / Edge、Bitwarden / Vaultwarden、KeePass / KeePassXC 専用のインポート機能は計画段階です。詳しくは[製品仕様と受け入れテストの例（簡体字中国語）](docs/product.md)をご覧ください。

---

## ビルドと検証

```bash
node scripts/sync-locales.mjs --check
(cd core && cargo test --offline && cargo clippy --workspace --all-targets -- -D warnings)
(cd server/syncd && cargo test --offline && cargo clippy --all-targets -- -D warnings)
(cd apps/windows && cargo test --offline && cargo clippy --all-targets -- -D warnings && cargo build --release --offline)
node apps/browser/chrome/tests/e2e_security_test.mjs
./scripts/build-apple-core.sh && (cd apps/apple && swift test)
(cd apps/android && ./gradlew testDebugUnitTest assembleDebug --offline)
```

---

## ドキュメントとセキュリティ状態

- アーキテクチャと信頼境界：[`docs/architecture.md`](docs/architecture.md)
- 暗号設計仕様：[`docs/cryptography.md`](docs/cryptography.md)
- 同期プロトコル契約 v0：[`protocol/README.md`](protocol/README.md)

> **セキュリティ注記**：共有 Rust コア、Synology `syncd`、iOS / macOS / Android / Windows / Chrome 拡張機能の実装と自動テストは完了していますが、独立した第三者による暗号セキュリティ監査はまだ実施されていません。監査完了前は代替不可能な本番シークレットの唯一の保管先として使用しないでください。
