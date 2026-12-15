**English** · [简体中文](README.zh-CN.md) · [繁體中文](README.zh-TW.md) · [日本語](README.ja.md) · [Русский](README.ru.md)

# <img src="brand/keyfold.svg" alt="" width="40" height="40" align="absmiddle"> Keyfold

> **All your keys. One fold.**

Keyfold is a **local-first, zero-cloud-account, end-to-end encrypted** password, 2FA, and developer secret manager.

Every cryptographic primitive, revision-history state machine, cross-platform wire protocol, and migration parser lives in a shared Rust core (`#![forbid(unsafe_code)]`) used across **iOS, macOS, Android, Windows, and the Chrome Extension**. Your secrets are encrypted on-device before they ever leave RAM—whether stored in your OS sandbox, synced directly over LAN, bridged to Chrome, or relayed asynchronously through a self-hosted / Synology NAS sync center, external observers only ever see authenticated, immutable ciphertext.

---

## Core Security Principles

- **No Cloud Account, No Central Custody**: Create multiple isolated local identities completely offline; your Master Password and Secret Key are never uploaded to any third-party service.
- **Mandatory Two-Factor Unlock (`P + K`)**: Unwrapping the vault root key requires both your **Master Password (`P`)** and your device's 256-bit **Secret Key (`K`)**. Neither stolen ciphertext nor a guessed password alone can decrypt anything offline.
- **Per-Revision Subkeys & Zero Plaintext on Disk**: The root key never directly encrypts vault items. Every save generates a fresh 32-byte `revision_id` and derives a dedicated HKDF subkey. Titles, domains, usernames, passwords, TOTP seeds, API keys, SSH private keys, notes, and custom fields are all sealed inside content-addressed `<sha256>.kfobj` blobs.
- **Post-Quantum Hybrid Pairing & Dual Signatures**: Face-to-face device pairing uses **X-Wing HPKE (`ML-KEM-768 + X25519`)**, and device authorization/checkpoints require **ECDSA P-256 + FIPS 204 ML-DSA-65 dual signatures**, defending against "harvest now, decrypt later" attacks.
- **Honest Sync Assurance & Deterministic History**: A self-hosted or Synology sync center is treated strictly as an untrusted append-only blind ciphertext relay and is **never** displayed as "verified latest" on its own. Concurrent offline edits preserve all branches (`PreserveBranches`) instead of silently overwriting by clock timestamps; history gaps (`MissingParent`) halt sync immediately while keeping your verified local copy intact.
- **Strict Autofill Isolation for Developer Credentials**: API keys (`AK/SK`), Server/SSH keys, Database credentials, and Secure Notes are strictly excluded from browser web autofill.
- **Memory Hygiene & Fail-Closed Design**: Core crates enforce `#![forbid(unsafe_code)]` and forbid `unwrap` / `expect` / `panic`. Secret buffers implement `ZeroizeOnDrop`, backgrounding/locking immediately wipes in-memory root keys, and authentication failures uniformly return `AuthenticationFailed`.

---

## Multi-Platform Coverage

| Platform | Capabilities | Local Secret Storage & Protection |
| :--- | :--- | :--- |
| **iOS / iPadOS** (`apps/apple/KeyfoldiOS`) | Multi-identity vault, 5 credential kinds, 8 custom field types, TOTP (camera QR, clipboard text/image, ReplayKit + screenshot screen-window QR), LAN Bonjour/KFS1 sync, Synology hub sync, 2-parent conflict merge | Apple Keychain (`kSecAttrSynchronizable = false`, `WhenPasscodeSetThisDeviceOnly` / Face ID) + `.completeFileProtection` + excluded from iCloud backup |
| **macOS** (`apps/apple/KeyfoldMac`, direct DMG) | Native 3-column workspace, 5 credential kinds, TOTP (clipboard text/image + interactive screen QR capture), Bonjour LAN & Synology sync, **bundled `kf` CLI & Agent Bridge (`KFCLI1`)**, **1Password One-Click Migration (`.1pux` / `.csv` / live `op` CLI)** | Apple Keychain (`ThisDeviceOnly`) + zero-plaintext local `.kfobj` store + DMG-bundled `kf` CLI (direct distribution, non-MAS) |
| **Android** (`apps/android`) | Jetpack Compose app, Rust JNI core (`arm64-v8a` / `x86_64`), 5 credential kinds, TOTP (Camera2 + ZXing QR, clipboard text/image, MediaProjection screen-window QR), LAN TCP & Synology sync | Android Keystore hardware-backed AES-256-GCM wrapping + `FLAG_SECURE` + `allowBackup=false` |
| **Windows** (`apps/windows`) | Rust native desktop app, hardened local UI server (single-use bootstrap, `HttpOnly` cookie, CSRF, strict Host/CSP), TOTP clipboard text/DIB image QR decode, **Chrome Encrypted Named Pipe Bridge (`KFNM1`)**, **bundled `kf.exe` CLI & one-click PATH install (`KFCLI1`)**, **1Password One-Click Migration** | Windows DPAPI (`CryptProtectData`, `KFDP1`) + OS-isolated Named Pipe IPC (zero localhost port exposure) |
| **Chrome / Edge MV3** (`apps/browser/chrome`) | Exact-HTTPS domain autofill (blocks HTTP, Punycode homographs, cross-origin iframes), Closed Shadow DOM UI, smart save/update capture, TOTP clipboard/tab QR scan, local desktop approval and legacy vault import | **KFNM1** over Native Messaging or Mac loopback WebSocket, with a one-time 6-digit pairing code |
| **Synology DSM 7.x / Self-Hosted** (`server/syncd`, `deploy/synology`) | Blind append-only ciphertext sync center (Protocol v0) + native DSM 7.x `.spk` package & Docker Compose | Stores only opaque `sp_...` spaces and immutable `.kfobj` blobs; never receives Master Password, Secret Key, or root key |

All client UIs support **5 languages** (`English`, `简体中文`, `繁體中文`, `日本語`, `Русский`) plus automatic system language detection, managed from a single canonical catalog ([`locales/`](locales/)).

---

## Cryptographic Suite

All cryptographic primitives are implemented in [`core/crypto`](core/crypto/) and [`core/sync`](core/sync/), exposed via [`core/ffi`](core/ffi/), and verified with byte-for-byte bidirectional interoperability tests against Apple CryptoKit and Web Crypto.

| Algorithm / Standard | Purpose | Encrypt / Sign Side | Decrypt / Verify Side | Bounds & Anti-Downgrade |
| :--- | :--- | :--- | :--- | :--- |
| **Argon2id v1.3**<br>RFC 9106 | Two-factor unlock KDF | `UTF-8 NFC(P)` + 256-bit `Secret Key (K)` + 16B random salt → 32B ephemeral `UnlockKey` | Validates KDF parameters are within safe bounds before recomputing `UnlockKey` | Default `64 MiB · 3 iter · 4 lanes`<br>Enforced bounds: `64–512 MiB`, `3–16 iter` |
| **AES-256-GCM**<br>NIST SP 800-38D | Authenticated encryption (AEAD) | ① Wraps 32B `VaultRootKey` into 115B `KFW1`<br>② Seals per-item revision payload into `KFR1` | Rebuilds structured AAD and verifies 128-bit GHASH tag **before** releasing plaintext | 256-bit key · fresh 12B CSPRNG nonce · 16B tag<br>AAD binds version, vault ID, generation, KDF/parents & author |
| **HKDF-SHA-256**<br>RFC 5869 | Domain-separated key hierarchy | Derives unique 32B `SubKey` per write from `VaultRootKey` using `Salt(vault_id ‖ gen)` and `Info(purpose ‖ rev_id)` | Deterministically re-derives `SubKey` from authenticated `KFR1` header and zeroizes after use | 4 isolated domains: `ItemRevision`, `AttachmentChunk`, `LocalIndex`, `BackupArchive` |
| **X-Wing HPKE**<br>ML-KEM-768 + X25519 + SHA3-256 | Post-quantum hybrid pairing KEM | Existing device seals `Secret Key` + `KFW1` to the new device's ephemeral public key once | New device checks TTL and single-use lock, opens payload, then **destroys** ephemeral seed | PK `1216 B` · Enc `1120 B`<br>Byte-compatible with Apple CryptoKit `XWingMLKEM768X25519` |
| **ECDSA P-256 + ML-DSA-65**<br>FIPS 186 / FIPS 204 | Classical + post-quantum dual signatures | Signs device grants, membership changes & checkpoints with both keys | Requires **both signatures** and exact domain-separation `context` to verify | P-256 hardware-backed where available; ML-DSA-65 PK `1952 B`, Sig `3309 B` |
| **`KFNM1` Bridge**<br>ECDH P-256 + HKDF + AES-256-GCM | Browser ↔ Native Host / Desktop tunnel | Ephemeral P-256 handshake + monotonic 64-bit `seq` | One-time pairing code, mutual reconnect proofs, exact domain match | Windows named pipe, Mac loopback or Unix socket |
| **SHA-256**<br>FIPS 180-4 | Content addressing & checksums | ① `ObjectId = SHA-256(KFR1)`<br>② 24-bit Emergency Kit checksum<br>③ 6-group pairing fingerprint | Verifies `SHA-256(bytes) == ObjectId` before opening; detects any 1-char typo in `KF1-...` | 32B digest; unambiguous 32-char alphabet (omits `0/O/1/I/L`) |
| **TOTP (HMAC-SHA1/256)**<br>RFC 6238 | Offline 2FA codes | Base32 seed sealed inside `KFR1` alongside account fields | Computed strictly offline in RAM after unlock | 30s period, zero network calls |
| **OS CSPRNG**<br>`getrandom` | Keys, nonces & password generator | Generates keys, salts, nonces, revision IDs, random passwords & passphrases | — | Rejection sampling eliminates modulo bias |

---

## How Data Is Protected at Rest

Keyfold strictly separates the **key material** from the **encrypted vault blobs** across storage mediums and memory lifetimes.

```mermaid
flowchart LR
    subgraph Input["Transient Local Input (RAM Only)"]
        P["Master Password P (UTF-8 NFC)"]
        K["256-bit Secret Key (K)"]
        REC["Login / AK-SK / SSH / DB / TOTP / Custom Fields JSON"]
    end

    subgraph Core["Shared Rust Crypto Core core/crypto (ZeroizeOnDrop)"]
        A2["Argon2id v1.3<br/>64 MiB · 3 iter · 4 lanes · 16B Salt"]
        W["AES-256-GCM Seal<br/>AAD binds vault_id / gen / KDF params"]
        VRK["VaultRootKey (32B Random)<br/>RAM-only while unlocked"]
        HK["HKDF-SHA-256<br/>Salt=vault_id‖gen · Info=rev_id"]
        S["AES-256-GCM Seal<br/>Fresh 12B Nonce · AAD binds parents & author"]
    end

    subgraph Storage["Isolated Local Persistence"]
        KC["OS Secure Storage (Device-Only)<br/>Apple Keychain / Android Keystore / Windows DPAPI"]
        WRAP["spaces/sp_.../root-key.kfwrap<br/>Fixed 115B KFW1 Envelope"]
        OBJ["spaces/sp_.../objects/&lt;sha256&gt;.kfobj<br/>Immutable KFR1 Ciphertext"]
        KIT["Offline Paper Emergency Kit<br/>14-Group KF1-XXXX-... (24-bit checksum)"]
    end

    P --> A2
    K --> A2
    K --> KC
    K --> KIT
    A2 -->|UnlockKey 32B| W
    VRK --> W
    W --> WRAP
    VRK --> HK
    HK -->|Per-Revision SubKey 32B| S
    REC --> S
    S -->|SHA-256 Content-Addressed| OBJ
```

1. **Decoupled Root Key (`KFW1`, 115 bytes)**: The vault is protected by a random 256-bit `VaultRootKey (VRK)`, wrapped by `Argon2id(NFC(P), K, salt)`. Rotating your Master Password only re-wraps the 115-byte `KFW1` envelope without re-encrypting vault items, and any header downgrade attempt fails GCM AAD authentication.
2. **Immutable Content-Addressed Records (`KFR1`)**: Every create/edit/merge writes a new `<sha256>.kfobj` file using a fresh 32-byte `revision_id` and derived HKDF `SubKey`. Filenames leak zero domains, usernames, or categories.
3. **Multi-Identity Isolation & RAM Wiping**: Each local identity has an isolated `vault_id`, secure-storage slot, and object directory. At most one identity's `VaultRootKey` is unlocked in memory at a time; locking, switching identities, or backgrounding immediately wipes RAM keys and clears plaintext views. Copied secrets expire automatically from the local clipboard.

---

## How Data Is Protected in Transit

1. **Post-Quantum Face-to-Face Pairing (`X-Wing HPKE`)**: The new device generates a one-time `ML-KEM-768 + X25519` keypair with a short TTL (3 minutes) and single-use consumption lock. Both devices independently compute a **6-group session fingerprint**. Only after manual verification does the existing device seal `Secret Key (K)` + `KFW1` via X-Wing HPKE—**never transmitting the Master Password**. The new device erases the ephemeral seed immediately and remains locked until the user enters their Master Password locally.
2. **Channel-Agnostic `KFS1` Wire Protocol**: LAN direct sync uses [`core/sync/src/wire.rs`](core/sync/src/wire.rs) length-prefixed `KFS1` frames (`<= 4 MiB` payload, `<= 32 KiB` header). Both LAN direct sync and Synology/self-hosted HTTP(S) sync exchange **byte-identical immutable `.kfobj` ciphertext objects**. Bonjour (`_keyfold._tcp`) is used strictly for discovery, never as a trust anchor.
3. **Encrypted Browser Bridge (`KFNM1`)** pairs the extension with the local desktop using a one-time code. Windows registers its Native Messaging relay for the current user. Mac supports automatic discovery on `127.0.0.1:42851` and existing Native Messaging installations. Both paths use ephemeral P-256, HKDF-SHA-256 and AES-256-GCM with monotonic sequence numbers.

---

## How Multi-Device Sync Guarantees Integrity

Keyfold supports interchangeable **LAN Direct Sync** and **Optional Self-Hosted / Synology Sync Center (`server/syncd`)**. Every inbound object passes through the same **5-step client verification pipeline**:

```mermaid
flowchart TB
    subgraph Channels["Dual-Channel Ciphertext Transport (Identical Immutable .kfobj)"]
        LAN["Channel A: LAN Direct Sync<br/>Bonjour / TCP + Rust KFS1 Frames + Checkpoint Check"]
        HUB["Channel B: Synology / Self-Hosted keyfold-syncd<br/>Protocol v0 Append-Only Blind Relay · Device Token"]
    end

    subgraph Verify["5-Step Client Verification Pipeline (core/crypto + core/sync)"]
        S1["1. Size Cap & Integrity Check<br/>Stream limit &lt;= 4 MiB · Verify SHA-256(bytes) == ObjectId"]
        S2["2. End-to-End AEAD Authentication<br/>Verify vault_id / key_gen / AAD / AES-256-GCM Tag (fail closed)"]
        S3["3. Revision History DAG State Machine<br/>Verify parent continuity; reject replay of stale revisions"]
        S4{"History Branch Check"}
        GAP["MissingParent (History Gap)<br/>Pause sync immediately · Preserve verified local copy"]
        CONF["PreserveBranches (Concurrent Conflict)<br/>Keep all branches intact · User confirms 2-parent Merge(revA, revB)"]
        OK["SingleHead Converged<br/>Atomic write .kfobj & opaque sync progress"]
    end

    subgraph Honest["Honest Sync Status"]
        H1["Direct Peer Checkpoint Matched → Peer Verified"]
        H2["Hub Sync Only → Synced via Hub · Unverified"]
    end

    LAN --> S1
    HUB --> S1
    S1 --> S2 --> S3 --> S4
    S4 -->|Missing parent| GAP
    S4 -->|Concurrent edit| CONF
    S4 -->|Converged| OK
    OK -->|Direct peer verified| H1
    OK -->|Relay only| H2
```

- **Even a Fully Compromised Sync Hub Cannot Decrypt, Forge, or Silently Withhold Data**: `server/syncd` only verifies a constant-time device service token, stores opaque `sp_...` directories and immutable `.kfobj` blobs (append-only `PUT`, no overwrite/delete), and never receives your Master Password or Secret Key. Any bit flip fails `SHA-256` or GCM AAD; omitted intermediate revisions trigger `MissingParent`; hub-only sync is always honestly shown as **"Synced via Hub · Unverified"** until verified directly with a trusted peer.
- **No Silent Last-Write-Wins (LWW) Data Loss**: Concurrent offline edits on two devices always produce `PreserveBranches` regardless of arrival order, letting you compare fields side-by-side and write an explicit 2-parent merge revision (`parents = [revA, revB]`).

---

## Threat Model & Security Boundaries

| Compromise Scenario | What an Attacker Obtains | Why Secrets & Integrity Remain Protected |
| :--- | :--- | :--- |
| **Local sandbox / vault directory copied** | `root-key.kfwrap`, `objects/<sha256>.kfobj`, local display name | All records are AES-256-GCM ciphertext with hashed filenames; missing both `P` and OS-protected `K` |
| **Synology NAS / self-hosted hub compromised** | Opaque `sp_...` IDs, immutable `.kfobj` blobs, device relay token | Hub has no `P`, `K`, or `VRK`; tampering fails GCM; withheld history triggers `MissingParent` and fails peer checkpoint verification |
| **LAN traffic sniffed or replayed** | `KFS1` ciphertext frames, one-time `X-Wing HPKE` payload | End-to-end encrypted; pairing requires 6-group fingerprint check, short TTL, single-use lock & post-quantum KEM |
| **Master Password `P` alone guessed/leaked** | Master Password `P` | Cannot derive `UnlockKey` without the 256-bit `Secret Key (K)` |
| **Paper Emergency Kit (`KF1-...`) alone lost** | 256-bit `Secret Key (K)` | Contains neither Master Password `P` nor vault ciphertext |
| **OS Keychain / DPAPI / Keystore alone read** | Device `Secret Key (K)` | Does not store Master Password `P`; Argon2id verification is still required |

---

## One-Click Migration (1Password Ready + Extensible Registry)

Built into [`core/migration`](core/migration/) (zero external dependencies, `#![forbid(unsafe_code)]`, `ZeroizeOnDrop`) and exposed on **macOS** and **Windows**:

- **1Password (Available Now)**:
  - **`.1pux` (1Password 8 Export ZIP)** & **`.csv` (1Password 7/8)** drag-and-drop import: maps Logins, API Credentials (`AK/SK`), Servers, SSH Keys (`PEM` + public key), Databases, Secure Notes, TOTP `otpauth://` secrets, favorites, and custom sections/fields, with duplicate detection (`skip` / `overwrite` / `keep_both`) and optional **post-import zero-overwrite secure shredding** of the temporary plaintext export file.
  - **Zero-Disk Live 1Password CLI (`op`) Integration**: when 1Password 8 CLI integration is enabled, streams items directly into RAM after Touch ID / Windows Hello authentication—zero plaintext files touch disk.
- **Reserved Provider Slots (Coming Soon)**: `Apple Passwords` (macOS/iOS CSV & Apple Credential Exchange `CXF`), `Chrome / Edge Passwords`, `Bitwarden / Vaultwarden`, and `KeePass / KeePassXC` are pre-registered in `MigrationRegistry` via the uniform `VaultImporter` trait.

---

## Repository Structure

```text
keyfold/
├── core/                        # Shared Rust workspace (#![forbid(unsafe_code)])
│   ├── crypto/                  # Argon2id, HKDF, AES-256-GCM (KFW1/KFR1), X-Wing HPKE, P-256 + ML-DSA-65, TOTP
│   ├── sync/                    # Revision DAG (PreserveBranches / MissingParent) & KFS1 wire protocol
│   ├── migration/               # Extensible zero-dep migration engine (1Password .1pux/.csv/op CLI + reserved providers)
│   ├── ffi/                     # Panic-free, zeroizing C ABI bridge (Apple XCFramework / Android JNI)
│   └── native-host/             # KFNM1 E2E encrypted Chrome Native Messaging & Windows Named Pipe bridge
├── server/
│   └── syncd/                   # Optional single-binary Rust blind ciphertext sync center (Protocol v0)
├── deploy/
│   ├── container/               # Multi-stage non-root Docker build
│   └── synology/                # Synology DSM 7.x native .spk package & Container Manager Compose
├── apps/
│   ├── apple/                   # Swift 6 + SwiftUI shared package (KeyfoldTransport/Core/UI) + KeyfoldiOS + KeyfoldMac
│   ├── android/                 # Kotlin + Jetpack Compose + Rust JNI (Camera2/ZXing/MediaProjection TOTP + sync)
│   ├── windows/                 # Rust native Windows desktop app (DPAPI + KFNM1 Chrome Pipe + 1Password Migration)
│   └── browser/chrome/          # Chrome/Edge MV3 extension (Closed Shadow DOM + KFNM1 + 5-locale _locales)
├── locales/                     # Canonical 5-language catalog (zh-Hans, zh-Hant, en, ja, ru)
├── protocol/                    # Protocol v0 ciphertext sync contract & verification order
├── docs/                        # System architecture & cryptographic specification
└── scripts/                     # Build & sync scripts (Apple XCFramework, Android JNI, Synology SPK, Windows, locales)
```

---

## Build & Verification

```bash
# 1. Verify 5-language localization catalog parity across all 31 native platform files
node scripts/sync-locales.mjs --check

# 2. Rust Core (crypto, sync, migration, ffi, native-host) + Clippy
cd core
cargo test --offline
cargo clippy --workspace --all-targets -- -D warnings

# 3. Blind Ciphertext Sync Center (server/syncd)
cd ../server/syncd
cargo test --offline
cargo clippy --all-targets -- -D warnings

# 4. Windows Desktop Client + Chrome KFNM1 Pipe + 1Password Migration E2E
cd ../../apps/windows
cargo test --offline
cargo clippy --all-targets -- -D warnings
cargo build --release --offline

# 5. Chrome MV3 Extension Security, KFNM1 Interop & 5-Locale E2E
cd ../..
node apps/browser/chrome/tests/e2e_security_test.mjs

# 6. Apple (iOS + macOS): SwiftPM tests + unified Xcode project builds
./scripts/build-apple-core.sh
cd apps/apple && swift test
xcodebuild -project Keyfold.xcodeproj -scheme KeyfoldMac -sdk macosx ARCHS=arm64 ONLY_ACTIVE_ARCH=YES CODE_SIGNING_ALLOWED=NO build
xcodebuild -project Keyfold.xcodeproj -scheme KeyfoldiOS -sdk iphonesimulator ARCHS=arm64 ONLY_ACTIVE_ARCH=YES CODE_SIGNING_ALLOWED=NO build

# 7. Android: Unit tests + Debug APK
cd ../android && ./gradlew testDebugUnitTest assembleDebug --offline
```

---

## Documentation & Security Status

- Architecture & Trust Boundaries: [`docs/architecture.md`](docs/architecture.md)
- Cryptographic Specification & Key Hierarchy: [`docs/cryptography.md`](docs/cryptography.md)
- Ciphertext Sync Contract v0: [`protocol/README.md`](protocol/README.md)

> **Security Notice**: Keyfold has completed end-to-end implementations and automated security/interop tests across its shared Rust core, Synology `syncd`, iOS, macOS, Android, Windows, and Chrome MV3 extension. However, an independent third-party cryptographic security audit has **not** yet been performed. Please do not rely on pre-audit builds as the sole store for irreplaceable high-value production credentials.
