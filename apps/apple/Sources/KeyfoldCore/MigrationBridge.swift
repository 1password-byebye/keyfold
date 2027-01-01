import CryptoKit
import Foundation
import KeyfoldCoreFFI

/// Registered migration provider metadata returned by the shared Rust `keyfold-migration` engine.
public struct MigrationProviderInfo: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public let displayName: String
    public let status: String
    public let supportedExtensions: [String]
    public let supportsLiveCli: Bool
    public let formatsSummary: String

    public var isAvailable: Bool {
        status == "available"
    }
}

public struct MigratedExtraFieldDTO: Codable, Sendable, Equatable {
    public let type: String
    public let label: String
    public let value: String
    public let region: String
    public let postal: String
    public let isPrimaryUsername: Bool?
    public let retainedRole: String?

    public init(
        type: String,
        label: String,
        value: String,
        region: String = "",
        postal: String = "",
        isPrimaryUsername: Bool? = nil,
        retainedRole: String? = nil
    ) {
        self.type = type
        self.label = label
        self.value = value
        self.region = region
        self.postal = postal
        self.isPrimaryUsername = isPrimaryUsername
        self.retainedRole = retainedRole
    }
}

public struct MigratedFieldSectionDTO: Codable, Sendable, Equatable {
    public let name: String
    public let fields: [MigratedExtraFieldDTO]

    public init(name: String, fields: [MigratedExtraFieldDTO]) {
        self.name = name
        self.fields = fields
    }
}

public struct RejectedPasskeyCheckDTO: Codable, Sendable, Equatable {
    let rpId: String
    let credentialId: String
    let keyDigest: String
}

public struct MigratedVaultItemDTO: Identifiable, Codable, Sendable, Equatable {
    public var previewTitle: String { title.isEmpty ? kfTr("migrate.untitledItem") : title }

    public var id: String { "\(sourceId)-\(title)-\(username)" }
    public let sourceId: String
    public let sourceVault: String
    public let sourceCategory: String
    public let itemKind: String
    public let title: String
    public let domains: [String]
    public var domain: String { domains.first ?? "" }
    public let username: String
    public let password: String
    public let totpSecret: String
    public let notes: String
    public let isFavorite: Bool
    public let devMeta: DevCredentialMeta
    public let sections: [MigratedFieldSectionDTO]
    public let passkeys: [PasskeyRecord]
    public let sourceHadPasskeys: Bool
    public let hasDamagedCredentials: Bool
    public let hasPasskeyConflict: Bool
    let rejectedPasskeyChecks: [RejectedPasskeyCheckDTO]

    public init(
        sourceId: String,
        sourceVault: String,
        sourceCategory: String,
        itemKind: String,
        title: String,
        domains: [String],
        username: String,
        password: String,
        totpSecret: String,
        notes: String,
        isFavorite: Bool,
        devMeta: DevCredentialMeta,
        sections: [MigratedFieldSectionDTO],
        passkeys: [PasskeyRecord] = [],
        sourceHadPasskeys: Bool = false,
        hasDamagedCredentials: Bool = false,
        hasPasskeyConflict: Bool = false,
        rejectedPasskeyChecks: [RejectedPasskeyCheckDTO] = []
    ) {
        self.sourceId = sourceId
        self.sourceVault = sourceVault
        self.sourceCategory = sourceCategory
        self.itemKind = itemKind
        self.title = title
        self.domains = domains
        self.username = username
        self.password = password
        self.totpSecret = totpSecret
        self.notes = notes
        self.isFavorite = isFavorite
        self.devMeta = devMeta
        self.sections = sections
        self.passkeys = passkeys
        self.sourceHadPasskeys = sourceHadPasskeys
        self.hasDamagedCredentials = hasDamagedCredentials
        self.hasPasskeyConflict = hasPasskeyConflict
        self.rejectedPasskeyChecks = rejectedPasskeyChecks
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.sourceId = (try? c.decode(String.self, forKey: .sourceId)) ?? ""
        self.sourceVault = (try? c.decode(String.self, forKey: .sourceVault)) ?? ""
        self.sourceCategory = (try? c.decode(String.self, forKey: .sourceCategory)) ?? ""
        self.itemKind = (try? c.decode(String.self, forKey: .itemKind)) ?? "login"
        self.title = (try? c.decode(String.self, forKey: .title)) ?? ""
        self.domains = (try? c.decode([String].self, forKey: .domains)) ?? []
        self.username = (try? c.decode(String.self, forKey: .username)) ?? ""
        self.password = (try? c.decode(String.self, forKey: .password)) ?? ""
        self.totpSecret = (try? c.decode(String.self, forKey: .totpSecret)) ?? ""
        self.notes = (try? c.decode(String.self, forKey: .notes)) ?? ""
        self.isFavorite = (try? c.decode(Bool.self, forKey: .isFavorite)) ?? false
        self.devMeta = (try? c.decode(DevCredentialMeta.self, forKey: .devMeta)) ?? DevCredentialMeta()
        self.sections = (try? c.decode([MigratedFieldSectionDTO].self, forKey: .sections)) ?? []
        self.passkeys = (try? c.decode([PasskeyRecord].self, forKey: .passkeys)) ?? []
        self.sourceHadPasskeys = (try? c.decode(Bool.self, forKey: .sourceHadPasskeys)) ?? false
        self.hasPasskeyConflict = try c.decodeIfPresent(Bool.self, forKey: .hasPasskeyConflict) ?? false
        self.rejectedPasskeyChecks = try c.decodeIfPresent([RejectedPasskeyCheckDTO].self, forKey: .rejectedPasskeyChecks) ?? []
        self.hasDamagedCredentials = (try? c.decode(Bool.self, forKey: .hasDamagedCredentials)) ?? false
    }
}

public struct MigrationSummaryDTO: Codable, Sendable, Equatable {
    public static func warningMessage(_ warning: String) -> String {
        if warning == "credential_not_imported" { return kfTr("migrate.credentialSkipped") }
        guard let separator = warning.firstIndex(of: ":") else { return warning }
        let details = warning[warning.index(after: separator)...]
        let key: String
        let kind = warning[..<separator]
        switch kind {
        case "empty_password_conflict": key = "migrate.emptyPasswordConflict"
        case "multiple_connections": key = "migrate.reviewConnections"
        case "url_embedded_userinfo": key = "migrate.protectedURL"
        case "review_input", "retained_values":
            guard let split = details.firstIndex(of: ":") else { return warning }
            let reason = String(details[..<split])
            let name = details[details.index(after: split)...]
            let title = name.isEmpty ? kfTr("migrate.untitledItem") : String(name)
            if kind == "review_input" { return kfTr("migrate.reviewInput." + reason, ["title": title]) }
            return kfTr("migrate.reviewValues", ["field": kfTr("migrate.reviewField." + reason), "title": title])
        default: return warning
        }
        return kfTr(key, ["title": details.isEmpty ? kfTr("migrate.untitledItem") : String(details)])
    }

    public let totalItems: Int
    public let loginCount: Int
    public let apiCredentialCount: Int
    public let serverCount: Int
    public let databaseCount: Int
    public let secureNoteCount: Int
    public let totpCount: Int
    public let passkeyCount: Int
    public let skippedCount: Int
    public let vaultNames: [String]
    public let vaultNotes: [String: String]
    public let warnings: [String]
    /// True only when the Rust core reports that every non-empty member of the source is inside
    /// its strict structure table. Defaults to `false` (fail closed) for summaries built in Swift
    /// and for previews produced by a core that does not report it; required for auto-shred.
    public let sourceStrictlyRecognized: Bool

    public init(
        totalItems: Int,
        loginCount: Int,
        apiCredentialCount: Int,
        serverCount: Int,
        databaseCount: Int,
        secureNoteCount: Int,
        totpCount: Int,
        passkeyCount: Int = 0,
        skippedCount: Int,
        vaultNames: [String],
        vaultNotes: [String: String] = [:],
        warnings: [String],
        sourceStrictlyRecognized: Bool = false
    ) {
        self.totalItems = totalItems
        self.loginCount = loginCount
        self.apiCredentialCount = apiCredentialCount
        self.serverCount = serverCount
        self.databaseCount = databaseCount
        self.secureNoteCount = secureNoteCount
        self.totpCount = totpCount
        self.passkeyCount = passkeyCount
        self.skippedCount = skippedCount
        self.vaultNames = vaultNames
        self.vaultNotes = vaultNotes
        self.warnings = warnings
        self.sourceStrictlyRecognized = sourceStrictlyRecognized
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.totalItems = (try? c.decode(Int.self, forKey: .totalItems)) ?? 0
        self.loginCount = (try? c.decode(Int.self, forKey: .loginCount)) ?? 0
        self.apiCredentialCount = (try? c.decode(Int.self, forKey: .apiCredentialCount)) ?? 0
        self.serverCount = (try? c.decode(Int.self, forKey: .serverCount)) ?? 0
        self.databaseCount = (try? c.decode(Int.self, forKey: .databaseCount)) ?? 0
        self.secureNoteCount = (try? c.decode(Int.self, forKey: .secureNoteCount)) ?? 0
        self.totpCount = (try? c.decode(Int.self, forKey: .totpCount)) ?? 0
        self.passkeyCount = (try? c.decode(Int.self, forKey: .passkeyCount)) ?? 0
        self.skippedCount = (try? c.decode(Int.self, forKey: .skippedCount)) ?? 0
        self.vaultNames = (try? c.decode([String].self, forKey: .vaultNames)) ?? []
        self.vaultNotes = (try? c.decode([String: String].self, forKey: .vaultNotes)) ?? [:]
        self.warnings = (try? c.decode([String].self, forKey: .warnings)) ?? []
        self.sourceStrictlyRecognized =
            (try? c.decode(Bool.self, forKey: .sourceStrictlyRecognized)) ?? false
    }
}

public struct MigrationPreviewDTO: Codable, Sendable, Equatable {
    public let providerId: String
    public let detectedFormat: String
    public let summary: MigrationSummaryDTO
    public let items: [MigratedVaultItemDTO]

    public init(
        providerId: String,
        detectedFormat: String,
        summary: MigrationSummaryDTO,
        items: [MigratedVaultItemDTO]
    ) {
        self.providerId = providerId
        self.detectedFormat = detectedFormat
        self.summary = summary
        self.items = items
    }

    /// Returns a UI-safe projection with all plaintext secrets (Passkey private keys, passwords,
    /// TOTP raw secrets, SSH private keys, notes, and secret custom fields) stripped.
    public func redactedForUI() -> MigrationPreviewDTO {
        let safeItems = items.map { it in
            var safeMeta = it.devMeta
            safeMeta.sshPrivateKey = ""
            return MigratedVaultItemDTO(
                sourceId: it.sourceId,
                sourceVault: it.sourceVault,
                sourceCategory: it.sourceCategory,
                itemKind: it.itemKind,
                title: it.title,
                domains: it.domains,
                username: it.username,
                password: "",
                totpSecret: it.totpSecret.isEmpty ? "" : "•",
                notes: "",
                isFavorite: it.isFavorite,
                devMeta: safeMeta,
                sections: [],
                passkeys: it.passkeys.map { pk in
                    var copy = pk
                    copy.privateKeyPkcs8 = ""
                    copy.hmacSecret = ""
                    return copy
                },
                sourceHadPasskeys: it.sourceHadPasskeys,
                hasDamagedCredentials: it.hasDamagedCredentials,
                hasPasskeyConflict: it.hasPasskeyConflict
            )
        }
        let safeSummary = MigrationSummaryDTO(
            totalItems: summary.totalItems,
            loginCount: summary.loginCount,
            apiCredentialCount: summary.apiCredentialCount,
            serverCount: summary.serverCount,
            databaseCount: summary.databaseCount,
            secureNoteCount: summary.secureNoteCount,
            totpCount: summary.totpCount,
            passkeyCount: summary.passkeyCount,
            skippedCount: summary.skippedCount,
            vaultNames: summary.vaultNames,
            vaultNotes: [:],
            warnings: summary.warnings,
            sourceStrictlyRecognized: summary.sourceStrictlyRecognized
        )
        return MigrationPreviewDTO(
            providerId: providerId,
            detectedFormat: detectedFormat,
            summary: safeSummary,
            items: safeItems
        )
    }
}

public enum MigrationDedupPolicy: String, CaseIterable, Identifiable, Sendable {
    case skip
    case keepBoth = "keep_both"

    public var id: String { rawValue }
}

public enum MigrationVaultMode: Equatable, Sendable {
    case preserveSourceVaults
    case singleVault(UUID)
}

public struct ExportFileIdentity: Sendable, Equatable {
    public let primary: UInt64
    public let secondary: UInt64

    public init(primary: UInt64, secondary: UInt64) {
        self.primary = primary
        self.secondary = secondary
    }
}

/// One view's current import selection. A picker or drop starts a request
/// before the system supplies a URL. Only that request may publish a preview.
@MainActor
public struct MigrationPreviewSelection {
    public struct Request: Sendable, Equatable {
        fileprivate let id = UUID()
        fileprivate let sessionID: UUID
        public let providerID: String
    }

    public private(set) var current: Request?
    public private(set) var token: UUID?
    public private(set) var preview: MigrationPreviewDTO?

    public init() {}

    /// Leaving a view revokes its outstanding request and only its own preview.
    /// A completed import may belong to another window.
    public mutating func release(in vault: VaultController) {
        if let token { vault.releaseStoredMigrationPreview(token: token) }
        self = Self()
    }

    public mutating func clear(in vault: VaultController) {
        release(in: vault)
        vault.clearLastCommittedMigrationSource()
    }

    public mutating func begin(providerID: String, in vault: VaultController) -> Request {
        clear(in: vault)
        let request = Request(sessionID: vault.unlockSessionID, providerID: providerID)
        current = request
        return request
    }

    public func accepts(_ request: Request, providerID: String, in vault: VaultController) -> Bool {
        current == request && token == nil && request.providerID == providerID &&
            vault.isUnlocked && vault.unlockSessionID == request.sessionID
    }

    @discardableResult
    public mutating func publish(
        _ parsed: MigrationPreviewDTO, for request: Request, providerID: String, in vault: VaultController,
        sourceURL: URL? = nil, sourceSHA256: Data? = nil, sourceIdentity: ExportFileIdentity? = nil
    ) -> Bool {
        guard accepts(request, providerID: providerID, in: vault) else { return false }
        let stored = vault.storeMigrationPreview(
            parsed, sourceURL: sourceURL, sourceSHA256: sourceSHA256, sourceIdentity: sourceIdentity
        )
        token = stored.token
        preview = stored.redactedPreview
        return true
    }

    /// A commit consumed the stored token. Keep its new manual-shred receipt intact.
    public mutating func didCommit(token committedToken: UUID?, in vault: VaultController) {
        guard token == committedToken else { return }
        if let token, vault.hasStoredMigrationPreview(token: token) { return }
        self = Self()
    }
}

public struct MigrationCommitReport: Sendable, Equatable {
    public let importedCount: Int
    public let skippedCount: Int
    public let failedCount: Int
    public let createdVaultsCount: Int
    /// True when the committed preview came from a verified local file on disk and can now be
    /// shredded by an explicit user confirmation after reviewing this report.
    public let canShredSourceFile: Bool
    public let refreshFailed: Bool
    /// Per-commit opaque token required to confirm shredding this exact report's source file
    /// so a stale window/report can never shred a newer commit's file (`F863`).
    public let shredToken: UUID?
    public let errors: [String]

    public init(
        importedCount: Int,
        skippedCount: Int,
        failedCount: Int,
        createdVaultsCount: Int,
        canShredSourceFile: Bool,
        refreshFailed: Bool = false,
        shredToken: UUID? = nil,
        errors: [String]
    ) {
        self.importedCount = importedCount
        self.skippedCount = skippedCount
        self.failedCount = failedCount
        self.createdVaultsCount = createdVaultsCount
        self.canShredSourceFile = canShredSourceFile
        self.refreshFailed = refreshFailed
        self.shredToken = shredToken
        self.errors = errors
    }
}

public enum MigrationBridgeError: Error, LocalizedError, Sendable {
    case ffiError(Int32)
    case decodingFailed(String)
    case cliNotInstalled
    case cliExecutionFailed(String)
    case fileTooLarge(Int)

    // System exchange has no file to select again and no preview on failure.
    static func exchangeFailure(_ error: Error) -> Self {
        switch error as? MigrationBridgeError {
        case .fileTooLarge, .ffiError(KF_ERR_MIGRATION_INPUT_TOO_LARGE), .ffiError(KF_ERR_MIGRATION_TOO_MANY_ITEMS):
            return .ffiError(KF_ERR_MIGRATION_INPUT_TOO_LARGE)
        default:
            return .decodingFailed(kfTr("migrate.errCxpImport"))
        }
    }

    public var errorDescription: String? {
        switch self {
        case .ffiError(KF_ERR_MIGRATION_INPUT_TOO_LARGE):
            return kfTr("migrate.errInputTooLarge")
        case .ffiError(KF_ERR_MIGRATION_TOO_MANY_ITEMS):
            return kfTr("migrate.errTooManyItems")
        case let .ffiError(code):
            return "Rust migration parser error (\(code))"
        case let .decodingFailed(msg):
            return msg
        case .cliNotInstalled:
            return kfTr("migrate.cliNotFound")
        case let .cliExecutionFailed(msg):
            return msg
        case let .fileTooLarge(maxBytes):
            let maxMiB = max(1, maxBytes / (1024 * 1024))
            return "Migration file exceeds \(maxMiB) MiB limit"
        }
    }
}

/// Narrow Swift bridge to the shared Rust `keyfold-migration` C FFI (`KeyfoldCoreFFI`).
public enum RustMigrationCore {
    public static let maxMigrationFileBytes = 32 * 1024 * 1024

    /// Reads an import file through ONE open handle in Rust up to `maxBytes` (default 32 MiB)
    /// and returns its bytes, SHA-256 content digest, and optional open-handle OS file identity
    /// (`dev`/`ino` on Unix; `nil` for symlinks so symlinks preview cleanly without being eligible
    /// for manual shredding, `F524`/`F851`).
    public static func readVerifiedMigrationFile(
        from url: URL,
        maxBytes: Int = maxMigrationFileBytes
    ) throws -> (data: Data, sha256: Data, identity: ExportFileIdentity?) {
        let pathBytes = Array(url.path.utf8)
        var outBuf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        var outSha256 = Data(count: 32)
        var hasIdentity = false
        var idPrimary: UInt64 = 0
        var idSecondary: UInt64 = 0

        let rc: Int32 = pathBytes.withUnsafeBufferPointer { pPtr in
            outSha256.withUnsafeMutableBytes { shaRaw in
                let shaPtr = shaRaw.baseAddress?.assumingMemoryBound(to: UInt8.self)
                return keyfold_migration_read_verified_file(
                    pPtr.baseAddress,
                    pPtr.count,
                    maxBytes,
                    &outBuf,
                    shaPtr,
                    &hasIdentity,
                    &idPrimary,
                    &idSecondary
                )
            }
        }
        if rc == KF_ERR_INVALID_LENGTH {
            keyfold_buffer_free(outBuf)
            throw MigrationBridgeError.fileTooLarge(maxBytes)
        }
        guard rc == KF_OK else {
            keyfold_buffer_free(outBuf)
            throw MigrationBridgeError.ffiError(rc)
        }
        defer { keyfold_buffer_free(outBuf) }
        let data = outBuf.ptr != nil ? Data(bytes: outBuf.ptr, count: outBuf.len) : Data()
        let identity = hasIdentity ? ExportFileIdentity(primary: idPrimary, secondary: idSecondary) : nil
        return (data, outSha256, identity)
    }

    /// Reads an import file in bounded chunks up to `maxBytes` (default 32 MiB) so oversized
    /// archives (e.g. `.1pux` with large attachments) fail cleanly BEFORE allocating full memory
    /// or crossing the FFI boundary (`F390`).
    public static func readBoundedMigrationFileData(
        from url: URL,
        maxBytes: Int = maxMigrationFileBytes
    ) throws -> Data {
        if let fileSize = try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize,
           fileSize > maxBytes {
            throw MigrationBridgeError.fileTooLarge(maxBytes)
        }
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        var out = Data()
        let chunkSize = 256 * 1024
        while true {
            let remaining = maxBytes - out.count
            guard let chunk = try handle.read(upToCount: min(chunkSize, remaining + 1)), !chunk.isEmpty else {
                break
            }
            if out.count + chunk.count > maxBytes {
                throw MigrationBridgeError.fileTooLarge(maxBytes)
            }
            out.append(chunk)
        }
        return out
    }
    /// Lists all active (`onepassword`) and reserved (`apple_passwords`, `chrome_edge`,
    /// `bitwarden`, `keepass`) migration providers registered in Rust.
    public static func providers() throws -> [MigrationProviderInfo] {
        var buf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        let rc = keyfold_migration_providers_json(&buf)
        guard rc == KF_OK else { throw MigrationBridgeError.ffiError(rc) }
        defer { keyfold_buffer_free(buf) }
        let data = buf.ptr != nil ? Data(bytes: buf.ptr, count: buf.len) : Data()
        return try JSONDecoder().decode([MigrationProviderInfo].self, from: data)
    }

    /// Parses raw bytes (`.1pux` ZIP, `.csv`, or `op` live JSON) through the shared Rust engine.
    public static func parse(
        providerId: String,
        filename: String,
        data: Data
    ) throws -> MigrationPreviewDTO {
        guard data.count <= maxMigrationFileBytes else {
            throw MigrationBridgeError.fileTooLarge(maxMigrationFileBytes)
        }
        let pBytes = Array(providerId.utf8)
        let fBytes = Array(filename.utf8)
        var outBuf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)

        let rc: Int32 = pBytes.withUnsafeBufferPointer { pPtr in
            fBytes.withUnsafeBufferPointer { fPtr in
                data.withUnsafeBytes { rawData in
                    let dPtr = rawData.baseAddress?.assumingMemoryBound(to: UInt8.self)
                    return keyfold_migration_parse(
                        pPtr.baseAddress,
                        pPtr.count,
                        fPtr.baseAddress,
                        fPtr.count,
                        dPtr,
                        rawData.count,
                        &outBuf
                    )
                }
            }
        }
        guard rc == KF_OK else { throw MigrationBridgeError.ffiError(rc) }
        defer { keyfold_buffer_free(outBuf) }

        let jsonData = outBuf.ptr != nil ? Data(bytes: outBuf.ptr, count: outBuf.len) : Data()
        do {
            return try JSONDecoder().decode(MigrationPreviewDTO.self, from: jsonData)
        } catch {
            throw MigrationBridgeError.decodingFailed(error.localizedDescription)
        }
    }

    /// Serializes a Keyfold export request JSON into a FIDO CXF v1 JSON payload.
    public static func exportCxf(requestJsonData: Data) throws -> Data {
        let reqBytes = Array(requestJsonData)
        var outBuf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        let rc: Int32 = reqBytes.withUnsafeBufferPointer { ptr in
            keyfold_migration_export_cxf(ptr.baseAddress, ptr.count, &outBuf)
        }
        guard rc == KF_OK else { throw MigrationBridgeError.ffiError(rc) }
        defer { keyfold_buffer_free(outBuf) }
        return outBuf.ptr != nil ? Data(bytes: outBuf.ptr, count: outBuf.len) : Data()
    }

    /// Securely zero-overwrites and deletes a temporary plaintext `.1pux` / `.csv` / `.cxf` export file.
    public static func shredExportFile(at url: URL) throws {
        let pathBytes = Array(url.path.utf8)
        let rc: Int32 = pathBytes.withUnsafeBufferPointer { ptr in
            keyfold_migration_shred_file(ptr.baseAddress, ptr.count)
        }
        guard rc == KF_OK else { throw MigrationBridgeError.ffiError(rc) }
    }

    /// Atomically verifies (optional SHA-256 digest and open-handle OS file identity) AND
    /// securely shreds a temporary plaintext export file through ONE open file handle in Rust
    /// (`F524`/`F851`) so concurrent replacements or same-content backup swaps can never destroy
    /// a modified or different file.
    public static func shredVerifiedExportFile(
        at url: URL,
        expectedSHA256: Data?,
        expectedIdentity: ExportFileIdentity? = nil,
        maxBytes: Int = RustMigrationCore.maxMigrationFileBytes
    ) throws {
        let pathBytes = Array(url.path.utf8)
        let hasIdentity = expectedIdentity != nil
        let idPrimary = expectedIdentity?.primary ?? 0
        let idSecondary = expectedIdentity?.secondary ?? 0
        let rc: Int32 = pathBytes.withUnsafeBufferPointer { pPtr in
            if let expectedSHA256 {
                return expectedSHA256.withUnsafeBytes { rawDigest in
                    let dPtr = rawDigest.baseAddress?.assumingMemoryBound(to: UInt8.self)
                    return keyfold_migration_shred_verified_file_with_identity(
                        pPtr.baseAddress,
                        pPtr.count,
                        dPtr,
                        rawDigest.count,
                        hasIdentity,
                        idPrimary,
                        idSecondary,
                        maxBytes
                    )
                }
            }
            return keyfold_migration_shred_verified_file_with_identity(
                pPtr.baseAddress,
                pPtr.count,
                nil,
                0,
                hasIdentity,
                idPrimary,
                idSecondary,
                maxBytes
            )
        }
        guard rc == KF_OK else { throw MigrationBridgeError.ffiError(rc) }
    }

    /// One migration commit running in the Rust core (`keyfold_merge_*`). The core hands out one
    /// vault operation at a time as JSON; the caller performs it and answers through `step`,
    /// until the operation is `done` or `failed`. Releasing the session earlier stops the commit
    /// at the core's next vault access.
    final class MergeSession {
        private var handle: OpaquePointer?

        private init(handle: OpaquePointer?) {
            self.handle = handle
        }

        deinit {
            close()
        }

        /// Starts a commit and returns the session together with its first operation.
        static func begin(requestJSON: Data) throws -> (session: MergeSession, firstOperation: Data) {
            var handle: OpaquePointer?
            var outBuf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
            let rc: Int32 = requestJSON.withUnsafeBytes { raw in
                keyfold_merge_begin(
                    raw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                    raw.count,
                    &handle,
                    &outBuf
                )
            }
            guard rc == KF_OK else { throw MigrationBridgeError.ffiError(rc) }
            defer { keyfold_buffer_free(outBuf) }
            let session = MergeSession(handle: handle)
            return (session, outBuf.ptr != nil ? Data(bytes: outBuf.ptr, count: outBuf.len) : Data())
        }

        /// Passes the reply to the previous operation and returns the next operation.
        func step(replyJSON: Data) throws -> Data {
            guard let handle else { throw MigrationBridgeError.ffiError(KF_ERR_NULL_POINTER) }
            var outBuf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
            let rc: Int32 = replyJSON.withUnsafeBytes { raw in
                keyfold_merge_step(
                    handle,
                    raw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                    raw.count,
                    &outBuf
                )
            }
            guard rc == KF_OK else { throw MigrationBridgeError.ffiError(rc) }
            defer { keyfold_buffer_free(outBuf) }
            return outBuf.ptr != nil ? Data(bytes: outBuf.ptr, count: outBuf.len) : Data()
        }

        func close() {
            keyfold_merge_free(handle)
            handle = nil
        }
    }

    /// One flag per incoming preview item: whether the vault already holds it.
    /// `requestJSON` is `{"existing":[stored items],"incoming":[preview items]}`.
    static func mergeDuplicateFlags(requestJSON: Data) throws -> [Bool] {
        var outBuf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        let rc: Int32 = requestJSON.withUnsafeBytes { raw in
            keyfold_merge_duplicate_flags(
                raw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                raw.count,
                &outBuf
            )
        }
        guard rc == KF_OK else { throw MigrationBridgeError.ffiError(rc) }
        defer { keyfold_buffer_free(outBuf) }
        let jsonData = outBuf.ptr != nil ? Data(bytes: outBuf.ptr, count: outBuf.len) : Data()
        do {
            return try JSONDecoder().decode([Bool].self, from: jsonData)
        } catch {
            throw MigrationBridgeError.decodingFailed(error.localizedDescription)
        }
    }

    /// Stable UUID assigned by the Rust merge engine to an item's protected primary username field.
    public static let primaryProtectedUsernameFieldID: UUID = {
        let raw = String(cString: keyfold_primary_protected_username_field_id())
        guard let uuid = UUID(uuidString: raw) else {
            preconditionFailure("Invalid primary protected username field UUID from core: \(raw)")
        }
        return uuid
    }()

    static func canSaveUnboundEndpoint(importWrite: Bool, kind: VaultItemKind, previous: LoginItem?) -> Bool {
        keyfold_can_save_unbound_endpoint(
            importWrite, previous?.itemKind == kind,
            previous?.devMeta.host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false
        )
    }

    static func preservesWhitespace(_ field: ExtraField) -> Bool {
        Data(field.id.uuidString.utf8).withUnsafeBytes {
            keyfold_field_preserves_whitespace($0.bindMemory(to: UInt8.self).baseAddress, $0.count, field.type.isSecret)
        }
    }

    public static func acceptsURLEdit(for field: ExtraField, value: String) -> Bool {
        Data(field.id.uuidString.utf8).withUnsafeBytes { id in
            Data(value.utf8).withUnsafeBytes { url in
                keyfold_field_accepts_url_edit(id.bindMemory(to: UInt8.self).baseAddress, id.count,
                                               url.bindMemory(to: UInt8.self).baseAddress, url.count)
            }
        }
    }

    static func exchangeFieldID(_ field: ExtraField, index: Int) -> Data? {
        var buf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        defer { keyfold_buffer_free(buf) }
        let rc = Data(field.id.uuidString.utf8).withUnsafeBytes {
            keyfold_cxf_exchange_field_id($0.bindMemory(to: UInt8.self).baseAddress, $0.count, index, field.type == .text, &buf)
        }
        guard rc == KF_OK, buf.len > 0, let bytes = buf.ptr else { return nil }
        return Data(bytes: bytes, count: buf.len)
    }

    struct SSHConnection: Decodable {
        let host: String
        let port: String
        let displayPort: String
        let command: String
        let hint: String
    }

    static func sshConnection(_ item: LoginItem, host: String) throws -> SSHConnection {
        let request: [String: Any] = [
            "host": host, "port": item.devMeta.port, "jumpHost": item.devMeta.jumpHost,
            "username": item.username,
            "fields": item.sections.flatMap(\.fields).map { ["id": $0.id.uuidString, "value": $0.value] }
        ]
        let data = try JSONSerialization.data(withJSONObject: request)
        var buf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        defer { keyfold_buffer_free(buf) }
        let rc = data.withUnsafeBytes {
            keyfold_resolve_ssh_connection($0.bindMemory(to: UInt8.self).baseAddress, $0.count, &buf)
        }
        guard rc == KF_OK, let bytes = buf.ptr else { throw MigrationBridgeError.ffiError(rc) }
        return try JSONDecoder().decode(SSHConnection.self, from: Data(bytes: bytes, count: buf.len))
    }

    #if os(macOS)
    /// Explicit CLI requests only. The result contains protected parameters.
    static func databaseCLIEnvironment(_ item: LoginItem) throws -> [String: String] {
        let meta = item.devMeta
        let request: [String: Any] = [
            "host": meta.host, "port": meta.port, "dbEngine": meta.dbEngine,
            "databaseName": meta.databaseName, "sslMode": meta.sslMode,
            "username": item.username, "password": item.password,
            "fields": item.sections.flatMap(\.fields).map { ["id": $0.id.uuidString, "value": $0.value] }
        ]
        let data = try JSONSerialization.data(withJSONObject: request)
        var buf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        defer { keyfold_buffer_free(buf) }
        let rc = data.withUnsafeBytes {
            keyfold_database_cli_environment($0.bindMemory(to: UInt8.self).baseAddress, $0.count, &buf)
        }
        guard rc == KF_OK, let bytes = buf.ptr else { throw MigrationBridgeError.ffiError(rc) }
        return try JSONDecoder().decode([String: String].self, from: Data(bytes: bytes, count: buf.len))
    }

    /// Works out what a command line edit comes to. `set` and `clear` are passed on as they came,
    /// and the core refuses what they may not ask for. The result contains protected values.
    static func planItemEdit(_ item: LoginItem, set: Any?, clear: Any?) throws -> CLIItemEditPlan {
        let meta = item.devMeta
        let current: [String: Any] = [
            "title": item.title, "domains": item.domains, "username": item.username,
            "password": item.password, "notes": item.notes,
            "envPrefix": meta.envPrefix, "provider": meta.provider, "endpoint": meta.endpoint,
            "host": meta.host, "port": meta.port, "dbEngine": meta.dbEngine, "databaseName": meta.databaseName
        ]
        let request: [String: Any] = [
            "kind": item.itemKind.rawValue, "current": current,
            "fieldIds": item.sections.flatMap(\.fields).map { $0.id.uuidString },
            "set": set ?? NSNull(), "clear": clear ?? NSNull()
        ]
        return try answer(to: request, from: keyfold_plan_item_edit)
    }

    /// What to show when asking for approval of a new item. Throws for a request that must not be
    /// put to the user.
    static func describeNewItem(_ request: BrowserJSON) throws -> [CLIFieldChange] {
        struct Shown: Decodable { let changes: [CLIFieldChange] }
        return try (answer(to: request, from: keyfold_describe_new_item) as Shown).changes
    }

    /// Puts a command line request to the core, and throws what the core refuses.
    private static func answer<Answer: Decodable>(
        to request: [String: Any],
        from core: (UnsafePointer<UInt8>?, Int, UnsafeMutablePointer<KeyfoldBuffer>?) -> Int32
    ) throws -> Answer {
        let data = try JSONSerialization.data(withJSONObject: request)
        var buf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        defer { keyfold_buffer_free(buf) }
        let rc = data.withUnsafeBytes { core($0.bindMemory(to: UInt8.self).baseAddress, $0.count, &buf) }
        guard rc == KF_OK, let bytes = buf.ptr else { throw MigrationBridgeError.ffiError(rc) }
        let reply = Data(bytes: bytes, count: buf.len)
        if let refused = try? JSONDecoder().decode([String: String].self, from: reply), let error = refused["error"] {
            throw CLIError.simple(CLIErrorCode(rawValue: error) ?? .invalidRequest, refused["detail"])
        }
        return try JSONDecoder().decode(Answer.self, from: reply)
    }
    #endif

    static func endpointEdit(
        previous: DevCredentialMeta, sections: [FieldSection] = [], input: [String: String]
    ) throws -> [String: String] {
        var request: [String: Any] = input
        request["fieldIds"] = sections.flatMap(\.fields).map { $0.id.uuidString }
        request["previous"] = [
            "host": previous.host, "port": previous.port,
            "dbEngine": previous.dbEngine, "databaseName": previous.databaseName
        ]
        let data = try JSONSerialization.data(withJSONObject: request)
        var buf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        defer { keyfold_buffer_free(buf) }
        let rc = data.withUnsafeBytes {
            keyfold_resolve_endpoint_edit($0.bindMemory(to: UInt8.self).baseAddress, $0.count, &buf)
        }
        guard rc == KF_OK, let bytes = buf.ptr else { throw VaultActionError.missingHost }
        return try JSONDecoder().decode([String: String].self, from: Data(bytes: bytes, count: buf.len))
    }

    static func displacedDatabaseAddress(previous: DevCredentialMeta, savedHost: String) throws -> ExtraField? {
        let field = try endpointEdit(previous: previous, input: ["savedHost": savedHost])
        if field.isEmpty { return nil }
        guard let id = field["id"].flatMap(UUID.init(uuidString:)),
              let type = field["fieldType"].flatMap(ExtraFieldType.init(rawValue:)),
              let label = field["label"], let value = field["value"] else { throw VaultActionError.missingHost }
        return ExtraField(id: id, type: type, label: label, value: value)
    }

    /// Core-resolved network endpoint for SSH commands, CLI, and editor paths
    /// (`F1256`/`F1271`/`F1291`).
    public struct ResolvedDevEndpoint: Sendable, Equatable, Decodable {
        public let host: String
        public let uriHost: String
        public let port: String
        public let dbDisplayPort: String
        public let serverPort: String
        public let jumpHost: String
        public let dbEngine: String
        public let databaseName: String
        public let defaultDbPort: String
        public let dbScheme: String
        public let dbUriPath: String
        public let dbAuthority: String
        public let dbHostPrefix: String
    }

    public static func resolveDevEndpoint(
        host: String,
        port: String,
        jumpHost: String = "",
        dbEngine: String = "",
        databaseName: String = "",
        sections: [FieldSection] = []
    ) -> ResolvedDevEndpoint {
        let request: [String: Any] = [
            "host": host, "port": port, "jumpHost": jumpHost, "dbEngine": dbEngine,
            "databaseName": databaseName, "fieldIds": sections.flatMap(\.fields).map { $0.id.uuidString }
        ]
        var buf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        defer { keyfold_buffer_free(buf) }
        if let data = try? JSONSerialization.data(withJSONObject: request) {
            let rc = data.withUnsafeBytes {
                keyfold_display_dev_endpoint($0.bindMemory(to: UInt8.self).baseAddress, $0.count, &buf)
            }
            if rc == KF_OK, let bytes = buf.ptr,
               let decoded = try? JSONDecoder().decode(ResolvedDevEndpoint.self, from: Data(bytes: bytes, count: buf.len)) {
                return decoded
            }
        }
        let trimmedHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        return ResolvedDevEndpoint(
            host: trimmedHost,
            uriHost: trimmedHost,
            port: port.trimmingCharacters(in: .whitespacesAndNewlines),
            dbDisplayPort: port.trimmingCharacters(in: .whitespacesAndNewlines),
            serverPort: port.trimmingCharacters(in: .whitespacesAndNewlines),
            jumpHost: jumpHost.trimmingCharacters(in: .whitespacesAndNewlines),
            dbEngine: dbEngine.trimmingCharacters(in: .whitespacesAndNewlines),
            databaseName: databaseName,
            defaultDbPort: "", dbScheme: "", dbUriPath: databaseName, dbAuthority: "", dbHostPrefix: ""
        )
    }
}

#if os(macOS)
public struct OnePasswordCLIStatus: Sendable, Equatable {
    public let installed: Bool
    public let binaryPath: String?
    public let version: String?

    /// What the UI shows until detection has finished.
    public static let notFound = OnePasswordCLIStatus(installed: false, binaryPath: nil, version: nil)
}

/// macOS Zero-Disk Live 1Password CLI (`op`) Integration.
/// Streams item JSON directly from `op` stdout into RAM — zero plaintext files touch disk!
public enum OnePasswordCLIBridge {
    /// Looks for `op` off the main thread. Waiting for a subprocess spins the caller's run loop,
    /// and doing that inside a SwiftUI view update aborts the app.
    public static func detectCLI() async -> OnePasswordCLIStatus {
        await Task.detached(priority: .userInitiated) { probeCLI() }.value
    }

    private static func probeCLI() -> OnePasswordCLIStatus {
        let candidates = [
            "/opt/homebrew/bin/op",
            "/usr/local/bin/op",
            "/usr/bin/op",
        ]
        for path in candidates where FileManager.default.isExecutableFile(atPath: path) {
            if let ver = runCommand(executable: path, arguments: ["--version"]),
               !ver.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                return OnePasswordCLIStatus(
                    installed: true,
                    binaryPath: path,
                    version: ver.trimmingCharacters(in: .whitespacesAndNewlines)
                )
            }
        }
        if let resolved = runCommand(executable: "/usr/bin/env", arguments: ["which", "op"])?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !resolved.isEmpty,
           FileManager.default.isExecutableFile(atPath: resolved),
           let ver = runCommand(executable: resolved, arguments: ["--version"]) {
            return OnePasswordCLIStatus(
                installed: true,
                binaryPath: resolved,
                version: ver.trimmingCharacters(in: .whitespacesAndNewlines)
            )
        }
        return .notFound
    }

    static func appendRecord(_ data: Data, to documents: inout Data) throws {
        var record = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        let rc = data.withUnsafeBytes { raw in
            keyfold_op_cli_record(raw.bindMemory(to: UInt8.self).baseAddress, raw.count, documents.count, &record)
        }
        guard rc == KF_OK else { throw MigrationBridgeError.ffiError(rc) }
        defer { keyfold_buffer_free(record) }
        guard let bytes = record.ptr else { throw MigrationBridgeError.ffiError(KF_ERR_MALFORMED_ENCODING) }
        documents.append(bytes, count: record.len)
    }

    public static func fetchLivePreview() async throws -> MigrationPreviewDTO {
        let status = await detectCLI()
        guard status.installed, let bin = status.binaryPath else {
            throw MigrationBridgeError.cliNotInstalled
        }
        return try await Task.detached(priority: .userInitiated) {
            let listData = try runCommandRaw(executable: bin, arguments: ["item", "list", "--format=json"])
            guard let listArr = try JSONSerialization.jsonObject(with: listData) as? [[String: Any]] else {
                throw MigrationBridgeError.cliExecutionFailed("Invalid item list JSON from 1Password CLI")
            }

            // Every `op item get` document goes to the core exactly as the CLI printed it, each
            // introduced by a record separator (U+001E, `OP_CLI_RECORD_SEPARATOR` in the core):
            // reading it here first would already settle what a repeated member means, and the
            // core's strict reader would never see it.
            var documents = Data()
            for entry in listArr.prefix(2000) {
                guard let id = entry["id"] as? String, !id.isEmpty else { continue }
                if let itemData = try? runCommandRaw(
                    executable: bin,
                    arguments: ["item", "get", id, "--format=json", "--reveal"]
                ) {
                    try appendRecord(itemData, to: &documents)
                }
            }

            let combinedData = documents.isEmpty ? Data("[]".utf8) : documents
            return try RustMigrationCore.parse(
                providerId: "onepassword",
                filename: "op-live.json",
                data: combinedData
            )
        }.value
    }

    private static func runCommand(executable: String, arguments: [String]) -> String? {
        guard let data = try? runCommandRaw(executable: executable, arguments: arguments) else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    private static func runCommandRaw(executable: String, arguments: [String]) throws -> Data {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: executable)
        proc.arguments = arguments
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe
        try proc.run()
        let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
        let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
        proc.waitUntilExit()
        if proc.terminationStatus != 0 {
            let errText = String(data: errData, encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            throw MigrationBridgeError.cliExecutionFailed(
                errText.isEmpty ? "1Password CLI exited with status \(proc.terminationStatus)" : errText
            )
        }
        return outData
    }
}
#endif

// MARK: - User-name comparison for a newly registered passkey

/// Folds ASCII letters only, as the Rust core does wherever it ignores the case of a user name.
///
/// Migration merges are decided in the core, which compares user names exactly. This is for
/// the one account match Apple still makes itself: choosing the login a newly registered
/// passkey joins. Unicode-aware folding must not be used there. `lowercased()` and
/// `caseInsensitiveCompare` disagree on characters such as U+017F (ſ) and U+0130 (İ), so the
/// platforms could attach the passkey to different accounts.
func foldUserASCII(_ s: String) -> String {
    var out = String.UnicodeScalarView()
    for scalar in s.unicodeScalars {
        if (65...90).contains(scalar.value), let lower = Unicode.Scalar(scalar.value + 32) {
            out.append(lower)
        } else {
            out.append(scalar)
        }
    }
    return String(out)
}

/// Compares the UTF-8 bytes, as the core does. Swift's `String ==` holds canonically equivalent
/// strings equal, so a precomposed `é` and `e` followed by U+0301 would count as one account.
func sameUserIgnoringASCIICase(_ a: String, _ b: String) -> Bool {
    func folded(_ byte: UInt8) -> UInt8 { (65...90).contains(byte) ? byte + 32 : byte }
    return a.utf8.elementsEqual(b.utf8) { folded($0) == folded($1) }
}

/// The same user name byte for byte, without folding anything.
func sameUserExactly(_ a: String, _ b: String) -> Bool {
    a.utf8.elementsEqual(b.utf8)
}

// MARK: - Merge engine wire format

// JSON shapes of `core/migration/src/merge/model.rs` and `session.rs`. They carry passwords and
// passkey private keys between the vault and the core, so they are never logged or published.

private struct MergeWireField: Codable {
    let id: String
    let type: String
    let label: String
    let value: String
    let region: String
    let postal: String
}

private struct MergeWireSection: Codable {
    let id: String
    let name: String
    let fields: [MergeWireField]
}

private struct MergeWireItem: Codable {
    let id: String
    let vaultId: String
    let itemKind: String
    let title: String
    let domains: [String]
    let username: String
    let password: String
    let notes: String
    let devMeta: DevCredentialMeta
    let isFavorite: Bool
    let sections: [MergeWireSection]
    let passkeys: [PasskeyRecord]
    let revision: String
    let inConflict: Bool
}

private struct MergeWireVault: Encodable {
    let id: String
    let name: String
    let notes: String
    let isDeleted: Bool
    let isDefault: Bool
    let inConflict: Bool
}

private struct MergeWireState: Encodable {
    let vaults: [MergeWireVault]
    let defaultVaultId: String?
    let items: [MergeWireItem]
    /// Always sent, also when empty: the core does not read a state that leaves it out.
    let setAsidePasskeys: [PasskeyRecord]
}

private struct MergeWireReport: Decodable {
    let importedCount: Int
    let skippedCount: Int
    let failedCount: Int
    let createdVaultsCount: Int
    let errors: [String]
}

private struct MergeCommitRequest: Encodable {
    let items: [MigratedVaultItemDTO]
    let dedupPolicy: String
    let vaultMode: String
    let targetVaultId: String?
    let vaultNotes: [String: String]
    let defaultVaultName: String
    let otpFieldLabel: String
    let defaultItemTitle: String
}

private struct MergeDuplicateRequest: Encodable {
    let state: MergeWireState
    let incoming: [MigratedVaultItemDTO]
    let vaultMode: String
    let targetVaultId: String?
    let otpFieldLabel = kfTr("otp.labelDefault")
    let defaultItemTitle = kfTr("migrate.untitledItem")
}

/// One message from the core: an operation to perform, or the terminal `done` / `failed`.
private struct MergeOperation: Decodable {
    var op: String
    var name: String?
    var notes: String?
    var iconKey: String?
    var paletteIndex: Int?
    var markAsDefault: Bool?
    var purpose: String?
    var existingId: String?
    var expectedRevision: String?
    var allowDuplicateUsername: Bool?
    var item: MergeWireItem?
    var itemId: String?
    var report: MergeWireReport?
    var message: String?
    var processedItems: Int?

    var isTerminal: Bool { op == "done" || op == "failed" }

    /// Stands in for the core's `failed` when the session itself can no longer be driven.
    static func broken(_ message: String) -> MergeOperation {
        MergeOperation(op: "failed", message: message)
    }
}

private struct MergeReply: Encodable {
    var ok = true
    var fatal: Bool?
    var message: String?
    var state: MergeWireState?
    var changed: Bool?
    var vault: MergeWireVault?
    var item: MergeWireItem?
    var stale: Bool?

    static func failure(_ message: String, fatal: Bool) -> MergeReply {
        MergeReply(ok: false, fatal: fatal, message: message)
    }
}

// MARK: - VaultController Migration Commit Extension

// The core decides what a commit does (`core/migration/src/merge`). This extension only performs
// the vault operations the core asks for and reports their results back.
//
// A commit is exclusive. From its first operation to its last the vault takes writes from this
// commit only (`beginExclusiveImport`): edits are refused and sync is postponed until it ends.
public extension VaultController {
    /// Async commits hand the main actor back once per this many incoming items.
    private static var mergeYieldInterval: Int { 15 }
    /// The core sends no checkpoint while it attaches the passkeys it had set aside. That phase
    /// gives the main actor up after this many operations, so the lock button keeps answering.
    private static var mergeOperationsPerYield: Int { 64 }

    /// What this commit needs to remember between two operations of the core.
    private struct MergeAdapterState {
        /// The exclusive hold on the vault this commit runs under.
        let importID: UUID
        let lockedSession: UUID
        let profileID: UUID?
        let totalItems: Int
        let committedSourceFile: (url: URL, sha256: Data, identity: ExportFileIdentity)?
        /// `itemsStateGeneration` when the core last read the vault, moved forward over the
        /// rebuilds this commit caused itself.
        var knownGeneration: UInt64 = 0
        /// Order-independent digest of the active item revisions the core knows about.
        var knownItemsDigest: Int = 0
        var knownSetAsideRevisions: Set<Data> = []
        /// Cached set of conflicted item IDs refreshed on load/vault creation (`F1166`).
        var conflictedItemIDs: Set<UUID> = []
        var writtenCount = 0
        var checkpointsSeen = 0
        /// Operations performed since the main actor was last given up.
        var operationsSinceYield = 0
    }

    private enum MergeStart {
        case ready(RustMigrationCore.MergeSession, MergeOperation, MergeAdapterState)
        case refused(MigrationCommitReport)
    }

    /// The duplicate count of a stored preview, worked out on the preview as it was parsed.
    ///
    /// The copy a view holds has its passwords and fields blanked, and whether a login has a
    /// password is part of what makes two items the same. Counting on that copy would call a
    /// login with a password and a passkey a passkey-only one, and disagree with the commit.
    public func migrationDuplicateCount(
        forStoredPreview token: UUID,
        vaultMode: MigrationVaultMode = .preserveSourceVaults
    ) -> Int {
        guard let preview = storedMigrationPreview(token: token) else { return 0 }
        return migrationDuplicateCount(for: preview, vaultMode: vaultMode)
    }

    /// How many preview items the vault already holds, as the core's duplicate rule sees it:
    /// an identical item counts only in the vault the incoming one would land in under `vaultMode`.
    /// `preview` has to be the parsed one, not the copy redacted for a view.
    func migrationDuplicateCount(
        for preview: MigrationPreviewDTO,
        vaultMode: MigrationVaultMode = .preserveSourceVaults
    ) -> Int {
        let (mode, targetVaultID) = Self.mergeVaultMode(vaultMode)
        let request = MergeDuplicateRequest(
            state: mergeWireState(active: items.filter { !$0.isDeleted && !$0.isArchived },
                                  conflicted: Set(conflicts.map(\.id))),
            incoming: preview.items,
            vaultMode: mode,
            targetVaultId: targetVaultID
        )
        guard var requestJSON = try? JSONEncoder().encode(request) else { return 0 }
        defer { requestJSON.resetBytes(in: 0..<requestJSON.count) }
        let flags = (try? RustMigrationCore.mergeDuplicateFlags(requestJSON: requestJSON)) ?? []
        return flags.filter { $0 }.count
    }

    /// Commits a session-stored migration preview by opaque token so SwiftUI views never hold
    /// Passkey private keys, yielding periodically to keep the UI responsive on large imports.
    /// Never shreds the source file automatically; instead records the verified file URL and
    /// SHA-256 digest when file-backed so the user may explicitly confirm shredding afterwards.
    func commitStoredMigrationAsync(
        token: UUID,
        dedupPolicy: MigrationDedupPolicy = .skip,
        vaultMode: MigrationVaultMode = .preserveSourceVaults,
        expectedItemCount: Int? = nil
    ) async -> MigrationCommitReport {
        // Refused before the stored preview is taken: it can be committed once the running
        // import has ended, without choosing the file again.
        guard !isImportInProgress else {
            let count = storedMigrationPreview(token: token)?.items.count ?? expectedItemCount ?? 1
            return Self.mergeRefusal(totalItems: max(1, count), message: kfTr("migrate.busy"))
        }
        guard let stored = takeStoredMigrationPreview(token: token) else {
            // Another window may already have consumed the token. Only the count shown
            // at confirmation is needed here, never the redacted UI fields as content.
            return Self.mergeRefusal(totalItems: max(1, expectedItemCount ?? 1), message: Self.mergeSessionLostMessage)
        }
        let sourceFile: (url: URL, sha256: Data, identity: ExportFileIdentity)?
        if let url = stored.sourceURL, let sha = stored.sourceSHA256, let identity = stored.sourceIdentity {
            sourceFile = (url, sha, identity)
        } else {
            sourceFile = nil
        }
        return await commitMigrationAsyncInternal(
            preview: stored.preview,
            dedupPolicy: dedupPolicy,
            vaultMode: vaultMode,
            committedSourceFile: sourceFile
        )
    }

    /// Explicitly shreds the verified local source file from the specified commit report in the
    /// active unlocked session (synchronous variant for tests).
    func shredLastCommittedMigrationSourceFile(token: UUID) -> Bool {
        guard let src = takeCommittedMigrationSource(expectedToken: token) else { return false }
        return Self.verifiedShredSourceFile(
            at: src.url,
            expectedSHA256: src.sha256,
            expectedIdentity: src.identity
        )
    }

    /// Explicitly shreds the verified local source file off the main actor after user confirmation.
    func shredLastCommittedMigrationSourceFileAsync(token: UUID) async -> Bool {
        guard let src = takeCommittedMigrationSource(expectedToken: token) else { return false }
        return await Task.detached(priority: .userInitiated) {
            Self.verifiedShredSourceFile(
                at: src.url,
                expectedSHA256: src.sha256,
                expectedIdentity: src.identity
            )
        }.value
    }

    func commitMigration(
        preview: MigrationPreviewDTO,
        dedupPolicy: MigrationDedupPolicy = .skip,
        vaultMode: MigrationVaultMode = .preserveSourceVaults
    ) -> MigrationCommitReport {
        switch beginMerge(
            preview: preview,
            dedupPolicy: dedupPolicy,
            vaultMode: vaultMode,
            committedSourceFile: nil
        ) {
        case let .refused(report):
            return report
        case .ready(let session, var operation, var state):
            defer { session.close() }
            do {
                defer { endExclusiveImport(state.importID) }
                if isSyncing {
                    // This variant cannot wait for a sync that is already receiving, so it stops.
                    operation = Self.nextMergeOperation(
                        session,
                        reply: .failure(SyncEngineError.busy.localizedDescription, fatal: true)
                    )
                }
                while !operation.isTerminal {
                    let reply = performMergeOperation(operation, &state)
                    operation = Self.nextMergeOperation(session, reply: reply)
                }
            }
            return finishMerge(operation, state)
        }
    }

    /// Cooperative async migration commit that yields periodically on large imports and aborts
    /// cleanly if the vault locks or switches identity mid-batch.
    func commitMigrationAsync(
        preview: MigrationPreviewDTO,
        dedupPolicy: MigrationDedupPolicy = .skip,
        vaultMode: MigrationVaultMode = .preserveSourceVaults
    ) async -> MigrationCommitReport {
        await commitMigrationAsyncInternal(
            preview: preview,
            dedupPolicy: dedupPolicy,
            vaultMode: vaultMode,
            committedSourceFile: nil
        )
    }

    private func commitMigrationAsyncInternal(
        preview: MigrationPreviewDTO,
        dedupPolicy: MigrationDedupPolicy,
        vaultMode: MigrationVaultMode,
        committedSourceFile: (url: URL, sha256: Data, identity: ExportFileIdentity)?
    ) async -> MigrationCommitReport {
        switch beginMerge(
            preview: preview,
            dedupPolicy: dedupPolicy,
            vaultMode: vaultMode,
            committedSourceFile: committedSourceFile
        ) {
        case let .refused(report):
            return report
        case .ready(let session, var operation, var state):
            defer { session.close() }
            do {
                // Whatever ends the loop (done, failed, cancelled, locked), the vault is released.
                defer { endExclusiveImport(state.importID) }
                if let stopped = await mergeAwaitRunningSync(state) {
                    operation = Self.nextMergeOperation(session, reply: stopped)
                }
                // Check cancellation BEFORE the first vault mutation even for small (1..15 item)
                // batches (`F936`), and after every cooperative `Task.yield()` regardless of size.
                if !operation.isTerminal, Task.isCancelled {
                    operation = Self.nextMergeOperation(
                        session,
                        reply: .failure("Migration cancelled", fatal: true)
                    )
                }
                let chunked = state.totalItems > Self.mergeYieldInterval
                while !operation.isTerminal {
                    var interruption: MergeReply?
                    let isCheckpoint = operation.op == "checkpoint"
                    let overdue = state.operationsSinceYield >= Self.mergeOperationsPerYield
                    if isCheckpoint || overdue {
                        if overdue || state.checkpointsSeen % Self.mergeYieldInterval == 0 {
                            state.operationsSinceYield = 0
                            await Task.yield()
                            if Task.isCancelled {
                                interruption = .failure("Migration cancelled", fatal: true)
                            } else if !isUnlocked || unlockSessionID != state.lockedSession {
                                interruption = .failure(
                                    chunked ? Self.mergeSessionLostMessage : "Vault session changed",
                                    fatal: true
                                )
                            }
                        }
                        if isCheckpoint { state.checkpointsSeen += 1 }
                    }
                    state.operationsSinceYield += 1
                    let reply = interruption ?? performMergeOperation(operation, &state)
                    operation = Self.nextMergeOperation(session, reply: reply)
                }
            }
            return finishMerge(operation, state)
        }
    }

    /// A sync that was already running when the commit took the vault finishes first; no other
    /// can start any more. Answers with the failure for the core when the commit is cancelled or
    /// the session is lost while waiting.
    private func mergeAwaitRunningSync(_ state: MergeAdapterState) async -> MergeReply? {
        while isSyncing {
            try? await Task.sleep(for: .milliseconds(20))
            if Task.isCancelled {
                return .failure("Migration cancelled", fatal: true)
            }
            if !isUnlocked || unlockSessionID != state.lockedSession {
                return .failure(Self.mergeSessionLostMessage, fatal: true)
            }
        }
        return nil
    }

    // MARK: Driving the core

    private static var mergeSessionLostMessage: String { kfTr("migrate.errSessionClosed") }

    /// The user's vault choice in the core's terms.
    private static func mergeVaultMode(_ vaultMode: MigrationVaultMode) -> (mode: String, targetVaultID: String?) {
        switch vaultMode {
        case .preserveSourceVaults: return ("preserve", nil)
        case let .singleVault(id): return ("single", id.uuidString)
        }
    }

    private static func mergeRefusal(totalItems: Int, message: String) -> MigrationCommitReport {
        MigrationCommitReport(
            importedCount: 0, skippedCount: 0, failedCount: totalItems,
            createdVaultsCount: 0, canShredSourceFile: false, errors: [message]
        )
    }

    private func beginMerge(
        preview: MigrationPreviewDTO,
        dedupPolicy: MigrationDedupPolicy,
        vaultMode: MigrationVaultMode,
        committedSourceFile: (url: URL, sha256: Data, identity: ExportFileIdentity)?
    ) -> MergeStart {
        let totalItems = preview.items.count
        guard isUnlocked else {
            return .refused(Self.mergeRefusal(totalItems: totalItems, message: "Vault is locked"))
        }
        guard let importID = beginExclusiveImport() else {
            return .refused(Self.mergeRefusal(totalItems: totalItems, message: kfTr("migrate.busy")))
        }
        clearLastCommittedMigrationSource()
        let (mode, targetVaultID) = Self.mergeVaultMode(vaultMode)
        let summary = preview.summary
        let request = MergeCommitRequest(
            items: preview.items,
            dedupPolicy: dedupPolicy.rawValue,
            vaultMode: mode,
            targetVaultId: targetVaultID,
            vaultNotes: summary.vaultNotes,
            defaultVaultName: kfTr("vault.defaultName"),
            otpFieldLabel: kfTr("otp.labelDefault"),
            defaultItemTitle: kfTr("migrate.untitledItem")
        )
        do {
            var requestJSON = try JSONEncoder().encode(request)
            defer { requestJSON.resetBytes(in: 0..<requestJSON.count) }
            let begun = try RustMigrationCore.MergeSession.begin(requestJSON: requestJSON)
            let session = begun.session
            var firstJSON = begun.firstOperation
            defer { firstJSON.resetBytes(in: 0..<firstJSON.count) }
            let first = try JSONDecoder().decode(MergeOperation.self, from: firstJSON)
            let state = MergeAdapterState(
                importID: importID,
                lockedSession: unlockSessionID,
                profileID: activeProfile?.id,
                totalItems: totalItems,
                committedSourceFile: committedSourceFile
            )
            return .ready(session, first, state)
        } catch {
            endExclusiveImport(importID)
            return .refused(Self.mergeRefusal(totalItems: totalItems, message: error.localizedDescription))
        }
    }

    /// Hands the core the reply to its last operation and reads the next one.
    private static func nextMergeOperation(
        _ session: RustMigrationCore.MergeSession,
        reply: MergeReply
    ) -> MergeOperation {
        do {
            var replyJSON = try JSONEncoder().encode(reply)
            defer { replyJSON.resetBytes(in: 0..<replyJSON.count) }
            var operationJSON = try session.step(replyJSON: replyJSON)
            defer { operationJSON.resetBytes(in: 0..<operationJSON.count) }
            return try JSONDecoder().decode(MergeOperation.self, from: operationJSON)
        } catch {
            return .broken(error.localizedDescription)
        }
    }

    private func finishMerge(_ final: MergeOperation, _ state: MergeAdapterState) -> MigrationCommitReport {
        var refreshFailed = false
        do {
            try refreshAfterLocalWrites(
                writtenCount: state.writtenCount, profileID: state.profileID, sessionID: state.lockedSession
            )
        } catch {
            // The item writes have already succeeded. Report the refresh separately.
            refreshFailed = true
        }
        let report = final.report
        // The core's count already includes the items a stopped commit never reached. Without a
        // report the commit never started, so nothing was written and every item failed.
        let failedCount = report?.failedCount ?? state.totalItems
        var errors = (report?.errors ?? []).map(Self.localizedMergeMessage)
        if final.op != "done" {
            if errors.count < 10 {
                errors.append(Self.localizedMergeMessage(final.message ?? "merge.session_closed"))
            }
        }
        if refreshFailed {
            errors = [kfTr("migrate.errStoreUnreadable")] + errors.prefix(9)
        }
        var shredToken: UUID?
        if !refreshFailed, final.op == "done", let src = state.committedSourceFile {
            shredToken = recordCommittedMigrationSource(
                sessionID: state.lockedSession,
                url: src.url,
                sha256: src.sha256,
                identity: src.identity
            )
        }
        return MigrationCommitReport(
            importedCount: report?.importedCount ?? 0,
            skippedCount: report?.skippedCount ?? 0,
            failedCount: failedCount,
            createdVaultsCount: report?.createdVaultsCount ?? 0,
            canShredSourceFile: shredToken != nil,
            refreshFailed: refreshFailed,
            shredToken: shredToken,
            errors: errors
        )
    }

    /// The core reports its own refusals as stable codes; this is their wording on Apple.
    private static func localizedMergeMessage(_ message: String) -> String {
        guard message.contains("merge.") else { return message }
        return message
            .replacingOccurrences(of: "merge.target_changed", with: kfTr("migrate.errTargetChanged"))
            .replacingOccurrences(of: "merge.target_missing", with: kfTr("migrate.errTargetMissing"))
            .replacingOccurrences(of: "merge.passkey_conflict", with: kfTr("migrate.errPasskeyConflict"))
            .replacingOccurrences(of: "merge.store_unreadable", with: kfTr("migrate.errStoreUnreadable"))
            .replacingOccurrences(of: "merge.session_closed", with: kfTr("migrate.errSessionClosed"))
    }

    // MARK: Vault operations the core asks for

    /// Performs one operation as the commit that owns the vault: only here do its writes pass.
    private func performMergeOperation(_ operation: MergeOperation, _ state: inout MergeAdapterState) -> MergeReply {
        guard isUnlocked, unlockSessionID == state.lockedSession else {
            return .failure(Self.mergeSessionLostMessage, fatal: true)
        }
        return asExclusiveImport(state.importID) { runMergeOperation(operation, &state) }
            ?? .failure(Self.mergeSessionLostMessage, fatal: true)
    }

    private func runMergeOperation(_ operation: MergeOperation, _ state: inout MergeAdapterState) -> MergeReply {
        #if DEBUG
        mergeBeforeOperationHook?(operation.op)
        #endif
        // The AutoFill extension is another process and does not know about this import. What
        // it has written is read before anything is compared or stored, so a check of "is this
        // still the vault state the core decided on" sees foreign writes for BOTH creates and
        // updates (`F891`), not just existing-ID revision checks.
        var foreignWriteAbsorbed = false
        if ["checkpoint", "saveItem", "setFavorite"].contains(operation.op) {
            do {
                foreignWriteAbsorbed = try absorbForeignWritesDuringDeferredBatch()
            } catch {
                return mergeFailure(error.localizedDescription, state)
            }
        }
        switch operation.op {
        case "load":
            return mergeLoad(&state)
        case "checkpoint":
            return MergeReply(changed: itemsStateGeneration != state.knownGeneration)
        case "createVault":
            return mergeCreateVault(operation, &state)
        case "saveItem":
            return mergeSaveItem(operation, foreignWriteAbsorbed: foreignWriteAbsorbed, &state)
        case "setFavorite":
            return mergeSetFavorite(operation, &state)
        default:
            return .failure("Unsupported merge operation", fatal: true)
        }
    }

    private func mergeLoad(_ state: inout MergeAdapterState) -> MergeReply {
        // Require a complete, up-to-date vault snapshot BEFORE deciding duplicates or skips (`F380`).
        do {
            try syncFromSharedStorageIfChangedStrict()
        } catch {
            return .failure(error.localizedDescription, fatal: false)
        }
        let conflicted = Set(conflicts.map(\.id))
        let active = items.filter { !$0.isDeleted && !$0.isArchived }
        state.knownGeneration = itemsStateGeneration
        state.knownItemsDigest = Self.mergeItemsDigest(active)
        state.knownSetAsideRevisions = setAsideRevisionsForMerge
        state.conflictedItemIDs = conflicted
        return MergeReply(state: mergeWireState(active: active, conflicted: conflicted))
    }

    private func mergeWireState(active: [LoginItem], conflicted: Set<UUID>) -> MergeWireState {
        MergeWireState(
            vaults: vaults.map(Self.mergeWireVault),
            defaultVaultId: defaultVault?.id.uuidString,
            items: active.map { item in
                Self.mergeWireItem(
                    rehydratePasskeys(in: item),
                    inConflict: conflicted.contains(item.id)
                )
            },
            setAsidePasskeys: setAsidePasskeysForMerge()
        )
    }

    private func mergeCreateVault(_ operation: MergeOperation, _ state: inout MergeAdapterState) -> MergeReply {
        let markAsDefault = operation.markAsDefault ?? false
        let icon: VaultIcon
        switch operation.iconKey {
        case "work": icon = .work
        case "server": icon = .server
        case "house": icon = .house
        case "creditCard": icon = .creditCard
        case "user": icon = .user
        default: icon = .folder
        }
        let palette = VaultColor.allCases
        let color = markAsDefault ? VaultColor.indigo : palette[max(0, operation.paletteIndex ?? 0) % palette.count]
        do {
            let created = try createVault(
                name: operation.name ?? "",
                icon: icon,
                color: color,
                notes: operation.notes ?? "",
                markAsDefault: markAsDefault
            )
            // Creating a vault rebuilds the whole state. When the items are still exactly the
            // ones the core knows, that rebuild is this commit's own and not an outside change.
            if Self.mergeItemsDigest(items) == state.knownItemsDigest,
               setAsideRevisionsForMerge == state.knownSetAsideRevisions {
                state.knownGeneration = itemsStateGeneration
                state.conflictedItemIDs = Set(conflicts.map(\.id))
            }
            return MergeReply(vault: Self.mergeWireVault(created))
        } catch {
            return mergeFailure(markAsDefault ? "Failed to create default vault" : error.localizedDescription, state)
        }
    }

    private func mergeSaveItem(
        _ operation: MergeOperation,
        foreignWriteAbsorbed: Bool,
        _ state: inout MergeAdapterState
    ) -> MergeReply {
        guard let content = operation.item else {
            return .failure("merge.store_unreadable", fatal: true)
        }
        // If another process (such as the AutoFill extension) wrote to the shared store after the
        // core's last read, ANY save decision (including creating a new item, `F891`) was made on
        // a stale view; return `stale: true` so the core reloads before deciding further items.
        if foreignWriteAbsorbed || itemsStateGeneration != state.knownGeneration {
            return MergeReply(stale: true)
        }
        guard operation.purpose == "create", operation.existingId == nil, operation.expectedRevision == nil else {
            return .failure("merge.store_unreadable", fatal: true)
        }
        guard let vaultID = UUID(uuidString: content.vaultId) else {
            return .failure(VaultActionError.invalidTargetVault.localizedDescription, fatal: false)
        }
        let kind = VaultItemKind(rawValue: content.itemKind) ?? .login
        do {
            let saved = try saveLoginItem(
                existingID: nil,
                vaultID: vaultID,
                itemKind: kind,
                title: content.title,
                domains: content.domains,
                username: content.username,
                password: content.password,
                notes: content.notes,
                devMeta: content.devMeta,
                sections: content.sections.map(Self.fieldSection),
                passkeys: kind == .login ? content.passkeys : nil,
                deferRefresh: true,
                importedFavorite: content.isFavorite,
                allowDuplicateUsername: operation.allowDuplicateUsername ?? false
            )
            return mergeWritten(saved, replacing: nil, &state)
        } catch {
            return mergeFailure(error.localizedDescription, state)
        }
    }

    private func mergeSetFavorite(_ operation: MergeOperation, _ state: inout MergeAdapterState) -> MergeReply {
        guard let id = operation.itemId.flatMap(UUID.init(uuidString:)),
              let stored = items.first(where: { $0.id == id && !$0.isDeleted && !$0.isArchived }) else {
            return .failure("merge.target_missing", fatal: false)
        }
        do {
            let saved = try setItemFavorite(id, isFavorite: true, deferRefresh: true)
            guard saved.revisionID != stored.revisionID else {
                return MergeReply(item: mergeStoredItem(saved, state))
            }
            return mergeWritten(saved, replacing: stored, &state)
        } catch {
            return mergeFailure(error.localizedDescription, state)
        }
    }

    /// Records one deferred write of this commit and answers with the item as stored.
    private func mergeWritten(
        _ saved: LoginItem,
        replacing stored: LoginItem?,
        _ state: inout MergeAdapterState
    ) -> MergeReply {
        state.writtenCount += 1
        if let stored {
            state.knownItemsDigest &-= Self.mergeItemMark(stored)
        }
        state.knownItemsDigest &+= Self.mergeItemMark(saved)
        return MergeReply(item: mergeStoredItem(saved, state))
    }

    private func mergeStoredItem(_ saved: LoginItem, _ state: MergeAdapterState) -> MergeWireItem {
        Self.mergeWireItem(
            rehydratePasskeys(in: saved),
            inConflict: state.conflictedItemIDs.contains(saved.id)
        )
    }

    /// A failed vault write stops the whole commit only when the session is gone.
    private func mergeFailure(_ message: String, _ state: MergeAdapterState) -> MergeReply {
        .failure(message, fatal: !isUnlocked || unlockSessionID != state.lockedSession)
    }

    private nonisolated static func verifiedShredSourceFile(
        at url: URL,
        expectedSHA256: Data?,
        expectedIdentity: ExportFileIdentity?
    ) -> Bool {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        // Coordinate deletion with Finder / iCloud Drive / FileProvider sync presenters (`F1113`),
        // then verify OS file identity + SHA-256 and overwrite/unlink through ONE open Rust handle.
        var coordError: NSError?
        var shredded = false
        let coordinator = NSFileCoordinator(filePresenter: nil)
        coordinator.coordinate(writingItemAt: url, options: .forDeleting, error: &coordError) { coordinatedURL in
            guard coordinatedURL.standardizedFileURL == url.standardizedFileURL else {
                shredded = false
                return
            }
            shredded = (try? RustMigrationCore.shredVerifiedExportFile(
                at: url,
                expectedSHA256: expectedSHA256,
                expectedIdentity: expectedIdentity,
                maxBytes: RustMigrationCore.maxMigrationFileBytes
            )) != nil
        }
        return coordError == nil && shredded
    }

    // MARK: Vault records in the core's shape

    private static func mergeItemMark(_ item: LoginItem) -> Int {
        var hasher = Hasher()
        hasher.combine(item.id)
        hasher.combine(item.revisionID)
        return hasher.finalize()
    }

    private static func mergeItemsDigest(_ items: [LoginItem]) -> Int {
        items.reduce(0) { digest, item in
            item.isDeleted || item.isArchived ? digest : digest &+ mergeItemMark(item)
        }
    }

    private static func mergeWireVault(_ vault: VaultRecord) -> MergeWireVault {
        MergeWireVault(
            id: vault.id.uuidString,
            name: vault.name,
            notes: vault.notes,
            isDeleted: vault.isDeleted,
            isDefault: vault.isDefault,
            inConflict: vault.headRevisionIDs.count > 1
        )
    }

    private static func mergeWireItem(_ item: LoginItem, inConflict: Bool) -> MergeWireItem {
        MergeWireItem(
            id: item.id.uuidString,
            vaultId: item.vaultID.uuidString,
            itemKind: item.itemKind.rawValue,
            title: item.title,
            domains: item.domains,
            username: item.username,
            password: item.password,
            notes: item.notes,
            devMeta: item.devMeta,
            isFavorite: item.isFavorite,
            sections: item.sections.map { section in
                MergeWireSection(
                    id: section.id.uuidString,
                    name: section.name,
                    fields: section.fields.map { field in
                        MergeWireField(
                            id: field.id.uuidString,
                            type: field.type.rawValue,
                            label: field.label,
                            value: field.value,
                            region: field.region,
                            postal: field.postal
                        )
                    }
                )
            },
            passkeys: item.passkeys,
            revision: item.revisionID.base64EncodedString(),
            inConflict: inConflict
        )
    }

    private static func fieldSection(_ section: MergeWireSection) -> FieldSection {
        FieldSection(
            id: UUID(uuidString: section.id) ?? UUID(),
            name: section.name,
            fields: section.fields.map { field in
                ExtraField(
                    id: UUID(uuidString: field.id) ?? UUID(),
                    type: ExtraFieldType(rawValue: field.type) ?? .text,
                    label: field.label,
                    value: field.value,
                    region: field.region,
                    postal: field.postal
                )
            }
        )
    }
}
