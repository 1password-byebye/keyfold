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
}

public struct MigratedFieldSectionDTO: Codable, Sendable, Equatable {
    public let name: String
    public let fields: [MigratedExtraFieldDTO]
}

public struct MigratedVaultItemDTO: Identifiable, Codable, Sendable, Equatable {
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
}

public struct MigrationSummaryDTO: Codable, Sendable, Equatable {
    public let totalItems: Int
    public let loginCount: Int
    public let apiCredentialCount: Int
    public let serverCount: Int
    public let databaseCount: Int
    public let secureNoteCount: Int
    public let totpCount: Int
    public let skippedCount: Int
    public let vaultNames: [String]
    public let warnings: [String]
}

public struct MigrationPreviewDTO: Codable, Sendable, Equatable {
    public let providerId: String
    public let detectedFormat: String
    public let summary: MigrationSummaryDTO
    public let items: [MigratedVaultItemDTO]
}

public enum MigrationDedupPolicy: String, CaseIterable, Identifiable, Sendable {
    case skip
    case overwrite
    case keepBoth = "keep_both"

    public var id: String { rawValue }
}

public enum MigrationVaultMode: Equatable, Sendable {
    case preserveSourceVaults
    case singleVault(UUID)
}

public struct MigrationCommitReport: Sendable, Equatable {
    public let importedCount: Int
    public let updatedCount: Int
    public let skippedCount: Int
    public let failedCount: Int
    public let createdVaultsCount: Int
    public let shreddedSourceFile: Bool
    public let errors: [String]
}

public enum MigrationBridgeError: Error, LocalizedError, Sendable {
    case ffiError(Int32)
    case decodingFailed(String)
    case cliNotInstalled
    case cliExecutionFailed(String)

    public var errorDescription: String? {
        switch self {
        case let .ffiError(code):
            return "Rust migration parser error (\(code))"
        case let .decodingFailed(msg):
            return msg
        case .cliNotInstalled:
            return kfTr("migrate.cliNotFound")
        case let .cliExecutionFailed(msg):
            return msg
        }
    }
}

/// Narrow Swift bridge to the shared Rust `keyfold-migration` C FFI (`KeyfoldCoreFFI`).
public enum RustMigrationCore {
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
        let pBytes = Array(providerId.utf8)
        let fBytes = Array(filename.utf8)
        let dBytes = Array(data)
        var outBuf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)

        let rc: Int32 = pBytes.withUnsafeBufferPointer { pPtr in
            fBytes.withUnsafeBufferPointer { fPtr in
                dBytes.withUnsafeBufferPointer { dPtr in
                    keyfold_migration_parse(
                        pPtr.baseAddress,
                        pPtr.count,
                        fPtr.baseAddress,
                        fPtr.count,
                        dPtr.baseAddress,
                        dPtr.count,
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

    /// Securely zero-overwrites and deletes a temporary plaintext `.1pux` / `.csv` export file.
    public static func shredExportFile(at url: URL) throws {
        let pathBytes = Array(url.path.utf8)
        let rc: Int32 = pathBytes.withUnsafeBufferPointer { ptr in
            keyfold_migration_shred_file(ptr.baseAddress, ptr.count)
        }
        guard rc == KF_OK else { throw MigrationBridgeError.ffiError(rc) }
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

            var detailed: [Any] = []
            detailed.reserveCapacity(listArr.count)
            for entry in listArr.prefix(2000) {
                guard let id = entry["id"] as? String, !id.isEmpty else { continue }
                if let itemData = try? runCommandRaw(
                    executable: bin,
                    arguments: ["item", "get", id, "--format=json", "--reveal"]
                ),
                   let obj = try? JSONSerialization.jsonObject(with: itemData) {
                    detailed.append(obj)
                }
            }

            let combinedData = try JSONSerialization.data(withJSONObject: detailed)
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

// MARK: - VaultController Migration Commit Extension

public extension VaultController {
    func migrationDuplicateCount(
        for preview: MigrationPreviewDTO,
        vaultMode: MigrationVaultMode = .preserveSourceVaults
    ) -> Int {
        let vaultNameByID = Dictionary(uniqueKeysWithValues: vaults.map { ($0.id, $0.name.lowercased()) })
        let defaultName = defaultVault?.name.lowercased() ?? ""
        let keys = Set(items.map { item in
            let vName = vaultNameByID[item.vaultID] ?? defaultName
            return Self.migrationDedupKey(item: item, vaultScope: vName)
        })
        return preview.items.filter { dto in
            let vScope: String
            switch vaultMode {
            case .preserveSourceVaults:
                let raw = dto.sourceVault.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                vScope = raw.isEmpty ? defaultName : raw
            case .singleVault(let id):
                vScope = vaultNameByID[id] ?? defaultName
            }
            return keys.contains(Self.migrationDedupKey(dto: dto, vaultScope: vScope))
        }.count
    }

    func commitMigration(
        preview: MigrationPreviewDTO,
        dedupPolicy: MigrationDedupPolicy = .skip,
        vaultMode: MigrationVaultMode = .preserveSourceVaults,
        shredSourceURL: URL? = nil
    ) -> MigrationCommitReport {
        guard isUnlocked else {
            return MigrationCommitReport(
                importedCount: 0,
                updatedCount: 0,
                skippedCount: 0,
                failedCount: preview.items.count,
                createdVaultsCount: 0,
                shreddedSourceFile: false,
                errors: ["Vault is locked"]
            )
        }

        var createdVaults = 0
        var vaultIDByLowerName: [String: UUID] = [:]
        for v in vaults {
            vaultIDByLowerName[v.name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()] = v.id
        }

        let fallbackVaultID: UUID
        if let def = defaultVault {
            fallbackVaultID = def.id
        } else if let created = try? createVault(name: kfTr("vault.defaultName"), icon: .user, color: .indigo, markAsDefault: true) {
            createdVaults += 1
            vaultIDByLowerName[created.name.lowercased()] = created.id
            fallbackVaultID = created.id
        } else {
            return MigrationCommitReport(
                importedCount: 0,
                updatedCount: 0,
                skippedCount: 0,
                failedCount: preview.items.count,
                createdVaultsCount: 0,
                shreddedSourceFile: false,
                errors: ["Failed to create default vault"]
            )
        }

        func resolveTargetVaultID(for dto: MigratedVaultItemDTO) -> UUID {
            switch vaultMode {
            case .singleVault(let targetID):
                return vaults.contains(where: { $0.id == targetID }) ? targetID : fallbackVaultID
            case .preserveSourceVaults:
                let raw = dto.sourceVault.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !raw.isEmpty else { return fallbackVaultID }
                let lower = raw.lowercased()
                if let existing = vaultIDByLowerName[lower] {
                    return existing
                }
                let palette = VaultColor.allCases
                let color = palette[vaults.count % palette.count]
                let icon = Self.inferredVaultIcon(for: raw)
                if let created = try? createVault(name: raw, icon: icon, color: color) {
                    createdVaults += 1
                    vaultIDByLowerName[lower] = created.id
                    return created.id
                }
                return fallbackVaultID
            }
        }

        var existingMap: [String: UUID] = [:]
        for ex in items {
            existingMap[Self.migrationDedupKey(item: ex, vaultScope: ex.vaultID.uuidString.lowercased())] = ex.id
        }

        var imported = 0
        var updated = 0
        var skipped = 0
        var failed = 0
        var errors: [String] = []

        for dto in preview.items {
            let targetVaultID = resolveTargetVaultID(for: dto)
            let key = Self.migrationDedupKey(dto: dto, vaultScope: targetVaultID.uuidString.lowercased())
            let matchedID = existingMap[key]

            let targetExistingID: UUID?
            switch dedupPolicy {
            case .skip:
                if matchedID != nil {
                    skipped += 1
                    continue
                }
                targetExistingID = nil
            case .overwrite:
                targetExistingID = matchedID
            case .keepBoth:
                targetExistingID = nil
            }

            var kind = VaultItemKind(rawValue: dto.itemKind) ?? .login
            var domains = DomainDirectory.normalizeDomainsLossy(dto.domains)
            var username = dto.username.trimmingCharacters(in: .whitespacesAndNewlines)
            let password = dto.password
            var notes = dto.notes
            var meta = dto.devMeta
            var sections = Self.convertMigratedSections(dto.sections)

            // Ensure real-world 1Password items with missing optional fields never drop silently
            if kind == .login {
                if password.isEmpty || username.isEmpty {
                    kind = .secureNote
                    var lines: [String] = []
                    if !domains.isEmpty { lines.append("Domains: \(domains.joined(separator: ", "))") }
                    if !username.isEmpty { lines.append("Username: \(username)") }
                    if !password.isEmpty { lines.append("Password: \(password)") }
                    if !notes.isEmpty { lines.append(notes) }
                    notes = lines.isEmpty ? dto.title : lines.joined(separator: "\n")
                    domains = []
                } else if targetExistingID == nil && dedupPolicy == .keepBoth,
                          let primary = domains.first,
                          accounts(forGroupKey: DomainDirectory.registrableDomain(for: primary), vaultID: targetVaultID)
                              .contains(where: { $0.username == username }) {
                    username = "\(username) (1P)"
                }
            } else if kind == .apiCredential && password.isEmpty {
                kind = .secureNote
                notes = notes.isEmpty ? (username.isEmpty ? dto.title : "AK: \(username)") : notes
            } else if kind == .server {
                if meta.host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    meta.host = "ssh-key"
                }
                if password.isEmpty && meta.sshPrivateKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    kind = .secureNote
                    notes = notes.isEmpty ? dto.title : notes
                }
            } else if kind == .database {
                if meta.host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    meta.host = "db-host"
                }
                if password.isEmpty {
                    kind = .secureNote
                    notes = notes.isEmpty ? dto.title : notes
                }
            } else if kind == .secureNote && notes.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                let firstFieldSummary = sections
                    .flatMap(\.fields)
                    .map { "\($0.label): \($0.value)" }
                    .joined(separator: "\n")
                notes = firstFieldSummary.isEmpty ? dto.title : firstFieldSummary
            }

            if !dto.totpSecret.isEmpty,
               !sections.flatMap(\.fields).contains(where: { $0.type == .otp && !$0.value.isEmpty }) {
                if sections.isEmpty {
                    sections = [FieldSection(name: "", fields: [])]
                }
                sections[0].fields.insert(
                    ExtraField(type: .otp, label: kfTr("otp.labelDefault"), value: dto.totpSecret),
                    at: 0
                )
            }

            do {
                let saved = try saveLoginItem(
                    existingID: targetExistingID,
                    vaultID: targetVaultID,
                    itemKind: kind,
                    title: dto.title.isEmpty ? "1Password Item" : dto.title,
                    domains: domains,
                    username: username,
                    password: password,
                    notes: notes,
                    devMeta: meta,
                    sections: sections
                )
                if targetExistingID != nil {
                    updated += 1
                } else {
                    imported += 1
                    existingMap[key] = saved.id
                }
                if dto.isFavorite && !saved.isFavorite {
                    try? togglePlatformFavorite(domain: saved.groupKey, vaultID: targetVaultID)
                }
            } catch {
                failed += 1
                if errors.count < 10 {
                    errors.append("\(dto.title): \(error.localizedDescription)")
                }
            }
        }

        var shredded = false
        if let url = shredSourceURL, failed == 0 {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            if (try? RustMigrationCore.shredExportFile(at: url)) != nil {
                shredded = true
            }
        }

        return MigrationCommitReport(
            importedCount: imported,
            updatedCount: updated,
            skippedCount: skipped,
            failedCount: failed,
            createdVaultsCount: createdVaults,
            shreddedSourceFile: shredded,
            errors: errors
        )
    }

    private static func inferredVaultIcon(for name: String) -> VaultIcon {
        let low = name.lowercased()
        if low.contains("work") || low.contains("工作") || low.contains("company") || low.contains("公司") || low.contains("office") {
            return .work
        }
        if low.contains("dev") || low.contains("ops") || low.contains("server") || low.contains("prod") || low.contains("运维") || low.contains("开发") {
            return .server
        }
        if low.contains("family") || low.contains("home") || low.contains("家庭") {
            return .house
        }
        if low.contains("bank") || low.contains("finance") || low.contains("card") || low.contains("金融") || low.contains("财务") {
            return .creditCard
        }
        if low.contains("personal") || low.contains("private") || low.contains("个人") || low.contains("私人") {
            return .user
        }
        return .folder
    }

    private static func convertMigratedSections(_ dtos: [MigratedFieldSectionDTO]) -> [FieldSection] {
        guard !dtos.isEmpty else { return [FieldSection(name: "", fields: [])] }
        return dtos.map { sec in
            FieldSection(
                name: sec.name,
                fields: sec.fields.map { f in
                    ExtraField(
                        type: ExtraFieldType(rawValue: f.type) ?? .text,
                        label: f.label,
                        value: f.value,
                        region: f.region,
                        postal: f.postal
                    )
                }
            )
        }
    }

    private static func migrationDedupKey(item: LoginItem, vaultScope: String) -> String {
        migrationDedupKeyParts(
            vaultScope: vaultScope,
            kind: item.itemKind.rawValue,
            domain: item.domain,
            host: item.devMeta.host,
            username: item.username,
            title: item.title
        )
    }

    private static func migrationDedupKey(dto: MigratedVaultItemDTO, vaultScope: String) -> String {
        migrationDedupKeyParts(
            vaultScope: vaultScope,
            kind: dto.itemKind,
            domain: dto.domain,
            host: dto.devMeta.host,
            username: dto.username,
            title: dto.title
        )
    }

    private static func migrationDedupKeyParts(
        vaultScope: String,
        kind: String,
        domain: String,
        host: String,
        username: String,
        title: String
    ) -> String {
        let scope: String
        if kind == "login" {
            scope = domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        } else if kind == "server" || kind == "database" {
            scope = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        } else {
            scope = title.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        }
        return "\(vaultScope)|\(kind)|\(scope)|\(username.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())|\(title.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())"
    }
}
