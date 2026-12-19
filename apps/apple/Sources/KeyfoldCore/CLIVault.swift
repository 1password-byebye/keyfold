#if os(macOS)
import Foundation

public enum CLIErrorCode: String, Sendable {
    case cliDisabled = "cli_disabled"
    case vaultLocked = "vault_locked"
    case approvalDenied = "approval_denied"
    case approvalTimeout = "approval_timeout"
    case approvalCooldown = "approval_cooldown"
    case approvalBusy = "approval_busy"
    case scopeDenied = "scope_denied"
    case sessionInvalid = "session_invalid"
    case vaultNotFound = "vault_not_found"
    case itemNotFound = "item_not_found"
    case fieldNotFound = "field_not_found"
    case ambiguousReference = "ambiguous_reference"
    case invalidReference = "invalid_reference"
    case invalidRequest = "invalid_request"
    case rateLimited = "rate_limited"
    case identityMismatch = "identity_mismatch"
    case saveFailed = "save_failed"
    case unknownOp = "unknown_op"
}

public struct CLIErrorCandidate: Sendable, Equatable {
    public let id: String
    public let title: String
    public let vaultName: String

    func toJSON() -> BrowserJSON {
        ["id": id, "title": title, "vaultName": vaultName]
    }
}

public struct CLIError: Error, Sendable {
    public let code: CLIErrorCode
    public let detail: String?
    public let candidates: [CLIErrorCandidate]

    public static func simple(_ code: CLIErrorCode, _ detail: String? = nil) -> CLIError {
        CLIError(code: code, detail: detail, candidates: [])
    }

    public static func ambiguous(_ detail: String, candidates: [CLIErrorCandidate]) -> CLIError {
        CLIError(code: .ambiguousReference, detail: detail, candidates: candidates)
    }
}

/// Parsed `kf://<vault>/<item>/[<section>/]<field>` secret reference.
struct CLISecretRef: Sendable, Equatable {
    let raw: String
    let vault: String
    let item: String
    let section: String?
    let field: String

    static func parse(_ input: String) throws -> CLISecretRef {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix("kf://") else {
            throw CLIError.simple(.invalidReference, "Reference must start with kf://")
        }
        let rest = String(trimmed.dropFirst(5))
        guard !rest.isEmpty, !rest.utf8.contains(where: { $0 < 0x20 || $0 == 0x7f }) else {
            throw CLIError.simple(.invalidReference, "Reference contains invalid control characters")
        }
        let parts = rest.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3 || parts.count == 4 else {
            throw CLIError.simple(.invalidReference, "Expected kf://<vault>/<item>/[section/]<field>")
        }
        func decode(_ seg: String) throws -> String {
            guard let decoded = seg.removingPercentEncoding else {
                throw CLIError.simple(.invalidReference, "Invalid percent-encoding in reference")
            }
            let cleaned = decoded.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !cleaned.isEmpty, !cleaned.utf8.contains(where: { $0 < 0x20 || $0 == 0x7f }) else {
                throw CLIError.simple(.invalidReference, "Empty or invalid segment in reference")
            }
            return cleaned
        }
        let vault = try decode(parts[0])
        let item = try decode(parts[1])
        if parts.count == 3 {
            return CLISecretRef(raw: trimmed, vault: vault, item: item, section: nil, field: try decode(parts[2]))
        } else {
            return CLISecretRef(raw: trimmed, vault: vault, item: item, section: try decode(parts[2]), field: try decode(parts[3]))
        }
    }
}

struct CLIVaultScope: Sendable {
    /// `nil` means all vaults in active identity are accessible.
    let allowedVaultIDs: Set<UUID>?
    /// `nil` means all items inside allowed vaults are accessible.
    let allowedItemIDs: Set<UUID>?

    func allows(vaultID: UUID) -> Bool {
        allowedVaultIDs?.contains(vaultID) ?? true
    }

    func allows(item: LoginItem) -> Bool {
        guard allows(vaultID: item.vaultID) else { return false }
        return allowedItemIDs?.contains(item.id) ?? true
    }
}

extension VaultController {
    func cliVisibleVaults(scope: CLIVaultScope) -> [VaultRecord] {
        vaults.filter { scope.allows(vaultID: $0.id) }
    }

    func cliVisibleItems(scope: CLIVaultScope) -> [LoginItem] {
        items.filter { scope.allows(item: $0) }
    }

    func cliResolveVault(identifier: String, scope: CLIVaultScope) throws -> VaultRecord {
        let needle = identifier.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !needle.isEmpty else { throw CLIError.simple(.vaultNotFound, "Empty vault identifier") }
        let visible = cliVisibleVaults(scope: scope)
        if let uuid = UUID(uuidString: needle) {
            if let exact = visible.first(where: { $0.id == uuid }) {
                return exact
            }
            if vaults.contains(where: { $0.id == uuid }) {
                throw CLIError.simple(.scopeDenied, "Vault is outside allowed CLI scope")
            }
            throw CLIError.simple(.vaultNotFound, "Vault '\(needle)' not found")
        }
        let matches = visible.filter { $0.name.caseInsensitiveCompare(needle) == .orderedSame }
        if matches.count == 1, let only = matches.first {
            return only
        }
        if matches.count > 1 {
            throw CLIError.ambiguous(
                "Multiple vaults match '\(needle)'",
                candidates: matches.map { CLIErrorCandidate(id: $0.id.uuidString, title: $0.name, vaultName: $0.name) }
            )
        }
        if vaults.contains(where: { $0.name.caseInsensitiveCompare(needle) == .orderedSame }) {
            throw CLIError.simple(.scopeDenied, "Vault '\(needle)' is outside allowed CLI scope")
        }
        throw CLIError.simple(.vaultNotFound, "Vault '\(needle)' not found")
    }

    func cliResolveItem(identifier: String, vaultIdentifier: String?, scope: CLIVaultScope) throws -> LoginItem {
        let needle = identifier.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !needle.isEmpty else { throw CLIError.simple(.itemNotFound, "Empty item identifier") }

        let targetVault: VaultRecord? = try vaultIdentifier.flatMap {
            let trimmed = $0.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? nil : try cliResolveVault(identifier: trimmed, scope: scope)
        }

        let visible = cliVisibleItems(scope: scope).filter { item in
            targetVault == nil || item.vaultID == targetVault?.id
        }

        if let uuid = UUID(uuidString: needle) {
            if let exact = visible.first(where: { $0.id == uuid }) {
                return exact
            }
            if items.contains(where: { $0.id == uuid }) {
                throw CLIError.simple(.scopeDenied, "Item is outside allowed CLI scope")
            }
            throw CLIError.simple(.itemNotFound, "Item '\(needle)' not found")
        }

        let matches = visible.filter { $0.title.caseInsensitiveCompare(needle) == .orderedSame }
        if matches.count == 1, let only = matches.first {
            return only
        }
        if matches.count > 1 {
            throw CLIError.ambiguous(
                "Multiple items match '\(needle)'; pass --vault or use item UUID",
                candidates: matches.map {
                    CLIErrorCandidate(
                        id: $0.id.uuidString,
                        title: $0.title,
                        vaultName: vault(for: $0.vaultID)?.name ?? ""
                    )
                }
            )
        }
        if items.contains(where: { $0.title.caseInsensitiveCompare(needle) == .orderedSame }) {
            throw CLIError.simple(.scopeDenied, "Item '\(needle)' is outside allowed CLI scope")
        }
        throw CLIError.simple(.itemNotFound, "Item '\(needle)' not found")
    }

    func cliResolveFieldValue(ref: CLISecretRef, item: LoginItem) throws -> String {
        if let sectionName = ref.section {
            let matchingFields = item.sections
                .filter { $0.name.caseInsensitiveCompare(sectionName) == .orderedSame }
                .flatMap(\.fields)
                .filter { $0.label.caseInsensitiveCompare(ref.field) == .orderedSame }
            if matchingFields.count > 1 {
                throw CLIError.ambiguous("Multiple fields match '\(sectionName)/\(ref.field)'", candidates: [])
            }
            if let found = matchingFields.first {
                return try cliFormatExtraFieldValue(found)
            }
            throw CLIError.simple(.fieldNotFound, "Field '\(sectionName)/\(ref.field)' not found on '\(item.title)'")
        }

        let lower = ref.field.lowercased()
        switch lower {
        case "username", "access_key", "access_key_id", "user":
            return item.username
        case "password", "secret_key", "secret_access_key", "api_key", "token", "secret":
            return item.password
        case "domain":
            return item.domain
        case "domains":
            return item.domains.joined(separator: ",")
        case "notes", "note":
            return item.notes
        case "totp", "otp":
            return try cliComputeLiveTotp(for: item).digits
        case "provider":
            return item.devMeta.provider
        case "endpoint", "region":
            return item.devMeta.endpoint
        case "env_prefix", "envprefix":
            return item.devMeta.envPrefix
        case "expires_at", "expiresat":
            return item.devMeta.expiresAt
        case "scope":
            return item.devMeta.scope
        case "host", "hostname":
            return item.devMeta.host.isEmpty ? item.domain : item.devMeta.host
        case "port":
            return item.devMeta.port
        case "ssh_private_key", "sshprivatekey", "private_key":
            return item.devMeta.sshPrivateKey
        case "ssh_public_key", "sshpublickey", "public_key":
            return item.devMeta.sshPublicKey
        case "jump_host", "jumphost":
            return item.devMeta.jumpHost
        case "engine", "db_engine", "dbengine":
            return item.devMeta.dbEngine
        case "database", "database_name", "databasename":
            return item.devMeta.databaseName
        case "ssl_mode", "sslmode":
            return item.devMeta.sslMode
        case "dsn", "connection_string":
            return try cliBuildDatabaseDSN(item: item)
        default:
            let customMatches = item.sections
                .flatMap(\.fields)
                .filter { $0.label.caseInsensitiveCompare(ref.field) == .orderedSame }
            if customMatches.count == 1, let only = customMatches.first {
                return try cliFormatExtraFieldValue(only)
            }
            if customMatches.count > 1 {
                throw CLIError.ambiguous("Multiple custom fields match '\(ref.field)'; specify section", candidates: [])
            }
            throw CLIError.simple(.fieldNotFound, "Field '\(ref.field)' not found on '\(item.title)'")
        }
    }

    private func cliFormatExtraFieldValue(_ field: ExtraField) throws -> String {
        if field.type == .otp {
            let rawOtp = field.value.trimmingCharacters(in: .whitespacesAndNewlines)
            if let code = try? RustCryptoCore.computeTotp(base32Secret: rawOtp) {
                return code.digits
            }
            guard let config = OTPAuthParser.parse(rawOtp) else {
                throw CLIError.simple(.fieldNotFound, "Invalid OTP configuration on field '\(field.label)'")
            }
            let code = try RustCryptoCore.computeTotp(
                base32Secret: config.secret,
                period: config.period,
                useSha256: config.useSha256
            )
            return code.digits
        }
        if field.type == .address {
            return [field.region, field.value, field.postal]
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
                .joined(separator: " ")
        }
        return field.value
    }

    func cliComputeLiveTotp(for item: LoginItem) throws -> (digits: String, remainingSeconds: UInt64) {
        guard let field = item.primaryOTPField else {
            throw CLIError.simple(.fieldNotFound, "Item '\(item.title)' has no TOTP configured")
        }
        let rawOtp = field.value.trimmingCharacters(in: .whitespacesAndNewlines)
        if let code = try? RustCryptoCore.computeTotp(base32Secret: rawOtp) {
            return (code.digits, UInt64(code.remainingSeconds))
        }
        guard let config = OTPAuthParser.parse(rawOtp) else {
            throw CLIError.simple(.fieldNotFound, "Item '\(item.title)' has no TOTP configured")
        }
        let code = try RustCryptoCore.computeTotp(
            base32Secret: config.secret,
            period: config.period,
            useSha256: config.useSha256
        )
        return (code.digits, UInt64(code.remainingSeconds))
    }

    func cliBuildDatabaseDSN(item: LoginItem) throws -> String {
        guard !item.devMeta.host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw CLIError.simple(.fieldNotFound, "Database item '\(item.title)' has no host configured")
        }
        let ep = item.resolvedDevEndpoint
        let host = ep.uriHost
        guard !host.isEmpty else {
            throw CLIError.simple(.fieldNotFound, "Database item '\(item.title)' has no host configured")
        }
        let eng = ep.dbEngine.lowercased()
        let port = ep.port
        let db = ep.databaseName
        let encUser = item.username.addingPercentEncoding(withAllowedCharacters: .urlUserAllowed) ?? item.username
        let encPass = item.password.addingPercentEncoding(withAllowedCharacters: .urlPasswordAllowed) ?? item.password

        if eng.contains("redis") {
            let p = port.isEmpty ? "6379" : port
            let auth = item.password.isEmpty ? "" : ":\(encPass)@"
            return "redis://\(auth)\(host):\(p)/\(db.isEmpty ? "0" : db)"
        } else if eng.contains("mongo") {
            let p = port.isEmpty ? "27017" : port
            return "mongodb://\(encUser):\(encPass)@\(host):\(p)/\(db)"
        } else if eng.contains("mysql") || eng.contains("maria") {
            let p = port.isEmpty ? "3306" : port
            return "mysql://\(encUser):\(encPass)@\(host):\(p)/\(db)"
        } else {
            let p = port.isEmpty ? "5432" : port
            let ssl = item.devMeta.sslMode.isEmpty ? "" : "?sslmode=\(item.devMeta.sslMode)"
            return "postgresql://\(encUser):\(encPass)@\(host):\(p)/\(db)\(ssl)"
        }
    }

    func cliBuildItemEnvMap(item: LoginItem) -> [String: String] {
        var env: [String: String] = [:]
        switch item.itemKind {
        case .apiCredential:
            let rawPrefix = item.devMeta.envPrefix.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            let cleanPrefix = String(rawPrefix.map { ($0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_")) ? $0 : "_" })
            let p = cleanPrefix.isEmpty ? "API" : cleanPrefix
            if !item.username.isEmpty {
                env["\(p)_ACCESS_KEY_ID"] = item.username
                if !item.password.isEmpty { env["\(p)_SECRET_ACCESS_KEY"] = item.password }
            } else if !item.password.isEmpty {
                env["\(p)_API_KEY"] = item.password
            }
            if !item.devMeta.endpoint.isEmpty {
                env["\(p)_ENDPOINT"] = item.devMeta.endpoint
            }
        case .database:
            if let dsn = try? cliBuildDatabaseDSN(item: item) {
                env["DATABASE_URL"] = dsn
            }
            let ep = item.resolvedDevEndpoint
            if !ep.host.isEmpty { env["DB_HOST"] = ep.host }
            let effectivePort = ep.port.isEmpty ? ep.defaultDbPort : ep.port
            if !effectivePort.isEmpty { env["DB_PORT"] = effectivePort }
            if !ep.databaseName.isEmpty { env["DB_NAME"] = ep.databaseName }
            if !item.username.isEmpty { env["DB_USER"] = item.username }
            if !item.password.isEmpty { env["DB_PASSWORD"] = item.password }
        case .server:
            let rawHost = item.devMeta.host.isEmpty ? item.domain : item.devMeta.host
            let ep = RustMigrationCore.resolveDevEndpoint(host: rawHost, port: item.devMeta.port, jumpHost: item.devMeta.jumpHost)
            if !ep.host.isEmpty { env["SSH_HOST"] = ep.host }
            if !ep.port.isEmpty { env["SSH_PORT"] = ep.port }
            if !item.username.isEmpty { env["SSH_USER"] = item.username }
            if !item.password.isEmpty { env["SSH_PASSWORD"] = item.password }
            if !item.devMeta.sshPrivateKey.isEmpty { env["SSH_PRIVATE_KEY"] = item.devMeta.sshPrivateKey }
        case .login:
            if !item.username.isEmpty { env["KEYFOLD_USERNAME"] = item.username }
            if !item.password.isEmpty { env["KEYFOLD_PASSWORD"] = item.password }
        case .secureNote:
            if !item.notes.isEmpty { env["KEYFOLD_NOTE"] = item.notes }
        }
        return env
    }

    func cliItemSummaryJSON(_ item: LoginItem) -> BrowserJSON {
        let v = vault(for: item.vaultID)
        return [
            "id": item.id.uuidString,
            "vaultId": item.vaultID.uuidString,
            "vaultName": v?.name ?? "",
            "itemKind": item.itemKind.rawValue,
            "title": item.title,
            "domain": item.domain,
            "domains": item.domains,
            "username": item.username,
            "subtitle": item.subtitleText,
            "hasTotp": item.primaryOTPField != nil,
            "updatedAtMs": Int64(item.updatedAt.timeIntervalSince1970 * 1000),
        ]
    }

    func cliItemDetailJSON(_ item: LoginItem, reveal: Bool) -> BrowserJSON {
        let v = vault(for: item.vaultID)
        let vaultSeg = (v?.name ?? item.vaultID.uuidString)
            .addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? item.vaultID.uuidString
        let itemSeg = item.title
            .addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? item.id.uuidString

        func makeRef(_ field: String, section: String? = nil) -> BrowserJSON {
            let fSeg = field.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? field
            let uri: String
            if let section, !section.isEmpty {
                let sSeg = section.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? section
                uri = "kf://\(vaultSeg)/\(itemSeg)/\(sSeg)/\(fSeg)"
            } else {
                uri = "kf://\(vaultSeg)/\(itemSeg)/\(fSeg)"
            }
            return ["field": field, "uri": uri]
        }

        var refs: [BrowserJSON] = []
        if !item.username.isEmpty {
            refs.append(makeRef(item.itemKind == .apiCredential ? "access_key" : "username"))
        }
        if !item.password.isEmpty {
            refs.append(makeRef(item.itemKind == .apiCredential ? "secret_key" : "password"))
        }
        if item.primaryOTPField != nil {
            refs.append(makeRef("totp"))
        }
        if item.itemKind == .database && !item.devMeta.host.isEmpty {
            refs.append(makeRef("dsn"))
        }
        if item.itemKind == .server && !item.devMeta.sshPrivateKey.isEmpty {
            refs.append(makeRef("ssh_private_key"))
        }

        var devMetaOut: BrowserJSON = [
            "provider": item.devMeta.provider,
            "endpoint": item.devMeta.endpoint,
            "envPrefix": item.devMeta.envPrefix,
            "expiresAt": item.devMeta.expiresAt,
            "scope": item.devMeta.scope,
            "host": item.devMeta.host,
            "port": item.devMeta.port,
            "sshPublicKey": item.devMeta.sshPublicKey,
            "jumpHost": item.devMeta.jumpHost,
            "dbEngine": item.devMeta.dbEngine,
            "databaseName": item.devMeta.databaseName,
            "sslMode": item.devMeta.sslMode,
            "noteFormat": item.devMeta.noteFormat,
            "hasSshPrivateKey": !item.devMeta.sshPrivateKey.isEmpty,
        ]
        if reveal && !item.devMeta.sshPrivateKey.isEmpty {
            devMetaOut["sshPrivateKey"] = item.devMeta.sshPrivateKey
        }

        var sectionsOut: [BrowserJSON] = []
        for sec in item.sections {
            var fieldsOut: [BrowserJSON] = []
            for f in sec.fields {
                if !f.label.isEmpty && f.type != .otp {
                    refs.append(makeRef(f.label, section: sec.isUngrouped ? nil : sec.name))
                }
                let isSensitive = f.type.isSecret || f.type == .otp
                let val: String
                if f.type == .otp {
                    val = "[OTP]"
                } else if isSensitive && !reveal {
                    val = "[REDACTED]"
                } else {
                    val = f.value
                }
                fieldsOut.append([
                    "type": f.type.rawValue,
                    "label": f.label,
                    "value": val,
                    "secret": isSensitive,
                ])
            }
            sectionsOut.append(["name": sec.name, "fields": fieldsOut])
        }

        var result = cliItemSummaryJSON(item)
        result["password"] = item.password.isEmpty ? "" : (reveal ? item.password : "[REDACTED]")
        result["notes"] = (item.itemKind == .secureNote && !reveal && !item.notes.isEmpty) ? "[REDACTED]" : item.notes
        result["devMeta"] = devMetaOut
        result["sections"] = sectionsOut
        result["references"] = refs
        result["revealed"] = reveal
        return result
    }
}
#endif
