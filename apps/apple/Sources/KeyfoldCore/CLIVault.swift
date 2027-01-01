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
    case itemChanged = "item_changed"
    case desktopOnly = "desktop_only"
}

public struct CLIErrorCandidate: Sendable, Equatable {
    public let id: String
    public let title: String
    public let vaultName: String
    /// Where an item is. A vault has no state.
    public var state: String?

    func toJSON() -> BrowserJSON {
        var json: BrowserJSON = ["id": id, "title": title, "vaultName": vaultName]
        json["state"] = state
        return json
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

/// Parsed `kfold://<vault>/<item>/[<section>/]<field>` secret reference.
struct CLISecretRef: Sendable, Equatable {
    let raw: String
    let vault: String
    let item: String
    let section: String?
    let field: String

    static func parse(_ input: String) throws -> CLISecretRef {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        let scheme = "kfold://"
        guard trimmed.hasPrefix(scheme) else {
            throw CLIError.simple(.invalidReference, "Reference must start with \(scheme)")
        }
        let rest = String(trimmed.dropFirst(scheme.count))
        guard !rest.isEmpty, !rest.utf8.contains(where: { $0 < 0x20 || $0 == 0x7f }) else {
            throw CLIError.simple(.invalidReference, "Reference contains invalid control characters")
        }
        let parts = rest.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3 || parts.count == 4 else {
            throw CLIError.simple(.invalidReference, "Expected kfold://<vault>/<item>/[section/]<field>")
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

/// Where an item is, as requests and replies name it.
enum CLIItemState: String, CaseIterable, Sendable {
    case active
    case archived
    case deleted

    init(_ item: LoginItem) {
        self = item.isDeleted ? .deleted : item.isArchived ? .archived : .active
    }
}

/// A field that an edit changes, as the approval prompt shows it.
public struct CLIFieldChange: Decodable, Equatable, Sendable {
    public let field: String
    /// What the field showed and will show. Always empty for a secret.
    public let before: String
    public let after: String
    public let secret: Bool
    public let cleared: Bool
}

/// What an edit comes to, as the core works it out.
struct CLIItemEditPlan: Decodable, Sendable {
    struct Values: Decodable, Sendable {
        let title: String
        let domains: [String]
        let username: String
        let password: String
        let notes: String
        let envPrefix: String
        let provider: String
        let endpoint: String
        let host: String
        let port: String
        let dbEngine: String
        let databaseName: String
    }

    /// The values to save.
    let item: Values
    /// To show when asking for approval.
    let changes: [CLIFieldChange]
    /// The fields whose saved value differs. Tell only someone who may know what is stored.
    let changed: [String]
}

/// What a request to change an item comes to before anyone has approved it.
enum CLIPreparedChange: Sendable {
    /// The item already is as requested.
    case unchanged(LoginItem)
    case change(CLIItemChange)
}

struct CLIItemChange: Sendable {
    /// The version of the item that the prompt describes.
    let item: LoginItem
    let edit: CLIItemEditPlan?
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

    func cliItems(in states: [CLIItemState]) -> [LoginItem] {
        (items + archivedItems + deletedItems).filter { states.contains(CLIItemState($0)) }
    }

    func cliVisibleItems(scope: CLIVaultScope, state: CLIItemState = .active) -> [LoginItem] {
        cliItems(in: [state]).filter { scope.allows(item: $0) }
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

    /// The vault for a new item: the one that is named, or else the usual one within reach. `nil`
    /// if the identity has no vault yet, in which case saving the item creates one.
    func cliVaultForNewItem(identifier: String, scope: CLIVaultScope) throws -> VaultRecord? {
        if !identifier.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return try cliResolveVault(identifier: identifier, scope: scope)
        }
        let withinReach = cliVisibleVaults(scope: scope)
        if withinReach.isEmpty, !vaults.isEmpty || scope.allowedVaultIDs != nil {
            throw CLIError.simple(.scopeDenied, "No vault is within the allowed CLI scope")
        }
        return withinReach.first(where: \.isDefault) ?? withinReach.first
    }

    /// Finds the item to change and works out what would be saved. `id` replaces the name in the
    /// request once the item is known.
    func cliPrepareChange(
        op: String, request: BrowserJSON, id: UUID? = nil, scope: CLIVaultScope
    ) throws -> CLIPreparedChange {
        let states: [CLIItemState]
        switch op {
        case "delete_item": states = [.active, .archived]
        case "restore_item": states = [.archived, .deleted]
        default: states = [.active]
        }
        let item = try cliResolveItem(
            identifier: id?.uuidString ?? request.string("item"),
            vaultIdentifier: id == nil ? request["vault"] as? String : nil,
            scope: scope, in: states
        )
        guard op == "update_item" else {
            // An edit continues the version it shows and leaves the conflict to the user. These settle it.
            if conflicts.contains(where: { $0.id == item.id }) {
                throw CLIError.simple(
                    .desktopOnly,
                    "'\(item.title)' has versions from several devices that conflict; choose one in the Keyfold app first"
                )
            }
            return .change(CLIItemChange(item: item, edit: nil))
        }
        let edit = try RustMigrationCore.planItemEdit(item, set: request["set"], clear: request["clear"])
        return edit.changes.isEmpty ? .unchanged(item) : .change(CLIItemChange(item: item, edit: edit))
    }

    /// Saves the edited values. Everything that an edit cannot name stays as it is.
    func cliSaveEdit(_ edit: CLIItemEditPlan.Values, of item: LoginItem) throws {
        var meta = item.devMeta
        meta.envPrefix = edit.envPrefix
        meta.provider = edit.provider
        meta.endpoint = edit.endpoint
        meta.host = edit.host
        meta.port = edit.port
        meta.dbEngine = edit.dbEngine
        meta.databaseName = edit.databaseName
        _ = try saveLoginItem(
            existingID: item.id,
            vaultID: item.vaultID,
            itemKind: item.itemKind,
            title: edit.title,
            domains: edit.domains,
            username: edit.username,
            password: edit.password,
            notes: edit.notes,
            devMeta: meta,
            sections: item.sections,
            expectedBaseRevisionID: item.revisionID,
            skipPreSync: true
        )
    }

    /// The name of a vault for the approval prompt. A caller can use an ID, which tells the user
    /// nothing. Whatever is not found, or cannot be while Keyfold is locked, stays as typed.
    func cliKnownVault(_ typed: String, scope: CLIVaultScope) -> String {
        (try? cliResolveVault(identifier: typed, scope: scope))?.name ?? typed
    }

    /// The names of an item and its vault for the approval prompt. An ID can stand for one of
    /// several items of the same name, so the account comes with it.
    func cliKnownItem(
        _ typed: String, vault typedVault: String, scope: CLIVaultScope
    ) -> (vault: String, item: String) {
        guard let item = try? cliResolveItem(identifier: typed, vaultIdentifier: typedVault, scope: scope) else {
            return (cliKnownVault(typedVault, scope: scope), typed)
        }
        let needle = typed.trimmingCharacters(in: .whitespacesAndNewlines)
        let byName = item.title.caseInsensitiveCompare(needle) == .orderedSame
        let account = item.subtitleText
        let name = byName || account.isEmpty || account == item.title ? item.title : "\(item.title) · \(account)"
        return (vault(for: item.vaultID)?.name ?? typedVault, name)
    }

    /// Finds the item that `identifier` names among those in `states`.
    func cliResolveItem(
        identifier: String, vaultIdentifier: String?, scope: CLIVaultScope, in states: [CLIItemState] = [.active]
    ) throws -> LoginItem {
        do {
            return try resolveItem(identifier, vaultIdentifier: vaultIdentifier, scope: scope, among: cliItems(in: states))
        } catch let notFound as CLIError where notFound.code == .itemNotFound {
            let elsewhere = cliItems(in: CLIItemState.allCases.filter { !states.contains($0) })
            guard let item = try? resolveItem(
                identifier, vaultIdentifier: vaultIdentifier, scope: scope, among: elsewhere
            ) else { throw notFound }
            let place: String
            switch CLIItemState(item) {
            case .active: throw CLIError.simple(.itemNotFound, "'\(item.title)' is neither archived nor deleted")
            case .archived: place = "archived"
            case .deleted: place = "in Recently Deleted"
            }
            throw CLIError.simple(
                .itemNotFound,
                "'\(item.title)' is \(place). To bring it back: kfold item restore \(item.id.uuidString)"
            )
        }
    }

    private func resolveItem(
        _ identifier: String, vaultIdentifier: String?, scope: CLIVaultScope, among all: [LoginItem]
    ) throws -> LoginItem {
        let needle = identifier.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !needle.isEmpty else { throw CLIError.simple(.itemNotFound, "Empty item identifier") }

        let targetVault: VaultRecord? = try vaultIdentifier.flatMap {
            let trimmed = $0.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? nil : try cliResolveVault(identifier: trimmed, scope: scope)
        }

        let items = all.filter { targetVault == nil || $0.vaultID == targetVault?.id }
        let visible = items.filter { scope.allows(item: $0) }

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
                        vaultName: vault(for: $0.vaultID)?.name ?? "",
                        state: CLIItemState($0).rawValue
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
            if item.itemKind == .database { return item.resolvedDevEndpoint.host }
            return item.devMeta.host.isEmpty ? item.domain : item.devMeta.host
        case "port":
            return item.itemKind == .database ? item.resolvedDevEndpoint.port : item.devMeta.port
        case "ssh_private_key", "sshprivatekey", "private_key":
            return item.devMeta.sshPrivateKey
        case "ssh_public_key", "sshpublickey", "public_key":
            return item.devMeta.sshPublicKey
        case "jump_host", "jumphost":
            return item.devMeta.jumpHost
        case "engine", "db_engine", "dbengine":
            return item.itemKind == .database ? item.resolvedDevEndpoint.dbEngine : item.devMeta.dbEngine
        case "database", "database_name", "databasename":
            return item.itemKind == .database ? item.resolvedDevEndpoint.databaseName : item.devMeta.databaseName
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
        guard item.itemKind == .database,
              let dsn = try RustMigrationCore.databaseCLIEnvironment(item)["DATABASE_URL"] else {
            throw CLIError.simple(.fieldNotFound, "Database item '\(item.title)' has no usable connection. Check the host and connection settings.")
        }
        return dsn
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
            return (try? RustMigrationCore.databaseCLIEnvironment(item)) ?? [:]
        case .server:
            let rawHost = item.devMeta.host.isEmpty ? item.domain : item.devMeta.host
            guard let ep = try? RustMigrationCore.sshConnection(item, host: rawHost) else { return [:] }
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
        let state = CLIItemState(item)
        var summary: BrowserJSON = [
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
            "state": state.rawValue,
        ]
        let time = { (date: Date?) in Int64((date?.timeIntervalSince1970 ?? 0) * 1000) }
        switch state {
        case .active:
            break
        case .archived:
            summary["archivedAtMs"] = time(item.archivedAt)
        case .deleted:
            summary["deletedAtMs"] = time(item.deletedAt)
            summary["daysLeft"] = item.daysRemainingInRecentlyDeleted()
        }
        return summary
    }

    /// A name inside a `kfold://` reference. A slash would cut it short, and a shell would expand
    /// the other two even between double quotes.
    private static func cliRefSegment(_ name: String) -> String {
        let allowed = CharacterSet.urlPathAllowed.subtracting(CharacterSet(charactersIn: "/$!"))
        return name.addingPercentEncoding(withAllowedCharacters: allowed) ?? name
    }

    func cliItemDetailJSON(_ item: LoginItem, reveal: Bool) -> BrowserJSON {
        let vaultName = vault(for: item.vaultID)?.name ?? item.vaultID.uuidString

        func makeRef(_ field: String, section: String? = nil) -> BrowserJSON {
            let path = [vaultName, item.title] + (section.map { $0.isEmpty ? [] : [$0] } ?? []) + [field]
            return ["field": field, "uri": "kfold://" + path.map(Self.cliRefSegment).joined(separator: "/")]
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

        // An address is kept as it was entered, and can have a password in it.
        let shown = { (address: String) in
            !reveal && RustCryptoCore.urlHasEmbeddedUserinfo(address) ? "[REDACTED]" : address
        }
        let database = item.itemKind == .database ? item.resolvedDevEndpoint : nil
        var devMetaOut: BrowserJSON = [
            "provider": item.devMeta.provider,
            "endpoint": shown(item.devMeta.endpoint),
            "envPrefix": item.devMeta.envPrefix,
            "expiresAt": item.devMeta.expiresAt,
            "scope": item.devMeta.scope,
            "host": database?.host ?? shown(item.devMeta.host),
            "port": database?.port ?? item.devMeta.port,
            "sshPublicKey": item.devMeta.sshPublicKey,
            "jumpHost": item.devMeta.jumpHost,
            "dbEngine": database?.dbEngine ?? item.devMeta.dbEngine,
            "databaseName": database?.databaseName ?? item.devMeta.databaseName,
            "sslMode": item.devMeta.sslMode,
            "noteFormat": item.devMeta.noteFormat,
            "hasSshPrivateKey": !item.devMeta.sshPrivateKey.isEmpty,
        ]
        if let database {
            devMetaOut["dbScheme"] = database.dbScheme
        }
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
                    || (f.type == .url && RustCryptoCore.urlHasEmbeddedUserinfo(f.value))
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
        // People keep recovery codes and the like in the notes of any item.
        result["notes"] = !reveal && !item.notes.isEmpty ? "[REDACTED]" : item.notes
        result["devMeta"] = devMetaOut
        result["sections"] = sectionsOut
        result["references"] = refs
        result["revealed"] = reveal
        return result
    }
}
#endif
