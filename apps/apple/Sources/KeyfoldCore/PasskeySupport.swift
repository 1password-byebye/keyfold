import AuthenticationServices
import Foundation

public enum PasskeyVaultError: Error, LocalizedError, Sendable, Equatable {
    case locked
    case invalidRpID
    case originMismatch
    case passkeyNotFound
    case invalidPrivateKey
    case invalidClientDataHash
    case invalidUserHandle
    case excludedCredentialExists

    public var errorDescription: String? {
        switch self {
        case .locked: return "Vault is locked"
        case .invalidRpID: return "Invalid Relying Party ID"
        case .originMismatch: return "Origin does not match Relying Party ID"
        case .passkeyNotFound: return "No matching passkey found"
        case .invalidPrivateKey: return "Passkey private key is invalid"
        case .invalidClientDataHash: return "Invalid WebAuthn clientDataHash"
        case .invalidUserHandle: return "Invalid WebAuthn user handle length"
        case .excludedCredentialExists: return "excluded_credential_exists"
        }
    }
}

public struct PasskeyRegistrationResult: Sendable, Equatable {
    public let item: LoginItem
    public let passkey: PasskeyRecord
    public let created: PasskeyCreatedOutput
}

public struct PasskeyAssertionResult: Sendable, Equatable {
    public let item: LoginItem
    public let passkey: PasskeyRecord
    public let assertion: PasskeyAssertionOutput
}

/// Explicitly distinguishes how `registerPasskey` chooses or creates its owning Login item.
public enum PasskeySaveTarget: Sendable, Equatable {
    /// Automatically attach to an existing same-RP/same-username Login item, or create a new passwordless Login item.
    case autoMatch
    /// Always create a brand-new passwordless Login item (never silently modifying another item/vault).
    case createNew
    /// Explicitly attach to the specified Login item ID.
    case attachTo(UUID)
}

public extension VaultController {
    /// Resolves the effective passkey registration save target against the CURRENT identity's
    /// candidate list (`F1125`):
    /// - Rejects any stale `.attachTo(id)` that does not belong to `candidates` (e.g., carried over
    ///   after switching identities or deleting the item), falling back to `defaultTarget`.
    /// - Disallows `.createNew` whenever an exact `(rpID, username)` collision already exists in the
    ///   destination vault.
    nonisolated static func resolvedPasskeySaveTarget(
        hasUserPicked: Bool,
        selected: PasskeySaveTarget,
        candidates: [LoginItem],
        exactUserCandidate: LoginItem?
    ) -> PasskeySaveTarget {
        let defaultTarget: PasskeySaveTarget = exactUserCandidate.map { .attachTo($0.id) } ?? .createNew
        guard hasUserPicked else { return defaultTarget }
        switch selected {
        case .createNew:
            return exactUserCandidate.map { .attachTo($0.id) } ?? .createNew
        case .attachTo(let id):
            return candidates.contains(where: { $0.id == id }) ? .attachTo(id) : defaultTarget
        case .autoMatch:
            return defaultTarget
        }
    }

    /// Returns all active (non-deleted, non-archived) login passkeys matching `rpID`,
    /// optionally filtered by WebAuthn `allowedCredentialIDs`.
    func matchingPasskeys(
        forRpID rpID: String,
        allowedCredentialIDs: [Data] = []
    ) -> [(item: LoginItem, passkey: PasskeyRecord)] {
        do {
            try syncFromSharedStorageIfChangedStrict()
        } catch {
            // Fail closed: never advertise stale/deleted passkeys if shared storage is incomplete (`F359`).
            return []
        }
        // Normalize `rpID` through core `passkeyValidateRpID` (matching registration & signing, `F881`)
        // so trailing-dot FQDNs (`login.example.com.`) match stored passkeys identically.
        guard let normRp = try? RustCryptoCore.passkeyValidateRpID(rpID, originHost: rpID),
              !normRp.isEmpty else {
            return []
        }
        let allowedSet: Set<String> = Set(allowedCredentialIDs.map { $0.base64URLEncodedString() })

        var results: [(item: LoginItem, passkey: PasskeyRecord)] = []
        for item in items where item.itemKind == .login && !item.isDeleted && !item.isArchived {
            for pk in item.passkeys {
                guard pk.rpId == normRp else { continue }
                if !allowedSet.isEmpty && !allowedSet.contains(pk.credentialId) {
                    continue
                }
                results.append((item, pk))
            }
        }
        return results.sorted { lhs, rhs in
            if lhs.item.isFavorite != rhs.item.isFavorite { return lhs.item.isFavorite }
            return lhs.passkey.lastUsedAtMs > rhs.passkey.lastUsedAtMs
        }
    }

    /// Shared RP-compatibility check used by both the AutoFill registration candidate picker and
    /// post-refresh `.attachTo(id)` / `.autoMatch` validation (`F464`), ensuring a concurrently
    /// retargeted, archived, or deleted Login can NEVER receive an unrelated RP's passkey.
    static func loginMatchesRegistrationRP(_ item: LoginItem, rpID: String) -> Bool {
        guard item.itemKind == .login && !item.isDeleted && !item.isArchived else { return false }
        let normRp = (try? RustCryptoCore.passkeyValidateRpID(rpID, originHost: rpID))
            ?? rpID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return item.domains.contains(where: { dom in
            dom.caseInsensitiveCompare(normRp) == .orderedSame
                || (try? RustCryptoCore.passkeyValidateRpID(rpID, originHost: dom)) != nil
                || (try? RustCryptoCore.passkeyValidateRpID(dom, originHost: rpID)) != nil
        }) || item.passkeys.contains(where: { $0.rpId.caseInsensitiveCompare(normRp) == .orderedSame })
    }

    /// Returns `true` ONLY when `item` would trigger `VaultActionError.duplicateUsername` if
    /// `.createNew` created a standalone Login for `(rpID, username)` in `destinationVaultID`
    /// (`F471`/`F491`/`R27`). Mirrors `saveLoginItem`'s exact primary-domain `groupKey` +
    /// `item.domains` overlap check (NEVER blocking `.createNew` for secondary domains outside
    /// the primary `groupKey` or for an older passkey whose Login moved to a different domain).
    static func loginBlocksNewPasskeyCreation(
        _ item: LoginItem,
        rpID: String,
        username: String,
        destinationVaultID: UUID?
    ) -> Bool {
        let cleanUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanRp = rpID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanUser.isEmpty, !cleanRp.isEmpty else { return false }
        guard item.itemKind == .login && !item.isDeleted && !item.isArchived else { return false }
        if let destinationVaultID, item.vaultID != destinationVaultID { return false }
        guard sameUserExactly(item.username.trimmingCharacters(in: .whitespacesAndNewlines), cleanUser) else { return false }
        let targetGroupKey = DomainDirectory.registrableDomain(for: cleanRp)
        guard item.groupKey == targetGroupKey else { return false }
        return item.domains.contains(where: { dom in
            dom.caseInsensitiveCompare(cleanRp) == .orderedSame
                || (try? RustCryptoCore.passkeyValidateRpID(dom, originHost: cleanRp)) != nil
                || (try? RustCryptoCore.passkeyValidateRpID(cleanRp, originHost: dom)) != nil
        })
    }

    /// Creates a new synced ES256 (P-256) WebAuthn passkey and encrypts it into the unlocked vault.
    ///
    /// Follows 1Password's model:
    /// - If `attachToItemID` is specified (or a matching Login item with the same `rpID` and
    ///   `userName` already exists in the target vault), appends the passkey to that Login item.
    /// - Otherwise creates a new passwordless Login item (`password == ""`, `domains == [rpID]`).
    @discardableResult
    func registerPasskey(
        rpID: String,
        originHost: String? = nil,
        origin: String? = nil,
        rpName: String = "",
        userName: String,
        userDisplayName: String = "",
        userHandle: Data,
        attachToItemID: UUID? = nil,
        saveTarget: PasskeySaveTarget? = nil,
        vaultID: UUID? = nil,
        excludedCredentialIDs: [Data] = []
    ) throws -> PasskeyRegistrationResult {
        guard isUnlocked else { throw PasskeyVaultError.locked }
        try syncFromSharedStorageIfChangedStrict()
        guard !userHandle.isEmpty && userHandle.count <= 64 else {
            throw PasskeyVaultError.invalidUserHandle
        }

        let validatedRpID: String
        let persistedOrigin: String
        if let origin {
            guard !rpID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                throw PasskeyVaultError.invalidRpID
            }
            do {
                let checked = try RustCryptoCore.passkeyValidateWebOrigin(
                    origin,
                    originHost: originHost ?? "",
                    rpID: rpID
                )
                validatedRpID = checked.rpID
                persistedOrigin = checked.origin
            } catch KeyfoldCryptoError.scopeMismatch {
                throw PasskeyVaultError.originMismatch
            } catch {
                throw PasskeyVaultError.invalidRpID
            }
        } else if let originHost, !originHost.isEmpty {
            do {
                validatedRpID = try RustCryptoCore.passkeyValidateRpID(rpID, originHost: originHost)
            } catch KeyfoldCryptoError.scopeMismatch {
                throw PasskeyVaultError.originMismatch
            } catch {
                throw PasskeyVaultError.invalidRpID
            }
            persistedOrigin = "https://\(validatedRpID)"
        } else {
            do {
                validatedRpID = try RustCryptoCore.passkeyValidateRpID(rpID, originHost: rpID)
            } catch {
                throw PasskeyVaultError.invalidRpID
            }
            persistedOrigin = "https://\(validatedRpID)"
        }

        if !excludedCredentialIDs.isEmpty,
           !matchingPasskeys(forRpID: validatedRpID, allowedCredentialIDs: excludedCredentialIDs).isEmpty {
            throw PasskeyVaultError.excludedCredentialExists
        }

        let created = try RustCryptoCore.passkeyCreate(rpID: validatedRpID, userVerified: true)
        // Re-sync strictly right before selecting `targetItem` and writing with `skipPreSync: true`
        // + `expectedBaseRevisionID` so a concurrent edit during key generation is absorbed cleanly
        // and NEVER silently overwritten with a stale passkey list (`F357`/`F359`).
        try syncFromSharedStorageIfChangedStrict()
        if !excludedCredentialIDs.isEmpty,
           !matchingPasskeys(forRpID: validatedRpID, allowedCredentialIDs: excludedCredentialIDs).isEmpty {
            throw PasskeyVaultError.excludedCredentialExists
        }
        let nowMs = Int64((Date().timeIntervalSince1970 * 1000.0).rounded())
        let cleanUser = userName.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanDisplay = userDisplayName.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanRpName = rpName.trimmingCharacters(in: .whitespacesAndNewlines)

        let record = PasskeyRecord(
            credentialId: created.credentialID.base64URLEncodedString(),
            rpId: validatedRpID,
            rpName: cleanRpName,
            userHandle: userHandle.base64URLEncodedString(),
            userName: cleanUser,
            userDisplayName: cleanDisplay.isEmpty ? cleanUser : cleanDisplay,
            privateKeyPkcs8: created.privateKeyPkcs8.base64URLEncodedString(),
            coseAlgorithm: -7,
            createdAtMs: nowMs,
            lastUsedAtMs: nowMs,
            origin: persistedOrigin
        )

        let effectiveTarget: PasskeySaveTarget = saveTarget ?? (attachToItemID.map { .attachTo($0) } ?? .autoMatch)

        let targetItem: LoginItem?
        switch effectiveTarget {
        case let .attachTo(id):
            // Re-validate active status & RP compatibility AFTER strict storage refresh (`F464`)
            // so a concurrent main-app edit retargeting this Login to another RP cannot silently
            // attach this RP's new passkey onto the wrong item.
            guard let found = items.first(where: { $0.id == id }),
                  Self.loginMatchesRegistrationRP(found, rpID: validatedRpID) else {
                throw PasskeyVaultError.passkeyNotFound
            }
            targetItem = found
        case .createNew:
            targetItem = nil
        case .autoMatch:
            // Auto-match MUST NOT infer an RP site from another user's passkey stored on a
            // domainless Login (`R27`): only infer RP from existing passkeys belonging to the
            // Login's owner account (while explicit `.attachTo(id)` remains user-controlled).
            let rpCandidates = items.filter { item in
                guard item.itemKind == .login && !item.isDeleted && !item.isArchived else { return false }
                if let vaultID, item.vaultID != vaultID { return false }
                if item.domains.contains(where: { dom in
                    dom.caseInsensitiveCompare(validatedRpID) == .orderedSame
                        || (try? RustCryptoCore.passkeyValidateRpID(validatedRpID, originHost: dom)) != nil
                        || (try? RustCryptoCore.passkeyValidateRpID(dom, originHost: validatedRpID)) != nil
                }) {
                    return true
                }
                let exUser = item.username.trimmingCharacters(in: .whitespacesAndNewlines)
                return item.passkeys.contains(where: { ep in
                    guard ep.rpId.caseInsensitiveCompare(validatedRpID) == .orderedSame else { return false }
                    let epUser = ep.userName.trimmingCharacters(in: .whitespacesAndNewlines)
                    return exUser.isEmpty || epUser.isEmpty || sameUserIgnoringASCIICase(exUser, epUser)
                })
            }
            // Prefer exact-case username match before case-insensitive fallback (`F301`) so
            // `"Alice"` never intercepts `"alice"` when both accounts coexist on the same RP.
            // Only ASCII letters fold, as in the core: `É` and `é` are two accounts. Both
            // comparisons are on bytes, so `é` and `e` + U+0301 are two accounts as well.
            if !cleanUser.isEmpty {
                targetItem = rpCandidates.first(where: {
                    sameUserExactly($0.username.trimmingCharacters(in: .whitespacesAndNewlines), cleanUser)
                }) ?? rpCandidates.first(where: {
                    sameUserIgnoringASCIICase($0.username.trimmingCharacters(in: .whitespacesAndNewlines), cleanUser)
                })
            } else {
                targetItem = nil
            }
        }

        let canAddDomain = RustCryptoCore.passkeyIsAutofillDomain(validatedRpID)
        let saved: LoginItem
        if let existing = targetItem {
            var updatedPasskeys = existing.passkeys.filter {
                !($0.credentialId == record.credentialId && $0.rpId.caseInsensitiveCompare(record.rpId) == .orderedSame)
            }
            updatedPasskeys.append(record)
            var updatedDomains = existing.domains
            // Never widen an existing password/TOTP-bearing Login's autofill `domains` when registering
            // a new passkey (`F191`): pure passkey-only Logins track RP domains in `domains`, while
            // secret-bearing Logins keep their explicit password/TOTP scope intact.
            let existingHasSecret = !existing.password.isEmpty
                || existing.sections.flatMap(\.fields).contains(where: {
                    $0.type == .otp && !$0.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                })
            if canAddDomain && !existingHasSecret && !updatedDomains.contains(where: { $0.caseInsensitiveCompare(validatedRpID) == .orderedSame }) {
                updatedDomains.append(validatedRpID)
            }
            // Never overwrite or expose a protected primary username when attaching a passkey
            // onto an existing Login whose visible `username` is intentionally empty (`F1131`).
            let resolvedUsername = (existing.username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                && existing.protectedPrimaryUsernameField == nil)
                ? cleanUser
                : existing.username
            saved = try saveLoginItem(
                existingID: existing.id,
                vaultID: existing.vaultID,
                itemKind: .login,
                title: existing.title,
                domains: updatedDomains,
                username: resolvedUsername,
                password: existing.password,
                notes: existing.notes,
                devMeta: existing.devMeta,
                sections: existing.sections,
                passkeys: updatedPasskeys,
                expectedBaseRevisionID: existing.revisionID,
                skipPreSync: true,
                // The selected login can already coexist with a password on this site.
                allowDuplicateUsername: true
            )
        } else {
            let suggestedTitle = !cleanRpName.isEmpty
                ? cleanRpName
                : (suggestPlatformName(forDomains: [validatedRpID], vaultID: vaultID) ?? validatedRpID)
            saved = try saveLoginItem(
                existingID: nil,
                vaultID: vaultID,
                itemKind: .login,
                title: suggestedTitle,
                domains: canAddDomain ? [validatedRpID] : [],
                username: cleanUser,
                password: "",
                notes: "",
                devMeta: DevCredentialMeta(),
                sections: nil,
                passkeys: [record],
                skipPreSync: true
            )
        }

        var publicRecord = record
        publicRecord.privateKeyPkcs8 = ""
        publicRecord.hmacSecret = ""
        let publicCreated = PasskeyCreatedOutput(
            credentialID: created.credentialID,
            privateKeyPkcs8: Data(),
            authenticatorData: created.authenticatorData,
            attestationObject: created.attestationObject,
            publicKeySpkiDer: created.publicKeySpkiDer
        )
        return PasskeyRegistrationResult(item: saved, passkey: publicRecord, created: publicCreated)
    }

    /// Signs a WebAuthn passkey assertion using a stored passkey inside the unlocked vault.
    /// Private key bytes never leave local Rust crypto memory.
    func signPasskeyAssertion(
        itemID: UUID,
        credentialID: String,
        rpID: String,
        originHost: String? = nil,
        clientDataHash: Data
    ) throws -> PasskeyAssertionResult {
        guard isUnlocked else { throw PasskeyVaultError.locked }
        try syncFromSharedStorageIfChangedStrict()
        guard clientDataHash.count == 32 else { throw PasskeyVaultError.invalidClientDataHash }

        let validatedRpID: String
        if let originHost, !originHost.isEmpty {
            do {
                validatedRpID = try RustCryptoCore.passkeyValidateRpID(rpID, originHost: originHost)
            } catch KeyfoldCryptoError.scopeMismatch {
                throw PasskeyVaultError.originMismatch
            } catch {
                throw PasskeyVaultError.invalidRpID
            }
        } else {
            do {
                validatedRpID = try RustCryptoCore.passkeyValidateRpID(rpID, originHost: rpID)
            } catch {
                throw PasskeyVaultError.invalidRpID
            }
        }

        guard let rawItem = items.first(where: { $0.id == itemID && $0.itemKind == .login }),
              let passkey = rehydratePasskeys(in: rawItem).passkeys.first(where: { $0.credentialId == credentialID && $0.rpId.caseInsensitiveCompare(validatedRpID) == .orderedSame }) else {
            throw PasskeyVaultError.passkeyNotFound
        }
        guard let pkcs8Der = passkey.privateKeyPkcs8Data else {
            throw PasskeyVaultError.invalidPrivateKey
        }

        let assertion = try RustCryptoCore.passkeySignAssertion(
            privateKeyPkcs8Der: pkcs8Der,
            rpID: validatedRpID,
            clientDataHash: clientDataHash,
            userVerified: true
        )
        markPasskeyUsed(itemID: rawItem.id, rpID: validatedRpID, credentialID: credentialID)
        var publicPasskey = passkey
        publicPasskey.privateKeyPkcs8 = ""
        publicPasskey.hmacSecret = ""
        return PasskeyAssertionResult(item: rawItem, passkey: publicPasskey, assertion: assertion)
    }

    /// Removes a specific passkey from a Login item (scoped by `(rpID, credentialID)` when `rpID`
    /// is provided) and persists a new encrypted revision.
    @discardableResult
    func removePasskey(itemID: UUID, rpID: String? = nil, credentialID: String) throws -> LoginItem {
        guard isUnlocked else { throw PasskeyVaultError.locked }
        try syncFromSharedStorageIfChangedStrict()
        guard let item = items.first(where: { $0.id == itemID && $0.itemKind == .login }) else {
            throw PasskeyVaultError.passkeyNotFound
        }
        let normRp = rpID?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let remaining = item.passkeys.filter { pk in
            if let normRp, !normRp.isEmpty {
                return !(pk.credentialId == credentialID && pk.rpId.lowercased() == normRp)
            }
            return pk.credentialId != credentialID
        }
        guard remaining.count != item.passkeys.count else {
            throw PasskeyVaultError.passkeyNotFound
        }
        return try saveLoginItem(
            existingID: item.id,
            vaultID: item.vaultID,
            itemKind: item.itemKind,
            title: item.title,
            domains: item.domains,
            username: item.username,
            password: item.password,
            notes: item.notes,
            devMeta: item.devMeta,
            sections: item.sections,
            passkeys: remaining,
            expectedBaseRevisionID: item.revisionID,
            skipPreSync: true
        )
    }

    /// Serializes all active unlocked vault items (including passkeys) into a standard
    /// FIDO CXF v1 JSON payload via the shared Rust migration engine.
    func exportVaultAsCxfData() throws -> Data {
        guard isUnlocked, let profile = activeProfile else {
            throw PasskeyVaultError.locked
        }
        let activeItems = try rehydratedActiveItemsForExportStrict()
        let vaultNameByID = Dictionary(uniqueKeysWithValues: vaults.map { ($0.id, $0.name) })
        struct CxfExportVaultMeta: Encodable {
            let id: String
            let name: String
            let notes: String
        }
        struct CxfExportFieldPayload: Encodable {
            let id: String
            let type: String
            let label: String
            let value: String
            let region: String
            let postal: String
        }
        struct CxfExportSectionPayload: Encodable {
            let name: String
            let fields: [CxfExportFieldPayload]
        }
        struct CxfExportItemPayload: Encodable {
            let sourceId: String
            let sourceVaultId: String
            let sourceVault: String
            let sourceCategory: String
            let itemKind: String
            let title: String
            let domains: [String]
            let username: String
            let password: String
            let totpSecret: String
            let notes: String
            let isFavorite: Bool
            let devMeta: DevCredentialMeta
            let sections: [CxfExportSectionPayload]
            let passkeys: [PasskeyRecord]
        }
        struct CxfExportRequest: Encodable {
            let accountName: String
            let timestampSecs: Int64
            let vaults: [CxfExportVaultMeta]
            let items: [CxfExportItemPayload]
        }

        let exportedItems: [CxfExportItemPayload] = activeItems
            .map { item in
                let dtoSections = item.sections.map { sec in
                    CxfExportSectionPayload(
                        name: sec.name,
                        fields: sec.fields.map { f in
                            CxfExportFieldPayload(
                                id: f.id.uuidString.lowercased(),
                                type: f.type.rawValue,
                                label: f.label,
                                value: f.value,
                                region: f.region,
                                postal: f.postal
                            )
                        }
                    )
                }
                return CxfExportItemPayload(
                    sourceId: item.id.uuidString.lowercased(),
                    sourceVaultId: item.vaultID.uuidString.lowercased(),
                    sourceVault: vaultNameByID[item.vaultID] ?? kfTr("vault.defaultName"),
                    sourceCategory: item.itemKind.rawValue,
                    itemKind: item.itemKind.rawValue,
                    title: item.title,
                    domains: item.domains,
                    username: item.username,
                    password: item.password,
                    totpSecret: item.primaryOTPField?.value ?? "",
                    notes: item.notes,
                    isFavorite: item.isFavorite,
                    devMeta: item.devMeta,
                    sections: dtoSections,
                    passkeys: item.passkeys
                )
            }

        // Preserve stable vault IDs (`F523`) so two offline-synced vaults sharing a display name
        // export as distinct CXF collections with separate subtitles.
        let vaultsMeta = vaults.map { v in
            CxfExportVaultMeta(
                id: v.id.uuidString.lowercased(),
                name: v.name,
                notes: v.notes
            )
        }
        let req = CxfExportRequest(
            accountName: profile.displayName,
            timestampSecs: Int64(Date().timeIntervalSince1970),
            vaults: vaultsMeta,
            items: exportedItems
        )
        let reqData = try JSONEncoder().encode(req)
        return try RustMigrationCore.exportCxf(requestJsonData: reqData)
    }
}

// MARK: - Apple System Credential Exchange Protocol (CXP / CXF, iOS 26+ & macOS 26+)

/// Bridges Apple's `ASCredentialImportManager` and `ASCredentialExportManager` (FIDO CXP/CXF)
/// directly to Keyfold's in-memory `MigrationPreviewDTO` without writing plaintext files to disk.
@available(iOS 26.0, macOS 26.0, *)
public enum AppleCredentialExchangeBridge {
    /// Imports credentials from another password manager (e.g. 1Password iOS, Apple Passwords)
    /// using the system-provided CXP import token, offloading JSON encoding and Rust FFI key
    /// validation off the main actor (`F213`).
    @MainActor
    public static func importFromSystemToken(_ token: UUID) async throws -> MigrationPreviewDTO {
        let manager = ASCredentialImportManager()
        let exported = try await manager.importCredentials(token: token)
        return await Task.detached(priority: .userInitiated) {
            convertToMigrationPreview(exported)
        }.value
    }

    /// Counts active passkeys carrying non-empty HMAC extensions that Apple's CXP schema cannot
    /// represent on the current OS without weakening UV isolation (`F175`/`F212`).
    public static func omittedHmacPasskeyCount(in items: [LoginItem]) -> Int {
        var count = 0
        for item in items where !item.isDeleted && !item.isArchived && item.itemKind == .login {
            for pk in item.passkeys where !pk.hmacSecret.isEmpty {
                if #available(iOS 26.4, macOS 26.4, *) {
                    let parts = pk.hmacSecret.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
                    let validPair = parts.count == 2
                        && (Data(base64URLFlexible: String(parts[0])).map { !$0.isEmpty } ?? false)
                        && (Data(base64URLFlexible: String(parts[1])).map { !$0.isEmpty } ?? false)
                    if !validPair {
                        count += 1
                    }
                } else {
                    count += 1
                }
            }
        }
        return count
    }

    /// Converts Apple's `ASExportedCredentialData` into Keyfold's uniform `MigrationPreviewDTO`
    /// by delegating directly to the single-source Rust FIDO CXF v1 parser (`keyfold-migration`)
    /// and `keyfold-crypto` validation, eliminating Swift/Rust CXF parser drift (`R029`).
    public static func convertToMigrationPreview(_ data: ASExportedCredentialData) -> MigrationPreviewDTO {
        let exporterLabel = data.exporterDisplayName.trimmingCharacters(in: .whitespacesAndNewlines)
        let sourceId = exporterLabel.lowercased().contains("1password") ? "onepassword" : "cxf"
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        do {
            var cxfJsonData = try encoder.encode(data)
            defer {
                cxfJsonData.resetBytes(in: 0..<cxfJsonData.count)
            }
            let parsed = try RustMigrationCore.parse(
                providerId: "cxf",
                filename: "apple-cxp.cxf",
                data: cxfJsonData
            )
            return MigrationPreviewDTO(
                providerId: sourceId,
                detectedFormat: "apple_cxp_v1",
                summary: parsed.summary,
                items: parsed.items
            )
        } catch {
            let summary = MigrationSummaryDTO(
                totalItems: 0,
                loginCount: 0,
                apiCredentialCount: 0,
                serverCount: 0,
                databaseCount: 0,
                secureNoteCount: 0,
                totpCount: 0,
                passkeyCount: 0,
                skippedCount: 0,
                droppedCredentialCount: 1,
                vaultNames: [],
                warnings: ["dropped_credential:apple_cxp:\(error.localizedDescription)"]
            )
            return MigrationPreviewDTO(
                providerId: sourceId,
                detectedFormat: "apple_cxp_v1",
                summary: summary,
                items: []
            )
        }
    }

    /// Converts Keyfold's unlocked vaults and items into `ASExportedCredentialData`
    /// for zero-disk-plaintext export via `ASCredentialExportManager`.
    public static func buildExportedCredentialData(
        profile: IdentityProfile,
        vaults: [VaultRecord],
        items: [LoginItem]
    ) -> ASExportedCredentialData {
        var linkedByVault: [UUID: [ASImportableLinkedItem]] = [:]
        var importableItems: [ASImportableItem] = []

        for item in items where !item.isDeleted && !item.isArchived {
            let itemDataID = Data(item.id.uuidString.lowercased().utf8)
            linkedByVault[item.vaultID, default: []].append(ASImportableLinkedItem(item: itemDataID))

            var creds: [ASImportableCredential] = []
            let urls: [URL] = item.domains.compactMap { dom in
                URL(string: dom.contains("://") ? dom : "https://\(dom)")
            }
            let protectedPrimaryUsernameField = item.protectedPrimaryUsernameField
            var exportedProtectedPrimaryUsername = false
            var skippedProtectedPrimaryUsername = false

            switch item.itemKind {
            case .login:
                // Always emit `.basicAuthentication` for non-passkey Login items (including
                // title-only or title+notes Logins, `F304`/`F322`) and for items with a protected
                // primary username (`F1127`) so CXP roundtrip preserves kind and account identity.
                if !item.username.isEmpty
                    || protectedPrimaryUsernameField != nil
                    || !item.password.isEmpty
                    || item.passkeys.isEmpty {
                    let userField: ASImportableEditableField?
                    if !item.username.isEmpty {
                        userField = ASImportableEditableField(id: nil, fieldType: .string, value: item.username)
                    } else if let protUser = protectedPrimaryUsernameField {
                        userField = ASImportableEditableField(id: nil, fieldType: .concealedString, value: protUser.value)
                        exportedProtectedPrimaryUsername = true
                    } else {
                        userField = nil
                    }
                    let pwField = item.password.isEmpty
                        ? nil
                        : ASImportableEditableField(id: nil, fieldType: .concealedString, value: item.password)
                    creds.append(.basicAuthentication(.init(userName: userField, password: pwField)))
                }
                for pk in item.passkeys {
                    guard let credID = pk.credentialIDData,
                          let keyData = pk.privateKeyPkcs8Data else { continue }
                    if #available(iOS 26.4, macOS 26.4, *), !pk.hmacSecret.isEmpty {
                        let parts = pk.hmacSecret.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
                        let ext: ASImportableFIDO2Extensions?
                        if parts.count == 2,
                           let withUV = Data(base64URLFlexible: String(parts[0])), !withUV.isEmpty,
                           let withoutUV = Data(base64URLFlexible: String(parts[1])), !withoutUV.isEmpty {
                            ext = ASImportableFIDO2Extensions(
                                hmacCredentials: ASImportableFIDO2HMACCredential(
                                    algorithm: .sha256,
                                    credentialWithUV: withUV,
                                    credentialWithoutUV: withoutUV
                                )
                            )
                        } else {
                            // `ASImportableFIDO2HMACCredential` requires non-optional UV and non-UV
                            // secrets; never duplicate a UV-only secret into `credentialWithoutUV` (`F175`).
                            ext = nil
                        }
                        creds.append(.passkey(.init(
                            credentialID: credID,
                            relyingPartyIdentifier: pk.rpId,
                            userName: pk.userName,
                            userDisplayName: pk.userDisplayName,
                            userHandle: pk.userHandleData,
                            key: keyData,
                            fido2Extensions: ext
                        )))
                    } else {
                        creds.append(.passkey(.init(
                            credentialID: credID,
                            relyingPartyIdentifier: pk.rpId,
                            userName: pk.userName,
                            userDisplayName: pk.userDisplayName,
                            userHandle: pk.userHandleData,
                            key: keyData
                        )))
                    }
                }
            case .apiCredential:
                let apiUserField: ASImportableEditableField?
                if !item.username.isEmpty {
                    apiUserField = ASImportableEditableField(id: nil, fieldType: .string, value: item.username)
                } else if let protUser = protectedPrimaryUsernameField {
                    apiUserField = ASImportableEditableField(id: nil, fieldType: .concealedString, value: protUser.value)
                    exportedProtectedPrimaryUsername = true
                } else {
                    apiUserField = nil
                }
                creds.append(.apiKey(.init(
                    key: item.password.isEmpty ? nil : ASImportableEditableField(id: nil, fieldType: .concealedString, value: item.password),
                    userName: apiUserField,
                    keyType: item.devMeta.provider.isEmpty ? nil : ASImportableEditableField(id: nil, fieldType: .string, value: item.devMeta.provider),
                    url: item.devMeta.endpoint.isEmpty ? nil : ASImportableEditableField(id: nil, fieldType: .string, value: item.devMeta.endpoint),
                    validFrom: nil,
                    expiryDate: item.devMeta.expiresAt.isEmpty ? nil : ASImportableEditableField(id: nil, fieldType: .string, value: item.devMeta.expiresAt)
                )))
                var apiMetaFields: [ASImportableEditableField] = []
                if !item.devMeta.envPrefix.isEmpty { apiMetaFields.append(.init(id: nil, fieldType: .string, value: item.devMeta.envPrefix, label: "envPrefix")) }
                if !item.devMeta.scope.isEmpty { apiMetaFields.append(.init(id: nil, fieldType: .string, value: item.devMeta.scope, label: "scope")) }
                if !apiMetaFields.isEmpty {
                    creds.append(.customFields(.init(id: Data("keyfold.meta.api".utf8), label: "Keyfold API", fields: apiMetaFields)))
                }
            case .server:
                if !item.username.isEmpty || protectedPrimaryUsernameField != nil || !item.password.isEmpty {
                    let userField: ASImportableEditableField?
                    if !item.username.isEmpty {
                        userField = ASImportableEditableField(id: nil, fieldType: .string, value: item.username)
                    } else if let protUser = protectedPrimaryUsernameField {
                        userField = ASImportableEditableField(id: nil, fieldType: .concealedString, value: protUser.value)
                        exportedProtectedPrimaryUsername = true
                    } else {
                        userField = nil
                    }
                    let pwField = item.password.isEmpty ? nil : ASImportableEditableField(id: nil, fieldType: .concealedString, value: item.password)
                    creds.append(.basicAuthentication(.init(userName: userField, password: pwField)))
                }
                if !item.devMeta.sshPrivateKey.isEmpty,
                   let keyData = item.devMeta.sshPrivateKey.data(using: .utf8) {
                    // Omit hostname from `keyComment` (`F481`): server host is already exported in
                    // `keyfold.meta.server`, so writing host into `keyComment` would generate a
                    // duplicate `SSH Comment` custom field on every CXP export -> import roundtrip.
                    creds.append(.sshKey(.init(
                        keyType: "ssh",
                        privateKey: keyData,
                        keyComment: nil,
                        creationDate: nil,
                        expiryDate: nil,
                        keyGenerationSource: nil
                    )))
                }
                var metaFields: [ASImportableEditableField] = []
                let effectiveHost = item.devMeta.host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    ? (item.domains.first?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "")
                    : item.devMeta.host.trimmingCharacters(in: .whitespacesAndNewlines)
                if !effectiveHost.isEmpty { metaFields.append(.init(id: nil, fieldType: .string, value: effectiveHost, label: "host")) }
                if !item.devMeta.port.isEmpty { metaFields.append(.init(id: nil, fieldType: .string, value: item.devMeta.port, label: "port")) }
                if !item.devMeta.jumpHost.isEmpty { metaFields.append(.init(id: nil, fieldType: .string, value: item.devMeta.jumpHost, label: "jumpHost")) }
                if !item.devMeta.sshPublicKey.isEmpty { metaFields.append(.init(id: nil, fieldType: .string, value: item.devMeta.sshPublicKey, label: "sshPublicKey")) }
                if metaFields.isEmpty {
                    metaFields.append(.init(id: nil, fieldType: .string, value: "server", label: "itemKind"))
                }
                creds.append(.customFields(.init(id: Data("keyfold.meta.server".utf8), label: "Keyfold Server", fields: metaFields)))
            case .database:
                if !item.username.isEmpty || protectedPrimaryUsernameField != nil || !item.password.isEmpty {
                    let userField: ASImportableEditableField?
                    if !item.username.isEmpty {
                        userField = ASImportableEditableField(id: nil, fieldType: .string, value: item.username)
                    } else if let protUser = protectedPrimaryUsernameField {
                        userField = ASImportableEditableField(id: nil, fieldType: .concealedString, value: protUser.value)
                        exportedProtectedPrimaryUsername = true
                    } else {
                        userField = nil
                    }
                    let pwField = item.password.isEmpty ? nil : ASImportableEditableField(id: nil, fieldType: .concealedString, value: item.password)
                    creds.append(.basicAuthentication(.init(userName: userField, password: pwField)))
                }
                var metaFields: [ASImportableEditableField] = []
                if !item.devMeta.dbEngine.isEmpty { metaFields.append(.init(id: nil, fieldType: .string, value: item.devMeta.dbEngine, label: "dbEngine")) }
                let effectiveHost = item.devMeta.host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    ? (item.domains.first?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "")
                    : item.devMeta.host.trimmingCharacters(in: .whitespacesAndNewlines)
                if !effectiveHost.isEmpty { metaFields.append(.init(id: nil, fieldType: .string, value: effectiveHost, label: "host")) }
                if !item.devMeta.port.isEmpty { metaFields.append(.init(id: nil, fieldType: .string, value: item.devMeta.port, label: "port")) }
                if !item.devMeta.databaseName.isEmpty { metaFields.append(.init(id: nil, fieldType: .string, value: item.devMeta.databaseName, label: "databaseName")) }
                if !item.devMeta.sslMode.isEmpty { metaFields.append(.init(id: nil, fieldType: .string, value: item.devMeta.sslMode, label: "sslMode")) }
                if metaFields.isEmpty {
                    metaFields.append(.init(id: nil, fieldType: .string, value: "database", label: "itemKind"))
                }
                creds.append(.customFields(.init(id: Data("keyfold.meta.database".utf8), label: "Keyfold Database", fields: metaFields)))
            case .secureNote:
                let hasNoteOtp = item.sections.flatMap(\.fields).contains(where: {
                    $0.type == .otp && !$0.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                })
                var noteSecretFields: [ASImportableEditableField] = []
                if hasNoteOtp {
                    noteSecretFields.append(.init(id: nil, fieldType: .string, value: "secureNote", label: "itemKind"))
                }
                let noteFmt = item.devMeta.noteFormat.trimmingCharacters(in: .whitespacesAndNewlines)
                if !noteFmt.isEmpty && noteFmt.caseInsensitiveCompare("text") != .orderedSame {
                    noteSecretFields.append(.init(id: nil, fieldType: .string, value: noteFmt, label: "noteFormat"))
                }
                if !item.username.isEmpty {
                    noteSecretFields.append(.init(id: nil, fieldType: .string, value: item.username, label: "username"))
                } else if let protUser = protectedPrimaryUsernameField {
                    noteSecretFields.append(.init(id: nil, fieldType: .concealedString, value: protUser.value, label: "username"))
                    exportedProtectedPrimaryUsername = true
                }
                if !item.password.isEmpty {
                    noteSecretFields.append(.init(id: nil, fieldType: .concealedString, value: item.password, label: "password"))
                }
                if !noteSecretFields.isEmpty {
                    creds.append(.customFields(.init(id: Data("keyfold.meta.note".utf8), label: "Keyfold Secure Note", fields: noteSecretFields)))
                }
            }

            // Preserve any SSH key stored in `devMeta` on non-Server items (`database`, `apiCredential`,
            // `secureNote`, `login`) as custom fields (`SSH Private Key` concealed + `SSH Public Key`)
            // when not already stored in `sections` (`F476`/`F1170`/`F1174`), keeping the item's
            // original kind, web autofill domains, and attached passkeys intact across CXP roundtrips.
            if item.itemKind != .server {
                let allSectionFields = item.sections.flatMap(\.fields)
                let sshPrivInSections = !item.devMeta.sshPrivateKey.isEmpty
                    && allSectionFields.contains(where: { $0.value == item.devMeta.sshPrivateKey })
                let sshPubInSections = !item.devMeta.sshPublicKey.isEmpty
                    && allSectionFields.contains(where: { $0.value == item.devMeta.sshPublicKey })
                var attachedSSHFields: [ASImportableEditableField] = []
                if !item.devMeta.sshPrivateKey.isEmpty, !sshPrivInSections {
                    attachedSSHFields.append(.init(
                        id: nil,
                        fieldType: .concealedString,
                        value: item.devMeta.sshPrivateKey,
                        label: "SSH Private Key"
                    ))
                }
                if !item.devMeta.sshPublicKey.isEmpty, !sshPubInSections {
                    attachedSSHFields.append(.init(
                        id: nil,
                        fieldType: .string,
                        value: item.devMeta.sshPublicKey,
                        label: "SSH Public Key"
                    ))
                }
                if !attachedSSHFields.isEmpty {
                    creds.append(.customFields(.init(
                        id: nil,
                        label: nil,
                        fields: attachedSSHFields
                    )))
                }
            }

            // Export ALL TOTP fields across sections, preserving algorithm, digits, period, issuer, and per-OTP account
            // using a structured Hashable key so colon boundaries & case are never conflated (`F278`).
            // Issuer and account are compared as the bytes they are written in, as the core
            // does: `é` and `e` + U+0301 are equal as Swift strings and are two accounts.
            struct TotpDedupKey: Hashable {
                let secret: Data
                let algorithmRaw: String
                let digits: UInt16
                let period: UInt16
                let issuer: [UInt8]
                let account: [UInt8]
            }
            var emittedTotpKeys = Set<TotpDedupKey>()
            var unconvertibleOtpFieldsBySection: [Int: [ASImportableEditableField]] = [:]
            var customOtpLabelsBySection: [Int: [ASImportableEditableField]] = [:]
            for (secIndex, sec) in item.sections.enumerated() {
                for f in sec.fields where f.type == .otp && !f.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    guard let parsedList = Self.parseTotpExportParamsAll(f.value), !parsedList.isEmpty else {
                        // Preserve unconvertible OTP values inside their original section (`F321`/`F349`/`F351`/`F907`).
                        unconvertibleOtpFieldsBySection[secIndex, default: []].append(ASImportableEditableField(
                            id: nil,
                            fieldType: .concealedString,
                            value: f.value,
                            label: f.label.isEmpty ? "OTP" : f.label
                        ))
                        continue
                    }
                    let trimmedLabel = f.label.trimmingCharacters(in: .whitespacesAndNewlines)
                    var labelReconstructable = false
                    for parsed in parsedList {
                        let iss = (parsed.issuer ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                        let acc = (parsed.account ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                        if !iss.isEmpty && !acc.isEmpty && trimmedLabel == "\(iss) (\(acc))" {
                            labelReconstructable = true
                        } else if !iss.isEmpty && acc.isEmpty && trimmedLabel == iss {
                            labelReconstructable = true
                        } else if iss.isEmpty && !acc.isEmpty && trimmedLabel == acc {
                            labelReconstructable = true
                        }
                        let dedupKey = TotpDedupKey(
                            secret: parsed.secret,
                            algorithmRaw: parsed.algorithm.rawValue,
                            digits: parsed.digits,
                            period: parsed.period,
                            issuer: Array(iss.utf8),
                            account: Array(acc.utf8)
                        )
                        guard emittedTotpKeys.insert(dedupKey).inserted else { continue }
                        creds.append(.totp(.init(
                            secret: parsed.secret,
                            period: parsed.period,
                            digits: parsed.digits,
                            userName: parsed.account,
                            algorithm: parsed.algorithm,
                            issuer: parsed.issuer
                        )))
                    }
                    // Preserve user-chosen custom OTP field labels that cannot be reconstructed
                    // from standard CXP `.totp` `(issuer, account)` (`F842`).
                    if !trimmedLabel.isEmpty
                        && !RustCryptoCore.isDefaultTotpLabel(trimmedLabel)
                        && !labelReconstructable
                    {
                        customOtpLabelsBySection[secIndex, default: []].append(
                            ASImportableEditableField(
                                id: nil,
                                fieldType: .string,
                                value: trimmedLabel,
                                label: "OTP Label"
                            )
                        )
                    }
                }
            }
            for (secIndex, sec) in item.sections.enumerated() {
                var extraFields: [ASImportableEditableField] =
                    (unconvertibleOtpFieldsBySection[secIndex] ?? [])
                    + (customOtpLabelsBySection[secIndex] ?? [])
                let trimmedSecName = sec.name.trimmingCharacters(in: .whitespacesAndNewlines)
                let addrCount = sec.fields.filter { $0.type == .address }.count
                let isStructuredAddrSec = RustCryptoCore.isStructuredAddressSection(
                    sec.name, count: addrCount, hasParts: addrCount == 0 && sec.fields.contains {
                        ($0.type == .text && ($0.label == "State" || $0.label == "Country"))
                            || ($0.type == .tel && $0.label == "Phone")
                    }
                )
                var addrStreet = ""
                var addrCity = ""
                var addrTerritory = ""
                var addrCountry = ""
                var addrPostal = ""
                var addrPhone = ""
                var consumedState = false
                var consumedCountry = false
                var consumedPhone = false
                for f in sec.fields where f.type != .otp {
                    if f.type == .address && RustCryptoCore.keepAddressText(
                        f.label, structured: isStructuredAddrSec, hasSection: !trimmedSecName.isEmpty
                    ) {
                        let summary = [f.value, f.region, f.postal].filter { !$0.isEmpty }.joined(separator: ", ")
                        if !summary.isEmpty {
                            let label = f.label.trimmingCharacters(in: .whitespacesAndNewlines)
                            extraFields.append(ASImportableEditableField(
                                id: nil, fieldType: .string, value: summary, label: label.isEmpty ? "Address" : label
                            ))
                        }
                    }
                    if isStructuredAddrSec {
                        if f.type == .address {
                            addrStreet = f.value
                            addrCity = f.region
                            addrPostal = f.postal
                            continue
                        }
                        if f.type == .text && f.label == "State" && !consumedState && !f.value.isEmpty {
                            addrTerritory = f.value
                            consumedState = true
                            continue
                        }
                        if f.type == .text && f.label == "Country" && !consumedCountry && !f.value.isEmpty {
                            addrCountry = f.value
                            consumedCountry = true
                            continue
                        }
                        if f.type == .tel && f.label == "Phone" && !consumedPhone && !f.value.isEmpty {
                            addrPhone = f.value
                            consumedPhone = true
                            continue
                        }
                    } else if f.type == .address {
                        guard !f.value.isEmpty || !f.region.isEmpty || !f.postal.isEmpty else { continue }
                        creds.append(.address(.init(
                            streetAddress: f.value.isEmpty ? nil : ASImportableEditableField(id: nil, fieldType: .string, value: f.value),
                            postalCode: f.postal.isEmpty ? nil : ASImportableEditableField(id: nil, fieldType: .string, value: f.postal),
                            city: f.region.isEmpty ? nil : ASImportableEditableField(id: nil, fieldType: .string, value: f.region),
                            territory: nil,
                            country: nil,
                            telephone: nil
                        )))
                        continue
                    }
                    guard !f.value.isEmpty else { continue }
                    if exportedProtectedPrimaryUsername,
                       !skippedProtectedPrimaryUsername,
                       let protField = protectedPrimaryUsernameField,
                       f.id == protField.id,
                       f.type == .password {
                        skippedProtectedPrimaryUsername = true
                        continue
                    }
                    // Match standard `.cxf` export (`F793`): protect `.url` custom fields that
                    // embed `user:pass@` authority credentials via Rust core's single rule.
                    let isProtectedUrl = f.type == .url && RustCryptoCore.urlHasEmbeddedUserinfo(f.value)
                    let ftype: ASImportableEditableField.FieldType =
                        (f.type.isSecret || isProtectedUrl)
                        ? .concealedString
                        : (f.type == .email ? .email : .string)
                    extraFields.append(ASImportableEditableField(id: nil, fieldType: ftype, value: f.value, label: f.label))
                }
                if isStructuredAddrSec
                    && (!addrStreet.isEmpty || !addrCity.isEmpty || !addrTerritory.isEmpty
                        || !addrCountry.isEmpty || !addrPostal.isEmpty || !addrPhone.isEmpty) {
                    creds.append(.address(.init(
                        streetAddress: addrStreet.isEmpty ? nil : ASImportableEditableField(id: nil, fieldType: .string, value: addrStreet),
                        postalCode: addrPostal.isEmpty ? nil : ASImportableEditableField(id: nil, fieldType: .string, value: addrPostal),
                        city: addrCity.isEmpty ? nil : ASImportableEditableField(id: nil, fieldType: .string, value: addrCity),
                        territory: addrTerritory.isEmpty ? nil : ASImportableEditableField(id: nil, fieldType: .string, value: addrTerritory),
                        country: addrCountry.isEmpty ? nil : ASImportableEditableField(id: nil, fieldType: .string, value: addrCountry),
                        telephone: addrPhone.isEmpty ? nil : ASImportableEditableField(id: nil, fieldType: .string, value: addrPhone)
                    )))
                }
                if !extraFields.isEmpty {
                    let isReservedSecName = trimmedSecName == "Keyfold Server"
                        || trimmedSecName == "Keyfold Database"
                        || trimmedSecName == "Keyfold API"
                        || trimmedSecName == "Keyfold Secure Note"
                    creds.append(.customFields(.init(
                        id: isReservedSecName ? Data("keyfold.user".utf8) : nil,
                        label: sec.name.isEmpty ? nil : sec.name,
                        fields: extraFields
                    )))
                }
            }

            if !item.notes.isEmpty {
                creds.append(.note(.init(content: ASImportableEditableField(id: nil, fieldType: .string, value: item.notes))))
            }

            // Preserve known Passkey created/last-used timestamps in system CXP exports (`F308`/`F1105`)
            // without falling back to `item.updatedAt` when a passkey's own timestamp is unknown.
            let itemCreatedDate: Date?
            let itemLastModifiedDate: Date?
            if item.passkeys.isEmpty {
                itemCreatedDate = item.updatedAt
                itemLastModifiedDate = item.updatedAt
            } else {
                let passkeyCreatedMs = item.passkeys.map(\.createdAtMs).filter { $0 >= 1000 }.min()
                let passkeyLastUsedMs = item.passkeys.map(\.lastUsedAtMs).filter { $0 >= 1000 }.max()
                itemCreatedDate = passkeyCreatedMs.map { Date(timeIntervalSince1970: Double($0) / 1000.0) }
                itemLastModifiedDate = passkeyLastUsedMs.map { Date(timeIntervalSince1970: Double($0) / 1000.0) }
            }
            // Export only an explicit UNSECTIONED user-imported `"Subtitle"` field (`R27`/`F574`),
            // preserving any `"Subtitle"` field inside a named custom section without duplicating it
            // into an unsectioned field on CXP roundtrip.
            let explicitSubtitle = item.sections
                .filter { $0.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
                .flatMap(\.fields)
                .first(where: { $0.type == .text && $0.label.caseInsensitiveCompare("Subtitle") == .orderedSame })
                .map { $0.value.trimmingCharacters(in: .whitespacesAndNewlines) }
                .flatMap { $0.isEmpty ? nil : $0 }
            let scope = urls.isEmpty ? nil : ASImportableCredentialScope(urls: urls)
            var importableItem = ASImportableItem(
                id: itemDataID,
                created: itemCreatedDate ?? item.updatedAt,
                lastModified: itemLastModifiedDate ?? item.updatedAt,
                title: item.title,
                subtitle: explicitSubtitle,
                favorite: item.isFavorite,
                scope: scope,
                credentials: creds
            )
            importableItem.created = itemCreatedDate
            importableItem.lastModified = itemLastModifiedDate
            importableItems.append(importableItem)
        }

        let collections: [ASImportableCollection] = vaults.compactMap { v in
            guard let linked = linkedByVault[v.id], !linked.isEmpty else { return nil }
            return ASImportableCollection(
                id: Data(v.id.uuidString.lowercased().utf8),
                created: v.createdAt,
                lastModified: v.updatedAt,
                title: v.name,
                subtitle: v.notes.isEmpty ? nil : v.notes,
                items: linked
            )
        }

        let account = ASImportableAccount(
            id: Data(profile.id.uuidString.lowercased().utf8),
            userName: profile.displayName,
            email: "",
            fullName: profile.displayName,
            collections: collections,
            items: importableItems
        )

        return ASExportedCredentialData(
            accounts: [account],
            formatVersion: .v1,
            exporterRelyingPartyIdentifier: "app.keyfold",
            exporterDisplayName: "Keyfold",
            timestamp: Date()
        )
    }

    private struct TotpExportEntry {
        let secret: Data
        let period: UInt16
        let digits: UInt16
        let algorithm: ASImportableCredential.TOTP.Algorithm
        let issuer: String?
        let account: String?
    }

    private static func parseTotpExportParamsAll(_ value: String) -> [TotpExportEntry]? {
        guard let entries = RustCryptoCore.parseExchangeOTPs(value) else { return nil }
        var output: [TotpExportEntry] = []
        for entry in entries {
            guard let secret = Data(base64URLFlexible: entry.secret) else { return nil }
            let algorithm: ASImportableCredential.TOTP.Algorithm = switch entry.algorithm {
            case .sha1: .sha1
            case .sha256: .sha256
            case .sha512: .sha512
            }
            output.append(TotpExportEntry(
                secret: secret, period: entry.period, digits: entry.digits, algorithm: algorithm,
                issuer: entry.issuer, account: entry.account
            ))
        }
        return output
    }
}

public extension Collection where Element == FieldSection {
    /// Returns the core-assigned protected primary username field inside these sections, if any
    /// (`F1127`/`F1131`/`F1141`).
    var protectedPrimaryUsernameField: ExtraField? {
        let sentinelID = RustMigrationCore.primaryProtectedUsernameFieldID
        return flatMap(\.fields).first(where: {
            $0.id == sentinelID
                && $0.type == .password
                && !$0.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        })
    }
}

public extension LoginItem {
    /// Returns the core-assigned protected primary username field when the item carries no
    /// visible `username` (`F1127`/`F1131`).
    var protectedPrimaryUsernameField: ExtraField? {
        guard username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return nil
        }
        return sections.protectedPrimaryUsernameField
    }
}
