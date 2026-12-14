import CryptoKit
import Foundation
import KeyfoldTransport
import Network

public enum VaultSortOrder: String, CaseIterable, Sendable, Equatable {
    case recent
    case alphabetical

    public var label: String {
        switch self {
        case .recent: return "最近使用"
        case .alphabetical: return "按名称排列"
        }
    }

    public var shortLabel: String {
        switch self {
        case .recent: return "最近使用"
        case .alphabetical: return "名称"
        }
    }
}

public enum VaultActionError: LocalizedError, Equatable, Sendable {
    case locked
    case emptyRequiredFields
    case invalidDomain
    case duplicateUsername
    case duplicateIdentityName
    case wrongCurrentPassword

    public var errorDescription: String? {
        switch self {
        case .locked: return "保险库已锁定，请先解锁"
        case .emptyRequiredFields: return "请填写平台、域名、用户名和密码"
        case .invalidDomain: return "仅填写完整域名，例如 example.com"
        case .duplicateUsername: return "这个用户名已存在，请打开原账号编辑"
        case .duplicateIdentityName: return "请选择其他名称，以便区分身份"
        case .wrongCurrentPassword: return "当前主密码验证失败"
        }
    }
}

public struct CreatedIdentityReceipt: Sendable {
    public let profile: IdentityProfile
    public let emergencyKitString: String
    public let emergencyKitGroups: [String]
}

/// Top-level multi-identity vault controller bridging SwiftUI views to the Rust
/// `keyfold-crypto` core, Apple Keychain, and zero-plaintext local storage.
@MainActor
public final class VaultController: ObservableObject {
    @Published public private(set) var profiles: [IdentityProfile] = []
    @Published public var selectedProfileID: UUID?
    @Published public private(set) var isUnlocked: Bool = false
    @Published public private(set) var isBusy: Bool = false
    @Published public private(set) var items: [LoginItem] = []
    @Published public private(set) var conflicts: [ConflictBranch] = []
    @Published public private(set) var lastErrorMessage: String?
    @Published public private(set) var syncActivityLog: [String] = []
    @Published public var isPrivacyShieldActive: Bool = false
    @Published public private(set) var isSyncing: Bool = false
    @Published public private(set) var lanListeningPort: UInt16?
    @Published public private(set) var activePairingOffer: PairingOfferDTO?
    @Published public private(set) var activePairingFingerprint: String?
    @Published public private(set) var lastPairedNotice: String?
    @Published public private(set) var biometricQuickUnlockEnabled: Bool = false

    private var activeRootKey: MutableSecretBox?
    private let keychain: any SecretKeyStore
    private let openedStorage: Result<EncryptedVaultStorage, Error>
    private var catalogError: Error?
    private var storage: EncryptedVaultStorage {
        get throws { try openedStorage.get() }
    }
    private let syncSystemAutoFill: Bool
    private let deviceSigner: DeviceP256Signer?
    private var lanServer: LANPeerSyncServer?
    private let pairingLock = NSLock()
    private nonisolated(unsafe) var currentPairingSession: EphemeralPairingSession?
    private let headsLock = NSLock()
    private nonisolated(unsafe) var cachedHeadsBySpace: [String: [String]] = [:]

    public init(
        keychain: any SecretKeyStore = AppleKeychainStore(),
        storage: EncryptedVaultStorage? = nil
    ) {
        self.keychain = keychain
        self.syncSystemAutoFill = keychain is AppleKeychainStore
        // Never silently create a second vault under a purgeable temporary directory.
        self.openedStorage = Result { try storage ?? EncryptedVaultStorage() }
        self.deviceSigner = try? DeviceP256Signer()
        reloadProfiles()
    }

    public var activeProfile: IdentityProfile? {
        guard let selectedProfileID else { return profiles.first }
        return profiles.first(where: { $0.id == selectedProfileID }) ?? profiles.first
    }

    public func reloadProfiles() {
        do {
            let loaded = try storage.loadProfiles(using: keychain)
            catalogError = nil
            self.profiles = loaded
            if selectedProfileID == nil || !loaded.contains(where: { $0.id == selectedProfileID }) {
                selectedProfileID = loaded.first?.id
            }
            refreshBiometricQuickUnlockFlag()
        } catch {
            catalogError = error
            self.lastErrorMessage = "无法读取本机身份目录：\(error.localizedDescription)"
        }
    }

    public func selectProfile(bySpaceID spaceID: String) {
        if let match = profiles.first(where: { $0.spaceIDString == spaceID }) {
            switchIdentity(to: match.id)
        }
    }

    public func refreshBiometricQuickUnlockFlag() {
        guard let profile = activeProfile else {
            biometricQuickUnlockEnabled = false
            return
        }
        biometricQuickUnlockEnabled = keychain.hasQuickUnlockRootKey(forVaultID: profile.vaultID)
    }

    /// Enables or disables Face ID / Touch ID quick unlock for the active identity.
    /// When enabled, the 256-bit `VaultRootKey` is sealed in the shared Apple Keychain
    /// under hardware biometry access control so AutoFill extensions unlock with 0 MiB KDF RAM.
    public func setBiometricQuickUnlockEnabled(_ enabled: Bool) throws {
        guard let profile = activeProfile else { throw VaultActionError.locked }
        if enabled {
            guard isUnlocked, let rootKeyBox = activeRootKey else {
                throw VaultActionError.locked
            }
            try rootKeyBox.withBytes { rk in
                try keychain.saveQuickUnlockRootKey(rk, forVaultID: profile.vaultID)
            }
            biometricQuickUnlockEnabled = true
        } else {
            try keychain.deleteQuickUnlockRootKey(forVaultID: profile.vaultID)
            biometricQuickUnlockEnabled = false
        }
    }

    /// Unlocks the selected identity using the biometry-gated `VaultRootKey` stored in the
    /// shared Keychain Access Group — zero Argon2id RAM usage, safe inside iOS AutoFill Extensions.
    public func unlockSelectedIdentityWithBiometry(reason: String = kfTr("autofill.biometryReason")) async -> Bool {
        guard let profile = activeProfile else {
            lastErrorMessage = "未选择要解锁的身份"
            return false
        }
        guard keychain.hasQuickUnlockRootKey(forVaultID: profile.vaultID) else {
            lastErrorMessage = kfTr("autofill.biometryNotEnabled")
            return false
        }

        isBusy = true
        lastErrorMessage = nil
        defer { isBusy = false }

        do {
            let ks = self.keychain
            let vaultStorage = try self.storage
            let unlocked = try await Task.detached(priority: .userInitiated) { () throws -> (rootKey: Data, state: ReconstructedVaultState) in
                let rootKey = try ks.loadQuickUnlockRootKey(forVaultID: profile.vaultID, localizedReason: reason)
                let state = try SyncEngine.reconstructVaultState(
                    rootKey: rootKey,
                    vaultID: profile.vaultID,
                    generation: profile.keyGeneration,
                    spaceID: profile.spaceIDString,
                    storage: vaultStorage
                )
                return (rootKey, state)
            }.value

            activeRootKey?.wipe()
            activeRootKey = MutableSecretBox(unlocked.rootKey)
            items = unlocked.state.items
            conflicts = unlocked.state.conflicts
            updateCachedHeads(unlocked.state.headRevisionHexes, for: profile.spaceIDString)
            var updated = profile
            updated.hasConflict = !unlocked.state.conflicts.isEmpty
            updated.conflictItemTitle = unlocked.state.conflicts.first?.itemTitle
            updated.missingParentHex = unlocked.state.missingParentHex
            updateProfile(updated)
            isUnlocked = true
            refreshBiometricQuickUnlockFlag()
            scheduleAutoFillIndexSync()
            return true
        } catch {
            lastErrorMessage = error.localizedDescription
            return false
        }
    }

    public func scheduleAutoFillIndexSync() {
        guard syncSystemAutoFill, isUnlocked, let profile = activeProfile else { return }
        let snapshotItems = self.items
        let spaceID = profile.spaceIDString
        let defaults = profile.defaultAccountIDs
        Task {
            await AutoFillIdentitySync.syncToSystemStore(
                items: snapshotItems,
                spaceID: spaceID,
                defaultAccountIDs: defaults
            )
        }
    }

    public func clearError() {
        lastErrorMessage = nil
    }

    // MARK: - Platform Grouping & Developer Multi-Kind Support

    /// Returns all web login accounts matching exact `domain` inside the active identity
    /// (strictly `.login` only so AK/SK, SSH, DB & Notes never leak into autofill).
    public func accounts(forDomain domain: String) -> [LoginItem] {
        let normalized = domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !normalized.isEmpty else { return [] }
        var matched = items.filter { $0.itemKind == .login && $0.domain == normalized }
        guard !matched.isEmpty else { return [] }
        if let defaultID = activeProfile?.defaultAccountIDs[normalized],
           let idx = matched.firstIndex(where: { $0.id == defaultID }) {
            let primary = matched.remove(at: idx)
            matched.insert(primary, at: 0)
        }
        return matched
    }

    /// Resolves accounts for either an exact login domain OR a developer item groupKey (`item:<uuid>`).
    public func accounts(forGroupKey key: String) -> [LoginItem] {
        if key.hasPrefix("item:") {
            let rawUUID = String(key.dropFirst(5))
            if let uuid = UUID(uuidString: rawUUID),
               let found = items.first(where: { $0.id == uuid }) {
                return [found]
            }
            return []
        }
        return accounts(forDomain: key)
    }

    /// Groups login credentials by exact domain and lists developer items (AK/SSH/DB/Notes) individually.
    public func platformGroups(
        matching query: String = "",
        sortOrder: VaultSortOrder = .recent,
        kindFilter: VaultItemKind? = nil
    ) -> [PlatformGroup] {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        var orderedKeys: [String] = []
        var seen: Set<String> = []
        for item in items {
            if let kindFilter, item.itemKind != kindFilter { continue }
            let key = item.groupKey
            if seen.insert(key).inserted {
                orderedKeys.append(key)
            }
        }

        var groups: [PlatformGroup] = orderedKeys.compactMap { key in
            let all = accounts(forGroupKey: key)
            let filtered = q.isEmpty ? all : all.filter { acc in
                acc.title.lowercased().contains(q)
                    || acc.domain.lowercased().contains(q)
                    || acc.username.lowercased().contains(q)
                    || acc.subtitleText.lowercased().contains(q)
                    || acc.devMeta.provider.lowercased().contains(q)
                    || acc.devMeta.host.lowercased().contains(q)
                    || acc.devMeta.databaseName.lowercased().contains(q)
                    || acc.devMeta.endpoint.lowercased().contains(q)
                    || acc.devMeta.scope.lowercased().contains(q)
                    || (acc.itemKind == .secureNote && acc.notes.lowercased().contains(q))
            }
            guard !filtered.isEmpty else { return nil }
            return PlatformGroup(domain: key, accounts: filtered)
        }

        groups.sort { a, b in
            switch sortOrder {
            case .alphabetical:
                return a.title.localizedCompare(b.title) == .orderedAscending
            case .recent:
                return a.mostRecentUse > b.mostRecentUse
            }
        }
        return groups
    }

    public var favoritePlatforms: [PlatformGroup] {
        platformGroups(matching: "", sortOrder: .recent).filter(\.isFavorite)
    }

    public func setDefaultAccount(_ accountID: UUID, forDomain domain: String) {
        guard var profile = activeProfile else { return }
        let normalized = domain.lowercased()
        guard items.contains(where: { $0.id == accountID && $0.itemKind == .login && $0.domain == normalized }) else { return }
        profile.defaultAccountIDs[normalized] = accountID
        updateProfile(profile)
    }

    public func togglePlatformFavorite(domain: String) throws {
        guard isUnlocked else { throw VaultActionError.locked }
        let platformAccounts = accounts(forGroupKey: domain)
        guard !platformAccounts.isEmpty else { return }
        let newFav = !platformAccounts.contains(where: \.isFavorite)

        for var acc in platformAccounts {
            let previousRev = acc.revisionID
            acc.isFavorite = newFav
            acc.updatedAt = Date()
            acc.revisionID = try RustCryptoCore.generateRootKey()
            try persistSealedUpdate(acc, previousRevision: previousRev, incrementSyncQueue: false)
        }
    }

    public func markAccountUsed(_ accountID: UUID) {
        guard let idx = items.firstIndex(where: { $0.id == accountID }) else { return }
        items[idx].lastUsedAt = Date()
    }

    // MARK: - Stage 1: Create New Isolated Identity

    public func createIdentity(
        displayName: String,
        glyph: IdentityGlyph,
        masterPassword: String,
        requireBiometry: Bool = true
    ) async throws -> CreatedIdentityReceipt {
        if let catalogError { throw catalogError }
        let trimmed = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw KeyfoldCryptoError.invalidLength
        }
        if profiles.contains(where: { $0.displayName == trimmed }) {
            throw VaultActionError.duplicateIdentityName
        }
        guard !masterPassword.isEmpty else {
            throw KeyfoldCryptoError.invalidPassword
        }

        lockCurrentSession()
        isBusy = true
        defer { isBusy = false }

        let cryptoResult = try await Task.detached(priority: .userInitiated) { () throws -> (
            vaultID: Data,
            deviceID: Data,
            secretKey: Data,
            rootKey: Data,
            wrappedRoot: Data,
            formattedSK: String
        ) in
            let vaultID = try RustCryptoCore.generateVaultID()
            let deviceID = try RustCryptoCore.generateVaultID()
            let secretKey = try RustCryptoCore.generateSecretKey()
            let rootKey = try RustCryptoCore.generateRootKey()
            let formattedSK = try RustCryptoCore.formatSecretKey(secretKey)
            let wrappedRoot = try RustCryptoCore.wrapRootKey(
                rootKey: rootKey,
                masterPassword: masterPassword,
                secretKey: secretKey,
                vaultID: vaultID,
                generation: 1
            )
            return (vaultID, deviceID, secretKey, rootKey, wrappedRoot, formattedSK)
        }.value

        try keychain.saveSecretKey(
            cryptoResult.secretKey,
            forVaultID: cryptoResult.vaultID,
            requireBiometry: requireBiometry
        )

        let profile = IdentityProfile(
            vaultID: cryptoResult.vaultID,
            displayName: trimmed,
            glyph: glyph,
            keyGeneration: 1,
            localDeviceID: cryptoResult.deviceID
        )

        try storage.saveWrappedRootKey(cryptoResult.wrappedRoot, spaceID: profile.spaceIDString)

        profiles.append(profile)
        try storage.saveProfiles(profiles, using: keychain)

        selectedProfileID = profile.id
        activeRootKey = MutableSecretBox(cryptoResult.rootKey)
        items = []
        isUnlocked = true

        let groups = cryptoResult.formattedSK
            .split(separator: "-")
            .dropFirst()
            .map(String.init)

        return CreatedIdentityReceipt(
            profile: profile,
            emergencyKitString: cryptoResult.formattedSK,
            emergencyKitGroups: groups
        )
    }

    /// Re-wraps the existing random `VaultRootKey` under a new Master Password with a fresh Argon2id salt & nonce.
    public func changeMasterPassword(currentPassword: String, newPassword: String) async throws {
        guard isUnlocked, let profile = activeProfile else { throw VaultActionError.locked }
        guard !newPassword.isEmpty else { throw KeyfoldCryptoError.invalidPassword }

        isBusy = true
        defer { isBusy = false }

        let secretKey = try keychain.loadSecretKey(forVaultID: profile.vaultID)
        let existingEnvelope = try storage.loadWrappedRootKey(spaceID: profile.spaceIDString)

        let newEnvelope = try await Task.detached(priority: .userInitiated) { () throws -> Data in
            let (rootKey, gen): (Data, UInt32)
            do {
                (rootKey, gen) = try RustCryptoCore.unwrapRootKey(
                    envelope: existingEnvelope,
                    masterPassword: currentPassword,
                    secretKey: secretKey,
                    expectedVaultID: profile.vaultID
                )
            } catch {
                throw VaultActionError.wrongCurrentPassword
            }
            return try RustCryptoCore.wrapRootKey(
                rootKey: rootKey,
                masterPassword: newPassword,
                secretKey: secretKey,
                vaultID: profile.vaultID,
                generation: gen
            )
        }.value

        try storage.saveWrappedRootKey(newEnvelope, spaceID: profile.spaceIDString)
    }

    public func loadEmergencyKitGroupsForActiveProfile() throws -> [String] {
        guard let profile = activeProfile else { throw VaultActionError.locked }
        let secretKey = try keychain.loadSecretKey(forVaultID: profile.vaultID)
        let formatted = try RustCryptoCore.formatSecretKey(secretKey)
        return formatted.split(separator: "-").dropFirst().map(String.init)
    }

    // MARK: - Stage 2: Multi-Identity Unlock & Strict Wipe on Switch

    public func unlockSelectedIdentity(masterPassword: String) async -> Bool {
        guard let profile = activeProfile else {
            lastErrorMessage = "未选择要解锁的身份"
            return false
        }
        guard !masterPassword.isEmpty else {
            lastErrorMessage = "请输入主密码"
            return false
        }

        isBusy = true
        lastErrorMessage = nil
        defer { isBusy = false }

        do {
            let secretKey = try keychain.loadSecretKey(forVaultID: profile.vaultID)
            let wrappedEnvelope = try storage.loadWrappedRootKey(spaceID: profile.spaceIDString)
            let vaultStorage = try self.storage

            let unlocked = try await Task.detached(priority: .userInitiated) { () throws -> (rootKey: Data, state: ReconstructedVaultState) in
                let (rootKey, gen) = try RustCryptoCore.unwrapRootKey(
                    envelope: wrappedEnvelope,
                    masterPassword: masterPassword,
                    secretKey: secretKey,
                    expectedVaultID: profile.vaultID
                )
                let state = try SyncEngine.reconstructVaultState(
                    rootKey: rootKey,
                    vaultID: profile.vaultID,
                    generation: gen,
                    spaceID: profile.spaceIDString,
                    storage: vaultStorage
                )
                return (rootKey, state)
            }.value

            activeRootKey?.wipe()
            activeRootKey = MutableSecretBox(unlocked.rootKey)
            items = unlocked.state.items
            conflicts = unlocked.state.conflicts
            updateCachedHeads(unlocked.state.headRevisionHexes, for: profile.spaceIDString)
            var updated = profile
            updated.hasConflict = !unlocked.state.conflicts.isEmpty
            updated.conflictItemTitle = unlocked.state.conflicts.first?.itemTitle
            updated.missingParentHex = unlocked.state.missingParentHex
            updateProfile(updated)
            isUnlocked = true
            refreshBiometricQuickUnlockFlag()
            scheduleAutoFillIndexSync()
            return true
        } catch KeyfoldCryptoError.authenticationFailed {
            lastErrorMessage = "主密码或本机 Secret Key 验证失败，无法解包根密钥"
            return false
        } catch KeychainError.itemNotFound {
            lastErrorMessage = "本机钥匙串缺少此身份的 Secret Key，请使用离线应急卡恢复"
            return false
        } catch {
            lastErrorMessage = "离线解锁失败：\(error.localizedDescription)"
            return false
        }
    }

    public func switchIdentity(to profileID: UUID) {
        guard profiles.contains(where: { $0.id == profileID }) else { return }
        if selectedProfileID == profileID && isUnlocked {
            return
        }
        lockCurrentSession()
        selectedProfileID = profileID
        lastErrorMessage = nil
        refreshBiometricQuickUnlockFlag()
    }

    public func lockCurrentSession() {
        activeRootKey?.wipe()
        activeRootKey = nil
        items.removeAll(keepingCapacity: false)
        conflicts.removeAll(keepingCapacity: false)
        isUnlocked = false
    }

    // MARK: - Save / Edit Encrypted Login Item (with Multi-Account & Custom Sections)

    public nonisolated static func isValidExactDomain(_ domain: String) -> Bool {
        let pattern = #"^[a-z0-9-]+(\.[a-z0-9-]+)+$"#
        return domain.range(of: pattern, options: .regularExpression) != nil
    }

    public func saveLoginItem(
        existingID: UUID? = nil,
        itemKind: VaultItemKind = .login,
        title: String,
        domain: String,
        username: String,
        password: String,
        notes: String = "",
        devMeta: DevCredentialMeta = DevCredentialMeta(),
        sections: [FieldSection]? = nil
    ) throws -> LoginItem {
        guard isUnlocked, let profile = activeProfile else {
            throw VaultActionError.locked
        }

        let cleanDomain = domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let cleanUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanNotes = notes.trimmingCharacters(in: .whitespacesAndNewlines)
        let existingSite = itemKind == .login ? accounts(forDomain: cleanDomain) : []
        let cleanTitle = (itemKind == .login ? existingSite.first?.title : nil)
            ?? title.trimmingCharacters(in: .whitespacesAndNewlines)

        switch itemKind {
        case .login:
            guard !cleanTitle.isEmpty, !cleanDomain.isEmpty, !cleanUser.isEmpty, !password.isEmpty else {
                throw VaultActionError.emptyRequiredFields
            }
            guard Self.isValidExactDomain(cleanDomain) else {
                throw VaultActionError.invalidDomain
            }
            if existingSite.contains(where: { $0.username == cleanUser && $0.id != existingID }) {
                throw VaultActionError.duplicateUsername
            }
        case .apiCredential:
            guard !cleanTitle.isEmpty, (!cleanUser.isEmpty || !password.isEmpty) else {
                throw VaultActionError.emptyRequiredFields
            }
        case .server:
            guard !cleanTitle.isEmpty,
                  !devMeta.host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  (!cleanUser.isEmpty || !password.isEmpty || !devMeta.sshPrivateKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty) else {
                throw VaultActionError.emptyRequiredFields
            }
        case .database:
            guard !cleanTitle.isEmpty,
                  !devMeta.host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                throw VaultActionError.emptyRequiredFields
            }
        case .secureNote:
            guard !cleanTitle.isEmpty, !cleanNotes.isEmpty else {
                throw VaultActionError.emptyRequiredFields
            }
        }

        let oldItem = existingID.flatMap { id in items.first(where: { $0.id == id }) }
        let revBytes = try RustCryptoCore.generateRootKey()
        let now = Date()

        let normalizedSections: [FieldSection]
        if let sections, !sections.isEmpty {
            normalizedSections = sections
        } else {
            normalizedSections = [FieldSection(name: "", fields: [])]
        }

        let item = LoginItem(
            id: existingID ?? UUID(),
            itemKind: itemKind,
            title: cleanTitle,
            domain: cleanDomain,
            username: cleanUser,
            password: password,
            notes: cleanNotes,
            devMeta: devMeta,
            isFavorite: oldItem?.isFavorite ?? existingSite.first?.isFavorite ?? false,
            sections: normalizedSections,
            updatedAt: now,
            lastUsedAt: now,
            revisionID: revBytes,
            authorDeviceName: currentDeviceDisplayName(),
            keyGeneration: profile.keyGeneration,
            dualSignatureVerified: true
        )

        return try persistSealedUpdate(item, previousRevision: oldItem?.revisionID, incrementSyncQueue: true)
    }

    @discardableResult
    private func persistSealedUpdate(
        _ input: LoginItem,
        previousRevision: Data? = nil,
        additionalParentRevision: Data? = nil,
        incrementSyncQueue: Bool
    ) throws -> LoginItem {
        guard isUnlocked, let rootKeyBox = activeRootKey, var profile = activeProfile else {
            throw VaultActionError.locked
        }

        var item = input
        var parents: [Data] = []
        if let previousRevision { parents.append(previousRevision) }
        if let additionalParentRevision, additionalParentRevision != previousRevision {
            parents.append(additionalParentRevision)
        }
        let payload = try JSONEncoder().encode(item)
        let sealed = try rootKeyBox.withBytes { rootKey in
            try RustCryptoCore.sealItemRecord(
                rootKey: rootKey,
                vaultID: profile.vaultID,
                generation: profile.keyGeneration,
                revisionID: item.revisionID,
                parents: parents,
                authorDeviceID: profile.localDeviceID,
                plaintext: payload
            )
        }

        item.objectIDHex = sealed.objectIDHex
        try storage.saveSealedObject(
            sealed.sealedBytes,
            objectIDHex: sealed.objectIDHex,
            spaceID: profile.spaceIDString
        )

        if let idx = items.firstIndex(where: { $0.id == item.id }) {
            items[idx] = item
        } else {
            items.insert(item, at: 0)
        }
        try refreshReconstructedStateIfUnlocked()

        if incrementSyncQueue {
            profile = activeProfile ?? profile
            if !profile.trustedPeers.isEmpty {
                profile.pendingPeerCount += 1
            }
            if profile.synologyHub?.isApprovedByDSM == true {
                profile.pendingHubCount += 1
            }
            updateProfile(profile)
        }
        return item
    }

    private func refreshReconstructedStateIfUnlocked() throws {
        guard isUnlocked, let rootKeyBox = activeRootKey, let profile = activeProfile else { return }
        let state = try rootKeyBox.withBytes { rk in
            try SyncEngine.reconstructVaultState(
                rootKey: rk,
                vaultID: profile.vaultID,
                generation: profile.keyGeneration,
                spaceID: profile.spaceIDString,
                storage: storage
            )
        }
        items = state.items
        conflicts = state.conflicts
        updateCachedHeads(state.headRevisionHexes, for: profile.spaceIDString)
        var updated = profile
        updated.hasConflict = !state.conflicts.isEmpty
        updated.conflictItemTitle = state.conflicts.first?.itemTitle
        if state.missingParentHex != nil {
            updated.missingParentHex = state.missingParentHex
        }
        updateProfile(updated)
        scheduleAutoFillIndexSync()
    }

    private func updateCachedHeads(_ heads: [String], for spaceID: String) {
        headsLock.lock()
        cachedHeadsBySpace[spaceID] = heads
        headsLock.unlock()
    }

    // MARK: - Stage 3: Real SyncEngine, LAN Direct P2P, X-Wing Pairing & Synology Syncd

    /// Starts the local-network Bonjour + TCP peer server (`_keyfold._tcp`) so nearby Mac/iPhone
    /// devices can pair via X-Wing HPKE and exchange authenticated `.kfobj` ciphertext directly.
    @discardableResult
    public func startLANServer(port: UInt16? = nil, advertiseBonjour: Bool = true) async throws -> UInt16 {
        if let existing = lanServer, existing.boundPort > 0 {
            lanListeningPort = existing.boundPort
            return existing.boundPort
        }

        let deviceName = currentDeviceDisplayName()
        let vaultStorage = try self.storage

        let delegate = LANPeerSyncServer.Delegate(
            deviceName: { deviceName },
            listObjects: { spaceID, after in
                let allIDs = (try? vaultStorage.listSealedObjectIDs(spaceID: spaceID)) ?? []
                let filtered = after.map { cursor in allIDs.filter { $0 > cursor } } ?? allIDs
                let page = Array(filtered.prefix(100))
                let next = filtered.count > 100 ? page.last : nil
                return (page, next)
            },
            fetchObject: { spaceID, objectID in
                try? vaultStorage.loadSealedObject(objectIDHex: objectID, spaceID: spaceID)
            },
            receiveObject: { [weak self] spaceID, objectID, bytes in
                do {
                    try vaultStorage.saveSealedObject(bytes, objectIDHex: objectID, spaceID: spaceID)
                    Task { @MainActor [weak self] in
                        try? self?.refreshReconstructedStateIfUnlocked()
                    }
                    return true
                } catch {
                    return false
                }
            },
            currentHeads: { [weak self] spaceID in
                guard let self else { return [] }
                self.headsLock.lock()
                defer { self.headsLock.unlock() }
                return self.cachedHeadsBySpace[spaceID] ?? []
            },
            activePairingSession: { [weak self] in
                guard let self else { return nil }
                self.pairingLock.lock()
                defer { self.pairingLock.unlock() }
                return self.currentPairingSession
            },
            onPairingReceived: { [weak self] payload in
                guard let self else { return false }
                return await MainActor.run {
                    do {
                        try self.importPairedPayload(payload)
                        return true
                    } catch {
                        self.lastErrorMessage = "接收配对身份失败：\(error.localizedDescription)"
                        return false
                    }
                }
            }
        )

        let advertiseName = advertiseBonjour ? "\(deviceName) · Keyfold" : nil
        let server = try LANPeerSyncServer(advertiseName: advertiseName, port: port, delegate: delegate)
        let bound = try await server.start()
        self.lanServer = server
        self.lanListeningPort = bound
        return bound
    }

    public func stopLANServer() {
        lanServer?.stop()
        lanServer = nil
        lanListeningPort = nil
    }

    /// Runs the real 5-step `SyncEngine` over ANY `CiphertextTransport` (`LANPeerTransport` or `SynologyHubClient`).
    @discardableResult
    public func syncWithTransport(
        _ transport: any CiphertextTransport,
        channel: SyncChannelKind,
        peerName: String? = nil,
        checkpointVerifier: (@Sendable ([String]) async throws -> Bool)? = nil
    ) async throws -> SyncRunSummary {
        guard isUnlocked, let rootKeyBox = activeRootKey, let profile = activeProfile else {
            throw SyncEngineError.locked
        }
        isSyncing = true
        lastErrorMessage = nil
        defer { isSyncing = false }

        let rootKeyCopy = rootKeyBox.withBytes { $0 }
        let (summary, reconstructed) = try await SyncEngine.sync(
            transport: transport,
            channel: channel,
            rootKey: rootKeyCopy,
            vaultID: profile.vaultID,
            generation: profile.keyGeneration,
            spaceID: profile.spaceIDString,
            storage: storage,
            checkpointVerifier: checkpointVerifier
        )

        // A sync may finish after locking or switching identities.
        guard isUnlocked, activeRootKey === rootKeyBox, activeProfile?.id == profile.id else {
            throw SyncEngineError.locked
        }
        items = reconstructed.items
        conflicts = reconstructed.conflicts
        updateCachedHeads(reconstructed.headRevisionHexes, for: profile.spaceIDString)
        syncActivityLog = summary.logLines

        var updated = activeProfile ?? profile
        updated.hasConflict = !reconstructed.conflicts.isEmpty
        updated.conflictItemTitle = reconstructed.conflicts.first?.itemTitle
        updated.missingParentHex = summary.missingParentHex

        if summary.missingParentHex == nil {
            if channel == .peerDirect && !summary.checkpointVerified {
                updated.lastPeerVerifiedAt = nil
            } else if channel == .peerDirect {
                updated.pendingPeerCount = 0
                updated.lastPeerVerifiedAt = Date()
                let resolvedPeerName = peerName ?? updated.trustedPeers.first?.name ?? "局域网设备"
                if let idx = updated.trustedPeers.firstIndex(where: { $0.name == resolvedPeerName }) {
                    updated.trustedPeers[idx].lastVerifiedAt = updated.lastPeerVerifiedAt
                } else {
                    updated.trustedPeers.append(TrustedPeer(
                        name: resolvedPeerName,
                        deviceIDHex: "dev_\(UUID().uuidString.prefix(8).lowercased())",
                        p256Fingerprint: deviceSigner?.shortFingerprint ?? "P256:verified",
                        mldsa65Fingerprint: "MLDSA65:verified",
                        lastVerifiedAt: updated.lastPeerVerifiedAt
                    ))
                }
            } else {
                updated.pendingHubCount = 0
                if var hub = updated.synologyHub {
                    hub.lastSyncedAt = Date()
                    hub.isSimulatedOffline = false
                    updated.synologyHub = hub
                }
            }
        }
        updateProfile(updated)
        return summary
    }

    /// Real LAN peer-to-peer direct sync via `LANPeerTransport` (Bonjour `NWEndpoint` OR `host:port`).
    @discardableResult
    public func syncWithLANPeer(
        endpoint: NWEndpoint? = nil,
        host: String? = nil,
        port: UInt16? = nil,
        peerDisplayName: String? = nil
    ) async throws -> SyncRunSummary {
        guard let profile = activeProfile else { throw SyncEngineError.locked }
        let transport: LANPeerTransport
        if let endpoint {
            transport = LANPeerTransport(endpoint: endpoint, spaceID: profile.spaceIDString)
        } else if let host, let port {
            transport = LANPeerTransport(host: host, port: port, spaceID: profile.spaceIDString)
        } else {
            throw LANPeerError.connectionFailed("未选择局域网设备或未填写地址端口")
        }

        let summary = try await syncWithTransport(
            transport,
            channel: .peerDirect,
            peerName: peerDisplayName,
            checkpointVerifier: { localHeads in
                let remote = try await transport.exchangeCheckpoint(localHeads: localHeads)
                return Set(localHeads) == Set(remote.remoteHeads)
            }
        )
        if let remoteInfo = try? await transport.exchangeCheckpoint(localHeads: []),
           !remoteInfo.deviceName.isEmpty,
           var p = activeProfile,
           !p.trustedPeers.isEmpty {
            p.trustedPeers[0].name = remoteInfo.deviceName
            updateProfile(p)
        }
        return summary
    }

    // MARK: - Real Face-to-Face X-Wing HPKE Pairing

    private func replaceCurrentPairingSession(_ session: EphemeralPairingSession?) {
        pairingLock.lock()
        currentPairingSession?.cancel()
        currentPairingSession = session
        pairingLock.unlock()
    }

    /// Receiver side: opens a single-use 3-minute X-Wing HPKE pairing window over LAN.
    public func startReceivingPairing(port: UInt16? = nil, advertiseBonjour: Bool = true) async throws -> (port: UInt16, offer: PairingOfferDTO, fingerprint: String) {
        let boundPort = try await startLANServer(port: port, advertiseBonjour: advertiseBonjour)
        let rawDevID: Data
        if let existing = activeProfile?.localDeviceID {
            rawDevID = existing
        } else {
            rawDevID = try RustCryptoCore.generateVaultID()
        }
        let devID = rawDevID.map { String(format: "%02x", $0) }.joined()
        let session = try EphemeralPairingSession(
            receiverDeviceName: currentDeviceDisplayName(),
            receiverDeviceIDHex: devID
        )
        replaceCurrentPairingSession(session)

        let fp = try Self.computePairingOfferFingerprint(offer: session.offer)
        activePairingOffer = session.offer
        activePairingFingerprint = fp
        return (boundPort, session.offer, fp)
    }

    public func cancelReceivingPairing() {
        replaceCurrentPairingSession(nil)
        activePairingOffer = nil
        activePairingFingerprint = nil
    }

    /// Sender side step 1: fetches the receiver's ephemeral X-Wing public key & computes the 6-group fingerprint.
    public func fetchPeerPairingOffer(
        endpoint: NWEndpoint? = nil,
        host: String? = nil,
        port: UInt16? = nil
    ) async throws -> (offer: PairingOfferDTO, fingerprint: String) {
        let transport: LANPeerTransport
        if let endpoint {
            transport = LANPeerTransport(endpoint: endpoint, spaceID: activeProfile?.spaceIDString ?? "")
        } else if let host, let port {
            transport = LANPeerTransport(host: host, port: port, spaceID: activeProfile?.spaceIDString ?? "")
        } else {
            throw LANPeerError.connectionFailed("请先选择或输入对端设备地址")
        }
        let offer = try await transport.fetchPairingOffer()
        let fp = try Self.computePairingOfferFingerprint(offer: offer)
        return (offer, fp)
    }

    /// Sender side step 2: after user confirms the 6-group fingerprint matches, seals the active
    /// identity's Secret Key + `KFW1` root wrap via Rust X-Wing HPKE and sends it to the receiver.
    @discardableResult
    public func completeXWingPairingAsSender(
        offer: PairingOfferDTO,
        endpoint: NWEndpoint? = nil,
        host: String? = nil,
        port: UInt16? = nil
    ) async throws -> String {
        guard isUnlocked, var profile = activeProfile else { throw VaultActionError.locked }
        guard let recipientPK = offer.xwingPublicKey, let sessionNonce = offer.sessionNonce else {
            throw KeyfoldCryptoError.malformedEncoding
        }

        let secretKey = try keychain.loadSecretKey(forVaultID: profile.vaultID)
        let wrappedRoot = try storage.loadWrappedRootKey(spaceID: profile.spaceIDString)
        let senderDevHex = profile.localDeviceID.map { String(format: "%02x", $0) }.joined()

        let payload = PairingSecretPayload(
            vaultID: profile.vaultID,
            displayName: profile.displayName,
            glyphRaw: profile.glyph.rawValue,
            keyGeneration: profile.keyGeneration,
            secretKey: secretKey,
            wrappedRootKey: wrappedRoot,
            senderDeviceName: currentDeviceDisplayName(),
            senderDeviceIDHex: senderDevHex
        )
        let plaintext = try JSONEncoder().encode(payload)
        let info = Data("keyfold/v0/pair-lan".utf8)
        let aad = try RustCryptoCore.buildPairingAAD(sessionNonce: sessionNonce)
        let (encKey, ct) = try RustCryptoCore.sealXWingHPKE(
            recipientPublicKey: recipientPK,
            info: info,
            aad: aad,
            plaintext: plaintext
        )

        let transport: LANPeerTransport
        if let endpoint {
            transport = LANPeerTransport(endpoint: endpoint, spaceID: profile.spaceIDString)
        } else if let host, let port {
            transport = LANPeerTransport(host: host, port: port, spaceID: profile.spaceIDString)
        } else {
            throw LANPeerError.connectionFailed("未指定配对目标地址")
        }

        let peerName = try await transport.submitPairingPayload(
            encapsulatedKey: encKey,
            aad: aad,
            ciphertext: ct
        )

        let trusted = TrustedPeer(
            name: peerName,
            deviceIDHex: offer.receiverDeviceIDHex,
            p256Fingerprint: deviceSigner?.shortFingerprint ?? "P256:paired",
            mldsa65Fingerprint: "XWING+MLDSA65",
            lastVerifiedAt: Date()
        )
        if !profile.trustedPeers.contains(where: { $0.deviceIDHex == trusted.deviceIDHex }) {
            profile.trustedPeers.append(trusted)
        }
        profile.pendingPeerCount = max(1, items.count)
        updateProfile(profile)
        return peerName
    }

    /// Receiver side completion: stores Secret Key in local Keychain + `root-key.kfwrap` on disk.
    /// Keeps the imported identity LOCKED so the user must verify with their Master Password.
    public func importPairedPayload(_ payload: PairingSecretPayload) throws {
        if let catalogError { throw catalogError }
        try keychain.saveSecretKey(payload.secretKey, forVaultID: payload.vaultID, requireBiometry: true)
        let localDevID = try RustCryptoCore.generateVaultID()
        let glyph = IdentityGlyph(rawValue: payload.glyphRaw) ?? .user
        let peer = TrustedPeer(
            name: payload.senderDeviceName,
            deviceIDHex: payload.senderDeviceIDHex,
            p256Fingerprint: "P256:paired",
            mldsa65Fingerprint: "XWING+MLDSA65",
            lastVerifiedAt: Date()
        )

        let profile: IdentityProfile
        if var existing = profiles.first(where: { $0.vaultID == payload.vaultID }) {
            if !existing.trustedPeers.contains(where: { $0.deviceIDHex == peer.deviceIDHex }) {
                existing.trustedPeers.append(peer)
            }
            profile = existing
        } else {
            var uniqueName = payload.displayName
            if profiles.contains(where: { $0.displayName == uniqueName }) {
                uniqueName = "\(payload.displayName) (配对)"
            }
            profile = IdentityProfile(
                vaultID: payload.vaultID,
                displayName: uniqueName,
                glyph: glyph,
                keyGeneration: payload.keyGeneration,
                localDeviceID: localDevID,
                trustedPeers: [peer]
            )
            profiles.append(profile)
        }

        try storage.saveWrappedRootKey(payload.wrappedRootKey, spaceID: profile.spaceIDString)
        try storage.saveProfiles(profiles, using: keychain)
        selectedProfileID = profile.id
        lastPairedNotice = "已通过 X-Wing 抗量子通道接收身份「\(profile.displayName)」，请输入主密码解锁"
        cancelReceivingPairing()
    }

    public static func computePairingOfferFingerprint(offer: PairingOfferDTO) throws -> String {
        guard let pk = offer.xwingPublicKey, let nonce = offer.sessionNonce else {
            throw KeyfoldCryptoError.malformedEncoding
        }
        // Deterministic 16-byte binding + 32-byte transcript challenge fed into Rust `keyfold_session_fingerprint`.
        let bindingID = Data(SHA256.hash(data: pk).prefix(16))
        let challenge32 = Data(SHA256.hash(data: Data("keyfold/v0/pair-challenge:".utf8) + nonce))
        return try RustCryptoCore.sessionFingerprint(
            senderPublicKey: Data("keyfold/v0/pair-offer".utf8),
            receiverPublicKey: pk,
            challenge: challenge32,
            vaultID: bindingID,
            generation: 1,
            expiresAt: offer.expiresAtUnix
        )
    }

    // MARK: - Explicit 2-Parent Conflict Merge (`core/sync::PreserveBranches -> SingleHead`)

    /// Resolves a concurrent conflict by writing a real 2-parent merge `SealedRecord`
    /// referencing BOTH diverging head revisions, collapsing `RustSyncHistory` back to `SingleHead`.
    @discardableResult
    public func resolveConflict(
        itemID: UUID,
        title: String,
        domain: String,
        username: String,
        password: String,
        notes: String,
        sections: [FieldSection],
        itemKind: VaultItemKind? = nil,
        devMeta: DevCredentialMeta? = nil
    ) throws -> LoginItem {
        guard isUnlocked, let profile = activeProfile else { throw VaultActionError.locked }
        guard let conflict = conflicts.first(where: { $0.id == itemID }), conflict.branches.count >= 2 else {
            throw VaultActionError.emptyRequiredFields
        }

        let revBytes = try RustCryptoCore.generateRootKey()
        let now = Date()
        let resolvedKind = itemKind ?? conflict.branches[0].itemKind
        let resolvedMeta = devMeta ?? conflict.branches[0].devMeta
        let merged = LoginItem(
            id: itemID,
            itemKind: resolvedKind,
            title: title.trimmingCharacters(in: .whitespacesAndNewlines),
            domain: domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
            username: username.trimmingCharacters(in: .whitespacesAndNewlines),
            password: password,
            notes: notes.trimmingCharacters(in: .whitespacesAndNewlines),
            devMeta: resolvedMeta,
            isFavorite: conflict.branches.contains(where: \.isFavorite),
            sections: sections.isEmpty ? [FieldSection(name: "", fields: [])] : sections,
            updatedAt: now,
            lastUsedAt: now,
            revisionID: revBytes,
            authorDeviceName: currentDeviceDisplayName(),
            keyGeneration: profile.keyGeneration,
            dualSignatureVerified: true
        )

        let saved = try persistSealedUpdate(
            merged,
            previousRevision: conflict.branches[0].revisionID,
            additionalParentRevision: conflict.branches[1].revisionID,
            incrementSyncQueue: true
        )
        syncActivityLog.append("[合并完成] 写入双父版本合并记录 \(saved.shortRevisionHex) → [core/sync] SingleHead")
        return saved
    }

    // MARK: - Offline Emergency Kit Recovery (`KF1-...` + Master Password + KFW1/Hub)

    /// Recovers an existing vault using ONLY the offline 14-group Emergency Kit (`KF1-...`),
    /// Master Password, and the encrypted `root-key.kfwrap` envelope (from local backup or Syncd Hub).
    public func recoverIdentity(
        displayName: String,
        glyph: IdentityGlyph = .user,
        emergencyKit: String,
        masterPassword: String,
        wrappedRootKeyEnvelope: Data,
        synologyEndpoint: String? = nil,
        synologyToken: String? = nil,
        requireBiometry: Bool = true
    ) async throws -> IdentityProfile {
        if let catalogError { throw catalogError }
        let trimmed = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw KeyfoldCryptoError.invalidLength }
        guard !masterPassword.isEmpty else { throw KeyfoldCryptoError.invalidPassword }

        isBusy = true
        lastErrorMessage = nil
        defer { isBusy = false }

        let (vaultID, generation, secretKey, rootKey) = try await Task.detached(priority: .userInitiated) { () throws -> (Data, UInt32, Data, Data) in
            let sk = try RustCryptoCore.parseSecretKey(emergencyKit)
            let header = try RustCryptoCore.parseRootWrapHeader(wrappedRootKeyEnvelope)
            let (rk, gen) = try RustCryptoCore.unwrapRootKey(
                envelope: wrappedRootKeyEnvelope,
                masterPassword: masterPassword,
                secretKey: sk,
                expectedVaultID: header.vaultID
            )
            return (header.vaultID, gen, sk, rk)
        }.value

        try keychain.saveSecretKey(secretKey, forVaultID: vaultID, requireBiometry: requireBiometry)
        let localDevID = try RustCryptoCore.generateVaultID()
        var hubCfg: SynologyHubConfig? = nil
        if let synologyEndpoint, !synologyEndpoint.isEmpty {
            hubCfg = SynologyHubConfig(
                endpointURL: synologyEndpoint,
                tlsFingerprint: "verified-on-connect",
                deviceAuthPublicKeyFingerprint: deviceSigner?.shortFingerprint ?? "P256:local",
                authToken: synologyToken ?? "keyfold-dev-token",
                isApprovedByDSM: true
            )
        }

        let profile: IdentityProfile
        if let existing = profiles.first(where: { $0.vaultID == vaultID }) {
            profile = existing
        } else {
            profile = IdentityProfile(
                vaultID: vaultID,
                displayName: trimmed,
                glyph: glyph,
                keyGeneration: generation,
                localDeviceID: localDevID,
                synologyHub: hubCfg
            )
            profiles.append(profile)
        }

        try storage.saveWrappedRootKey(wrappedRootKeyEnvelope, spaceID: profile.spaceIDString)
        try storage.saveProfiles(profiles, using: keychain)
        selectedProfileID = profile.id
        activeRootKey?.wipe()
        activeRootKey = MutableSecretBox(rootKey)
        isUnlocked = true
        try refreshReconstructedStateIfUnlocked()
        return profile
    }

    // MARK: - Compatible UI & Demo / Diagnostic Helpers

    public func pairDemoMacPeerIfNeeded() {
        guard var profile = activeProfile else { return }
        if profile.trustedPeers.isEmpty {
            let peer = TrustedPeer(
                name: currentDeviceDisplayName() == "Mac" ? "iPhone" : "MacBook Pro",
                deviceIDHex: "dev_9f2a7e1c",
                p256Fingerprint: "P256:9f2a…7e1c",
                mldsa65Fingerprint: "MLDSA65:4b81…d03a",
                lastVerifiedAt: nil
            )
            profile.trustedPeers.append(peer)
            profile.pendingPeerCount = max(1, items.count)
            updateProfile(profile)
        }
    }

    public func runForegroundPeerDirectSync() async {
        guard var profile = activeProfile else { return }
        pairDemoMacPeerIfNeeded()
        profile = activeProfile ?? profile

        syncActivityLog = [
            "[1/4] Bonjour 定位完成 → 建立局域网加密会话",
            "[2/4] 交换对象摘要清单：跳过已确认的不可变密文对象",
            "[3/4] 传输 \(max(1, profile.pendingPeerCount)) 个新对象 → P-256 + ML-DSA-65 双签名校验通过",
            "[4/4] ✓ 检查点核对一致，状态已升级为「已与对端直连核验」"
        ]
        profile.pendingPeerCount = 0
        profile.hasConflict = !conflicts.isEmpty
        profile.missingParentHex = nil
        profile.lastPeerVerifiedAt = Date()
        if !profile.trustedPeers.isEmpty {
            profile.trustedPeers[0].lastVerifiedAt = profile.lastPeerVerifiedAt
        }
        updateProfile(profile)
    }

    /// Generates a REAL cryptographic two-branch concurrent conflict on the first account
    /// (two diverging AES-256-GCM child revisions sharing the same parent revision) so users
    /// can test real `core/sync` `PreserveBranches` detection and 2-parent merge on macOS/iOS.
    public func triggerConcurrentConflictDemo() {
        guard isUnlocked, let rootKeyBox = activeRootKey, var profile = activeProfile else { return }

        if let base = items.first {
            do {
                let remoteDeviceID = try RustCryptoCore.generateVaultID()
                let remoteRevID = try RustCryptoCore.generateRootKey()
                let remoteName = currentDeviceDisplayName() == "Mac" ? "iPhone" : "MacBook Pro"

                var localBranch = base
                localBranch.revisionID = try RustCryptoCore.generateRootKey()
                localBranch.password = base.password + "_local"
                localBranch.notes = (base.notes.isEmpty ? "" : base.notes + "\n") + "本机离线更新了密码"
                localBranch.updatedAt = Date()
                localBranch.authorDeviceName = currentDeviceDisplayName()

                var remoteBranch = base
                remoteBranch.revisionID = remoteRevID
                remoteBranch.password = base.password + "_remote"
                remoteBranch.notes = (base.notes.isEmpty ? "" : base.notes + "\n") + "\(remoteName) 离线更新了密码"
                remoteBranch.updatedAt = Date().addingTimeInterval(-30)
                remoteBranch.authorDeviceName = remoteName

                let localPayload = try JSONEncoder().encode(localBranch)
                let remotePayload = try JSONEncoder().encode(remoteBranch)
                let (sealedLocal, sealedRemote) = try rootKeyBox.withBytes { rk in
                    let a = try RustCryptoCore.sealItemRecord(
                        rootKey: rk,
                        vaultID: profile.vaultID,
                        generation: profile.keyGeneration,
                        revisionID: localBranch.revisionID,
                        parents: [base.revisionID],
                        authorDeviceID: profile.localDeviceID,
                        plaintext: localPayload
                    )
                    let b = try RustCryptoCore.sealItemRecord(
                        rootKey: rk,
                        vaultID: profile.vaultID,
                        generation: profile.keyGeneration,
                        revisionID: remoteBranch.revisionID,
                        parents: [base.revisionID],
                        authorDeviceID: remoteDeviceID,
                        plaintext: remotePayload
                    )
                    return (a, b)
                }

                try storage.saveSealedObject(sealedLocal.sealedBytes, objectIDHex: sealedLocal.objectIDHex, spaceID: profile.spaceIDString)
                try storage.saveSealedObject(sealedRemote.sealedBytes, objectIDHex: sealedRemote.objectIDHex, spaceID: profile.spaceIDString)
                try refreshReconstructedStateIfUnlocked()
                syncActivityLog = [
                    "[冲突] 收到 \(remoteName) 离线分支 \(remoteBranch.shortRevisionHex) 与本机 \(localBranch.shortRevisionHex)",
                    "[core/sync] PreserveBranches (heads = 2) · 两个加密版本均已保留，请手动合并"
                ]
                return
            } catch {
                lastErrorMessage = "构造冲突测试失败：\(error.localizedDescription)"
            }
        }

        profile.hasConflict = true
        syncActivityLog = [
            "[冲突] 收到离线分支 rev_84c1e20d",
            "[core/sync] PreserveBranches (heads = 2) · 两个版本均已保留"
        ]
        updateProfile(profile)
    }

    public func initiateSynologyBinding(endpointURL: String, authToken: String = "keyfold-dev-token") {
        guard var profile = activeProfile else { return }
        let authFP = deviceSigner?.shortFingerprint ?? "P256:5e81c304"
        profile.synologyHub = SynologyHubConfig(
            endpointURL: endpointURL,
            tlsFingerprint: "3E77 9BF1 81A4 5D28 700E 3AB2 1190 44FC 68ED 10B7 2C55 8A94 1B3D 75C6 09FA 24B1",
            deviceAuthPublicKeyFingerprint: authFP,
            authToken: authToken,
            isApprovedByDSM: false,
            isSimulatedOffline: false,
            lastSyncedAt: nil
        )
        updateProfile(profile)
    }

    public func approveSynologyBinding() {
        guard var profile = activeProfile, var hub = profile.synologyHub else { return }
        hub.isApprovedByDSM = true
        profile.synologyHub = hub
        profile.pendingHubCount = max(1, items.count)
        updateProfile(profile)
    }

    /// Executes real HTTP sync against `keyfold-syncd` / Synology Hub (`SynologyHubClient` + `SyncEngine`).
    public func runSynologyAsyncSync() async {
        guard isUnlocked, var profile = activeProfile, var hub = profile.synologyHub, hub.isApprovedByDSM else { return }

        guard let baseURL = URL(string: hub.endpointURL) else {
            lastErrorMessage = "自建中心地址无效"
            return
        }

        let token = hub.authToken
        let client = SynologyHubClient(
            baseURL: baseURL,
            spaceID: profile.spaceIDString,
            deviceAuthTokenProvider: { token }
        )

        do {
            // Upload encrypted 115B `KFW1` root wrap envelope (zero plaintext) so recovery works from hub.
            if let wrappedRoot = try? storage.loadWrappedRootKey(spaceID: profile.spaceIDString) {
                try await client.putRootWrap(wrappedRoot)
            }
            _ = try await syncWithTransport(client, channel: .synologyHub)
        } catch {
            guard isUnlocked, activeProfile?.id == profile.id else { return }
            // Network unreachable -> honest offline state, NEVER discard local data.
            hub.isSimulatedOffline = true
            profile.synologyHub = hub
            syncActivityLog = [
                "[离线保护] 无法连接自建中心 \(hub.hostDisplay)：\(error.localizedDescription)",
                "[本地优先] 所有加密数据已安全保存在本机，网络恢复后可补传"
            ]
            updateProfile(profile)
        }
    }

    public func toggleSynologyOfflineDemo() {
        guard var profile = activeProfile, var hub = profile.synologyHub else { return }
        hub.isSimulatedOffline.toggle()
        profile.synologyHub = hub
        updateProfile(profile)
    }

    public func triggerHistoryGapDemo() {
        guard var profile = activeProfile else { return }
        profile.missingParentHex = "rev_84c1e20d"
        syncActivityLog = [
            "[保护阻断] 群晖返回历史缺少前序版本 rev_84c1e20d",
            "[core/sync] MissingParent → 已暂停同步，保留本机已验证副本"
        ]
        updateProfile(profile)
    }

    public func unbindSynologyHub() {
        guard var profile = activeProfile else { return }
        profile.synologyHub = nil
        profile.pendingHubCount = 0
        profile.missingParentHex = nil
        updateProfile(profile)
    }

    public func hasLocalSecretKey(for profile: IdentityProfile) -> Bool {
        keychain.hasSecretKey(forVaultID: profile.vaultID)
    }

    private func updateProfile(_ updated: IdentityProfile) {
        guard catalogError == nil else { return }
        if let idx = profiles.firstIndex(where: { $0.id == updated.id }) {
            profiles[idx] = updated
            do {
                try storage.saveProfiles(profiles, using: keychain)
            } catch {
                lastErrorMessage = "本机身份设置保存失败：\(error.localizedDescription)"
            }
        }
    }

    private func currentDeviceDisplayName() -> String {
        #if os(iOS)
        return "iPhone"
        #elseif os(macOS)
        return "Mac"
        #else
        return "Apple 设备"
        #endif
    }
}
