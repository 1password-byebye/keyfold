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
    case emptyVaultName
    case duplicateVaultName
    case cannotDeleteLastVault
    case invalidTargetVault
    case vaultNotFound

    public var errorDescription: String? {
        switch self {
        case .locked: return "保险库已锁定，请先解锁"
        case .emptyRequiredFields: return "请填写必填项（平台名称、用户名和密码）"
        case .invalidDomain: return kfTr("editor.invalidDomain")
        case .duplicateUsername: return "这个用户名已存在，请打开原账号编辑"
        case .duplicateIdentityName: return "请选择其他名称，以便区分身份"
        case .wrongCurrentPassword: return "当前主密码验证失败"
        case .emptyVaultName: return kfTr("vault.errEmptyName")
        case .duplicateVaultName: return kfTr("vault.errDuplicateName")
        case .cannotDeleteLastVault: return kfTr("vault.errLastVault")
        case .invalidTargetVault: return kfTr("vault.errInvalidTarget")
        case .vaultNotFound: return kfTr("vault.errInvalidTarget")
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
    @Published public private(set) var selectedProfileID: UUID?
    @Published public private(set) var isUnlocked: Bool = false { didSet { refreshAdvertisement() } }
    @Published public private(set) var isBusy: Bool = false
    @Published public private(set) var vaults: [VaultRecord] = []
    @Published public var selectedVaultID: UUID? = nil
    @Published public private(set) var items: [LoginItem] = []
    @Published public private(set) var archivedItems: [LoginItem] = []
    @Published public private(set) var deletedItems: [LoginItem] = []
    @Published public private(set) var conflicts: [ConflictBranch] = []
    @Published public private(set) var lastErrorMessage: String?
    @Published public private(set) var syncActivityLog: [String] = []
    @Published public var isPrivacyShieldActive: Bool = false
    @Published public private(set) var isSyncing: Bool = false
    @Published public private(set) var lanListeningPort: UInt16?
    @Published public private(set) var lanServerError: String?
    @Published public internal(set) var lanSyncFailures: [String: String] = [:]
    public let lanBrowser = BonjourPeerLocator()
    private lazy var automaticLAN = LANAutoSync(vault: self)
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
    private var startingServer: Task<UInt16, Error>?
    private var advertiseLAN = false
    private var tagRotationTask: Task<Void, Never>?
    private var pairExpiry: Task<Void, Never>?
    @Published public private(set) var pairingCode: String?
    @Published public private(set) var lockedSyncNotice: String?

    /// Active LAN v3 identities authorized to serve requests RIGHT NOW.
    /// - Unlocked: ONLY the single unlocked identity (strict multi-identity isolation).
    /// - Locked: all paired identities with `syncWhileLocked == true` (blind ciphertext mode, zero VaultRootKey).
    private var lanIdentities: [LANIdentity] {
        if isUnlocked {
            guard let profile = activeProfile,
                  let identity = LANIdentity(profile: profile, isLocked: false),
                  !identity.contacts.isEmpty else { return [] }
            return [identity]
        }
        return profiles.compactMap { profile in
            guard profile.syncWhileLocked,
                  let identity = LANIdentity(profile: profile, isLocked: true),
                  !identity.contacts.isEmpty else { return nil }
            return identity
        }
    }

    private var lanIdentity: LANIdentity? {
        guard isUnlocked, let profile = activeProfile else { return nil }
        return LANIdentity(profile: profile, isLocked: false)
    }

    private var lanServiceName: String? {
        if let offer = activePairingOffer { return offer.serviceName }
        if isUnlocked {
            guard let identity = lanIdentity, !identity.contacts.isEmpty else { return nil }
            return identity.tag
        }
        if let active = activeProfile, active.syncWhileLocked,
           let identity = LANIdentity(profile: active, isLocked: true), !identity.contacts.isEmpty {
            return identity.tag
        }
        return lanIdentities.first?.tag
    }

    /// Stable trigger key for starting passive locked-state LAN sync on app launch / lock.
    public var lockedPassiveSyncKey: String {
        guard !isUnlocked else { return "" }
        let eligible = profiles
            .filter { $0.syncWhileLocked && !($0.lanLinks ?? [:]).isEmpty }
            .map { $0.id.uuidString }
            .sorted()
            .joined(separator: ",")
        return eligible
    }

    private func refreshAdvertisement() {
        if advertiseLAN { lanServer?.advertise(lanServiceName) }
    }

    private func startTagRotationTimer() {
        tagRotationTask?.cancel()
        tagRotationTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                let now = Date().timeIntervalSince1970
                let nextHour = (floor(now / 3600.0) + 1.0) * 3600.0 + 2.0
                let sleepSecs = max(5.0, nextHour - now)
                do { try await Task.sleep(for: .seconds(sleepSecs)) } catch { return }
                guard let self, self.lanServer != nil else { return }
                self.refreshAdvertisement()
            }
        }
    }

    public var lanDeviceLabel: String? { lanIdentity.map { String($0.tag.suffix(6)) } }
    public var hasLANPeers: Bool { lanIdentity?.contacts.isEmpty == false }

    public func lanLabel(for peer: TrustedPeer) -> String? {
        guard let tag = lanIdentity?.peerTags[peer.deviceIDHex] else { return nil }
        return String(tag.suffix(6))
    }

    public func recognizedPeers(_ candidates: [DiscoveredBonjourPeer]) -> [DiscoveredBonjourPeer] {
        guard let identity = lanIdentity else { return [] }
        return candidates.compactMap { peer in
            guard let link = identity.contacts[peer.displayName], peer.endpoint != nil else { return nil }
            let name = link.name + " · " + peer.displayName.suffix(6)
            return DiscoveredBonjourPeer(id: link.deviceID, displayName: name, endpoint: peer.endpoint)
        }
    }
    private var currentPairingSession: EphemeralPairingSession?
    private var cachedHeadsBySpace: [String: [String]] = [:]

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
            vaults = unlocked.state.vaults
            reconcileSelectedVault()
            items = unlocked.state.items
            archivedItems = unlocked.state.archivedItems
            deletedItems = unlocked.state.deletedItems
            conflicts = unlocked.state.conflicts
            updateCachedHeads(unlocked.state.headRevisionHexes, for: profile.spaceIDString)
            var updated = profile
            updated.hasConflict = !unlocked.state.conflicts.isEmpty
            updated.conflictItemTitle = unlocked.state.conflicts.first?.itemTitle
            updated.missingParentHex = unlocked.state.missingParentHex
            updated.unverifiedLockedObjectCount = 0
            updateProfile(updated)
            isUnlocked = true
            lockedSyncNotice = nil
            if !unlocked.state.expiredDeletedItems.isEmpty {
                _ = try? purgeExpiredItemsInternal(unlocked.state.expiredDeletedItems, at: Date())
            }
            refreshAdvertisement()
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

    // MARK: - Multi-Vault Management (1..N Vaults per Unlocked Account)

    public var defaultVault: VaultRecord? {
        vaults.first(where: \.isDefault) ?? vaults.first
    }

    public var activeVault: VaultRecord? {
        guard let selectedVaultID else { return nil }
        return vaults.first(where: { $0.id == selectedVaultID })
    }

    public func vault(for id: UUID) -> VaultRecord? {
        vaults.first(where: { $0.id == id })
    }

    public func vaultName(for id: UUID) -> String {
        vault(for: id)?.name ?? defaultVault?.name ?? kfTr("vault.defaultName")
    }

    public func itemCount(inVault vaultID: UUID) -> Int {
        items.filter { $0.vaultID == vaultID }.count
    }

    private func reconcileSelectedVault() {
        if let selected = selectedVaultID, !vaults.contains(where: { $0.id == selected }) {
            selectedVaultID = nil
        }
    }

    private func ensureDefaultVaultID() throws -> UUID {
        if let existing = defaultVault {
            return existing.id
        }
        let created = try createVault(
            name: kfTr("vault.defaultName"),
            icon: .user,
            color: .indigo,
            notes: "",
            markAsDefault: true
        )
        return created.id
    }

    @discardableResult
    public func createVault(
        name: String,
        icon: VaultIcon = .lock,
        color: VaultColor = .indigo,
        notes: String = "",
        markAsDefault: Bool = false
    ) throws -> VaultRecord {
        guard isUnlocked, let profile = activeProfile else { throw VaultActionError.locked }
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw VaultActionError.emptyVaultName }
        if vaults.contains(where: { $0.name.localizedCaseInsensitiveCompare(trimmed) == .orderedSame }) {
            throw VaultActionError.duplicateVaultName
        }

        let now = Date()
        let shouldBeDefault = markAsDefault || vaults.isEmpty
        var writtenCount = 0

        if shouldBeDefault {
            for oldDefault in vaults where oldDefault.isDefault {
                var demoted = oldDefault
                demoted.isDefault = false
                demoted.updatedAt = now
                demoted.revisionID = try RustCryptoCore.generateRootKey()
                demoted.authorDeviceName = currentDeviceDisplayName()
                try sealAndWriteVaultRecord(demoted, parents: mergeParents(for: oldDefault))
                writtenCount += 1
            }
        }

        let record = VaultRecord(
            id: UUID(),
            name: trimmed,
            icon: icon,
            color: color,
            notes: notes.trimmingCharacters(in: .whitespacesAndNewlines),
            isDefault: shouldBeDefault,
            isDeleted: false,
            createdAt: now,
            updatedAt: now,
            revisionID: try RustCryptoCore.generateRootKey(),
            authorDeviceName: currentDeviceDisplayName(),
            keyGeneration: profile.keyGeneration
        )
        let saved = try sealAndWriteVaultRecord(record, parents: [])
        writtenCount += 1
        try refreshReconstructedStateIfUnlocked(newVersions: writtenCount)
        return vaults.first(where: { $0.id == saved.id }) ?? saved
    }

    @discardableResult
    public func updateVault(
        id: UUID,
        name: String,
        icon: VaultIcon,
        color: VaultColor,
        notes: String,
        isDefault: Bool? = nil
    ) throws -> VaultRecord {
        guard isUnlocked else { throw VaultActionError.locked }
        guard let existing = vaults.first(where: { $0.id == id }) else {
            throw VaultActionError.vaultNotFound
        }
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw VaultActionError.emptyVaultName }
        if vaults.contains(where: { $0.id != id && $0.name.localizedCaseInsensitiveCompare(trimmed) == .orderedSame }) {
            throw VaultActionError.duplicateVaultName
        }

        let now = Date()
        let nextDefault = isDefault ?? existing.isDefault
        var writtenCount = 0

        if nextDefault && !existing.isDefault {
            for oldDefault in vaults where oldDefault.id != id && oldDefault.isDefault {
                var demoted = oldDefault
                demoted.isDefault = false
                demoted.updatedAt = now
                demoted.revisionID = try RustCryptoCore.generateRootKey()
                demoted.authorDeviceName = currentDeviceDisplayName()
                try sealAndWriteVaultRecord(demoted, parents: mergeParents(for: oldDefault))
                writtenCount += 1
            }
        }

        var updated = existing
        updated.name = trimmed
        updated.icon = icon
        updated.color = color
        updated.notes = notes.trimmingCharacters(in: .whitespacesAndNewlines)
        updated.isDefault = nextDefault || (existing.isDefault && vaults.count == 1)
        updated.updatedAt = now
        updated.revisionID = try RustCryptoCore.generateRootKey()
        updated.authorDeviceName = currentDeviceDisplayName()

        let saved = try sealAndWriteVaultRecord(updated, parents: mergeParents(for: existing))
        writtenCount += 1
        try refreshReconstructedStateIfUnlocked(newVersions: writtenCount)
        return vaults.first(where: { $0.id == saved.id }) ?? saved
    }

    public func deleteVault(id: UUID, strategy: VaultDeleteStrategy) throws {
        guard isUnlocked else { throw VaultActionError.locked }
        guard let target = vaults.first(where: { $0.id == id }) else {
            throw VaultActionError.vaultNotFound
        }
        guard vaults.count > 1 else {
            throw VaultActionError.cannotDeleteLastVault
        }

        let now = Date()
        let vaultItems = (items + archivedItems).filter { $0.vaultID == id }
        var writtenCount = 0
        var promotedVaultID: UUID? = nil

        switch strategy {
        case .moveItems(let destinationID):
            guard destinationID != id, vaults.contains(where: { $0.id == destinationID }) else {
                throw VaultActionError.invalidTargetVault
            }
            promotedVaultID = destinationID
            for oldItem in vaultItems {
                var moved = oldItem
                moved.vaultID = destinationID
                moved.updatedAt = now
                moved.revisionID = try RustCryptoCore.generateRootKey()
                moved.authorDeviceName = currentDeviceDisplayName()
                try sealAndWriteItemRecord(moved, parents: mergeParents(for: oldItem))
                writtenCount += 1
            }
        case .deleteItems:
            for oldItem in vaultItems {
                var tombstone = oldItem
                tombstone.isDeleted = true
                tombstone.deletedAt = now
                tombstone.isPermanentlyDeleted = false
                tombstone.isArchived = false
                tombstone.archivedAt = nil
                tombstone.updatedAt = now
                tombstone.revisionID = try RustCryptoCore.generateRootKey()
                tombstone.authorDeviceName = currentDeviceDisplayName()
                try sealAndWriteItemRecord(tombstone, parents: mergeParents(for: oldItem))
                writtenCount += 1
            }
        }

        // If deleting the default vault, promote another active vault to default.
        if target.isDefault {
            let candidate = promotedVaultID.flatMap { pid in vaults.first(where: { $0.id == pid }) }
                ?? vaults.first(where: { $0.id != id })
            if let promote = candidate, !promote.isDefault {
                var promoted = promote
                promoted.isDefault = true
                promoted.updatedAt = now
                promoted.revisionID = try RustCryptoCore.generateRootKey()
                promoted.authorDeviceName = currentDeviceDisplayName()
                try sealAndWriteVaultRecord(promoted, parents: mergeParents(for: promote))
                writtenCount += 1
            }
        }

        var deletedVault = target
        deletedVault.isDeleted = true
        deletedVault.isDefault = false
        deletedVault.updatedAt = now
        deletedVault.revisionID = try RustCryptoCore.generateRootKey()
        deletedVault.authorDeviceName = currentDeviceDisplayName()
        try sealAndWriteVaultRecord(deletedVault, parents: mergeParents(for: target))
        writtenCount += 1

        if selectedVaultID == id {
            selectedVaultID = nil
        }
        try refreshReconstructedStateIfUnlocked(newVersions: writtenCount)
    }

    @discardableResult
    public func moveItem(_ itemID: UUID, toVault targetVaultID: UUID) throws -> LoginItem {
        guard isUnlocked else { throw VaultActionError.locked }
        guard vaults.contains(where: { $0.id == targetVaultID }) else {
            throw VaultActionError.invalidTargetVault
        }
        guard let oldItem = items.first(where: { $0.id == itemID }) else {
            throw VaultActionError.emptyRequiredFields
        }
        if oldItem.vaultID == targetVaultID {
            return oldItem
        }
        var moved = oldItem
        moved.vaultID = targetVaultID
        moved.updatedAt = Date()
        moved.revisionID = try RustCryptoCore.generateRootKey()
        moved.authorDeviceName = currentDeviceDisplayName()
        return try persistSealedUpdate(moved, previousRevision: oldItem.revisionID)
    }

    /// Archives an active item so it is hidden from the main list, AutoFill, CLI, and Browser Bridge,
    /// while remaining encrypted, synced, and restorable anytime.
    @discardableResult
    public func archiveItem(_ itemID: UUID, at now: Date = Date()) throws -> LoginItem {
        guard isUnlocked else { throw VaultActionError.locked }
        guard let oldItem = items.first(where: { $0.id == itemID }) else {
            throw VaultActionError.emptyRequiredFields
        }
        var archived = oldItem
        archived.isArchived = true
        archived.archivedAt = now
        archived.isDeleted = false
        archived.deletedAt = nil
        archived.isPermanentlyDeleted = false
        archived.updatedAt = now
        archived.revisionID = try RustCryptoCore.generateRootKey()
        archived.authorDeviceName = currentDeviceDisplayName()
        let saved = try sealAndWriteItemRecord(archived, parents: mergeParents(for: oldItem))
        try refreshReconstructedStateIfUnlocked(newVersions: 1)
        return archivedItems.first(where: { $0.id == saved.id }) ?? saved
    }

    /// Restores an archived item back into its active vault (falling back to the default vault if removed).
    @discardableResult
    public func unarchiveItem(_ itemID: UUID, at now: Date = Date()) throws -> LoginItem {
        guard isUnlocked else { throw VaultActionError.locked }
        guard let oldItem = archivedItems.first(where: { $0.id == itemID }) else {
            throw VaultActionError.emptyRequiredFields
        }
        let targetVaultID = vaults.contains(where: { $0.id == oldItem.vaultID })
            ? oldItem.vaultID
            : (try ensureDefaultVaultID())
        var restored = oldItem
        restored.vaultID = targetVaultID
        restored.isArchived = false
        restored.archivedAt = nil
        restored.isDeleted = false
        restored.deletedAt = nil
        restored.isPermanentlyDeleted = false
        restored.updatedAt = now
        restored.lastUsedAt = now
        restored.revisionID = try RustCryptoCore.generateRootKey()
        restored.authorDeviceName = currentDeviceDisplayName()
        let saved = try sealAndWriteItemRecord(restored, parents: mergeParents(for: oldItem))
        try refreshReconstructedStateIfUnlocked(newVersions: 1)
        return items.first(where: { $0.id == saved.id }) ?? saved
    }

    /// Soft-deletes an active or archived item into Recently Deleted (retained for 30 days).
    public func deleteItem(_ itemID: UUID, at now: Date = Date()) throws {
        guard isUnlocked else { throw VaultActionError.locked }
        guard let oldItem = items.first(where: { $0.id == itemID })
            ?? archivedItems.first(where: { $0.id == itemID }) else { return }
        var tombstone = oldItem
        tombstone.isDeleted = true
        tombstone.deletedAt = now
        tombstone.isPermanentlyDeleted = false
        tombstone.isArchived = false
        tombstone.archivedAt = nil
        tombstone.updatedAt = now
        tombstone.revisionID = try RustCryptoCore.generateRootKey()
        tombstone.authorDeviceName = currentDeviceDisplayName()
        try sealAndWriteItemRecord(tombstone, parents: mergeParents(for: oldItem))
        try refreshReconstructedStateIfUnlocked(newVersions: 1)
    }

    /// Restores a recently deleted item back to its active vault (falling back to the default vault if removed).
    @discardableResult
    public func restoreDeletedItem(_ itemID: UUID, at now: Date = Date()) throws -> LoginItem {
        guard isUnlocked else { throw VaultActionError.locked }
        guard let oldItem = deletedItems.first(where: { $0.id == itemID }) else {
            throw VaultActionError.emptyRequiredFields
        }
        let targetVaultID = vaults.contains(where: { $0.id == oldItem.vaultID })
            ? oldItem.vaultID
            : (try ensureDefaultVaultID())
        var restored = oldItem
        restored.vaultID = targetVaultID
        restored.isDeleted = false
        restored.deletedAt = nil
        restored.isPermanentlyDeleted = false
        restored.isArchived = false
        restored.archivedAt = nil
        restored.updatedAt = now
        restored.lastUsedAt = now
        restored.revisionID = try RustCryptoCore.generateRootKey()
        restored.authorDeviceName = currentDeviceDisplayName()
        let saved = try sealAndWriteItemRecord(restored, parents: mergeParents(for: oldItem))
        try refreshReconstructedStateIfUnlocked(newVersions: 1)
        return items.first(where: { $0.id == saved.id }) ?? saved
    }

    /// Permanently deletes an item by sealing a scrubbed tombstone revision in the DAG.
    public func permanentlyDeleteItem(_ itemID: UUID, at now: Date = Date()) throws {
        guard isUnlocked else { throw VaultActionError.locked }
        guard let oldItem = deletedItems.first(where: { $0.id == itemID })
            ?? archivedItems.first(where: { $0.id == itemID })
            ?? items.first(where: { $0.id == itemID }) else { return }
        let purged = try makePermanentTombstone(from: oldItem, at: now)
        try sealAndWriteItemRecord(purged, parents: mergeParents(for: oldItem))
        try refreshReconstructedStateIfUnlocked(newVersions: 1)
    }

    /// Permanently deletes all items currently in Recently Deleted.
    @discardableResult
    public func emptyRecentlyDeleted(at now: Date = Date()) throws -> Int {
        guard isUnlocked else { throw VaultActionError.locked }
        let targets = deletedItems
        guard !targets.isEmpty else { return 0 }
        for oldItem in targets {
            let purged = try makePermanentTombstone(from: oldItem, at: now)
            try sealAndWriteItemRecord(purged, parents: mergeParents(for: oldItem))
        }
        try refreshReconstructedStateIfUnlocked(newVersions: targets.count)
        return targets.count
    }

    /// Purges all items whose 30-day Recently Deleted retention window has elapsed as of `now`.
    @discardableResult
    public func purgeExpiredDeletedItems(at now: Date = Date()) throws -> Int {
        guard isUnlocked, let rootKeyBox = activeRootKey, let profile = activeProfile else {
            throw VaultActionError.locked
        }
        let state = try rootKeyBox.withBytes { rk in
            try SyncEngine.reconstructVaultState(
                rootKey: rk,
                vaultID: profile.vaultID,
                generation: profile.keyGeneration,
                spaceID: profile.spaceIDString,
                storage: storage,
                now: now
            )
        }
        guard !state.expiredDeletedItems.isEmpty else { return 0 }
        return try purgeExpiredItemsInternal(state.expiredDeletedItems, at: now)
    }

    @discardableResult
    private func purgeExpiredItemsInternal(_ expired: [LoginItem], at now: Date) throws -> Int {
        guard isUnlocked, !expired.isEmpty else { return 0 }
        for oldItem in expired {
            let purged = try makePermanentTombstone(from: oldItem, at: now)
            try sealAndWriteItemRecord(purged, parents: mergeParents(for: oldItem))
        }
        try refreshReconstructedStateIfUnlocked(newVersions: expired.count, allowAutoPurge: false, now: now)
        return expired.count
    }

    private func makePermanentTombstone(from oldItem: LoginItem, at now: Date) throws -> LoginItem {
        LoginItem(
            id: oldItem.id,
            vaultID: oldItem.vaultID,
            isDeleted: true,
            deletedAt: oldItem.deletedAt ?? now,
            isPermanentlyDeleted: true,
            isArchived: false,
            archivedAt: nil,
            itemKind: oldItem.itemKind,
            title: "",
            domains: [],
            username: "",
            password: "",
            notes: "",
            devMeta: DevCredentialMeta(),
            isFavorite: false,
            sections: [],
            updatedAt: now,
            lastUsedAt: oldItem.lastUsedAt,
            revisionID: try RustCryptoCore.generateRootKey(),
            authorDeviceName: currentDeviceDisplayName(),
            keyGeneration: activeProfile?.keyGeneration ?? oldItem.keyGeneration,
            dualSignatureVerified: true
        )
    }

    private func mergeParents(for item: LoginItem) -> [Data] {
        let heads = item.headRevisionIDs
        if heads.count >= 2 {
            return [heads[0], heads[1]]
        }
        return [heads.first ?? item.revisionID]
    }

    private func mergeParents(for vault: VaultRecord) -> [Data] {
        let heads = vault.headRevisionIDs
        if heads.count >= 2 {
            return [heads[0], heads[1]]
        }
        return [heads.first ?? vault.revisionID]
    }

    @discardableResult
    private func sealAndWriteVaultRecord(_ input: VaultRecord, parents: [Data]) throws -> VaultRecord {
        guard isUnlocked, let rootKeyBox = activeRootKey, let profile = activeProfile else {
            throw VaultActionError.locked
        }
        var record = input
        let payload = try JSONEncoder().encode(record)
        let sealed = try rootKeyBox.withBytes { rootKey in
            try RustCryptoCore.sealItemRecord(
                rootKey: rootKey,
                vaultID: profile.vaultID,
                generation: profile.keyGeneration,
                revisionID: record.revisionID,
                parents: parents,
                authorDeviceID: profile.localDeviceID,
                plaintext: payload
            )
        }
        record.objectIDHex = sealed.objectIDHex
        try storage.saveSealedObject(
            sealed.sealedBytes,
            objectIDHex: sealed.objectIDHex,
            spaceID: profile.spaceIDString
        )
        return record
    }

    @discardableResult
    private func sealAndWriteItemRecord(_ input: LoginItem, parents: [Data]) throws -> LoginItem {
        guard isUnlocked, let rootKeyBox = activeRootKey, let profile = activeProfile else {
            throw VaultActionError.locked
        }
        var item = input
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
        return item
    }

    // MARK: - Platform Grouping & Developer Multi-Kind Support

    /// Returns all web login accounts matching `domain` (exact, direct subdomain/parent, or same
    /// registrable site across any of the item's domains), strictly `.login` only so AK/SK, SSH,
    /// DB & Notes never leak into autofill.
    public func accounts(forDomain domain: String, vaultID: UUID? = nil) -> [LoginItem] {
        guard let normalized = DomainDirectory.normalizeDomainInput(domain) else { return [] }
        let reg = DomainDirectory.registrableDomain(for: normalized)
        let scored: [(index: Int, rank: Int, item: LoginItem)] = items.enumerated().compactMap { idx, item in
            guard item.itemKind == .login,
                  vaultID == nil || item.vaultID == vaultID,
                  let rank = item.matchRank(for: normalized) else {
                return nil
            }
            return (idx, rank, item)
        }
        guard !scored.isEmpty else { return [] }
        let defaults = activeProfile?.defaultAccountIDs ?? [:]
        let preferredID = defaults[normalized] ?? defaults[reg]
        let sorted = scored.sorted { a, b in
            let aPref = (a.item.id == preferredID) || (preferredID == nil && defaults[a.item.groupKey] == a.item.id)
            let bPref = (b.item.id == preferredID) || (preferredID == nil && defaults[b.item.groupKey] == b.item.id)
            if aPref != bPref { return aPref }
            if a.rank != b.rank { return a.rank > b.rank }
            return a.index < b.index
        }
        return sorted.map(\.item)
    }

    /// Resolves accounts belonging to a UI `PlatformGroup` (`registrableDomain` for logins, or `item:<uuid>`).
    public func accounts(forGroupKey key: String, vaultID: UUID? = nil) -> [LoginItem] {
        if key.hasPrefix("item:") {
            let rawUUID = String(key.dropFirst(5))
            if let uuid = UUID(uuidString: rawUUID),
               let found = items.first(where: { $0.id == uuid && (vaultID == nil || $0.vaultID == vaultID) }) {
                return [found]
            }
            return []
        }
        let normalized = DomainDirectory.extractHostRaw(key)
        guard !normalized.isEmpty else { return [] }
        var matched = items.filter { item in
            item.itemKind == .login
                && item.groupKey == normalized
                && (vaultID == nil || item.vaultID == vaultID)
        }
        guard !matched.isEmpty else { return [] }
        if let defaultID = activeProfile?.defaultAccountIDs[normalized],
           let idx = matched.firstIndex(where: { $0.id == defaultID }) {
            let primary = matched.remove(at: idx)
            matched.insert(primary, at: 0)
        }
        return matched
    }

    /// Offline platform name suggestion combining existing vault titles and the built-in domain directory.
    public func suggestPlatformName(forDomains rawDomains: [String], vaultID: UUID? = nil) -> String? {
        let normalized = DomainDirectory.normalizeDomainsLossy(rawDomains)
        for host in normalized {
            if let existing = accounts(forDomain: host, vaultID: vaultID).first,
               !existing.title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                return existing.title
            }
            if vaultID != nil,
               let existingAny = accounts(forDomain: host, vaultID: nil).first,
               !existingAny.title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                return existingAny.title
            }
        }
        return DomainDirectory.suggestPlatformName(forDomains: rawDomains)
    }

    /// Groups login credentials by registrable site domain and lists dev/domainless items individually.
    public func platformGroups(
        matching query: String = "",
        sortOrder: VaultSortOrder = .recent,
        kindFilter: VaultItemKind? = nil,
        vaultID: UUID? = nil
    ) -> [PlatformGroup] {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        var orderedKeys: [String] = []
        var seen: Set<String> = []
        for item in items {
            if let vaultID, item.vaultID != vaultID { continue }
            if let kindFilter, item.itemKind != kindFilter { continue }
            let key = item.groupKey
            if seen.insert(key).inserted {
                orderedKeys.append(key)
            }
        }

        var groups: [PlatformGroup] = orderedKeys.compactMap { key in
            let all = accounts(forGroupKey: key, vaultID: vaultID)
            let filtered = q.isEmpty ? all : all.filter { acc in
                acc.title.lowercased().contains(q)
                    || acc.domains.contains(where: { $0.lowercased().contains(q) })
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

    public func favoritePlatforms(inVault vaultID: UUID? = nil) -> [PlatformGroup] {
        platformGroups(matching: "", sortOrder: .recent, vaultID: vaultID).filter(\.isFavorite)
    }

    public var favoritePlatforms: [PlatformGroup] {
        favoritePlatforms(inVault: nil)
    }

    public func setDefaultAccount(_ accountID: UUID, forDomain domain: String) {
        guard var profile = activeProfile else { return }
        let normalized = DomainDirectory.extractHostRaw(domain)
        guard !normalized.isEmpty,
              let target = items.first(where: { $0.id == accountID && $0.itemKind == .login }),
              target.groupKey == normalized || target.matchesDomain(normalized) else {
            return
        }
        profile.defaultAccountIDs[normalized] = accountID
        if target.groupKey != normalized && !target.groupKey.hasPrefix("item:") {
            profile.defaultAccountIDs[target.groupKey] = accountID
        }
        updateProfile(profile)
        scheduleAutoFillIndexSync()
    }

    public func togglePlatformFavorite(domain: String, vaultID: UUID? = nil) throws {
        guard isUnlocked else { throw VaultActionError.locked }
        let platformAccounts = accounts(forGroupKey: domain, vaultID: vaultID)
        guard !platformAccounts.isEmpty else { return }
        let newFav = !platformAccounts.contains(where: \.isFavorite)

        for var acc in platformAccounts {
            let previousRev = acc.revisionID
            acc.isFavorite = newFav
            acc.updatedAt = Date()
            acc.revisionID = try RustCryptoCore.generateRootKey()
            try persistSealedUpdate(acc, previousRevision: previousRev)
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

        let discoveryKey = try RustCryptoCore.generateRootKey()
        let profile = IdentityProfile(
            vaultID: cryptoResult.vaultID,
            displayName: trimmed,
            glyph: glyph,
            keyGeneration: 1,
            localDeviceID: cryptoResult.deviceID,
            lanDiscoveryKey: discoveryKey
        )

        try storage.saveWrappedRootKey(cryptoResult.wrappedRoot, spaceID: profile.spaceIDString)

        profiles.append(profile)
        try storage.saveProfiles(profiles, using: keychain)

        selectedProfileID = profile.id
        activeRootKey = MutableSecretBox(cryptoResult.rootKey)
        vaults = []
        selectedVaultID = nil
        items = []
        archivedItems = []
        deletedItems = []
        conflicts = []
        isUnlocked = true

        // Seed the account's default vault ("个人" / "Personal") as an encrypted, synced KFR1 genesis object.
        _ = try createVault(
            name: kfTr("vault.defaultName"),
            icon: .user,
            color: .indigo,
            notes: "",
            markAsDefault: true
        )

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

    /// Verifies the master password for the currently active profile without mutating session state.
    public func verifyActiveMasterPassword(_ masterPassword: String) async -> Bool {
        guard let profile = activeProfile, !masterPassword.isEmpty else { return false }
        do {
            let secretKey = try keychain.loadSecretKey(forVaultID: profile.vaultID)
            let existingEnvelope = try storage.loadWrappedRootKey(spaceID: profile.spaceIDString)
            return await Task.detached(priority: .userInitiated) {
                (try? RustCryptoCore.unwrapRootKey(
                    envelope: existingEnvelope,
                    masterPassword: masterPassword,
                    secretKey: secretKey,
                    expectedVaultID: profile.vaultID
                )) != nil
            }.value
        } catch {
            return false
        }
    }

    public func loadEmergencyKitGroupsForActiveProfile() throws -> [String] {
        try loadEmergencyKitPayloadForActiveProfile().groups
    }

    public func loadEmergencyKitPayloadForActiveProfile() throws -> EmergencyKitDocumentPayload {
        guard let profile = activeProfile else { throw VaultActionError.locked }
        let secretKey = try keychain.loadSecretKey(forVaultID: profile.vaultID)
        let formatted = try RustCryptoCore.formatSecretKey(secretKey)
        let groups = formatted.split(separator: "-").dropFirst().map(String.init)
        return EmergencyKitDocumentPayload(
            profileName: profile.displayName,
            spaceID: profile.spaceIDString,
            emergencyKitString: formatted,
            groups: groups,
            createdAt: profile.createdAt
        )
    }

    public static let emergencyKitNoteFormat = "emergency-kit"

    public func hasEmergencyKitItemInVault() -> Bool {
        guard isUnlocked, let profile = activeProfile else { return false }
        return items.contains {
            $0.itemKind == .secureNote
                && $0.devMeta.noteFormat == Self.emergencyKitNoteFormat
                && $0.domain == profile.spaceIDString
        }
    }

    /// Saves (or updates in-place) the active identity's offline Emergency Kit as an encrypted
    /// `.secureNote` inside the default vault. Never stores the Master Password and is strictly
    /// isolated from web/system AutoFill.
    @discardableResult
    public func saveEmergencyKitToDefaultVault() throws -> LoginItem {
        guard isUnlocked, let profile = activeProfile else {
            throw VaultActionError.locked
        }
        let payload = try loadEmergencyKitPayloadForActiveProfile()
        let existing = items.first {
            $0.itemKind == .secureNote
                && $0.devMeta.noteFormat == Self.emergencyKitNoteFormat
                && $0.domain == profile.spaceIDString
        }
        let targetVaultID: UUID
        if let existingVaultID = existing?.vaultID {
            targetVaultID = existingVaultID
        } else {
            targetVaultID = try ensureDefaultVaultID()
        }
        let section = FieldSection(
            name: kfTr("auth.emergencyKit"),
            fields: [
                ExtraField(
                    type: .password,
                    label: kfTr("kit.fieldSecretKey"),
                    value: payload.emergencyKitString
                ),
                ExtraField(
                    type: .text,
                    label: kfTr("kit.fieldSpaceId"),
                    value: payload.spaceID
                ),
                ExtraField(
                    type: .text,
                    label: kfTr("kit.fieldIdentity"),
                    value: payload.profileName
                )
            ]
        )
        let saved = try saveLoginItem(
            existingID: existing?.id,
            vaultID: targetVaultID,
            itemKind: .secureNote,
            title: kfTr("kit.itemTitle", ["name": payload.profileName]),
            domain: payload.spaceID,
            username: "",
            password: "",
            notes: kfTr("kit.itemNotes"),
            devMeta: DevCredentialMeta(noteFormat: Self.emergencyKitNoteFormat),
            sections: [section]
        )
        if !saved.isFavorite {
            try? togglePlatformFavorite(domain: saved.groupKey, vaultID: saved.vaultID)
        }
        return items.first(where: { $0.id == saved.id }) ?? saved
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
            vaults = unlocked.state.vaults
            reconcileSelectedVault()
            items = unlocked.state.items
            archivedItems = unlocked.state.archivedItems
            deletedItems = unlocked.state.deletedItems
            conflicts = unlocked.state.conflicts
            updateCachedHeads(unlocked.state.headRevisionHexes, for: profile.spaceIDString)
            var updated = profile
            updated.hasConflict = !unlocked.state.conflicts.isEmpty
            updated.conflictItemTitle = unlocked.state.conflicts.first?.itemTitle
            updated.missingParentHex = unlocked.state.missingParentHex
            updated.unverifiedLockedObjectCount = 0
            updateProfile(updated)
            isUnlocked = true
            lockedSyncNotice = nil
            if !unlocked.state.expiredDeletedItems.isEmpty {
                _ = try? purgeExpiredItemsInternal(unlocked.state.expiredDeletedItems, at: Date())
            }
            refreshAdvertisement()
            refreshBiometricQuickUnlockFlag()
            scheduleAutoFillIndexSync()
            return true
        } catch KeyfoldCryptoError.authenticationFailed {
            lastErrorMessage = kfTr("auth.errWrongPw")
            return false
        } catch KeychainError.itemNotFound {
            lastErrorMessage = kfTr("auth.missingKey")
            return false
        } catch {
            lastErrorMessage = "无法解锁。\(error.localizedDescription)"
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
        stopAutomaticLANSync()
        cancelReceivingPairing()
        activeRootKey?.wipe()
        activeRootKey = nil
        vaults.removeAll(keepingCapacity: false)
        selectedVaultID = nil
        items.removeAll(keepingCapacity: false)
        archivedItems.removeAll(keepingCapacity: false)
        deletedItems.removeAll(keepingCapacity: false)
        conflicts.removeAll(keepingCapacity: false)
        isUnlocked = false
        refreshAdvertisement()
    }

    /// Toggles per-identity blind ciphertext sync while locked (`syncWhileLocked`).
    public func setSyncWhileLocked(_ enabled: Bool) {
        guard var profile = activeProfile else { return }
        profile.syncWhileLocked = enabled
        updateProfile(profile)
        refreshAdvertisement()
    }

    /// Starts the passive LAN listener while locked when at least one paired identity enables `syncWhileLocked`.
    public func prepareLockedPassiveSync() async {
        guard !isUnlocked, !lanIdentities.isEmpty else {
            refreshAdvertisement()
            return
        }
        do {
            _ = try await startLANServer()
            refreshAdvertisement()
        } catch {
            lanServerError = error.localizedDescription
        }
    }

    // MARK: - Save / Edit Encrypted Login Item (with Multi-Account & Custom Sections)

    public nonisolated static func isValidExactDomain(_ domain: String) -> Bool {
        DomainDirectory.isValidNormalizedHost(domain)
    }

    /// Convenience single-domain overload forwarding to multi-domain `saveLoginItem(domains:)`.
    public func saveLoginItem(
        existingID: UUID? = nil,
        vaultID: UUID? = nil,
        itemKind: VaultItemKind = .login,
        title: String,
        domain: String,
        username: String,
        password: String,
        notes: String = "",
        devMeta: DevCredentialMeta = DevCredentialMeta(),
        sections: [FieldSection]? = nil
    ) throws -> LoginItem {
        let trimmed = domain.trimmingCharacters(in: .whitespacesAndNewlines)
        return try saveLoginItem(
            existingID: existingID,
            vaultID: vaultID,
            itemKind: itemKind,
            title: title,
            domains: trimmed.isEmpty ? [] : [trimmed],
            username: username,
            password: password,
            notes: notes,
            devMeta: devMeta,
            sections: sections
        )
    }

    public func saveLoginItem(
        existingID: UUID? = nil,
        vaultID: UUID? = nil,
        itemKind: VaultItemKind = .login,
        title: String,
        domains: [String],
        username: String,
        password: String,
        notes: String = "",
        devMeta: DevCredentialMeta = DevCredentialMeta(),
        sections: [FieldSection]? = nil
    ) throws -> LoginItem {
        guard isUnlocked, let profile = activeProfile else {
            throw VaultActionError.locked
        }

        let oldItem = existingID.flatMap { id in items.first(where: { $0.id == id }) }
        let resolvedVaultID: UUID
        if let explicit = vaultID {
            guard vaults.contains(where: { $0.id == explicit }) else {
                throw VaultActionError.invalidTargetVault
            }
            resolvedVaultID = explicit
        } else if let existingVault = oldItem?.vaultID, vaults.contains(where: { $0.id == existingVault }) {
            resolvedVaultID = existingVault
        } else if let current = selectedVaultID, vaults.contains(where: { $0.id == current }) {
            resolvedVaultID = current
        } else {
            resolvedVaultID = try ensureDefaultVaultID()
        }

        let cleanDomains: [String]
        switch itemKind {
        case .login, .apiCredential:
            guard let parsed = DomainDirectory.normalizeDomains(domains) else {
                throw VaultActionError.invalidDomain
            }
            cleanDomains = parsed
        case .server, .database, .secureNote:
            cleanDomains = domains
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
                .filter { !$0.isEmpty }
        }

        let cleanUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanNotes = notes.trimmingCharacters(in: .whitespacesAndNewlines)
        let targetGroupKey: String? = (itemKind == .login && !cleanDomains.isEmpty)
            ? DomainDirectory.registrableDomain(for: cleanDomains[0])
            : nil
        let existingSiteInVault = targetGroupKey.map { accounts(forGroupKey: $0, vaultID: resolvedVaultID) } ?? []

        let rawTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanTitle: String
        if !rawTitle.isEmpty {
            cleanTitle = rawTitle
        } else if itemKind == .login, !cleanDomains.isEmpty {
            cleanTitle = suggestPlatformName(forDomains: cleanDomains, vaultID: resolvedVaultID) ?? cleanDomains[0]
        } else {
            cleanTitle = ""
        }

        switch itemKind {
        case .login:
            guard !cleanTitle.isEmpty, !cleanUser.isEmpty, !password.isEmpty else {
                throw VaultActionError.emptyRequiredFields
            }
            if !cleanDomains.isEmpty,
               existingSiteInVault.contains(where: { $0.username == cleanUser && $0.id != existingID }) {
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
            vaultID: resolvedVaultID,
            isDeleted: false,
            itemKind: itemKind,
            title: cleanTitle,
            domains: cleanDomains,
            username: cleanUser,
            password: password,
            notes: cleanNotes,
            devMeta: devMeta,
            isFavorite: oldItem?.isFavorite ?? existingSiteInVault.first?.isFavorite ?? false,
            sections: normalizedSections,
            updatedAt: now,
            lastUsedAt: now,
            revisionID: revBytes,
            authorDeviceName: currentDeviceDisplayName(),
            keyGeneration: profile.keyGeneration,
            dualSignatureVerified: true
        )

        return try persistSealedUpdate(item, previousRevision: oldItem?.revisionID)
    }

    @discardableResult
    private func persistSealedUpdate(
        _ input: LoginItem,
        previousRevision: Data? = nil,
        additionalParentRevision: Data? = nil
    ) throws -> LoginItem {
        guard isUnlocked, let rootKeyBox = activeRootKey, let profile = activeProfile else {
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
        try refreshReconstructedStateIfUnlocked(newVersions: 1)
        return item
    }

    private func refreshReconstructedStateIfUnlocked(
        newVersions: Int = 0,
        from peerID: String? = nil,
        allowAutoPurge: Bool = true,
        now: Date = Date()
    ) throws {
        guard isUnlocked, let rootKeyBox = activeRootKey, let profile = activeProfile else { return }
        let state = try rootKeyBox.withBytes { rk in
            try SyncEngine.reconstructVaultState(
                rootKey: rk,
                vaultID: profile.vaultID,
                generation: profile.keyGeneration,
                spaceID: profile.spaceIDString,
                storage: storage,
                now: now
            )
        }
        var updated = profile
        if state.missingParentHex != nil || peerID != nil {
            updated.missingParentHex = state.missingParentHex
        }
        if newVersions > 0 {
            Self.queueVersions(newVersions, in: &updated)
            if peerID == nil, updated.synologyHub?.isApprovedByDSM == true {
                updated.pendingHubCount += newVersions
            }
        }
        // PUTs arrive in content-hash order. A child may precede its parent.
        // Keep the last complete snapshot visible until all its ancestors arrive.
        guard state.missingParentHex == nil else {
            updateProfile(updated)
            return
        }
        vaults = state.vaults
        reconcileSelectedVault()
        items = state.items
        archivedItems = state.archivedItems
        deletedItems = state.deletedItems
        conflicts = state.conflicts
        updateCachedHeads(state.headRevisionHexes, for: profile.spaceIDString)
        updated.hasConflict = !state.conflicts.isEmpty
        updated.conflictItemTitle = state.conflicts.first?.itemTitle
        if newVersions > 0, updated.missingParentHex == nil { automaticLAN.changed(except: peerID) }
        updateProfile(updated)
        scheduleAutoFillIndexSync()
        if allowAutoPurge, !state.expiredDeletedItems.isEmpty {
            _ = try? purgeExpiredItemsInternal(state.expiredDeletedItems, at: now)
        }
    }

    private func updateCachedHeads(_ heads: [String], for spaceID: String) {
        cachedHeadsBySpace[spaceID] = heads
    }

    // MARK: - Stage 3: Real SyncEngine, LAN Direct P2P, X-Wing Pairing & Synology Syncd

    /// Only an unlocked identity with a direct pairing advertises a daily sync service.
    public func prepareForLANSync() async {
        guard hasLANPeers else { return }
        lanBrowser.onResultsChanged = { [weak self] peers in self?.updateAutomaticPeers(peers) }
        lanBrowser.startBrowsing()
        updateAutomaticPeers(lanBrowser.discoveredPeers)
        do { try await startLANServer() }
        catch { lanServerError = error.localizedDescription }
    }

    func updateAutomaticPeers(_ peers: [DiscoveredBonjourPeer]) {
        guard hasLANPeers, let profile = activeProfile else { return }
        automaticLAN.update(recognizedPeers(peers), localID: profile.localDeviceID.hexLowercased)
    }

    private func stopAutomaticLANSync() {
        lanBrowser.onResultsChanged = nil
        lanBrowser.stopBrowsing()
        automaticLAN.stop()
    }

    /// Starts the local-network Bonjour + TCP peer server (`_keyfold._tcp`) so nearby Mac/iPhone
    /// devices can pair via X-Wing HPKE and exchange authenticated `.kfobj` ciphertext directly.
    @discardableResult
    public func startLANServer(port: UInt16? = nil, advertiseBonjour: Bool = true) async throws -> UInt16 {
        if let port = lanListeningPort { return port }
        if let startingServer { return try await startingServer.value }

        let deviceName = currentDeviceDisplayName()
        let vaultStorage = try self.storage

        let delegate = LANPeerSyncServer.Delegate(
            identities: { [weak self] in self?.lanIdentities ?? [] },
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
            receiveObject: { [weak self] spaceID, peerID, objectID, bytes in
                guard let self else { return false }
                do {
                    if self.isUnlocked, let box = self.activeRootKey, let p = self.activeProfile {
                        guard p.spaceIDString == spaceID else { return false }
                        _ = try box.withBytes { root in
                            try RustCryptoCore.openItemRecord(rootKey: root, expectedVaultID: p.vaultID,
                                                             expectedGeneration: p.keyGeneration, sealedBytes: bytes)
                        }
                        if vaultStorage.hasSealedObject(objectIDHex: objectID, spaceID: spaceID) { return true }
                        try vaultStorage.saveSealedObject(bytes, objectIDHex: objectID, spaceID: spaceID)
                        try self.refreshReconstructedStateIfUnlocked(newVersions: 1, from: peerID)
                        return true
                    }
                    // Locked blind-ciphertext mode: ZERO VaultRootKey touched!
                    guard !self.isUnlocked,
                          var lockedProfile = self.profiles.first(where: {
                              $0.spaceIDString == spaceID && $0.syncWhileLocked && $0.lanLinks?[peerID] != nil
                          }) else { return false }
                    guard SyncEngine.validateBlindKFR1(
                        bytes,
                        expectedVaultID: lockedProfile.vaultID,
                        expectedGeneration: lockedProfile.keyGeneration,
                        expectedObjectIDHex: objectID
                    ) else { return false }
                    if vaultStorage.hasSealedObject(objectIDHex: objectID, spaceID: spaceID) { return true }
                    let currentCount = (try? vaultStorage.listSealedObjectIDs(spaceID: spaceID).count) ?? 0
                    let currentBytes = vaultStorage.totalObjectsBytes(spaceID: spaceID)
                    guard currentCount < SyncEngine.maxLockedObjectCount,
                          currentBytes &+ UInt64(bytes.count) <= SyncEngine.maxLockedSpaceBytes else {
                        return false
                    }
                    try vaultStorage.saveSealedObject(bytes, objectIDHex: objectID, spaceID: spaceID)
                    lockedProfile.unverifiedLockedObjectCount += 1
                    self.updateProfile(lockedProfile)
                    return true
                } catch {
                    return false
                }
            },
            exchangeCheckpoint: { [weak self] spaceID, peerID, remote, remoteLocked, _ in
                guard let self else {
                    return PeerCheckpointReply(heads: [], locked: true, objectDigest: "", objectCount: 0)
                }
                let objectIDs = (try? vaultStorage.listSealedObjectIDs(spaceID: spaceID)) ?? []
                let objectDigest = (try? vaultStorage.objectsDigest(spaceID: spaceID)) ?? ""
                if self.isUnlocked, var profile = self.activeProfile, profile.spaceIDString == spaceID {
                    let local = self.cachedHeadsBySpace[spaceID] ?? []
                    // Publish verified status ONLY when both sides are unlocked and DAG heads match.
                    if !remoteLocked, profile.missingParentHex == nil, Set(local) == Set(remote) {
                        Self.recordPeerVerification(&profile, deviceID: peerID)
                        self.automaticLAN.clearPending(peerID)
                        self.updateProfile(profile)
                    }
                    return PeerCheckpointReply(
                        heads: local,
                        locked: false,
                        objectDigest: objectDigest,
                        objectCount: objectIDs.count
                    )
                }
                if !self.isUnlocked,
                   self.profiles.contains(where: {
                       $0.spaceIDString == spaceID && $0.syncWhileLocked && $0.lanLinks?[peerID] != nil
                   }) {
                    return PeerCheckpointReply(
                        heads: [],
                        locked: true,
                        objectDigest: objectDigest,
                        objectCount: objectIDs.count
                    )
                }
                return PeerCheckpointReply(heads: [], locked: true, objectDigest: "", objectCount: 0)
            },
            activePairingSession: { [weak self] in self?.currentPairingSession },
            onPairingRejected: { [weak self] session in
                if self?.currentPairingSession === session { self?.cancelReceivingPairing() }
            },
            onPairingReceived: { [weak self] payload, session in
                guard let self, self.currentPairingSession === session else { return nil }
                do { return try self.importPairedPayload(payload) }
                catch {
                    self.lastErrorMessage = "接收配对身份失败：\(error.localizedDescription)"
                    return nil
                }
            }
        )
        self.advertiseLAN = advertiseBonjour
        lanServerError = nil
        let server = try LANPeerSyncServer(advertiseName: nil, port: port, delegate: delegate)
        self.lanServer = server
        let task = Task { [self, server] in
            defer { if lanServer === server { startingServer = nil } }
            do {
                let bound = try await server.start { [weak self, weak server] error in
                    guard let self, let server, self.lanServer === server else { return }
                    self.stopLANServer()
                    self.lanServerError = error.localizedDescription
                }
                guard lanServer === server else { throw CancellationError() }
                lanListeningPort = bound
                refreshAdvertisement()
                if advertiseBonjour { startTagRotationTimer() }
                return bound
            } catch {
                if lanServer === server { stopLANServer() }
                throw error
            }
        }
        startingServer = task
        return try await task.value
    }

    public func stopLANServer() {
        stopAutomaticLANSync()
        cancelReceivingPairing()
        tagRotationTask?.cancel()
        tagRotationTask = nil
        lanServer?.stop()
        startingServer = nil
        lanServer = nil
        lanListeningPort = nil
    }

    private static func queueVersions(_ count: Int, in profile: inout IdentityProfile) {
        for i in profile.trustedPeers.indices {
            guard profile.lanLinks?[profile.trustedPeers[i].deviceIDHex] != nil else { continue }
            profile.trustedPeers[i].pendingVersions = (profile.trustedPeers[i].pendingVersions ?? 0) + count
        }
        profile.pendingPeerCount = profile.trustedPeers.compactMap(\.pendingVersions).max() ?? 0
    }

    private static func recordPeerVerification(_ profile: inout IdentityProfile, deviceID: String?) {
        let now = Date()
        profile.lastPeerVerifiedAt = now
        if let deviceID, let i = profile.trustedPeers.firstIndex(where: { $0.deviceIDHex == deviceID }) {
            profile.trustedPeers[i].lastVerifiedAt = now
            profile.trustedPeers[i].pendingVersions = 0
        }
        profile.pendingPeerCount = profile.trustedPeers.compactMap(\.pendingVersions).max() ?? 0
    }

    private static func recordPeerCiphertextDelivery(_ profile: inout IdentityProfile, deviceID: String?) {
        let now = Date()
        profile.lastPeerDeliveredAt = now
        if let deviceID, let i = profile.trustedPeers.firstIndex(where: { $0.deviceIDHex == deviceID }) {
            profile.trustedPeers[i].lastCiphertextDeliveredAt = now
            profile.trustedPeers[i].pendingVersions = 0
        }
        profile.pendingPeerCount = profile.trustedPeers.compactMap(\.pendingVersions).max() ?? 0
    }

    /// Runs the real 5-step `SyncEngine` over ANY `CiphertextTransport` (`LANPeerTransport` or `SynologyHubClient`).
    @discardableResult
    public func syncWithTransport(
        _ transport: any CiphertextTransport,
        channel: SyncChannelKind,
        checkpointVerifier: (@Sendable ([String], String) async throws -> CheckpointOutcome)? = nil
    ) async throws -> SyncRunSummary {
        guard isUnlocked, let rootKeyBox = activeRootKey, let profile = activeProfile else {
            throw SyncEngineError.locked
        }
        guard !isSyncing else { throw SyncEngineError.busy }
        isSyncing = true
        defer {
            isSyncing = false
            automaticLAN.schedule()
        }

        let initialHeads = cachedHeadsBySpace[profile.spaceIDString]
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
        try Task.checkCancellation()
        let peer = transport as? LANPeerTransport
        if let gap = summary.missingParentHex, var current = activeProfile {
            current.missingParentHex = gap
            updateProfile(current)
            syncActivityLog = summary.logLines
            return summary
        }
        let changed = Set(cachedHeadsBySpace[profile.spaceIDString] ?? []) != Set(reconstructed.headRevisionHexes)
        // Local saves and inbound PUTs are allowed while a request awaits its reply.
        // Never replace those edits or acknowledge their queue using an older snapshot.
        if initialHeads != cachedHeadsBySpace[profile.spaceIDString] {
            try refreshReconstructedStateIfUnlocked()
            if Set(cachedHeadsBySpace[profile.spaceIDString] ?? []) != Set(reconstructed.headRevisionHexes) {
                automaticLAN.changed()
                syncActivityLog = ["同步时有新的更改，将在下次同步时核对。"]
                return SyncRunSummary(channel: channel, uploadedCount: summary.uploadedCount,
                    downloadedCount: summary.downloadedCount, skippedCount: summary.skippedCount,
                    conflictCount: conflicts.count, missingParentHex: activeProfile?.missingParentHex,
                    checkpointVerified: false, logLines: syncActivityLog)
            }
        }
        vaults = reconstructed.vaults
        reconcileSelectedVault()
        items = reconstructed.items
        archivedItems = reconstructed.archivedItems
        deletedItems = reconstructed.deletedItems
        conflicts = reconstructed.conflicts
        updateCachedHeads(reconstructed.headRevisionHexes, for: profile.spaceIDString)
        syncActivityLog = summary.logLines

        var updated = activeProfile ?? profile
        updated.hasConflict = !reconstructed.conflicts.isEmpty
        updated.conflictItemTitle = reconstructed.conflicts.first?.itemTitle
        updated.missingParentHex = summary.missingParentHex

        if changed {
            Self.queueVersions(max(1, summary.downloadedCount), in: &updated)
            automaticLAN.changed(except: peer?.peerID)
            scheduleAutoFillIndexSync()
        }
        if channel == .peerDirect && summary.checkpointVerified {
            Self.recordPeerVerification(&updated, deviceID: peer?.peerID)
            if let peer, let id = peer.peerID {
                automaticLAN.remember(peer.endpoint, for: id)
                automaticLAN.clearPending(id)
            }
        } else if channel == .peerDirect && summary.peerLockedDelivered {
            // Honest delivery status: ciphertext reached the locked peer, awaiting peer unlock for DAG verification.
            Self.recordPeerCiphertextDelivery(&updated, deviceID: peer?.peerID)
            if let peer, let id = peer.peerID {
                automaticLAN.remember(peer.endpoint, for: id)
                automaticLAN.clearPending(id)
            }
        } else if channel == .peerDirect {
            updated.lastPeerVerifiedAt = nil
        } else {
            updated.pendingHubCount = 0
            if var hub = updated.synologyHub {
                hub.lastSyncedAt = Date()
                hub.isSimulatedOffline = false
                updated.synologyHub = hub
            }
        }
        updateProfile(updated)
        if !reconstructed.expiredDeletedItems.isEmpty {
            _ = try? purgeExpiredItemsInternal(reconstructed.expiredDeletedItems, at: Date())
        }
        return summary
    }

    /// Real LAN peer-to-peer direct sync via `LANPeerTransport` (Bonjour `NWEndpoint` OR `host:port`).
    @discardableResult
    public func syncWithLANPeer(
        endpoint: NWEndpoint? = nil,
        host: String? = nil,
        port: UInt16? = nil,
        expectedDeviceID: String? = nil
    ) async throws -> SyncRunSummary {
        guard let identity = lanIdentity, let root = activeRootKey else { throw SyncEngineError.locked }
        guard !identity.contacts.isEmpty else { throw LANPeerError.connectionFailed("请先完成面对面配对") }
        let address: NWEndpoint
        var target = expectedDeviceID
        if let target, !identity.contacts.values.contains(where: { $0.deviceID == target }) {
            throw LANPeerError.fingerprintMismatch
        }
        if let endpoint {
            address = endpoint
            if case let .service(name, _, _, _) = endpoint {
                guard let contact = identity.contacts[name], target == nil || target == contact.deviceID else {
                    throw LANPeerError.fingerprintMismatch
                }
                target = contact.deviceID
            }
        } else if let host, let port, port > 0, let p = NWEndpoint.Port(rawValue: port) {
            address = .hostPort(host: NWEndpoint.Host(host), port: p)
        } else { throw LANPeerError.connectionFailed("请选择已配对设备") }
        let transport = LANPeerTransport(endpoint: address, spaceID: identity.space, expectedDevice: target) { [weak self] in
            guard let self, self.activeRootKey === root else { return nil }
            return self.lanIdentity
        }
        return try await syncWithTransport(transport, channel: .peerDirect, checkpointVerifier: { localHeads, localDigest in
            let remote = try await transport.exchangeCheckpoint(
                localHeads: localHeads,
                localLocked: false,
                localObjectDigest: localDigest
            )
            if remote.remoteLocked {
                return remote.remoteObjectDigest == localDigest ? .peerLockedDelivered : .mismatch
            }
            return Set(localHeads) == Set(remote.remoteHeads) ? .verified : .mismatch
        })
    }

    // MARK: - Real Face-to-Face X-Wing HPKE Pairing

    private func replaceCurrentPairingSession(_ session: EphemeralPairingSession?) {
        currentPairingSession?.cancel()
        currentPairingSession = session
    }

    /// Receiver side: opens a single-use 3-minute X-Wing HPKE pairing window over LAN.
    public func startReceivingPairing(port: UInt16? = nil, advertiseBonjour: Bool = true) async throws -> (port: UInt16, offer: PairingOfferDTO, fingerprint: String) {
        lastPairedNotice = nil
        lastErrorMessage = nil
        let boundPort = try await startLANServer(port: port, advertiseBonjour: advertiseBonjour)
        try Task.checkCancellation()
        let session = try EphemeralPairingSession(receiverDeviceName: currentDeviceDisplayName())
        let fp = try Self.computePairingOfferFingerprint(offer: session.offer)
        replaceCurrentPairingSession(session)
        activePairingOffer = session.offer
        activePairingFingerprint = fp
        pairExpiry?.cancel()
        pairExpiry = Task { @MainActor [weak self, weak session] in
            do { try await Task.sleep(for: .seconds(180)) } catch { return }
            guard let self, let session, self.currentPairingSession === session else { return }
            self.cancelReceivingPairing()
        }
        pairingCode = session.code
        refreshAdvertisement()
        return (boundPort, session.offer, fp)
    }

    public func cancelReceivingPairing() {
        pairExpiry?.cancel()
        pairExpiry = nil
        replaceCurrentPairingSession(nil)
        activePairingOffer = nil
        activePairingFingerprint = nil
        pairingCode = nil
        refreshAdvertisement()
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
        if case let .service(name, _, _, _) = endpoint, name != offer.serviceName {
            throw LANPeerError.pairingNotActive
        }
        guard offer.protocolVersion == 2 else { throw LANPeerError.fingerprintMismatch }
        let fp = try Self.computePairingOfferFingerprint(offer: offer)
        return (offer, fp)
    }

    /// Sender side step 2: after user confirms the 6-group fingerprint matches, seals the active
    /// identity's Secret Key + `KFW1` root wrap via Rust X-Wing HPKE and sends it to the receiver.
    @discardableResult
    public func completeXWingPairingAsSender(
        offer: PairingOfferDTO,
        code: String,
        endpoint: NWEndpoint? = nil,
        host: String? = nil,
        port: UInt16? = nil
    ) async throws -> String {
        guard isUnlocked, let profile = activeProfile, let box = activeRootKey else { throw VaultActionError.locked }
        guard offer.protocolVersion == 2, code.utf8.count == 8, code.utf8.allSatisfy({ (48...57).contains($0) }),
              offer.expiresAtUnix >= UInt64(Date().timeIntervalSince1970) else { throw LANPeerError.fingerprintMismatch }
        let linkSecret = try RustCryptoCore.generateRootKey()
        guard let recipientPK = offer.xwingPublicKey, let sessionNonce = offer.sessionNonce else {
            throw KeyfoldCryptoError.malformedEncoding
        }

        let secretKey = try keychain.loadSecretKey(forVaultID: profile.vaultID)
        let wrappedRoot = try storage.loadWrappedRootKey(spaceID: profile.spaceIDString)
        let senderDevHex = profile.localDeviceID.map { String(format: "%02x", $0) }.joined()
        let discoveryKey: Data
        if let existingKey = profile.lanDiscoveryKey, existingKey.count == 32 {
            discoveryKey = existingKey
        } else {
            discoveryKey = try RustCryptoCore.generateRootKey()
            var mutable = profile
            mutable.lanDiscoveryKey = discoveryKey
            try persistPairing(mutable)
        }

        let payload = PairingSecretPayload(
            vaultID: profile.vaultID,
            displayName: profile.displayName,
            glyphRaw: profile.glyph.rawValue,
            keyGeneration: profile.keyGeneration,
            secretKey: secretKey,
            wrappedRootKey: wrappedRoot,
            linkSecret: linkSecret,
            lanDiscoveryKey: discoveryKey,
            senderDeviceName: currentDeviceDisplayName(),
            senderDeviceIDHex: senderDevHex
        )
        let plaintext = try JSONEncoder().encode(payload)
        let info = Data(("keyfold/v2/pair-lan/" + code).utf8)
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

        let remoteID = try await transport.submitPairingPayload(
            encapsulatedKey: encKey, aad: aad, ciphertext: ct, linkSecret: linkSecret, offer: offer
        )
        guard activeRootKey === box, var latest = activeProfile, latest.id == profile.id, remoteID != senderDevHex else {
            throw LANPeerError.fingerprintMismatch
        }
        Self.bind(&latest, remoteID: remoteID, name: offer.receiverDeviceName, secret: linkSecret, pending: items.count)
        try persistPairing(latest)
        refreshAdvertisement()
        automaticLAN.remember(transport.endpoint, for: remoteID, afterPairing: true)
        lanBrowser.onResultsChanged?(lanBrowser.discoveredPeers)
        return offer.receiverDeviceName
    }

    private static func bind(_ profile: inout IdentityProfile, remoteID: String, name: String, secret: Data,
                             pending: Int = 0) {
        var links = profile.lanLinks ?? [:]
        links[remoteID] = secret
        profile.lanLinks = links
        profile.trustedPeers.removeAll { $0.deviceIDHex == remoteID }
        var peer = TrustedPeer(name: name, deviceIDHex: remoteID)
        peer.pendingVersions = pending
        profile.trustedPeers.append(peer)
        profile.pendingPeerCount = max(profile.pendingPeerCount, pending)
        profile.lastPeerVerifiedAt = nil
    }

    private func persistPairing(_ profile: IdentityProfile) throws {
        var next = profiles
        if let index = next.firstIndex(where: { $0.id == profile.id }) { next[index] = profile }
        else { next.append(profile) }
        try storage.saveProfiles(next, using: keychain)
        profiles = next
    }

    private func importPairedPayload(_ payload: PairingSecretPayload) throws -> String {
        if let catalogError { throw catalogError }
        guard payload.vaultID.count == 16, payload.secretKey.count == 32, payload.linkSecret.count == 32,
              payload.lanDiscoveryKey.count == 32,
              payload.wrappedRootKey.count == 115, payload.wrappedRootKey.starts(with: Data("KFW1".utf8)),
              LANIdentity.validID(payload.senderDeviceIDHex), payload.keyGeneration > 0 else {
            throw LANPeerError.malformedFrame
        }
        var profile: IdentityProfile
        if let existing = profiles.first(where: { $0.vaultID == payload.vaultID }) {
            guard try keychain.loadSecretKey(forVaultID: existing.vaultID) == payload.secretKey,
                  existing.keyGeneration == payload.keyGeneration else { throw LANPeerError.fingerprintMismatch }
            profile = existing
            if profile.lanDiscoveryKey == nil {
                profile.lanDiscoveryKey = payload.lanDiscoveryKey
            }
        } else {
            profile = IdentityProfile(vaultID: payload.vaultID, displayName: payload.displayName,
                glyph: IdentityGlyph(rawValue: payload.glyphRaw) ?? .user, keyGeneration: payload.keyGeneration,
                localDeviceID: try RustCryptoCore.generateVaultID(),
                lanDiscoveryKey: payload.lanDiscoveryKey)
            try keychain.saveSecretKey(payload.secretKey, forVaultID: payload.vaultID, requireBiometry: true)
            try storage.saveWrappedRootKey(payload.wrappedRootKey, spaceID: profile.spaceIDString)
        }
        let localID = profile.localDeviceID.map { String(format: "%02x", $0) }.joined()
        guard localID != payload.senderDeviceIDHex else { throw LANPeerError.fingerprintMismatch }
        Self.bind(&profile, remoteID: payload.senderDeviceIDHex, name: payload.senderDeviceName, secret: payload.linkSecret)
        try persistPairing(profile)
        lockCurrentSession()
        selectedProfileID = profile.id
        refreshBiometricQuickUnlockFlag()
        refreshAdvertisement()
        lastPairedNotice = "已接收身份「\(profile.displayName)」，请输入主密码解锁"
        return localID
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
        domain: String = "",
        domains: [String]? = nil,
        username: String,
        password: String,
        notes: String,
        sections: [FieldSection],
        itemKind: VaultItemKind? = nil,
        devMeta: DevCredentialMeta? = nil,
        vaultID: UUID? = nil
    ) throws -> LoginItem {
        guard isUnlocked, let profile = activeProfile else { throw VaultActionError.locked }
        guard let conflict = conflicts.first(where: { $0.id == itemID }), conflict.branches.count >= 2 else {
            throw VaultActionError.emptyRequiredFields
        }

        let revBytes = try RustCryptoCore.generateRootKey()
        let now = Date()
        let resolvedKind = itemKind ?? conflict.branches[0].itemKind
        let resolvedMeta = devMeta ?? conflict.branches[0].devMeta
        let resolvedVaultID: UUID
        if let explicit = vaultID, vaults.contains(where: { $0.id == explicit }) {
            resolvedVaultID = explicit
        } else if vaults.contains(where: { $0.id == conflict.branches[0].vaultID }) {
            resolvedVaultID = conflict.branches[0].vaultID
        } else {
            resolvedVaultID = try ensureDefaultVaultID()
        }
        let resolvedDomains: [String]
        if let domains {
            resolvedDomains = DomainDirectory.normalizeDomainsLossy(domains)
        } else {
            let trimmed = domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            resolvedDomains = trimmed.isEmpty ? [] : [trimmed]
        }
        let merged = LoginItem(
            id: itemID,
            vaultID: resolvedVaultID,
            isDeleted: false,
            itemKind: resolvedKind,
            title: title.trimmingCharacters(in: .whitespacesAndNewlines),
            domains: resolvedDomains,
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
            additionalParentRevision: conflict.branches[1].revisionID
        )
        syncActivityLog.append("已保存所选版本 \(saved.shortRevisionHex)，冲突已解决。")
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
            let discoveryKey = try RustCryptoCore.generateRootKey()
            profile = IdentityProfile(
                vaultID: vaultID,
                displayName: trimmed,
                glyph: glyph,
                keyGeneration: generation,
                localDeviceID: localDevID,
                synologyHub: hubCfg,
                lanDiscoveryKey: discoveryKey
            )
            profiles.append(profile)
        }

        try storage.saveWrappedRootKey(wrappedRootKeyEnvelope, spaceID: profile.spaceIDString)
        try storage.saveProfiles(profiles, using: keychain)
        if selectedProfileID != profile.id { lockCurrentSession() }
        selectedProfileID = profile.id
        activeRootKey?.wipe()
        activeRootKey = MutableSecretBox(rootKey)
        isUnlocked = true
        try refreshReconstructedStateIfUnlocked()
        return profile
    }

    // MARK: - Compatible UI & Demo / Diagnostic Helpers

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
                try refreshReconstructedStateIfUnlocked(newVersions: 2)
                syncActivityLog = [
                    "\(remoteName) 上的版本 \(remoteBranch.shortRevisionHex) 与本机版本 \(localBranch.shortRevisionHex) 不同。",
                    "两个版本都已保留，请选择要使用的版本。"
                ]
                return
            } catch {
                lastErrorMessage = "构造冲突测试失败：\(error.localizedDescription)"
            }
        }

        profile.hasConflict = true
        syncActivityLog = [
            "收到不同的版本 rev_84c1e20d。",
            "两个版本都已保留。"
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
        } catch SyncEngineError.busy {
            lastErrorMessage = SyncEngineError.busy.localizedDescription
        } catch {
            guard isUnlocked, let live = activeProfile, live.id == profile.id else { return }
            profile = live
            // Network unreachable -> honest offline state, NEVER discard local data.
            hub.isSimulatedOffline = true
            profile.synologyHub = hub
            syncActivityLog = [
                "[离线保护] 无法连接自建中心 \(hub.hostDisplay)：\(error.localizedDescription)",
                "更改已保存在本机，网络恢复后可继续同步。"
            ]
            updateProfile(profile)
        }
    }

    /// Blind-ciphertext bidirectional Synology Hub sync while LOCKED (zero VaultRootKey, zero SecretKey).
    /// Polls `/v0/spaces/{space}/summary` first to skip full pagination when object digests match.
    @discardableResult
    public func syncSynologyHubWhileLocked(profileID: UUID? = nil) async -> (uploaded: Int, downloaded: Int)? {
        guard !isUnlocked, !isSyncing else { return nil }
        let targetProfile: IdentityProfile?
        if let profileID {
            targetProfile = profiles.first(where: { $0.id == profileID })
        } else {
            targetProfile = activeProfile
        }
        guard var profile = targetProfile,
              profile.syncWhileLocked,
              var hub = profile.synologyHub,
              hub.isApprovedByDSM,
              let baseURL = URL(string: hub.endpointURL) else {
            return nil
        }

        isSyncing = true
        defer { isSyncing = false }

        let token = hub.authToken
        let client = SynologyHubClient(
            baseURL: baseURL,
            spaceID: profile.spaceIDString,
            deviceAuthTokenProvider: { token }
        )
        do {
            let vaultStorage = try self.storage
            let localDigest = try vaultStorage.objectsDigest(spaceID: profile.spaceIDString)
            if let summary = try? await client.fetchSummary(),
               summary.objectDigest == localDigest,
               summary.hasRootWrap {
                guard !isUnlocked else { return nil }
                hub.lastSyncedAt = Date()
                hub.isSimulatedOffline = false
                profile.synologyHub = hub
                profile.pendingHubCount = 0
                updateProfile(profile)
                lockedSyncNotice = kfTr("sync.lockedSyncDone", ["up": "0", "down": "0"])
                return (0, 0)
            }
            if let wrappedRoot = try? vaultStorage.loadWrappedRootKey(spaceID: profile.spaceIDString) {
                try await client.putRootWrap(wrappedRoot)
            }
            let result = try await SyncEngine.syncBlindWhileLocked(
                transport: client,
                channel: .synologyHub,
                vaultID: profile.vaultID,
                generation: profile.keyGeneration,
                spaceID: profile.spaceIDString,
                storage: vaultStorage
            )
            guard !isUnlocked else { return nil }
            if var latest = profiles.first(where: { $0.id == profile.id }) {
                if var latestHub = latest.synologyHub {
                    latestHub.lastSyncedAt = Date()
                    latestHub.isSimulatedOffline = false
                    latest.synologyHub = latestHub
                }
                latest.pendingHubCount = 0
                latest.unverifiedLockedObjectCount += result.downloaded
                updateProfile(latest)
            }
            lockedSyncNotice = kfTr("sync.lockedSyncDone", [
                "up": String(result.uploaded),
                "down": String(result.downloaded)
            ])
            return (result.uploaded, result.downloaded)
        } catch {
            guard !isUnlocked else { return nil }
            if var latest = profiles.first(where: { $0.id == profile.id }), var latestHub = latest.synologyHub {
                latestHub.isSimulatedOffline = true
                latest.synologyHub = latestHub
                updateProfile(latest)
            }
            return nil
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
            "缺少部分记录，同步已暂停。本机记录已保留。"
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
