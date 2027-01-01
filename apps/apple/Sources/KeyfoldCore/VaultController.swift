import CryptoKit
import Foundation
import KeyfoldTransport
import Security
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
    case missingTitle
    case missingHost
    case invalidDatabaseAddress
    case invalidServerAddress
    case missingNoteBody
    case invalidDomain
    case duplicateUsername
    case duplicateIdentityName
    case wrongCurrentPassword
    case masterPasswordTooShort
    case masterPasswordGuessable
    case emptyVaultName
    case duplicateVaultName
    case cannotDeleteLastVault
    case invalidTargetVault
    case vaultNotFound
    case sharedStorageIncomplete
    case missingPasskeyPrivateKey
    case concurrentModification
    case importInProgress

    public var errorDescription: String? {
        switch self {
        case .locked: return "保险库已锁定，请先解锁"
        case .emptyRequiredFields: return "请填写必填项"
        case .missingTitle: return "请填写名称"
        case .missingHost: return "请填写主机地址"
        case .invalidServerAddress: return kfTr("editor.invalidServerAddress")
        case .invalidDatabaseAddress: return kfTr("editor.invalidDatabaseAddress")
        case .missingNoteBody: return "请填写加密笔记或密钥正文"
        case .invalidDomain: return kfTr("editor.invalidDomain")
        case .duplicateUsername: return "这个用户名已存在，请打开原账号编辑"
        case .duplicateIdentityName: return "请选择其他名称，以便区分身份"
        case .wrongCurrentPassword: return "当前主密码验证失败"
        case .masterPasswordTooShort: return kfTr("masterPassword.tooShort")
        case .masterPasswordGuessable: return kfTr("masterPassword.guessable")
        case .emptyVaultName: return kfTr("vault.errEmptyName")
        case .duplicateVaultName: return kfTr("vault.errDuplicateName")
        case .cannotDeleteLastVault: return kfTr("vault.errLastVault")
        case .invalidTargetVault: return kfTr("vault.errInvalidTarget")
        case .vaultNotFound: return kfTr("vault.errInvalidTarget")
        case .sharedStorageIncomplete: return "共享存储同步尚未完整，已中止此安全操作"
        case .missingPasskeyPrivateKey: return "通行密钥私钥未能恢复，已拒绝写入不完整记录"
        case .concurrentModification: return "条目已被其他进程修改，请重试"
        case .importInProgress: return kfTr("migrate.busy")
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
    @Published public private(set) var isUnlocked: Bool = false {
        didSet {
            if isUnlocked { lastActive = .now }
            refreshAdvertisement()
        }
    }
    /// The last thing the user did here, in a paired browser or through an approved command.
    /// It counts the time that the computer sleeps.
    var lastActive = ContinuousClock.now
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
    @Published public private(set) var biometricQuickUnlockEnabled = false
    @Published public private(set) var quickMode = 0
    @Published public private(set) var quickHours = RustCryptoCore.quickInfo(Data(), 3)
    @Published public private(set) var passwordVerifiedAt: Int64 = 0
    /// The password typed for this session would not be accepted as a new one. Memory only.
    @Published private var typedPasswordIsWeak = false
    public var shouldReplaceMasterPassword: Bool { passwordVerifiedAt > 0 && typedPasswordIsWeak }
    private var quickExpiryTask: Task<Void, Never>?
    public static let quickPeriods: [Int] = {
        var periods: [Int] = []
        while case let h = RustCryptoCore.quickInfo(Data(), Int32(10 + periods.count)), h > 0 {
            periods.append(h)
        }
        return periods
    }()
    /// Pending FIDO CXP import preview & token handed off by iOS 26+ / macOS 26+ `ASCredentialImportManager`.
    /// `pendingCXPImportPreview` holds ONLY redacted UI-safe metadata (zero Passkey private keys);
    /// the full payload lives inside `storedMigrationPreviews` bound strictly to `unlockSessionID`.
    @Published public var pendingCXPImportPreview: MigrationPreviewDTO?
    @Published public var pendingCXPPreviewStorageToken: UUID?
    @Published public var pendingCXPImportError: String?
    @Published public var pendingCXPImportToken: UUID?
    @Published public private(set) var unlockSessionID: UUID = UUID()

    private struct StoredMigrationPreview {
        let sessionID: UUID
        let preview: MigrationPreviewDTO
        let sourceURL: URL?
        let sourceSHA256: Data?
        let sourceIdentity: ExportFileIdentity?
    }

    private struct CommittedMigrationSource {
        let shredToken: UUID
        let sessionID: UUID
        let url: URL
        let sha256: Data
        let identity: ExportFileIdentity
    }

    /// In-session private store for Passkey cryptographic material (`privateKeyPkcs8`, `hmacSecret`).
    /// Published SwiftUI `@Published` arrays (`items`, `archivedItems`, `deletedItems`, `conflicts`)
    /// NEVER carry plaintext Passkey private keys. Wiped immediately on `lockCurrentSession()`.
    private var unlockedPasskeySecrets: [String: (privateKeyPkcs8: String, hmacSecret: String)] = [:]
    public private(set) var itemsStateGeneration: UInt64 = 0
    private var storedMigrationPreviews: [UUID: StoredMigrationPreview] = [:]
    private var lastCommittedMigrationSource: CommittedMigrationSource?
    private var activeUnlockAttemptID: UUID?
    #if DEBUG
    /// Test seam invoked immediately before each core merge operation (`F891`).
    internal var mergeBeforeOperationHook: ((String) -> Void)?
    #endif

    private static func passkeySecretKey(
        itemID: UUID,
        revisionID: Data,
        rpID: String,
        credentialID: String
    ) -> String {
        "\(itemID.uuidString.lowercased())|\(revisionID.base64EncodedString())|\(rpID.lowercased())|\(credentialID)"
    }

    internal func cacheAndRedactPasskeys(in item: LoginItem) -> LoginItem {
        guard !item.passkeys.isEmpty else { return item }
        var redacted = item
        redacted.passkeys = item.passkeys.map { pk in
            let k = Self.passkeySecretKey(
                itemID: item.id,
                revisionID: item.revisionID,
                rpID: pk.rpId,
                credentialID: pk.credentialId
            )
            if !pk.privateKeyPkcs8.isEmpty || !pk.hmacSecret.isEmpty {
                unlockedPasskeySecrets[k] = (
                    privateKeyPkcs8: pk.privateKeyPkcs8,
                    hmacSecret: pk.hmacSecret
                )
            }
            var copy = pk
            copy.privateKeyPkcs8 = ""
            copy.hmacSecret = ""
            return copy
        }
        return redacted
    }

    /// Rehydrates ONLY redacted UI passkey records (`privateKeyPkcs8.isEmpty`) from the exact
    /// revision-scoped secret cache (`F196`/`F199`), never attaching stale cached HMAC secrets
    /// onto a full newly-written passkey credential.
    internal func rehydratePasskeys(
        _ passkeys: [PasskeyRecord],
        itemID: UUID,
        candidateRevisions: [Data]
    ) -> [PasskeyRecord] {
        passkeys.map { pk in
            guard pk.privateKeyPkcs8.isEmpty else { return pk }
            for rev in candidateRevisions {
                let k = Self.passkeySecretKey(
                    itemID: itemID,
                    revisionID: rev,
                    rpID: pk.rpId,
                    credentialID: pk.credentialId
                )
                if let secret = unlockedPasskeySecrets[k] {
                    var copy = pk
                    copy.privateKeyPkcs8 = secret.privateKeyPkcs8
                    if copy.hmacSecret.isEmpty { copy.hmacSecret = secret.hmacSecret }
                    return copy
                }
            }
            return pk
        }
    }

    internal func rehydratePasskeys(in item: LoginItem, fallbackRevisions: [Data] = []) -> LoginItem {
        guard !item.passkeys.isEmpty else { return item }
        var copy = item
        copy.passkeys = rehydratePasskeys(
            item.passkeys,
            itemID: item.id,
            candidateRevisions: [item.revisionID] + fallbackRevisions
        )
        return copy
    }

    /// Everything this identity holds outside its active items: archived items,
    /// items in the trash, and every version of an item whose concurrent versions are not
    /// resolved (resolving them joins the passkeys of all versions). An import is never written
    /// to any of them; the core reads them so that a passkey one of them holds is not stored a
    /// second time under another private key.
    private var setAsideItemsForMerge: [LoginItem] {
        (archivedItems + deletedItems + itemHeadBranches.values.flatMap { $0 } + conflicts.flatMap(\.branches))
            .filter { !$0.isPermanentlyDeleted }
    }

    /// A losing branch can change the merge's view without replacing the active revision.
    /// Compare the same records consulted for passkeys without rehydrating their secrets.
    internal var setAsideRevisionsForMerge: Set<Data> {
        Set(setAsideItemsForMerge.map(\.revisionID))
    }

    internal func setAsidePasskeysForMerge() -> [PasskeyRecord] {
        setAsideItemsForMerge.flatMap { rehydratePasskeys(in: $0).passkeys }
    }

    private var lastSyncedObjectsDigest: String?
    /// Objects this process wrote with a deferred refresh since the state was last rebuilt from
    /// storage: they are in the shared store, not yet in `lastSyncedObjectsDigest`, and they
    /// are our own.
    private var deferredObjectIDs: Set<String> = []
    /// The object folder's modification time when it last held nothing but what this process
    /// knows about. While it reads the same, nobody else has written.
    private var knownObjectsFolderStamp: Date?
    /// Redacted non-permanently-deleted head branches for all multi-head items (including trashed
    /// items omitted from UI `conflicts`) so restoring concurrently deleted items losslessly unions
    /// passkeys across every merged parent revision (`F339`). Cleared on lock.
    private var itemHeadBranches: [UUID: [LoginItem]] = [:]

    /// Detects out-of-process writes into the shared App Group vault directory (for example,
    /// Passkeys registered inside the macOS/iOS AutoFill extension while the main app stays
    /// unlocked) and refreshes `items` + `unlockedPasskeySecrets` before queries/writes/exports (`F328`/`F342`/`F343`).
    internal func syncFromSharedStorageIfChanged() {
        try? syncFromSharedStorageIfChangedStrict()
    }

    /// Strict variant for security-critical paths (passkey signing/mutation, export, vault deletion):
    /// fails closed if storage IO fails OR if `refreshReconstructedStateIfUnlocked` could not
    /// reconstruct the latest object set (e.g. `missingParentHex != nil` left an older snapshot in RAM, `F359`).
    internal func syncFromSharedStorageIfChangedStrict() throws {
        guard isUnlocked, let profile = activeProfile else { return }
        let currentDigest = try storage.objectsDigest(spaceID: profile.spaceIDString)
        if currentDigest != lastSyncedObjectsDigest {
            try refreshReconstructedStateIfUnlocked(allowAutoPurge: false)
            guard lastSyncedObjectsDigest == currentDigest else {
                throw VaultActionError.sharedStorageIncomplete
            }
        }
    }

    /// For a batch of deferred writes (a migration commit): reads the shared store again when
    /// another process has written to it since, and says whether it did. The AutoFill extension
    /// is such a process, and the import's hold on the vault cannot reach it. While nothing
    /// happened this costs one look at the folder.
    ///
    /// A write of the other process that lands in the instant between one of our own writes
    /// and the look at the folder right after it is not seen here; it is picked up by the full
    /// rebuild that ends the batch.
    internal func absorbForeignWritesDuringDeferredBatch() throws -> Bool {
        guard isUnlocked, let profile = activeProfile else { return false }
        let spaceID = profile.spaceIDString
        let stamp = try storage.objectsFolderStamp(spaceID: spaceID)
        if let stamp, stamp == knownObjectsFolderStamp { return false }
        let onDisk = try storage.listSealedObjectIDs(spaceID: spaceID)
        let notOurs = onDisk.filter { !deferredObjectIDs.contains($0) }
        if EncryptedVaultStorage.digest(forObjectIDs: notOurs) == lastSyncedObjectsDigest {
            knownObjectsFolderStamp = stamp
            return false
        }
        try refreshReconstructedStateIfUnlocked(allowAutoPurge: false)
        guard lastSyncedObjectsDigest == EncryptedVaultStorage.digest(forObjectIDs: onDisk) else {
            throw VaultActionError.sharedStorageIncomplete
        }
        return true
    }

    private func installReconstructedState(_ state: ReconstructedVaultState) {
        itemsStateGeneration &+= 1
        deferredObjectIDs.removeAll(keepingCapacity: true)
        knownObjectsFolderStamp = nil
        vaults = state.vaults
        reconcileSelectedVault()
        unlockedPasskeySecrets.removeAll(keepingCapacity: true)
        items = state.items.map { cacheAndRedactPasskeys(in: $0) }
        archivedItems = state.archivedItems.map { cacheAndRedactPasskeys(in: $0) }
        deletedItems = state.deletedItems.map { cacheAndRedactPasskeys(in: $0) }
        conflicts = state.conflicts.map { cb in
            ConflictBranch(
                id: cb.id,
                itemTitle: cb.itemTitle,
                domain: cb.domain,
                branches: cb.branches.map { cacheAndRedactPasskeys(in: $0) }
            )
        }
        var redactedHeadMap: [UUID: [LoginItem]] = [:]
        for (itemID, branches) in state.itemHeadBranches {
            redactedHeadMap[itemID] = branches.map { cacheAndRedactPasskeys(in: $0) }
        }
        itemHeadBranches = redactedHeadMap
        // Bind digest to the exact object set actually loaded into `state` (`F342`), NEVER re-scanning
        // live disk after installation where an out-of-process AutoFill write could have landed mid-sync.
        lastSyncedObjectsDigest = state.objectsDigest.isEmpty ? nil : state.objectsDigest
    }

    /// Returns active unlocked items with passkey private keys rehydrated strictly for authorized export.
    /// Fails closed (returns `[]`) if shared storage changed and cannot be completely reconstructed (`F359`).
    public func rehydratedActiveItemsForExport() -> [LoginItem] {
        (try? rehydratedActiveItemsForExportStrict()) ?? []
    }

    /// Throwing strict variant used by `exportVaultAsCxfData()` and system CXP export so
    /// incomplete/corrupt shared storage aborts export instead of silently exporting stale, deleted,
    /// or empty passkey sets (`F359`/`F385`).
    public func rehydratedActiveItemsForExportStrict() throws -> [LoginItem] {
        guard isUnlocked else { throw VaultActionError.locked }
        try syncFromSharedStorageIfChangedStrict()
        return items.filter { !$0.isDeleted && !$0.isArchived }.map { rehydratePasskeys(in: $0) }
    }

    /// Returns `true` if `url` resolves inside Keyfold's encrypted vault storage directory.
    /// Used to prevent plaintext `.cxf` exports from ever being written into the vault directory.
    public func isURLInsideVaultStorage(_ url: URL) -> Bool {
        guard let vaultRoot = try? storage.rootDirectory else { return false }
        let canonRoot = Self.canonicalizedPathResolvingParents(vaultRoot)
        let canonTarget = Self.canonicalizedPathResolvingParents(url)
        let rootFolded = canonRoot.lowercased()
        let targetFolded = canonTarget.lowercased()
        let prefix = canonRoot.hasSuffix("/") ? canonRoot : "\(canonRoot)/"
        let prefixFolded = rootFolded.hasSuffix("/") ? rootFolded : "\(rootFolded)/"
        return canonTarget == canonRoot
            || canonTarget.hasPrefix(prefix)
            || targetFolded == rootFolded
            || targetFolded.hasPrefix(prefixFolded)
    }

    private static func canonicalizedPathResolvingParents(_ url: URL) -> String {
        let std = url.standardizedFileURL
        if FileManager.default.fileExists(atPath: std.path) {
            return std.resolvingSymlinksInPath().path
        }
        var suffix: [String] = []
        var cursor = std
        while !FileManager.default.fileExists(atPath: cursor.path) {
            let last = cursor.lastPathComponent
            let parent = cursor.deletingLastPathComponent()
            if parent.path == cursor.path || last.isEmpty { break }
            suffix.append(last)
            cursor = parent
        }
        var resolved = cursor.resolvingSymlinksInPath()
        for comp in suffix.reversed() {
            resolved.appendPathComponent(comp)
        }
        return resolved.standardizedFileURL.path
    }

    /// Stores a parsed migration preview (including Passkey private keys) strictly inside the active
    /// unlocked session and returns an opaque token plus a redacted UI-safe preview projection.
    public func storeMigrationPreview(
        _ preview: MigrationPreviewDTO,
        sourceURL: URL? = nil,
        sourceSHA256: Data? = nil,
        sourceIdentity: ExportFileIdentity? = nil
    ) -> (token: UUID, redactedPreview: MigrationPreviewDTO) {
        let token = UUID()
        if isUnlocked {
            lastCommittedMigrationSource = nil
            storedMigrationPreviews[token] = StoredMigrationPreview(
                sessionID: unlockSessionID,
                preview: preview,
                sourceURL: sourceURL,
                sourceSHA256: sourceSHA256,
                sourceIdentity: sourceIdentity
            )
        }
        return (token, preview.redactedForUI())
    }

    internal func releaseStoredMigrationPreview(token: UUID) {
        storedMigrationPreviews.removeValue(forKey: token)
    }

    public func discardStoredMigrationPreview(token: UUID) {
        releaseStoredMigrationPreview(token: token)
        lastCommittedMigrationSource = nil
    }

    /// A busy import can leave another window's preview available for retry.
    public func hasStoredMigrationPreview(token: UUID) -> Bool {
        storedMigrationPreview(token: token) != nil
    }

    /// The stored preview behind `token`, left in place, while this session still owns it.
    internal func storedMigrationPreview(token: UUID) -> MigrationPreviewDTO? {
        guard isUnlocked, let stored = storedMigrationPreviews[token], stored.sessionID == unlockSessionID else {
            return nil
        }
        return stored.preview
    }

    internal func takeStoredMigrationPreview(
        token: UUID
    ) -> (preview: MigrationPreviewDTO, sourceURL: URL?, sourceSHA256: Data?, sourceIdentity: ExportFileIdentity?)? {
        guard isUnlocked else {
            storedMigrationPreviews.removeValue(forKey: token)
            lastCommittedMigrationSource = nil
            return nil
        }
        guard let stored = storedMigrationPreviews[token], stored.sessionID == unlockSessionID else {
            storedMigrationPreviews.removeValue(forKey: token)
            return nil
        }
        // Only revoke the previous commit's shred token once this preview token is validated
        // and accepted for commit, so stale/duplicate submit attempts never invalidate an
        // active report's shred handle (`F1203`).
        lastCommittedMigrationSource = nil
        storedMigrationPreviews.removeValue(forKey: token)
        return (stored.preview, stored.sourceURL, stored.sourceSHA256, stored.sourceIdentity)
    }

    internal func recordCommittedMigrationSource(
        sessionID: UUID,
        url: URL,
        sha256: Data,
        identity: ExportFileIdentity
    ) -> UUID? {
        guard isUnlocked, unlockSessionID == sessionID else {
            lastCommittedMigrationSource = nil
            return nil
        }
        let token = UUID()
        lastCommittedMigrationSource = CommittedMigrationSource(
            shredToken: token,
            sessionID: sessionID,
            url: url,
            sha256: sha256,
            identity: identity
        )
        return token
    }

    public func clearLastCommittedMigrationSource() {
        lastCommittedMigrationSource = nil
    }

    internal func takeCommittedMigrationSource(
        expectedToken: UUID
    ) -> (url: URL, sha256: Data, identity: ExportFileIdentity)? {
        guard isUnlocked, !isImportInProgress,
              let src = lastCommittedMigrationSource else {
            return nil
        }
        guard src.sessionID == unlockSessionID else {
            lastCommittedMigrationSource = nil
            return nil
        }
        // Reject stale confirmations from an older report WITHOUT clearing a newer commit's live
        // shred handle (`F863`).
        guard src.shredToken == expectedToken else {
            return nil
        }
        lastCommittedMigrationSource = nil
        return (src.url, src.sha256, src.identity)
    }

    /// An accepted system import replaces the last file's shred authorization
    /// before the asynchronous exchange can fail or be cancelled.
    public func beginCXPImportPreview() -> UUID? {
        guard isUnlocked else { return nil }
        clearLastCommittedMigrationSource()
        return unlockSessionID
    }

    public func setPendingCXPImportPreview(_ preview: MigrationPreviewDTO) {
        if let old = pendingCXPPreviewStorageToken {
            storedMigrationPreviews.removeValue(forKey: old)
        }
        let stored = storeMigrationPreview(preview)
        pendingCXPPreviewStorageToken = stored.token
        pendingCXPImportPreview = stored.redactedPreview
    }

    public func clearPendingCXPImportPreview() {
        if let old = pendingCXPPreviewStorageToken {
            storedMigrationPreviews.removeValue(forKey: old)
        }
        pendingCXPPreviewStorageToken = nil
        pendingCXPImportPreview = nil
    }

    // MARK: - Exclusive import

    /// The migration commit that owns the vault right now. While one is set, the vault of the
    /// active identity takes writes from that commit only: any other write is refused with
    /// `VaultActionError.importInProgress`, and sync waits until the commit has ended. Locking
    /// clears it, which also stops the commit.
    private struct ExclusiveImport {
        let id: UUID
        /// True only while the commit performs one vault operation of the core.
        var isWriting = false
        var postponedPeerSync = false
        var postponedHubSync = false
    }

    private var exclusiveImport: ExclusiveImport? {
        didSet {
            let running = exclusiveImport != nil
            if isImportInProgress != running { isImportInProgress = running }
        }
    }

    /// True while an import owns the vault. The apps cover their windows meanwhile, so that
    /// nothing that would be refused can be tapped in the first place.
    @Published public private(set) var isImportInProgress: Bool = false

    /// Hands the vault to a new commit. Returns nil when another commit already owns it.
    func beginExclusiveImport() -> UUID? {
        guard exclusiveImport == nil else { return nil }
        let id = UUID()
        exclusiveImport = ExclusiveImport(id: id)
        return id
    }

    /// Takes the vault back from the commit `id` and starts the sync it postponed.
    func endExclusiveImport(_ id: UUID) {
        guard let ended = exclusiveImport, ended.id == id else { return }
        exclusiveImport = nil
        if ended.postponedPeerSync { automaticLAN.changed() }
        if ended.postponedHubSync { Task { await runSynologyAsyncSync() } }
    }

    /// Performs one vault operation of the commit `id`; its writes are the only ones let through.
    /// Returns nil without performing it when that commit no longer owns the vault.
    func asExclusiveImport<T>(_ id: UUID, _ operation: () -> T) -> T? {
        guard exclusiveImport?.id == id else { return nil }
        exclusiveImport?.isWriting = true
        defer { exclusiveImport?.isWriting = false }
        return operation()
    }

    /// Checked wherever a sealed record of the active identity is about to be stored.
    private func refuseWriteDuringImport() throws {
        if let running = exclusiveImport, !running.isWriting {
            throw VaultActionError.importInProgress
        }
    }

    /// True while a commit owns the vault. The sync is then not run, and remembered so that the
    /// end of the commit starts it.
    private func postponeSyncDuringImport(_ channel: SyncChannelKind) -> Bool {
        guard exclusiveImport != nil else { return false }
        switch channel {
        case .peerDirect: exclusiveImport?.postponedPeerSync = true
        case .synologyHub: exclusiveImport?.postponedHubSync = true
        }
        return true
    }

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
            for profile in loaded { keychain.removeLegacyQuickUnlock(forVaultID: profile.vaultID) }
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
        quickExpiryTask?.cancel()
        let ticket = activeProfile.flatMap { keychain.quickTicket(forVaultID: $0.vaultID) } ?? Data()
        quickMode = RustCryptoCore.quickInfo(ticket, 0)
        quickHours = RustCryptoCore.quickInfo(ticket, quickMode == 0 ? 3 : 1)
        let seconds = RustCryptoCore.quickInfo(ticket, 2)
        biometricQuickUnlockEnabled = seconds > 0
        guard seconds > 0 else { return }
        quickExpiryTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(seconds))
            guard !Task.isCancelled else { return }
            self?.refreshBiometricQuickUnlockFlag()
        }
    }

    public func setBiometricQuickUnlockEnabled(_ enabled: Bool) throws {
        try configureQuickUnlock(mode: enabled ? 1 : 0, hours: quickHours)
    }

    public func configureQuickUnlock(mode: Int, hours: Int) throws {
        guard isUnlocked, let profile = activeProfile, let root = activeRootKey else {
            throw VaultActionError.locked
        }
        defer { refreshBiometricQuickUnlockFlag() }
        if mode == 0 {
            try keychain.deleteQuickUnlockRootKey(forVaultID: profile.vaultID)
            return
        }
        let envelope = try storage.loadWrappedRootKey(spaceID: profile.spaceIDString)
        var pair = try root.withBytes {
            try RustCryptoCore.quickAction(1, secret: $0, envelope: envelope, mode: mode,
                                           hours: hours, verified: passwordVerifiedAt)
        }
        defer { pair.resetBytes(in: 0..<pair.count) }
        let n = RustCryptoCore.quickInfo(Data(), 4)
        var secret = Data(pair.dropFirst(n))
        defer { secret.resetBytes(in: 0..<secret.count) }
        try keychain.saveQuickUnlockSecret(secret, ticket: pair.prefix(n), forVaultID: profile.vaultID)
    }

    /// The user chose the master password while the system prompt was still open.
    func cancelBiometricPrompt() { keychain.cancelQuickUnlock() }

    /// The same check protects the app, AutoFill and a locked CLI approval.
    public func unlockSelectedIdentityWithBiometry(reason: String = kfTr("quick.reason")) async -> Bool {
        guard let profile = activeProfile, !isUnlocked, !isBusy else { return false }
        guard let ticket = keychain.quickTicket(forVaultID: profile.vaultID),
              RustCryptoCore.quickInfo(ticket, 2) > 0 else {
            refreshBiometricQuickUnlockFlag()
            lastErrorMessage = kfTr("quick.expired")
            return false
        }

        let expectedSession = unlockSessionID
        let expectedProfileID = profile.id
        let attemptID = UUID()
        activeUnlockAttemptID = attemptID
        isBusy = true
        lastErrorMessage = nil
        defer {
            if activeUnlockAttemptID == attemptID {
                activeUnlockAttemptID = nil
                isBusy = false
            }
        }

        do {
            let ks = self.keychain
            let vaultStorage = try self.storage
            let wrapped = try vaultStorage.loadWrappedRootKey(spaceID: profile.spaceIDString)
            let unlocked = try await Task.detached(priority: .userInitiated) { () throws -> (rootKey: Data, state: ReconstructedVaultState) in
                var secret = try ks.loadQuickUnlockSecret(forVaultID: profile.vaultID, localizedReason: reason)
                defer { secret.resetBytes(in: 0..<secret.count) }
                let rootKey = try RustCryptoCore.quickAction(2, secret: secret, envelope: wrapped, ticket: ticket)
                let state = try SyncEngine.reconstructVaultState(
                    rootKey: rootKey,
                    vaultID: profile.vaultID,
                    generation: profile.keyGeneration,
                    spaceID: profile.spaceIDString,
                    storage: vaultStorage
                )
                return (rootKey, state)
            }.value

            // Guard against lock/identity-switch/newer-unlock races across the async suspension (`F179`).
            guard self.activeUnlockAttemptID == attemptID,
                  self.unlockSessionID == expectedSession,
                  self.selectedProfileID == expectedProfileID,
                  ks.quickTicket(forVaultID: profile.vaultID) == ticket,
                  RustCryptoCore.quickInfo(ticket, 2) > 0,
                  (try? vaultStorage.loadWrappedRootKey(spaceID: profile.spaceIDString)) == wrapped else {
                var staleKey = unlocked.rootKey
                staleKey.resetBytes(in: 0..<staleKey.count)
                return false
            }

            activeRootKey?.wipe()
            passwordVerifiedAt = 0
            activeRootKey = MutableSecretBox(unlocked.rootKey)
            installReconstructedState(unlocked.state)
            updateCachedHeads(unlocked.state.headRevisionHexes, for: profile.spaceIDString)
            updateProfileFields(profile.id) { latest in
                var merged = latest
                merged.hasConflict = !unlocked.state.conflicts.isEmpty
                merged.conflictItemTitle = unlocked.state.conflicts.first?.itemTitle
                merged.missingParentHex = unlocked.state.missingParentHex
                merged.unverifiedLockedObjectCount = 0
                return merged
            }
            isUnlocked = true
            lastCommittedMigrationSource = nil
            unlockSessionID = UUID()
            lockedSyncNotice = nil
            if !unlocked.state.expiredDeletedItems.isEmpty {
                _ = try? purgeExpiredItemsInternal(unlocked.state.expiredDeletedItems, at: Date())
            }
            refreshAdvertisement()
            refreshBiometricQuickUnlockFlag()
            scheduleAutoFillIndexSync()
            return true
        } catch {
            if self.activeUnlockAttemptID == attemptID && self.selectedProfileID == expectedProfileID {
                if let failure = error as? KeychainError, failure == .osStatus(errSecItemNotFound),
                   keychain.quickTicket(forVaultID: profile.vaultID) == ticket {
                    try? keychain.deleteQuickUnlockRootKey(forVaultID: profile.vaultID)
                }
                refreshBiometricQuickUnlockFlag()
                lastErrorMessage = kfTr(RustCryptoCore.quickInfo(ticket, 2) > 0 ? "quick.failed" : "quick.expired")
            }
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
        try refreshAfterLocalWrites(writtenCount: writtenCount, profileID: profile.id, sessionID: unlockSessionID)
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
        // Refresh shared App Group storage BEFORE enumerating vaults/items so passkey Logins
        // created out-of-process (e.g. AutoFill extension) in this vault are tombstoned/moved too (`F360`).
        try syncFromSharedStorageIfChangedStrict()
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
                var moved = rehydratePasskeys(in: oldItem)
                moved.vaultID = destinationID
                moved.updatedAt = now
                moved.revisionID = try RustCryptoCore.generateRootKey()
                moved.authorDeviceName = currentDeviceDisplayName()
                try sealAndWriteItemRecord(moved, parents: mergeParents(for: oldItem))
                writtenCount += 1
            }
        case .deleteItems:
            for oldItem in vaultItems {
                var tombstone = rehydratePasskeys(in: oldItem)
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
        try syncFromSharedStorageIfChangedStrict()
        guard vaults.contains(where: { $0.id == targetVaultID }) else {
            throw VaultActionError.invalidTargetVault
        }
        guard let oldItem = items.first(where: { $0.id == itemID }) else {
            throw VaultActionError.emptyRequiredFields
        }
        if oldItem.vaultID == targetVaultID {
            return oldItem
        }
        var moved = rehydratePasskeys(in: oldItem)
        moved.vaultID = targetVaultID
        moved.updatedAt = Date()
        moved.revisionID = try RustCryptoCore.generateRootKey()
        moved.authorDeviceName = currentDeviceDisplayName()
        return try persistSealedUpdate(moved, previousRevision: oldItem.revisionID)
    }

    /// Finds the item to archive, delete or restore. If the user agreed to change the version in
    /// `seen`, no other one will do. Another head counts as well, because most changes merge all.
    private func findVersion(of itemID: UUID, in list: [LoginItem], seen: LoginItem?) throws -> LoginItem? {
        let item = list.first { $0.id == itemID }
        if let seen, item?.revisionID != seen.revisionID || item?.headRevisionIDs != seen.headRevisionIDs {
            throw VaultActionError.concurrentModification
        }
        return item
    }

    /// Archives an active item so it is hidden from the main list, AutoFill, CLI, and Browser Bridge,
    /// while remaining encrypted, synced, and restorable anytime.
    @discardableResult
    public func archiveItem(_ itemID: UUID, at now: Date = Date(), seen: LoginItem? = nil) throws -> LoginItem {
        guard isUnlocked else { throw VaultActionError.locked }
        try syncFromSharedStorageIfChangedStrict()
        guard let oldItem = try findVersion(of: itemID, in: items, seen: seen) else {
            throw VaultActionError.emptyRequiredFields
        }
        var archived = rehydratePasskeys(in: oldItem)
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
    public func unarchiveItem(_ itemID: UUID, at now: Date = Date(), seen: LoginItem? = nil) throws -> LoginItem {
        guard isUnlocked else { throw VaultActionError.locked }
        try syncFromSharedStorageIfChangedStrict()
        guard let oldItem = try findVersion(of: itemID, in: archivedItems, seen: seen) else {
            throw VaultActionError.emptyRequiredFields
        }
        let targetVaultID = vaults.contains(where: { $0.id == oldItem.vaultID })
            ? oldItem.vaultID
            : (try ensureDefaultVaultID())
        var restored = rehydratePasskeys(in: oldItem)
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
    public func deleteItem(_ itemID: UUID, at now: Date = Date(), seen: LoginItem? = nil) throws {
        guard isUnlocked else { throw VaultActionError.locked }
        try syncFromSharedStorageIfChangedStrict()
        guard let oldItem = try findVersion(of: itemID, in: items + archivedItems, seen: seen) else { return }
        var tombstone = rehydratePasskeys(in: oldItem)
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
    /// With `seen`, only that version is restored, and others with content stay as a conflict.
    @discardableResult
    public func restoreDeletedItem(_ itemID: UUID, at now: Date = Date(), seen: LoginItem? = nil) throws -> LoginItem {
        guard isUnlocked else { throw VaultActionError.locked }
        try syncFromSharedStorageIfChangedStrict()
        guard var oldItem = try findVersion(of: itemID, in: deletedItems, seen: seen) else {
            throw VaultActionError.emptyRequiredFields
        }
        if seen != nil {
            // A deleted item is not listed as a conflict, so whoever agreed to this version does not
            // know of another one. It stays, and the app asks which one to keep. A version that was
            // deleted for good is empty and leaves nothing to choose.
            let withContent = (itemHeadBranches[itemID] ?? []).map(\.revisionID)
            oldItem.headRevisionIDs.removeAll(where: withContent.contains)
        }
        let targetVaultID = vaults.contains(where: { $0.id == oldItem.vaultID })
            ? oldItem.vaultID
            : (try ensureDefaultVaultID())
        // Rehydrate primary branch passkey private keys using `oldItem.revisionID` BEFORE generating
        // a new revisionID so 3+ head concurrent deletes NEVER lose the primary branch's keys (`F358`).
        var restored = rehydratePasskeys(in: oldItem)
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
        try syncFromSharedStorageIfChangedStrict()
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
        try syncFromSharedStorageIfChangedStrict()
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
            dualSignatureVerified: false
        )
    }

    private func mergeParents(for item: LoginItem) -> [Data] {
        // Always include the chosen primary branch as parent #0 so 3+ head restores/deletes
        // never omit the primary branch from `parents` (`F358`).
        let primary = item.revisionID
        if let other = item.headRevisionIDs.first(where: { $0 != primary }) {
            return [primary, other]
        }
        return [primary]
    }

    private func mergeParents(for vault: VaultRecord) -> [Data] {
        let primary = vault.revisionID
        if let other = vault.headRevisionIDs.first(where: { $0 != primary }) {
            return [primary, other]
        }
        return [primary]
    }

    @discardableResult
    private func sealAndWriteVaultRecord(_ input: VaultRecord, parents: [Data]) throws -> VaultRecord {
        guard isUnlocked, let rootKeyBox = activeRootKey, let profile = activeProfile else {
            throw VaultActionError.locked
        }
        try refuseWriteDuringImport()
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

    /// Merges `credWithUV` and `credWithoutUV` independently when two passkey records share the same
    /// `(rpId, credentialId, privateKeyPkcs8)` (`F200`/`F219`). On conflict, prefers `preferred`.
    internal static func mergeCompatibleHmac(fallback: String, preferred: String) -> String {
        func splitPair(_ raw: String) -> (String, String) {
            let t = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !t.isEmpty else { return ("", "") }
            let parts = t.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
            if parts.count == 2 {
                return (
                    String(parts[0]).trimmingCharacters(in: .whitespacesAndNewlines),
                    String(parts[1]).trimmingCharacters(in: .whitespacesAndNewlines)
                )
            }
            return (t, "")
        }
        let (fbUv, fbNoUv) = splitPair(fallback)
        let (prefUv, prefNoUv) = splitPair(preferred)
        // Resolve UV and non-UV halves independently so a conflict on one half NEVER drops a
        // non-conflicting complementary half (`F288`).
        let uv = prefUv.isEmpty ? fbUv : prefUv
        let noUv = prefNoUv.isEmpty ? fbNoUv : prefNoUv
        switch (uv.isEmpty, noUv.isEmpty) {
        case (true, true): return ""
        case (false, true): return uv
        case (true, false): return ":\(noUv)"
        case (false, false): return "\(uv):\(noUv)"
        }
    }

    /// Losslessly unions rehydrated passkeys across `primary` and `branches`, preserving primary
    /// precedence on conflicts while merging complementary UV/non-UV HMAC halves when private keys
    /// match (`F214`/`F219`).
    private func unionPasskeyRecords(primary: [PasskeyRecord], branches: [LoginItem]) -> [PasskeyRecord] {
        var merged: [PasskeyRecord] = []
        let allRecords = primary + branches.flatMap { rehydratePasskeys(in: $0).passkeys }
        for pk in allRecords {
            if let idx = merged.firstIndex(where: {
                $0.credentialId == pk.credentialId && $0.rpId.caseInsensitiveCompare(pk.rpId) == .orderedSame
            }) {
                // Heal any redacted/empty privateKeyPkcs8 from a branch that still has the key (`F358`).
                if merged[idx].privateKeyPkcs8.isEmpty && !pk.privateKeyPkcs8.isEmpty {
                    merged[idx].privateKeyPkcs8 = pk.privateKeyPkcs8
                }
                if merged[idx].privateKeyPkcs8 == pk.privateKeyPkcs8 {
                    merged[idx].hmacSecret = Self.mergeCompatibleHmac(fallback: pk.hmacSecret, preferred: merged[idx].hmacSecret)
                    if merged[idx].userHandle.isEmpty && !pk.userHandle.isEmpty {
                        merged[idx].userHandle = pk.userHandle
                    }
                    if merged[idx].userName.isEmpty && !pk.userName.isEmpty {
                        merged[idx].userName = pk.userName
                    }
                    if merged[idx].userDisplayName.isEmpty && !pk.userDisplayName.isEmpty {
                        merged[idx].userDisplayName = pk.userDisplayName
                    }
                    if merged[idx].rpName.isEmpty && !pk.rpName.isEmpty {
                        merged[idx].rpName = pk.rpName
                    }
                    if merged[idx].origin.isEmpty && !pk.origin.isEmpty {
                        merged[idx].origin = pk.origin
                    }
                    let times = RustCryptoCore.completedPasskeyTimes(merged[idx], pk)
                    merged[idx].createdAtMs = times.0
                    merged[idx].lastUsedAtMs = times.1
                }
            } else {
                merged.append(pk)
            }
        }
        return merged
    }

    @discardableResult
    private func sealAndWriteItemRecord(_ input: LoginItem, parents: [Data]) throws -> LoginItem {
        guard isUnlocked, let rootKeyBox = activeRootKey, let profile = activeProfile else {
            throw VaultActionError.locked
        }
        try refuseWriteDuringImport()
        var item = rehydratePasskeys(in: input, fallbackRevisions: parents)
        // Whenever a lifecycle write (archive/unarchive/delete/restore/deleteVault) collapses
        // multiple DAG heads, losslessly union passkeys from ALL non-permanently-deleted parent
        // revisions (including concurrently deleted heads not listed in UI `conflicts`, `F214`/`F339`).
        if !item.isPermanentlyDeleted, item.itemKind == .login, parents.count >= 2 {
            let candidateBranches = (itemHeadBranches[item.id]
                ?? conflicts.first(where: { $0.id == item.id })?.branches
                ?? []).filter { !$0.isPermanentlyDeleted }
            if !candidateBranches.isEmpty {
                let parentSet = Set(parents)
                let mergedBranches = candidateBranches.filter { parentSet.contains($0.revisionID) }
                item.passkeys = unionPasskeyRecords(
                    primary: item.passkeys,
                    branches: mergedBranches.isEmpty ? candidateBranches : mergedBranches
                )
            }
        }
        // Fail closed: NEVER seal a non-purged Login record containing an un-rehydrated empty
        // passkey private key (`F358`).
        if !item.isPermanentlyDeleted, item.itemKind == .login,
           item.passkeys.contains(where: { $0.privateKeyPkcs8.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }) {
            throw VaultActionError.missingPasskeyPrivateKey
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
        return cacheAndRedactPasskeys(in: item)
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
        // Deferred writes update items in place. Select the same first account as a
        // reconstruction, without sorting the entire vault after each write.
        let preferred = activeProfile?.defaultAccountIDs[normalized].flatMap { id in
            matched.firstIndex { $0.id == id }
        }
        let primaryIndex = preferred ?? (isImportInProgress
            ? matched.indices.max { matched[$0].lastUsedAt < matched[$1].lastUsedAt }
            : nil)
        if let idx = primaryIndex, idx != matched.startIndex {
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
        guard let profile = activeProfile else { return }
        let normalized = DomainDirectory.extractHostRaw(domain)
        guard !normalized.isEmpty,
              let target = items.first(where: { $0.id == accountID && $0.itemKind == .login }),
              target.groupKey == normalized || target.matchesDomain(normalized) else {
            return
        }
        updateProfileFields(profile.id) { latest in
            var merged = latest
            merged.defaultAccountIDs[normalized] = accountID
            if target.groupKey != normalized && !target.groupKey.hasPrefix("item:") {
                merged.defaultAccountIDs[target.groupKey] = accountID
            }
            return merged
        }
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

    /// Explicitly sets `isFavorite` on a SINGLE item without flipping sibling accounts on the
    /// same domain or in other vaults (`F406`).
    @discardableResult
    internal func setItemFavorite(_ itemID: UUID, isFavorite: Bool, deferRefresh: Bool = false) throws -> LoginItem {
        guard isUnlocked else { throw VaultActionError.locked }
        guard var target = items.first(where: { $0.id == itemID && !$0.isDeleted && !$0.isArchived }) else {
            throw VaultActionError.emptyRequiredFields
        }
        guard target.isFavorite != isFavorite else { return target }
        let previousRev = target.revisionID
        target.isFavorite = isFavorite
        target.updatedAt = Date()
        target.revisionID = try RustCryptoCore.generateRootKey()
        return try persistSealedUpdate(target, previousRevision: previousRev, deferRefresh: deferRefresh)
    }

    public func markAccountUsed(_ accountID: UUID) {
        guard let idx = items.firstIndex(where: { $0.id == accountID }) else { return }
        items[idx].lastUsedAt = Date()
    }

    internal func markPasskeyUsed(itemID: UUID, rpID: String, credentialID: String) {
        guard let idx = items.firstIndex(where: { $0.id == itemID }) else { return }
        let now = Date()
        items[idx].lastUsedAt = now
        if let pkIdx = items[idx].passkeys.firstIndex(where: {
            $0.credentialId == credentialID && $0.rpId.caseInsensitiveCompare(rpID) == .orderedSame
        }) {
            items[idx].passkeys[pkIdx].lastUsedAtMs = Int64((now.timeIntervalSince1970 * 1000.0).rounded())
        }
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
        try MasterPasswordStrength.check(masterPassword, identityName: trimmed)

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

        profiles = try storage.upsertProfileAtomically(profile, using: keychain)

        selectedProfileID = profile.id
        activeRootKey = MutableSecretBox(cryptoResult.rootKey)
        passwordVerifiedAt = RustCryptoCore.quickNow
        typedPasswordIsWeak = false
        refreshBiometricQuickUnlockFlag()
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
        try MasterPasswordStrength.check(newPassword, identityName: profile.displayName)

        let session = unlockSessionID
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

        guard isUnlocked, unlockSessionID == session, activeProfile?.id == profile.id,
              try storage.loadWrappedRootKey(spaceID: profile.spaceIDString) == existingEnvelope else {
            throw VaultActionError.locked
        }
        try storage.rewrap(space: profile.spaceIDString, current: existingEnvelope, next: newEnvelope)
        try? keychain.deleteQuickUnlockRootKey(forVaultID: profile.vaultID)
        passwordVerifiedAt = RustCryptoCore.quickNow
        typedPasswordIsWeak = false
        refreshBiometricQuickUnlockFlag()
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

    /// A Settings request must not outlive the identity or unlock session that initiated it.
    public func verifiedEmergencyKit(masterPassword: String) async -> EmergencyKitDocumentPayload? {
        guard isUnlocked, let profileID = activeProfile?.id else { return nil }
        let session = unlockSessionID
        guard await verifyActiveMasterPassword(masterPassword),
              !Task.isCancelled, isUnlocked, unlockSessionID == session,
              activeProfile?.id == profileID else { return nil }
        return try? loadEmergencyKitPayloadForActiveProfile()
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

        let expectedSession = unlockSessionID
        let expectedProfileID = profile.id
        let attemptID = UUID()
        activeUnlockAttemptID = attemptID
        isBusy = true
        lastErrorMessage = nil
        defer {
            if activeUnlockAttemptID == attemptID {
                activeUnlockAttemptID = nil
                isBusy = false
            }
        }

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

            // Guard against lock/identity-switch/newer-unlock races across the async suspension (`F179`).
            guard self.activeUnlockAttemptID == attemptID,
                  self.unlockSessionID == expectedSession,
                  self.selectedProfileID == expectedProfileID,
                  (try? vaultStorage.loadWrappedRootKey(spaceID: profile.spaceIDString)) == wrappedEnvelope else {
                var staleKey = unlocked.rootKey
                staleKey.resetBytes(in: 0..<staleKey.count)
                return false
            }

            activeRootKey?.wipe()
            activeRootKey = MutableSecretBox(unlocked.rootKey)
            passwordVerifiedAt = RustCryptoCore.quickNow
            typedPasswordIsWeak = !MasterPasswordStrength(masterPassword, identityName: profile.displayName).isAccepted
            if let prior = keychain.quickTicket(forVaultID: profile.vaultID),
               let refreshed = try? RustCryptoCore.quickAction(3, secret: unlocked.rootKey,
                    envelope: wrappedEnvelope, ticket: prior, now: passwordVerifiedAt) {
                keychain.renewQuickTicket(refreshed, replacing: prior, forVaultID: profile.vaultID)
            }
            installReconstructedState(unlocked.state)
            updateCachedHeads(unlocked.state.headRevisionHexes, for: profile.spaceIDString)
            updateProfileFields(profile.id) { latest in
                var merged = latest
                merged.hasConflict = !unlocked.state.conflicts.isEmpty
                merged.conflictItemTitle = unlocked.state.conflicts.first?.itemTitle
                merged.missingParentHex = unlocked.state.missingParentHex
                merged.unverifiedLockedObjectCount = 0
                return merged
            }
            isUnlocked = true
            lastCommittedMigrationSource = nil
            unlockSessionID = UUID()
            lockedSyncNotice = nil
            if !unlocked.state.expiredDeletedItems.isEmpty {
                _ = try? purgeExpiredItemsInternal(unlocked.state.expiredDeletedItems, at: Date())
            }
            refreshAdvertisement()
            refreshBiometricQuickUnlockFlag()
            scheduleAutoFillIndexSync()
            return true
        } catch KeyfoldCryptoError.authenticationFailed {
            if self.activeUnlockAttemptID == attemptID && self.selectedProfileID == expectedProfileID {
                lastErrorMessage = kfTr("auth.errWrongPw")
            }
            return false
        } catch KeychainError.itemNotFound {
            if self.activeUnlockAttemptID == attemptID && self.selectedProfileID == expectedProfileID {
                lastErrorMessage = kfTr("auth.missingKey")
            }
            return false
        } catch {
            if self.activeUnlockAttemptID == attemptID && self.selectedProfileID == expectedProfileID {
                lastErrorMessage = "无法解锁。\(error.localizedDescription)"
            }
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
        // A running import loses the vault with the session and stops at its next operation.
        exclusiveImport = nil
        stopAutomaticLANSync()
        cancelReceivingPairing()
        activeRootKey?.wipe()
        activeRootKey = nil
        passwordVerifiedAt = 0
        refreshBiometricQuickUnlockFlag()
        vaults.removeAll(keepingCapacity: false)
        selectedVaultID = nil
        items.removeAll(keepingCapacity: false)
        archivedItems.removeAll(keepingCapacity: false)
        deletedItems.removeAll(keepingCapacity: false)
        conflicts.removeAll(keepingCapacity: false)
        itemHeadBranches.removeAll(keepingCapacity: false)
        unlockedPasskeySecrets.removeAll(keepingCapacity: false)
        lastSyncedObjectsDigest = nil
        deferredObjectIDs.removeAll(keepingCapacity: false)
        knownObjectsFolderStamp = nil
        storedMigrationPreviews.removeAll(keepingCapacity: false)
        lastCommittedMigrationSource = nil
        pendingCXPPreviewStorageToken = nil
        pendingCXPImportPreview = nil
        pendingCXPImportError = nil
        pendingCXPImportToken = nil
        activeUnlockAttemptID = nil
        isBusy = false
        unlockSessionID = UUID()
        isUnlocked = false
        refreshAdvertisement()
    }

    /// Toggles per-identity blind ciphertext sync while locked (`syncWhileLocked`).
    public func setSyncWhileLocked(_ enabled: Bool) {
        guard let profile = activeProfile else { return }
        updateProfileFields(profile.id) { latest in
            var merged = latest
            merged.syncWhileLocked = enabled
            return merged
        }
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
        sections: [FieldSection]? = nil,
        passkeys: [PasskeyRecord]? = nil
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
            sections: sections,
            passkeys: passkeys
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
        sections: [FieldSection]? = nil,
        passkeys: [PasskeyRecord]? = nil,
        deferRefresh: Bool = false,
        importedFavorite: Bool? = nil,
        expectedBaseRevisionID: Data? = nil,
        skipPreSync: Bool = false,
        allowDuplicateUsername: Bool = false
    ) throws -> LoginItem {
        guard isUnlocked, let profile = activeProfile else {
            throw VaultActionError.locked
        }
        // Absorb any out-of-process AutoFill passkey registration before picking `oldItem` &
        // its parent revision (`F343`), unless the caller already performed an atomic strict sync
        // and pinned `expectedBaseRevisionID` (`F357`).
        if !deferRefresh && !skipPreSync {
            try syncFromSharedStorageIfChangedStrict()
        }

        let oldItem = existingID.flatMap { id in items.first(where: { $0.id == id }) }
        if let expectedBaseRevisionID, oldItem?.revisionID != expectedBaseRevisionID {
            throw VaultActionError.concurrentModification
        }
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

        // An import keeps text to the byte, as core compares it to detect duplicates. Text that a
        // later save leaves alone stays that way.
        let importing = exclusiveImport?.isWriting == true
        func clean(_ text: String, stored: String?) -> String {
            importing || text == stored ? text : text.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let cleanUser = clean(username, stored: oldItem?.username)
        let comparedUser = importing ? username : username.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanNotes = clean(notes, stored: oldItem?.notes)
        // Only a username check or favorite inheritance needs the site's accounts.
        let needsSiteAccounts = !allowDuplicateUsername || importedFavorite == nil
        let targetGroupKey: String? = (needsSiteAccounts && itemKind == .login && !cleanDomains.isEmpty)
            ? DomainDirectory.registrableDomain(for: cleanDomains[0])
            : nil
        let existingSiteInVault = targetGroupKey.map { accounts(forGroupKey: $0, vaultID: resolvedVaultID) } ?? []

        let rawTitle = clean(title, stored: oldItem?.title)
        let cleanTitle: String
        if !rawTitle.isEmpty {
            cleanTitle = rawTitle
        } else if itemKind == .login, !cleanDomains.isEmpty {
            cleanTitle = suggestPlatformName(forDomains: cleanDomains, vaultID: resolvedVaultID) ?? cleanDomains[0]
        } else {
            cleanTitle = ""
        }

        // Only what identifies a record is required: its name, plus the host of a server /
        // database and the body of a secure note. Usernames, passwords and keys are optional
        // everywhere, so a record can start as just a name, a one-time code or a few fields.
        guard !cleanTitle.isEmpty else {
            throw VaultActionError.missingTitle
        }
        switch itemKind {
        case .login:
            // Updating an ALREADY-existing `keep_both` duplicate-username Login without changing
            // its `(vaultID, username, domains)` identity MUST remain allowed so passkey
            // removal/registration and item edits stay manageable (`F424`).
            let unchangedLoginIdentity: Bool = {
                guard let old = oldItem,
                      old.itemKind == .login,
                      old.vaultID == resolvedVaultID,
                      sameUserExactly(old.username.trimmingCharacters(in: .whitespacesAndNewlines), comparedUser) else {
                    return false
                }
                let oldSet = Set(old.domains.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }.filter { !$0.isEmpty })
                let newSet = Set(cleanDomains.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }.filter { !$0.isEmpty })
                return oldSet == newSet
            }()
            // Accounts without a username cannot collide; they stay distinguishable by content.
            // Verify domain overlap via full Rust PSL so distinct registrable domains under
            // multi-label ccSLDs (e.g. a.co.ke vs b.co.ke) never falsely collide.
            if !allowDuplicateUsername, !unchangedLoginIdentity, !comparedUser.isEmpty, !cleanDomains.isEmpty,
               existingSiteInVault.contains(where: { existing in
                   // Bytes, as the core compares user names: `é` and `e` + U+0301 are two accounts.
                   guard sameUserExactly(existing.username.trimmingCharacters(in: .whitespacesAndNewlines), comparedUser),
                         existing.id != existingID else { return false }
                   return cleanDomains.contains(where: { d in
                       existing.domains.contains(where: { ed in
                           ed.caseInsensitiveCompare(d) == .orderedSame
                               || (try? RustCryptoCore.passkeyValidateRpID(ed, originHost: d)) != nil
                               || (try? RustCryptoCore.passkeyValidateRpID(d, originHost: ed)) != nil
                       })
                   })
               }) {
                throw VaultActionError.duplicateUsername
            }
        case .apiCredential:
            break
        case .server, .database:
            if devMeta.host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
               !RustMigrationCore.canSaveUnboundEndpoint(
                   importWrite: importing, kind: itemKind, previous: oldItem
               ) {
                throw VaultActionError.missingHost
            }
        case .secureNote:
            guard !cleanNotes.isEmpty else {
                throw VaultActionError.missingNoteBody
            }
        }

        let revBytes = try RustCryptoCore.generateRootKey()
        let now = Date()

        var normalizedSections: [FieldSection]
        if let sections, !sections.isEmpty {
            normalizedSections = sections
        } else {
            normalizedSections = [FieldSection(name: "", fields: [])]
        }

        if itemKind == .database, exclusiveImport?.isWriting != true,
           let old = oldItem, old.itemKind == .database,
           let field = try RustMigrationCore.displacedDatabaseAddress(previous: old.devMeta, savedHost: devMeta.host) {
            normalizedSections.append(FieldSection(fields: [field]))
        }

        let resolvedPasskeys: [PasskeyRecord] = itemKind == .login
            ? (passkeys ?? oldItem?.passkeys ?? [])
            : []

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
            isFavorite: oldItem?.isFavorite ?? importedFavorite ?? existingSiteInVault.first?.isFavorite ?? false,
            sections: normalizedSections,
            passkeys: resolvedPasskeys,
            updatedAt: now,
            lastUsedAt: now,
            revisionID: revBytes,
            authorDeviceName: currentDeviceDisplayName(),
            keyGeneration: profile.keyGeneration,
            dualSignatureVerified: false
        )

        return try persistSealedUpdate(item, previousRevision: oldItem?.revisionID, deferRefresh: deferRefresh)
    }

    /// Account for sealed writes once on their original profile, even when the
    /// user locked, switched identity or the final object inventory cannot be read.
    internal func refreshAfterLocalWrites(writtenCount: Int, profileID: UUID?, sessionID: UUID) throws {
        guard writtenCount > 0 else { return }
        guard let profileID else { throw VaultActionError.sharedStorageIncomplete }
        let recorded = updateProfileFields(profileID) { latest in
            var merged = latest
            Self.queueVersions(writtenCount, in: &merged)
            if merged.synologyHub?.isApprovedByDSM == true {
                merged.pendingHubCount += writtenCount
            }
            return merged
        }
        guard recorded else { throw VaultActionError.sharedStorageIncomplete }
        guard isUnlocked, unlockSessionID == sessionID, activeProfile?.id == profileID else { return }
        try refreshReconstructedStateIfUnlocked(localWritesRecorded: true, requireCompleteState: true)
    }

    @discardableResult
    private func persistSealedUpdate(
        _ input: LoginItem,
        previousRevision: Data? = nil,
        additionalParentRevision: Data? = nil,
        deferRefresh: Bool = false
    ) throws -> LoginItem {
        guard isUnlocked, let rootKeyBox = activeRootKey, let profile = activeProfile else {
            throw VaultActionError.locked
        }
        try refuseWriteDuringImport()

        var fallbackRevs: [Data] = []
        if let previousRevision { fallbackRevs.append(previousRevision) }
        if let additionalParentRevision { fallbackRevs.append(additionalParentRevision) }
        var item = rehydratePasskeys(in: input, fallbackRevisions: fallbackRevs)
        if !item.isPermanentlyDeleted, item.itemKind == .login,
           item.passkeys.contains(where: { $0.privateKeyPkcs8.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }) {
            throw VaultActionError.missingPasskeyPrivateKey
        }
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
        let spaceID = profile.spaceIDString
        let folderBefore = deferRefresh ? try storage.objectsFolderStamp(spaceID: spaceID) : nil
        try storage.saveSealedObject(sealed.sealedBytes, objectIDHex: sealed.objectIDHex, spaceID: spaceID)
        if deferRefresh {
            deferredObjectIDs.insert(sealed.objectIDHex.lowercased())
            // Our own write moves the folder's time. The new time counts as known only when
            // nobody else had moved it before; otherwise the next check looks at the objects.
            let untouched = folderBefore != nil && folderBefore == knownObjectsFolderStamp
            knownObjectsFolderStamp = untouched ? (try? storage.objectsFolderStamp(spaceID: spaceID)) : nil
        }

        let redactedItem = cacheAndRedactPasskeys(in: item)
        if let idx = items.firstIndex(where: { $0.id == redactedItem.id }) {
            items[idx] = redactedItem
        } else {
            items.insert(redactedItem, at: 0)
        }
        if !deferRefresh {
            try refreshReconstructedStateIfUnlocked(newVersions: 1)
        }
        return redactedItem
    }

    private func refreshReconstructedStateIfUnlocked(
        newVersions: Int = 0,
        localWritesRecorded: Bool = false,
        requireCompleteState: Bool = false,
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
        // PUTs arrive in content-hash order. A child may precede its parent.
        // Keep the last complete snapshot visible until all its ancestors arrive.
        // Merge ONLY state-derived status & pending sync counters onto the latest shared catalog
        // entry (`F518`) so macOS/iOS AutoFill extensions NEVER drop newly created identities or
        // roll back Main App sync/default-account config edits!
        guard state.missingParentHex == nil else {
            updateProfileFields(profile.id) { latest in
                var merged = latest
                if state.missingParentHex != nil || peerID != nil {
                    merged.missingParentHex = state.missingParentHex
                }
                if newVersions > 0 {
                    Self.queueVersions(newVersions, in: &merged)
                    if peerID == nil, merged.synologyHub?.isApprovedByDSM == true {
                        merged.pendingHubCount += newVersions
                    }
                }
                return merged
            }
            if requireCompleteState {
                throw VaultActionError.sharedStorageIncomplete
            }
            return
        }
        installReconstructedState(state)
        updateCachedHeads(state.headRevisionHexes, for: profile.spaceIDString)
        var mergedMissingParentHex: String?
        updateProfileFields(profile.id) { latest in
            var merged = latest
            if state.missingParentHex != nil || peerID != nil {
                merged.missingParentHex = state.missingParentHex
            }
            if newVersions > 0 {
                Self.queueVersions(newVersions, in: &merged)
                if peerID == nil, merged.synologyHub?.isApprovedByDSM == true {
                    merged.pendingHubCount += newVersions
                }
            }
            merged.hasConflict = !state.conflicts.isEmpty
            merged.conflictItemTitle = state.conflicts.first?.itemTitle
            mergedMissingParentHex = merged.missingParentHex
            return merged
        }
        if newVersions > 0 || localWritesRecorded, mergedMissingParentHex == nil { automaticLAN.changed(except: peerID) }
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
                        // Nothing from a peer is stored during an import; it is fetched afterwards.
                        guard !self.postponeSyncDuringImport(.peerDirect) else { return false }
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
                          let lockedProfile = self.profiles.first(where: {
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
                    self.updateProfileFields(lockedProfile.id) { latest in
                        var merged = latest
                        merged.unverifiedLockedObjectCount += 1
                        return merged
                    }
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
                if self.isUnlocked, let profile = self.activeProfile, profile.spaceIDString == spaceID {
                    // Refresh from shared storage before verifying checkpoint (`F538`) so a new
                    // passkey written by AutoFill Extension is NEVER silently masked by stale heads!
                    if self.lastSyncedObjectsDigest != objectDigest {
                        try? self.syncFromSharedStorageIfChangedStrict()
                    }
                    let refreshedIDs = (try? vaultStorage.listSealedObjectIDs(spaceID: spaceID)) ?? objectIDs
                    let refreshedDigest = (try? vaultStorage.objectsDigest(spaceID: spaceID)) ?? objectDigest
                    let headsFresh = !refreshedDigest.isEmpty && self.lastSyncedObjectsDigest == refreshedDigest
                    let local = headsFresh ? (self.cachedHeadsBySpace[spaceID] ?? []) : []
                    var replyHeads = local
                    var replyDigest = refreshedDigest
                    var replyCount = refreshedIDs.count
                    // Publish verified status ONLY when local cached heads match current on-disk
                    // objects AND both sides are unlocked and DAG heads match (`F538`).
                    // Re-verify `objectsDigest` INSIDE the cross-process catalog lock (`F556`) so
                    // any AutoFill Extension passkey write landing after `refreshedDigest` was
                    // sampled NEVER has its `pendingVersions` cleared or stale heads advertised!
                    if headsFresh, !remoteLocked, profile.missingParentHex == nil, Set(local) == Set(remote) {
                        var verifiedUnderLock = false
                        var staleDigestUnderLock: String?
                        let persisted = self.updateProfileFields(profile.id) { latest in
                            let lockDigest = (try? vaultStorage.objectsDigest(spaceID: spaceID)) ?? ""
                            guard !lockDigest.isEmpty,
                                  lockDigest == refreshedDigest,
                                  latest.missingParentHex == nil else {
                                staleDigestUnderLock = lockDigest
                                return latest
                            }
                            verifiedUnderLock = true
                            var merged = latest
                            Self.recordPeerVerification(&merged, deviceID: peerID)
                            return merged
                        }
                        if persisted && verifiedUnderLock {
                            self.automaticLAN.clearPending(peerID)
                        } else if let staleDigest = staleDigestUnderLock {
                            replyHeads = []
                            replyDigest = staleDigest
                            replyCount = (try? vaultStorage.listSealedObjectIDs(spaceID: spaceID))?.count ?? refreshedIDs.count
                        }
                    }
                    return PeerCheckpointReply(
                        heads: replyHeads,
                        locked: false,
                        objectDigest: replyDigest,
                        objectCount: replyCount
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
        guard !postponeSyncDuringImport(channel) else { throw VaultActionError.importInProgress }
        guard !isSyncing else { throw SyncEngineError.busy }
        isSyncing = true
        defer {
            isSyncing = false
            automaticLAN.schedule()
        }

        let initialHeads = cachedHeadsBySpace[profile.spaceIDString]
        let preSyncProfile = (try? storage.loadProfiles(using: keychain).first(where: { $0.id == profile.id })) ?? profile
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
        if let gap = summary.missingParentHex {
            updateProfileFields(profile.id) { latest in
                var merged = latest
                merged.missingParentHex = gap
                return merged
            }
            syncActivityLog = summary.logLines
            return summary
        }
        let changed = Set(cachedHeadsBySpace[profile.spaceIDString] ?? []) != Set(reconstructed.headRevisionHexes)
        // Local saves, inbound PUTs, AND out-of-process AutoFill Extension writes may occur while
        // a request awaits its reply (`F538`/`F539`). Check BOTH in-memory heads AND on-disk digest!
        let postSyncDiskDigest = try? storage.objectsDigest(spaceID: profile.spaceIDString)
        let diskDivergedFromSnapshot = !reconstructed.objectsDigest.isEmpty
            && postSyncDiskDigest != reconstructed.objectsDigest
        if initialHeads != cachedHeadsBySpace[profile.spaceIDString] || diskDivergedFromSnapshot {
            try refreshReconstructedStateIfUnlocked()
            let refreshedDigest = try? storage.objectsDigest(spaceID: profile.spaceIDString)
            if Set(cachedHeadsBySpace[profile.spaceIDString] ?? []) != Set(reconstructed.headRevisionHexes)
                || (!reconstructed.objectsDigest.isEmpty && refreshedDigest != reconstructed.objectsDigest) {
                automaticLAN.changed()
                syncActivityLog = ["同步时有新的更改，将在下次同步时核对。"]
                return SyncRunSummary(channel: channel, uploadedCount: summary.uploadedCount,
                    downloadedCount: summary.downloadedCount, skippedCount: summary.skippedCount,
                    conflictCount: conflicts.count, missingParentHex: activeProfile?.missingParentHex,
                    checkpointVerified: false, logLines: syncActivityLog)
            }
        }
        installReconstructedState(reconstructed)
        updateCachedHeads(reconstructed.headRevisionHexes, for: profile.spaceIDString)
        syncActivityLog = summary.logLines

        if changed {
            automaticLAN.changed(except: peer?.peerID)
            scheduleAutoFillIndexSync()
        }
        let peerID = peer?.peerID
        let prePeerPending = peerID.flatMap { pid in
            preSyncProfile.trustedPeers.first(where: { $0.deviceIDHex == pid })?.pendingVersions
        } ?? 0
        let preHubPending = preSyncProfile.pendingHubCount
        var clearPeerPendingAfterMerge = false
        let persistedSyncProfile = updateProfileFields(profile.id) { latest in
            var merged = latest
            merged.hasConflict = !reconstructed.conflicts.isEmpty
            merged.conflictItemTitle = reconstructed.conflicts.first?.itemTitle
            merged.missingParentHex = summary.missingParentHex
            if changed {
                Self.queueVersions(max(1, summary.downloadedCount), in: &merged)
            }
            if channel == .peerDirect && summary.checkpointVerified {
                let curPeerPending = peerID.flatMap { pid in
                    latest.trustedPeers.first(where: { $0.deviceIDHex == pid })?.pendingVersions
                } ?? 0
                let concurrentDelta = max(0, curPeerPending - prePeerPending)
                Self.recordPeerVerification(&merged, deviceID: peerID)
                if let peerID, concurrentDelta > 0,
                   let idx = merged.trustedPeers.firstIndex(where: { $0.deviceIDHex == peerID }) {
                    merged.trustedPeers[idx].pendingVersions = concurrentDelta
                    merged.pendingPeerCount = merged.trustedPeers.compactMap(\.pendingVersions).max() ?? 0
                }
                clearPeerPendingAfterMerge = (concurrentDelta == 0)
            } else if channel == .peerDirect && summary.peerLockedDelivered {
                let curPeerPending = peerID.flatMap { pid in
                    latest.trustedPeers.first(where: { $0.deviceIDHex == pid })?.pendingVersions
                } ?? 0
                let concurrentDelta = max(0, curPeerPending - prePeerPending)
                Self.recordPeerCiphertextDelivery(&merged, deviceID: peerID)
                if let peerID, concurrentDelta > 0,
                   let idx = merged.trustedPeers.firstIndex(where: { $0.deviceIDHex == peerID }) {
                    merged.trustedPeers[idx].pendingVersions = concurrentDelta
                    merged.pendingPeerCount = merged.trustedPeers.compactMap(\.pendingVersions).max() ?? 0
                }
                clearPeerPendingAfterMerge = (concurrentDelta == 0)
            } else if channel == .peerDirect {
                merged.lastPeerVerifiedAt = nil
            } else {
                merged.pendingHubCount = max(0, merged.pendingHubCount - preHubPending)
                if var hub = merged.synologyHub {
                    hub.lastSyncedAt = Date()
                    hub.isSimulatedOffline = false
                    merged.synologyHub = hub
                }
            }
            return merged
        }
        if channel == .peerDirect && (summary.checkpointVerified || summary.peerLockedDelivered),
           let peer, let id = peer.peerID {
            automaticLAN.remember(peer.endpoint, for: id)
            if persistedSyncProfile && clearPeerPendingAfterMerge {
                automaticLAN.clearPending(id)
            }
        }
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
        profiles = try storage.upsertProfileAtomically(profile, using: keychain)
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
        vaultID: UUID? = nil,
        passkeys: [PasskeyRecord]? = nil,
        selectedRevisionID: Data? = nil
    ) throws -> LoginItem {
        guard isUnlocked, let profile = activeProfile else { throw VaultActionError.locked }
        guard let conflict = conflicts.first(where: { $0.id == itemID }),
              let selected = conflict.branches.first(where: { selectedRevisionID == nil || $0.revisionID == selectedRevisionID }),
              let other = conflict.branches.first(where: { $0.revisionID != selected.revisionID }) else {
            throw VaultActionError.emptyRequiredFields
        }

        let revBytes = try RustCryptoCore.generateRootKey()
        let now = Date()
        let resolvedKind = itemKind ?? selected.itemKind
        let resolvedMeta = devMeta ?? selected.devMeta
        let resolvedVaultID: UUID
        if let explicit = vaultID, vaults.contains(where: { $0.id == explicit }) {
            resolvedVaultID = explicit
        } else if vaults.contains(where: { $0.id == selected.vaultID }) {
            resolvedVaultID = selected.vaultID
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
        let resolvedPasskeys: [PasskeyRecord]
        if let passkeys {
            resolvedPasskeys = resolvedKind == .login ? passkeys : []
        } else if resolvedKind == .login {
            resolvedPasskeys = unionPasskeyRecords(primary: [], branches: [selected, other])
        } else {
            resolvedPasskeys = []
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
            passkeys: resolvedPasskeys,
            updatedAt: now,
            lastUsedAt: now,
            revisionID: revBytes,
            authorDeviceName: currentDeviceDisplayName(),
            keyGeneration: profile.keyGeneration,
            dualSignatureVerified: false
        )

        let saved = try persistSealedUpdate(
            merged,
            previousRevision: selected.revisionID,
            additionalParentRevision: other.revisionID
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
        let session = unlockSessionID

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

        let fresh = IdentityProfile(
            vaultID: vaultID,
            displayName: trimmed,
            glyph: glyph,
            keyGeneration: generation,
            localDeviceID: try RustCryptoCore.generateVaultID(),
            synologyHub: hubCfg,
            lanDiscoveryKey: try RustCryptoCore.generateRootKey()
        )
        return try installRecovered(
            fresh, masterPassword: masterPassword, secretKey: secretKey, rootKey: rootKey,
            envelope: wrappedRootKeyEnvelope, requireBiometry: requireBiometry, session: session
        )
    }

    /// Installs an identity whose root key was just opened, and unlocks it. An identity that
    /// is already in the catalog keeps its own settings. `session` is the one in which the
    /// recovery started: if Keyfold was locked since then, it stays locked.
    private func installRecovered(
        _ fresh: IdentityProfile, masterPassword: String, secretKey: Data, rootKey: Data, envelope: Data,
        requireBiometry: Bool, session: UUID
    ) throws -> IdentityProfile {
        guard unlockSessionID == session else { throw VaultBackupError.restoreLocked }
        let profile = profiles.first(where: { $0.vaultID == fresh.vaultID }) ?? fresh
        try keychain.saveSecretKey(secretKey, forVaultID: profile.vaultID, requireBiometry: requireBiometry)
        try storage.saveWrappedRootKey(envelope, spaceID: profile.spaceIDString)
        profiles = try storage.upsertProfileAtomically(profile, using: keychain)
        if selectedProfileID != profile.id { lockCurrentSession() }
        selectedProfileID = profile.id
        activeRootKey?.wipe()
        activeRootKey = MutableSecretBox(rootKey)
        try? keychain.deleteQuickUnlockRootKey(forVaultID: profile.vaultID)
        passwordVerifiedAt = RustCryptoCore.quickNow
        typedPasswordIsWeak = !MasterPasswordStrength(masterPassword, identityName: profile.displayName).isAccepted
        refreshBiometricQuickUnlockFlag()
        isUnlocked = true
        try refreshReconstructedStateIfUnlocked()
        return profile
    }

    // MARK: - One-File Backup (`.kfbackup`)

    /// `nil` while locked: whether records changed is known only after unlocking.
    public var backupStatus: VaultBackupStatus? {
        guard isUnlocked, let profile = activeProfile, let storage = try? storage else { return nil }
        let last = storage.loadLastBackup(spaceID: profile.spaceIDString)
        let wrap = (try? storage.loadWrappedRootKey(spaceID: profile.spaceIDString)) ?? Data()
        let now = LastBackup.fingerprint(objectsDigest: lastSyncedObjectsDigest ?? "", wrap: wrap)
        let changed = !deferredObjectIDs.isEmpty || last?.fingerprint != now
        return VaultBackupStatus(
            lastAt: last.map { Date(timeIntervalSince1970: Double($0.atMs) / 1000) },
            changed: changed,
            remind: BackupBridge.shouldRemind(
                hasRecords: !items.isEmpty || !archivedItems.isEmpty,
                otherCopy: !profile.trustedPeers.isEmpty || profile.synologyHub?.lastSyncedAt != nil,
                lastMs: last?.atMs, changed: changed
            )
        )
    }

    public var suggestedBackupFileName: String {
        BackupBridge.fileName(identity: activeProfile?.displayName ?? "", date: Date())
    }

    /// `session` is the unlock session in which the user asked for the backup.
    public func exportBackup(to url: URL, session: UUID) async throws {
        guard !isURLInsideVaultStorage(url) else { throw VaultBackupError.insideVault }
        let backup = try prepareBackup(session: session)
        try await Task.detached(priority: .userInitiated) {
            // Removable and network drives can accept a write and still lose it.
            guard (try? backup.file.write(to: url, options: .atomic)) != nil,
                  (try? Data(contentsOf: url)) == backup.file else { throw VaultBackupError.failed }
        }.value
        try rememberBackup(backup)
    }

    /// Only the finished, encrypted file leaves this function. Saving it needs no unlocked vault,
    /// so it is safe for the system to write it after Keyfold is locked.
    public func prepareBackup(session: UUID) throws -> PreparedBackup {
        guard isUnlocked, unlockSessionID == session, let profile = activeProfile, let activeRootKey else {
            throw VaultBackupError.sessionChanged
        }
        let storage = try storage
        let spaceID = profile.spaceIDString
        guard let wrap = try? storage.loadWrappedRootKey(spaceID: spaceID),
              let objects = try? storage.loadAllSealedObjects(spaceID: spaceID) else {
            throw VaultBackupError.localDamaged
        }
        let createdMs = Date().millisecondsSince1970
        let file = try activeRootKey.withBytes { rootKey in
            try BackupBridge.build(rootKey: rootKey, wrap: wrap, createdMs: createdMs, name: profile.displayName,
                                   glyph: profile.glyph.rawValue, objects: objects.map(\.bytes))
        }
        let digest = EncryptedVaultStorage.digest(forObjectIDs: objects.map(\.objectIDHex))
        return PreparedBackup(
            fileName: suggestedBackupFileName, file: file,
            last: LastBackup(atMs: createdMs, fingerprint: LastBackup.fingerprint(objectsDigest: digest, wrap: wrap)),
            spaceID: spaceID
        )
    }

    /// Call this after the system saved the file to `url`.
    public func confirmBackup(_ backup: PreparedBackup, savedAt url: URL) async throws {
        // A cloud provider may not let Keyfold read the file back. The system reported success then.
        let saved = try? await Self.readBackup(at: url)
        guard saved == nil || saved == backup.file else { throw VaultBackupError.failed }
        try rememberBackup(backup)
    }

    private func rememberBackup(_ backup: PreparedBackup) throws {
        objectWillChange.send()
        try storage.saveLastBackup(backup.last, spaceID: backup.spaceID)
    }

    /// Tells the user right after choosing a file whether it is a Keyfold backup at all.
    public static func checkBackup(at url: URL) async throws {
        _ = try BackupBridge.wrappedRoot(in: await readBackup(at: url))
    }

    /// The file may be in iCloud Drive or another app, where reading needs permission and a download.
    private static func readBackup(at url: URL) async throws -> Data {
        try await Task.detached(priority: .userInitiated) {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            var file: Data?
            NSFileCoordinator().coordinate(readingItemAt: url, options: .withoutChanges, error: nil) {
                file = try? Data(contentsOf: $0, options: .mappedIfSafe)
            }
            guard let file else { throw VaultBackupError.failed }
            return file
        }.value
    }

    /// Restores a complete identity without a sync hub. Nothing on this device changes
    /// until the password, the emergency kit and every record in the file are verified.
    public func restoreBackup(
        from url: URL, emergencyKit: String, masterPassword: String, requireBiometry: Bool = true
    ) async throws -> IdentityProfile {
        if let catalogError { throw catalogError }
        isBusy = true
        lastErrorMessage = nil
        defer { isBusy = false }
        let session = unlockSessionID
        let storage = try storage

        let file = try await Self.readBackup(at: url)
        let wrap = try BackupBridge.wrappedRoot(in: file)
        let vaultID = try RustCryptoCore.parseRootWrapHeader(wrap).vaultID
        guard let secretKey = try? RustCryptoCore.parseSecretKey(emergencyKit) else { throw VaultBackupError.badKit }
        guard !hasUsableIdentity(vaultID) else { throw VaultBackupError.exists }

        let (rootKey, generation, backup) = try await Task.detached(priority: .userInitiated) {
            guard let opened = try? RustCryptoCore.unwrapRootKey(
                envelope: wrap, masterPassword: masterPassword, secretKey: secretKey, expectedVaultID: vaultID
            ) else { throw VaultBackupError.wrongSecret }
            return (opened.rootKey, opened.generation, try BackupBridge.open(file, rootKey: opened.rootKey))
        }.value

        let fresh = IdentityProfile(
            vaultID: vaultID,
            displayName: backup.name,
            glyph: IdentityGlyph(rawValue: backup.glyph) ?? .user,
            keyGeneration: generation,
            localDeviceID: try RustCryptoCore.generateVaultID(),
            lanDiscoveryKey: try RustCryptoCore.generateRootKey()
        )
        let spaceID = fresh.spaceIDString
        let created = !storage.hasSpace(spaceID: spaceID)
        let hadKey = keychain.hasSecretKey(forVaultID: vaultID)
        do {
            try await Task.detached(priority: .userInitiated) {
                var batch = try storage.beginBatch(spaceID: spaceID)
                defer { batch.discardUnpublished() }
                for object in backup.objects { try storage.stage(object.bytes, id: object.id, in: &batch) }
                try storage.commit(batch)
                let state = try SyncEngine.reconstructVaultState(
                    rootKey: rootKey, vaultID: vaultID, generation: generation, spaceID: spaceID, storage: storage
                )
                guard state.missingParentHex == nil, !state.vaults.isEmpty else { throw VaultBackupError.damaged }
            }.value
            // Another window may have added the identity while the files were written.
            guard !hasUsableIdentity(vaultID) else { throw VaultBackupError.exists }
            let profile = try installRecovered(
                fresh, masterPassword: masterPassword, secretKey: secretKey, rootKey: rootKey, envelope: wrap,
                requireBiometry: requireBiometry, session: session
            )
            // The data is back. Failing to note the backup time only means an earlier reminder.
            let digest = EncryptedVaultStorage.digest(forObjectIDs: backup.objects.map(\.id))
            try? storage.saveLastBackup(
                LastBackup(atMs: backup.createdMs, fingerprint: LastBackup.fingerprint(objectsDigest: digest, wrap: wrap)),
                spaceID: spaceID
            )
            return profile
        } catch {
            if !profiles.contains(where: { $0.vaultID == vaultID }) {
                if created { try? storage.deleteSpace(spaceID: spaceID) }
                if !hadKey { try? keychain.deleteSecretKey(forVaultID: vaultID) }
            }
            throw error
        }
    }

    /// A backup may hold an older password. It must never replace a working identity.
    private func hasUsableIdentity(_ vaultID: Data) -> Bool {
        guard let profile = profiles.first(where: { $0.vaultID == vaultID }) else { return false }
        return keychain.hasSecretKey(forVaultID: vaultID)
            && (try? storage.loadWrappedRootKey(spaceID: profile.spaceIDString)) != nil
    }

    // MARK: - Compatible UI & Demo / Diagnostic Helpers

    /// Generates a REAL cryptographic two-branch concurrent conflict on the first account
    /// (two diverging AES-256-GCM child revisions sharing the same parent revision) so users
    /// can test real `core/sync` `PreserveBranches` detection and 2-parent merge on macOS/iOS.
    public func triggerConcurrentConflictDemo() {
        guard isUnlocked, let rootKeyBox = activeRootKey, let profile = activeProfile else { return }

        if let rawBase = items.first {
            let base = rehydratePasskeys(in: rawBase)
            do {
                try refuseWriteDuringImport()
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

        syncActivityLog = [
            "收到不同的版本 rev_84c1e20d。",
            "两个版本都已保留。"
        ]
        updateProfileFields(profile.id) { latest in
            var merged = latest
            merged.hasConflict = true
            return merged
        }
    }

    public func initiateSynologyBinding(
        endpointURL: String, authToken: String = "keyfold-dev-token", requestCode: String? = nil
    ) {
        guard let profile = activeProfile else { return }
        let authFP = deviceSigner?.shortFingerprint ?? "P256:5e81c304"
        let newHub = SynologyHubConfig(
            endpointURL: endpointURL,
            tlsFingerprint: "3E77 9BF1 81A4 5D28 700E 3AB2 1190 44FC 68ED 10B7 2C55 8A94 1B3D 75C6 09FA 24B1",
            deviceAuthPublicKeyFingerprint: authFP,
            authToken: authToken,
            isApprovedByDSM: false,
            isSimulatedOffline: false,
            lastSyncedAt: nil,
            requestCode: requestCode
        )
        updateProfileFields(profile.id) { latest in
            var merged = latest
            merged.synologyHub = newHub
            return merged
        }
    }

    public func approveSynologyBinding() {
        guard let profile = activeProfile, profile.synologyHub != nil else { return }
        let initialPending = max(1, items.count)
        updateProfileFields(profile.id) { latest in
            var merged = latest
            guard var hub = merged.synologyHub else { return merged }
            hub.isApprovedByDSM = true
            hub.requestCode = nil
            merged.synologyHub = hub
            merged.pendingHubCount = max(merged.pendingHubCount, initialPending)
            return merged
        }
    }

    /// Asks the sync center for access. An administrator approves it in the center's console.
    /// Returns the text to show when the request could not be made.
    public func requestHubAccess(endpointURL: String) async -> String? {
        guard isUnlocked, let profile = activeProfile, profile.synologyHub?.isApprovedByDSM != true else { return nil }
        let endpoint = endpointURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard SynologyHubClient.evaluateNetworkSafety(urlString: endpoint) != .invalidURL,
              let baseURL = URL(string: endpoint) else {
            return kfTr("sync.hubAddressInvalid")
        }
        let client = SynologyHubClient(baseURL: baseURL, spaceID: profile.spaceIDString, deviceAuthTokenProvider: { "" })
        do {
            let pending = try await client.requestAccess(deviceName: currentDeviceDisplayName())
            // Locked or switched meanwhile. The unused request expires in the center.
            guard isUnlocked, activeProfile?.id == profile.id else { return nil }
            initiateSynologyBinding(endpointURL: endpoint, authToken: pending.token, requestCode: pending.code)
            return nil
        } catch let error as HubAccessError {
            return kfTr(error.key)
        } catch {
            return kfTr("sync.hubAskOffline")
        }
    }

    /// Checks a request that is still waiting. Approval starts the first sync, and a rejection
    /// removes the request from this device.
    @discardableResult
    public func checkHubAccess() async -> HubAccessAnswer {
        guard isUnlocked, let profile = activeProfile, let hub = profile.synologyHub, hub.isWaitingForApproval,
              let baseURL = URL(string: hub.endpointURL) else { return .unknown }
        let client = SynologyHubClient(baseURL: baseURL, spaceID: profile.spaceIDString, deviceAuthTokenProvider: { hub.authToken })
        guard let answer = try? await client.accessAnswer(),
              isUnlocked, let live = activeProfile, live.id == profile.id,
              let latest = live.synologyHub, latest.isWaitingForApproval, latest.authToken == hub.authToken else {
            return .unknown
        }
        switch answer {
        case .approved:
            approveSynologyBinding()
            // The page that polls may close now and must not cancel the sync.
            Task { await runSynologyAsyncSync() }
        case .rejected:
            cancelHubRequest()
        case .waiting, .unknown:
            break
        }
        return answer
    }

    public func cancelHubRequest() {
        guard let profile = activeProfile else { return }
        updateProfileFields(profile.id) { latest in
            var merged = latest
            if merged.synologyHub?.isWaitingForApproval == true { merged.synologyHub = nil }
            return merged
        }
    }

    /// Executes real HTTP sync against `keyfold-syncd` / Synology Hub (`SynologyHubClient` + `SyncEngine`).
    public func runSynologyAsyncSync() async {
        guard isUnlocked, let profile = activeProfile, let hub = profile.synologyHub, hub.isApprovedByDSM else { return }
        guard !postponeSyncDuringImport(.synologyHub) else {
            syncActivityLog = [kfTr("migrate.busy")]
            return
        }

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
            try await storage.uploadWrap(space: profile.spaceIDString, client: client)
            guard isUnlocked, activeProfile?.id == profile.id else { return }
            _ = try await syncWithTransport(client, channel: .synologyHub)
        } catch SyncEngineError.wrapConflict {
            guard isUnlocked, activeProfile?.id == profile.id else { return }
            lastErrorMessage = kfTr("sync.wrapConflict")
            syncActivityLog = [kfTr("sync.wrapConflict")]
        } catch SyncEngineError.busy {
            lastErrorMessage = SyncEngineError.busy.localizedDescription
        } catch {
            guard isUnlocked, let live = activeProfile, live.id == profile.id else { return }
            syncActivityLog = [
                "[离线保护] 无法连接自建中心 \(hub.hostDisplay)：\(error.localizedDescription)",
                "更改已保存在本机，网络恢复后可继续同步。"
            ]
            updateProfileFields(live.id) { latest in
                var merged = latest
                if var latestHub = merged.synologyHub {
                    latestHub.isSimulatedOffline = true
                    merged.synologyHub = latestHub
                }
                return merged
            }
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
        guard let profile = targetProfile,
              profile.syncWhileLocked,
              let hub = profile.synologyHub,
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
            let preHubPending = (try? vaultStorage.loadProfiles(using: keychain).first(where: { $0.id == profile.id })?.pendingHubCount) ?? profile.pendingHubCount
            let localDigest = try vaultStorage.objectsDigest(spaceID: profile.spaceIDString)
            try await vaultStorage.uploadWrap(space: profile.spaceIDString, client: client)
            if let summary = try? await client.fetchSummary(),
               summary.objectDigest == localDigest,
               summary.hasRootWrap {
                guard !isUnlocked else { return nil }
                updateProfileFields(profile.id) { latest in
                    var merged = latest
                    if var latestHub = merged.synologyHub {
                        latestHub.lastSyncedAt = Date()
                        latestHub.isSimulatedOffline = false
                        merged.synologyHub = latestHub
                    }
                    merged.pendingHubCount = max(0, merged.pendingHubCount - preHubPending)
                    return merged
                }
                lockedSyncNotice = kfTr("sync.lockedSyncDone", ["up": "0", "down": "0"])
                return (0, 0)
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
            updateProfileFields(profile.id) { latest in
                var merged = latest
                if var latestHub = merged.synologyHub {
                    latestHub.lastSyncedAt = Date()
                    latestHub.isSimulatedOffline = false
                    merged.synologyHub = latestHub
                }
                merged.pendingHubCount = max(0, merged.pendingHubCount - preHubPending)
                merged.unverifiedLockedObjectCount += result.downloaded
                return merged
            }
            lockedSyncNotice = kfTr("sync.lockedSyncDone", [
                "up": String(result.uploaded),
                "down": String(result.downloaded)
            ])
            return (result.uploaded, result.downloaded)
        } catch SyncEngineError.wrapConflict {
            if !isUnlocked, activeProfile?.id == profile.id { lockedSyncNotice = kfTr("sync.wrapConflict") }
            return nil
        } catch {
            guard !isUnlocked else { return nil }
            updateProfileFields(profile.id) { latest in
                var merged = latest
                if var latestHub = merged.synologyHub {
                    latestHub.isSimulatedOffline = true
                    merged.synologyHub = latestHub
                }
                return merged
            }
            return nil
        }
    }

    public func toggleSynologyOfflineDemo() {
        guard let profile = activeProfile, profile.synologyHub != nil else { return }
        updateProfileFields(profile.id) { latest in
            var merged = latest
            if var hub = merged.synologyHub {
                hub.isSimulatedOffline.toggle()
                merged.synologyHub = hub
            }
            return merged
        }
    }

    public func triggerHistoryGapDemo() {
        guard let profile = activeProfile else { return }
        syncActivityLog = [
            "[保护阻断] 群晖返回历史缺少前序版本 rev_84c1e20d",
            "缺少部分记录，同步已暂停。本机记录已保留。"
        ]
        updateProfileFields(profile.id) { latest in
            var merged = latest
            merged.missingParentHex = "rev_84c1e20d"
            return merged
        }
    }

    public func unbindSynologyHub() {
        guard let profile = activeProfile else { return }
        updateProfileFields(profile.id) { latest in
            var merged = latest
            merged.synologyHub = nil
            merged.pendingHubCount = 0
            merged.missingParentHex = nil
            return merged
        }
    }

    public func hasLocalSecretKey(for profile: IdentityProfile) -> Bool {
        keychain.hasSecretKey(forVaultID: profile.vaultID)
    }

    /// Reloads the shared App Group `profiles.json` catalog from disk so an independent controller
    /// (such as macOS/iOS AutoFill extensions) observes newly added identities or settings (`F518`).
    public func reloadProfilesFromStorage() {
        guard let loaded = try? storage.loadProfiles(using: keychain) else { return }
        catalogError = nil
        profiles = loaded
        if let selected = selectedProfileID, !loaded.contains(where: { $0.id == selected }) {
            selectedProfileID = loaded.first?.id
        } else if selectedProfileID == nil {
            selectedProfileID = loaded.first?.id
        }
    }

    @discardableResult
    private func updateProfileFields(_ profileID: UUID, transform: (IdentityProfile) -> IdentityProfile) -> Bool {
        guard catalogError == nil else { return false }
        do {
            let merged = try storage.updateProfileAtomically(
                profileID: profileID,
                using: keychain,
                transform: transform
            )
            profiles = merged
            if let selected = selectedProfileID, !merged.contains(where: { $0.id == selected }) {
                selectedProfileID = merged.first?.id
            } else if selectedProfileID == nil {
                selectedProfileID = merged.first?.id
            }
            return true
        } catch {
            lastErrorMessage = "本机身份设置保存失败：\(error.localizedDescription)"
            return false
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
