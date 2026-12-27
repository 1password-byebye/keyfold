import CryptoKit
import Darwin
import Foundation
#if os(macOS)
import Security
#endif

/// Shared Apple platform identifiers for App Group storage and Keychain Access Group
/// between the main Keyfold app (`app.keyfold`) and AutoFill Credential Provider
/// extensions (`app.keyfold.autofill`).
public enum KeyfoldAppGroup {
    public static let teamID = "K92KF5CD2Z"
    public static let keychainAccessGroup = "\(teamID).app.keyfold\(KeyfoldBuild.idSuffix)"

    #if os(macOS)
    public static let identifier = "\(teamID).group.app.keyfold\(KeyfoldBuild.idSuffix)"
    #else
    public static let identifier = "group.app.keyfold\(KeyfoldBuild.idSuffix)"
    #endif

    /// Resolves the shared App Group container directory (`.../Keyfold`) when the
    /// process is signed with the App Group entitlement, or `nil` in CLI/test contexts.
    public static func sharedVaultDirectoryURL() -> URL? {
        #if os(macOS)
        // macOS can return a URL even if an ad-hoc build cannot access it.
        guard let task = SecTaskCreateFromSelf(nil),
              let groups = SecTaskCopyValueForEntitlement(
                task, "com.apple.security.application-groups" as CFString, nil
              ) as? [String], groups.contains(identifier) else { return nil }
        #endif
        guard let container = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: identifier
        ) else {
            return nil
        }
        return container.appendingPathComponent("Keyfold", isDirectory: true)
    }

    public static func legacyApplicationSupportDirectoryURL() throws -> URL {
        let appSupport = try FileManager.default.url(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true
        )
        return appSupport.appendingPathComponent(KeyfoldBuild.displayName, isDirectory: true)
    }
}

/// Zero-plaintext on-disk persistence for encrypted Keyfold vaults.
///
/// Security invariants:
/// - All files excluded from iCloud/iTunes backup (`isExcludedFromBackup = true`).
/// - On iOS, files are written with `.completeFileProtection`.
/// - Filenames use opaque random/content-addressed IDs; zero titles, domains, or passwords on disk.
public final class EncryptedVaultStorage: Sendable {
    public let rootDirectory: URL

    public init(rootDirectory: URL? = nil) throws {
        let base: URL
        if let rootDirectory {
            base = rootDirectory
        } else if let shared = KeyfoldAppGroup.sharedVaultDirectoryURL() {
            base = shared
            try Self.migrateLegacyVaultIfNeeded(to: shared)
        } else {
            base = try KeyfoldAppGroup.legacyApplicationSupportDirectoryURL()
        }
        self.rootDirectory = base
        try FileManager.default.createDirectory(
            at: base, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]
        )
        #if os(macOS)
        if rootDirectory == nil {
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: base.path)
        }
        #endif
        try excludeFromBackup(base)
    }

    /// One-time non-destructive migration of encrypted `.kfobj` / `.kfwrap` files from legacy
    /// Application Support into the shared App Group container so AutoFill extensions can read them.
    private static func migrateLegacyVaultIfNeeded(to sharedDir: URL) throws {
        let fm = FileManager.default
        let sharedProfiles = sharedDir.appendingPathComponent("profiles.json")
        if fm.fileExists(atPath: sharedProfiles.path) {
            return
        }
        guard let legacyDir = try? KeyfoldAppGroup.legacyApplicationSupportDirectoryURL() else {
            return
        }
        let legacyProfiles = legacyDir.appendingPathComponent("profiles.json")
        guard fm.fileExists(atPath: legacyProfiles.path) else {
            return
        }
        try fm.createDirectory(at: sharedDir, withIntermediateDirectories: true)
        let legacySpaces = legacyDir.appendingPathComponent("spaces", isDirectory: true)
        let sharedSpaces = sharedDir.appendingPathComponent("spaces", isDirectory: true)
        if fm.fileExists(atPath: legacySpaces.path) && !fm.fileExists(atPath: sharedSpaces.path) {
            let stage = sharedDir.appendingPathComponent(UUID().uuidString, isDirectory: true)
            defer { try? fm.removeItem(at: stage) }
            try fm.copyItem(at: legacySpaces, to: stage)
            try fm.moveItem(at: stage, to: sharedSpaces)
        }
        // Publish the catalog only once the encrypted spaces have been copied.
        try fm.copyItem(at: legacyProfiles, to: sharedProfiles)
    }

    private func excludeFromBackup(_ url: URL) throws {
        var mutableURL = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? mutableURL.setResourceValues(values)
    }

    private func writeProtected(_ data: Data, to url: URL) throws {
        #if os(iOS)
        try data.write(to: url, options: [.atomic, .completeFileProtection])
        #else
        try data.write(to: url, options: [.atomic])
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        #endif
        try excludeFromBackup(url)
    }

    // MARK: - Local Profile Catalog

    private var profilesURL: URL {
        rootDirectory.appendingPathComponent("profiles.json")
    }

    private var profilesLockURL: URL {
        rootDirectory.appendingPathComponent("profiles.json.lock")
    }

    /// Serializes `profiles.json` read-modify-write operations across BOTH threads in the same
    /// process and separate processes (Main App <-> macOS/iOS AutoFill Extension) via Darwin
    /// `O_EXLOCK` per-open-file-description exclusive file locking (`F518`).
    private func withProfilesCatalogLock<T>(_ body: () throws -> T) throws -> T {
        var fd: Int32 = -1
        while true {
            let opened = Darwin.open(
                profilesLockURL.path,
                O_CREAT | O_RDWR | O_EXLOCK,
                S_IRUSR | S_IWUSR
            )
            if opened >= 0 {
                fd = opened
                break
            }
            if errno == EINTR { continue }
            throw NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(errno),
                userInfo: [NSLocalizedDescriptionKey: "Unable to lock profiles catalog"]
            )
        }
        defer {
            Darwin.close(fd)
        }
        try? excludeFromBackup(profilesLockURL)
        return try body()
    }

    private struct LocalSettings: Codable {
        let hub: SynologyHubConfig?
        let defaults: [String: UUID]
        let links: [String: Data]?
        let discoveryKey: Data?
    }

    // A separate device-local key, never the paired Secret Key or vault root key.
    // This account is longer than any 16-byte vault ID. Neither this key nor
    // the sealed settings are included in .kfobj enumeration or hub uploads.
    private static func settingsKeyID(_ profile: IdentityProfile) -> Data {
        Data("keyfold/local-settings/v1".utf8) + profile.vaultID + profile.localDeviceID
    }

    public func loadProfiles(using keys: any SecretKeyStore) throws -> [IdentityProfile] {
        try withProfilesCatalogLock {
            try loadProfilesUnlocked(using: keys)
        }
    }

    private func loadProfilesUnlocked(using keys: any SecretKeyStore) throws -> [IdentityProfile] {
        guard FileManager.default.fileExists(atPath: profilesURL.path) else { return [] }
        let data = try Data(contentsOf: profilesURL)
        let decoder = JSONDecoder()
        var profiles = try decoder.decode([IdentityProfile].self, from: data)
        var migrate = false
        for i in profiles.indices {
            let profile = profiles[i]
            if profile.synologyHub != nil || !profile.defaultAccountIDs.isEmpty || profile.conflictItemTitle != nil || profile.lanDiscoveryKey != nil || profile.lanLinks != nil {
                migrate = true
            }
            guard let sealed = profile.sealedLocalSettings else {
                profiles[i].lanLinks = nil
                continue
            }
            var key = try keys.loadSecretKey(forVaultID: Self.settingsKeyID(profile))
            defer { key.resetBytes(in: 0..<key.count) }
            let opened = try RustCryptoCore.openItemRecord(
                rootKey: key, expectedVaultID: profile.vaultID,
                expectedGeneration: profile.keyGeneration, sealedBytes: sealed
            )
            let settings = try decoder.decode(LocalSettings.self, from: opened.plaintext)
            profiles[i].synologyHub = settings.hub
            profiles[i].defaultAccountIDs = settings.defaults
            profiles[i].lanLinks = settings.links
            profiles[i].lanDiscoveryKey = settings.discoveryKey
            profiles[i].sealedLocalSettings = nil
        }
        // Only replace the legacy catalog once all profiles can be read and sealed.
        if migrate { try saveProfilesUnlocked(profiles, using: keys) }
        return profiles
    }

    /// Atomically reloads `profiles.json` under cross-process `flock`, applies `transform` ONLY
    /// to `profileID` (preserving sibling identities and concurrent Main App <-> AutoFill Extension
    /// config edits, `F518`), persists the merged catalog, and returns the updated array.
    @discardableResult
    public func updateProfileAtomically(
        profileID: UUID,
        using keys: any SecretKeyStore,
        transform: (IdentityProfile) -> IdentityProfile
    ) throws -> [IdentityProfile] {
        try withProfilesCatalogLock {
            var latest = try loadProfilesUnlocked(using: keys)
            guard let idx = latest.firstIndex(where: { $0.id == profileID }) else {
                return latest
            }
            latest[idx] = transform(latest[idx])
            try saveProfilesUnlocked(latest, using: keys)
            return latest
        }
    }

    /// Atomically reloads `profiles.json` under cross-process `flock`, inserts or replaces
    /// `profile` by ID (preserving concurrently added identities), persists, and returns the array.
    @discardableResult
    public func upsertProfileAtomically(
        _ profile: IdentityProfile,
        using keys: any SecretKeyStore
    ) throws -> [IdentityProfile] {
        try withProfilesCatalogLock {
            var latest = try loadProfilesUnlocked(using: keys)
            if let idx = latest.firstIndex(where: { $0.id == profile.id }) {
                latest[idx] = profile
            } else {
                latest.append(profile)
            }
            try saveProfilesUnlocked(latest, using: keys)
            return latest
        }
    }

    public func saveProfiles(_ profiles: [IdentityProfile], using keys: any SecretKeyStore) throws {
        try withProfilesCatalogLock {
            try saveProfilesUnlocked(profiles, using: keys)
        }
    }

    private func saveProfilesUnlocked(_ profiles: [IdentityProfile], using keys: any SecretKeyStore) throws {
        let encoder = JSONEncoder()
        let catalog = try profiles.map { profile in
            var entry = profile
            entry.conflictItemTitle = nil // Reconstructed from authenticated objects on unlock.
            guard profile.synologyHub != nil || !profile.defaultAccountIDs.isEmpty || profile.lanLinks != nil || profile.lanDiscoveryKey != nil else { return entry }
            let account = Self.settingsKeyID(profile)
            var key: Data
            do {
                key = try keys.loadSecretKey(forVaultID: account)
            } catch KeychainError.itemNotFound {
                key = try RustCryptoCore.generateRootKey()
                try keys.saveSecretKey(key, forVaultID: account, requireBiometry: false)
            }
            defer { key.resetBytes(in: 0..<key.count) }
            let settings = LocalSettings(
                hub: profile.synologyHub,
                defaults: profile.defaultAccountIDs,
                links: profile.lanLinks,
                discoveryKey: profile.lanDiscoveryKey
            )
            entry.sealedLocalSettings = try RustCryptoCore.sealItemRecord(
                rootKey: key, vaultID: profile.vaultID, generation: profile.keyGeneration,
                revisionID: RustCryptoCore.generateRootKey(), authorDeviceID: profile.localDeviceID,
                plaintext: encoder.encode(settings)
            ).sealedBytes
            entry.lanDiscoveryKey = nil
            entry.lanLinks = nil
            entry.synologyHub = nil
            entry.defaultAccountIDs = [:]
            return entry
        }
        try writeProtected(encoder.encode(catalog), to: profilesURL)
    }

    // MARK: - Per-Space Encrypted Files

    private func spaceDir(for spaceID: String) throws -> URL {
        let dir = rootDirectory
            .appendingPathComponent("spaces", isDirectory: true)
            .appendingPathComponent(spaceID, isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try excludeFromBackup(dir)
        return dir
    }

    private func objectsDir(for spaceID: String) throws -> URL {
        let dir = try spaceDir(for: spaceID).appendingPathComponent("objects", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try excludeFromBackup(dir)
        return dir
    }

    public func saveWrappedRootKey(_ envelope: Data, spaceID: String) throws {
        let url = try spaceDir(for: spaceID).appendingPathComponent("root-key.kfwrap")
        try writeProtected(envelope, to: url)
    }

    private func history(for space: String) throws -> Data {
        let path = try spaceDir(for: space).appendingPathComponent("wrap-history")
        do { return try Data(contentsOf: path) }
        catch CocoaError.fileReadNoSuchFile { return Data() }
    }

    func rewrap(space: String, current: Data, next: Data) throws {
        let updated = try RustCryptoCore.wrapHistory(history(for: space), current: current, next: next)
        try writeProtected(updated, to: spaceDir(for: space).appendingPathComponent("wrap-history"))
        try saveWrappedRootKey(next, spaceID: space)
    }

    func uploadWrap(space: String, client: SynologyHubClient) async throws {
        let envelope = try loadWrappedRootKey(spaceID: space)
        let tags = try RustCryptoCore.wrapHistory(history(for: space), current: envelope)
        try await client.putRootWrap(envelope, predecessors: String(decoding: tags, as: UTF8.self))
    }

    public func loadWrappedRootKey(spaceID: String) throws -> Data {
        let url = try spaceDir(for: spaceID).appendingPathComponent("root-key.kfwrap")
        return try Data(contentsOf: url)
    }

    struct IncomingBatch {
        let directory: URL
        var ids: [String] = []

        func discardUnpublished() {
            // A published batch must remain available for replay.
            let commit = directory.appendingPathComponent("commit")
            do {
                _ = try Data(contentsOf: commit)
            } catch CocoaError.fileReadNoSuchFile {
                try? FileManager.default.removeItem(at: directory)
            } catch { }
        }
    }

    func beginBatch(spaceID: String) throws -> IncomingBatch {
        let dir = try objectsDir(for: spaceID).appendingPathComponent(".batch-" + UUID().uuidString, isDirectory: true)
        return IncomingBatch(directory: dir)
    }

    func stage(_ data: Data, id: String, in batch: inout IncomingBatch) throws {
        guard Data(SHA256.hash(data: data)).hexLowercased == id else { throw KeyfoldCryptoError.malformedEncoding }
        if batch.ids.isEmpty {
            try FileManager.default.createDirectory(at: batch.directory, withIntermediateDirectories: false)
            try excludeFromBackup(batch.directory)
        }
        try writeProtected(data, to: batch.directory.appendingPathComponent(id + ".kfobj"))
        batch.ids.append(id)
    }

    func commit(_ batch: IncomingBatch) throws {
        guard !batch.ids.isEmpty else { return }
        let ids = Data(batch.ids.joined(separator: "\n").utf8)
        let marker = try RustCryptoCore.batchManifest(ids, reading: false)
        try writeProtected(marker, to: batch.directory.appendingPathComponent("commit"))
        try resumeBatch(batch.directory)
    }

    private func resumeBatch(_ batch: URL) throws {
        let fm = FileManager.default
        let marker = batch.appendingPathComponent("commit")
        let raw: Data
        do { raw = try Data(contentsOf: marker) } catch CocoaError.fileReadNoSuchFile { return }
        let ids = try RustCryptoCore.batchManifest(raw, reading: true)
        for id in String(decoding: ids, as: UTF8.self).components(separatedBy: "\n") {
            let src = batch.appendingPathComponent(id + ".kfobj")
            let dst = batch.deletingLastPathComponent().appendingPathComponent(id + ".kfobj")
            let exists = fm.fileExists(atPath: dst.path)
            let bytes = try Data(contentsOf: exists ? dst : src)
            guard Data(SHA256.hash(data: bytes)).hexLowercased == id else { throw KeyfoldCryptoError.malformedEncoding }
            if !exists {
                try fm.moveItem(at: src, to: dst)
            } else if fm.fileExists(atPath: src.path) {
                try fm.removeItem(at: src)
            }
        }
        try fm.removeItem(at: marker)
        try? fm.removeItem(at: batch)
    }

    private func inventoryFiles(in dir: URL) throws -> [URL] {
        let fm = FileManager.default
        let files = try fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)
        let batches = files.filter { $0.lastPathComponent.hasPrefix(".batch-") }
        if batches.isEmpty { return files }
        for batch in batches {
            let attrs = try batch.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
            guard attrs.isDirectory == true, attrs.isSymbolicLink == false else { throw KeyfoldCryptoError.malformedEncoding }
            try resumeBatch(batch)
        }
        return try fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)
    }

    public func saveSealedObject(_ bytes: Data, objectIDHex: String, spaceID: String) throws {
        let url = try objectsDir(for: spaceID).appendingPathComponent("\(objectIDHex).kfobj")
        if !FileManager.default.fileExists(atPath: url.path) {
            try writeProtected(bytes, to: url)
        }
    }

    public func loadAllSealedObjects(spaceID: String) throws -> [(objectIDHex: String, bytes: Data)] {
        let dir = try objectsDir(for: spaceID)
        let files = try inventoryFiles(in: dir)
        return try files
            .filter { $0.pathExtension == "kfobj" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
            .map { url in
                let hex = url.deletingPathExtension().lastPathComponent
                let bytes = try Data(contentsOf: url)
                return (hex, bytes)
            }
    }

    public func listSealedObjectIDs(spaceID: String) throws -> [String] {
        let dir = try objectsDir(for: spaceID)
        let files = try inventoryFiles(in: dir)
        return files
            .filter { $0.pathExtension == "kfobj" }
            .map { $0.deletingPathExtension().lastPathComponent.lowercased() }
            .sorted()
    }

    /// Canonical space object inventory digest (`SHA-256` of sorted lowercase IDs separated by `\n`).
    /// Identical across Apple, Android, Windows, and `keyfold-syncd`.
    public static func digest(forObjectIDs ids: [String]) -> String {
        let sorted = Array(Set(ids)).sorted()
        var hasher = SHA256()
        for id in sorted {
            hasher.update(data: Data(id.utf8))
            hasher.update(data: Data("\n".utf8))
        }
        return Data(hasher.finalize()).map { String(format: "%02x", $0) }.joined()
    }

    /// When the object folder last gained or lost an entry, or nil when that cannot be read.
    /// Cheap, and enough to tell "nothing was written since" from "look again".
    public func objectsFolderStamp(spaceID: String) -> Date? {
        guard let dir = try? objectsDir(for: spaceID) else { return nil }
        return (try? FileManager.default.attributesOfItem(atPath: dir.path))?[.modificationDate] as? Date
    }

    public func objectsDigest(spaceID: String) throws -> String {
        let ids = try listSealedObjectIDs(spaceID: spaceID)
        return Self.digest(forObjectIDs: ids)
    }

    public func totalObjectsBytes(spaceID: String) -> UInt64 {
        guard let dir = try? objectsDir(for: spaceID),
              let files = try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: [.fileSizeKey]) else {
            return 0
        }
        var total: UInt64 = 0
        for file in files where file.pathExtension == "kfobj" {
            if let size = (try? file.resourceValues(forKeys: [.fileSizeKey]))?.fileSize, size > 0 {
                total = total &+ UInt64(size)
            }
        }
        return total
    }

    public func hasSealedObject(objectIDHex: String, spaceID: String) -> Bool {
        guard let dir = try? objectsDir(for: spaceID) else { return false }
        return FileManager.default.fileExists(atPath: dir.appendingPathComponent("\(objectIDHex).kfobj").path)
    }

    public func loadSealedObject(objectIDHex: String, spaceID: String) throws -> Data {
        let url = try objectsDir(for: spaceID).appendingPathComponent("\(objectIDHex).kfobj")
        return try Data(contentsOf: url)
    }

    public func loadSyncState(spaceID: String) -> SyncPersistenceState {
        guard let url = try? spaceDir(for: spaceID).appendingPathComponent("sync-state.json"),
              FileManager.default.fileExists(atPath: url.path),
              let data = try? Data(contentsOf: url),
              let decoded = try? JSONDecoder().decode(SyncPersistenceState.self, from: data) else {
            return SyncPersistenceState()
        }
        return decoded
    }

    public func saveSyncState(_ state: SyncPersistenceState, spaceID: String) throws {
        let url = try spaceDir(for: spaceID).appendingPathComponent("sync-state.json")
        let data = try JSONEncoder().encode(state)
        try writeProtected(data, to: url)
    }

    func loadLastBackup(spaceID: String) -> LastBackup? {
        guard let url = try? spaceDir(for: spaceID).appendingPathComponent("backup-state.json"),
              let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(LastBackup.self, from: data)
    }

    func saveLastBackup(_ last: LastBackup, spaceID: String) throws {
        let url = try spaceDir(for: spaceID).appendingPathComponent("backup-state.json")
        try writeProtected(JSONEncoder().encode(last), to: url)
    }

    func hasSpace(spaceID: String) -> Bool {
        FileManager.default.fileExists(atPath: rootDirectory.appendingPathComponent("spaces/\(spaceID)").path)
    }

    public func deleteSpace(spaceID: String) throws {
        let dir = rootDirectory
            .appendingPathComponent("spaces", isDirectory: true)
            .appendingPathComponent(spaceID, isDirectory: true)
        if FileManager.default.fileExists(atPath: dir.path) {
            try FileManager.default.removeItem(at: dir)
        }
    }
}
