import Foundation

/// Zero-plaintext on-disk persistence for encrypted Keyfold vaults.
///
/// Security invariants:
/// - All files excluded from iCloud/iTunes backup (`isExcludedFromBackup = true`).
/// - On iOS, files are written with `.completeFileProtection`.
/// - Filenames use opaque random/content-addressed IDs; zero titles, domains, or passwords on disk.
public final class EncryptedVaultStorage: Sendable {
    private let rootDirectory: URL

    public init(rootDirectory: URL? = nil) throws {
        let base: URL
        if let rootDirectory {
            base = rootDirectory
        } else {
            let appSupport = try FileManager.default.url(
                for: .applicationSupportDirectory,
                in: .userDomainMask,
                appropriateFor: nil,
                create: true
            )
            base = appSupport.appendingPathComponent("Keyfold", isDirectory: true)
        }
        self.rootDirectory = base
        try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        try excludeFromBackup(base)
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
        #endif
        try excludeFromBackup(url)
    }

    // MARK: - Local Non-Sensitive Profile Catalog

    private var profilesURL: URL {
        rootDirectory.appendingPathComponent("profiles.json")
    }

    public func loadProfiles() throws -> [IdentityProfile] {
        guard FileManager.default.fileExists(atPath: profilesURL.path) else {
            return []
        }
        let data = try Data(contentsOf: profilesURL)
        return try JSONDecoder().decode([IdentityProfile].self, from: data)
    }

    public func saveProfiles(_ profiles: [IdentityProfile]) throws {
        let data = try JSONEncoder().encode(profiles)
        try writeProtected(data, to: profilesURL)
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

    public func loadWrappedRootKey(spaceID: String) throws -> Data {
        let url = try spaceDir(for: spaceID).appendingPathComponent("root-key.kfwrap")
        return try Data(contentsOf: url)
    }

    public func saveSealedObject(_ bytes: Data, objectIDHex: String, spaceID: String) throws {
        let url = try objectsDir(for: spaceID).appendingPathComponent("\(objectIDHex).kfobj")
        if !FileManager.default.fileExists(atPath: url.path) {
            try writeProtected(bytes, to: url)
        }
    }

    public func loadAllSealedObjects(spaceID: String) throws -> [(objectIDHex: String, bytes: Data)] {
        let dir = try objectsDir(for: spaceID)
        let files = try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)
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
        let files = try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)
        return files
            .filter { $0.pathExtension == "kfobj" }
            .map { $0.deletingPathExtension().lastPathComponent }
            .sorted()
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

    public func deleteSpace(spaceID: String) throws {
        let dir = rootDirectory
            .appendingPathComponent("spaces", isDirectory: true)
            .appendingPathComponent(spaceID, isDirectory: true)
        if FileManager.default.fileExists(atPath: dir.path) {
            try FileManager.default.removeItem(at: dir)
        }
    }
}
