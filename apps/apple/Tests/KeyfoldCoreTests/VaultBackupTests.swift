import Foundation
@testable import KeyfoldCore
import Testing

@MainActor
@Suite struct VaultBackupTests {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent("kf-backup-\(UUID().uuidString)")
    let password = "synthetic-backup-password"

    private func mac(_ name: String) throws -> (vault: VaultController, storage: EncryptedVaultStorage) {
        let storage = try EncryptedVaultStorage(rootDirectory: root.appendingPathComponent(name))
        return (VaultController(keychain: InMemoryKeychainStore(), storage: storage), storage)
    }

    private func files(_ storage: EncryptedVaultStorage) -> Set<String> {
        let all = FileManager.default.enumerator(atPath: storage.rootDirectory.path)?.compactMap { $0 as? String }
        return Set(all ?? []).filter { $0 != "profiles.json.lock" }
    }

    private func expect(_ key: String, _ body: () async throws -> Void) async {
        await #expect(throws: VaultBackupError(key: key)) { try await body() }
    }

    /// Reinstall: only the backup file, the emergency kit and the master password survive.
    @Test func backupFileRestoresEverythingAfterAReinstall() async throws {
        defer { try? FileManager.default.removeItem(at: root) }
        let (old, oldStorage) = try mac("old")
        let receipt = try await old.createIdentity(
            displayName: "Backup Owner", glyph: .star, masterPassword: password, requireBiometry: false
        )
        let kit = receipt.emergencyKitString
        #expect(old.backupStatus?.remind == false)
        let kept = try old.saveLoginItem(title: "kept", domain: "backup.example", username: "alice", password: "one")
        _ = try old.saveLoginItem(existingID: kept.id, title: "kept", domain: "backup.example",
                                  username: "alice", password: "two")
        let trashed = try old.saveLoginItem(title: "trashed", domain: "backup.example", username: "bob", password: "x")
        try old.deleteItem(trashed.id)
        #expect(old.backupStatus?.remind == true)
        #expect(old.backupStatus?.lastAt == nil)

        let file = root.appendingPathComponent(old.suggestedBackupFileName)
        #expect(file.lastPathComponent.hasPrefix("Keyfold-Backup-Backup-Owner-2"))
        await expect("backup.sessionChanged") { try await old.exportBackup(to: file, session: UUID()) }
        await expect("backup.insideVault") {
            try await old.exportBackup(to: oldStorage.rootDirectory.appendingPathComponent("x.kfbackup"),
                                       session: old.unlockSessionID)
        }
        await expect("backup.failed") {
            try await old.exportBackup(to: root.appendingPathComponent("absent/x.kfbackup"), session: old.unlockSessionID)
        }
        #expect(old.backupStatus?.lastAt == nil)
        try await old.exportBackup(to: file, session: old.unlockSessionID)
        #expect(old.backupStatus?.lastAt != nil)
        #expect(old.backupStatus?.changed == false && old.backupStatus?.remind == false)
        let bytes = try Data(contentsOf: file)
        for secret in ["Backup Owner", "backup.example", password, kit] {
            #expect(bytes.range(of: Data(secret.utf8)) == nil)
        }

        // The same identity is still usable here, so an older copy must not replace it.
        try await old.changeMasterPassword(currentPassword: password, newPassword: "newer-synthetic-phrase")
        #expect(old.backupStatus?.changed == true)
        await expect("backup.exists") {
            _ = try await old.restoreBackup(from: file, emergencyKit: kit, masterPassword: password, requireBiometry: false)
        }
        old.lockCurrentSession()
        #expect(old.backupStatus == nil)
        #expect(await old.unlockSelectedIdentity(masterPassword: "newer-synthetic-phrase"))

        let (new, newStorage) = try mac("new")
        let untouched = files(newStorage)
        let bad = root.appendingPathComponent("bad.kfbackup")
        var damaged = bytes
        damaged[damaged.count / 2] ^= 1
        try damaged.write(to: bad)
        let otherKit = try await mac("other").vault.createIdentity(
            displayName: "Other", glyph: .user, masterPassword: password, requireBiometry: false
        ).emergencyKitString
        for (url, kit, password, key) in [
            (file, kit, "wrong", "backup.wrongSecret"), (file, otherKit, password, "backup.wrongSecret"),
            (file, "KF1-NOPE", password, "backup.badKit"), (bad, kit, password, "backup.damaged"),
            (root.appendingPathComponent("absent"), kit, password, "backup.failed"),
        ] {
            await expect(key) {
                _ = try await new.restoreBackup(from: url, emergencyKit: kit, masterPassword: password, requireBiometry: false)
            }
            #expect(files(newStorage) == untouched)
            #expect(new.profiles.isEmpty && !new.isUnlocked)
        }

        let profile = try await new.restoreBackup(from: file, emergencyKit: kit, masterPassword: password, requireBiometry: false)
        #expect(profile.displayName == "Backup Owner" && profile.glyph == .star)
        #expect(new.isUnlocked)
        #expect(new.items == old.items && new.items.first?.password == "two")
        #expect(new.deletedItems == old.deletedItems && new.deletedItems.count == 1)
        #expect(new.vaults == old.vaults)
        #expect(new.backupStatus?.changed == false && new.backupStatus?.remind == false)
        _ = try new.saveLoginItem(title: "after", domain: "backup.example", username: "carol", password: "y")
        new.lockCurrentSession()
        #expect(await new.unlockSelectedIdentity(masterPassword: password))
        #expect(new.items.count == 2)
    }

    @Test func restoresABackupMadeOnWindows() async throws {
        defer { try? FileManager.default.removeItem(at: root) }
        let file = URL(fileURLWithPath: #filePath)
            .appendingPathComponent("../../../../../core/crypto/tests/backup-v1.kfbackup").standardizedFileURL
        try VaultController.checkBackup(at: file)
        let (vault, _) = try mac("mac")
        let profile = try await vault.restoreBackup(
            from: file, emergencyKit: "KF1-UPMC-56EC-XJ74-DSWX-JMDW-JMJK-UFXX-83SX-NMBL-BXFM-MS4R-52KA-AB89-A386",
            masterPassword: password, requireBiometry: false
        )
        #expect(profile.displayName == "Synthetic Windows" && profile.glyph == .house)
        #expect(vault.items.map(\.password) == ["second"])
    }
}
