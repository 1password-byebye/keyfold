import Foundation
@testable import KeyfoldCore
import Testing

/// The rule itself is tested in `core/crypto/src/master_password.rs`.
@MainActor
@Suite struct MasterPasswordTests {
    @Test func theBridgeReportsTheCoreVerdict() throws {
        let short = MasterPasswordStrength("vT9#kq", identityName: "")
        #expect(short.level == 1 && short.missing == 6 && !short.isAccepted)
        let empty = MasterPasswordStrength("", identityName: "")
        #expect(empty.level == 0 && empty.missing == 12)
        let common = MasterPasswordStrength("password1234", identityName: "")
        #expect(common.level == 1 && common.missing == 0)
        #expect(MasterPasswordStrength("zhangwei-8264", identityName: "").isAccepted)
        #expect(!MasterPasswordStrength("zhangwei-8264", identityName: "ZhangWei").isAccepted)
        let phrase = try RustCryptoCore.suggestMasterPassword()
        #expect(MasterPasswordStrength(phrase, identityName: "").level == 4)
    }

    /// The rule guards new passwords only: an identity that already has a weak one keeps opening.
    @Test func newPasswordsAreCheckedAndExistingOnesStillOpen() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("kf-master-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let storage = try EncryptedVaultStorage(rootDirectory: root)
        let keychain = InMemoryKeychainStore()
        let vault = VaultController(keychain: keychain, storage: storage)
        let strong = "synthetic-lantern-orchard"

        for (password, reason) in [
            ("vT9#kqLw2!x", VaultActionError.masterPasswordTooShort),
            ("Password2024!", .masterPasswordGuessable),
            ("Synthetic-2024", .masterPasswordGuessable),
        ] {
            await #expect(throws: reason) {
                _ = try await vault.createIdentity(
                    displayName: "Synthetic", glyph: .user, masterPassword: password, requireBiometry: false)
            }
        }
        #expect(vault.profiles.isEmpty)

        let profile = try await vault.createIdentity(
            displayName: "Synthetic", glyph: .user, masterPassword: strong, requireBiometry: false).profile
        await #expect(throws: VaultActionError.masterPasswordGuessable) {
            try await vault.changeMasterPassword(currentPassword: strong, newPassword: "qwertyuiop12")
        }
        #expect(!vault.shouldReplaceMasterPassword)

        // Stand in for an identity created before the rule existed.
        let secret = try keychain.loadSecretKey(forVaultID: profile.vaultID)
        let opened = try RustCryptoCore.unwrapRootKey(
            envelope: storage.loadWrappedRootKey(spaceID: profile.spaceIDString),
            masterPassword: strong, secretKey: secret, expectedVaultID: profile.vaultID)
        vault.lockCurrentSession()
        try storage.saveWrappedRootKey(
            RustCryptoCore.wrapRootKey(rootKey: opened.0, masterPassword: "1234", secretKey: secret,
                                       vaultID: profile.vaultID, generation: opened.1),
            spaceID: profile.spaceIDString)

        #expect(await vault.unlockSelectedIdentity(masterPassword: "1234"))
        #expect(vault.shouldReplaceMasterPassword)
        vault.lockCurrentSession()
        #expect(!vault.shouldReplaceMasterPassword)
        #expect(await vault.unlockSelectedIdentity(masterPassword: "1234"))
        try await vault.changeMasterPassword(currentPassword: "1234", newPassword: strong)
        #expect(!vault.shouldReplaceMasterPassword)
    }
}
