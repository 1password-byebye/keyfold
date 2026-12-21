import Foundation
import Testing
@testable import KeyfoldCore

@Test func quickUnlockBridgeHasFinitePasswordDeadline() throws {
    let at: Int64 = 1_800_000_000
    let end = at + 8 * 3600
    let root = Data(repeating: 0x52, count: 32)
    let envelope = Data("synthetic envelope".utf8)
    for mode in 1...3 {
        let pair = try RustCryptoCore.quickAction(1, secret: root, envelope: envelope,
                                                  mode: mode, hours: 8, verified: at, now: at)
        let size = RustCryptoCore.quickInfo(Data(), 4)
        let ticket = Data(pair.prefix(size))
        let secret = Data(pair.dropFirst(size))
        #expect(RustCryptoCore.quickInfo(ticket, 0, now: at) == mode)
        #expect(RustCryptoCore.quickInfo(ticket, 1, now: at) == 8)
        #expect(RustCryptoCore.quickInfo(ticket, 2, now: end - 1) == 1)
        #expect(RustCryptoCore.quickInfo(ticket, 2, now: end) == 0)
        #expect(throws: KeyfoldCryptoError.authenticationFailed) {
            _ = try RustCryptoCore.quickAction(2, secret: secret, envelope: envelope, ticket: ticket, now: end)
        }
        let renewed = try RustCryptoCore.quickAction(3, secret: root, envelope: envelope, ticket: ticket, now: end)
        let opened = try RustCryptoCore.quickAction(2, secret: secret, envelope: envelope, ticket: renewed, now: end)
        #expect(opened == root)
    }
}

@MainActor
@Test func quickUnlockAcrossControllersExpiresAndRewrapRevokes() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("kf-device-\(UUID())")
    defer { try? FileManager.default.removeItem(at: dir) }
    let store = InMemoryKeychainStore()
    let storage = try EncryptedVaultStorage(rootDirectory: dir)
    let app = VaultController(keychain: store, storage: storage)
    let password = "synthetic-device-unlock!"
    _ = try await app.createIdentity(displayName: "Synthetic", glyph: .user, masterPassword: password, requireBiometry: false)
    let profile = try #require(app.activeProfile)
    try app.configureQuickUnlock(mode: 2, hours: 8)
    let previous = try #require(store.quickTicket(forVaultID: profile.vaultID))
    app.lockCurrentSession()

    let provider = VaultController(keychain: store, storage: storage)
    #expect(provider.quickMode == 2)
    #expect(await provider.unlockSelectedIdentityWithBiometry(reason: "test"))
    #expect(throws: KeyfoldCryptoError.authenticationFailed) {
        try provider.configureQuickUnlock(mode: 3, hours: 720)
    }
    #expect(store.quickTicket(forVaultID: profile.vaultID) == previous)
    provider.lockCurrentSession()

    let envelope = try storage.loadWrappedRootKey(spaceID: profile.spaceIDString)
    let secret = try store.loadQuickUnlockSecret(forVaultID: profile.vaultID, localizedReason: "test")
    let root = try RustCryptoCore.quickAction(2, secret: secret, envelope: envelope, ticket: previous)
    let old = try RustCryptoCore.quickAction(3, secret: root, envelope: envelope, ticket: previous, now: 100)
    store.renewQuickTicket(old, replacing: previous, forVaultID: profile.vaultID)
    #expect(await app.unlockSelectedIdentityWithBiometry(reason: "test") == false)
    #expect(!app.biometricQuickUnlockEnabled)
    #expect(await app.unlockSelectedIdentity(masterPassword: password))
    #expect(app.biometricQuickUnlockEnabled)
    #expect(app.quickHours == 8 && app.quickMode == 2)
    try await app.changeMasterPassword(currentPassword: password, newPassword: "synthetic-replacement!")
    #expect(!app.biometricQuickUnlockEnabled)
    #expect(store.quickTicket(forVaultID: profile.vaultID) == nil)
    #expect(await provider.unlockSelectedIdentityWithBiometry(reason: "test") == false)
}
