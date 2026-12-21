import Foundation
import Testing
@testable import KeyfoldCore

@MainActor
@Test func settingsKitRequiresTheCurrentPasswordAndUnlockedSession() async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: directory) }
    let vault = VaultController(keychain: InMemoryKeychainStore(),
                                storage: try EncryptedVaultStorage(rootDirectory: directory))
    let password = UUID().uuidString
    _ = try await vault.createIdentity(displayName: "Fixture", glyph: .user, masterPassword: password,
                                       requireBiometry: false)
    let wrong = await vault.verifiedEmergencyKit(masterPassword: "wrong") == nil
    let current = await vault.verifiedEmergencyKit(masterPassword: password)?.profileName == "Fixture"
    #expect(wrong && current)
    vault.lockCurrentSession()
    let locked = await vault.verifiedEmergencyKit(masterPassword: password) == nil
    #expect(locked)
}
