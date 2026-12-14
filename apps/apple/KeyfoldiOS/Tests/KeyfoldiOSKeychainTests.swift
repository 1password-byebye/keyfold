import Foundation
import KeyfoldCore
import XCTest

final class KeyfoldiOSKeychainTests: XCTestCase {
    @MainActor
    func testCreateIdentityAndUnlockUsesRealIOSKeychain() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("KeyfoldiOSTest-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let service = "app.keyfold.ios.test.\(UUID().uuidString)"
        let keychain = AppleKeychainStore(service: service)
        let storage = try EncryptedVaultStorage(rootDirectory: tempDir)
        let controller = VaultController(keychain: keychain, storage: storage)

        let receipt = try await controller.createIdentity(
            displayName: "Simulator · 个人",
            glyph: .user,
            masterPassword: "copper-amber-crest-29-test!",
            requireBiometry: true
        )
        defer { try? keychain.deleteSecretKey(forVaultID: receipt.profile.vaultID) }

        XCTAssertEqual(receipt.emergencyKitGroups.count, 14)
        XCTAssertTrue(controller.isUnlocked)
        XCTAssertTrue(keychain.hasSecretKey(forVaultID: receipt.profile.vaultID))

        _ = try controller.saveLoginItem(
            title: "GitHub",
            domain: "github.com",
            username: "jianbo@example.com",
            password: "KeychainVerifiedPassword!1"
        )

        controller.lockCurrentSession()
        XCTAssertFalse(controller.isUnlocked)

        let unlocked = await controller.unlockSelectedIdentity(masterPassword: "copper-amber-crest-29-test!")
        XCTAssertTrue(unlocked, "Unlock failed: \(controller.lastErrorMessage ?? "unknown")")
        XCTAssertEqual(controller.items.count, 1)
        XCTAssertEqual(controller.items.first?.password, "KeychainVerifiedPassword!1")
    }
}
