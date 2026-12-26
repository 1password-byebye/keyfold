#if os(macOS)
import CryptoKit
import Foundation
import Testing
@testable import KeyfoldCore

private let password = "synthetic-session-lock!"

@MainActor
private func withVault(_ run: (VaultController) async throws -> Void) async throws {
    let base = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: base) }
    let vault = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: base))
    _ = try await vault.createIdentity(displayName: "Fixture", glyph: .user, masterPassword: password, requireBiometry: false)
    try await run(vault)
}

private extension VaultController {
    var idle: Duration { lastActive.duration(to: .now) }
}

/// The extension's side of one connection.
@MainActor
private struct Browser {
    let bridge: MacBrowserBridge
    let id = UUID()
    let client = String(repeating: "c", count: 32)
    let binding: Data, pairingKey: SymmetricKey, outgoing: SymmetricKey, incoming: SymmetricKey
    var seq: UInt64 = 1

    init(_ bridge: MacBrowserBridge) throws {
        self.bridge = bridge
        let key = P256.KeyAgreement.PrivateKey()
        let epk = key.publicKey.x963Representation
        let nonce = Data(repeating: 7, count: 16)
        let hello: BrowserJSON = ["v": 1, "type": "hello", "client_epk_b64": epk.base64EncodedString(),
                                  "client_nonce_b64": nonce.base64EncodedString()]
        let data = try bridge.receive(JSONSerialization.data(withJSONObject: hello), from: id)
        let reply = try #require(try JSONSerialization.jsonObject(with: data) as? BrowserJSON)
        let hostKey = try #require(Data(base64Encoded: reply.string("host_epk_b64")))
        let hostNonce = try #require(Data(base64Encoded: reply.string("host_nonce_b64")))
        let salt = Data(SHA256.hash(data: Data("keyfold/v0/native-messaging/kfnm1".utf8) + epk + hostKey + nonce + hostNonce))
        let shared = try key.sharedSecretFromKeyAgreement(with: .init(x963Representation: hostKey))
        func derive(_ name: String) -> SymmetricKey {
            shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: salt,
                sharedInfo: Data(("keyfold/kfnm1/" + name).utf8), outputByteCount: 32)
        }
        binding = salt
        pairingKey = derive("browser-pairing-v1")
        outgoing = derive("ext-to-host")
        incoming = derive("host-to-ext")
    }

    mutating func call(_ request: BrowserJSON) throws -> BrowserJSON {
        func aad(_ direction: String) -> Data {
            Data("KFNM1|\(direction)|".utf8) + withUnsafeBytes(of: seq.bigEndian) { Data($0) }
        }
        let box = try AES.GCM.seal(JSONSerialization.data(withJSONObject: request), using: outgoing, authenticating: aad("C2H"))
        let frame: BrowserJSON = ["v": 1, "type": "enc", "seq": seq, "iv_b64": Data(box.nonce).base64EncodedString(),
                                  "ct_b64": (box.ciphertext + box.tag).base64EncodedString()]
        let data = try bridge.receive(JSONSerialization.data(withJSONObject: frame), from: id)
        let reply = try #require(try JSONSerialization.jsonObject(with: data) as? BrowserJSON)
        let sealed = try #require(Data(base64Encoded: reply.string("iv_b64"))) + #require(Data(base64Encoded: reply.string("ct_b64")))
        let plain = try AES.GCM.open(.init(combined: sealed), using: incoming, authenticating: aad("H2C"))
        seq += 1
        return try #require(try JSONSerialization.jsonObject(with: plain) as? BrowserJSON)
    }

    mutating func connect(_ extra: BrowserJSON = [:], forged: Bool = false) throws -> BrowserJSON {
        let message = Data("keyfold/browser/v1/extension/\(client)/Chrome/".utf8) + binding
        let proof = Data(HMAC<SHA256>.authenticationCode(for: message, using: forged ? SymmetricKey(size: .bits256) : pairingKey))
        let request: BrowserJSON = ["op": "connect", "clientId": client, "browser": "Chrome", "proof": proof.base64EncodedString()]
        return try #require(try call(request.merging(extra) { $1 })["data"] as? BrowserJSON)
    }
}

private final class Grants: BrowserGrantStore {
    var entries: [String: SymmetricKey] = [:]
    func read(_ client: String) -> SymmetricKey? { entries[client] }
    func add(_ key: SymmetricKey, for client: String) { entries[client] = key }
    func forget() { entries.removeAll() }
}

@MainActor
@Test func idleVaultLocksAndOnlyRealUseExtendsIt() async throws {
    try await withVault { vault in
        #expect(MacSessionLock.choices == [1, 5, 15, 30])
        #expect(vault.autoLockMinutes == 5)
        vault.lastActive = .now - .seconds(290)
        #expect(vault.stayUnlocked(active: false) && vault.idle >= .seconds(290))
        #expect(vault.stayUnlocked(active: true) && vault.idle < .seconds(5))

        // Activity after the deadline must not revive the session, even if no timer has run.
        vault.lastActive = .now - .seconds(300)
        #expect(!vault.stayUnlocked(active: true))
        #expect(!vault.isUnlocked && vault.items.isEmpty)
        #expect(await vault.unlockSelectedIdentity(masterPassword: password))
        #expect(vault.idle < .seconds(30) && vault.stayUnlocked(active: false))
    }
}

@MainActor
@Test func idleTimerLocksWithoutAnyWindowOrRequest() async throws {
    try await withVault { vault in
        let session = MacSessionLock()
        vault.lastActive = .now - .seconds(298)
        session.observe(vault)
        let deadline = ContinuousClock.now + .seconds(10)
        while vault.isUnlocked && .now < deadline { try await Task.sleep(for: .milliseconds(50)) }
        #expect(!vault.isUnlocked)
    }
}

@MainActor
@Test func onlyAPairedBrowserCanAskForUnlock() async throws {
    try await withVault { vault in
        let session = MacSessionLock()
        var windows = 0
        session.start(vault) { windows += 1 }
        let grants = Grants()
        let bridge = MacBrowserBridge(grants: grants, sessionLock: session)
        // Attach the vault without listening on the real socket.
        let socket = "/tmp/kfs-\(UUID().uuidString.prefix(8)).sock"
        defer { try? FileManager.default.removeItem(atPath: socket) }
        try bridge.start(vault, at: socket)
        var browser = try Browser(bridge)

        vault.lockCurrentSession()
        // Not paired, then a wrong proof: no window, no prompt and no pairing.
        var reply = try browser.connect(["unlock": "password", "request": true])
        #expect(reply.string("state") == "locked" && reply["unlock"] is NSNull && bridge.pending == nil)
        grants.entries[browser.client] = browser.pairingKey
        reply = try browser.connect(["unlock": "password"], forged: true)
        #expect(reply["unlock"] is NSNull)
        reply = try browser.connect()
        #expect(reply["unlock"] is NSNull && windows == 0)

        // Without quick unlock there is no system prompt to show, so the window opens.
        #expect(try browser.connect(["unlock": "device"]).string("unlock") == "window")
        #expect(try browser.connect(["unlock": "password"]).string("unlock") == "window")
        #expect(windows == 2 && !vault.isUnlocked)

        // With quick unlock the prompt opens the vault, and the next connection is ready.
        #expect(await vault.unlockSelectedIdentity(masterPassword: password))
        try vault.configureQuickUnlock(mode: 2, hours: 8)
        vault.lockCurrentSession()
        #expect(try browser.connect(["unlock": "device"]).string("unlock") == "prompting")
        #expect(try browser.connect().string("unlock") == "prompting")
        let deadline = ContinuousClock.now + .seconds(20)
        while !vault.isUnlocked && .now < deadline { try await Task.sleep(for: .milliseconds(20)) }
        #expect(try browser.connect().string("state") == "ready")
        #expect(windows == 2)

        // Polling a ready browser does not extend the session. Marked activity does.
        vault.lastActive = .now - .seconds(200)
        let status = try browser.call(["op": "status"])
        #expect((status["data"] as? BrowserJSON)?["autoLockMinutes"] as? Int == 5)
        #expect(vault.idle >= .seconds(200))
        _ = try browser.call(["op": "status", "active": true])
        #expect(vault.idle < .seconds(5))
        vault.lastActive = .now - .seconds(300)
        #expect(try browser.call(["op": "status", "active": true]).string("error") == "vault_locked")
        #expect(!vault.isUnlocked)
        #expect(try browser.call(["op": "status"]).string("error") == "approval_required")
    }
}

/// Records what the system prompt was asked to do. The user never answers it.
private final class DismissedPrompt: SecretKeyStore, @unchecked Sendable {
    let store = InMemoryKeychainStore()
    func saveSecretKey(_ key: Data, forVaultID id: Data, requireBiometry: Bool) throws {
        try store.saveSecretKey(key, forVaultID: id, requireBiometry: requireBiometry)
    }
    func loadSecretKey(forVaultID id: Data) throws -> Data { try store.loadSecretKey(forVaultID: id) }
    func deleteSecretKey(forVaultID id: Data) throws { try store.deleteSecretKey(forVaultID: id) }
    func hasSecretKey(forVaultID id: Data) -> Bool { store.hasSecretKey(forVaultID: id) }
    func saveQuickUnlockSecret(_ secret: Data, ticket: Data, forVaultID id: Data) throws {
        try store.saveQuickUnlockSecret(secret, ticket: ticket, forVaultID: id)
    }
    func deleteQuickUnlockRootKey(forVaultID id: Data) throws { try store.deleteQuickUnlockRootKey(forVaultID: id) }
    func quickTicket(forVaultID id: Data) -> Data? { store.quickTicket(forVaultID: id) }
    func renewQuickTicket(_ ticket: Data, replacing previous: Data, forVaultID id: Data) {
        store.renewQuickTicket(ticket, replacing: previous, forVaultID: id)
    }
    func removeLegacyQuickUnlock(forVaultID id: Data) { store.removeLegacyQuickUnlock(forVaultID: id) }

    private let dismissed = DispatchSemaphore(value: 0)
    func loadQuickUnlockSecret(forVaultID id: Data, localizedReason: String) throws -> Data {
        _ = dismissed.wait(timeout: .now() + 20)
        throw KeychainError.osStatus(errSecUserCanceled)
    }
    func cancelQuickUnlock() { dismissed.signal() }
}

@MainActor
@Test func choosingThePasswordEndsThePromptAndADismissedPromptDoesNotReturnAtOnce() async throws {
    let base = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: base) }
    let vault = VaultController(keychain: DismissedPrompt(), storage: try EncryptedVaultStorage(rootDirectory: base))
    _ = try await vault.createIdentity(displayName: "Fixture", glyph: .user, masterPassword: password, requireBiometry: false)
    try vault.configureQuickUnlock(mode: 2, hours: 8)
    vault.lockCurrentSession()
    let session = MacSessionLock()
    var windows = 0
    session.start(vault) { windows += 1 }

    #expect(session.unlock(vault, usePassword: false) == "prompting")
    while !vault.isBusy { await Task.yield() }
    #expect(session.unlock(vault, usePassword: false) == "prompting" && windows == 0)
    #expect(session.unlock(vault, usePassword: true) == "window" && windows == 1)
    let deadline = ContinuousClock.now + .seconds(10)
    while session.unlock(vault, usePassword: nil) != nil && .now < deadline { try await Task.sleep(for: .milliseconds(20)) }
    #expect(session.unlock(vault, usePassword: nil) == nil && !vault.isUnlocked)
    // The next request opens the window instead of repeating a prompt that was just closed.
    #expect(session.unlock(vault, usePassword: false) == "window" && windows == 2)
    #expect(await vault.unlockSelectedIdentity(masterPassword: password))
    vault.lockCurrentSession()
    #expect(session.unlock(vault, usePassword: false) == "prompting")
    vault.cancelBiometricPrompt()
}
#endif
