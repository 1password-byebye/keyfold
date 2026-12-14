import Foundation
import Network
import Testing
@testable import KeyfoldCore

@MainActor
@Test func automaticLANSyncTracksEditsOfflinePeersAndLocking() async throws {
    let base = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: base) }
    let keys = InMemoryKeychainStore()
    let storage = try EncryptedVaultStorage(rootDirectory: base.appendingPathComponent("a"))
    let a = VaultController(keychain: keys, storage: storage)
    let b = VaultController(keychain: InMemoryKeychainStore(),
                            storage: try EncryptedVaultStorage(rootDirectory: base.appendingPathComponent("b")))
    let c = VaultController(keychain: InMemoryKeychainStore(),
                            storage: try EncryptedVaultStorage(rootDirectory: base.appendingPathComponent("c")))
    defer { a.stopLANServer(); b.stopLANServer(); c.stopLANServer() }
    let pw = "fixture-auto-sync-only"
    let profile = try await a.createIdentity(displayName: "Main", glyph: .user, masterPassword: pw, requireBiometry: false).profile
    let (key, _) = try RustCryptoCore.unwrapRootKey(
        envelope: storage.loadWrappedRootKey(spaceID: profile.spaceIDString), masterPassword: pw,
        secretKey: keys.loadSecretKey(forVaultID: profile.vaultID), expectedVaultID: profile.vaultID)
    let item = try a.saveLoginItem(title: "One", domain: "one.test", username: "user", password: "initial")
    for peer in [b, c] {
        let (port, offer, _) = try await peer.startReceivingPairing(advertiseBonjour: false)
        _ = try await a.completeXWingPairingAsSender(offer: offer, code: try #require(peer.pairingCode),
                                                    host: "127.0.0.1", port: port)
        try #require(await peer.unlockSelectedIdentity(masterPassword: pw))
    }
    // Inject only discovery results. The app still uses the real authenticated TCP transport.
    a.stopLANServer()
    _ = try await a.startLANServer(advertiseBonjour: false)
    func result(_ peer: VaultController) throws -> DiscoveredBonjourPeer {
        let tag = LANIdentity(profile: try #require(peer.activeProfile), root: key).tag
        let port = try #require(peer.lanListeningPort)
        return DiscoveredBonjourPeer(id: tag, displayName: tag, endpoint: .hostPort(host: "127.0.0.1", port: .init(rawValue: port)!))
    }
    func waitFor(_ check: () -> Bool) async throws {
        for _ in 0..<150 {
            if check() { return }
            try await Task.sleep(for: .milliseconds(50))
        }
        throw LANPeerError.connectionFailed("Automatic LAN sync timed out")
    }
    let (ra, rb, rc) = try (result(a), result(b), result(c))
    a.updateAutomaticPeers([rb])
    b.updateAutomaticPeers([ra])
    try await waitFor { b.items.first?.password == "initial" && b.activeProfile?.lastPeerVerifiedAt != nil }
    #expect(c.items.isEmpty)
    #expect(a.activeProfile?.pendingPeerCount == 1)
    a.updateAutomaticPeers([rb, rc])
    try await waitFor { c.items.count == 1 && a.activeProfile?.pendingPeerCount == 0 }
    for i in 1...3 {
        _ = try b.saveLoginItem(existingID: item.id, title: "One", domain: "one.test", username: "user", password: "edit-\(i)")
    }
    try b.togglePlatformFavorite(domain: "one.test")
    try await waitFor {
        c.items.first?.password == "edit-3" && a.items.first?.isFavorite == true
            && c.items.first?.isFavorite == true && a.activeProfile?.pendingPeerCount == 0
    }
    #expect(c.recognizedPeers([rb]).isEmpty)
    let verified = a.activeProfile?.lastPeerVerifiedAt
    a.updateAutomaticPeers([rc, rb])
    try await Task.sleep(for: .milliseconds(1_500))
    #expect(a.activeProfile?.lastPeerVerifiedAt == verified)
    _ = try a.saveLoginItem(title: "Two", domain: "two.test", username: "user", password: "offline")
    a.lockCurrentSession()
    try await Task.sleep(for: .milliseconds(650))
    #expect(b.items.count == 1 && c.items.count == 1)
    try #require(await a.unlockSelectedIdentity(masterPassword: pw))
    a.updateAutomaticPeers([rb, rc])
    try await waitFor { b.items.count == 2 && c.items.count == 2 && a.activeProfile?.pendingPeerCount == 0 }
}

@MainActor
@Test func lanDiscoveryFollowsPairingAndUnlockState() async throws {
    let base = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: base) }
    let source = VaultController(keychain: InMemoryKeychainStore(),
                                storage: try EncryptedVaultStorage(rootDirectory: base.appendingPathComponent("source")))
    let receiver = VaultController(keychain: InMemoryKeychainStore(),
                                  storage: try EncryptedVaultStorage(rootDirectory: base.appendingPathComponent("receiver")))
    defer { source.stopLANServer(); receiver.stopLANServer() }
    let pw = "fixture-only-passphrase"
    _ = try await source.createIdentity(displayName: "Main", glyph: .user, masterPassword: pw, requireBiometry: false)
    #expect(!source.hasLANPeers)
    await source.prepareForLANSync()
    #expect(source.lanListeningPort == nil)

    let (port, offer, _) = try await receiver.startReceivingPairing(advertiseBonjour: false)
    let code = try #require(receiver.pairingCode)
    #expect(!receiver.hasLANPeers)
    #expect(receiver.activePairingOffer == offer)
    _ = try await source.completeXWingPairingAsSender(offer: offer, code: code, host: "127.0.0.1", port: port)
    #expect(receiver.activePairingOffer == nil && receiver.pairingCode == nil)
    #expect(!receiver.isUnlocked && !receiver.hasLANPeers)
    #expect(source.hasLANPeers)
    #expect(await receiver.unlockSelectedIdentity(masterPassword: pw))
    #expect(receiver.hasLANPeers)
    receiver.lockCurrentSession()
    #expect(!receiver.hasLANPeers)
    _ = try await receiver.startReceivingPairing(advertiseBonjour: false)
    #expect(receiver.lastPairedNotice == nil)
    receiver.cancelReceivingPairing()
    #expect(receiver.pairingCode == nil && receiver.activePairingOffer == nil)
}

@MainActor
@Test func unrelatedVaultCannotReceiveObjectsOrBecomeTrusted() async throws {
    let base = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: base) }
    let sa = try EncryptedVaultStorage(rootDirectory: base.appendingPathComponent("a"))
    let sb = try EncryptedVaultStorage(rootDirectory: base.appendingPathComponent("b"))
    let a = VaultController(keychain: InMemoryKeychainStore(), storage: sa)
    let b = VaultController(keychain: InMemoryKeychainStore(), storage: sb)
    defer { b.stopLANServer() }
    for v in [a, b] {
        _ = try await v.createIdentity(displayName: "Same", glyph: .user, masterPassword: "same-test-phrase", requireBiometry: false)
    }
    _ = try a.saveLoginItem(title: "QA", domain: "qa.test", username: "user", password: "fixture")
    let port = try await b.startLANServer(advertiseBonjour: false)
    let space = try #require(a.activeProfile?.spaceIDString)
    let sent = try? await a.syncWithLANPeer(host: "127.0.0.1", port: port)
    #expect(sent == nil)
    #expect(!FileManager.default.fileExists(atPath: sb.rootDirectory.appendingPathComponent("spaces/" + space).path))
    #expect(a.activeProfile?.trustedPeers.isEmpty == true)
    #expect(b.items.isEmpty)
}

@MainActor
@Test func pairedPeersAreBoundToOneUnlockedIdentity() async throws {
    let base = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: base) }
    let keys = InMemoryKeychainStore()
    let sa = try EncryptedVaultStorage(rootDirectory: base.appendingPathComponent("a"))
    let sb = try EncryptedVaultStorage(rootDirectory: base.appendingPathComponent("b"))
    let a = VaultController(keychain: InMemoryKeychainStore(), storage: sa)
    var b = VaultController(keychain: keys, storage: sb)
    defer { a.stopLANServer(); b.stopLANServer() }
    let pw = "fixture-master-local"
    _ = try await a.createIdentity(displayName: "A", glyph: .user, masterPassword: pw, requireBiometry: false)
    let (port, first, _) = try await b.startReceivingPairing(advertiseBonjour: false)
    let wrong = b.pairingCode == "00000000" ? "11111111" : "00000000"
    let failed = try? await a.completeXWingPairingAsSender(offer: first, code: wrong, host: "127.0.0.1", port: port)
    #expect(failed == nil)
    #expect(b.profiles.isEmpty && a.activeProfile?.trustedPeers.isEmpty == true)
    let (_, offer, _) = try await b.startReceivingPairing(advertiseBonjour: false)
    _ = try await a.completeXWingPairingAsSender(offer: offer, code: try #require(b.pairingCode), host: "127.0.0.1", port: port)
    let secret = try #require(b.activeProfile?.lanLinks?.values.first)
    let disk = try Data(contentsOf: sb.rootDirectory.appendingPathComponent("profiles.json"))
    #expect(disk.range(of: secret.base64EncodedData()) == nil)
    let locked = try? await a.syncWithLANPeer(host: "127.0.0.1", port: port)
    #expect(locked == nil)
    b.stopLANServer()
    b = VaultController(keychain: keys, storage: sb)
    #expect(await b.unlockSelectedIdentity(masterPassword: pw))
    let port2 = try await b.startLANServer(advertiseBonjour: false)
    let hostPort = NWEndpoint.hostPort(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port2)!)
    let candidates = (0..<500).map { i in
        DiscoveredBonjourPeer(id: String(i), displayName: String(format: "kf2-%032x", i), endpoint: hostPort)
    }
    #expect(a.recognizedPeers(candidates).isEmpty)
    let good = try await a.syncWithLANPeer(host: "127.0.0.1", port: port2)
    #expect(good.checkpointVerified)
    let objectsAfterGoodSync = try sb.listSealedObjectIDs(spaceID: a.activeProfile!.spaceIDString)
    #expect(objectsAfterGoodSync.count == 1) // Only the seeded default VaultRecord synced
    _ = try await b.createIdentity(displayName: "Other", glyph: .user, masterPassword: pw, requireBiometry: false)
    _ = try a.saveLoginItem(title: "QA", domain: "qa.test", username: "user", password: "fixture")
    let wrongVault = try? await a.syncWithLANPeer(host: "127.0.0.1", port: port2)
    #expect(wrongVault == nil)
    #expect(b.items.isEmpty)
    #expect(try sb.listSealedObjectIDs(spaceID: a.activeProfile!.spaceIDString) == objectsAfterGoodSync)
}

@Test func lanChannelAuthenticatesDirectionAndFreshChallenges() throws {
    let link = LANIdentity.Link(deviceID: "test", name: "same", key: Data(repeating: 1, count: 32))
    let n = Data(repeating: 2, count: 32).base64EncodedString()
    let c = try LANChannel(link: link, client: "a", server: "b", challenge: n, response: n)
    let other = try LANChannel(link: link, client: "a", server: "b", challenge: n,
                               response: Data(repeating: 3, count: 32).base64EncodedString())
    #expect(!other.verify(c.proof))
    var data = try c.seal(Data(repeating: 7, count: 24), reply: false)
    let body = Data(data.dropFirst(4))
    #expect(try c.open(body, reply: false).count == 20)
    #expect(throws: (any Error).self) { try other.open(body, reply: false) }
    #expect(throws: (any Error).self) { try c.open(body, reply: true) }
    data[data.count - 1] ^= 1
    #expect(throws: (any Error).self) { try c.open(Data(data.dropFirst(4)), reply: false) }
}
