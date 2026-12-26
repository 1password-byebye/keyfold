#if os(macOS)
import Foundation
import Testing
import dnssd
@testable import KeyfoldCore

// Use a local-only DNS-SD namespace so a load test never advertises hundreds of
// synthetic devices to other people on the developer's network.
@MainActor
@Test(.enabled(if: ProcessInfo.processInfo.environment["KEYFOLD_LAN_TEST_DISCOVERY"] == "1"))
func localBonjourCrowdAndEndpointReplacement() async throws {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: root) }
    let keys = InMemoryKeychainStore()
    let storage = try EncryptedVaultStorage(rootDirectory: root.appendingPathComponent("server"))
    let a = VaultController(keychain: InMemoryKeychainStore(),
                            storage: try EncryptedVaultStorage(rootDirectory: root.appendingPathComponent("client")))
    let b = VaultController(keychain: keys, storage: storage)
    let browser = BonjourPeerLocator()
    defer { browser.stopBrowsing(); a.stopLANServer(); b.stopLANServer() }
    let pw = "fixture-only-password"
    _ = try await a.createIdentity(displayName: "Shared", glyph: .user, masterPassword: pw, requireBiometry: false)
    let (port, offer, _) = try await b.startReceivingPairing(advertiseBonjour: false)
    var connection: DNSServiceRef?
    let status = DNSServiceCreateConnection(&connection)
    try #require(status == 0)
    let shared = try #require(connection)
    defer { DNSServiceRefDeallocate(shared) }
    let attached = DNSServiceSetDispatchQueue(shared, DispatchQueue.main)
    try #require(attached == 0)
    @discardableResult
    func publish(_ name: String, _ port: UInt16) throws -> DNSServiceRef {
        var child: DNSServiceRef? = shared
        let result = DNSServiceRegister(&child, DNSServiceFlags(kDNSServiceFlagsShareConnection),
            kDNSServiceInterfaceIndexLocalOnly, name, BonjourPeerLocator.serviceType, "local.", nil,
            port.bigEndian, 0, nil, nil, nil)
        try #require(result == 0)
        return try #require(child)
    }
    func waitFor(_ ready: () -> Bool) async throws {
        for _ in 0..<150 {
            if ready() { return }
            try await Task.sleep(for: .milliseconds(100))
        }
        throw LANPeerError.connectionFailed("Timed out waiting for local DNS-SD records")
    }
    // The temporary pairing advertisement and the identity-scoped sync tag belong in different lists.
    let waiting = try publish(offer.serviceName, port)
    let invalidName = "kf-pair-zzzzzzzz"
    try publish(invalidName, port)
    browser.startBrowsing()
    try await waitFor {
        browser.pairingReceivers.contains { $0.displayName == offer.serviceName }
            && browser.discoveredPeers.contains { $0.displayName == invalidName }
    }
    #expect(!browser.pairingReceivers.contains { $0.displayName == invalidName })
    #expect(a.recognizedPeers(browser.discoveredPeers).isEmpty)
    let endpoint = try #require(browser.pairingReceivers.first { $0.displayName == offer.serviceName }?.endpoint)
    let remote = try await a.fetchPeerPairingOffer(endpoint: endpoint)
    try #require(remote.offer == offer && remote.fingerprint == b.activePairingFingerprint)
    _ = try await a.completeXWingPairingAsSender(offer: remote.offer, code: try #require(b.pairingCode),
                                                endpoint: endpoint)
    DNSServiceRefDeallocate(waiting)
    try await waitFor { !browser.pairingReceivers.contains { $0.displayName == offer.serviceName } }

    try #require(await b.unlockSelectedIdentity(masterPassword: pw))
    let profile = try #require(b.activeProfile)
    let tag = try #require(LANIdentity(profile: profile, isLocked: false)).tag
    let prefix = "kf3-" + UUID().uuidString.lowercased().prefix(8)
    for i in 0..<500 {
        try publish(prefix + String(format: "%024x", i), port)
    }
    let registration = try publish(tag, port)
    try await waitFor {
        browser.discoveredPeers.filter { $0.displayName.hasPrefix(prefix) }.count == 500
            && a.recognizedPeers(browser.discoveredPeers).count == 1
    }
    let first = try #require(a.recognizedPeers(browser.discoveredPeers).first?.endpoint)
    let login = try a.saveLoginItem(title: "One", domain: "one.test", username: "user", password: "fixture")
    let initial = try await a.syncWithLANPeer(endpoint: first)
    try #require(initial.checkpointVerified)
    // The first sync transfers the default vault and its first login.
    try #require(initial.uploadedCount == 2)
    let vault = try #require(a.defaultVault)
    #expect(b.vaults.map(\.id) == [vault.id])
    #expect(b.items.map(\.id) == [login.id])
    DNSServiceRefDeallocate(registration)
    b.stopLANServer()
    try await waitFor { a.recognizedPeers(browser.discoveredPeers).isEmpty }
    // An unrelated device can publish a copied service name. Even a third device
    // paired with A for this same vault must not be accepted in place of B.
    let c = VaultController(keychain: InMemoryKeychainStore(),
                            storage: try EncryptedVaultStorage(rootDirectory: root.appendingPathComponent("other")))
    defer { c.stopLANServer() }
    let (portC, offerC, _) = try await c.startReceivingPairing(advertiseBonjour: false)
    _ = try await a.completeXWingPairingAsSender(offer: offerC, code: try #require(c.pairingCode),
                                                host: "127.0.0.1", port: portC)
    try #require(await c.unlockSelectedIdentity(masterPassword: pw))
    let wrong = try publish(tag, portC)
    try await waitFor { a.recognizedPeers(browser.discoveredPeers).count == 1 }
    let stale = try #require(a.recognizedPeers(browser.discoveredPeers).first?.endpoint)
    let rejected = try? await a.syncWithLANPeer(endpoint: stale)
    #expect(rejected == nil)
    #expect(c.items.isEmpty)
    DNSServiceRefDeallocate(wrong)
    try await waitFor { a.recognizedPeers(browser.discoveredPeers).isEmpty }
    let next = try await b.startLANServer(advertiseBonjour: false)
    try #require(next != port)
    try publish(tag, next)
    try await waitFor { a.recognizedPeers(browser.discoveredPeers).count == 1 }
    let second = try #require(a.recognizedPeers(browser.discoveredPeers).first?.endpoint)
    _ = try a.saveLoginItem(title: "Two", domain: "two.test", username: "user", password: "fixture")
    let final = try await a.syncWithLANPeer(endpoint: second)
    #expect(final.checkpointVerified && final.uploadedCount == 1)
    #expect(b.items.count == 2)

    // Run the app's unlock path without a sync view. Advertise only in the local test namespace.
    a.stopLANServer()
    _ = try await a.startLANServer(advertiseBonjour: false)
    _ = try b.saveLoginItem(title: "Offline", domain: "offline.test", username: "user", password: "fixture")
    await a.prepareForLANSync()
    try await waitFor { a.items.count == 3 && !a.isSyncing }
    _ = try a.saveLoginItem(title: "Online", domain: "online.test", username: "user", password: "fixture")
    try await waitFor { b.items.count == 4 && !a.isSyncing }
    a.lockCurrentSession()
    #expect(a.lanBrowser.discoveredPeers.isEmpty && !a.lanBrowser.isBrowsing)
    #expect(c.items.isEmpty)
}
#endif
