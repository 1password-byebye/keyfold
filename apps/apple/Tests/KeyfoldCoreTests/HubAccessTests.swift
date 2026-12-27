import Foundation
import Testing
@testable import KeyfoldCore

/// Answers `https://hub-access.test` in place of the network.
private final class FakeHub: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var requests: [URLRequest] = []
    nonisolated(unsafe) static var reply: (status: Int, body: String) = (500, "")

    override class func canInit(with request: URLRequest) -> Bool { request.url?.host == "hub-access.test" }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}
    override func startLoading() {
        Self.requests.append(request)
        let response = HTTPURLResponse(url: request.url!, statusCode: Self.reply.status, httpVersion: nil, headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(Self.reply.body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
}

@MainActor
@Test func hubAccessRequestWaitsUntilAnAdministratorAnswers() async throws {
    URLProtocol.registerClass(FakeHub.self)
    defer { URLProtocol.unregisterClass(FakeHub.self) }
    let root = FileManager.default.temporaryDirectory.appendingPathComponent("hub-access-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: root) }
    let keychain = InMemoryKeychainStore()
    let vault = VaultController(keychain: keychain, storage: try EncryptedVaultStorage(rootDirectory: root))
    _ = try await vault.createIdentity(displayName: "Hub", glyph: .shield, masterPassword: "correct-Vessel-orbit-9184", requireBiometry: false)
    let address = "https://hub-access.test:8444"
    let token = "kfd_" + String(repeating: "0a", count: 32)
    let accepted = #"{"status":"pending_approval","device_id":"dev_1","code":"0A1B2C","token":"\#(token)"}"#

    // Nothing leaves the device for an unencrypted address.
    #expect(await vault.requestHubAccess(endpointURL: "http://192.168.1.10:8443") != nil)
    #expect(FakeHub.requests.isEmpty)

    for (status, body) in [(429, "{}"), (404, "<html>"), (202, #"{"token":"x","code":"0A1B2C"}"#)] {
        FakeHub.reply = (status, body)
        #expect(await vault.requestHubAccess(endpointURL: address) != nil)
        #expect(vault.activeProfile?.synologyHub == nil)
    }

    FakeHub.reply = (202, accepted)
    #expect(await vault.requestHubAccess(endpointURL: " \(address) ") == nil)
    let hub = try #require(vault.activeProfile?.synologyHub)
    #expect(hub.isWaitingForApproval && !hub.isApprovedByDSM)
    #expect(hub.requestCode == "0A1B2C" && hub.authToken == token && hub.endpointURL == address)
    // The token must not reach the plain profile list, and the request survives a restart.
    let catalog = try String(contentsOf: root.appendingPathComponent("profiles.json"), encoding: .utf8)
    #expect(!catalog.contains(token))
    let reloaded = VaultController(keychain: keychain, storage: try EncryptedVaultStorage(rootDirectory: root))
    #expect(reloaded.activeProfile?.synologyHub?.requestCode == "0A1B2C")

    // A proxy error is not an answer.
    for (status, body) in [(502, "<html>"), (404, "<html>"), (200, #"{"status":"pending_approval"}"#)] {
        FakeHub.reply = (status, body)
        await vault.checkHubAccess()
        #expect(vault.activeProfile?.synologyHub?.isWaitingForApproval == true)
    }
    #expect(FakeHub.requests.last?.value(forHTTPHeaderField: "Authorization") == "Bearer \(token)")
    #expect(FakeHub.requests.last?.url?.absoluteString == "\(address)/v0/enroll")

    FakeHub.reply = (404, #"{"error":"enroll_not_found"}"#)
    #expect(await vault.checkHubAccess() == .rejected)
    #expect(vault.activeProfile?.synologyHub == nil)

    FakeHub.reply = (202, accepted)
    #expect(await vault.requestHubAccess(endpointURL: address) == nil)
    FakeHub.reply = (200, #"{"status":"approved"}"#)
    #expect(await vault.checkHubAccess() == .approved)
    let connected = try #require(vault.activeProfile?.synologyHub)
    #expect(connected.isApprovedByDSM && connected.requestCode == nil && connected.authToken == token)
    // Cancelling a request must never disconnect an approved center.
    vault.cancelHubRequest()
    #expect(vault.activeProfile?.synologyHub != nil)
}
