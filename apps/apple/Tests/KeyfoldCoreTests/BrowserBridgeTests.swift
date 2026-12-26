#if os(macOS)
import CryptoKit
import Foundation
import Testing
@testable import KeyfoldCore

private final class TestGrants: BrowserGrantStore {
    var entries: [String: SymmetricKey] = [:]
    func read(_ client: String) -> SymmetricKey? { entries[client] }
    func add(_ key: SymmetricKey, for client: String) { entries[client] = key }
    func forget() { entries.removeAll() }
}

@MainActor
@Test func macBrowserRestrictsFillAndPreservesFields() async throws {
    let base = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: base) }
    let vault = VaultController(keychain: InMemoryKeychainStore(),
                                storage: try EncryptedVaultStorage(rootDirectory: base))
    let profile = try await vault.createIdentity(displayName: "Fixture", glyph: .user,
        masterPassword: "temporary-browser-test", requireBiometry: false).profile
    let otp = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    let item = try vault.saveLoginItem(title: "Test", domain: "example.test", username: "alice",
        password: "old", notes: "private", sections: [FieldSection(fields: [ExtraField(type: .otp, label: "OTP", value: otp)])])
    let id = item.id.uuidString
    var get: BrowserJSON = ["op": "get_credentials", "expectedDomain": "example.test",
                            "itemId": id, "fields": ["username"]]
    let fields = try vault.browserRequest(get)
    #expect(fields as? [String: String] == ["username": "alice"])
    get["fields"] = ["totpCode"]
    let code = try vault.browserRequest(get)
    #expect(code.count == 1 && code.string("totpCode").count == 6)
    get["expectedDomain"] = "other.test"
    #expect(throws: BrowserError.domain_mismatch_blocked) { try vault.browserRequest(get) }
    var update: BrowserJSON = ["op": "save_item", "itemKind": "login", "domain": "example.test",
        "username": "alice", "password": "changed", "title": "Test", "existingId": id, "capture": true]
    _ = try vault.browserRequest(update)
    let saved = try #require(vault.items.first)
    #expect(saved.password == "changed" && saved.notes == "private" && saved.primaryOTPField?.value == otp)
    update["existingId"] = nil
    update["migrationTarget"] = UUID().uuidString
    #expect(throws: BrowserError.identity_changed) { try vault.browserRequest(update) }
    update["migrationTarget"] = profile.id.uuidString
    #expect(throws: BrowserError.duplicate) { try vault.browserRequest(update) }
    // Multi-vault support over BrowserBridge
    let status = try vault.browserRequest(["op": "status"])
    #expect(status["supportsEndpointAddressEdit"] as? Bool == true)
    let initialVaults = try #require(status["vaults"] as? [BrowserJSON])
    #expect(initialVaults.count == 1)
    let createdResp = try vault.browserRequest(["op": "create_vault", "name": "Work", "icon": "work", "color": "emerald"])
    let workVaultObj = try #require(createdResp["vault"] as? BrowserJSON)
    let workVaultID = workVaultObj.string("id")
    #expect(!workVaultID.isEmpty)
    _ = try vault.browserRequest([
        "op": "save_item", "itemKind": "login", "vaultId": workVaultID,
        "title": "Work GitLab", "domain": "gitlab.work.test",
        "username": "dev", "password": "work-password"
    ])
    let workItemsResp = try vault.browserRequest(["op": "list_items", "vaultId": workVaultID])
    let workItems = try #require(workItemsResp["items"] as? [BrowserJSON])
    #expect(workItems.count == 1 && workItems[0].string("domain") == "gitlab.work.test" && workItems[0].string("vaultName") == "Work")

    // Browser detail exposes `hasProtectedPrimaryUsername` (`F1143`), and Secure Note
    // edits omitting `password` preserve existing primary password (`F1142`).
    let protectedFieldID = RustMigrationCore.primaryProtectedUsernameFieldID
    let hiddenLogin = try vault.saveLoginItem(
        title: "Hidden Portal",
        domain: "hidden.test",
        username: "",
        password: "hidden-login-pw",
        notes: "",
        sections: [FieldSection(fields: [
            ExtraField(id: protectedFieldID, type: .password, label: "Username (Protected)", value: "secret-alice")
        ])]
    )
    let hiddenDetail = try vault.browserRequest([
        "op": "get_credentials", "itemId": hiddenLogin.id.uuidString, "purpose": "detail"
    ])
    #expect(hiddenDetail.string("username").isEmpty)
    #expect(hiddenDetail["hasProtectedPrimaryUsername"] as? Bool == true)
    let normalDetail = try vault.browserRequest([
        "op": "get_credentials", "itemId": id, "purpose": "detail"
    ])
    #expect(normalDetail["hasProtectedPrimaryUsername"] as? Bool == false)

    let pwNote = try vault.saveLoginItem(
        itemKind: .secureNote,
        title: "Vault Key",
        domain: "",
        username: "",
        password: "note-secret-pw",
        notes: "Vault Key"
    )
    let noteDetail = try vault.browserRequest([
        "op": "get_credentials", "itemId": pwNote.id.uuidString, "purpose": "detail"
    ])
    #expect(noteDetail.string("password") == "note-secret-pw")
    _ = try vault.browserRequest([
        "op": "save_item",
        "existingId": pwNote.id.uuidString,
        "itemKind": "secureNote",
        "title": "Renamed Vault Key",
        "notes": "Renamed Vault Key"
    ])
    let updatedNote = try #require(vault.items.first { $0.id == pwNote.id })
    #expect(updatedNote.title == "Renamed Vault Key" && updatedNote.password == "note-secret-pw")

    // Core-resolved endpoint is forwarded on Server/Database detail responses without mutating display host (`F1262`).
    let inlineDb = try vault.saveLoginItem(
        itemKind: .database,
        title: "Inline Port DB",
        domain: "",
        username: "dba",
        password: "secret",
        notes: "",
        devMeta: DevCredentialMeta(host: "db.example:6432", port: "", dbEngine: "PostgreSQL", databaseName: "orders")
    )
    let dbDetail = try vault.browserRequest([
        "op": "get_credentials", "itemId": inlineDb.id.uuidString, "purpose": "detail"
    ])
    #expect(BrowserError.responseCode(for: VaultActionError.invalidDatabaseAddress) == "editor.invalidDatabaseAddress")
    #expect(BrowserError.responseCode(for: VaultActionError.invalidServerAddress) == "editor.invalidServerAddress")
    _ = try vault.browserRequest([
        "op": "save_item", "itemKind": "server", "title": "Server address",
        "devMeta": ["port": "2222", "serverEditorAddress": "ssh://ops@app.example"]
    ])
    let server = try #require(vault.items.first { $0.title == "Server address" })
    #expect(server.username == "ops" && server.devMeta.host == "app.example" && server.devMeta.port == "2222")
    let dbMeta = dbDetail["devMeta"] as? BrowserJSON
    let dbEp = dbDetail["resolvedEndpoint"] as? BrowserJSON
    #expect(dbMeta?.string("host") == "db.example:6432")
    #expect(dbEp?.string("host") == "db.example")
    #expect(dbEp?.string("uriHost") == "db.example")
    #expect(dbEp?.string("port") == "6432")

    for bad in ["data:abc@db.example", "alice:pw@//db.example/Orders"] {
        #expect(throws: VaultActionError.invalidDatabaseAddress) {
            try vault.browserRequest([
                "op": "save_item", "itemKind": "database", "title": "Invalid address",
                "devMeta": ["dbEditorAddress": bad]
            ])
        }
    }
    _ = try vault.browserRequest([
        "op": "save_item", "itemKind": "database", "title": "Address with account",
        "devMeta": ["dbEditorAddress": "postgresql://admin:P%40ss@db.example:5432/Orders?sslmode=require"]
    ])
    let importedDb = try #require(vault.items.first { $0.title == "Address with account" })
    #expect(importedDb.username == "admin" && importedDb.password == "P@ss")
    #expect(importedDb.devMeta.host == "db.example" && importedDb.devMeta.sslMode == "require")

    _ = try vault.browserRequest([
        "op": "save_item", "existingId": inlineDb.id.uuidString,
        "itemKind": "database", "title": "Edited DB", "username": "dba", "password": "secret",
        "devMeta": ["host": "cluster.example", "dbEngine": "MongoDB", "databaseName": "Orders",
                    "dbEditorAddress": "mongodb+srv://other:pw@cluster.example/Orders"]
    ])
    let edited = try #require(vault.items.first { $0.id == inlineDb.id })
    #expect(edited.devMeta.port.isEmpty)
    #expect(edited.quickCopySnippet == nil)

    #expect(throws: BrowserError.unknown_op) { try vault.browserRequest(["op": "unlock"]) }
    vault.lockCurrentSession()
    #expect(throws: BrowserError.vault_locked) { try vault.browserRequest(get) }
}

// Optional cross-process test. Only run with the unsigned test build and an
// isolated HOME. The production keychain and browser profiles are never used.
@MainActor
@Test(.enabled(if: ProcessInfo.processInfo.environment["KEYFOLD_TEST_MAC_APP"] != nil))
func macBrowserChromiumRoundTrip() async throws {
    let home = URL(fileURLWithPath: "/tmp/kfb-" + UUID().uuidString.prefix(8))
    try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: home) }
    let vault = VaultController(keychain: InMemoryKeychainStore(), storage:
        try EncryptedVaultStorage(rootDirectory: home.appendingPathComponent("vault")))
    _ = try await vault.createIdentity(displayName: "Test", glyph: .user,
        masterPassword: "temporary-browser-test", requireBiometry: false)
    _ = try vault.saveLoginItem(title: "Mac fixture", domain: "127.0.0.1", username: "alice@keyfold.test",
        password: "local-test-only")
    let grants = TestGrants()
    let bridge = MacBrowserBridge(grants: grants)
    try bridge.start(vault, at: home.appendingPathComponent("Library/Caches/\(KeyfoldBuild.socketPrefix)-browser.sock").path)
    let test = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .appendingPathComponent("../../../browser/chrome/tests/e2e_macos_test.mjs").standardizedFileURL
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    process.arguments = ["node", test.path, home.path]
    try process.run()
    defer { if process.isRunning { process.terminate() } }
    let deadline = ContinuousClock.now.advanced(by: .seconds(45))
    let discoveryConfig = home.appendingPathComponent("discover")
    let approval = home.appendingPathComponent("approval")
    var discovery: BrowserDiscovery?
    defer { discovery?.stop() }
    var lastPrompt: UUID?
    var revoked = false
    while process.isRunning && ContinuousClock.now < deadline {
        if discovery == nil, let config = try? String(contentsOf: discoveryConfig, encoding: .utf8) {
            let lines = config.components(separatedBy: "\n")
            let port = try #require(UInt16(lines[0]))
            discovery = try BrowserDiscovery(bridge: bridge, origins: [lines[1]], port: port)
        }
        if let prompt = bridge.pending, prompt.id != lastPrompt {
            try #require(prompt.enterInBrowser && prompt.code.count == 6 && grants.entries.isEmpty)
            lastPrompt = prompt.id
            try prompt.code.write(to: approval, atomically: true, encoding: .utf8)
        }
        if !revoked && FileManager.default.fileExists(atPath: home.appendingPathComponent("forget").path) {
            try bridge.forget()
            revoked = true
        }
        try await Task.sleep(for: .milliseconds(50))
    }
    try #require(!process.isRunning)
    #expect(process.terminationStatus == 0)
    #expect(bridge.autoConnectAvailable)
    #expect(revoked && grants.entries.isEmpty)
    #expect(vault.items.contains { $0.username == "migrated" && $0.primaryOTPField != nil })
}
#endif
