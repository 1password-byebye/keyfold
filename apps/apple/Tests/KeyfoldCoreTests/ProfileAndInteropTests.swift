import CryptoKit
import Foundation
@testable import KeyfoldCore
import Testing

@Test func androidItemPreservesDatesAndCustomFields() throws {
    let vaultID = UUID(uuidString: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")!
    let data = Data("""
        {"recordType":"item","id":"cbecedfa-9292-4155-8233-43fd41f3de44",
         "vaultId":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","isDeleted":false,
         "itemKind":"login","title":"Interop","domains":["interop.test","alt.interop.test"],
         "username":"alice","password":"pw","notes":"",
         "updatedAtMs":1700000000123,"lastUsedAtMs":1700000000456,
         "revisionIDBase64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
         "sections":[{"id":"914f1b02-ed0f-4c3d-a8ba-44f2536c3c5e","name":"Test",
         "fields":[{"id":"ca8df560-5e3a-45c7-aa18-c185ac81fe16","type":"PASSWORD",
         "label":"PIN","value":"example","region":"","postal":""}]}]}
        """.utf8)
    let item = try JSONDecoder().decode(LoginItem.self, from: data)
    #expect(item.vaultID == vaultID)
    #expect(item.domains == ["interop.test", "alt.interop.test"])
    #expect(item.revisionID == Data(count: 32))
    #expect(item.updatedAt == Date(timeIntervalSince1970: 1700000000.123))
    #expect(item.lastUsedAt == Date(timeIntervalSince1970: 1700000000.456))
    #expect(item.sections.first?.fields.first?.type == .password)
    #expect(item.sections.first?.fields.first?.value == "example")
    #expect(!item.isArchived)
    #expect(item.archivedAt == nil)
    #expect(item.deletedAt == nil)
    #expect(!item.isPermanentlyDeleted)

    let archivedData = Data("""
        {"recordType":"item","id":"cbecedfa-9292-4155-8233-43fd41f3de44",
         "vaultId":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","isDeleted":true,
         "deletedAtMs":1700000005000,"isPermanentlyDeleted":false,"isArchived":true,
         "archivedAtMs":1700000004000,"itemKind":"login","title":"Interop",
         "domains":["interop.test"],"username":"alice","password":"pw","notes":"",
         "updatedAtMs":1700000005000,"lastUsedAtMs":1700000000456,
         "revisionIDBase64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
        """.utf8)
    let lifecycleItem = try JSONDecoder().decode(LoginItem.self, from: archivedData)
    #expect(lifecycleItem.isDeleted)
    #expect(lifecycleItem.deletedAt == Date(timeIntervalSince1970: 1700000005.0))
    #expect(!lifecycleItem.isPermanentlyDeleted)
    #expect(lifecycleItem.isArchived)
    #expect(lifecycleItem.archivedAt == Date(timeIntervalSince1970: 1700000004.0))
}

@Test func legacyCatalogProtectsSettingsAndRetainsDefaults() throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: dir) }
    let storage = try EncryptedVaultStorage(rootDirectory: dir)
    let keys = InMemoryKeychainStore()
    let hub = SynologyHubConfig(
        endpointURL: "https://private-hub.test", tlsFingerprint: "test",
        deviceAuthPublicKeyFingerprint: "test", authToken: "token-marker-8123"
    )
    let profile = IdentityProfile(
        vaultID: try RustCryptoCore.generateVaultID(), displayName: "test",
        localDeviceID: try RustCryptoCore.generateVaultID(), synologyHub: hub,
        conflictItemTitle: "conflict-marker-8123", defaultAccountIDs: ["default-site.test": UUID()]
    )
    let file = dir.appendingPathComponent("profiles.json")
    try JSONEncoder().encode([profile]).write(to: file)
    _ = try storage.loadProfiles(using: keys)
    let data = try Data(contentsOf: file)
    for text in [hub.authToken, "private-hub.test", "default-site.test", "conflict-marker-8123"] {
        #expect(data.range(of: Data(text.utf8)) == nil)
    }
    #expect(throws: KeychainError.itemNotFound) {
        try storage.loadProfiles(using: InMemoryKeychainStore())
    }
    #expect(try Data(contentsOf: file) == data)
    let loaded = try storage.loadProfiles(using: keys)
    #expect(loaded.first?.synologyHub == hub)
    #expect(loaded.first?.defaultAccountIDs == profile.defaultAccountIDs)
    #expect(try storage.listSealedObjectIDs(spaceID: profile.spaceIDString).isEmpty)
}

@Test func authenticatedHistoryAndUpgradeGuardsUseRust() throws {
    let a = Data(repeating: 5, count: 32)
    let b = Data(repeating: 225, count: 32)
    let date = Date(timeIntervalSince1970: 1_700_000_000.123)
    #expect(RustCryptoCore.headFirst(date, a, date, b))
    #expect(!RustCryptoCore.headFirst(date, b, date, a))
    let scope = Data(count: 32)
    let child = b + Data([1]) + a
    let root = a + Data([0])
    #expect(try RustCryptoCore.graphHeads(scope + child) == Data([1]) + a)
    #expect(try RustCryptoCore.graphHeads(scope + child + root) == Data([0]) + b)
    #expect(throws: (any Error).self) { try RustCryptoCore.graphHeads(scope + root + root) }
    #expect(try RustCryptoCore.conflictChoices(Data([0, 2, 1])) == Data([1, 0, 1]))
    #expect(try RustCryptoCore.conflictChoices(Data([0, 2])) == Data([0, 0]))
    #expect(try RustCryptoCore.conflictChoices(Data()).isEmpty)
    #expect(throws: (any Error).self) { try RustCryptoCore.conflictChoices(Data([0, 3])) }
    let history = try RustCryptoCore.wrapHistory(Data(), current: a, next: b)
    #expect(try RustCryptoCore.wrapHistory(history, current: b).count == 66)
    #expect(try RustCryptoCore.wrapHistory(history, current: a).isEmpty)
    #expect(RustCryptoCore.supportsRecord(Data(#"{"recordType":"item"}"#.utf8)))
    #expect(!RustCryptoCore.supportsRecord(Data(#"{"recordType":"item","futureLabel":"v2"}"#.utf8)))
    #expect(!RustCryptoCore.supportsRecord(Data(#"{"recordType":"vault","schemaVersion":1,"minWriterVersion":2}"#.utf8)))
}

@Test func restartFinishesPartialObjectBatch() throws {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: root) }
    let store = try EncryptedVaultStorage(rootDirectory: root)
    var batch = try store.beginBatch(spaceID: "fixture")
    for text in ["first", "second"] {
        let data = Data(text.utf8)
        try store.stage(data, id: Data(SHA256.hash(data: data)).hexLowercased, in: &batch)
    }
    #expect(try store.listSealedObjectIDs(spaceID: "fixture").isEmpty)
    let marker = try RustCryptoCore.batchManifest(Data(batch.ids.joined(separator: "\n").utf8), reading: false)
    try marker.write(to: batch.directory.appendingPathComponent("commit"), options: .atomic)
    let name = try #require(batch.ids.first) + ".kfobj"
    try FileManager.default.moveItem(at: batch.directory.appendingPathComponent(name),
        to: batch.directory.deletingLastPathComponent().appendingPathComponent(name))
    let reopened = try EncryptedVaultStorage(rootDirectory: root)
    #expect(try reopened.listSealedObjectIDs(spaceID: "fixture") == batch.ids.sorted())
    #expect(try reopened.loadAllSealedObjects(spaceID: "fixture").count == 2)
    #expect(!FileManager.default.fileExists(atPath: batch.directory.path))
}
