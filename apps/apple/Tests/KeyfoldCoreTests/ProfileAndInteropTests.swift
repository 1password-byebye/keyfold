import Foundation
import KeyfoldCore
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
