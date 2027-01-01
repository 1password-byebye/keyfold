import Foundation
@testable import KeyfoldCore
import Testing

/// Three devices change the same items before they sync. A version that was deleted for good holds
/// nothing: it is never offered, and the only version left with content stays without a question.
@MainActor
@Test func aVersionDeletedForGoodIsNoChoiceInAConflict() async throws {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent("KeyfoldPurged-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: root) }
    let keychain = InMemoryKeychainStore()
    let password = "synthetic-conflict-phrase-2026!"
    func folder(_ name: String) -> URL { root.appendingPathComponent(name, isDirectory: true) }
    func open(_ name: String) throws -> VaultController {
        VaultController(keychain: keychain, storage: try EncryptedVaultStorage(rootDirectory: folder(name)))
    }
    @discardableResult
    func save(_ device: VaultController, _ title: String, _ password: String, over id: UUID? = nil) throws -> UUID {
        try device.saveLoginItem(
            existingID: id, title: title, domains: ["\(title.lowercased()).example"], username: "\(title)-user", password: password
        ).id
    }

    let a = try open("a")
    _ = try await a.createIdentity(displayName: "Conflict", glyph: .user, masterPassword: password)
    let space = try #require(a.activeProfile?.spaceIDString)
    let ids = try ["Kept", "Both", "Archived", "Trashed", "Shelved"].map { try save(a, $0, "old") }
    let (kept, both, archived, trashed, shelved) = (ids[0], ids[1], ids[2], ids[3], ids[4])
    let merged = try (0..<9).map { try save(a, "Merged\($0)", "old") }
    for name in ["b", "c"] { try FileManager.default.copyItem(at: folder("a"), to: folder(name)) }
    let (b, c) = (try open("b"), try open("c"))
    for device in [b, c] { #expect(await device.unlockSelectedIdentity(masterPassword: password)) }
    func sync() throws {
        for (from, to) in [("b", "a"), ("c", "a"), ("a", "b"), ("a", "c")] {
            let target = try EncryptedVaultStorage(rootDirectory: folder(to))
            for object in try EncryptedVaultStorage(rootDirectory: folder(from)).loadAllSealedObjects(spaceID: space) {
                try target.saveSealedObject(object.bytes, objectIDHex: object.objectIDHex, spaceID: space)
            }
        }
        for device in [a, b, c] { try device.syncFromSharedStorageIfChangedStrict() }
    }

    for id in [kept, both, archived] {
        try c.deleteItem(id)
        try c.permanentlyDeleteItem(id)
    }
    for id in [trashed, shelved] { try c.deleteItem(id) }
    try save(a, "Both", "from a", over: both)
    try save(b, "Both", "from b", over: both)
    try save(b, "Kept", "Kept-pw", over: kept)
    try save(b, "Trashed", "from b", over: trashed)
    for id in [archived, shelved] { try b.archiveItem(id) }
    try sync()

    func choices(_ device: VaultController) -> [String: [String]] {
        Dictionary(uniqueKeysWithValues: device.conflicts.map { ($0.itemTitle, $0.branches.map(\.password).sorted()) })
    }
    for device in [a, b, c] {
        #expect(choices(device) == [
            "Both": ["from a", "from b"], "Trashed": ["from b", "old"], "Shelved": ["old", "old"]
        ])
        #expect(device.items.first { $0.id == kept }?.password == "Kept-pw")
        #expect(device.archivedItems.map(\.password) == ["old", "old"])
    }

    // Not even by its ID can the empty version be saved over the item.
    for id in [kept, both] {
        let item = try #require(a.items.first(where: { $0.id == id }))
        let offered = [item.revisionID] + a.conflicts.flatMap(\.branches).map(\.revisionID)
        let empty = try #require(item.headRevisionIDs.first(where: { !offered.contains($0) }))
        #expect(throws: VaultActionError.emptyRequiredFields) {
            try a.resolveConflict(
                itemID: id, title: "", username: "", password: "", notes: "", sections: [], selectedRevisionID: empty
            )
        }
        #expect(a.items.first { $0.id == id }?.password == item.password)
    }

    // Choosing one of the others settles it everywhere.
    let versions = try #require(a.conflicts.first(where: { $0.id == both })).branches
    let chosen = try #require(versions.first(where: { $0.password == "from b" }))
    try a.resolveConflict(
        itemID: both, title: chosen.title, domains: chosen.domains, username: chosen.username, password: chosen.password,
        notes: chosen.notes, sections: chosen.sections, selectedRevisionID: chosen.revisionID
    )
    try sync()
    for device in [a, b, c] {
        #expect(choices(device).keys.sorted() == ["Shelved", "Trashed"])
        #expect(device.items.first { $0.id == both }?.password == "from b")
    }

    // An import knows the item that is left, too.
    let preview = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0, databaseCount: 0, secureNoteCount: 0,
            totpCount: 0, passkeyCount: 0, skippedCount: 0, vaultNames: [], warnings: [], sourceStrictlyRecognized: true
        ),
        items: [MigratedVaultItemDTO(
            sourceId: "again", sourceVault: "", sourceCategory: "Login", itemKind: "login", title: "Kept",
            domains: ["kept.example"], username: "Kept-user", password: "Kept-pw", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
        )]
    )
    let report = a.commitMigration(preview: preview, dedupPolicy: .skip)
    #expect(report.importedCount == 0 && report.skippedCount == 1, "\(report.errors)")

    for device in [a, b] {
        for (n, id) in merged.enumerated() {
            if n < 6 { try save(device, "Merged\(n)", "new", over: id) } else { try device.deleteItem(id) }
        }
    }
    // Whoever still wants it gone deletes it once more. Now no other version is left.
    // Of the rest, the version deleted for good is the latest.
    for id in merged + [kept] {
        try c.deleteItem(id)
        try c.permanentlyDeleteItem(id)
    }
    try sync()
    for device in [a, b, c] {
        let shown = device.items + device.archivedItems + device.deletedItems + device.conflicts.flatMap(\.branches)
        #expect(!shown.contains { $0.id == kept })
    }

    // Both other devices still have a version of the rest. The empty one does not take its place in a merge:
    // one step puts the item away, or brings it back.
    for id in merged[..<3] { try a.archiveItem(id) }
    for id in merged[3..<6] { try a.deleteItem(id) }
    for id in merged[6...] { try a.restoreDeletedItem(id) }
    #expect(choices(a).keys.sorted() == ["Shelved", "Trashed"])
}
