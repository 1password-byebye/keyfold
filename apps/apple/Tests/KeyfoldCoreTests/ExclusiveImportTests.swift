import Combine
import Foundation
@testable import KeyfoldCore
import KeyfoldTransport
import Testing

// While a migration commit runs, the vault takes writes from that commit only: edits are refused
// with `VaultActionError.importInProgress` and sync is postponed until the commit has ended.

private func importPreview(_ total: Int, prefix: String) -> MigrationPreviewDTO {
    MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: total, loginCount: total, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 0,
            skippedCount: 0, vaultNames: [], warnings: [], sourceStrictlyRecognized: true
        ),
        items: (0..<total).map { idx in
            MigratedVaultItemDTO(
                sourceId: "\(prefix)-\(idx)", sourceVault: "", sourceCategory: "Login",
                itemKind: "login", title: "\(prefix) \(idx)", domains: ["\(prefix)-\(idx).example"],
                username: "user\(idx)", password: "pw-\(idx)", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
            )
        }
    )
}

/// Gives the other tasks of the main actor their turn until `condition` holds.
@MainActor
private func spin(until condition: () -> Bool) async {
    var spins = 0
    while !condition(), spins < 100_000 {
        spins += 1
        await Task.yield()
    }
}

/// Waits for something that arrives over the loopback network.
@MainActor
private func eventually(within seconds: Double = 20, _ condition: () -> Bool) async -> Bool {
    let deadline = Date().addingTimeInterval(seconds)
    while !condition() {
        if Date() > deadline { return false }
        try? await Task.sleep(for: .milliseconds(25))
    }
    return true
}

/// An empty hub whose first answer waits until `open()`: the sync talking to it stays in flight.
private actor HeldHub: CiphertextTransport {
    private var isOpen = false
    private var waiting: [CheckedContinuation<Void, Never>] = []
    private(set) var isHolding = false

    func list(after cursor: Data?) async throws -> ObjectPage {
        if !isOpen {
            isHolding = true
            await withCheckedContinuation { waiting.append($0) }
        }
        return ObjectPage(ids: [], next: nil)
    }

    func put(_ object: SealedObject) async throws {}

    func fetch(_ id: ObjectID, limit: Int) async throws -> Data {
        throw TransportError.missingObject
    }

    func open() {
        isOpen = true
        waiting.forEach { $0.resume() }
        waiting.removeAll()
    }
}

/// Starts a sync on `device` that stays in flight until the returned hub is opened.
@MainActor
private func startHeldSync(on device: VaultController) async -> (hub: HeldHub, sync: Task<SyncRunSummary, Error>) {
    let hub = HeldHub()
    let sync = Task { @MainActor in try await device.syncWithTransport(hub, channel: .synologyHub) }
    while !(await hub.isHolding) { await Task.yield() }
    return (hub, sync)
}

@MainActor
@Test func newVaultKeepsItsPendingVersionWhenReconstructionFails() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("kf-vault-read-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: dir) }
    let storage = try EncryptedVaultStorage(rootDirectory: dir)
    let vault = VaultController(keychain: InMemoryKeychainStore(), storage: storage)
    let pw = "new-vault-fixture-2026!"
    _ = try await vault.createIdentity(displayName: "Fixture", glyph: .shield, masterPassword: pw)
    vault.initiateSynologyBinding(endpointURL: "https://nas.home.arpa:8443")
    vault.approveSynologyBinding()
    let profile = try #require(vault.activeProfile)
    let bad = dir.appendingPathComponent("spaces/\(profile.spaceIDString)/objects/unreadable.kfobj")
    try FileManager.default.createDirectory(at: bad, withIntermediateDirectories: true)
    // Creation can write a new file while another object cannot be read.
    #expect(throws: (any Error).self) { try vault.createVault(name: "Written") }
    try FileManager.default.removeItem(at: bad)
    vault.lockCurrentSession()
    let unlocked = await vault.unlockSelectedIdentity(masterPassword: pw)
    #expect(unlocked && vault.vaults.contains { $0.name == "Written" })
    #expect(vault.activeProfile?.pendingHubCount == profile.pendingHubCount + 1)
    _ = try vault.createVault(name: "Healthy")
    #expect(vault.activeProfile?.pendingHubCount == profile.pendingHubCount + 2)
}

@MainActor
@Test func deferredImportKeepsPendingVersionsWhenFinalReadFails() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("kf-import-read-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: dir) }
    let keychain = InMemoryKeychainStore()
    let storage = try EncryptedVaultStorage(rootDirectory: dir)
    let vault = VaultController(keychain: keychain, storage: storage)
    let pw = "fixture-final-read-2026!"
    _ = try await vault.createIdentity(displayName: "Fixture", glyph: .shield, masterPassword: pw)
    vault.initiateSynologyBinding(endpointURL: "https://nas.home.arpa:8443")
    vault.approveSynologyBinding()
    let profile = try #require(vault.activeProfile)
    let objects = dir.appendingPathComponent("spaces/\(profile.spaceIDString)/objects")
    let held = dir.appendingPathComponent("saved-objects")
    // Publication of the last item follows its sealed write. Make the directory
    // unreadable for the final reconstruction, leaving every ciphertext intact.
    let observer = vault.$items.first { $0.contains { $0.title == "Written 1" } }.sink { _ in
        try? FileManager.default.moveItem(at: objects, to: held)
        _ = FileManager.default.createFile(atPath: objects.path, contents: Data())
    }
    let result = vault.commitMigration(preview: importPreview(2, prefix: "Written"))
    observer.cancel()
    try FileManager.default.removeItem(at: objects)
    try FileManager.default.moveItem(at: held, to: objects)
    #expect(result.importedCount == 2)
    #expect(result.refreshFailed && !result.errors.isEmpty && !result.canShredSourceFile)
    #expect(result.failedCount == 0)
    #expect(!vault.isImportInProgress)
    #expect(vault.activeProfile?.pendingHubCount == profile.pendingHubCount + 2)
    let saved = try storage.loadProfiles(using: keychain).first { $0.id == profile.id }
    #expect(saved?.pendingHubCount == profile.pendingHubCount + 2)
    vault.lockCurrentSession()
    let unlocked = await vault.unlockSelectedIdentity(masterPassword: pw)
    #expect(unlocked && vault.items.filter { $0.title.hasPrefix("Written ") }.count == 2)
    let ok = vault.commitMigration(preview: importPreview(1, prefix: "Healthy"))
    #expect(ok.importedCount == 1 && ok.errors.isEmpty && !ok.refreshFailed)
    #expect(vault.activeProfile?.pendingHubCount == profile.pendingHubCount + 3)
}

@MainActor
@Test func deferredImportReportsRefreshFailureWhenParentObjectMissing() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("kf-import-missing-parent-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let keychain = InMemoryKeychainStore()
    let storage = try EncryptedVaultStorage(rootDirectory: dir.appendingPathComponent("vault"))
    let vault = VaultController(keychain: keychain, storage: storage)
    let pw = "fixture-missing-parent-2026!"
    _ = try await vault.createIdentity(displayName: "Fixture", glyph: .shield, masterPassword: pw)
    vault.initiateSynologyBinding(endpointURL: "https://nas.home.arpa:8443")
    vault.approveSynologyBinding()
    let existing = try vault.saveLoginItem(
        title: "Target", domain: "target.example", username: "alice", password: "old-password"
    )
    _ = try vault.saveLoginItem(
        existingID: existing.id, title: "Target", domain: "target.example", username: "alice", password: "edited-password"
    )
    let profile = try #require(vault.activeProfile)
    let beforeHub = profile.pendingHubCount
    let objectsDir = dir.appendingPathComponent("vault/spaces/\(profile.spaceIDString)/objects")
    let parentObj = objectsDir.appendingPathComponent("\(existing.objectIDHex).kfobj")
    let heldParent = dir.appendingPathComponent("held-parent.kfobj")
    try #require(FileManager.default.fileExists(atPath: parentObj.path))

    let srcURL = dir.appendingPathComponent("update.cxf")
    let cxf = Data(#"{"version":{"major":1,"minor":0},"accounts":[{"id":"a1","items":[{"id":"i1","title":"Target","scope":{"urls":["https://target.example"]},"credentials":[{"type":"basic-auth","username":"alice","password":"new-password"}]}]}]}"#.utf8)
    try cxf.write(to: srcURL)
    let verified = try RustMigrationCore.readVerifiedMigrationFile(from: srcURL)
    let parsed = try RustMigrationCore.parse(providerId: "cxf", filename: "update.cxf", data: verified.data)
    let token = vault.storeMigrationPreview(
        parsed, sourceURL: srcURL, sourceSHA256: verified.sha256, sourceIdentity: verified.identity
    ).token

    // Remove a real parent revision during the insert, before final reconstruction.
    let observer = vault.$items.first { $0.contains { $0.id != existing.id && $0.password == "new-password" } }.sink { _ in
        try? FileManager.default.moveItem(at: parentObj, to: heldParent)
    }
    let result = await vault.commitStoredMigrationAsync(token: token, dedupPolicy: .skip, vaultMode: .singleVault(existing.vaultID))
    observer.cancel()

    #expect(result.importedCount == 1)
    #expect(result.failedCount == 0)
    #expect(result.refreshFailed, "missing parent during final rebuild must report refreshFailed (`F1152`)")
    #expect(!result.errors.isEmpty)
    #expect(!result.canShredSourceFile, "missing parent refresh failure must block shredding (`F1152`)")
    #expect(result.shredToken == nil)
    #expect(vault.activeProfile?.pendingHubCount == beforeHub + 1)
    #expect(vault.activeProfile?.missingParentHex != nil)

    // Restoring the parent object recovers both independent records.
    try FileManager.default.moveItem(at: heldParent, to: parentObj)
    vault.lockCurrentSession()
    let unlocked = await vault.unlockSelectedIdentity(masterPassword: pw)
    #expect(unlocked)
    #expect(vault.activeProfile?.missingParentHex == nil)
    #expect(vault.items.first(where: { $0.id == existing.id })?.password == "edited-password")
    #expect(vault.items.contains { $0.id != existing.id && $0.password == "new-password" })
}

@MainActor
@Test func anEditDuringAnImportIsRefusedAndTheVaultHoldsOnlyTheImport() async throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("keyfold-import-exclusive-test-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let storage = try EncryptedVaultStorage(rootDirectory: tempDir.appendingPathComponent("vault"))
    let vault = VaultController(keychain: InMemoryKeychainStore(), storage: storage)
    _ = try await vault.createIdentity(displayName: "Import Exclusive", glyph: .shield, masterPassword: "import-exclusive-2026!")
    let spaceID = try #require(vault.activeProfile).spaceIDString
    let homeVault = try #require(vault.defaultVault)
    let before = try vault.saveLoginItem(
        title: "Before", domain: "before.example", username: "me", password: "pw-before"
    )
    let objectsBefore = try storage.listSealedObjectIDs(spaceID: spaceID).count

    let total = 40
    let preview = importPreview(total, prefix: "Exclusive")
    let commit = Task { @MainActor in await vault.commitMigrationAsync(preview: preview) }

    let intruder = Task { @MainActor in
        // The batch is under way: its first items are stored, the rest is still to come.
        await spin(until: { vault.items.count > 1 })
        #expect(vault.isImportInProgress)
        #expect(vault.items.count < total + 1)

        #expect(throws: VaultActionError.importInProgress) {
            try vault.saveLoginItem(title: "Intruder", domain: "intruder.example", username: "x", password: "y")
        }
        #expect(throws: VaultActionError.importInProgress) {
            try vault.saveLoginItem(
                existingID: before.id, title: "Before", domain: "before.example",
                username: "me", password: "pw-changed"
            )
        }
        #expect(throws: VaultActionError.importInProgress) { try vault.deleteItem(before.id) }
        #expect(throws: VaultActionError.importInProgress) { try vault.archiveItem(before.id) }
        #expect(throws: VaultActionError.importInProgress) { try vault.permanentlyDeleteItem(before.id) }
        #expect(throws: VaultActionError.importInProgress) {
            try vault.togglePlatformFavorite(domain: before.groupKey)
        }
        #expect(throws: VaultActionError.importInProgress) { try vault.createVault(name: "Intruder Vault") }
        #expect(throws: VaultActionError.importInProgress) {
            try vault.updateVault(
                id: homeVault.id, name: "Renamed", icon: homeVault.icon, color: homeVault.color, notes: ""
            )
        }
        #expect(throws: VaultActionError.importInProgress) {
            try vault.registerPasskey(rpID: "before.example", userName: "me", userHandle: Data("me".utf8))
        }
        #if os(macOS)
        do {
            _ = try vault.browserRequest(["op": "passkey_create", "rpId": "before.example",
                "originHost": "before.example", "userName": "me", "userHandle": "bWU"])
            Issue.record("The browser registered a passkey during import")
        } catch {
            #expect(BrowserError.responseCode(for: error) == "migrate.busy")
        }
        #expect(BrowserError.responseCode(for: BrowserError.vault_locked) == "vault_locked")
        #expect(BrowserError.responseCode(for: VaultActionError.sharedStorageIncomplete) == "save_failed")
        #endif
        #expect(throws: VaultActionError.importInProgress) { try vault.saveEmergencyKitToDefaultVault() }
        #expect(VaultActionError.importInProgress.localizedDescription == kfTr("migrate.busy"))

        // A second import is refused the same way, and the first one keeps the vault.
        let second = importPreview(3, prefix: "Second")
        let refusedSync = vault.commitMigration(preview: second)
        #expect(refusedSync.importedCount == 0)
        #expect(refusedSync.failedCount == 3)
        #expect(refusedSync.errors == [kfTr("migrate.busy")])
        let refusedAsync = await vault.commitMigrationAsync(preview: second)
        #expect(refusedAsync.failedCount == 3)
        #expect(refusedAsync.errors == [kfTr("migrate.busy")])
        var selection = MigrationPreviewSelection()
        let request = selection.begin(providerID: "cxf", in: vault)
        selection.publish(second, for: request, providerID: "cxf", in: vault)
        if let token = selection.token {
            let denied = await vault.commitStoredMigrationAsync(token: token)
            #expect(denied.failedCount == 3)
            #expect(denied.errors == [kfTr("migrate.busy")])
            selection.didCommit(token: token, in: vault)
            #expect(selection.token == token)
            #expect(vault.hasStoredMigrationPreview(token: token))
            selection.release(in: vault)
        } else {
            Issue.record("Missing preview during concurrent import")
        }
        #expect(vault.isImportInProgress)

        // Reading goes on.
        #expect(vault.accounts(forDomain: "before.example").map(\.id) == [before.id])
        #expect(vault.items.first(where: { $0.id == before.id })?.password == "pw-before")
    }

    let report = await commit.value
    await intruder.value
    #expect(report.importedCount == total)
    #expect(report.failedCount == 0)
    #expect(report.errors.isEmpty)
    #expect(!vault.isImportInProgress)

    let expired = await vault.commitStoredMigrationAsync(token: UUID())
    #expect(expired.failedCount == 1)
    #expect(expired.errors == [kfTr("migrate.errSessionClosed")])
    let consumed = vault.storeMigrationPreview(importPreview(3, prefix: "Consumed"))
    _ = vault.takeStoredMigrationPreview(token: consumed.token)
    let stale = await vault.commitStoredMigrationAsync(token: consumed.token, expectedItemCount: consumed.redactedPreview.items.count)
    #expect(stale.failedCount == 3)
    #expect(stale.importedCount == 0 && !stale.canShredSourceFile)
    // The vault holds what it held before and what the import wrote, nothing else.
    #expect(Set(vault.items.map(\.title)) == Set(["Before"] + (0..<total).map { "Exclusive \($0)" }))
    #expect(vault.items.count == total + 1)
    #expect(vault.archivedItems.isEmpty)
    #expect(vault.deletedItems.isEmpty)
    #expect(vault.vaults.map(\.name) == [homeVault.name])
    let untouched = try #require(vault.items.first(where: { $0.id == before.id }))
    #expect(untouched.revisionID == before.revisionID)
    #expect(untouched.passkeys.isEmpty)
    #expect(try storage.listSealedObjectIDs(spaceID: spaceID).count == objectsBefore + total)

    // Afterwards the same edit goes through.
    let edited = try vault.saveLoginItem(
        existingID: before.id, title: "Before", domain: "before.example",
        username: "me", password: "pw-changed"
    )
    #expect(edited.password == "pw-changed")
}

@MainActor
@Test func syncIsPostponedDuringAnImportAndCatchesUpAfterwards() async throws {
    let dirA = FileManager.default.temporaryDirectory.appendingPathComponent("KeyfoldImportSyncA-\(UUID().uuidString)", isDirectory: true)
    let dirB = FileManager.default.temporaryDirectory.appendingPathComponent("KeyfoldImportSyncB-\(UUID().uuidString)", isDirectory: true)
    defer {
        try? FileManager.default.removeItem(at: dirA)
        try? FileManager.default.removeItem(at: dirB)
    }
    let deviceA = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dirA))
    let deviceB = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dirB))
    defer {
        deviceA.stopLANServer()
        deviceB.stopLANServer()
    }

    // Two paired devices holding the same vault, as in the LAN sync tests.
    let password = "import-sync-master-2026!"
    _ = try await deviceA.createIdentity(displayName: "Import Sync", glyph: .user, masterPassword: password, requireBiometry: false)
    _ = try deviceA.saveLoginItem(title: "Seed", domain: "seed.example", username: "seed", password: "pw-seed")
    let (portB, _, _) = try await deviceB.startReceivingPairing(advertiseBonjour: false)
    let (offer, _) = try await deviceA.fetchPeerPairingOffer(host: "127.0.0.1", port: portB)
    _ = try await deviceA.completeXWingPairingAsSender(
        offer: offer, code: try #require(deviceB.pairingCode), host: "127.0.0.1", port: portB
    )
    #expect(await deviceB.unlockSelectedIdentity(masterPassword: password))
    let portA = try await deviceA.startLANServer(advertiseBonjour: false)
    _ = try await deviceB.syncWithLANPeer(host: "127.0.0.1", port: portA)
    #expect(deviceB.items.map(\.title) == ["Seed"])

    // The peer has a change the importing device does not know yet.
    _ = try deviceB.saveLoginItem(title: "From Peer", domain: "peer.example", username: "peer", password: "pw-peer")

    // A sync already in flight keeps the import waiting, so the import can be observed at rest.
    let held = await startHeldSync(on: deviceA)
    let total = 40
    let preview = importPreview(total, prefix: "Synced")
    let commit = Task { @MainActor in await deviceA.commitMigrationAsync(preview: preview) }
    await spin(until: { deviceA.isImportInProgress })
    #expect(deviceA.isImportInProgress)

    // The peer pushes its change: nothing of it is stored.
    await #expect(throws: (any Error).self) {
        try await deviceB.syncWithLANPeer(host: "127.0.0.1", port: portA)
    }
    #expect(!deviceA.items.contains(where: { $0.title == "From Peer" }))
    // Fetching it from this side is refused as well.
    await #expect(throws: VaultActionError.importInProgress) {
        try await deviceA.syncWithLANPeer(host: "127.0.0.1", port: portB)
    }
    await #expect(throws: VaultActionError.importInProgress) {
        try await deviceA.syncWithTransport(HeldHub(), channel: .synologyHub)
    }
    // The device syncs with its paired peer on its own from here on.
    deviceA.updateAutomaticPeers([])

    await held.hub.open()
    _ = try await held.sync.value
    let report = await commit.value
    #expect(report.importedCount == total)
    #expect(report.failedCount == 0)
    #expect(!deviceA.isImportInProgress)
    // Until the import ended the peer's change stayed outside.
    #expect(deviceA.items.count == total + 1)
    #expect(!deviceA.items.contains(where: { $0.title == "From Peer" }))

    // The postponed sync runs by itself: the peer's change arrives and the import goes out.
    let caughtUp = await eventually {
        deviceA.items.contains(where: { $0.title == "From Peer" }) && deviceB.items.count == total + 2
    }
    #expect(caughtUp)
    #expect(deviceA.items.count == total + 2)
    #expect(Set(deviceA.items.map(\.title)) == Set(deviceB.items.map(\.title)))
    #expect(deviceA.conflicts.isEmpty)
    #expect(deviceB.conflicts.isEmpty)

    // An import that writes nothing still starts the sync it postponed.
    _ = try deviceB.saveLoginItem(title: "From Peer Again", domain: "peer-again.example", username: "peer", password: "pw-peer")
    let repeated = Task { @MainActor in await deviceA.commitMigrationAsync(preview: preview) }
    await spin(until: { deviceA.isImportInProgress })
    await #expect(throws: VaultActionError.importInProgress) {
        try await deviceA.syncWithLANPeer(host: "127.0.0.1", port: portB)
    }
    let repeatedReport = await repeated.value
    #expect(repeatedReport.importedCount == 0)
    #expect(repeatedReport.skippedCount == total)
    let caughtUpAgain = await eventually {
        deviceA.items.contains(where: { $0.title == "From Peer Again" })
    }
    #expect(caughtUpAgain)
    #expect(deviceA.items.count == total + 3)
}

@MainActor
@Test func afterAnImportThatFailsOrIsCancelledEditingWorksAgain() async throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("keyfold-import-release-test-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let vault = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tempDir.appendingPathComponent("vault"))
    )
    let password = "import-release-master-2026!"
    _ = try await vault.createIdentity(displayName: "Import Release", glyph: .shield, masterPassword: password)
    let total = 40
    let preview = importPreview(total, prefix: "Release")
    var edits = 0
    func editWorks() throws {
        edits += 1
        let saved = try vault.saveLoginItem(
            title: "Edit \(edits)", domain: "edit-\(edits).example", username: "me", password: "pw"
        )
        #expect(vault.items.contains(where: { $0.id == saved.id }))
    }

    // Cancelled before its first item.
    let cancelled = Task { @MainActor in await vault.commitMigrationAsync(preview: preview) }
    cancelled.cancel()
    let cancelledReport = await cancelled.value
    #expect(cancelledReport.importedCount == 0)
    #expect(cancelledReport.errors == ["Migration cancelled"])
    #expect(!vault.isImportInProgress)
    try editWorks()

    // Failed: this variant cannot wait for a sync that is still receiving.
    let held = await startHeldSync(on: vault)
    let failed = vault.commitMigration(preview: preview)
    #expect(failed.importedCount == 0)
    #expect(failed.failedCount == total)
    #expect(failed.errors == [SyncEngineError.busy.localizedDescription])
    #expect(!vault.isImportInProgress)
    try editWorks()

    // Cancelled while it waits for that sync: it never touched the vault.
    let waiting = Task { @MainActor in await vault.commitMigrationAsync(preview: preview) }
    await spin(until: { vault.isImportInProgress })
    #expect(throws: VaultActionError.importInProgress) {
        try vault.saveLoginItem(title: "Refused", domain: "refused.example", username: "me", password: "pw")
    }
    waiting.cancel()
    let waitingReport = await waiting.value
    #expect(waitingReport.importedCount == 0)
    #expect(waitingReport.failedCount == total)
    #expect(waitingReport.errors == ["Migration cancelled"])
    #expect(!vault.isImportInProgress)
    try editWorks()
    await held.hub.open()
    _ = try await held.sync.value

    // Locked half-way: the lock goes through at once and takes the vault back from the import.
    let locked = Task { @MainActor in await vault.commitMigrationAsync(preview: preview) }
    await spin(until: { vault.items.count > edits })
    #expect(vault.isImportInProgress)
    vault.lockCurrentSession()
    #expect(!vault.isUnlocked)
    #expect(!vault.isImportInProgress)
    let lockedReport = await locked.value
    #expect(lockedReport.importedCount == 15)
    #expect(lockedReport.failedCount == total - 15)
    #expect(await vault.unlockSelectedIdentity(masterPassword: password))
    #expect(!vault.isImportInProgress)
    try editWorks()
    #expect(vault.items.count == 15 + edits)
}

// The AutoFill extension is another process: the import's hold on the vault does not reach it.
// What it stores while an import runs is read before the import compares or writes, so the
// import builds on the stored revision and the login does not split into two versions.
@MainActor
@Test func aPasskeyTheExtensionStoresDuringAnImportIsKeptWithoutSplittingTheLogin() async throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("keyfold-import-extension-test-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let keychain = InMemoryKeychainStore()
    let password = "import-extension-2026!"
    let vault = VaultController(keychain: keychain, storage: try EncryptedVaultStorage(rootDirectory: tempDir))
    _ = try await vault.createIdentity(displayName: "Import Extension", glyph: .shield, masterPassword: password)
    let before = try vault.saveLoginItem(
        title: "Before", domain: "before.example", username: "me", password: "pw-before"
    )
    // The extension: its own controller over the same folder, unlocked before the import starts.
    let extensionVault = VaultController(keychain: keychain, storage: try EncryptedVaultStorage(rootDirectory: tempDir))
    #expect(await extensionVault.unlockSelectedIdentity(masterPassword: password))

    // Forty new logins and one with the same account as "Before".
    let total = 40
    let fresh = importPreview(total, prefix: "Beside")
    let preview = MigrationPreviewDTO(
        providerId: fresh.providerId, detectedFormat: fresh.detectedFormat, summary: fresh.summary,
        items: fresh.items + [MigratedVaultItemDTO(
            sourceId: "before", sourceVault: "", sourceCategory: "Login",
            itemKind: "login", title: "Before", domains: ["before.example"],
            username: "me", password: "pw-import", totpSecret: "", notes: "",
            isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
        )]
    )
    let commit = Task { @MainActor in await vault.commitMigrationAsync(preview: preview, dedupPolicy: .skip) }

    var registered: String?
    let extensionWrite = Task { @MainActor in
        await spin(until: { vault.items.count > 1 })
        #expect(vault.isImportInProgress)
        #expect(vault.items.first(where: { $0.id == before.id })?.password == "pw-before")
        registered = try? extensionVault.registerPasskey(
            rpID: "before.example", originHost: "before.example", rpName: "Before",
            userName: "me", userDisplayName: "Me", userHandle: Data("me".utf8),
            attachToItemID: before.id
        ).passkey.credentialId
    }

    let report = await commit.value
    await extensionWrite.value
    let credentialID = try #require(registered)
    #expect(report.failedCount == 0, "\(report.errors)")
    #expect(report.importedCount == total + 1)

    let after = try #require(vault.items.first(where: { $0.id == before.id }))
    #expect(after.password == "pw-before")
    #expect(vault.items.contains { $0.id != before.id && $0.password == "pw-import" && $0.passkeys.isEmpty })
    #expect(after.passkeys.map(\.credentialId) == [credentialID])
    #expect(after.headRevisionIDs.count <= 1)
    #expect(vault.conflicts.allSatisfy { $0.id != before.id })
    #expect(vault.items.count == total + 2)
}

@MainActor
@Test func anImportDoesNotStoreAPasskeyTheArchiveOrTheTrashHoldsUnderAnotherKey() async throws {
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("keyfold-import-set-aside-test-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let vault = VaultController(
        keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: tempDir)
    )
    _ = try await vault.createIdentity(displayName: "Set Aside", glyph: .shield, masterPassword: "set-aside-2026!")
    let holder = try vault.saveLoginItem(
        title: "Holder", domain: "aside.example", username: "holder", password: "holder-pw"
    )
    let held = try vault.registerPasskey(
        rpID: "aside.example", originHost: "aside.example", rpName: "Aside",
        userName: "holder", userDisplayName: "Holder", userHandle: Data("holder".utf8),
        attachToItemID: holder.id
    ).passkey
    // What a source file brings: the same credential id under a private key of its own.
    let otherKey = try RustCryptoCore.passkeyCreate(rpID: "aside.example", userVerified: true)
        .privateKeyPkcs8.base64URLEncodedString()

    func importIt() -> MigrationCommitReport {
        let preview = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "fido_cxf_v1",
            summary: MigrationSummaryDTO(
                totalItems: 1, loginCount: 1, apiCredentialCount: 0, serverCount: 0,
                databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
                skippedCount: 0, vaultNames: [], warnings: [], sourceStrictlyRecognized: true
            ),
            items: [MigratedVaultItemDTO(
                sourceId: "incoming", sourceVault: "", sourceCategory: "Passkey",
                itemKind: "login", title: "Incoming", domains: ["aside.example"],
                username: "holder", password: "", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
                passkeys: [PasskeyRecord(
                    credentialId: held.credentialId, rpId: "aside.example", userHandle: held.userHandle,
                    userName: "holder", privateKeyPkcs8: otherKey
                )]
            )]
        )
        return vault.commitMigration(preview: preview, dedupPolicy: .keepBoth)
    }
    func holders() -> Int {
        vault.items.filter { $0.passkeys.contains { $0.credentialId == held.credentialId } }.count
    }

    // Archived: the passkey is no longer among the active items, and is still held.
    _ = try vault.archiveItem(holder.id)
    #expect(vault.setAsidePasskeysForMerge().map(\.credentialId) == [held.credentialId])
    #expect(vault.setAsidePasskeysForMerge().allSatisfy { !$0.privateKeyPkcs8.isEmpty })
    var report = importIt()
    #expect(report.importedCount == 0 && report.failedCount == 1, "\(report.errors)")
    #expect(report.errors.contains { $0.contains(kfTr("migrate.errPasskeyConflict")) })
    #expect(holders() == 0)

    // In the trash, from where it can be restored: the same.
    _ = try vault.unarchiveItem(holder.id)
    #expect(vault.setAsidePasskeysForMerge().isEmpty)
    try vault.deleteItem(holder.id)
    #expect(vault.setAsidePasskeysForMerge().map(\.credentialId) == [held.credentialId])
    report = importIt()
    #expect(report.importedCount == 0 && report.failedCount == 1, "\(report.errors)")
    #expect(holders() == 0)

    // Deleted for good: nothing holds it any more, and the incoming one is stored.
    try vault.permanentlyDeleteItem(holder.id)
    #expect(vault.setAsidePasskeysForMerge().isEmpty)
    report = importIt()
    #expect(report.importedCount == 1 && report.failedCount == 0, "\(report.errors)")
    #expect(holders() == 1)
}

@MainActor
@Test func foreignCreateBetweenCheckpointAndSaveItemIsTreatedAsStaleAndDoesNotDuplicate() async throws {
    // `F891`: If the AutoFill extension creates a matching passkey-only Login strictly AFTER
    // `checkpoint` returned `changed: false` and BEFORE `saveItem` executes, `mergeSaveItem`
    // MUST treat the stale create decision as stale (`merge.target_changed`) rather than writing
    // a duplicate item, and reload the new state for subsequent items.
    let tempDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("keyfold-f891-stale-create-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }

    let keychain = InMemoryKeychainStore()
    let password = "f891-stale-create-2026!"
    let vault = VaultController(keychain: keychain, storage: try EncryptedVaultStorage(rootDirectory: tempDir))
    _ = try await vault.createIdentity(displayName: "StaleCreate", glyph: .shield, masterPassword: password)
    let extensionVault = VaultController(keychain: keychain, storage: try EncryptedVaultStorage(rootDirectory: tempDir))
    #expect(await extensionVault.unlockSelectedIdentity(masterPassword: password))

    let pkRaw = try RustCryptoCore.passkeyCreate(rpID: "dup891.example", userVerified: true)
    let incomingPk = PasskeyRecord(
        credentialId: pkRaw.credentialID.base64URLEncodedString(),
        rpId: "dup891.example", rpName: "Dup891", userHandle: "YWxpY2U",
        userName: "alice", userDisplayName: "Alice",
        privateKeyPkcs8: pkRaw.privateKeyPkcs8.base64URLEncodedString(),
        coseAlgorithm: -7
    )
    let preview = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1",
        summary: MigrationSummaryDTO(
            totalItems: 2, loginCount: 2, apiCredentialCount: 0, serverCount: 0,
            databaseCount: 0, secureNoteCount: 0, totpCount: 0, passkeyCount: 1,
            skippedCount: 0, vaultNames: [], warnings: [], sourceStrictlyRecognized: true
        ),
        items: [
            MigratedVaultItemDTO(
                sourceId: "dup891-1", sourceVault: "", sourceCategory: "Passkey",
                itemKind: "login", title: "Dup891", domains: ["dup891.example"],
                username: "alice", password: "", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [],
                passkeys: [incomingPk], sourceHadPasskeys: true
            ),
            MigratedVaultItemDTO(
                sourceId: "after891-2", sourceVault: "", sourceCategory: "Login",
                itemKind: "login", title: "After891", domains: ["after891.example"],
                username: "bob", password: "BobPw!1", totpSecret: "", notes: "",
                isFavorite: false, devMeta: DevCredentialMeta(), sections: [], passkeys: []
            )
        ]
    )

    var injected = false
    vault.mergeBeforeOperationHook = { op in
        if op == "saveItem" && !injected {
            injected = true
            _ = try? extensionVault.registerPasskey(
                rpID: "dup891.example", originHost: "dup891.example", rpName: "Dup891",
                userName: "alice", userDisplayName: "Alice", userHandle: Data("alice".utf8)
            )
        }
    }
    defer { vault.mergeBeforeOperationHook = nil }

    let report = await vault.commitMigrationAsync(preview: preview, dedupPolicy: .skip)
    #expect(injected)
    #expect(report.failedCount == 1)
    #expect(report.importedCount == 1)
    #expect(report.errors.contains { $0.contains(kfTr("migrate.errTargetChanged")) }, "\(report.errors)")
    let dupMatches = vault.items.filter { $0.domains.contains("dup891.example") && !$0.isDeleted }
    #expect(dupMatches.count == 1, "Stale create MUST NOT duplicate extension's passkey Login (`F891`)")
    #expect(vault.items.contains { $0.title == "After891" && !$0.isDeleted })
}

@MainActor
@Test func aNewNonPrimaryBranchDuringVaultCreationInvalidatesTheMergeSnapshot() async throws {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let second = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer {
        try? FileManager.default.removeItem(at: root)
        try? FileManager.default.removeItem(at: second)
    }
    let keychain = InMemoryKeychainStore()
    let storage = try EncryptedVaultStorage(rootDirectory: root)
    let vault = VaultController(keychain: keychain, storage: storage)
    let password = "Example-import-2026!"
    _ = try await vault.createIdentity(displayName: "Merge", glyph: .shield, masterPassword: password)
    let base = try vault.saveLoginItem(
        title: "Base", domains: ["branches.example"], username: "alice", password: "initial"
    )
    let space = try #require(vault.activeProfile?.spaceIDString)
    let before = Set(try storage.listSealedObjectIDs(spaceID: space))
    try FileManager.default.copyItem(at: root, to: second)
    let otherStore = try EncryptedVaultStorage(rootDirectory: second)
    let other = VaultController(keychain: keychain, storage: otherStore)
    #expect(await other.unlockSelectedIdentity(masterPassword: password))
    let otherKey = try RustCryptoCore.passkeyCreate(rpID: "branches.example", userVerified: true)
    let keyID = otherKey.credentialID.base64URLEncodedString()
    let held = PasskeyRecord(
        credentialId: keyID, rpId: "branches.example", userHandle: "YQ", userName: "alice",
        privateKeyPkcs8: otherKey.privateKeyPkcs8.base64URLEncodedString()
    )
    _ = try other.saveLoginItem(
        existingID: base.id, title: "Base", domains: base.domains, username: "alice",
        password: "other", passkeys: [held]
    )
    let extraObjects = try otherStore.loadAllSealedObjects(spaceID: space).filter { !before.contains($0.objectIDHex) }
    #expect(!extraObjects.isEmpty)
    try await Task.sleep(for: .milliseconds(25))
    let winner = try vault.saveLoginItem(
        existingID: base.id, title: "Base", domains: base.domains, username: "alice", password: "current"
    )

    // The delayed write brings a different key under the incoming credential ID.
    // It does not change the winning revision in the active list.
    let incomingKey = try RustCryptoCore.passkeyCreate(rpID: "branches.example", userVerified: true)
    let incoming = PasskeyRecord(
        credentialId: keyID, rpId: "branches.example", userHandle: "YQ", userName: "alice",
        privateKeyPkcs8: incomingKey.privateKeyPkcs8.base64URLEncodedString()
    )
    let preview = MigrationPreviewDTO(
        providerId: "cxf", detectedFormat: "fido_cxf_v1", summary: importPreview(2, prefix: "head").summary,
        items: (0..<2).map { idx in
            MigratedVaultItemDTO(
                sourceId: "head-\(idx)", sourceVault: "New vault", sourceCategory: "Login",
                itemKind: "login", title: "Imported \(idx)", domains: base.domains,
                username: "alice", password: "", totpSecret: "", notes: "", isFavorite: false,
                devMeta: DevCredentialMeta(), sections: [], passkeys: [incoming], sourceHadPasskeys: true
            )
        }
    )
    var injected = false
    vault.mergeBeforeOperationHook = { op in
        guard op == "createVault", !injected else { return }
        do {
            for (id, bytes) in extraObjects {
                try storage.saveSealedObject(bytes, objectIDHex: id, spaceID: space)
            }
            injected = true
        } catch { Issue.record("Could not insert the concurrent revision") }
    }
    defer { vault.mergeBeforeOperationHook = nil }
    let report = await vault.commitMigrationAsync(preview: preview, dedupPolicy: .keepBoth)
    #expect(injected)
    #expect(vault.items.first(where: { $0.id == base.id })?.revisionID == winner.revisionID)
    #expect(vault.conflicts.contains { $0.id == base.id })
    #expect(report.failedCount == 2)
    #expect(report.importedCount == 0)
    #expect(report.errors.contains { $0.contains(kfTr("migrate.errPasskeyConflict")) })
    #expect(!vault.items.contains { $0.title.hasPrefix("Imported ") })
}

#if os(macOS)
@Test func liveCLIFramesEachSuccessfulOutputBeforeConcatenatingIt() throws {
    let first = Data(#"{"category":"LOGIN","title":"One","fields":[{"purpose":"PASSWORD","value":"a\u001eb"}]}"#.utf8)
    let second = Data(#"{"category":"LOGIN","title":"Two"}"#.utf8)
    var documents = Data()
    try OnePasswordCLIBridge.appendRecord(first, to: &documents)
    let initial = documents
    #expect(throws: MigrationBridgeError.self) {
        try OnePasswordCLIBridge.appendRecord(first + Data([0x1e]) + second, to: &documents)
    }
    #expect(documents == initial)
    try OnePasswordCLIBridge.appendRecord(second, to: &documents)
    let preview = try RustMigrationCore.parse(providerId: "onepassword", filename: "op-live.json", data: documents)
    #expect(preview.items.count == 2)
    #expect(preview.items.first?.password == "a\u{1e}b")
}

@MainActor
@Test func browserPreviewsAndStoresOneCompleteOTP() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let vault = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dir))
    _ = try await vault.createIdentity(displayName: "Browser", glyph: .shield, masterPassword: "synthetic-browser-fixture")
    let uri = "otpauth://totp/Bank:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60"
    func save(_ raw: String) throws -> BrowserJSON {
        try vault.browserRequest(["op":"save_item", "itemKind":"login", "title":"Site", "domain":"site.example",
                                  "username":"alice", "password":"example", "totpSecret":raw])
    }
    let oversized = "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&issuer=" + String(repeating: "x", count: 2100)
    #expect(OTPAuthParser.parseSingleImport(oversized) == nil)
    for bad in ["setup \(uri)", uri + "&digits=6", uri + "#help", "JBSWY3DPEHPK3PXP\nJBSWY3DPEHPK3PXP", oversized] {
        let result = try vault.browserRequest(["op":"preview_otp", "raw":bad])
        #expect(result["valid"] as? Bool == false)
        #expect(throws: BrowserError.save_failed) { try save(bad) }
    }
    #expect(vault.items.isEmpty)
    let result = try vault.browserRequest(["op":"preview_otp", "raw":uri])
    #expect(result["valid"] as? Bool == true)
    #expect((result["digits"] as? String)?.count == 8)
    #expect(result["issuer"] as? String == "Bank")
    #expect(result["account"] as? String == "alice")
    #expect(result["secret"] == nil)
    _ = try save("<\(uri)>")
    let stored = try #require(vault.items.first?.primaryOTPField?.value)
    let config = try #require(OTPAuthParser.parseSingleImport(stored))
    #expect(config.useSha256 && config.period == 60 && config.digits == 8)
}

@MainActor
@Test func browserCaptureRequiresTheExactUsernameBeforeRankingAndSaving() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let vault = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dir))
    _ = try await vault.createIdentity(displayName: "Capture", glyph: .shield, masterPassword: "synthetic-capture-fixture")
    let left = "\u{e9}"
    let right = "e\u{301}"
    let passkey = try vault.registerPasskey(rpID: "site.example", userName: left, userHandle: Data([1]))
    let other = try vault.createVault(name: "Other", icon: .work, color: .teal)
    let password = try vault.saveLoginItem(
        vaultID: other.id, title: "Site", domains: ["site.example"], username: right, password: "existing"
    )
    vault.setDefaultAccount(passkey.item.id, forDomain: "site.example")
    #expect(vault.accounts(forDomain: "site.example").first?.id == passkey.item.id)
    let result = try vault.browserRequest(["op":"check_capture", "domain":"site.example", "username":left, "password":"changed"])
    #expect(result["existingId"] as? String == passkey.item.id.uuidString)
    let unchanged = try vault.browserRequest(["op":"check_capture", "domain":"site.example", "username":right, "password":"existing"])
    #expect(unchanged["action"] as? String == "unchanged")
    let request: BrowserJSON = [
        "op":"save_item", "itemKind":"login", "title":"Site", "existingId":password.id.uuidString, "capture":true,
        "domain":"site.example", "username":left, "password":"changed"
    ]
    #expect(throws: BrowserError.domain_mismatch_blocked) { try vault.browserRequest(request) }
    #expect(vault.items.first { $0.id == password.id }?.password == "existing")
}
#endif

@MainActor
@Test func replacingAMigrationSelectionRevokesTheOldPreviewBeforeThePickerReturns() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let vault = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dir))
    _ = try await vault.createIdentity(displayName: "Picker", glyph: .shield, masterPassword: "import-exclusive-2026!")
    var selection = MigrationPreviewSelection()
    for provider in ["onepassword", "cxf", "apple_passwords"] {
        let first = selection.begin(providerID: provider, in: vault)
        let a = importPreview(1, prefix: "A")
        let published = selection.publish(a, for: first, providerID: provider, in: vault)
        #expect(published)
        let old = try #require(selection.token)
        #expect(vault.storedMigrationPreview(token: old) != nil)
        _ = selection.begin(providerID: provider, in: vault)
        // No callback at all, as on picker cancellation.
        #expect(selection.preview == nil && selection.token == nil)
        #expect(vault.takeStoredMigrationPreview(token: old) == nil)
    }
    let receipt = try #require(vault.recordCommittedMigrationSource(
        sessionID: vault.unlockSessionID, url: dir.appendingPathComponent("previous.cxf"),
        sha256: Data(repeating: 0, count: 32), identity: ExportFileIdentity(primary: 1, secondary: 2)
    ))
    _ = selection.begin(providerID: "cxf", in: vault)
    #expect(vault.takeCommittedMigrationSource(expectedToken: receipt) == nil)
    let next = try #require(vault.recordCommittedMigrationSource(
        sessionID: vault.unlockSessionID, url: dir.appendingPathComponent("next.cxf"),
        sha256: Data(repeating: 0, count: 32), identity: ExportFileIdentity(primary: 3, secondary: 4)
    ))
    let session = vault.beginCXPImportPreview()
    #expect(session == vault.unlockSessionID)
    // The system exchange never publishes a result, e.g. cancellation.
    #expect(vault.takeCommittedMigrationSource(expectedToken: next) == nil)
    vault.lockCurrentSession()
    #expect(vault.beginCXPImportPreview() == nil)
}

@MainActor
@Test func aLateDropCannotReplaceANewerSelectionOrEnterAnotherSession() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let password = "import-exclusive-2026!"
    let vault = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dir))
    _ = try await vault.createIdentity(displayName: "Drop", glyph: .shield, masterPassword: password)
    var selection = MigrationPreviewSelection()
    let drop = selection.begin(providerID: "cxf", in: vault)
    #expect(!selection.accepts(drop, providerID: "onepassword", in: vault))
    let newer = selection.begin(providerID: "cxf", in: vault)
    #expect(!selection.accepts(drop, providerID: "cxf", in: vault))
    let b = importPreview(1, prefix: "B")
    let published = selection.publish(b, for: newer, providerID: "cxf", in: vault)
    #expect(published)
    let token = try #require(selection.token)
    let late = selection.publish(importPreview(1, prefix: "A"), for: drop, providerID: "cxf", in: vault)
    #expect(!late && selection.token == token)
    #expect(vault.storedMigrationPreview(token: token)?.items.first?.title == "B 0")
    let stale = selection.begin(providerID: "cxf", in: vault)
    vault.lockCurrentSession()
    #expect(!selection.accepts(stale, providerID: "cxf", in: vault))
    #expect(await vault.unlockSelectedIdentity(masterPassword: password))
    let afterUnlock = selection.publish(b, for: stale, providerID: "cxf", in: vault)
    #expect(!afterUnlock && selection.token == nil)
}

@MainActor
@Test func importedLoginsKeepTheirOwnStarsRegardlessOfTheSiteDefault() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let vault = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dir))
    _ = try await vault.createIdentity(displayName: "Stars", glyph: .shield, masterPassword: "import-exclusive-2026!")
    for useDefault in [false, true] {
        let domain = useDefault ? "preferred.example" : "recent.example"
        _ = try vault.saveLoginItem(title: "Site", domain: domain, username: "B", password: "original")
        try await Task.sleep(for: .milliseconds(10))
        let a = try vault.saveLoginItem(title: "Site", domain: domain, username: "A", password: "newer")
        if useDefault { vault.setDefaultAccount(a.id, forDomain: domain) }
        #expect(vault.accounts(forGroupKey: domain).first?.username == "A")
        try await Task.sleep(for: .milliseconds(10))
        let batch = MigrationPreviewDTO(
            providerId: "cxf", detectedFormat: "fido_cxf_v1", summary: importPreview(2, prefix: "Stars").summary,
            items: ["B", "C"].map { name in
                MigratedVaultItemDTO(
                    sourceId: name, sourceVault: "", sourceCategory: "Login",
                    itemKind: "login", title: "Site", domains: [domain], username: name,
                    password: "imported", totpSecret: "", notes: "", isFavorite: name == "B",
                    devMeta: DevCredentialMeta(), sections: [], passkeys: []
                )
            }
        )
        let report = await vault.commitMigrationAsync(preview: batch, dedupPolicy: .skip)
        #expect(report.importedCount == 2 && report.failedCount == 0)
        vault.lockCurrentSession()
        #expect(await vault.unlockSelectedIdentity(masterPassword: "import-exclusive-2026!"))
        let accounts = vault.accounts(forGroupKey: domain)
        #expect(accounts.first(where: { $0.username == "B" && $0.password == "original" })?.isFavorite == false)
        #expect(accounts.first(where: { $0.username == "B" && $0.password == "imported" })?.isFavorite == true)
        #expect(accounts.first(where: { $0.username == "C" })?.isFavorite == false)
        #expect(throws: VaultActionError.duplicateUsername) {
            try vault.saveLoginItem(title: "Site", domain: domain, username: "B", password: "manual")
        }
    }
}

@MainActor
@Test func leavingMigrationCenterReleasesOnlyTheViewsOwnSelection() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }
    let vault = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dir))
    _ = try await vault.createIdentity(displayName: "Sidebar", glyph: .shield, masterPassword: "import-exclusive-2026!")
    var selection = MigrationPreviewSelection()
    let preview = importPreview(1, prefix: "Sidebar")
    let late = selection.begin(providerID: "cxf", in: vault)
    selection.release(in: vault)
    let publishedLate = selection.publish(preview, for: late, providerID: "cxf", in: vault)
    #expect(!publishedLate && selection.token == nil)
    let current = selection.begin(providerID: "cxf", in: vault)
    selection.publish(preview, for: current, providerID: "cxf", in: vault)
    let own = try #require(selection.token)
    let other = vault.storeMigrationPreview(preview).token
    let receipt = try #require(vault.recordCommittedMigrationSource(
        sessionID: vault.unlockSessionID, url: dir.appendingPathComponent("other.cxf"),
        sha256: Data(repeating: 0, count: 32), identity: ExportFileIdentity(primary: 1, secondary: 2)
    ))
    selection.release(in: vault)
    selection.release(in: vault)
    #expect(selection.token == nil && selection.current == nil && selection.preview == nil)
    #expect(vault.storedMigrationPreview(token: own) == nil)
    #expect(vault.storedMigrationPreview(token: other) != nil)
    #expect(vault.takeCommittedMigrationSource(expectedToken: receipt) != nil)
}

#if os(macOS)
@MainActor
@Test func sshPortIsUsedOnlyByTheCommandAndEnvironment() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("kf-ssh-port-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: dir) }
    let vault = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dir))
    _ = try await vault.createIdentity(displayName: "Fixture", glyph: .shield, masterPassword: "fixture-hidden-port-2026!")
    let port = ExtraField(id: try #require(UUID(uuidString: "6b667572-6c12-4000-8000-000000000001")),
                          type: .password, label: "Port", value: "2222")
    let item = try vault.saveLoginItem(
        itemKind: .server, title: "Server", domains: [], username: "ops", password: "",
        devMeta: DevCredentialMeta(host: "app.example"), sections: [FieldSection(fields: [port])]
    )
    let read = { (purpose: String) in
        try vault.browserRequest(["op": "get_credentials", "itemId": item.id.uuidString, "purpose": purpose])
    }
    let detail = try read("detail")
    let ep = try #require(detail["resolvedEndpoint"] as? BrowserJSON)
    #expect(ep["port"] as? String == "")
    #expect(ep["sshHint"] as? String == "ssh ops@app.example -p ••••")
    #expect(ep["sshDisplayPort"] as? String == "")
    #expect(item.serverDisplayPort.isEmpty)
    #expect(detail["sshCommand"] == nil)
    let copy = try read("ssh")
    #expect(copy.count == 1)
    #expect(copy["sshCommand"] as? String == "ssh ops@app.example -p 2222")
    #expect(vault.cliBuildItemEnvMap(item: item)["SSH_PORT"] == "2222")
}

@MainActor
@Test func cliUsesConcealedDatabaseParametersWithoutPublishingThem() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("kf-db-cli-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: dir) }
    let vault = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dir))
    _ = try await vault.createIdentity(displayName: "Fixture", glyph: .shield, masterPassword: "fixture-hidden-db-2026!")
    let source: [String: Any] = [
        "id": "db", "category": "DATABASE", "title": "Orders",
        "urls": [["href": "postgresql://db.example:6432/Orders"]],
        "fields": [
            ["id": "database_type", "type": "CONCEALED", "value": "PostgreSQL"],
            ["id": "hostname", "type": "STRING", "value": "db.example"],
            ["id": "port", "type": "CONCEALED", "value": "06432"],
            ["id": "port", "type": "CONCEALED", "value": "6432"],
            ["id": "database", "type": "CONCEALED", "value": "Orders"]
        ]
    ]
    let data = try JSONSerialization.data(withJSONObject: [source])
    let preview = try RustMigrationCore.parse(providerId: "onepassword", filename: "db.json", data: data)
    let report = vault.commitMigration(preview: preview, dedupPolicy: .skip)
    try #require(report.importedCount == 1)
    let item = try #require(vault.items.first { $0.title == "Orders" })
    #expect(item.quickCopySnippet == nil)
    #expect(item.devMeta.formattedDatabaseAddress == "db.example")
    var cluster = item
    cluster.devMeta.host = "postgresql://a.example,b.example"
    #expect(cluster.resolvedDevEndpoint.dbEngine.isEmpty)
    #expect(cluster.resolvedDevEndpoint.dbHostPrefix == "postgresql://")
    #expect(cluster.subtitleText == "a.example,b.example")
    let clusterMeta = try #require(vault.cliItemDetailJSON(cluster, reveal: false)["devMeta"] as? BrowserJSON)
    #expect(clusterMeta["dbEngine"] as? String == "")
    #expect(clusterMeta["dbScheme"] as? String == "postgresql")
    #expect(try vault.cliBuildDatabaseDSN(item: cluster) == "postgresql://a.example,b.example/Orders")
    let detail = try #require(vault.cliItemDetailJSON(item, reveal: false)["devMeta"] as? BrowserJSON)
    #expect(detail["port"] as? String == "")
    #expect(detail["databaseName"] as? String == "")
    let env = vault.cliBuildItemEnvMap(item: item)
    #expect(env["DB_PORT"] == "6432")
    #expect(env["DB_NAME"] == "Orders")
    #expect(env["DATABASE_URL"] == "postgresql://db.example:6432/Orders")
    #expect(try vault.cliBuildDatabaseDSN(item: item) == env["DATABASE_URL"])
    var sections = item.sections
    let section = try #require(sections.firstIndex { $0.fields.contains { $0.value == "06432" } })
    let index = try #require(sections[section].fields.firstIndex { $0.value == "06432" })
    let port = sections[section].fields[index]
    func updatePort(_ value: String) throws -> LoginItem {
        sections[section].fields[index] = port.updating(label: port.label, value: value)
        return try vault.saveLoginItem(
            existingID: item.id, itemKind: .database, title: item.title, domains: [],
            username: item.username, password: item.password, devMeta: item.devMeta, sections: sections
        )
    }
    let conflicting = try updatePort("7432")
    #expect((try? vault.cliBuildDatabaseDSN(item: conflicting)) == nil)
    #expect(vault.cliBuildItemEnvMap(item: conflicting)["DATABASE_URL"] == nil)
    let restored = try updatePort("06432")
    #expect(try vault.cliBuildDatabaseDSN(item: restored) == env["DATABASE_URL"])

    func edit(_ address: String) throws -> LoginItem {
        _ = try vault.browserRequest([
            "op": "save_item", "existingId": item.id.uuidString, "itemKind": "database", "title": item.title,
            "username": item.username, "password": item.password,
            "devMeta": ["dbEditorAddress": address]
        ])
        return try #require(vault.items.first { $0.id == item.id })
    }
    let edited = try edit("postgresql://db.example/Reports")
    #expect(edited.devMeta.formattedDatabaseAddress == "db.example/Reports")
    #expect(try vault.cliBuildDatabaseDSN(item: edited) == "postgresql://db.example:6432/Reports")
    let address = "mssql://new.example:1433/Sales%20Europe"
    let switched = try edit(address)
    #expect(switched.devMeta.formattedDatabaseAddress == address)
    #expect(switched.resolvedDevEndpoint.dbEngine.isEmpty)
    #expect(try vault.cliBuildDatabaseDSN(item: switched) == address)
    #expect(vault.cliBuildItemEnvMap(item: switched)["DATABASE_URL"] == address)
}
#endif

@MainActor
@Test func databaseImportPreservesAnUnresolvedHostWithoutInventingAConnection() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("kf-db-missing-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: dir) }
    let vault = VaultController(keychain: InMemoryKeychainStore(), storage: try EncryptedVaultStorage(rootDirectory: dir))
    _ = try await vault.createIdentity(displayName: "Fixture", glyph: .shield, masterPassword: "fixture-missing-db-2026!")
    #expect(throws: (any Error).self) {
        try vault.saveLoginItem(itemKind: .database, title: "DB", domains: [], username: "dba", password: "pw")
    }
    let source = #"""
    [{"id":"db","category":"DATABASE","title":"DB","urls":[{"href":"postgresql://prod.example/orders"}],
      "fields":[{"id":"database","type":"STRING","value":"Orders"},{"id":"port","type":"STRING","value":"6432"},{"id":"database_type","type":"STRING","value":"PostgreSQL"}]}]
    """#
    let preview = try RustMigrationCore.parse(providerId: "onepassword", filename: "db.json", data: Data(source.utf8))
    let report = vault.commitMigration(preview: preview, dedupPolicy: .skip)
    #expect(report.importedCount == 1, "\(report.errors)")
    var item = try #require(vault.items.first { $0.title == "DB" })
    #expect(item.devMeta.host.isEmpty)
    #expect(item.quickCopySnippet == nil)
    item = try vault.saveLoginItem(
        existingID: item.id, itemKind: .database, title: item.title, domains: [], username: item.username,
        password: "new-password", notes: "edited", devMeta: item.devMeta, sections: item.sections
    )
    #expect(item.notes == "edited" && item.devMeta.host.isEmpty)
    #expect(item.sections.flatMap { $0.fields }.contains { $0.value == "postgresql://prod.example/orders" })
    let exported = try vault.exportVaultAsCxfData()
    let restored = try RustMigrationCore.parse(providerId: "cxf", filename: "db.cxf", data: exported)
    #expect(restored.items.flatMap { $0.sections }.flatMap { $0.fields }.contains {
        $0.value == "postgresql://prod.example/orders" && $0.retainedRole == "database"
    })
    #expect(throws: VaultActionError.invalidDatabaseAddress) {
        try item.devMeta.applyingDatabaseAddress("/invalid", currentUsername: "", currentPassword: "")
    }
    let relative = try item.devMeta.applyingDatabaseAddress("//db.example:6432/Sales%20Europe", currentUsername: "", currentPassword: "").meta
    #expect(relative.host == "db.example" && relative.databaseName == "Sales Europe")
    #expect(relative.formattedDatabaseAddress == "db.example:6432/Sales%20Europe")
    let old = try vault.saveLoginItem(
        itemKind: .database, title: "Legacy", domains: [], username: "", password: "",
        devMeta: DevCredentialMeta(host: "mysql://db.example:3307/Orders", dbEngine: "PostgreSQL", databaseName: "Billing")
    )
    let saved = try vault.saveLoginItem(
        existingID: old.id, itemKind: .database, title: old.title, domains: [], username: "", password: "", devMeta: relative
    )
    let backup = try #require(saved.sections.flatMap { $0.fields }.first { $0.value == old.devMeta.host })
    #expect(backup.type == .url)
    #expect(RustMigrationCore.acceptsURLEdit(for: backup, value: "mysql://backup.example:3307/Orders"))
    #expect(saved.devMeta.formattedDatabaseAddress == "db.example:6432/Sales%20Europe")
    #expect(saved.quickCopySnippet == nil)
    let supplied = try item.devMeta.applyingDatabaseAddress("db.example", currentUsername: "", currentPassword: "").meta
    #expect(supplied.formattedDatabaseAddress == "db.example:6432/Orders")
    let replaced = try item.devMeta.applyingDatabaseAddress("postgresql://other.example", currentUsername: "", currentPassword: "").meta
    #expect(replaced.formattedDatabaseAddress == "other.example:5432")
    let web = DevCredentialMeta(host: "https://db.example:8443/admin", dbEngine: "PostgreSQL")
    #expect(web.formattedDatabaseAddress == "db.example")
    #expect(web.resolvedDevEndpoint.serverPort == "8443")
    let legacy = DevCredentialMeta(host: "mongodb+srv://db.example/Orders", port: "27018", dbEngine: "MongoDB Atlas")
    let renamed = try legacy.applyingDatabaseAddress(
        "mongodb+srv://db.example/Reports", currentUsername: "", currentPassword: ""
    ).meta
    #expect(renamed.dbEngine == "MongoDB Atlas")
    #expect(renamed.port == "27018")
    #expect(renamed.formattedDatabaseAddress == "mongodb+srv://db.example/Reports")
    let redis = DevCredentialMeta(host: "rediss://cache.example/1", dbEngine: "Redis Enterprise")
    #expect(try redis.applyingDatabaseAddress("rediss://cache.example/2", currentUsername: "", currentPassword: "").meta.dbEngine == "Redis Enterprise")
    #if os(macOS)
    #expect(vault.cliBuildItemEnvMap(item: item)["DATABASE_URL"] == nil)
    _ = try vault.browserRequest([
        "op": "save_item", "existingId": item.id.uuidString, "itemKind": "database", "title": item.title,
        "username": item.username, "password": item.password,
        "devMeta": ["host": "db.example", "dbEngine": "PostgreSQL", "dbEditorAddress": "db.example"]
    ])
    let bound = try #require(vault.items.first { $0.id == item.id })
    #expect(bound.devMeta.formattedDatabaseAddress == "db.example:6432/Orders")
    let ref = try CLISecretRef.parse("kfold://test/DB/host")
    item.devMeta = DevCredentialMeta(host: "rediss://cache.example", port: "6380", dbEngine: "Redis")
    #expect(try vault.cliResolveFieldValue(ref: ref, item: item) == "cache.example")
    item.devMeta = DevCredentialMeta(host: "mongodb+srv://cluster.example", port: "6432", dbEngine: "PostgreSQL")
    #expect(vault.cliBuildItemEnvMap(item: item)["DB_PORT"] == "6432")
    let srv = #"""
    [{"id":"srv","category":"DATABASE","title":"SRV","fields":[
      {"id":"hostname","type":"STRING","value":"mongodb+srv://srv.example/Orders"},
      {"id":"port","type":"STRING","value":"27018"}]}]
    """#
    let srvPreview = try RustMigrationCore.parse(providerId: "onepassword", filename: "db.json", data: Data(srv.utf8))
    _ = vault.commitMigration(preview: srvPreview, dedupPolicy: .skip)
    let imported = try #require(vault.items.first { $0.title == "SRV" })
    let portRef = try CLISecretRef.parse("kfold://test/SRV/Additional%20Database%20Port")
    #expect(try vault.cliResolveFieldValue(ref: portRef, item: imported) == "27018")
    let nameRef = try CLISecretRef.parse("kfold://test/SRV/database")
    let engineRef = try CLISecretRef.parse("kfold://test/SRV/engine")
    #expect(try vault.cliResolveFieldValue(ref: nameRef, item: imported) == "Orders")
    #expect(try vault.cliResolveFieldValue(ref: engineRef, item: imported) == "MongoDB")
    #expect(imported.resolvedDevEndpoint.host == "srv.example")
    #expect(imported.resolvedDevEndpoint.port.isEmpty)
    #expect(vault.cliBuildItemEnvMap(item: imported)["DB_PORT"] == nil)
    #endif
}
