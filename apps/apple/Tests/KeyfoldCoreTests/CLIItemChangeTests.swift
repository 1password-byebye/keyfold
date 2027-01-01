#if os(macOS)
import Foundation
import Testing
@testable import KeyfoldCore

/// A desktop app with the CLI turned on. Requests arrive as they do once the tunnel has opened them.
@MainActor
private final class CLIHost {
    typealias Answer = @MainActor (CLIApprovalPrompt) async -> Void

    struct Reply: @unchecked Sendable {
        let prompt: CLIApprovalPrompt?
        let json: BrowserJSON
        var data: BrowserJSON { json["data"] as? BrowserJSON ?? [:] }
        var item: BrowserJSON { data["item"] as? BrowserJSON ?? [:] }
        /// Empty for a request that succeeded.
        var error: String { json.string("error") }
        var detail: String { json.string("detail") }
    }

    static let password = "mac-cli-write-pw-2026!"
    let vault: VaultController
    let bridge = MacCLIBridge(useUserDefaults: false)
    /// Whether the command still waits for its answer.
    nonisolated(unsafe) var isConnected = true
    private let keychain = InMemoryKeychainStore()
    private let folder = URL(fileURLWithPath: "/tmp/kfcli-" + UUID().uuidString.prefix(8))

    init() async throws {
        vault = VaultController(
            keychain: keychain,
            storage: try EncryptedVaultStorage(rootDirectory: folder.appendingPathComponent("vault"))
        )
        _ = try await vault.createIdentity(
            displayName: "CLI", glyph: .user, masterPassword: Self.password, requireBiometry: false
        )
        try bridge.start(vault, at: folder.appendingPathComponent("cli.sock").path)
    }

    func close() {
        bridge.enabled = false
        try? FileManager.default.removeItem(at: folder)
    }

    /// The same vault as another process has it open, as the AutoFill extension does.
    func otherProcess() async throws -> VaultController {
        try await open("vault")
    }

    private func open(_ name: String) async throws -> VaultController {
        let other = VaultController(
            keychain: keychain, storage: try EncryptedVaultStorage(rootDirectory: folder.appendingPathComponent(name))
        )
        #expect(await other.unlockSelectedIdentity(masterPassword: Self.password))
        return other
    }

    /// Makes changes on another device and then on this one, while neither knows of the other.
    /// What it returns brings the versions of the other device here.
    func meanwhile(
        _ there: (VaultController) throws -> Void, _ here: (VaultController) throws -> Void
    ) async throws -> () throws -> Void {
        let files = FileManager.default
        try files.copyItem(at: folder.appendingPathComponent("vault"), to: folder.appendingPathComponent("other"))
        try there(await open("other"))
        try here(vault)
        let objects = "spaces/\(try #require(vault.activeProfile?.spaceIDString))/objects"
        let (from, to) = (folder.appendingPathComponent("other/\(objects)"), folder.appendingPathComponent("vault/\(objects)"))
        return {
            for name in try files.contentsOfDirectory(atPath: from.path) {
                let target = to.appendingPathComponent(name)
                guard !files.fileExists(atPath: target.path) else { continue }
                try files.copyItem(at: from.appendingPathComponent(name), to: target)
            }
        }
    }

    /// Sends a request that must not open a prompt.
    func call(_ op: String, _ params: BrowserJSON, token: String? = nil) async throws -> Reply {
        let reply = try await send(op, params, token: token, answer: cancel)
        #expect(reply.prompt == nil, "\(op) asked for approval")
        return reply
    }

    /// Sends a request and answers the prompt that it opens.
    func ask(
        _ op: String, _ params: BrowserJSON, token: String? = nil, answer: Answer? = nil
    ) async throws -> Reply {
        let reply = try await send(op, params, token: token, answer: answer ?? allow)
        #expect(reply.prompt != nil, "\(op) did not ask for approval")
        return reply
    }

    private func send(_ op: String, _ params: BrowserJSON, token: String?, answer: @escaping Answer) async throws -> Reply {
        var request = params
        request["op"] = op
        request["sessionToken"] = token
        let data = try JSONSerialization.data(withJSONObject: request)
        let user = Task { () -> CLIApprovalPrompt? in
            while !Task.isCancelled {
                if let prompt = bridge.pendingApproval {
                    await answer(prompt)
                    return prompt
                }
                try? await Task.sleep(for: .milliseconds(2))
            }
            return nil
        }
        let reply = await bridge.handleDecryptedRequest(
            data, connectionID: UUID(), isConnected: { self.isConnected }, notifyPending: { _ in }
        )
        user.cancel()
        let json = try #require(JSONSerialization.jsonObject(with: reply) as? BrowserJSON)
        return Reply(prompt: await user.value, json: json)
    }

    func allow(_ prompt: CLIApprovalPrompt) {
        bridge.approvePendingForTesting(grantWindow: false)
    }

    /// As if the command had been interrupted. Unlike a refusal, this starts no pause.
    func cancel(_ prompt: CLIApprovalPrompt) {
        bridge.cancelPending(for: prompt.connectionID)
    }

    func openWindow(allowPlainRead: Bool = true) async throws {
        let reply = try await ask("vault_list", [:]) { [bridge] _ in
            bridge.approvePendingForTesting(grantWindow: true, allowPlainRead: allowPlainRead)
        }
        #expect(reply.error.isEmpty)
    }

    func lease(_ allow: [String], vaults: [UUID] = []) async throws -> String {
        let reply = try await ask("create_session", [
            "name": "bot", "allow": allow, "vaults": vaults.map(\.uuidString)
        ])
        return try #require(reply.data["token"] as? String)
    }

    func item(_ id: UUID) throws -> LoginItem {
        let item = try #require(vault.cliItems(in: CLIItemState.allCases).first { $0.id == id })
        return vault.rehydratePasskeys(in: item)
    }

    /// The item as it is stored, field by field, without what every save writes anew.
    func stored(_ id: UUID) throws -> [String: String] {
        let json = try JSONSerialization.jsonObject(with: JSONEncoder().encode(item(id)))
        var fields = try #require(json as? BrowserJSON)
        for key in ["updatedAtMs", "lastUsedAtMs", "revisionIDBase64", "objectIDHex"] {
            #expect(fields.removeValue(forKey: key) != nil, "\(key)")
        }
        let meta = try #require(fields.removeValue(forKey: "devMeta") as? BrowserJSON)
        return try fields.merging(meta) { first, _ in first }.mapValues {
            String(decoding: try JSONSerialization.data(withJSONObject: [$0], options: .sortedKeys), as: UTF8.self)
        }
    }

    /// A login that holds everything an edit cannot name.
    func fullLogin() throws -> LoginItem {
        let recovery = FieldSection(name: "Recovery", fields: [
            ExtraField(type: .otp, label: "Code", value: "JBSWY3DPEHPK3PXP"),
            ExtraField(type: .password, label: "PIN", value: "SYNTHETIC-PIN"),
        ])
        let passkey = PasskeyRecord(credentialId: "c3ludGhldGlj", rpId: "github.com", privateKeyPkcs8: "c3ludGhldGlj")
        return try vault.saveLoginItem(
            title: "GitHub", domains: ["github.com"], username: "alice", password: "SYNTHETIC-OLD",
            notes: "SYNTHETIC-NOTE", sections: [recovery], passkeys: [passkey]
        )
    }

    var lastAudit: [String] {
        bridge.auditLog.first.map { [$0.actor, $0.targetSummary, $0.outcome] } ?? []
    }
}

@MainActor
@Test func cliEditReachesEveryFieldAndNoOther() async throws {
    let host = try await CLIHost()
    defer { host.close() }
    let extra = [FieldSection(name: "More", fields: [ExtraField(type: .text, label: "Owner", value: "ops")])]
    let meta = DevCredentialMeta(
        provider: "Stripe", endpoint: "us-east-1", envPrefix: "STRIPE", expiresAt: "2030-01-01", scope: "read",
        host: "old.example", port: "2200", sshPrivateKey: "SYNTHETIC-KEY", sshPublicKey: "SYNTHETIC-PUB",
        jumpHost: "jump.example", dbEngine: "PostgreSQL", databaseName: "orders", sslMode: "require", noteFormat: "text"
    )
    var ids: [VaultItemKind: UUID] = [.login: try host.fullLogin().id]
    for kind in [VaultItemKind.apiCredential, .server, .database, .secureNote] {
        ids[kind] = try host.vault.saveLoginItem(
            itemKind: kind, title: kind.rawValue, domains: [], username: "ops", password: "SYNTHETIC",
            notes: "SYNTHETIC-NOTE", devMeta: meta, sections: extra
        ).id
    }

    let edits: [(kind: VaultItemKind, field: String, value: Any)] = [
        (.login, "title", "New name"), (.login, "domains", ["new.example"]), (.login, "username", "bob"),
        (.login, "password", "SYNTHETIC-NEW"), (.login, "notes", "New note"), (.secureNote, "notes", "New note"),
        (.apiCredential, "envPrefix", "NEW"), (.apiCredential, "provider", "Other"),
        (.apiCredential, "endpoint", "eu-west-1"), (.server, "host", "new.example"), (.server, "port", "2222"),
        (.database, "host", "new.example"), (.database, "port", "6432"), (.database, "dbEngine", "MySQL"),
        (.database, "databaseName", "archive"),
    ]
    for (kind, field, value) in edits {
        let id = try #require(ids[kind])
        let before = try host.stored(id)
        let reply = try await host.ask("update_item", ["item": id.uuidString, "set": [field: value]])
        #expect(reply.data["changed"] as? [String] == [field], "\(kind) \(field): \(reply.json)")
        let after = try host.stored(id)
        #expect(Set(before.keys).union(after.keys).filter { before[$0] != after[$0] } == [field], "\(kind) \(field)")
        let saved = String(decoding: try JSONSerialization.data(withJSONObject: [value]), as: UTF8.self)
        #expect(after[field] == saved)
    }
    let login = try host.item(#require(ids[.login]))
    let plan = try RustMigrationCore.planItemEdit(login, set: ["title": "x"], clear: nil)
    #expect(Set(edits.map(\.field)) == Set(Mirror(reflecting: plan.item).children.compactMap(\.label)))
}

@MainActor
@Test func cliEditShowsWhatChangesAndKeepsSecretsOut() async throws {
    let host = try await CLIHost()
    defer { host.close() }
    let before = try host.fullLogin()
    let edit: BrowserJSON = [
        "item": "github", "set": ["username": "alice@corp.example", "password": "SYNTHETIC-NEW"], "clear": ["notes"],
    ]
    let reply = try await host.ask("update_item", edit)
    let prompt = try #require(reply.prompt)
    #expect(prompt.tier == .l3Write && prompt.summaryTitle == kfTr("cli.promptEditTitle"))
    #expect(prompt.targetItems == ["GitHub", "alice"] && prompt.targetVaults == [host.vault.defaultVault?.name])
    #expect(prompt.changes == [
        CLIFieldChange(field: "username", before: "alice", after: "alice@corp.example", secret: false, cleared: false),
        CLIFieldChange(field: "password", before: "", after: "", secret: true, cleared: false),
        CLIFieldChange(field: "notes", before: "", after: "", secret: true, cleared: true),
    ])
    #expect(!prompt.allowWindowOption && prompt.agentName == nil)
    #expect(reply.data["saved"] as? Bool == true)
    #expect(reply.data["changed"] as? [String] == ["username", "password", "notes"])
    #expect(!"\(prompt) \(reply.json)".contains("SYNTHETIC"))
    #expect(host.lastAudit == ["CLI", "GitHub: username, password, notes", "ok"])

    let after = try host.item(before.id)
    #expect(after.password == "SYNTHETIC-NEW" && after.notes.isEmpty)
    #expect(after.passkeys.map(\.privateKeyPkcs8) == ["c3ludGhldGlj"] && after.sections == before.sections)

    // The same password again is only known to be the same once the user has agreed.
    let same = try await host.ask("update_item", ["item": before.id.uuidString, "set": ["password": "SYNTHETIC-NEW"]])
    #expect(same.data["saved"] as? Bool == false)
    #expect(try host.item(before.id).revisionID == after.revisionID)
    #expect(host.lastAudit == ["CLI", "GitHub", "unchanged"])

    // A connection string says more than the fields show. What the new host displaces is kept.
    let orders = try host.vault.saveLoginItem(
        itemKind: .database, title: "Orders", domains: [], username: "dba", password: "SYNTHETIC",
        devMeta: DevCredentialMeta(host: "postgresql://old.example:6432/orders?sslmode=require")
    )
    _ = try await host.ask("update_item", ["item": "Orders", "set": ["host": "new.example"]])
    let moved = try host.item(orders.id)
    #expect([moved.devMeta.host, moved.devMeta.port, moved.devMeta.databaseName] == ["new.example", "6432", "orders"])
    #expect(moved.sections.flatMap(\.fields).contains { $0.value.contains("sslmode=require") })
}

@MainActor
@Test func cliWritesAlwaysAskForApproval() async throws {
    let host = try await CLIHost()
    defer { host.close() }
    let id = try host.fullLogin().id
    let writes: [(op: String, params: BrowserJSON)] = [
        ("update_item", ["item": id.uuidString, "set": ["title": "Taken over"]]),
        ("archive_item", ["item": id.uuidString]),
        ("delete_item", ["item": id.uuidString]),
        ("save_item", ["title": "Planted", "itemKind": "login"]),
    ]
    let reader = try await host.lease(["list", "run", "read", "inject", "totp"])
    for (op, params) in writes + [("restore_item", ["item": id.uuidString])] {
        #expect(try await host.call(op, params, token: reader).error == "scope_denied", "\(op)")
        #expect(host.lastAudit == ["Agent:bot", op == "save_item" ? "Planted" : id.uuidString, "scope_denied"])
    }

    // Neither the right to write nor an open authorization window replaces the prompt.
    let writer = try await host.lease(["write"])
    try await host.openWindow()
    for (op, params) in writes {
        for token in [writer, nil] {
            let reply = try await host.ask(op, params, token: token, answer: host.cancel)
            #expect(reply.error == "approval_denied" && reply.prompt?.tier == .l3Write, "\(op)")
            #expect(reply.prompt?.agentName == token.map { _ in "bot" })
            #expect(host.lastAudit.first == (token == nil ? "CLI" : "Agent:bot") && host.lastAudit.last == "cancelled")
        }
    }
    #expect(host.vault.items.map(\.title) == ["GitHub"])

    // A lease that ends while the prompt is open cannot use the approval.
    let late = try await host.ask("delete_item", ["item": id.uuidString], token: writer) { prompt in
        host.bridge.revokeAllSessions()
        host.allow(prompt)
    }
    #expect(late.error == "session_invalid" && host.lastAudit == ["Agent:bot", "GitHub", "session_invalid"])
    #expect(try !host.item(id).isDeleted)

    // The site already has this account. The log names the attempt.
    let twice = try await host.ask("save_item", [
        "title": "Second", "itemKind": "login", "domains": ["github.com"], "username": "alice",
    ])
    #expect(twice.error == "save_failed" && host.lastAudit == ["CLI", "Second", "save_failed"])
}

@MainActor
@Test func cliApprovalCoversOnlyTheRequestAndTheVersionShown() async throws {
    let host = try await CLIHost()
    defer { host.close() }
    let id = try host.fullLogin().id
    for op in ["update_item", "archive_item", "delete_item"] {
        let params: BrowserJSON = ["item": id.uuidString, "set": ["username": "mallory"]]
        let reply = try await host.ask(op, params) { prompt in
            do {
                let item = try host.item(id)
                _ = try host.vault.saveLoginItem(
                    existingID: id, title: "Renamed before \(op)", domains: item.domains, username: item.username,
                    password: item.password, notes: item.notes, sections: item.sections
                )
            } catch { Issue.record(error) }
            host.allow(prompt)
        }
        #expect(reply.error == "item_changed", "\(op)")
        #expect(host.lastAudit.last == "item_changed")
        let item = try host.item(id)
        #expect(item.title == "Renamed before \(op)" && item.username == "alice" && !item.isArchived && !item.isDeleted)
    }

    // While the user verifies, the request is withdrawn and a worse one takes its place.
    var worse: Task<CLIHost.Reply, any Error>?
    let shown = try await host.ask("archive_item", ["item": id.uuidString]) { prompt in
        let verified = Task { await host.bridge.approvePendingWithMasterPassword(CLIHost.password, for: prompt, grantWindow: false) }
        await Task.yield()
        host.cancel(prompt)
        worse = Task {
            try await host.ask("delete_item", ["item": id.uuidString]) { next in
                #expect(await verified.value != nil && host.bridge.pendingApproval?.id == next.id)
                host.bridge.denyPending(prompt)
                #expect(host.bridge.pendingApproval?.id == next.id)
                host.cancel(next)
            }
        }
        _ = await verified.value
    }
    #expect(shown.error == "approval_denied")
    #expect(try await worse?.value.error == "approval_denied")
    #expect(try !host.item(id).isArchived && !host.item(id).isDeleted)
}

@MainActor
@Test func cliMovesNoOtherVersionOfAnItem() async throws {
    let host = try await CLIHost()
    defer { host.close() }
    let id = try host.fullLogin().id
    let vault = host.vault
    func expectRefusal(_ seen: LoginItem, line: Int = #line) throws {
        let before = try host.item(id)
        for change in [
            { try vault.archiveItem(id, seen: seen) }, { try vault.unarchiveItem(id, seen: seen) },
            { try vault.deleteItem(id, seen: seen) }, { try vault.restoreDeletedItem(id, seen: seen) },
        ] as [() throws -> Void] {
            #expect(throws: VaultActionError.concurrentModification, "line \(line)") { try change() }
        }
        let after = try host.item(id)
        #expect(after.revisionID == before.revisionID && CLIItemState(after) == CLIItemState(before), "line \(line)")
    }
    var seen = try host.item(id)
    _ = try vault.saveLoginItem(existingID: id, title: "Renamed", domains: seen.domains, username: "bob", password: "SYNTHETIC")
    try expectRefusal(seen)
    for change in [{ try vault.archiveItem(id) }, { try vault.unarchiveItem(id) }] as [() throws -> Void] {
        seen = try host.item(id)
        try change()
        try expectRefusal(seen)
    }
    // A version from another device leaves the shown one as it is, but would be merged as well.
    seen = try host.item(id)
    seen.headRevisionIDs.append(Data(repeating: 7, count: 32))
    try expectRefusal(seen)

    seen = try host.item(id)
    try vault.deleteItem(id, seen: seen)
    try expectRefusal(seen)
    try vault.restoreDeletedItem(id, seen: host.item(id))
    #expect(try CLIItemState(host.item(id)) == .active)
}

@MainActor
@Test(arguments: [false, true])
func cliMergesNoVersionDeletedOnAnotherDeviceUnseen(arrivesDuringApproval: Bool) async throws {
    let host = try await CLIHost()
    defer { host.close() }
    let id = try host.fullLogin().id
    func changeAndDelete(_ name: String) -> (VaultController) throws -> Void {
        { vault in
            _ = try vault.saveLoginItem(
                existingID: id, title: "GitHub", domains: ["github.com"], username: name, password: "SYNTHETIC"
            )
            try vault.deleteItem(id)
        }
    }
    let sync = try await host.meanwhile(changeAndDelete("bob"), changeAndDelete("carol"))
    if !arrivesDuringApproval { try sync() }

    let reply = try await host.ask("restore_item", ["item": id.uuidString]) { prompt in
        if arrivesDuringApproval { #expect(throws: Never.self) { try sync() } }
        host.allow(prompt)
    }
    #expect(reply.prompt?.targetItems == ["GitHub", "carol"] && reply.item.string("username") == "carol")
    let versions = try #require(host.vault.conflicts.first).branches
    #expect(versions.map(\.username) == ["carol", "bob"] && versions.map(\.isDeleted) == [false, true])
}

@MainActor
@Test func cliRestoredItemDoesNotConflictWithOneDeletedForGood() async throws {
    let host = try await CLIHost()
    defer { host.close() }
    let id = try host.fullLogin().id
    try await host.meanwhile({ try $0.deleteItem(id); try $0.permanentlyDeleteItem(id) }, { try $0.deleteItem(id) })()
    for op in ["restore_item", "delete_item", "restore_item"] {
        #expect(try await host.ask(op, ["item": id.uuidString]).item.string("username") == "alice", "\(op)")
    }
    #expect(host.vault.conflicts.isEmpty)
}

@MainActor
@Test func cliCanStillChangeAnItemDeletedForGoodOnAnotherDevice() async throws {
    let host = try await CLIHost()
    defer { host.close() }
    let id = try host.fullLogin().id
    try await host.meanwhile({ try $0.deleteItem(id); try $0.permanentlyDeleteItem(id) }, {
        _ = try $0.saveLoginItem(
            existingID: id, title: "GitHub", domains: ["github.com"], username: "bob", password: "SYNTHETIC"
        )
    })()
    for op in ["update_item", "archive_item", "restore_item", "delete_item"] {
        var request: BrowserJSON = ["item": id.uuidString]
        if op == "update_item" { request["set"] = ["username": "carol"] }
        let reply = try await host.ask(op, request)
        #expect(reply.item.string("username") == "carol", "\(op): \(reply.json)")
    }
    #expect(host.vault.conflicts.isEmpty)
    #expect(try host.item(id).headRevisionIDs.count == 1)
}

@MainActor
@Test func cliRequestsWithoutAnAnswerSayWhy() async throws {
    let host = try await CLIHost()
    defer { host.close() }
    let id = try host.fullLogin().id
    host.bridge.approvalTimeoutSeconds = 1
    let late = try await host.ask("delete_item", ["item": id.uuidString]) { _ in }
    #expect(late.error == "approval_timeout" && host.lastAudit == ["CLI", "GitHub, alice", "timeout"])
    host.bridge.approvalTimeoutSeconds = 60
    let interrupted = try await host.ask("delete_item", ["item": id.uuidString], answer: host.cancel)
    #expect(interrupted.error == "approval_denied" && host.lastAudit == ["CLI", "GitHub, alice", "cancelled"])
    let locked = try await host.ask("delete_item", ["item": id.uuidString]) { _ in host.bridge.invalidateAllOnLockOrSleep() }
    #expect(locked.error == "approval_denied" && host.lastAudit == ["CLI", "GitHub, alice", "cancelled"])
    // A command that ends before its prompt opens does not leave one behind.
    host.isConnected = false
    #expect(try await host.call("archive_item", ["item": id.uuidString]).error == "approval_denied")
    #expect(host.bridge.pendingApproval == nil && host.lastAudit == ["CLI", "GitHub, alice", "cancelled"])
    host.isConnected = true
    // Only a refusal makes the next request wait.
    let refused = try await host.ask("delete_item", ["item": id.uuidString], answer: host.bridge.denyPending)
    #expect(refused.error == "approval_denied" && host.lastAudit == ["CLI", "GitHub, alice", "denied"])
    #expect(try await host.call("delete_item", ["item": id.uuidString]).error == "approval_cooldown")
    #expect(try !host.item(id).isDeleted)
}

@MainActor
@Test func cliRequestThatChangesNothingRevealsNothingUnasked() async throws {
    let host = try await CLIHost()
    defer { host.close() }
    _ = try host.fullLogin()
    let probes: [(params: BrowserJSON, answer: String)] = [
        (["item": "Missing", "set": ["title": "x"]], "item_not_found"),
        (["item": "GitHub", "set": ["port": "22"]], "invalid_request"),
        (["item": "GitHub", "set": ["username": "alice"]], ""),
        (["item": "GitHub", "set": ["passkeys": "x"]], "invalid_request"),
        (["item": "GitHub"], "invalid_request"),
    ]
    for (params, answer) in probes {
        let reply = try await host.ask("update_item", params)
        #expect(reply.prompt?.tier == .l0Metadata && reply.prompt?.summaryTitle == kfTr("cli.promptListTitle"))
        #expect(reply.prompt?.targetItems == [params.string("item")] && reply.error == answer)
    }
    // The right to write is not the right to look around.
    let writer = try await host.lease(["write"])
    let editor = try await host.lease(["list", "write"])
    for (params, answer) in probes {
        let reply = try await host.ask("update_item", params, token: writer)
        #expect(reply.prompt?.tier == .l0Metadata && reply.prompt?.agentName == "bot" && reply.error == answer)
        // An answer to an agent opens no window for commands without a lease.
        #expect(reply.prompt?.allowWindowOption == false)
        #expect(try await host.call("update_item", params, token: editor).error == answer)
    }
    // Whoever may list the items gets the answer at once.
    try await host.openWindow()
    for (params, answer) in probes {
        #expect(try await host.call("update_item", params).error == answer)
    }
    #expect(try await host.call("launch_missiles", [:]).error == "unknown_op")
    #expect(try await host.call("item_list", ["state": "purged"]).error == "invalid_request")

    host.vault.lockCurrentSession()
    #expect(try await host.call("delete_item", ["item": "GitHub"]).error == "vault_locked")
}

@MainActor
@Test func cliItemsCanBeArchivedDeletedListedAndRestored() async throws {
    let host = try await CLIHost()
    defer { host.close() }
    let id = try host.fullLogin().id
    let before = try host.stored(id)
    try await host.openWindow()

    func move(_ op: String, to state: String) async throws -> BrowserJSON {
        let reply = try await host.ask(op, ["item": "GitHub"])
        #expect(reply.prompt?.targetItems.first == "GitHub" && reply.prompt?.changes.isEmpty == true)
        #expect(reply.item.string("id") == id.uuidString && reply.item.string("state") == state, "\(op): \(reply.json)")
        #expect(host.lastAudit == ["CLI", "GitHub", "ok"])
        for other in CLIItemState.allCases {
            let listed = try await host.call("item_list", ["state": other.rawValue]).data
            #expect((listed["items"] as? [BrowserJSON])?.count == (other.rawValue == state ? 1 : 0), "\(op): \(other)")
            #expect(listed.string("state") == other.rawValue)
        }
        return reply.item
    }
    let archived = try await move("archive_item", to: "archived")
    #expect(archived["archivedAtMs"] is Int64)
    _ = try await move("restore_item", to: "active")
    _ = try await move("archive_item", to: "archived")
    let deleted = try await move("delete_item", to: "deleted")
    #expect(deleted["daysLeft"] as? Int == 30 && deleted["deletedAtMs"] is Int64)
    _ = try await move("restore_item", to: "active")
    #expect(try host.stored(id) == before)

    // An item in another vault than the named one is not found, which is not a question of permission.
    let other = try host.vault.createVault(name: "Other")
    for name in ["GitHub", id.uuidString] {
        #expect(try await host.call("item_get", ["item": name, "vault": other.name]).error == "item_not_found")
    }

    // A name that is not where the command looks says where it is.
    let misplaced = try await host.call("restore_item", ["item": "GitHub"])
    #expect(misplaced.error == "item_not_found" && misplaced.detail == "'GitHub' is neither archived nor deleted")
    try host.vault.archiveItem(id)
    for op in ["update_item", "item_get"] {
        let reply = try await host.call(op, ["item": "GitHub", "set": ["title": "x"]])
        let hint = "'GitHub' is archived. To bring it back: kfold item restore \(id.uuidString)"
        #expect(reply.error == "item_not_found" && reply.detail == hint)
    }
    // The same name twice is never guessed, whatever state the two items are in.
    _ = try host.vault.saveLoginItem(
        itemKind: .server, title: "GitHub", domains: [], username: "", password: "",
        devMeta: DevCredentialMeta(host: "git.example")
    )
    let ambiguous = try await host.call("delete_item", ["item": "GitHub"])
    let candidates = ambiguous.json["candidates"] as? [BrowserJSON] ?? []
    #expect(ambiguous.error == "ambiguous_reference")
    #expect(Set(candidates.map { $0.string("state") }) == ["active", "archived"])
}

@MainActor
@Test func cliItemsStayInTheVaultsWithinReach() async throws {
    let host = try await CLIHost()
    defer { host.close() }
    let home = try #require(host.vault.defaultVault)
    let work = try host.vault.createVault(name: "Work")
    let gone = try host.vault.createVault(name: "Gone")
    let id = try host.vault.saveLoginItem(
        vaultID: gone.id, title: "GitHub", domains: ["github.com"], username: "alice", password: "SYNTHETIC"
    ).id
    let inWork = try await host.lease(["list", "write"], vaults: [work.id])
    let inGone = try await host.lease(["list", "write"], vaults: [gone.id])
    let inBoth = try await host.lease(["list", "write"], vaults: [gone.id, home.id])
    try host.vault.deleteItem(id)
    try host.vault.deleteVault(id: gone.id, strategy: .deleteItems)

    // An item whose vault is gone comes back in the default one, if the lease reaches that far.
    #expect(try await host.call("restore_item", ["item": id.uuidString], token: inGone).error == "scope_denied")
    let restored = try await host.ask("restore_item", ["item": id.uuidString], token: inBoth)
    #expect(restored.prompt?.targetVaults == [home.name] && restored.item.string("vaultId") == home.id.uuidString)

    let creations: [(vault: String, token: String?, expected: String?)] = [
        ("", inWork, "Work"), ("work", nil, "Work"), ("", nil, home.name), ("Missing", nil, nil), ("", inGone, nil),
    ]
    for (index, creation) in creations.enumerated() {
        let site = "site\(index).example"
        let reply = try await host.ask("save_item", [
            "vault": creation.vault, "title": "New", "itemKind": "login", "domains": [site], "username": "alice",
        ], token: creation.token)
        #expect(reply.prompt?.targetItems == ["New"])
        #expect(reply.prompt?.changes.map { [$0.field, $0.after] } == [
            ["domains", site], ["title", "New"], ["username", "alice"],
        ])
        if let expected = creation.expected {
            #expect(reply.prompt?.targetVaults == [expected] && reply.item.string("vaultName") == expected)
        } else {
            #expect(["vault_not_found", "scope_denied"].contains(reply.error))
        }
    }
    #expect(host.vault.items.count == 4)
}

@MainActor
@Test func cliNewItemIsSavedAsItWasShownOrNotAtAll() async throws {
    let host = try await CLIHost()
    defer { host.close() }
    // Refused at once, whatever the vault holds.
    let refused: [BrowserJSON] = [
        ["title": String(repeating: "x", count: 2000)], ["username": "a\nb"], ["devMeta": ["host": "evil.example"]],
        ["domains": ["not a site"]], ["itemKind": "server", "devMeta": ["jumpHost": "evil.example"]],
    ]
    for wrong in refused {
        let request = ["title": "New", "itemKind": "login"].merging(wrong) { $1 }
        #expect(try await host.call("save_item", request).error == "invalid_request")
    }

    let one = try await host.ask("save_item", [
        "itemKind": "login", "title": "New", "domains": [String](), "domain": "https://github.com@one.example/",
        "password": "SYNTHETIC", "notes": "SYNTHETIC",
    ])
    #expect(one.prompt?.changes == [
        CLIFieldChange(field: "domains", before: "", after: "one.example", secret: false, cleared: false),
        CLIFieldChange(field: "title", before: "", after: "New", secret: false, cleared: false),
        CLIFieldChange(field: "password", before: "", after: "", secret: true, cleared: false),
        CLIFieldChange(field: "notes", before: "", after: "", secret: true, cleared: false),
    ])
    let two = try await host.ask("save_item", [
        "itemKind": "login", "title": "Two", "domain": "ignored.example", "domains": ["two.example"],
    ])
    #expect(two.prompt?.changes.map(\.after) == ["two.example", "Two"])
    #expect(Set(host.vault.items.map(\.domains)) == [["one.example"], ["two.example"]])
}

@MainActor
@Test func cliPromptShowsWhatIsGrantedAndNothingElse() async throws {
    let host = try await CLIHost()
    defer { host.close() }
    let id = try host.fullLogin().id
    let asked: BrowserJSON = ["allow": [" READ ", "list", "everything\n\n\n"], "ttlSec": 9_999_999, "name": " bot "]
    let granted = try await host.ask("create_session", asked)
    let prompt = try #require(granted.prompt)
    #expect(prompt.proposedCapabilities == ["list", "read"])
    #expect(prompt.proposedSessionName == "bot" && prompt.proposedTTLSeconds == 86_400)
    #expect(granted.data["capabilities"] as? [String] == ["list", "read"] && granted.data.string("name") == "bot")
    let usual = try await host.ask("create_session", [:])
    #expect(usual.prompt?.proposedCapabilities == ["list", "run"] && usual.prompt?.proposedTTLSeconds == 1800)

    // Other commands cannot fill the prompt with it, nor with a command that they do not run.
    let more: BrowserJSON = [
        "item": id.uuidString, "set": ["username": "bob"], "command": "git push", "clientContext": ["command": "git push"],
    ]
    for (op, purpose, shown) in [("update_item", "run", nil), ("resolve_refs", "read", nil), ("resolve_refs", "run", "git push")] {
        let other = try await host.ask(op, asked.merging(more) { $1 }.merging(["purpose": purpose]) { $1 })
        #expect(other.prompt?.proposedCapabilities == [] && other.prompt?.proposedTTLSeconds == nil)
        #expect(other.prompt?.proposedSessionName == nil && other.prompt?.commandPreview == shown, "\(op) \(purpose)")
    }
}

@MainActor
@Test func cliShowsNotesOnlyWithRevealAndApproval() async throws {
    let host = try await CLIHost()
    defer { host.close() }
    let agent = try await host.lease(["list"])
    var meta = DevCredentialMeta()
    meta.host = "box.example"
    let kinds: [VaultItemKind] = [.login, .apiCredential, .server, .database, .secureNote]
    for (kind, note) in kinds.map({ ($0, "SYNTHETIC-NOTE") }) + [(.login, "")] {
        let id = try host.vault.saveLoginItem(
            itemKind: kind, title: kind.rawValue, domains: [], username: "ops", password: "SYNTHETIC", notes: note, devMeta: meta
        ).id.uuidString
        // Listing is all that this agent may do, and nobody is asked.
        let listed = try await host.call("item_get", ["item": id], token: agent)
        #expect(listed.data.string("notes") == (note.isEmpty ? "" : "[REDACTED]"), "\(kind)")
        #expect(!"\(listed.json)".contains("SYNTHETIC-NOTE"), "\(kind)")
        #expect(try await host.call("item_get", ["item": id, "reveal": true], token: agent).error == "scope_denied", "\(kind)")
        // Nor does the list tell it. The detail has all that the list tells.
        let list = try await host.call("item_list", [:], token: agent)
        #expect(!"\(list.json)".contains("SYNTHETIC-NOTE"), "\(kind)")
        let entry = try #require((list.data["items"] as? [BrowserJSON])?.first { $0.string("id") == id })
        for (key, value) in entry {
            #expect(listed.data[key] as? NSObject == value as? NSObject, "\(kind) \(key)")
        }

        let read = try await host.ask("item_get", ["item": id, "reveal": true])
        #expect(!"\(read.prompt as Any)".contains("SYNTHETIC-NOTE"), "\(kind)")
        #expect(read.data.string("notes") == note, "\(kind)")
    }
    // What stands for it is not saved over it, as by a script that adds a line to what it read.
    let editor = try await host.lease(["list", "write"])
    let read = try await host.call("item_get", ["item": "server"], token: editor)
    for field in ["notes", "password"] {
        let set = [field: read.data.string(field) + "\nmore"]
        let edit = try await host.call("update_item", ["item": "server", "set": set], token: editor)
        #expect(edit.error == "invalid_request", "\(field)")
    }
    // A window for other requests does not cover it.
    try await host.openWindow(allowPlainRead: false)
    let refused = try await host.ask("item_get", ["item": "secureNote", "reveal": true], answer: host.cancel)
    #expect(refused.error == "approval_denied" && refused.data.isEmpty)
}

@MainActor
@Test func cliTreatsAPasswordInAnAddressAsASecret() async throws {
    let host = try await CLIHost()
    defer { host.close() }
    var meta = DevCredentialMeta()
    meta.endpoint = "https://alice:HUNTER2@api.example/v1"
    let id = try host.vault.saveLoginItem(
        itemKind: .apiCredential, title: "API", domains: [], username: "", password: "SYNTHETIC", devMeta: meta,
        sections: [FieldSection(fields: [
            ExtraField(type: .url, label: "Console", value: "https://alice:HUNTER2@console.example"),
            ExtraField(type: .url, label: "Docs", value: "https://docs.example/@alice"),
        ])]
    ).id
    let read = try await host.ask("item_get", ["item": id.uuidString])
    #expect(!"\(read.prompt as Any) \(read.json)".contains("HUNTER2"))
    #expect((read.data["devMeta"] as? BrowserJSON)?.string("endpoint") == "[REDACTED]")
    let fields = (read.data["sections"] as? [BrowserJSON] ?? []).flatMap { $0["fields"] as? [BrowserJSON] ?? [] }
    #expect(fields.map { $0.string("value") } == ["[REDACTED]", "https://docs.example/@alice"])
    let revealed = try await host.ask("item_get", ["item": id.uuidString, "reveal": true])
    #expect((revealed.data["devMeta"] as? BrowserJSON)?.string("endpoint") == meta.endpoint)
    // The command line used to accept such a host for a new item.
    var box = DevCredentialMeta()
    box.host = "root:HUNTER2@box.example"
    let server = try host.vault.saveLoginItem(
        itemKind: .server, title: "Box", domains: [], username: "", password: "", devMeta: box
    ).id
    let address = try await host.ask("item_get", ["item": server.uuidString])
    #expect((address.data["devMeta"] as? BrowserJSON)?.string("host") == "[REDACTED]")
    #expect(address.data.string("subtitle") == "box.example")
    #expect(!"\(address.prompt as Any) \(address.json)".contains("HUNTER2"))

    let edit = try await host.ask(
        "update_item", ["item": id.uuidString, "set": ["endpoint": "https://api.example/v1"]], answer: host.cancel
    )
    #expect(edit.prompt?.changes.first?.before == "https://…@api.example/v1")
    #expect(!"\(edit.prompt as Any) \(host.lastAudit)".contains("HUNTER2") && edit.error == "approval_denied")
}

@MainActor
@Test func cliLeavesVersionsThatConflictToTheApp() async throws {
    let host = try await CLIHost()
    defer { host.close() }
    let id = try host.fullLogin().id
    // A version from another device arrives while the prompt is open.
    let late = try await host.ask("delete_item", ["item": id.uuidString]) { prompt in
        host.vault.triggerConcurrentConflictDemo()
        host.allow(prompt)
    }
    #expect(late.prompt?.tier == .l3Write && late.error == "item_changed")
    #expect(host.vault.conflicts.map(\.branches.count) == [2])
    for op in ["archive_item", "delete_item"] {
        let reply = try await host.ask(op, ["item": id.uuidString])
        #expect(reply.prompt?.tier == .l0Metadata && reply.error == "desktop_only", "\(op)")
    }
    // An edit continues the version it shows. The other one stays for the user to choose.
    let edit = try await host.ask("update_item", ["item": id.uuidString, "set": ["username": "bob"]])
    #expect(edit.error.isEmpty && host.vault.conflicts.map(\.branches.count) == [2])
    #expect(try host.item(id).username == "bob")

    try host.vault.archiveItem(id)
    try host.vault.unarchiveItem(id)
    #expect(host.vault.conflicts.isEmpty)
    #expect(try await host.ask("archive_item", ["item": id.uuidString]).error.isEmpty)
}

@MainActor
@Test func cliEditLeavesTheSpacesAroundOtherTextAlone() async throws {
    let host = try await CLIHost()
    defer { host.close() }
    let hold = try #require(host.vault.beginExclusiveImport())
    let imported = host.vault.asExclusiveImport(hold) {
        Result { try host.vault.saveLoginItem(
            title: " GitHub ", domains: ["github.com"], username: " alice ", password: "SYNTHETIC-OLD", notes: "\n  one\n"
        ) }
    }
    host.vault.endExclusiveImport(hold)
    let id = try #require(imported).get().id
    let edit = try await host.ask("update_item", ["item": id.uuidString, "set": ["password": "SYNTHETIC-NEW"]])
    #expect(edit.data["changed"] as? [String] == ["password"])
    let after = try host.item(id)
    #expect([after.title, after.username, after.notes, after.password] == [" GitHub ", " alice ", "\n  one\n", "SYNTHETIC-NEW"])
    // It is still the same account.
    func login(_ user: String) -> BrowserJSON {
        ["itemKind": "login", "title": "Again", "domains": ["github.com"], "username": user]
    }
    #expect(try await host.ask("save_item", login("alice")).error == "save_failed")
    #expect(try await host.ask("save_item", login("carol")).error == "")
    #expect(try await host.ask("update_item", ["item": "Again", "set": ["username": "alice"]]).error == "save_failed")
    // Text that the edit does name is saved as the app saves it.
    _ = try await host.ask("update_item", ["item": id.uuidString, "set": ["username": " bob "]])
    #expect(try host.item(id).username == "bob")
}

@MainActor
@Test func cliPromptDescribesWhatAnotherProcessStored() async throws {
    let host = try await CLIHost()
    defer { host.close() }
    let id = try host.fullLogin().id
    let other = try await host.otherProcess()
    let item = try #require(other.items.first { $0.id == id })
    _ = try other.saveLoginItem(
        existingID: id, title: "Renamed", domains: item.domains, username: item.username,
        password: item.password, notes: item.notes, sections: item.sections
    )
    let reply = try await host.ask("delete_item", ["item": "Renamed"])
    #expect(reply.prompt?.targetItems.first == "Renamed" && reply.error.isEmpty)
    #expect(try host.item(id).isDeleted)
}

@MainActor
@Test func cliPromptNamesWhatTheRequestGivesAsAnID() async throws {
    let host = try await CLIHost()
    defer { host.close() }
    let item = try host.fullLogin()
    let home = try #require(host.vault.defaultVault)
    let (id, vault) = (item.id.uuidString, home.id.uuidString)
    let requests: [(op: String, params: BrowserJSON, shown: String)] = [
        ("item_get", ["item": id, "reveal": true], "GitHub · alice"),
        ("item_get", ["item": "github", "vault": vault, "reveal": true], "GitHub"),
        ("totp", ["item": id, "vault": home.name], "GitHub · alice"),
        ("resolve_refs", ["purpose": "read", "refs": ["kfold://\(vault)/\(id)/password"]], "GitHub · alice · password"),
        ("resolve_refs", ["purpose": "read", "refs": ["kfold://\(home.name)/GitHub/password"]], "GitHub · password"),
        ("resolve_refs", ["purpose": "run", "itemEnvs": [["item": id]]], "GitHub · alice"),
        ("create_session", ["vaults": [vault], "items": [id]], "GitHub · alice"),
        // Nothing would change, so this asks for no more than a list does.
        ("update_item", ["item": id, "set": ["username": "alice"]], "GitHub · alice"),
    ]
    for (op, params, shown) in requests {
        let reply = try await host.ask(op, params)
        #expect(reply.error.isEmpty, "\(op): \(reply.error)")
        #expect(reply.prompt?.targetVaults == [home.name] && reply.prompt?.targetItems == [shown], "\(op)")
    }

    // A list names the vaults that it covers.
    _ = try host.vault.createVault(name: "Other")
    #expect(try await host.ask("item_list", [:]).prompt?.targetVaults == [home.name, "Other"])
    let inOther = try await host.ask("item_list", ["vault": "other"])
    #expect(inOther.prompt?.targetVaults == ["Other"] && inOther.prompt?.targetItems == [])

    // What cannot be looked up is shown as typed.
    let missing = try await host.ask("item_get", ["item": "Missing", "vault": "Work"])
    #expect(missing.prompt?.targetVaults == ["Work"] && missing.prompt?.targetItems == ["Missing"])
    #expect(missing.error == "vault_not_found")
    host.vault.lockCurrentSession()
    let locked = try await host.ask("item_get", ["item": id, "reveal": true]) { [host] in host.cancel($0) }
    #expect(locked.prompt?.targetVaults == [] && locked.prompt?.targetItems == [id])
}

@MainActor
@Test func cliReferencesLeadBackToTheField() async throws {
    let host = try await CLIHost()
    defer { host.close() }
    for name in ["A/B 100%", "{{tpl}} #1", "say \"hi\" \\ $HOME `id` !", "个人 GitHub"] {
        let item = try host.vault.saveLoginItem(
            title: name, domains: [], username: "", password: "SYNTHETIC",
            sections: [FieldSection(name: name, fields: [ExtraField(type: .text, label: name, value: "found")])]
        )
        let references = try #require(host.vault.cliItemDetailJSON(item, reveal: false)["references"] as? [BrowserJSON])
        let raw = try #require(references.first { $0.string("field") == name }).string("uri")
        #expect(!raw.contains { "#\"$`{}! \\".contains($0) }, "\(raw)")
        let parsed = try CLISecretRef.parse(raw)
        #expect([parsed.item, parsed.section, parsed.field] == [name, name, name])
        #expect(try host.vault.cliResolveFieldValue(ref: parsed, item: item) == "found")
    }
}
#endif
