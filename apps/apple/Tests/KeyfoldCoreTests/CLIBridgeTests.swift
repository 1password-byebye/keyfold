#if os(macOS)
import Foundation
import Testing
@testable import KeyfoldCore

/// End-to-end security & interoperability tests verifying the real compiled Rust `kfold` CLI
/// speaking `KFCLI1` (ECDH P-256 + HKDF-SHA-256 + AES-256-GCM) against macOS `MacCLIBridge`.
@MainActor
@Test func macCLIBridgeRealBinaryRoundTripAndSecurityInvariants() async throws {
    let repoRoot = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent() // KeyfoldCoreTests
        .deletingLastPathComponent() // Tests
        .deletingLastPathComponent() // apple
        .deletingLastPathComponent() // apps
        .deletingLastPathComponent() // repo root
    let kfBinary = repoRoot.appendingPathComponent("core/target/debug/kfold")
    try #require(
        FileManager.default.isExecutableFile(atPath: kfBinary.path),
        "Build core/target/debug/kfold first (`cd core && cargo build --offline -p keyfold-cli --bin kfold`)"
    )

    let tmpRoot = URL(fileURLWithPath: "/tmp/kfcli-" + UUID().uuidString.prefix(8))
    try FileManager.default.createDirectory(at: tmpRoot, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tmpRoot) }

    let masterPw = "kf-cli-master-test-2026!"
    let vault = VaultController(
        keychain: InMemoryKeychainStore(),
        storage: try EncryptedVaultStorage(rootDirectory: tmpRoot.appendingPathComponent("vault"))
    )
    _ = try await vault.createIdentity(
        displayName: "Dev Mac",
        glyph: .work,
        masterPassword: masterPw,
        requireBiometry: false
    )

    let personalVault = try #require(vault.defaultVault)
    let agentVault = try vault.createVault(
        name: "Agent-Dev",
        icon: .server,
        color: .emerald,
        notes: "Scoped agent secrets",
        markAsDefault: false
    )

    let stripeSecret = "sk_test_keyfold_98765432"
    _ = try vault.saveLoginItem(
        vaultID: agentVault.id,
        itemKind: .apiCredential,
        title: "Stripe Test",
        domain: "api.stripe.com",
        username: "pk_test_1234",
        password: stripeSecret,
        notes: "stripe staging key",
        devMeta: DevCredentialMeta(provider: "Stripe", endpoint: "us-east-1", envPrefix: "STRIPE")
    )
    _ = try vault.saveLoginItem(
        vaultID: agentVault.id,
        itemKind: .database,
        title: "Staging PG",
        domain: "",
        username: "appuser",
        password: "pg-secret-password-99",
        devMeta: DevCredentialMeta(host: "db.internal", port: "5432", dbEngine: "PostgreSQL", databaseName: "appdb", sslMode: "require")
    )
    _ = try vault.saveLoginItem(
        vaultID: personalVault.id,
        itemKind: .login,
        title: "Bank",
        domain: "bank.example",
        username: "alice",
        password: "super-private-bank-pw"
    )
    // Duplicate title across vaults for fail-closed ambiguity check
    _ = try vault.saveLoginItem(
        vaultID: personalVault.id,
        itemKind: .login,
        title: "DupItem",
        domain: "a.example",
        username: "u1",
        password: "p1"
    )
    _ = try vault.saveLoginItem(
        vaultID: agentVault.id,
        itemKind: .apiCredential,
        title: "DupItem",
        domain: "b.example",
        username: "u2",
        password: "p2"
    )

    // Lock vault initially to test locked-state on-demand unlock + approve!
    vault.lockCurrentSession()
    #expect(!vault.isUnlocked)

    let sockPath = tmpRoot.appendingPathComponent("kf-cli.sock").path
    let bridge = MacCLIBridge(useUserDefaults: false)
    try bridge.start(vault, at: sockPath)
    defer { bridge.enabled = false }

    struct CLIOutput: Sendable {
        let exitCode: Int32
        let stdout: String
        let stderr: String
    }

    func runKF(
        _ args: [String],
        extraEnv: [String: String] = [:],
        onPrompt: (@MainActor (CLIApprovalPrompt) async -> Void)? = nil
    ) async throws -> CLIOutput {
        let proc = Process()
        proc.executableURL = kfBinary
        proc.arguments = ["--endpoint", sockPath] + args
        var env = ProcessInfo.processInfo.environment
        env.removeValue(forKey: "KEYFOLD_SESSION")
        for (k, v) in extraEnv { env[k] = v }
        proc.environment = env

        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        try proc.run()

        let deadline = ContinuousClock.now.advanced(by: .seconds(15))
        var handledPromptID: UUID?
        while proc.isRunning && ContinuousClock.now < deadline {
            if let prompt = bridge.pendingApproval, prompt.id != handledPromptID {
                handledPromptID = prompt.id
                if let onPrompt {
                    await onPrompt(prompt)
                }
            }
            try await Task.sleep(for: .milliseconds(25))
        }
        if proc.isRunning {
            proc.terminate()
        }
        proc.waitUntilExit()
        let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
        let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
        return CLIOutput(
            exitCode: proc.terminationStatus,
            stdout: String(data: outData, encoding: .utf8) ?? "",
            stderr: String(data: errData, encoding: .utf8) ?? ""
        )
    }

    // 1. `kfold status --json` works cleanly while locked without triggering an approval popup.
    let stLocked = try await runKF(["--json", "status"])
    #expect(stLocked.exitCode == 0)
    #expect(stLocked.stdout.contains("\"unlocked\":false"))
    #expect(bridge.pendingApproval == nil)

    // 2. Locked-vault on-demand unlock + approve via Master Password (wrong pw rejected, right pw unlocks & succeeds).
    let listOut = try await runKF(["--json", "item", "list", "--vault", "Agent-Dev"]) { prompt in
        #expect(prompt.isVaultLocked)
        let badErr = await bridge.approvePendingWithMasterPassword("wrong-pw", for: prompt, grantWindow: true)
        #expect(badErr != nil)
        #expect(bridge.pendingApproval != nil)
        let okErr = await bridge.approvePendingWithMasterPassword(masterPw, for: prompt, grantWindow: true)
        #expect(okErr == nil)
    }
    #expect(listOut.exitCode == 0)
    #expect(vault.isUnlocked)
    #expect(listOut.stderr.contains("Waiting for Touch ID / password approval"))
    #expect(listOut.stdout.contains("Stripe Test"))
    #expect(!listOut.stdout.contains(stripeSecret))
    #expect(!listOut.stdout.contains("Bank"))

    // 3. Inside interactive auth window, `kfold item get` succeeds with ZERO popup and REDACTS password and notes by default!
    let getRedacted = try await runKF(["--json", "item", "get", "Stripe Test", "--vault", "Agent-Dev"])
    #expect(getRedacted.exitCode == 0)
    #expect(getRedacted.stdout.contains("[REDACTED]"))
    #expect(getRedacted.stdout.contains("kfold://Agent-Dev/Stripe%20Test/secret_key"))
    #expect(!getRedacted.stdout.contains(stripeSecret))
    #expect(!getRedacted.stdout.contains("stripe staging key"))
    let getRevealed = try await runKF(["--json", "item", "get", "Stripe Test", "--vault", "Agent-Dev", "--reveal"]) { _ in
        bridge.approvePendingForTesting(grantWindow: false)
    }
    #expect(getRevealed.stdout.contains("stripe staging key"))

    // An approved command counts as use of the vault. `status` needs no approval and does not.
    vault.lastActive = .now - .seconds(200)
    _ = try await runKF(["--json", "status"])
    #expect(vault.lastActive.duration(to: .now) >= .seconds(200))
    _ = try await runKF(["--json", "item", "get", "Stripe Test", "--vault", "Agent-Dev"])
    #expect(vault.lastActive.duration(to: .now) < .seconds(100))

    let dbCreate = try await runKF([
        "--json", "item", "create", "--kind", "db", "--title", "LiteralDB",
        "--host", "db.example", "--database", "Sales%20Europe", "--vault", "Agent-Dev"
    ]) { prompt in
        let err = await bridge.approvePendingWithMasterPassword(masterPw, for: prompt, grantWindow: true)
        #expect(err == nil)
    }
    try #require(dbCreate.exitCode == 0, "\(dbCreate.stderr)")
    let dbGet = try await runKF(["--json", "item", "get", "LiteralDB", "--vault", "Agent-Dev"])
    #expect(dbGet.stdout.contains("Sales%20Europe"))
    let dbRead = try await runKF(["read", "kfold://Agent-Dev/LiteralDB/database_name"]) { _ in
        bridge.approvePendingForTesting(grantWindow: false)
    }
    #expect(dbRead.stdout.trimmingCharacters(in: .newlines) == "Sales%20Europe")
    let dsn = try await runKF(["read", "kfold://Agent-Dev/LiteralDB/dsn"]) { _ in
        bridge.approvePendingForTesting(grantWindow: false)
    }
    #expect(dsn.stdout.trimmingCharacters(in: .newlines).hasSuffix("/Sales%2520Europe"))

    var connection = try #require(vault.items.first { $0.title == "LiteralDB" })
    connection.devMeta = DevCredentialMeta(host: "db.example", port: "1521", dbEngine: "Oracle")
    let unknown = try #require(vault.cliItemDetailJSON(connection, reveal: false)["devMeta"] as? BrowserJSON)
    #expect(unknown["dbEngine"] as? String == "Oracle")
    #expect(unknown["dbScheme"] as? String == "")
    #expect(try vault.cliBuildDatabaseDSN(item: connection).hasPrefix("postgresql://"))
    connection.devMeta = DevCredentialMeta(host: "postgresql://db1.example:5432,db2.example:5433/Orders", dbEngine: "MySQL")
    #expect(throws: CLIError.self) { try vault.cliBuildDatabaseDSN(item: connection) }
    let conflicted = vault.cliBuildItemEnvMap(item: connection)
    #expect(conflicted["DATABASE_URL"] == nil && conflicted["DB_HOST"] == nil)
    for (host, port, scheme, expectedHost, expectedPort) in [
        ("mongodb+srv://cluster.example/Analytics", "27018", "mongodb+srv", "cluster.example", ""),
        ("rediss://cache.example:6380/2", "", "rediss", "cache.example", "6380")
    ] {
        connection.devMeta = DevCredentialMeta(host: host, port: port)
        let detail = vault.cliItemDetailJSON(connection, reveal: false)
        let meta = try #require(detail["devMeta"] as? BrowserJSON)
        #expect(meta["host"] as? String == expectedHost)
        #expect(meta["port"] as? String == expectedPort)
        #expect(meta["dbScheme"] as? String == scheme)
    }

    // 3b. Edit, delete, list and bring back an item. The open window covers the lists and no write.
    let literalID = connection.id.uuidString
    var asked: [String] = []
    func change(_ args: [String]) async throws -> String {
        let out = try await runKF(["item"] + args) { prompt in
            asked.append(prompt.operation)
            bridge.approvePendingForTesting(grantWindow: false)
        }
        #expect(out.exitCode == 0, "\(args): \(out.stderr)")
        return out.stdout
    }
    let edited = try await change(["edit", "LiteralDB", "--title", "Orders", "--host", "new.example", "--clear", "database"])
    #expect(edited == "Updated item 'Orders' (\(literalID)): title, host, database\n")
    #expect(try await change(["delete", "orders"]).contains("kfold item restore \(literalID)"))
    let gone = try await runKF(["item", "get", "Orders"])
    #expect(gone.exitCode != 0 && gone.stderr.contains("'Orders' is in Recently Deleted"))
    #expect(try await runKF(["item", "list", "--deleted"]).stdout.contains("\tOrders\t"))
    _ = try await change(["restore", literalID])
    _ = try await change(["archive", "Orders"])
    #expect(try await runKF(["--json", "item", "list", "--archived"]).stdout.contains(literalID))
    #expect(asked == ["update_item", "delete_item", "restore_item", "archive_item"])

    // An interrupted command takes its prompt along.
    func waitUntil(_ done: () -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(15))
        while !done(), .now < deadline { try await Task.sleep(for: .milliseconds(25)) }
    }
    let interrupted = Process()
    interrupted.executableURL = kfBinary
    interrupted.arguments = ["--endpoint", sockPath, "item", "delete", "Bank"]
    interrupted.standardError = FileHandle.nullDevice
    try interrupted.run()
    try await waitUntil { bridge.pendingApproval != nil }
    interrupted.terminate()
    try await waitUntil { bridge.auditLog.first?.outcome == "cancelled" }
    #expect(bridge.pendingApproval == nil && bridge.auditLog.first?.targetSummary == "Bank, alice")

    // 4. Fail-closed ambiguity rejection when two vaults share an item title.
    let ambig = try await runKF(["--json", "item", "get", "DupItem"])
    #expect(ambig.exitCode != 0)
    #expect(ambig.stdout.contains("ambiguous_reference"))
    #expect(ambig.stdout.contains("candidates"))

    // 5. `kfold run` injects secret into child env AND scrubs leaked raw + base64 secret from stdout!
    let runOut = try await runKF(
        ["run", "--", "/bin/sh", "-c", "printf 'raw=%s len=%d\\n' \"$STRIPE_KEY\" \"${#STRIPE_KEY}\""],
        extraEnv: ["STRIPE_KEY": "kfold://Agent-Dev/Stripe%20Test/secret_key"]
    )
    #expect(runOut.exitCode == 0)
    #expect(runOut.stdout.contains("raw=<concealed by keyfold>"))
    #expect(runOut.stdout.contains("len=\(stripeSecret.count)"))
    #expect(!runOut.stdout.contains(stripeSecret))

    // 6. Mint scoped Agent lease (`list,run` only, vault `Agent-Dev` only, command `sh` only) — ALWAYS prompts!
    let authOut = try await runKF([
        "--json", "auth",
        "--name", "Codex-Worker",
        "--vault", "Agent-Dev",
        "--allow", "list,run",
        "--allow-cmd", "sh",
        "--ttl", "15m",
    ]) { prompt in
        #expect(prompt.operation == "create_session")
        #expect(prompt.proposedSessionName == "Codex-Worker")
        let err = await bridge.approvePendingWithMasterPassword(masterPw, for: prompt, grantWindow: false)
        #expect(err == nil)
    }
    #expect(authOut.exitCode == 0)
    let authJSON = try #require(
        JSONSerialization.jsonObject(with: Data(authOut.stdout.utf8)) as? [String: Any]
    )
    let sessionToken = try #require(authJSON["token"] as? String)
    #expect(sessionToken.hasPrefix("kfs_"))

    // 7. Scoped Agent lease enforcement:
    // 7a. Allowed: `kfold run -- /bin/sh` against Agent-Dev works with ZERO popup & strips KEYFOLD_SESSION from child!
    let agentRun = try await runKF(
        ["run", "--item", "Agent-Dev/Stripe Test", "--", "/bin/sh", "-c", "printf 'ak=%s sk=%s sess=%s\\n' \"$STRIPE_ACCESS_KEY_ID\" \"$STRIPE_SECRET_ACCESS_KEY\" \"$KEYFOLD_SESSION\""],
        extraEnv: ["KEYFOLD_SESSION": sessionToken]
    )
    #expect(agentRun.exitCode == 0)
    #expect(agentRun.stdout.contains("sk=<concealed by keyfold>"))
    #expect(agentRun.stdout.contains("sess=\n"))
    #expect(!agentRun.stdout.contains(stripeSecret))
    #expect(!agentRun.stdout.contains(sessionToken))

    // 7b. Blocked: Agent cannot bare-read plaintext (`scope_denied`)!
    let agentReadDenied = try await runKF(
        ["--json", "read", "kfold://Agent-Dev/Stripe%20Test/secret_key"],
        extraEnv: ["KEYFOLD_SESSION": sessionToken]
    )
    #expect(agentReadDenied.exitCode != 0)
    #expect(agentReadDenied.stdout.contains("scope_denied"))
    #expect(!agentReadDenied.stdout.contains(stripeSecret))

    // 7c. Blocked: Agent cannot access Personal vault (`scope_denied`)!
    let agentPersonalDenied = try await runKF(
        ["--json", "item", "list", "--vault", personalVault.name],
        extraEnv: ["KEYFOLD_SESSION": sessionToken]
    )
    #expect(agentPersonalDenied.exitCode != 0)
    #expect(agentPersonalDenied.stdout.contains("scope_denied"))

    // 7d. Blocked: Agent cannot run disallowed command (`/bin/echo`)!
    let agentCmdDenied = try await runKF(
        ["--json", "run", "--item", "Agent-Dev/Staging PG", "--", "/bin/echo", "nope"],
        extraEnv: ["KEYFOLD_SESSION": sessionToken]
    )
    #expect(agentCmdDenied.exitCode != 0)
    #expect(agentCmdDenied.stdout.contains("scope_denied"))

    // 7e. Blocked: Agent cannot mint a nested lease from inside KEYFOLD_SESSION!
    let agentEscalation = try await runKF(
        ["--json", "auth", "--name", "Escalated", "--allow", "read"],
        extraEnv: ["KEYFOLD_SESSION": sessionToken]
    )
    #expect(agentEscalation.exitCode != 0)
    #expect(agentEscalation.stdout.contains("scope_denied"))

    // 8. Denial cooldown on L2 `kfold read` (alwaysConfirmSecretRead == true).
    let readDenied = try await runKF(["--json", "read", "kfold://Agent-Dev/Staging%20PG/dsn"]) { prompt in
        bridge.denyPending(prompt)
    }
    #expect(readDenied.exitCode != 0)
    #expect(readDenied.stdout.contains("approval_denied"))

    let readCooldown = try await runKF(["--json", "read", "kfold://Agent-Dev/Staging%20PG/dsn"])
    #expect(readCooldown.exitCode != 0)
    #expect(readCooldown.stdout.contains("approval_cooldown"))

    // 9. `kfold lock` wipes vault and invalidates all active Agent leases immediately.
    let lockOut = try await runKF(["--json", "lock"])
    #expect(lockOut.exitCode == 0)
    #expect(!vault.isUnlocked)
    #expect(bridge.activeSessions.isEmpty)

    let afterLock = try await runKF(
        ["--json", "item", "list"],
        extraEnv: ["KEYFOLD_SESSION": sessionToken]
    )
    #expect(afterLock.exitCode != 0)
    #expect(afterLock.stdout.contains("session_invalid"))

    // 10. Audit log recorded activity and NEVER stores plaintext secrets.
    #expect(!bridge.auditLog.isEmpty)
    for entry in bridge.auditLog {
        #expect(!entry.targetSummary.contains(stripeSecret))
        #expect(!entry.targetSummary.contains("pg-secret-password-99"))
        #expect(!entry.targetSummary.contains(sessionToken))
    }
}
#endif
