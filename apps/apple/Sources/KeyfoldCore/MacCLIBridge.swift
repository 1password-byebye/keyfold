#if os(macOS)
import AppKit
import Combine
import CryptoKit
import Foundation
import LocalAuthentication

/// Sensitivity tier governing on-demand biometric / master-password approval and Agent lease rules.
public enum CLIOperationTier: String, Sendable {
    case l0Metadata = "L0"
    case l1RunInject = "L1"
    case l2SecretRead = "L2"
    case l3Write = "L3"
}

/// Active in-memory CLI or Agent session/lease. Wiped immediately on lock, sleep, identity switch, or revoke.
public struct CLISessionSnapshot: Identifiable, Sendable, Equatable {
    public let id: String
    public let name: String
    public let kind: String // "interactive" or "agent"
    public let vaultSummary: String
    public let capabilities: [String]
    public let allowedCommands: [String]
    public let createdAt: Date
    public let expiresAt: Date
    public let useCount: Int
}

/// Zero-plaintext local audit log entry recording CLI / Agent access activity.
public struct CLIAuditEntry: Identifiable, Sendable, Equatable {
    public let id: UUID
    public let timestamp: Date
    public let actor: String
    public let operation: String
    public let targetSummary: String
    public let outcome: String
}

/// Pending on-demand human approval request presented in the Keyfold Desktop UI.
public struct CLIApprovalPrompt: Identifiable, Sendable {
    public let id: UUID
    public let connectionID: UUID
    public let tier: CLIOperationTier
    public let operation: String
    public let summaryTitle: String
    public let targetVaults: [String]
    public let targetItems: [String]
    /// The fields that an edit changes.
    public let changes: [CLIFieldChange]
    /// The Agent lease that the request came with.
    public let agentName: String?
    public let commandPreview: String?
    public let clientCwd: String
    public let terminalHint: String
    public let isVaultLocked: Bool
    public let canUseBiometry: Bool
    public let allowWindowOption: Bool
    public let defaultWindowSeconds: Int
    public let proposedSessionName: String?
    public let proposedCapabilities: [String]
    public let proposedTTLSeconds: Int?
}

@MainActor
public final class MacCLIBridge: ObservableObject {
    public static let shared = MacCLIBridge()

    private enum PrefKey {
        static let enabled = "cli-bridge-enabled-v1"
        static let restrictVaults = "cli-bridge-restrict-vaults-v1"
        static let allowedVaultIDs = "cli-bridge-allowed-vault-ids-v1"
        static let authWindowSeconds = "cli-bridge-auth-window-sec-v1"
        static let alwaysConfirmSecretRead = "cli-bridge-always-confirm-read-v1"
    }

    private struct InteractiveGrant {
        let id: String
        let createdAt: Date
        var lastUsedAt: Date
        let maxExpiresAt: Date
        let idleTimeout: TimeInterval
        var approvedVaultIDs: Set<UUID>?
        var allowsPlainRead: Bool
        var useCount: Int
    }

    private struct ScopedAgentLease {
        let id: String
        let tokenHash: Data
        let name: String
        let vaultIDs: Set<UUID>?
        let itemIDs: Set<UUID>?
        let capabilities: Set<String>
        let allowedCommands: Set<String>
        let createdAt: Date
        let expiresAt: Date
        var useCount: Int
    }

    private struct ApprovalGrant: Sendable {
        let grantWindow: Bool
        let windowSeconds: Int
        let allowPlainRead: Bool
    }

    private enum ApprovalDecision: Sendable {
        case approved(ApprovalGrant)
        case denied
        /// The command was interrupted, or the vault was locked.
        case cancelled
        case timedOut
    }

    private struct ActiveApproval {
        let prompt: CLIApprovalPrompt
        let continuation: CheckedContinuation<ApprovalDecision, Never>
        let timeoutTask: Task<Void, Never>
    }

    // MARK: - Published Settings & Live State

    @Published public var enabled: Bool {
        didSet {
            UserDefaults.standard.set(enabled, forKey: PrefKey.enabled)
            if enabled {
                ensureListening()
            } else {
                stopListening()
                revokeAllSessions()
            }
        }
    }

    @Published public var restrictVaults: Bool {
        didSet {
            UserDefaults.standard.set(restrictVaults, forKey: PrefKey.restrictVaults)
            revokeInteractiveGrant()
        }
    }

    @Published public var allowedVaultIDs: Set<UUID> {
        didSet {
            let raw = allowedVaultIDs.map(\.uuidString).sorted()
            UserDefaults.standard.set(raw, forKey: PrefKey.allowedVaultIDs)
            revokeInteractiveGrant()
        }
    }

    /// 0 = prompt every time; 300 = 5m; 600 = 10m (default); 1800 = 30m.
    @Published public var authWindowSeconds: Int {
        didSet {
            UserDefaults.standard.set(authWindowSeconds, forKey: PrefKey.authWindowSeconds)
        }
    }

    @Published public var alwaysConfirmSecretRead: Bool {
        didSet {
            UserDefaults.standard.set(alwaysConfirmSecretRead, forKey: PrefKey.alwaysConfirmSecretRead)
        }
    }

    @Published public private(set) var available = false
    @Published public private(set) var pendingApproval: CLIApprovalPrompt?
    @Published public private(set) var activeSessions: [CLISessionSnapshot] = []
    @Published public private(set) var auditLog: [CLIAuditEntry] = []

    private weak var vault: VaultController?
    private var listenerHandle: CLISocket.ListenerHandle?
    private var customSocketPath: String?
    private var interactiveGrant: InteractiveGrant?
    private var agentLeases: [String: ScopedAgentLease] = [:]
    private var activeApproval: ActiveApproval?
    private var denialCooldownUntil: ContinuousClock.Instant?
    private var secretAccessTimestamps: [ContinuousClock.Instant] = []
    private var sleepCancellables: Set<AnyCancellable> = []

    /// Tests shorten it.
    var approvalTimeoutSeconds = 60
    private static let denialCooldownSeconds = 15
    private static let maxSecretCallsPerMinute = 20

    public init(useUserDefaults: Bool = true) {
        if useUserDefaults {
            let d = UserDefaults.standard
            self.enabled = d.bool(forKey: PrefKey.enabled)
            self.restrictVaults = d.bool(forKey: PrefKey.restrictVaults)
            let rawIDs = d.stringArray(forKey: PrefKey.allowedVaultIDs) ?? []
            self.allowedVaultIDs = Set(rawIDs.compactMap(UUID.init(uuidString:)))
            if d.object(forKey: PrefKey.authWindowSeconds) != nil {
                self.authWindowSeconds = d.integer(forKey: PrefKey.authWindowSeconds)
            } else {
                self.authWindowSeconds = 600
            }
            if d.object(forKey: PrefKey.alwaysConfirmSecretRead) != nil {
                self.alwaysConfirmSecretRead = d.bool(forKey: PrefKey.alwaysConfirmSecretRead)
            } else {
                self.alwaysConfirmSecretRead = true
            }
        } else {
            self.enabled = false
            self.restrictVaults = false
            self.allowedVaultIDs = []
            self.authWindowSeconds = 600
            self.alwaysConfirmSecretRead = true
        }
        installSleepObservers()
    }

    private func installSleepObservers() {
        let nc = NSWorkspace.shared.notificationCenter
        let names: [NSNotification.Name] = [
            NSWorkspace.willSleepNotification,
            NSWorkspace.screensDidSleepNotification,
        ]
        for name in names {
            nc.publisher(for: name)
                .receive(on: DispatchQueue.main)
                .sink { [weak self] _ in
                    self?.invalidateAllOnLockOrSleep()
                }
                .store(in: &sleepCancellables)
        }
    }

    public func start(_ vault: VaultController) {
        self.vault = vault
        self.customSocketPath = nil
        if enabled {
            ensureListening()
        }
    }

    func start(_ vault: VaultController, at path: String) throws {
        self.vault = vault
        self.customSocketPath = path
        self.enabled = true
        stopListening()
        listenerHandle = try CLISocket.listenForConnections(at: path, bridge: self)
        available = true
    }

    public nonisolated static func runCLIRelay() {
        CLISocket.relay(path: CLISocket.path)
    }

    private func ensureListening() {
        guard listenerHandle == nil, vault != nil else { return }
        let path = customSocketPath ?? CLISocket.path
        do {
            listenerHandle = try CLISocket.listenForConnections(at: path, bridge: self)
            available = true
        } catch {
            available = false
        }
    }

    private func stopListening() {
        listenerHandle?.stop()
        listenerHandle = nil
        available = false
    }

    public func invalidateAllOnLockOrSleep() {
        revokeAllSessions()
        decidePending(.cancelled)
    }

    public func revokeInteractiveGrant() {
        interactiveGrant = nil
        refreshSessionsSnapshot()
    }

    public func revokeAllSessions() {
        interactiveGrant = nil
        agentLeases.removeAll()
        refreshSessionsSnapshot()
    }

    public func revokeSession(id: String) {
        if interactiveGrant?.id == id {
            interactiveGrant = nil
        } else {
            agentLeases.removeValue(forKey: id)
        }
        refreshSessionsSnapshot()
    }

    public func toggleVaultAllowed(_ vaultID: UUID) {
        if allowedVaultIDs.contains(vaultID) {
            allowedVaultIDs.remove(vaultID)
        } else {
            allowedVaultIDs.insert(vaultID)
        }
    }

    // MARK: - Human Approval Actions (UI & Tests)

    /// Authenticates via macOS Touch ID / System Owner Authentication and approves the pending CLI request.
    /// If the vault is currently locked and biometric quick-unlock is enabled, unlocks the vault in one step!
    /// Returns `nil` on success, or a localized error message on failure.
    public func approvePendingWithBiometry(
        _ prompt: CLIApprovalPrompt,
        grantWindow: Bool,
        windowSeconds: Int? = nil,
        allowPlainRead: Bool = false
    ) async -> String? {
        guard isPending(prompt), let vault else {
            return kfTr("bridge.expired")
        }
        let reason = biometryReason(for: prompt)
        if !vault.isUnlocked {
            guard vault.biometricQuickUnlockEnabled else {
                return kfTr(vault.quickMode == 0 ? "autofill.biometryNotEnabled" : "quick.expired")
            }
            let ok = await vault.unlockSelectedIdentityWithBiometry(reason: reason)
            guard ok else {
                return vault.lastErrorMessage ?? kfTr("cli.errAuthFailed")
            }
        } else {
            let authOK = await evaluateLocalBiometry(reason: reason)
            guard authOK else {
                return kfTr("cli.errAuthFailed")
            }
        }
        return approve(prompt, grantWindow: grantWindow, windowSeconds: windowSeconds, allowPlainRead: allowPlainRead)
    }

    /// Authenticates via Keyfold Master Password (in-host only; never touches terminal/CLI) and approves.
    /// Returns `nil` on success, or a localized error message on failure.
    public func approvePendingWithMasterPassword(
        _ masterPassword: String,
        for prompt: CLIApprovalPrompt,
        grantWindow: Bool,
        windowSeconds: Int? = nil,
        allowPlainRead: Bool = false
    ) async -> String? {
        guard isPending(prompt), let vault else {
            return kfTr("bridge.expired")
        }
        guard !masterPassword.isEmpty else {
            return kfTr("auth.errWrongPw")
        }
        if !vault.isUnlocked {
            let ok = await vault.unlockSelectedIdentity(masterPassword: masterPassword)
            guard ok else {
                return vault.lastErrorMessage ?? kfTr("auth.errWrongPw")
            }
        } else {
            let ok = await vault.verifyActiveMasterPassword(masterPassword)
            guard ok else {
                return kfTr("auth.errWrongPw")
            }
        }
        return approve(prompt, grantWindow: grantWindow, windowSeconds: windowSeconds, allowPlainRead: allowPlainRead)
    }

    /// Direct approval helper for unit/integration tests after verifying authorization state.
    func approvePendingForTesting(grantWindow: Bool = true, windowSeconds: Int? = nil, allowPlainRead: Bool = false) {
        guard let prompt = pendingApproval else { return }
        _ = approve(prompt, grantWindow: grantWindow, windowSeconds: windowSeconds, allowPlainRead: allowPlainRead)
    }

    public func denyPending(_ prompt: CLIApprovalPrompt) {
        guard isPending(prompt) else { return }
        denialCooldownUntil = .now.advanced(by: .seconds(Self.denialCooldownSeconds))
        decidePending(.denied)
    }

    private func isPending(_ prompt: CLIApprovalPrompt) -> Bool {
        activeApproval?.prompt.id == prompt.id
    }

    /// Approves the request that the user was shown and no other. While the user verifies, that
    /// one can be withdrawn and a different one can take its place.
    private func approve(
        _ prompt: CLIApprovalPrompt, grantWindow: Bool, windowSeconds: Int?, allowPlainRead: Bool
    ) -> String? {
        guard isPending(prompt) else { return kfTr("bridge.expired") }
        decidePending(.approved(ApprovalGrant(
            grantWindow: grantWindow && prompt.allowWindowOption,
            windowSeconds: windowSeconds ?? prompt.defaultWindowSeconds,
            allowPlainRead: allowPlainRead
        )))
        return nil
    }

    func disconnect(_ connectionID: UUID) {
        cancelPending(for: connectionID)
    }

    func cancelPending(for connectionID: UUID) {
        guard activeApproval?.prompt.connectionID == connectionID else { return }
        decidePending(.cancelled)
    }

    private func decidePending(_ decision: ApprovalDecision) {
        guard let active = activeApproval else { return }
        activeApproval = nil
        pendingApproval = nil
        active.timeoutTask.cancel()
        active.continuation.resume(returning: decision)
    }

    private func evaluateLocalBiometry(reason: String) async -> Bool {
        await Task.detached(priority: .userInitiated) {
            let context = LAContext()
            var err: NSError?
            let policy: LAPolicy = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
                ? .deviceOwnerAuthenticationWithBiometrics
                : .deviceOwnerAuthentication
            guard context.canEvaluatePolicy(policy, error: &err) else { return false }
            return (try? await context.evaluatePolicy(policy, localizedReason: reason)) ?? false
        }.value
    }

    private func biometryReason(for prompt: CLIApprovalPrompt) -> String {
        let subject = prompt.tier == .l3Write ? prompt.targetItems.first : prompt.commandPreview
        return subject.map { "\(prompt.summaryTitle) (\($0))" } ?? prompt.summaryTitle
    }

    // MARK: - Core RPC Dispatch

    func handleDecryptedRequest(
        _ plainData: Data,
        connectionID: UUID,
        isConnected: @escaping @Sendable () -> Bool = { true },
        notifyPending: @escaping @Sendable (Data) -> Void
    ) async -> Data {
        guard let request = (try? JSONSerialization.jsonObject(with: plainData)) as? BrowserJSON else {
            return encodeJSON(["id": "", "ok": false, "error": CLIErrorCode.invalidRequest.rawValue])
        }
        let reqID = request.string("id")
        let op = request.string("op")

        do {
            let data = try await dispatchRPC(
                request: request,
                reqID: reqID,
                op: op,
                connectionID: connectionID,
                isConnected: isConnected,
                notifyPending: notifyPending
            )
            return encodeJSON(["id": reqID, "ok": true, "data": data])
        } catch let err as CLIError {
            var payload: BrowserJSON = [
                "id": reqID,
                "ok": false,
                "error": err.code.rawValue,
            ]
            if let detail = err.detail { payload["detail"] = detail }
            if !err.candidates.isEmpty {
                payload["candidates"] = err.candidates.map { $0.toJSON() }
            }
            return encodeJSON(payload)
        } catch {
            return encodeJSON([
                "id": reqID,
                "ok": false,
                "error": CLIErrorCode.saveFailed.rawValue,
                "detail": error.localizedDescription,
            ])
        }
    }

    private func dispatchRPC(
        request: BrowserJSON,
        reqID: String,
        op: String,
        connectionID: UUID,
        isConnected: @escaping @Sendable () -> Bool,
        notifyPending: @escaping @Sendable (Data) -> Void
    ) async throws -> BrowserJSON {
        guard enabled else { throw CLIError.simple(.cliDisabled) }
        guard let vault else { throw CLIError.simple(.vaultLocked) }

        pruneExpiredSessions()

        let sessionToken = request.string("sessionToken").trimmingCharacters(in: .whitespacesAndNewlines)
        let activeLease: ScopedAgentLease?
        if !sessionToken.isEmpty {
            guard let lease = lookupLease(token: sessionToken) else {
                appendAudit(actor: "Unknown Session", op: op, target: "-", outcome: "session_invalid")
                throw CLIError.simple(.sessionInvalid)
            }
            activeLease = lease
        } else {
            activeLease = nil
        }

        let actorLabel = activeLease.map { "Agent:\($0.name)" } ?? "CLI"

        // Ops that never need approval or unlock.
        if op == "status" {
            let scope = effectiveScope(lease: activeLease)
            let visibleVaults: [BrowserJSON] = vault.isUnlocked
                ? vault.cliVisibleVaults(scope: scope).map { v in
                    [
                        "id": v.id.uuidString,
                        "name": v.name,
                        "isDefault": v.isDefault,
                        "itemCount": vault.itemCount(inVault: v.id),
                    ]
                }
                : []
            var resp: BrowserJSON = [
                "cliEnabled": enabled,
                "unlocked": vault.isUnlocked,
                "identityId": vault.activeProfile?.id.uuidString ?? "",
                "identityName": vault.activeProfile?.displayName ?? "",
                "authWindowSec": authWindowSeconds,
                "vaults": visibleVaults,
            ]
            if let lease = activeLease {
                resp["activeSession"] = [
                    "id": lease.id,
                    "name": lease.name,
                    "capabilities": Array(lease.capabilities).sorted(),
                    "expiresAtMs": Int64(lease.expiresAt.timeIntervalSince1970 * 1000),
                ]
            }
            return resp
        }

        if op == "lock" {
            vault.lockCurrentSession()
            invalidateAllOnLockOrSleep()
            appendAudit(actor: actorLabel, op: "lock", target: "vault", outcome: "ok")
            return ["locked": true]
        }

        if op == "generate_password" {
            let length = min(64, max(12, request["length"] as? Int ?? 24))
            let count = min(8, max(4, request["wordCount"] as? Int ?? 4))
            let password = try request.string("mode") == "passphrase"
                ? RustCryptoCore.generatePassphrase(wordCount: count)
                : RustCryptoCore.generatePassword(length: length, includeSymbols: request["includeSymbols"] as? Bool ?? true)
            return ["password": password]
        }

        if op == "list_sessions" {
            refreshSessionsSnapshot()
            let list: [BrowserJSON] = activeSessions.map { s in
                [
                    "id": s.id,
                    "name": s.name,
                    "kind": s.kind,
                    "vaultSummary": s.vaultSummary,
                    "capabilities": s.capabilities,
                    "useCount": s.useCount,
                    "expiresAtMs": Int64(s.expiresAt.timeIntervalSince1970 * 1000),
                ]
            }
            return ["sessions": list]
        }

        if op == "revoke_session" {
            let all = request["all"] as? Bool == true
            if all {
                if let lease = activeLease {
                    // An agent lease may only revoke itself, never wipe unrelated sessions.
                    revokeSession(id: lease.id)
                } else {
                    revokeAllSessions()
                }
            } else {
                let targetID = request.string("sessionId")
                if let lease = activeLease, lease.id != targetID {
                    throw CLIError.simple(.scopeDenied, "Agent session can only revoke itself")
                }
                revokeSession(id: targetID)
            }
            appendAudit(actor: actorLabel, op: "revoke_session", target: all ? "all" : request.string("sessionId"), outcome: "ok")
            return ["revoked": true]
        }

        // Prevent a scoped Agent lease from minting new or broader leases!
        if op == "create_session", activeLease != nil {
            appendAudit(actor: actorLabel, op: "create_session", target: "-", outcome: "scope_denied")
            throw CLIError.simple(.scopeDenied, "Cannot mint a new session from inside KEYFOLD_SESSION")
        }

        // Determine sensitivity tier and required Agent capability.
        guard let (tier, requiredCap) = classifyOperation(op: op, request: request) else {
            throw CLIError.simple(.unknownOp, "Unknown CLI op '\(op)'")
        }

        if let lease = activeLease {
            guard vault.isUnlocked else {
                throw CLIError.simple(.vaultLocked, "Vault is locked; unlock Keyfold desktop app")
            }
            guard lease.capabilities.contains(requiredCap) else {
                appendAudit(actor: actorLabel, op: op, target: namedItem(request), outcome: "scope_denied")
                throw CLIError.simple(.scopeDenied, "Agent session does not allow '\(requiredCap)'")
            }
            if op == "resolve_refs", request.string("purpose") == "run", !lease.allowedCommands.isEmpty {
                let cmd = request.string("command").trimmingCharacters(in: .whitespacesAndNewlines)
                let exe = cmd.split(separator: " ").first.map(String.init) ?? ""
                let baseExe = URL(fileURLWithPath: exe).lastPathComponent
                if !lease.allowedCommands.contains(exe) && !lease.allowedCommands.contains(baseExe) {
                    appendAudit(actor: actorLabel, op: op, target: cmd, outcome: "scope_denied")
                    throw CLIError.simple(.scopeDenied, "Command '\(baseExe)' is not in session --allow-cmd list")
                }
            }
            try enforceRateLimitIfSecret(tier: tier, actor: actorLabel, op: op)
            incrementLeaseUsage(id: lease.id)
        }

        // The AutoFill extension writes to the vault in a process of its own.
        vault.syncFromSharedStorageIfChanged()
        // Does not depend on what is stored, so a refusal gives nothing away.
        let newItem = op == "save_item" ? try RustMigrationCore.describeNewItem(request) : []
        let change: Result<CLIPreparedChange, any Error>?
        if ["update_item", "archive_item", "delete_item", "restore_item"].contains(op) {
            guard vault.isUnlocked else {
                throw CLIError.simple(
                    .vaultLocked, "Unlock Keyfold and run the command again, so that it can show what will change."
                )
            }
            let scope = effectiveScope(lease: activeLease)
            change = Result { try vault.cliPrepareChange(op: op, request: request, scope: scope) }
        } else {
            change = nil
        }
        // An answer that changes nothing still tells what the vault holds, just as a list does.
        let asked: (tier: CLIOperationTier, cap: String, op: String)
        switch change {
        case .failure, .success(.unchanged): asked = (.l0Metadata, "list", "item_list")
        case .success(.change), nil: asked = (tier, requiredCap, op)
        }
        // No lease and no authorization window covers a change. Anything else needs a lease or an
        // open window that covers it, or Touch ID / Master Password now.
        let covered = asked.tier != .l3Write && (activeLease.map { $0.capabilities.contains(asked.cap) }
            ?? !shouldPromptInteractive(tier: asked.tier, op: asked.op, vault: vault))
        if !covered {
            let prompt = makePrompt(
                vault: vault, request: request, op: asked.op, tier: asked.tier,
                change: change, newItem: newItem, lease: activeLease, connectionID: connectionID
            )
            try await requestHumanApproval(
                prompt, op: op, actor: actorLabel, reqID: reqID, isConnected: isConnected, notifyPending: notifyPending
            )
        }
        if activeLease == nil {
            try enforceRateLimitIfSecret(tier: tier, actor: actorLabel, op: op)
            if interactiveGrant != nil {
                interactiveGrant?.lastUsedAt = Date()
                interactiveGrant?.useCount += 1
                refreshSessionsSnapshot()
            }
        }

        do {
            return try carryOut(
                vault: vault, op: op, request: request, change: change, sessionToken: sessionToken, actor: actorLabel
            )
        } catch {
            if tier == .l3Write {
                // The log also names a change that was asked for and not made.
                var target = namedItem(request)
                if case .success(.change(let shown)) = change { target = shown.item.title }
                let code = (error as? CLIError)?.code ?? .saveFailed
                appendAudit(actor: actorLabel, op: op, target: target, outcome: code.rawValue)
            }
            throw error
        }
    }

    /// Does what was approved, as far as the lease reaches by now.
    private func carryOut(
        vault: VaultController,
        op: String,
        request: BrowserJSON,
        change: Result<CLIPreparedChange, any Error>?,
        sessionToken: String,
        actor: String
    ) throws -> BrowserJSON {
        guard vault.stayUnlocked(active: false) else {
            throw CLIError.simple(.vaultLocked)
        }

        // A lease can end, and what it covers can change, while the prompt is open.
        let lease = lookupLease(token: sessionToken)
        guard sessionToken.isEmpty || lease != nil else { throw CLIError.simple(.sessionInvalid) }
        let scope = effectiveScope(lease: lease)
        let data: BrowserJSON
        switch change {
        case .success(.change(let shown)):
            data = try applyChange(vault: vault, op: op, request: request, shown: shown, scope: scope, actor: actor)
        case .success(.unchanged(let item)):
            appendAudit(actor: actor, op: op, target: namedItem(request), outcome: "unchanged")
            data = ["saved": false, "changed": [String](), "item": vault.cliItemSummaryJSON(item)]
        case .failure(let error):
            throw error
        case nil:
            data = try executeAuthorizedVaultOp(vault: vault, op: op, request: request, scope: scope, actor: actor)
        }
        // An approved command or agent is at work, so its successful reads count as use.
        vault.stayUnlocked(active: true)
        return data
    }

    /// What an operation needs. `nil` for one that this version does not have.
    private func classifyOperation(op: String, request: BrowserJSON) -> (CLIOperationTier, String)? {
        switch op {
        case "vault_list", "item_list":
            return (.l0Metadata, "list")
        case "item_get":
            let reveal = request["reveal"] as? Bool == true
            return reveal ? (.l2SecretRead, "read") : (.l0Metadata, "list")
        case "resolve_refs":
            let purpose = request.string("purpose")
            if purpose == "run" { return (.l1RunInject, "run") }
            if purpose == "inject" { return (.l2SecretRead, "inject") }
            return (.l2SecretRead, "read")
        case "totp":
            return (.l2SecretRead, "totp")
        case "create_session":
            return (.l2SecretRead, "admin")
        case "save_item", "update_item", "archive_item", "delete_item", "restore_item":
            return (.l3Write, "write")
        default:
            return nil
        }
    }

    private func shouldPromptInteractive(tier: CLIOperationTier, op: String, vault: VaultController) -> Bool {
        if !vault.isUnlocked { return true }
        if op == "create_session" || tier == .l3Write { return true }
        guard let grant = interactiveGrant else { return true }
        let now = Date()
        if now >= grant.maxExpiresAt || now.timeIntervalSince(grant.lastUsedAt) >= grant.idleTimeout {
            interactiveGrant = nil
            refreshSessionsSnapshot()
            return true
        }
        if tier == .l2SecretRead && alwaysConfirmSecretRead && !grant.allowsPlainRead {
            return true
        }
        return false
    }

    private func makePrompt(
        vault: VaultController,
        request: BrowserJSON,
        op: String,
        tier: CLIOperationTier,
        change: Result<CLIPreparedChange, any Error>?,
        newItem: [CLIFieldChange],
        lease: ScopedAgentLease?,
        connectionID: UUID
    ) -> CLIApprovalPrompt {
        let ctx = request["clientContext"] as? BrowserJSON ?? [:]
        let cwd = ctx.string("cwd")
        let hint = ctx.string("terminalHint")
        // No other request starts a command, so there the text could only mislead.
        let runs = op == "resolve_refs" && request.string("purpose") == "run"
        let cmdPreview = runs ? [request, ctx].map { $0.string("command") }.first { !$0.isEmpty } : nil

        var (summaryTitle, targetVaults, targetItems) = describeApprovalTargets(
            op: op, request: request, vault: vault, scope: effectiveScope(lease: lease)
        )
        var changes = newItem
        if case .success(.change(let change)) = change {
            targetVaults = vault.vault(for: change.item.vaultID).map { [$0.name] } ?? []
            targetItems = [change.item.title]
            let subtitle = change.item.subtitleText
            if !subtitle.isEmpty, subtitle != change.item.title { targetItems.append(subtitle) }
            changes = change.edit?.changes ?? []
        }

        // Another request can carry these too, where they mean nothing and only take up the prompt.
        let session = op == "create_session" ? RequestedSession(request) : nil
        // A window is for commands without a lease.
        let allowWindow = lease == nil && session == nil && tier != .l3Write && authWindowSeconds > 0

        return CLIApprovalPrompt(
            id: UUID(),
            connectionID: connectionID,
            tier: tier,
            operation: op,
            summaryTitle: summaryTitle,
            targetVaults: targetVaults,
            targetItems: targetItems,
            changes: changes,
            agentName: lease?.name,
            commandPreview: cmdPreview,
            clientCwd: cwd,
            terminalHint: hint.isEmpty ? "CLI" : hint,
            isVaultLocked: !vault.isUnlocked,
            canUseBiometry: vault.isUnlocked ? canEvaluateSystemBiometry() : vault.biometricQuickUnlockEnabled,
            allowWindowOption: allowWindow,
            defaultWindowSeconds: authWindowSeconds,
            proposedSessionName: session?.name,
            proposedCapabilities: session?.capabilities.sorted() ?? [],
            proposedTTLSeconds: session?.ttlSeconds
        )
    }

    /// The item that a request is about, as the caller names it. For the audit log.
    private func namedItem(_ request: BrowserJSON) -> String {
        [request.string("item"), request.string("title")].first { !$0.isEmpty } ?? "-"
    }

    /// What a request for an Agent lease comes to. The prompt shows exactly what is granted.
    private struct RequestedSession {
        let name: String
        let capabilities: Set<String>
        let ttlSeconds: Int

        init(_ request: BrowserJSON) {
            let typed = request.string("name").trimmingCharacters(in: .whitespacesAndNewlines)
            name = typed.isEmpty ? "Agent Session" : typed
            let asked = (request["allow"] as? [String] ?? ["list", "run"])
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            capabilities = Set(asked).intersection(["list", "run", "read", "inject", "totp", "write"])
            ttlSeconds = min(86_400, max(60, request["ttlSec"] as? Int ?? 1800))
        }
    }

    /// Shows a request on the desktop and waits until the user approves it.
    private func requestHumanApproval(
        _ prompt: CLIApprovalPrompt,
        op: String,
        actor: String,
        reqID: String,
        isConnected: @escaping @Sendable () -> Bool,
        notifyPending: @escaping @Sendable (Data) -> Void
    ) async throws {
        if let until = denialCooldownUntil, until > .now {
            throw CLIError.simple(.approvalCooldown)
        }
        guard activeApproval == nil else {
            throw CLIError.simple(.approvalBusy)
        }
        let target = prompt.targetItems.isEmpty ? "-" : prompt.targetItems.joined(separator: ", ")
        // Whoever ends later finds the prompt and takes it along.
        guard isConnected() else {
            appendAudit(actor: actor, op: op, target: target, outcome: "cancelled")
            throw CLIError.simple(.approvalDenied)
        }

        // Immediately emit encrypted two-phase `awaiting_approval` status frame to CLI.
        let pendingBytes = encodeJSON([
            "id": reqID,
            "pending": true,
            "state": "awaiting_approval",
            "timeoutSec": approvalTimeoutSeconds,
            "reason": prompt.canUseBiometry ? "biometric_or_password" : "master_password",
        ])
        notifyPending(pendingBytes)

        // Bring Keyfold Desktop to foreground so the user immediately sees the approval card.
        NSApp?.activate(ignoringOtherApps: true)

        let timeout = approvalTimeoutSeconds
        let decision = await withCheckedContinuation { (cont: CheckedContinuation<ApprovalDecision, Never>) in
            let timeoutTask = Task { @MainActor [weak self] in
                try? await Task.sleep(for: .seconds(timeout))
                guard let self, self.isPending(prompt) else { return }
                self.decidePending(.timedOut)
            }
            self.activeApproval = ActiveApproval(prompt: prompt, continuation: cont, timeoutTask: timeoutTask)
            self.pendingApproval = prompt
        }

        let grant: ApprovalGrant
        switch decision {
        case .approved(let given):
            grant = given
        case .denied:
            appendAudit(actor: actor, op: op, target: target, outcome: "denied")
            throw CLIError.simple(.approvalDenied)
        case .cancelled:
            appendAudit(actor: actor, op: op, target: target, outcome: "cancelled")
            throw CLIError.simple(.approvalDenied)
        case .timedOut:
            appendAudit(actor: actor, op: op, target: target, outcome: "timeout")
            throw CLIError.simple(.approvalTimeout)
        }

        if grant.grantWindow && grant.windowSeconds > 0 {
            let now = Date()
            let idle = TimeInterval(grant.windowSeconds)
            let maxTTL = max(idle, 3600)
            interactiveGrant = InteractiveGrant(
                id: "int_" + UUID().uuidString.prefix(8).lowercased(),
                createdAt: now,
                lastUsedAt: now,
                maxExpiresAt: now.addingTimeInterval(maxTTL),
                idleTimeout: idle,
                approvedVaultIDs: restrictVaults ? allowedVaultIDs : nil,
                allowsPlainRead: grant.allowPlainRead,
                useCount: 0
            )
            refreshSessionsSnapshot()
        }
    }

    private func describeApprovalTargets(
        op: String,
        request: BrowserJSON,
        vault: VaultController,
        scope: CLIVaultScope
    ) -> (String, [String], [String]) {
        var vaults: [String] = []
        var items: [String] = []
        func add(_ text: String, to list: inout [String]) {
            if !text.isEmpty && !list.contains(text) { list.append(text) }
        }
        func addItem(_ item: String, vault name: String, field: String = "") {
            let known = vault.cliKnownItem(item, vault: name, scope: scope)
            add(known.vault, to: &vaults)
            add(field.isEmpty ? known.item : "\(known.item) · \(field)", to: &items)
        }

        switch op {
        case "resolve_refs":
            for ref in (request["refs"] as? [String] ?? []).compactMap({ try? CLISecretRef.parse($0) }) {
                addItem(ref.item, vault: ref.vault, field: ref.field)
            }
            for env in request["itemEnvs"] as? [BrowserJSON] ?? [] {
                addItem(env.string("item"), vault: env.string("vault"))
            }
            let purpose = request.string("purpose")
            let titleKey = purpose == "run" ? "cli.promptRunTitle" : (purpose == "inject" ? "cli.promptInjectTitle" : "cli.promptReadTitle")
            return (kfTr(titleKey), vaults, items)
        case "item_get", "totp":
            addItem(request.string("item"), vault: request.string("vault"))
            let reveal = request["reveal"] as? Bool == true
            let titleKey = op == "totp" ? "cli.promptTotpTitle" : (reveal ? "cli.promptReadTitle" : "cli.promptListTitle")
            return (kfTr(titleKey), vaults, items)
        case "save_item":
            let named = request.string("vault")
            let home = (try? vault.cliVaultForNewItem(identifier: named, scope: scope))?.name ?? named
            add(home, to: &vaults)
            add(request.string("title"), to: &items)
            return (kfTr("cli.promptSaveTitle"), vaults, items)
        case "update_item":
            return (kfTr("cli.promptEditTitle"), [], [])
        case "archive_item":
            return (kfTr("cli.promptArchiveTitle"), [], [])
        case "delete_item":
            return (kfTr("cli.promptDeleteTitle"), [], [])
        case "restore_item":
            return (kfTr("cli.promptRestoreTitle"), [], [])
        case "create_session":
            for name in request["vaults"] as? [String] ?? [] {
                add(vault.cliKnownVault(name, scope: scope), to: &vaults)
            }
            for name in request["items"] as? [String] ?? [] {
                add(vault.cliKnownItem(name, vault: "", scope: scope).item, to: &items)
            }
            return (kfTr("cli.promptSessionTitle"), vaults, items)
        default:
            // A change that comes to nothing is asked about as a list, but it names an item.
            if !request.string("item").isEmpty || !request.string("vault").isEmpty {
                addItem(request.string("item"), vault: request.string("vault"))
            } else if vault.isUnlocked {
                vaults = vault.cliVisibleVaults(scope: scope).map(\.name)
            }
            return (kfTr("cli.promptListTitle"), vaults, items)
        }
    }

    /// Makes the change that was approved, and only that one: if the item is no longer the version
    /// that the prompt described, nothing is written.
    private func applyChange(
        vault: VaultController,
        op: String,
        request: BrowserJSON,
        shown: CLIItemChange,
        scope: CLIVaultScope,
        actor: String
    ) throws -> BrowserJSON {
        try vault.syncFromSharedStorageIfChangedStrict()
        let id = shown.item.id
        let current: CLIItemChange
        do {
            let latest = try vault.cliPrepareChange(op: op, request: request, id: id, scope: scope)
            // An item whose vault is deleted moves to the default one and remains the same revision.
            guard case .change(let change) = latest, change.item.revisionID == shown.item.revisionID,
                  change.item.vaultID == shown.item.vaultID
            else { throw CLIError.simple(.itemChanged) }
            current = change
        } catch let error as CLIError where [.itemNotFound, .invalidRequest, .desktopOnly].contains(error.code) {
            throw CLIError.simple(.itemChanged)
        }

        do {
            if let edit = current.edit {
                if !edit.changed.isEmpty { try vault.cliSaveEdit(edit.item, of: current.item) }
            } else if op == "archive_item" {
                try vault.archiveItem(id, seen: current.item)
            } else if op == "delete_item" {
                try vault.deleteItem(id, seen: current.item)
            } else if current.item.isDeleted {
                try vault.restoreDeletedItem(id, seen: current.item)
            } else {
                try vault.unarchiveItem(id, seen: current.item)
            }
        } catch VaultActionError.concurrentModification {
            throw CLIError.simple(.itemChanged)
        }

        let item = vault.cliItems(in: CLIItemState.allCases).first { $0.id == id } ?? current.item
        guard let changed = current.edit?.changed else {
            appendAudit(actor: actor, op: op, target: item.title, outcome: "ok")
            return ["item": vault.cliItemSummaryJSON(item)]
        }
        if changed.isEmpty {
            appendAudit(actor: actor, op: op, target: item.title, outcome: "unchanged")
        } else {
            appendAudit(actor: actor, op: op, target: "\(item.title): \(changed.joined(separator: ", "))", outcome: "ok")
        }
        return ["saved": !changed.isEmpty, "changed": changed, "item": vault.cliItemSummaryJSON(item)]
    }

    private func executeAuthorizedVaultOp(
        vault: VaultController,
        op: String,
        request: BrowserJSON,
        scope: CLIVaultScope,
        actor: String
    ) throws -> BrowserJSON {
        switch op {
        case "vault_list":
            let list: [BrowserJSON] = vault.cliVisibleVaults(scope: scope).map { v in
                [
                    "id": v.id.uuidString,
                    "name": v.name,
                    "icon": v.icon.rawValue,
                    "color": v.color.rawValue,
                    "isDefault": v.isDefault,
                    "itemCount": vault.itemCount(inVault: v.id),
                ]
            }
            appendAudit(actor: actor, op: op, target: "\(list.count) vaults", outcome: "ok")
            return ["vaults": list]

        case "item_list":
            let vaultFilter: UUID?
            let rawVault = request.string("vault")
            if !rawVault.isEmpty {
                vaultFilter = try vault.cliResolveVault(identifier: rawVault, scope: scope).id
            } else {
                vaultFilter = nil
            }
            let kindFilter = VaultItemKind(rawValue: request.string("itemKind"))
            let query = request.string("query").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard let state = CLIItemState(rawValue: request["state"] as? String ?? CLIItemState.active.rawValue) else {
                throw CLIError.simple(.invalidRequest, "Unknown item state")
            }

            let matched = vault.cliVisibleItems(scope: scope, state: state).filter { item in
                if let vf = vaultFilter, item.vaultID != vf { return false }
                if let kf = kindFilter, item.itemKind != kf { return false }
                if !query.isEmpty {
                    let hay = "\(item.title) \(item.domains.joined(separator: " ")) \(item.username) \(item.subtitleText)".lowercased()
                    if !hay.contains(query) { return false }
                }
                return true
            }
            appendAudit(actor: actor, op: op, target: "\(matched.count) items", outcome: "ok")
            return ["items": matched.map { vault.cliItemSummaryJSON($0) }, "state": state.rawValue]

        case "item_get":
            let reveal = request["reveal"] as? Bool == true
            let item = try vault.cliResolveItem(
                identifier: request.string("item"),
                vaultIdentifier: request["vault"] as? String,
                scope: scope
            )
            if reveal { vault.markAccountUsed(item.id) }
            appendAudit(actor: actor, op: reveal ? "item_get(reveal)" : "item_get", target: item.title, outcome: "ok")
            return vault.cliItemDetailJSON(item, reveal: reveal)

        case "totp":
            let item = try vault.cliResolveItem(
                identifier: request.string("item"),
                vaultIdentifier: request["vault"] as? String,
                scope: scope
            )
            let code = try vault.cliComputeLiveTotp(for: item)
            appendAudit(actor: actor, op: "totp", target: item.title, outcome: "ok")
            return [
                "itemId": item.id.uuidString,
                "title": item.title,
                "digits": code.digits,
                "remainingSeconds": code.remainingSeconds,
            ]

        case "resolve_refs":
            let rawRefs = (request["refs"] as? [String]) ?? []
            let rawItemEnvs = (request["itemEnvs"] as? [BrowserJSON]) ?? []
            guard !rawRefs.isEmpty || !rawItemEnvs.isEmpty else {
                throw CLIError.simple(.invalidRequest, "No references supplied")
            }

            var valuesOut: [String: String] = [:]
            var envOut: [String: String] = [:]
            var touchedTitles: [String] = []

            for raw in rawRefs {
                let parsed = try CLISecretRef.parse(raw)
                let resolvedVault = try vault.cliResolveVault(identifier: parsed.vault, scope: scope)
                let item = try vault.cliResolveItem(
                    identifier: parsed.item,
                    vaultIdentifier: resolvedVault.id.uuidString,
                    scope: scope
                )
                let value = try vault.cliResolveFieldValue(ref: parsed, item: item)
                valuesOut[parsed.raw] = value
                if parsed.field.lowercased() != "totp" && parsed.field.lowercased() != "otp" {
                    vault.markAccountUsed(item.id)
                }
                if !touchedTitles.contains(item.title) { touchedTitles.append(item.title) }
            }

            for spec in rawItemEnvs {
                let item = try vault.cliResolveItem(
                    identifier: spec.string("item"),
                    vaultIdentifier: spec["vault"] as? String,
                    scope: scope
                )
                let pairs = vault.cliBuildItemEnvMap(item: item)
                for (k, v) in pairs { envOut[k] = v }
                vault.markAccountUsed(item.id)
                if !touchedTitles.contains(item.title) { touchedTitles.append(item.title) }
            }

            let purpose = request.string("purpose")
            appendAudit(actor: actor, op: "resolve(\(purpose))", target: touchedTitles.joined(separator: ", "), outcome: "ok")
            return [
                "values": valuesOut,
                "env": envOut,
                "itemCount": touchedTitles.count,
            ]

        case "save_item":
            let rawKind = request.string("itemKind")
            guard let kind = VaultItemKind(rawValue: rawKind) else {
                throw CLIError.simple(.invalidRequest, "Invalid itemKind '\(rawKind)'")
            }
            let home = try vault.cliVaultForNewItem(identifier: request.string("vault"), scope: scope)
            let sites = request["domains"] as? [String] ?? []
            let metaData = try JSONSerialization.data(withJSONObject: request["devMeta"] as? [String: String] ?? [:])
            let meta = try JSONDecoder().decode(DevCredentialMeta.self, from: metaData)
            let saved = try vault.saveLoginItem(
                existingID: nil,
                vaultID: home?.id,
                itemKind: kind,
                title: request.string("title"),
                domains: sites.isEmpty ? [request.string("domain")] : sites,
                username: request.string("username"),
                password: request.string("password"),
                notes: request.string("notes"),
                devMeta: meta
            )
            appendAudit(actor: actor, op: "save_item", target: saved.title, outcome: "ok")
            return ["saved": true, "item": vault.cliItemSummaryJSON(saved)]

        case "create_session":
            let session = RequestedSession(request)
            let rawVaults = (request["vaults"] as? [String]) ?? []
            let rawItems = (request["items"] as? [String]) ?? []
            guard !session.capabilities.isEmpty else {
                throw CLIError.simple(.invalidRequest, "No valid capabilities specified")
            }
            let rawCmds = Set(((request["allowCommands"] as? [String]) ?? []).map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty })

            var scopedVaultIDs: Set<UUID>? = nil
            if !rawVaults.isEmpty {
                var set = Set<UUID>()
                for vIdent in rawVaults {
                    let v = try vault.cliResolveVault(identifier: vIdent, scope: scope)
                    set.insert(v.id)
                }
                scopedVaultIDs = set
            } else if restrictVaults {
                scopedVaultIDs = allowedVaultIDs
            }

            var scopedItemIDs: Set<UUID>? = nil
            if !rawItems.isEmpty {
                let itemScope = CLIVaultScope(allowedVaultIDs: scopedVaultIDs, allowedItemIDs: nil)
                var set = Set<UUID>()
                for iIdent in rawItems {
                    let it = try vault.cliResolveItem(identifier: iIdent, vaultIdentifier: nil, scope: itemScope)
                    set.insert(it.id)
                }
                scopedItemIDs = set
            }

            var rawTokenBytes = [UInt8](repeating: 0, count: 32)
            let status = SecRandomCopyBytes(kSecRandomDefault, rawTokenBytes.count, &rawTokenBytes)
            guard status == errSecSuccess else { throw CLIError.simple(.saveFailed, "CSPRNG failed") }
            let token = "kfs_" + rawTokenBytes.map { String(format: "%02x", $0) }.joined()
            let tokenHash = Data(SHA256.hash(data: Data(token.utf8)))
            let leaseID = "agt_" + UUID().uuidString.prefix(8).lowercased()
            let now = Date()
            let expires = now.addingTimeInterval(TimeInterval(session.ttlSeconds))

            agentLeases[leaseID] = ScopedAgentLease(
                id: leaseID,
                tokenHash: tokenHash,
                name: session.name,
                vaultIDs: scopedVaultIDs,
                itemIDs: scopedItemIDs,
                capabilities: session.capabilities,
                allowedCommands: rawCmds,
                createdAt: now,
                expiresAt: expires,
                useCount: 0
            )
            refreshSessionsSnapshot()
            appendAudit(
                actor: "CLI", op: "create_session", target: "\(session.name) (\(session.ttlSeconds)s)", outcome: "ok"
            )
            return [
                "id": leaseID,
                "name": session.name,
                "token": token,
                "capabilities": session.capabilities.sorted(),
                "allowCommands": Array(rawCmds).sorted(),
                "expiresAtMs": Int64(expires.timeIntervalSince1970 * 1000),
            ]

        default:
            throw CLIError.simple(.unknownOp, "Unknown CLI op '\(op)'")
        }
    }

    // MARK: - Helpers

    private func effectiveScope(lease: ScopedAgentLease?) -> CLIVaultScope {
        let baseVaults: Set<UUID>? = restrictVaults ? allowedVaultIDs : nil
        guard let lease else {
            return CLIVaultScope(allowedVaultIDs: baseVaults, allowedItemIDs: nil)
        }
        let mergedVaults: Set<UUID>?
        switch (baseVaults, lease.vaultIDs) {
        case (nil, nil): mergedVaults = nil
        case (let a?, nil): mergedVaults = a
        case (nil, let b?): mergedVaults = b
        case (let a?, let b?): mergedVaults = a.intersection(b)
        }
        return CLIVaultScope(allowedVaultIDs: mergedVaults, allowedItemIDs: lease.itemIDs)
    }

    private func lookupLease(token: String) -> ScopedAgentLease? {
        let candidateHash = Data(SHA256.hash(data: Data(token.utf8)))
        for lease in agentLeases.values where lease.expiresAt > Date() {
            if constantTimeEqual(lease.tokenHash, candidateHash) {
                return lease
            }
        }
        return nil
    }

    private func incrementLeaseUsage(id: String) {
        agentLeases[id]?.useCount += 1
        refreshSessionsSnapshot()
    }

    private func pruneExpiredSessions() {
        let now = Date()
        if let g = interactiveGrant,
           now >= g.maxExpiresAt || now.timeIntervalSince(g.lastUsedAt) >= g.idleTimeout {
            interactiveGrant = nil
        }
        agentLeases = agentLeases.filter { $0.value.expiresAt > now }
        refreshSessionsSnapshot()
    }

    private func enforceRateLimitIfSecret(tier: CLIOperationTier, actor: String, op: String) throws {
        guard tier == .l1RunInject || tier == .l2SecretRead else { return }
        let now = ContinuousClock.now
        let cutoff = now.advanced(by: .seconds(-60))
        secretAccessTimestamps.removeAll { $0 < cutoff }
        guard secretAccessTimestamps.count < Self.maxSecretCallsPerMinute else {
            appendAudit(actor: actor, op: op, target: "rate_limit", outcome: "rate_limited")
            throw CLIError.simple(.rateLimited, "Too many secret accesses in 60s")
        }
        secretAccessTimestamps.append(now)
    }

    private func canEvaluateSystemBiometry() -> Bool {
        let ctx = LAContext()
        var err: NSError?
        return ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
    }

    private func refreshSessionsSnapshot() {
        var list: [CLISessionSnapshot] = []
        if let g = interactiveGrant {
            let vSummary = g.approvedVaultIDs.map { "\($0.count) vaults" } ?? "All"
            list.append(CLISessionSnapshot(
                id: g.id,
                name: kfTr("cli.interactiveSessionName"),
                kind: "interactive",
                vaultSummary: vSummary,
                capabilities: g.allowsPlainRead ? ["list", "run", "read"] : ["list", "run"],
                allowedCommands: [],
                createdAt: g.createdAt,
                expiresAt: min(g.maxExpiresAt, g.lastUsedAt.addingTimeInterval(g.idleTimeout)),
                useCount: g.useCount
            ))
        }
        for l in agentLeases.values.sorted(by: { $0.createdAt > $1.createdAt }) {
            let vSummary = l.vaultIDs.map { "\($0.count) vaults" } ?? "All"
            list.append(CLISessionSnapshot(
                id: l.id,
                name: l.name,
                kind: "agent",
                vaultSummary: vSummary,
                capabilities: Array(l.capabilities).sorted(),
                allowedCommands: Array(l.allowedCommands).sorted(),
                createdAt: l.createdAt,
                expiresAt: l.expiresAt,
                useCount: l.useCount
            ))
        }
        if activeSessions != list {
            activeSessions = list
        }
    }

    private func appendAudit(actor: String, op: String, target: String, outcome: String) {
        let entry = CLIAuditEntry(
            id: UUID(),
            timestamp: Date(),
            actor: actor,
            operation: op,
            targetSummary: String(target.prefix(120)),
            outcome: outcome
        )
        auditLog.insert(entry, at: 0)
        if auditLog.count > 100 {
            auditLog.removeLast(auditLog.count - 100)
        }
    }

    private func encodeJSON(_ dict: BrowserJSON) -> Data {
        (try? JSONSerialization.data(withJSONObject: dict)) ?? Data(#"{"ok":false,"error":"encode_failed"}"#.utf8)
    }

    private func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for (x, y) in zip(a, b) { diff |= x ^ y }
        return diff == 0
    }
}
#endif
