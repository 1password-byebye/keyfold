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

    private struct ApprovalOutcome: Sendable {
        let approved: Bool
        let grantWindow: Bool
        let windowSeconds: Int
        let allowPlainRead: Bool
    }

    private struct ActiveApproval {
        let prompt: CLIApprovalPrompt
        let continuation: CheckedContinuation<ApprovalOutcome, Never>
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

    private static let approvalTimeoutSeconds = 60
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
        cancelCurrentApproval(approved: false)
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
        grantWindow: Bool,
        windowSeconds: Int? = nil,
        allowPlainRead: Bool = false
    ) async -> String? {
        guard let active = activeApproval, let vault else {
            return "No pending approval"
        }
        let reason = biometryReason(for: active.prompt)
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
        completeCurrentApproval(ApprovalOutcome(
            approved: true,
            grantWindow: grantWindow && active.prompt.allowWindowOption,
            windowSeconds: windowSeconds ?? active.prompt.defaultWindowSeconds,
            allowPlainRead: allowPlainRead
        ))
        return nil
    }

    /// Authenticates via Keyfold Master Password (in-host only; never touches terminal/CLI) and approves.
    /// Returns `nil` on success, or a localized error message on failure.
    public func approvePendingWithMasterPassword(
        _ masterPassword: String,
        grantWindow: Bool,
        windowSeconds: Int? = nil,
        allowPlainRead: Bool = false
    ) async -> String? {
        guard let active = activeApproval, let vault else {
            return "No pending approval"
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
        completeCurrentApproval(ApprovalOutcome(
            approved: true,
            grantWindow: grantWindow && active.prompt.allowWindowOption,
            windowSeconds: windowSeconds ?? active.prompt.defaultWindowSeconds,
            allowPlainRead: allowPlainRead
        ))
        return nil
    }

    /// Direct approval helper for unit/integration tests after verifying authorization state.
    func approvePendingForTesting(grantWindow: Bool = true, windowSeconds: Int? = nil, allowPlainRead: Bool = false) {
        guard let active = activeApproval else { return }
        completeCurrentApproval(ApprovalOutcome(
            approved: true,
            grantWindow: grantWindow && active.prompt.allowWindowOption,
            windowSeconds: windowSeconds ?? active.prompt.defaultWindowSeconds,
            allowPlainRead: allowPlainRead
        ))
    }

    public func denyPending() {
        denialCooldownUntil = .now.advanced(by: .seconds(Self.denialCooldownSeconds))
        cancelCurrentApproval(approved: false)
    }

    func disconnect(_ connectionID: UUID) {
        cancelPending(for: connectionID)
    }

    func cancelPending(for connectionID: UUID) {
        guard activeApproval?.prompt.connectionID == connectionID else { return }
        cancelCurrentApproval(approved: false)
    }

    private func completeCurrentApproval(_ outcome: ApprovalOutcome) {
        guard let active = activeApproval else { return }
        activeApproval = nil
        pendingApproval = nil
        active.timeoutTask.cancel()
        active.continuation.resume(returning: outcome)
    }

    private func cancelCurrentApproval(approved: Bool) {
        completeCurrentApproval(ApprovalOutcome(
            approved: approved,
            grantWindow: false,
            windowSeconds: 0,
            allowPlainRead: false
        ))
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
        if let cmd = prompt.commandPreview, !cmd.isEmpty {
            return "\(prompt.summaryTitle) (\(cmd))"
        }
        return prompt.summaryTitle
    }

    // MARK: - Core RPC Dispatch

    func handleDecryptedRequest(
        _ plainData: Data,
        connectionID: UUID,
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
        let (tier, requiredCap) = classifyOperation(op: op, request: request)

        if let lease = activeLease {
            guard vault.isUnlocked else {
                throw CLIError.simple(.vaultLocked, "Vault is locked; unlock Keyfold desktop app")
            }
            guard lease.capabilities.contains(requiredCap) else {
                appendAudit(actor: actorLabel, op: op, target: request.string("item"), outcome: "scope_denied")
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
        } else {
            // Interactive CLI path: check active auth window or prompt on-demand Touch ID / Master Password!
            let needsPrompt = shouldPromptInteractive(tier: tier, op: op, vault: vault)
            if needsPrompt {
                try await requestHumanApproval(
                    vault: vault,
                    request: request,
                    reqID: reqID,
                    op: op,
                    tier: tier,
                    connectionID: connectionID,
                    notifyPending: notifyPending
                )
            }
            try enforceRateLimitIfSecret(tier: tier, actor: actorLabel, op: op)
            if interactiveGrant != nil {
                interactiveGrant?.lastUsedAt = Date()
                interactiveGrant?.useCount += 1
                refreshSessionsSnapshot()
            }
        }

        guard vault.stayUnlocked(active: false) else {
            throw CLIError.simple(.vaultLocked)
        }

        let scope = effectiveScope(lease: activeLease)
        let data = try executeAuthorizedVaultOp(vault: vault, op: op, request: request, scope: scope, actor: actorLabel)
        // An approved command or agent is at work, so its successful reads count as use.
        vault.stayUnlocked(active: true)
        return data
    }

    private func classifyOperation(op: String, request: BrowserJSON) -> (CLIOperationTier, String) {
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
        case "save_item":
            return (.l3Write, "write")
        default:
            return (.l2SecretRead, "unknown")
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

    private func requestHumanApproval(
        vault: VaultController,
        request: BrowserJSON,
        reqID: String,
        op: String,
        tier: CLIOperationTier,
        connectionID: UUID,
        notifyPending: @escaping @Sendable (Data) -> Void
    ) async throws {
        if let until = denialCooldownUntil, until > .now {
            throw CLIError.simple(.approvalCooldown)
        }
        guard activeApproval == nil else {
            throw CLIError.simple(.approvalBusy)
        }

        let ctx = request["clientContext"] as? BrowserJSON ?? [:]
        let cwd = ctx.string("cwd")
        let hint = ctx.string("terminalHint")
        let cmdPreview = request.string("command").isEmpty ? ctx.string("command") : request.string("command")

        let (summaryTitle, targetVaults, targetItems) = describeApprovalTargets(op: op, request: request, vault: vault)

        let allowWindow = op != "create_session" && tier != .l3Write && authWindowSeconds > 0
        let proposedCaps = (request["allow"] as? [String]) ?? []
        let proposedTTL = request["ttlSec"] as? Int
        let proposedName = op == "create_session" ? request.string("name") : nil

        let prompt = CLIApprovalPrompt(
            id: UUID(),
            connectionID: connectionID,
            tier: tier,
            operation: op,
            summaryTitle: summaryTitle,
            targetVaults: targetVaults,
            targetItems: targetItems,
            commandPreview: cmdPreview.isEmpty ? nil : cmdPreview,
            clientCwd: cwd,
            terminalHint: hint.isEmpty ? "CLI" : hint,
            isVaultLocked: !vault.isUnlocked,
            canUseBiometry: vault.isUnlocked ? canEvaluateSystemBiometry() : vault.biometricQuickUnlockEnabled,
            allowWindowOption: allowWindow,
            defaultWindowSeconds: authWindowSeconds,
            proposedSessionName: proposedName,
            proposedCapabilities: proposedCaps,
            proposedTTLSeconds: proposedTTL
        )

        // Immediately emit encrypted two-phase `awaiting_approval` status frame to CLI.
        let pendingBytes = encodeJSON([
            "id": reqID,
            "pending": true,
            "state": "awaiting_approval",
            "timeoutSec": Self.approvalTimeoutSeconds,
            "reason": prompt.canUseBiometry ? "biometric_or_password" : "master_password",
        ])
        notifyPending(pendingBytes)

        // Bring Keyfold Desktop to foreground so the user immediately sees the approval card.
        NSApp?.activate(ignoringOtherApps: true)

        let outcome = await withCheckedContinuation { (cont: CheckedContinuation<ApprovalOutcome, Never>) in
            let timeoutTask = Task { @MainActor [weak self] in
                try? await Task.sleep(for: .seconds(Self.approvalTimeoutSeconds))
                guard let self, self.activeApproval?.prompt.id == prompt.id else { return }
                self.cancelCurrentApproval(approved: false)
            }
            self.activeApproval = ActiveApproval(prompt: prompt, continuation: cont, timeoutTask: timeoutTask)
            self.pendingApproval = prompt
        }

        guard outcome.approved else {
            appendAudit(actor: "CLI", op: op, target: targetItems.joined(separator: ", "), outcome: "denied")
            throw CLIError.simple(.approvalDenied)
        }

        if outcome.grantWindow && outcome.windowSeconds > 0 {
            let now = Date()
            let idle = TimeInterval(outcome.windowSeconds)
            let maxTTL = max(idle, 3600)
            interactiveGrant = InteractiveGrant(
                id: "int_" + UUID().uuidString.prefix(8).lowercased(),
                createdAt: now,
                lastUsedAt: now,
                maxExpiresAt: now.addingTimeInterval(maxTTL),
                idleTimeout: idle,
                approvedVaultIDs: restrictVaults ? allowedVaultIDs : nil,
                allowsPlainRead: outcome.allowPlainRead,
                useCount: 0
            )
            refreshSessionsSnapshot()
        }
    }

    private func describeApprovalTargets(
        op: String,
        request: BrowserJSON,
        vault: VaultController
    ) -> (String, [String], [String]) {
        switch op {
        case "resolve_refs":
            let refs = (request["refs"] as? [String]) ?? []
            let itemEnvs = (request["itemEnvs"] as? [BrowserJSON]) ?? []
            var vSet: [String] = []
            var iSet: [String] = []
            for r in refs {
                if let parsed = try? CLISecretRef.parse(r) {
                    if !vSet.contains(parsed.vault) { vSet.append(parsed.vault) }
                    let label = "\(parsed.item) · \(parsed.field)"
                    if !iSet.contains(label) { iSet.append(label) }
                }
            }
            for ie in itemEnvs {
                let vn = ie.string("vault")
                let it = ie.string("item")
                if !vn.isEmpty && !vSet.contains(vn) { vSet.append(vn) }
                if !it.isEmpty && !iSet.contains(it) { iSet.append(it) }
            }
            let purpose = request.string("purpose")
            let titleKey = purpose == "run" ? "cli.promptRunTitle" : (purpose == "inject" ? "cli.promptInjectTitle" : "cli.promptReadTitle")
            return (kfTr(titleKey), vSet, iSet)
        case "item_get":
            let reveal = request["reveal"] as? Bool == true
            return (
                kfTr(reveal ? "cli.promptReadTitle" : "cli.promptListTitle"),
                request.string("vault").isEmpty ? [] : [request.string("vault")],
                [request.string("item")]
            )
        case "totp":
            return (
                kfTr("cli.promptTotpTitle"),
                request.string("vault").isEmpty ? [] : [request.string("vault")],
                [request.string("item")]
            )
        case "save_item":
            return (
                kfTr("cli.promptSaveTitle"),
                request.string("vault").isEmpty ? [] : [request.string("vault")],
                [request.string("title")]
            )
        case "create_session":
            let vaultsList = (request["vaults"] as? [String]) ?? []
            let itemsList = (request["items"] as? [String]) ?? []
            return (kfTr("cli.promptSessionTitle"), vaultsList, itemsList)
        default:
            let vNames = vault.isUnlocked ? vault.cliVisibleVaults(scope: effectiveScope(lease: nil)).map(\.name) : []
            return (kfTr("cli.promptListTitle"), vNames, [])
        }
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

            let matched = vault.cliVisibleItems(scope: scope).filter { item in
                if let vf = vaultFilter, item.vaultID != vf { return false }
                if let kf = kindFilter, item.itemKind != kf { return false }
                if !query.isEmpty {
                    let hay = "\(item.title) \(item.domains.joined(separator: " ")) \(item.username) \(item.subtitleText)".lowercased()
                    if !hay.contains(query) { return false }
                }
                return true
            }
            appendAudit(actor: actor, op: op, target: "\(matched.count) items", outcome: "ok")
            return ["items": matched.map { vault.cliItemSummaryJSON($0) }]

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
            let targetVaultID: UUID?
            let rawVault = request.string("vault")
            if !rawVault.isEmpty {
                targetVaultID = try vault.cliResolveVault(identifier: rawVault, scope: scope).id
            } else {
                targetVaultID = vault.cliVisibleVaults(scope: scope).first(where: \.isDefault)?.id
                    ?? vault.cliVisibleVaults(scope: scope).first?.id
            }
            let metaData = try JSONSerialization.data(withJSONObject: request["devMeta"] as? [String: String] ?? [:])
            let meta = try JSONDecoder().decode(DevCredentialMeta.self, from: metaData)
            var reqDomains = (request["domains"] as? [String])?.filter { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty } ?? []
            let singleDom = request.string("domain").trimmingCharacters(in: .whitespacesAndNewlines)
            if reqDomains.isEmpty && !singleDom.isEmpty {
                reqDomains = [singleDom]
            }
            let saved = try vault.saveLoginItem(
                existingID: nil,
                vaultID: targetVaultID,
                itemKind: kind,
                title: request.string("title"),
                domains: reqDomains,
                username: request.string("username"),
                password: request.string("password"),
                notes: request.string("notes"),
                devMeta: meta
            )
            appendAudit(actor: actor, op: "save_item", target: saved.title, outcome: "ok")
            return ["saved": true, "item": vault.cliItemSummaryJSON(saved)]

        case "create_session":
            let name = request.string("name").trimmingCharacters(in: .whitespacesAndNewlines)
            let finalName = name.isEmpty ? "Agent Session" : name
            let rawVaults = (request["vaults"] as? [String]) ?? []
            let rawItems = (request["items"] as? [String]) ?? []
            let rawCaps = Set(((request["allow"] as? [String]) ?? ["list", "run"]).map { $0.lowercased() })
            let allowedCaps = rawCaps.intersection(["list", "run", "read", "inject", "totp", "write"])
            guard !allowedCaps.isEmpty else {
                throw CLIError.simple(.invalidRequest, "No valid capabilities specified")
            }
            let rawCmds = Set(((request["allowCommands"] as? [String]) ?? []).map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty })
            let ttl = min(86_400, max(60, request["ttlSec"] as? Int ?? 1800))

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
            let expires = now.addingTimeInterval(TimeInterval(ttl))

            agentLeases[leaseID] = ScopedAgentLease(
                id: leaseID,
                tokenHash: tokenHash,
                name: finalName,
                vaultIDs: scopedVaultIDs,
                itemIDs: scopedItemIDs,
                capabilities: allowedCaps,
                allowedCommands: rawCmds,
                createdAt: now,
                expiresAt: expires,
                useCount: 0
            )
            refreshSessionsSnapshot()
            appendAudit(actor: "CLI", op: "create_session", target: "\(finalName) (\(ttl)s)", outcome: "ok")
            return [
                "id": leaseID,
                "name": finalName,
                "token": token,
                "capabilities": Array(allowedCaps).sorted(),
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
