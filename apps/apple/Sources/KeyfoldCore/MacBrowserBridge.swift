#if os(macOS)
import Combine
import CryptoKit
import Foundation
import Security

// Pairing keys are local to the Mac. They do not unlock the vault or sync.
protocol BrowserGrantStore {
    func read(_ client: String) throws -> SymmetricKey?
    func add(_ key: SymmetricKey, for client: String) throws
    func forget() throws
}

private struct MacBrowserGrants: BrowserGrantStore {
    private var base: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecUseDataProtectionKeychain as String: true,
         kSecAttrService as String: KeyfoldBuild.keychainService("browser-grant.v1")]
    }

    func read(_ client: String) throws -> SymmetricKey? {
        var query = base
        query[kSecAttrAccount as String] = client
        query[kSecReturnData as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data, data.count == 32
        else { throw BrowserError.grant_failed }
        return SymmetricKey(data: data)
    }

    func add(_ key: SymmetricKey, for client: String) throws {
        var query = base
        query[kSecAttrAccount as String] = client
        query[kSecValueData as String] = key.withUnsafeBytes { Data($0) }
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        guard SecItemAdd(query as CFDictionary, nil) == errSecSuccess else { throw BrowserError.grant_failed }
    }

    func forget() throws {
        let status = SecItemDelete(base as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw BrowserError.grant_failed }
    }
}

@MainActor
public final class MacBrowserBridge: ObservableObject {
    public static let shared = MacBrowserBridge(grants: MacBrowserGrants())
    public struct Prompt: Identifiable {
        public let id: UUID
        public let code: String
        public let enterInBrowser: Bool
        public let browser: String
        fileprivate let client: String
        fileprivate let expires: ContinuousClock.Instant
    }

    private struct Connection {
        var tunnel: BrowserTunnel
        let requiresCode: Bool
        var requested = false
        var authorized = false
    }

    @Published public private(set) var pending: Prompt?
    @Published public private(set) var connected = false
    @Published public private(set) var available = false
    @Published public var enabled = !UserDefaults.standard.bool(forKey: "disable-browser-sharing") {
        didSet {
            UserDefaults.standard.set(!enabled, forKey: "disable-browser-sharing")
            if !enabled { invalidate() }
        }
    }
    private var discovery: BrowserDiscovery?
    @Published public private(set) var autoConnectAvailable = false
    private var failedAttempts = 0
    private var retryAfter: ContinuousClock.Instant?
    private var connections: [UUID: Connection] = [:]
    private weak var vault: VaultController?
    private let grants: any BrowserGrantStore
    private let sessionLock: MacSessionLock

    init(grants: any BrowserGrantStore, sessionLock: MacSessionLock = .shared) {
        self.grants = grants
        self.sessionLock = sessionLock
    }

    func discoveryReady(_ ready: Bool) { autoConnectAvailable = ready }

    public func start(_ vault: VaultController, origins: Set<String>) {
        self.vault = vault
        if discovery == nil {
            discovery = try? BrowserDiscovery(bridge: self, origins: origins)
        }
        guard !available else { return }
        do {
            try start(vault, at: BrowserSocket.path)
        } catch { available = false }
    }

    func start(_ vault: VaultController, at path: String) throws {
        self.vault = vault
        try BrowserSocket.listenForConnections(at: path, bridge: self)
        available = true
    }

    public nonisolated static func runNativeHost() {
        BrowserSocket.relay(input: .standardInput, output: .standardOutput, path: BrowserSocket.path)
    }

    public func decide(_ prompt: Prompt, allow: Bool) throws {
        guard pending?.id == prompt.id else { return }
        defer { pending = nil }
        guard allow, !prompt.enterInBrowser, enabled, vault?.isUnlocked == true, let session = connections[prompt.id],
              prompt.expires > .now else { return }
        try grants.add(session.tunnel.pairingKey, for: prompt.client)
    }

    public func forget() throws {
        invalidate()
        try grants.forget()
    }

    public func invalidate() {
        pending = nil
        for id in connections.keys { connections[id]?.authorized = false }
        connected = false
    }

    func disconnect(_ id: UUID) {
        connections.removeValue(forKey: id)
        if pending?.id == id { pending = nil }
        updateConnected()
    }

    private func updateConnected() {
        let active = connections.values.contains(where: \.authorized)
        if active != connected { connected = active }
    }

    func receive(_ data: Data, from id: UUID, requiresCode: Bool = false) throws -> Data {
        guard let frame = try JSONSerialization.jsonObject(with: data) as? BrowserJSON
        else { throw BrowserError.invalid_frame }
        guard var session = connections[id] else {
            let tunnel = try BrowserTunnel(hello: frame)
            connections[id] = Connection(tunnel: tunnel, requiresCode: requiresCode)
            return try JSONSerialization.data(withJSONObject: tunnel.reply)
        }
        let request = try session.tunnel.open(frame)
        var result: BrowserJSON = ["id": request.string("id")]
        do {
            guard let vault else { throw BrowserError.vault_locked }
            if request.string("op") == "connect" {
                session.authorized = false
                result["data"] = try connect(&session, id, request)
            } else {
                guard enabled && session.authorized else { throw BrowserError.approval_required }
                // Only what the user did is marked active. Polls and lookups must not extend the session.
                guard vault.stayUnlocked(active: request["active"] as? Bool == true) else {
                    session.authorized = false
                    throw BrowserError.vault_locked
                }
                result["data"] = try vault.browserRequest(request)
            }
            result["ok"] = true
        } catch {
            result["ok"] = false
            result["error"] = BrowserError.responseCode(for: error)
        }
        let response = try session.tunnel.seal(result)
        connections[id] = session
        updateConnected()
        return response
    }

    private static func message(_ role: String, _ client: String, _ browser: String, _ tunnel: BrowserTunnel) -> Data {
        Data("keyfold/browser/v1/\(role)/\(client)/\(browser)/".utf8) + tunnel.binding
    }

    /// Only a browser that proves its saved pairing may put a prompt in front of the user.
    /// This never starts a pairing, and an unknown caller learns nothing else.
    private func unlock(_ session: Connection, _ request: BrowserJSON) -> String? {
        let method = request.string("unlock"), client = request.string("clientId")
        guard let vault, client.utf8.count == 32,
              let proof = Data(base64Encoded: request.string("proof")), let key = try? grants.read(client),
              HMAC<SHA256>.isValidAuthenticationCode(proof, authenticating:
                Self.message("extension", client, request.string("browser"), session.tunnel), using: key)
        else { return nil }
        return sessionLock.unlock(vault, usePassword: ["device": false, "password": true][method])
    }

    private func connect(_ session: inout Connection, _ id: UUID, _ request: BrowserJSON) throws -> BrowserJSON {
        guard enabled else { return ["state": "disabled"] }
        guard let vault, vault.stayUnlocked(active: false) else {
            return ["state": "locked", "unlock": unlock(session, request) ?? NSNull()]
        }
        let client = request.string("clientId"), browser = request.string("browser")
        guard client.utf8.count == 32, client.allSatisfy({ $0.isASCII && $0.isHexDigit }),
              ["Chrome", "Edge", "Brave", "Chromium"].contains(browser),
              let proof = Data(base64Encoded: request.string("proof"))
        else { throw BrowserError.invalid_client }
        let saved = try grants.read(client)
        var key = saved ?? session.tunnel.pairingKey
        let confirm = request["confirm"] as? Bool == true && saved == nil
        if confirm {
            guard let prompt = pending, prompt.id == id, prompt.enterInBrowser, prompt.expires > .now,
                  client == prompt.client, prompt.browser == browser else { return ["state": "denied"] }
            // This random code is never in the hello, the request or the reply.
            // A fresh pairing key is already bound to both ephemeral keys and nonces.
            let tag = HMAC<SHA256>.authenticationCode(
                for: Data(("keyfold/browser/v1/code/" + prompt.code).utf8), using: key)
            key = SymmetricKey(data: Data(tag))
        }
        let tunnel = session.tunnel
        func message(_ role: String) -> Data { Self.message(role, client, browser, tunnel) }
        guard HMAC<SHA256>.isValidAuthenticationCode(proof, authenticating: message("extension"), using: key)
        else {
            guard confirm else { return ["state": "revoked"] }
            failedAttempts += 1
            if failedAttempts >= 3 {
                pending = nil
                failedAttempts = 0
                retryAfter = .now.advanced(by: .seconds(30))
                return ["state": "cooldown"]
            }
            return ["state": "incorrect"]
        }
        if confirm {
            defer { pending = nil }
            try grants.add(key, for: client)
            failedAttempts = 0
        }
        if saved != nil || confirm {
            let tag = HMAC<SHA256>.authenticationCode(for: message("desktop"), using: key)
            session.authorized = true
            return ["state": "ready", "proof": Data(tag).base64EncodedString()]
        }
        if let retryAfter, retryAfter > .now { return ["state": "cooldown"] }
        if session.requested {
            guard let prompt = pending, prompt.id == id, prompt.expires > .now,
                  prompt.client == client, prompt.browser == browser else { return ["state": "denied"] }
            return ["state": prompt.enterInBrowser ? "code" : "pending"]
        }
        guard pending == nil, request["request"] as? Bool == true else { return ["state": "pair"] }
        // Older extensions can still use the native host + desktop approval.
        let enterInBrowser = session.requiresCode || request["pairByCode"] as? Bool == true
        let code = enterInBrowser ? String(format: "%06d", Int.random(in: 0..<1_000_000)) : session.tunnel.code
        session.requested = true
        pending = Prompt(id: id, code: code, enterInBrowser: enterInBrowser, browser: browser,
                         client: client, expires: .now.advanced(by: .seconds(120)))
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(120))
            if self?.pending?.id == id { self?.pending = nil }
        }
        return ["state": enterInBrowser ? "code" : "pending"]
    }
}
#endif
