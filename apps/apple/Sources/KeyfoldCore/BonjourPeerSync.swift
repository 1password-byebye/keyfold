import CryptoKit
import Foundation
import KeyfoldTransport
import Network

// MARK: - Bonjour Peer Discovery

public struct DiscoveredBonjourPeer: Identifiable, Sendable, Equatable {
    public let id: String
    public let displayName: String
    public let serviceType: String
    public let discoveredAt: Date
    public let endpoint: NWEndpoint?

    public init(
        id: String,
        displayName: String,
        serviceType: String = "_keyfold._tcp",
        discoveredAt: Date = Date(),
        endpoint: NWEndpoint? = nil
    ) {
        self.id = id
        self.displayName = displayName
        self.serviceType = serviceType
        self.discoveredAt = discoveredAt
        self.endpoint = endpoint
    }

    public static func == (lhs: DiscoveredBonjourPeer, rhs: DiscoveredBonjourPeer) -> Bool {
        lhs.id == rhs.id && lhs.displayName == rhs.displayName && lhs.serviceType == rhs.serviceType
    }
}

/// Local-network Bonjour peer locator using Apple `Network.framework`.
///
/// Security invariant (`docs/architecture.md`):
/// Discovery results are ONLY used for network location — never as a trust anchor.
/// Pairing uses ephemeral X-Wing HPKE + 6-group mutual fingerprint confirmation,
/// and sync exchanges authenticated immutable ciphertext objects.
@MainActor
public final class BonjourPeerLocator: ObservableObject {
    public nonisolated static let serviceType = "_keyfold._tcp"

    @Published public private(set) var discoveredPeers: [DiscoveredBonjourPeer] = []
    @Published public private(set) var isBrowsing: Bool = false

    private var browser: NWBrowser?

    public init() {}

    public func startBrowsing() {
        stopBrowsing()
        let descriptor = NWBrowser.Descriptor.bonjour(type: Self.serviceType, domain: "local.")
        let params = NWParameters()
        params.includePeerToPeer = true

        let browser = NWBrowser(for: descriptor, using: params)
        browser.browseResultsChangedHandler = { [weak self] results, _ in
            let mapped: [DiscoveredBonjourPeer] = results.compactMap { result in
                if case let .service(name, type, _, _) = result.endpoint {
                    return DiscoveredBonjourPeer(
                        id: "\(name).\(type)",
                        displayName: name,
                        serviceType: type,
                        endpoint: result.endpoint
                    )
                }
                return nil
            }
            Task { @MainActor [weak self] in
                self?.discoveredPeers = mapped
            }
        }
        browser.stateUpdateHandler = { [weak self] state in
            Task { @MainActor [weak self] in
                if case .ready = state {
                    self?.isBrowsing = true
                } else if case .failed = state {
                    self?.isBrowsing = false
                }
            }
        }
        browser.start(queue: .global(qos: .userInitiated))
        self.browser = browser
        self.isBrowsing = true
    }

    public func stopBrowsing() {
        browser?.cancel()
        browser = nil
        isBrowsing = false
    }
}

// MARK: - X-Wing Pairing Payloads & Framing

public struct PairingOfferDTO: Codable, Sendable, Equatable {
    public let receiverDeviceName: String
    public let receiverDeviceIDHex: String
    public let xwingPublicKeyBase64: String // 1216 bytes
    public let sessionNonceBase64: String   // 16 bytes
    public let expiresAtUnix: UInt64

    public var xwingPublicKey: Data? { Data(base64Encoded: xwingPublicKeyBase64) }
    public var sessionNonce: Data? { Data(base64Encoded: sessionNonceBase64) }
}

/// Encrypted payload transferred strictly inside X-Wing HPKE during face-to-face pairing.
public struct PairingSecretPayload: Codable, Sendable, Equatable {
    public let vaultID: Data
    public let displayName: String
    public let glyphRaw: String
    public let keyGeneration: UInt32
    public let secretKey: Data       // 32 bytes
    public let wrappedRootKey: Data  // 115 bytes KFW1
    public let senderDeviceName: String
    public let senderDeviceIDHex: String
}

/// Active receiver-side ephemeral X-Wing pairing session (single-use + TTL + immediate seed wipe).
public final class EphemeralPairingSession: @unchecked Sendable {
    private let lock = NSLock()
    private var seed: [UInt8]
    private var consumed: Bool = false
    public let offer: PairingOfferDTO

    public init(receiverDeviceName: String, receiverDeviceIDHex: String, ttlSeconds: UInt64 = 180) throws {
        let kp = try RustCryptoCore.generateXWingKeyPair()
        let nonce = try RustCryptoCore.generateVaultID()
        let expires = UInt64(Date().timeIntervalSince1970) + ttlSeconds
        self.seed = [UInt8](kp.seed)
        self.offer = PairingOfferDTO(
            receiverDeviceName: receiverDeviceName,
            receiverDeviceIDHex: receiverDeviceIDHex,
            xwingPublicKeyBase64: kp.publicKey.base64EncodedString(),
            sessionNonceBase64: nonce.base64EncodedString(),
            expiresAtUnix: expires
        )
    }

    public func openOnce(encapsulatedKey: Data, aad: Data, ciphertext: Data) throws -> PairingSecretPayload {
        let seedData: Data = try {
            lock.lock()
            defer { lock.unlock() }
            if consumed { throw KeyfoldCryptoError.pairingConsumed }
            if UInt64(Date().timeIntervalSince1970) > offer.expiresAtUnix {
                wipeLocked()
                throw KeyfoldCryptoError.pairingExpired
            }
            consumed = true
            let copy = Data(seed)
            wipeLocked()
            return copy
        }()

        let info = Data("keyfold/v0/pair-lan".utf8)
        let plaintext = try RustCryptoCore.openXWingHPKE(
            recipientSeed: seedData,
            encapsulatedKey: encapsulatedKey,
            info: info,
            aad: aad,
            ciphertext: ciphertext
        )
        return try JSONDecoder().decode(PairingSecretPayload.self, from: plaintext)
    }

    public func cancel() {
        lock.lock()
        defer { lock.unlock() }
        consumed = true
        wipeLocked()
    }

    private func wipeLocked() {
        for i in seed.indices { seed[i] = 0 }
        seed.removeAll(keepingCapacity: false)
    }

    deinit {
        cancel()
    }
}

public enum LANPeerError: LocalizedError, Equatable, Sendable {
    case connectionFailed(String)
    case malformedFrame
    case frameTooLarge
    case remoteError(String)
    case pairingNotActive
    case fingerprintMismatch

    public var errorDescription: String? {
        switch self {
        case .connectionFailed(let msg): return "局域网连接失败：\(msg)"
        case .malformedFrame: return "对端返回了无法解析的协议帧"
        case .frameTooLarge: return "消息体积超过 4 MiB 安全上限"
        case .remoteError(let msg): return "对端拒绝请求：\(msg)"
        case .pairingNotActive: return "对端尚未开启当面配对接收窗口"
        case .fingerprintMismatch: return "安全指纹核对不一致，已中止配对"
        }
    }
}

private struct FrameEnvelope: Codable, Sendable {
    var op: String
    var spaceID: String?
    var objectID: String?
    var cursor: String?
    var ok: Bool?
    var error: String?
    var ids: [String]?
    var next: String?
    var deviceName: String?
    var heads: [String]?
    var pairingOffer: PairingOfferDTO?
    var encapsulatedKeyBase64: String?
    var aadBase64: String?
}

private enum FrameCodec {
    static let maxFrameBytes = (4 * 1024 * 1024) + 32_768 + 9

    /// Delegates canonical `KFS1` framing to shared Rust `core/sync::wire` so iOS, macOS,
    /// Android, and Windows emit byte-for-byte identical LAN wire frames.
    static func encode(header: FrameEnvelope, payload: Data = Data()) throws -> Data {
        let headerData = try JSONEncoder().encode(header)
        do {
            return try RustCryptoCore.encodeWireFrame(headerJSON: headerData, payload: payload)
        } catch {
            throw LANPeerError.frameTooLarge
        }
    }

    static func decode(_ body: Data) throws -> (FrameEnvelope, Data) {
        let decoded: (headerJSON: Data, payload: Data)
        do {
            decoded = try RustCryptoCore.decodeWireFrame(body: body)
        } catch {
            throw LANPeerError.malformedFrame
        }
        let env = try JSONDecoder().decode(FrameEnvelope.self, from: decoded.headerJSON)
        return (env, decoded.payload)
    }

    static func send(_ data: Data, over connection: NWConnection) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            connection.send(content: data, completion: .contentProcessed { err in
                if let err {
                    cont.resume(throwing: LANPeerError.connectionFailed(err.localizedDescription))
                } else {
                    cont.resume()
                }
            })
        }
    }

    static func receiveExact(_ count: Int, over connection: NWConnection) async throws -> Data {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Data, Error>) in
            connection.receive(minimumIncompleteLength: count, maximumLength: count) { data, _, isComplete, err in
                if let err {
                    cont.resume(throwing: LANPeerError.connectionFailed(err.localizedDescription))
                    return
                }
                guard let data, data.count == count else {
                    cont.resume(throwing: LANPeerError.connectionFailed(isComplete ? "对端已关闭连接" : "读取数据不完整"))
                    return
                }
                cont.resume(returning: data)
            }
        }
    }

    static func receiveFrame(over connection: NWConnection) async throws -> (FrameEnvelope, Data) {
        let lenBytes = try await receiveExact(4, over: connection)
        let base = lenBytes.startIndex
        let totalLen = Int(
            (UInt32(lenBytes[base]) << 24)
            | (UInt32(lenBytes[base + 1]) << 16)
            | (UInt32(lenBytes[base + 2]) << 8)
            | UInt32(lenBytes[base + 3])
        )
        guard totalLen >= 4, totalLen <= maxFrameBytes else { throw LANPeerError.frameTooLarge }
        let body = try await receiveExact(totalLen, over: connection)
        return try decode(body)
    }
}

// MARK: - Real LAN Peer Sync Server (`NWListener` advertising `_keyfold._tcp`)

/// Local-network direct peer server implementing the framed Keyfold v0 ciphertext exchange
/// AND ephemeral X-Wing HPKE face-to-face pairing receiver.
public final class LANPeerSyncServer: @unchecked Sendable {
    public struct Delegate: Sendable {
        public let deviceName: @Sendable () -> String
        public let listObjects: @Sendable (_ spaceID: String, _ after: String?) -> (ids: [String], next: String?)
        public let fetchObject: @Sendable (_ spaceID: String, _ objectID: String) -> Data?
        public let receiveObject: @Sendable (_ spaceID: String, _ objectID: String, _ bytes: Data) -> Bool
        public let currentHeads: @Sendable (_ spaceID: String) -> [String]
        public let activePairingSession: @Sendable () -> EphemeralPairingSession?
        public let onPairingReceived: @Sendable (_ payload: PairingSecretPayload) async -> Bool

        public init(
            deviceName: @escaping @Sendable () -> String,
            listObjects: @escaping @Sendable (_ spaceID: String, _ after: String?) -> (ids: [String], next: String?),
            fetchObject: @escaping @Sendable (_ spaceID: String, _ objectID: String) -> Data?,
            receiveObject: @escaping @Sendable (_ spaceID: String, _ objectID: String, _ bytes: Data) -> Bool,
            currentHeads: @escaping @Sendable (_ spaceID: String) -> [String],
            activePairingSession: @escaping @Sendable () -> EphemeralPairingSession?,
            onPairingReceived: @escaping @Sendable (_ payload: PairingSecretPayload) async -> Bool
        ) {
            self.deviceName = deviceName
            self.listObjects = listObjects
            self.fetchObject = fetchObject
            self.receiveObject = receiveObject
            self.currentHeads = currentHeads
            self.activePairingSession = activePairingSession
            self.onPairingReceived = onPairingReceived
        }
    }

    private let listener: NWListener
    private let delegate: Delegate
    private let queue = DispatchQueue(label: "app.keyfold.lan-sync-server", qos: .userInitiated)
    public private(set) var boundPort: UInt16 = 0

    public init(advertiseName: String?, port: UInt16? = nil, delegate: Delegate) throws {
        let params = NWParameters.tcp
        params.includePeerToPeer = true
        if let port, let nwPort = NWEndpoint.Port(rawValue: port) {
            self.listener = try NWListener(using: params, on: nwPort)
        } else {
            self.listener = try NWListener(using: params)
        }
        if let advertiseName {
            self.listener.service = NWListener.Service(name: advertiseName, type: BonjourPeerLocator.serviceType)
        }
        self.delegate = delegate
    }

    public func start() async throws -> UInt16 {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<UInt16, Error>) in
            let resumed = LockedFlag()
            listener.stateUpdateHandler = { [weak self] state in
                switch state {
                case .ready:
                    let p = self?.listener.port?.rawValue ?? 0
                    self?.boundPort = p
                    if resumed.trySet() {
                        cont.resume(returning: p)
                    }
                case .failed(let err):
                    if resumed.trySet() {
                        cont.resume(throwing: LANPeerError.connectionFailed(err.localizedDescription))
                    }
                case .cancelled:
                    if resumed.trySet() {
                        cont.resume(throwing: LANPeerError.connectionFailed("监听已取消"))
                    }
                default:
                    break
                }
            }
            listener.newConnectionHandler = { [weak self] conn in
                self?.handleIncoming(conn)
            }
            listener.start(queue: queue)
        }
    }

    public func stop() {
        listener.cancel()
    }

    private func handleIncoming(_ conn: NWConnection) {
        conn.start(queue: queue)
        Task { [delegate] in
            defer { conn.cancel() }
            do {
                let (req, payload) = try await FrameCodec.receiveFrame(over: conn)
                let (respEnv, respPayload) = await Self.process(req: req, payload: payload, delegate: delegate)
                let encoded = try FrameCodec.encode(header: respEnv, payload: respPayload)
                try await FrameCodec.send(encoded, over: conn)
            } catch {
                // Connection closed or malformed frame: fail closed cleanly.
            }
        }
    }

    private static func process(
        req: FrameEnvelope,
        payload: Data,
        delegate: Delegate
    ) async -> (FrameEnvelope, Data) {
        switch req.op {
        case "LIST":
            guard let spaceID = req.spaceID else {
                return (FrameEnvelope(op: "ERR", ok: false, error: "missing_space"), Data())
            }
            let page = delegate.listObjects(spaceID, req.cursor)
            return (FrameEnvelope(op: "LIST_OK", ok: true, ids: page.ids, next: page.next), Data())

        case "FETCH":
            guard let spaceID = req.spaceID, let objectID = req.objectID,
                  let data = delegate.fetchObject(spaceID, objectID) else {
                return (FrameEnvelope(op: "ERR", ok: false, error: "not_found"), Data())
            }
            return (FrameEnvelope(op: "FETCH_OK", ok: true), data)

        case "PUT":
            guard let spaceID = req.spaceID, let objectID = req.objectID, !payload.isEmpty else {
                return (FrameEnvelope(op: "ERR", ok: false, error: "invalid_put"), Data())
            }
            // Enforce SHA-256 content addressing before passing to vault storage.
            let actualHex = Data(SHA256.hash(data: payload)).map { String(format: "%02x", $0) }.joined()
            guard actualHex == objectID else {
                return (FrameEnvelope(op: "ERR", ok: false, error: "digest_mismatch"), Data())
            }
            let accepted = delegate.receiveObject(spaceID, objectID, payload)
            return accepted
                ? (FrameEnvelope(op: "PUT_OK", ok: true), Data())
                : (FrameEnvelope(op: "ERR", ok: false, error: "rejected"), Data())

        case "CHECKPOINT":
            guard let spaceID = req.spaceID else {
                return (FrameEnvelope(op: "ERR", ok: false, error: "missing_space"), Data())
            }
            let heads = delegate.currentHeads(spaceID)
            return (FrameEnvelope(op: "CHECKPOINT_OK", ok: true, deviceName: delegate.deviceName(), heads: heads), Data())

        case "PAIR_INFO":
            guard let session = delegate.activePairingSession() else {
                return (FrameEnvelope(op: "ERR", ok: false, error: "pairing_not_active"), Data())
            }
            return (FrameEnvelope(op: "PAIR_INFO_OK", ok: true, pairingOffer: session.offer), Data())

        case "PAIR_SUBMIT":
            guard let session = delegate.activePairingSession(),
                  let encB64 = req.encapsulatedKeyBase64,
                  let aadB64 = req.aadBase64,
                  let encKey = Data(base64Encoded: encB64),
                  let aad = Data(base64Encoded: aadB64) else {
                return (FrameEnvelope(op: "ERR", ok: false, error: "pairing_not_active"), Data())
            }
            do {
                let opened = try session.openOnce(encapsulatedKey: encKey, aad: aad, ciphertext: payload)
                let ok = await delegate.onPairingReceived(opened)
                return ok
                    ? (FrameEnvelope(op: "PAIR_OK", ok: true, deviceName: delegate.deviceName()), Data())
                    : (FrameEnvelope(op: "ERR", ok: false, error: "import_failed"), Data())
            } catch {
                return (FrameEnvelope(op: "ERR", ok: false, error: "\(error)"), Data())
            }

        default:
            return (FrameEnvelope(op: "ERR", ok: false, error: "unknown_op"), Data())
        }
    }
}

// MARK: - Real LAN Peer Client (`CiphertextTransport` over `NWConnection`)

/// Direct LAN client implementing `CiphertextTransport` AND X-Wing HPKE pairing over `NWConnection`.
public final class LANPeerTransport: CiphertextTransport, Sendable {
    public let endpoint: NWEndpoint
    public let spaceID: String

    public init(endpoint: NWEndpoint, spaceID: String) {
        self.endpoint = endpoint
        self.spaceID = spaceID
    }

    public init(host: String, port: UInt16, spaceID: String) {
        let nwPort = NWEndpoint.Port(rawValue: port) ?? .http
        self.endpoint = .hostPort(host: NWEndpoint.Host(host), port: nwPort)
        self.spaceID = spaceID
    }

    private func request(_ env: FrameEnvelope, payload: Data = Data()) async throws -> (FrameEnvelope, Data) {
        let params = NWParameters.tcp
        params.includePeerToPeer = true
        let conn = NWConnection(to: endpoint, using: params)
        let queue = DispatchQueue(label: "app.keyfold.lan-sync-client", qos: .userInitiated)

        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            let resumed = LockedFlag()
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if resumed.trySet() { cont.resume() }
                case .failed(let err):
                    if resumed.trySet() { cont.resume(throwing: LANPeerError.connectionFailed(err.localizedDescription)) }
                case .waiting(let err):
                    if resumed.trySet() { cont.resume(throwing: LANPeerError.connectionFailed(err.localizedDescription)) }
                case .cancelled:
                    if resumed.trySet() { cont.resume(throwing: LANPeerError.connectionFailed("连接被取消")) }
                default:
                    break
                }
            }
            conn.start(queue: queue)
        }
        defer { conn.cancel() }

        let encoded = try FrameCodec.encode(header: env, payload: payload)
        try await FrameCodec.send(encoded, over: conn)
        let (respEnv, respPayload) = try await FrameCodec.receiveFrame(over: conn)
        if respEnv.ok != true {
            throw LANPeerError.remoteError(respEnv.error ?? "unknown")
        }
        return (respEnv, respPayload)
    }

    // MARK: CiphertextTransport

    public func list(after cursor: Data?) async throws -> ObjectPage {
        let cursorStr = cursor.flatMap { String(data: $0, encoding: .utf8) }
        let (resp, _) = try await request(FrameEnvelope(op: "LIST", spaceID: spaceID, cursor: cursorStr))
        let ids: [ObjectID] = try (resp.ids ?? []).map { hex in
            guard let raw = Data(hex64: hex) else { throw TransportError.invalidID }
            return try ObjectID(digest: raw)
        }
        return ObjectPage(ids: ids, next: resp.next.map { Data($0.utf8) })
    }

    public func put(_ object: SealedObject) async throws {
        let hexID = object.id.digest.map { String(format: "%02x", $0) }.joined()
        _ = try await request(FrameEnvelope(op: "PUT", spaceID: spaceID, objectID: hexID), payload: object.bytes)
    }

    public func fetch(_ id: ObjectID, limit: Int) async throws -> Data {
        let hexID = id.digest.map { String(format: "%02x", $0) }.joined()
        let (_, payload) = try await request(FrameEnvelope(op: "FETCH", spaceID: spaceID, objectID: hexID))
        guard !payload.isEmpty, payload.count <= limit else { throw TransportError.invalidLength }
        return payload
    }

    // MARK: Checkpoint & X-Wing Pairing Extensions

    public func exchangeCheckpoint(localHeads: [String]) async throws -> (deviceName: String, remoteHeads: [String]) {
        let (resp, _) = try await request(FrameEnvelope(op: "CHECKPOINT", spaceID: spaceID, heads: localHeads))
        return (resp.deviceName ?? "可信设备", resp.heads ?? [])
    }

    public func fetchPairingOffer() async throws -> PairingOfferDTO {
        let (resp, _) = try await request(FrameEnvelope(op: "PAIR_INFO"))
        guard let offer = resp.pairingOffer else { throw LANPeerError.pairingNotActive }
        return offer
    }

    public func submitPairingPayload(
        encapsulatedKey: Data,
        aad: Data,
        ciphertext: Data
    ) async throws -> String {
        let (resp, _) = try await request(
            FrameEnvelope(
                op: "PAIR_SUBMIT",
                encapsulatedKeyBase64: encapsulatedKey.base64EncodedString(),
                aadBase64: aad.base64EncodedString()
            ),
            payload: ciphertext
        )
        return resp.deviceName ?? "新设备"
    }
}

private final class LockedFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var flag = false

    func trySet() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if flag { return false }
        flag = true
        return true
    }
}

private extension Data {
    init?(hex64: String) {
        guard hex64.count == 64 else { return nil }
        var out = Data(capacity: 32)
        var idx = hex64.startIndex
        while idx < hex64.endIndex {
            let next = hex64.index(idx, offsetBy: 2)
            guard let b = UInt8(hex64[idx..<next], radix: 16) else { return nil }
            out.append(b)
            idx = next
        }
        self = out
    }
}
