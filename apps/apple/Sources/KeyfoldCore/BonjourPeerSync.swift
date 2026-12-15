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

    @Published public private(set) var discoveredPeers: [DiscoveredBonjourPeer] = [] {
        didSet { onResultsChanged?(discoveredPeers) }
    }
    var onResultsChanged: (([DiscoveredBonjourPeer]) -> Void)?
    @Published public private(set) var isBrowsing: Bool = false
    @Published public private(set) var discoveryError: String?

    /// A pairing advertisement is a temporary destination, never a trusted sync peer.
    public var pairingReceivers: [DiscoveredBonjourPeer] {
        discoveredPeers.filter { peer in
            let name = peer.displayName
            return peer.endpoint != nil && name.hasPrefix("kf-pair-") && name.utf8.count == 16
                && name.utf8.suffix(8).allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
        }.sorted { $0.displayName < $1.displayName }
    }

    private var browser: NWBrowser?

    public init() {}

    public func startBrowsing() {
        guard browser == nil || discoveryError != nil else { return }
        stopBrowsing()
        let descriptor = NWBrowser.Descriptor.bonjour(type: Self.serviceType, domain: "local.")
        let params = NWParameters()
        params.includePeerToPeer = true

        let browser = NWBrowser(for: descriptor, using: params)
        browser.browseResultsChangedHandler = { [weak self, weak browser] results, _ in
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
            Task { @MainActor [weak self, weak browser] in
                guard let browser, self?.browser === browser else { return }
                self?.discoveredPeers = mapped
            }
        }
        browser.stateUpdateHandler = { [weak self, weak browser] state in
            Task { @MainActor [weak self, weak browser] in
                guard let browser, self?.browser === browser else { return }
                switch state {
                case .ready:
                    self?.discoveryError = nil
                    self?.isBrowsing = true
                case .waiting(let error), .failed(let error):
                    self?.discoveredPeers = []
                    self?.isBrowsing = false
                    self?.discoveryError = error.localizedDescription
                default:
                    break
                }
            }
        }
        browser.start(queue: .global(qos: .userInitiated))
        self.browser = browser
    }

    public func stopBrowsing() {
        discoveredPeers = []
        browser?.cancel()
        browser = nil
        isBrowsing = false
        discoveryError = nil
    }
}

// MARK: - X-Wing Pairing Payloads & Framing

public struct PairingOfferDTO: Codable, Sendable, Equatable {
    public let protocolVersion: Int
    public let receiverDeviceName: String
    public let xwingPublicKeyBase64: String // 1216 bytes
    public let sessionNonceBase64: String   // 16 bytes
    public let expiresAtUnix: UInt64

    public var serviceName: String {
        "kf-pair-" + (sessionNonce ?? Data()).prefix(4).map { String(format: "%02x", $0) }.joined()
    }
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
    public let linkSecret: Data      // 32 bytes pairwise channel secret
    public let lanDiscoveryKey: Data // 32 bytes shared hourly-rotating discovery key (zero decryption power)
    public let senderDeviceName: String
    public let senderDeviceIDHex: String
}

/// Active receiver-side ephemeral X-Wing pairing session (single-use + TTL + immediate seed wipe).
public final class EphemeralPairingSession: @unchecked Sendable {
    private let lock = NSLock()
    private var seed: [UInt8]
    private var consumed: Bool = false
    public let offer: PairingOfferDTO
    public let code: String

    public init(receiverDeviceName: String, ttlSeconds: UInt64 = 180) throws {
        let kp = try RustCryptoCore.generateXWingKeyPair()
        let nonce = try RustCryptoCore.generateVaultID()
        let expires = UInt64(Date().timeIntervalSince1970) + ttlSeconds
        self.code = String(format: "%08d", Int.random(in: 0..<100_000_000))
        self.seed = [UInt8](kp.seed)
        self.offer = PairingOfferDTO(
            protocolVersion: 2,
            receiverDeviceName: receiverDeviceName,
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

        guard let nonce = offer.sessionNonce, aad == (try RustCryptoCore.buildPairingAAD(sessionNonce: nonce)) else {
            throw LANPeerError.fingerprintMismatch
        }
        let info = Data(("keyfold/v2/pair-lan/" + code).utf8)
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
        case .malformedFrame: return "无法读取另一台设备发来的数据，请确认两台设备的 Keyfold 都已更新。"
        case .frameTooLarge: return "单次传输的数据过大，已停止传输。"
        case .remoteError(let msg): return "另一台设备拒绝了连接。（\(msg)）"
        case .pairingNotActive: return "请在另一台设备上选择“从其他设备接收”。"
        case .fingerprintMismatch: return "无法确认设备身份。请检查两台设备是否已配对并解锁。"
        }
    }
}

private struct FrameEnvelope: Codable, Sendable {
    var op: String
    var tag: String?
    var nonce: String?
    var proof: String?
    var spaceID: String?
    var objectID: String?
    var cursor: String?
    var ok: Bool?
    var error: String?
    var ids: [String]?
    var next: String?
    var deviceName: String?
    var heads: [String]?
    var locked: Bool?
    var objectDigest: String?
    var objectCount: Int?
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

    static func receiveBody(over connection: NWConnection, limit: Int) async throws -> Data {
        let lenBytes = try await receiveExact(4, over: connection)
        let base = lenBytes.startIndex
        let totalLen = Int(
            (UInt32(lenBytes[base]) << 24)
            | (UInt32(lenBytes[base + 1]) << 16)
            | (UInt32(lenBytes[base + 2]) << 8)
            | UInt32(lenBytes[base + 3])
        )
        guard totalLen >= 4, totalLen <= limit else { throw LANPeerError.frameTooLarge }
        return try await receiveExact(totalLen, over: connection)
    }

    static func receiveFrame(over connection: NWConnection) async throws -> (FrameEnvelope, Data) {
        try decode(await receiveBody(over: connection, limit: 32_768))
    }
    static func receiveSecure(over connection: NWConnection, channel: LANChannel, reply: Bool) async throws -> (FrameEnvelope, Data) {
        let sealed = try await receiveBody(over: connection, limit: maxFrameBytes + 28)
        return try decode(channel.open(sealed, reply: reply))
    }
}

// MARK: - Real LAN Peer Sync Server (`NWListener` advertising `_keyfold._tcp`)

/// Reply returned by the server's `CHECKPOINT` handler.
public struct PeerCheckpointReply: Sendable, Equatable {
    public let heads: [String]
    public let locked: Bool
    public let objectDigest: String
    public let objectCount: Int

    public init(heads: [String], locked: Bool, objectDigest: String, objectCount: Int) {
        self.heads = heads
        self.locked = locked
        self.objectDigest = objectDigest
        self.objectCount = objectCount
    }
}

/// Client-side decoded checkpoint reply from a paired peer.
public struct PeerCheckpointResult: Sendable, Equatable {
    public let deviceName: String
    public let remoteHeads: [String]
    public let remoteLocked: Bool
    public let remoteObjectDigest: String?
    public let remoteObjectCount: Int?
}

/// Local-network direct peer server implementing authenticated LAN v3 ciphertext exchange
/// (both unlocked verified mode and locked blind-ciphertext mode) AND ephemeral X-Wing HPKE pairing.
public final class LANPeerSyncServer: @unchecked Sendable {
    public struct Delegate: Sendable {
        let identities: @MainActor @Sendable () -> [LANIdentity]
        public let deviceName: @Sendable () -> String
        public let listObjects: @Sendable (_ spaceID: String, _ after: String?) -> (ids: [String], next: String?)
        public let fetchObject: @Sendable (_ spaceID: String, _ objectID: String) -> Data?
        let receiveObject: @MainActor @Sendable (_ spaceID: String, _ peerID: String, _ objectID: String, _ bytes: Data) -> Bool
        let exchangeCheckpoint: @MainActor @Sendable (_ spaceID: String, _ peerID: String, _ heads: [String], _ remoteLocked: Bool, _ remoteDigest: String?) -> PeerCheckpointReply
        public let activePairingSession: @MainActor @Sendable () -> EphemeralPairingSession?
        let onPairingRejected: @MainActor @Sendable (EphemeralPairingSession) -> Void
        public let onPairingReceived: @MainActor @Sendable (_ payload: PairingSecretPayload, _ session: EphemeralPairingSession) -> String?

        init(
            identities: @escaping @MainActor @Sendable () -> [LANIdentity],
            deviceName: @escaping @Sendable () -> String,
            listObjects: @escaping @Sendable (_ spaceID: String, _ after: String?) -> (ids: [String], next: String?),
            fetchObject: @escaping @Sendable (_ spaceID: String, _ objectID: String) -> Data?,
            receiveObject: @escaping @MainActor @Sendable (_ spaceID: String, _ peerID: String, _ objectID: String, _ bytes: Data) -> Bool,
            exchangeCheckpoint: @escaping @MainActor @Sendable (_ spaceID: String, _ peerID: String, _ heads: [String], _ remoteLocked: Bool, _ remoteDigest: String?) -> PeerCheckpointReply,
            activePairingSession: @escaping @MainActor @Sendable () -> EphemeralPairingSession?,
            onPairingRejected: @escaping @MainActor @Sendable (EphemeralPairingSession) -> Void,
            onPairingReceived: @escaping @MainActor @Sendable (_ payload: PairingSecretPayload, _ session: EphemeralPairingSession) -> String?
        ) {
            self.identities = identities
            self.deviceName = deviceName
            self.listObjects = listObjects
            self.fetchObject = fetchObject
            self.receiveObject = receiveObject
            self.exchangeCheckpoint = exchangeCheckpoint
            self.activePairingSession = activePairingSession
            self.onPairingRejected = onPairingRejected
            self.onPairingReceived = onPairingReceived
        }
    }

    private let slots = DispatchSemaphore(value: 16)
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

    public func start(onFailure: @escaping @MainActor @Sendable (LANPeerError) -> Void = { _ in }) async throws -> UInt16 {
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
                case .waiting(let err), .failed(let err):
                    let failure = LANPeerError.connectionFailed(err.localizedDescription)
                    if resumed.trySet() {
                        cont.resume(throwing: failure)
                    } else {
                        Task { @MainActor in onFailure(failure) }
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

    func advertise(_ name: String?) {
        listener.service = name.map { NWListener.Service(name: $0, type: BonjourPeerLocator.serviceType) }
    }

    private func handleIncoming(_ conn: NWConnection) {
        guard slots.wait(timeout: .now()) == .success else { conn.cancel(); return }
        conn.start(queue: queue)
        queue.asyncAfter(deadline: .now() + 15) { [weak conn] in conn?.cancel() }
        Task { [delegate, slots] in
            defer { conn.cancel(); slots.signal() }
            do {
                let (hello, payload) = try await FrameCodec.receiveFrame(over: conn)
                if hello.op == "PAIR_INFO" || hello.op == "PAIR_SUBMIT" {
                    let (env, body) = await Self.process(req: hello, payload: payload, delegate: delegate)
                    try await FrameCodec.send(FrameCodec.encode(header: env, payload: body), over: conn)
                    return
                }
                guard hello.op == "HELLO3", let tag = hello.tag, let c = hello.nonce else { return }
                let allIdentities = await delegate.identities()
                guard let identity = allIdentities.first(where: { $0.contacts[tag] != nil }),
                      let link = identity.contacts[tag] else { return }
                let s = try RustCryptoCore.generateRootKey().base64EncodedString()
                let channel = try LANChannel(link: link, client: tag, server: identity.tag, challenge: c, response: s)
                let ack = FrameEnvelope(op: "HELLO3_OK", tag: identity.tag, nonce: s, proof: channel.proof)
                try await FrameCodec.send(FrameCodec.encode(header: ack), over: conn)
                let (req, body) = try await FrameCodec.receiveSecure(over: conn, channel: channel, reply: false)
                let (env, result) = try await Self.authorized(req, body, tag, link, identity.space, delegate)
                let frame = try FrameCodec.encode(header: env, payload: result)
                try await FrameCodec.send(channel.seal(frame, reply: true), over: conn)
            } catch { /* Unauthenticated requests never reach storage. */ }
        }
    }

    @MainActor private static func authorized(
        _ req: FrameEnvelope, _ payload: Data, _ tag: String, _ link: LANIdentity.Link, _ boundSpace: String, _ delegate: Delegate
    ) throws -> (FrameEnvelope, Data) {
        let liveIdentities = delegate.identities()
        guard let live = liveIdentities.first(where: { $0.space == boundSpace && $0.contacts[tag] == link }),
              req.spaceID == live.space,
              ["LIST", "FETCH", "PUT", "CHECKPOINT"].contains(req.op),
              req.objectID.map({ Data(hex64: $0) != nil }) ?? true else {
            throw LANPeerError.fingerprintMismatch
        }
        if req.op == "CHECKPOINT" {
            let heads = req.heads ?? []
            let reply = delegate.exchangeCheckpoint(
                live.space, link.deviceID, heads, req.locked ?? false, req.objectDigest
            )
            return (
                FrameEnvelope(
                    op: "CHECKPOINT_OK",
                    ok: true,
                    deviceName: delegate.deviceName(),
                    heads: reply.heads,
                    locked: reply.locked,
                    objectDigest: reply.objectDigest,
                    objectCount: reply.objectCount
                ),
                Data()
            )
        }
        return process(req: req, payload: payload, peerID: link.deviceID, delegate: delegate)
    }

    @MainActor
    private static func process(
        req: FrameEnvelope,
        payload: Data,
        peerID: String? = nil,
        delegate: Delegate
    ) -> (FrameEnvelope, Data) {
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
            guard let peerID, let spaceID = req.spaceID, let objectID = req.objectID, !payload.isEmpty else {
                return (FrameEnvelope(op: "ERR", ok: false, error: "invalid_put"), Data())
            }
            // Enforce SHA-256 content addressing before passing to vault storage.
            let actualHex = Data(SHA256.hash(data: payload)).map { String(format: "%02x", $0) }.joined()
            guard actualHex == objectID else {
                return (FrameEnvelope(op: "ERR", ok: false, error: "digest_mismatch"), Data())
            }
            let accepted = delegate.receiveObject(spaceID, peerID, objectID, payload)
            return accepted
                ? (FrameEnvelope(op: "PUT_OK", ok: true), Data())
                : (FrameEnvelope(op: "ERR", ok: false, error: "rejected"), Data())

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
                guard let deviceID = delegate.onPairingReceived(opened, session) else {
                    delegate.onPairingRejected(session)
                    return (FrameEnvelope(op: "ERR", ok: false, error: "import_failed"), Data())
                }
                let proof = LANIdentity.mac(opened.linkSecret, "paired/" + session.offer.sessionNonceBase64 + "/" + deviceID)
                return (FrameEnvelope(op: "PAIR_OK", tag: deviceID, proof: proof.base64EncodedString(), ok: true), Data())
            } catch {
                delegate.onPairingRejected(session)
                return (FrameEnvelope(op: "ERR", ok: false, error: "pairing_rejected"), Data())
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
    private let current: (@MainActor @Sendable () -> LANIdentity?)?
    private let pin = PeerPin()
    var peerID: String? { pin.deviceID }

    init(endpoint: NWEndpoint, spaceID: String, expectedDevice: String?,
         current: @escaping @MainActor @Sendable () -> LANIdentity?) {
        self.endpoint = endpoint
        self.spaceID = spaceID
        self.current = current
        if let expectedDevice { _ = pin.accept(expectedDevice) }
    }

    public init(endpoint: NWEndpoint, spaceID: String) {
        self.current = nil
        self.endpoint = endpoint
        self.spaceID = spaceID
    }

    public init(host: String, port: UInt16, spaceID: String) {
        self.current = nil
        let nwPort = NWEndpoint.Port(rawValue: port) ?? .http
        self.endpoint = .hostPort(host: NWEndpoint.Host(host), port: nwPort)
        self.spaceID = spaceID
    }

    private func request(_ env: FrameEnvelope, payload: Data = Data()) async throws -> (FrameEnvelope, Data) {
        try Task.checkCancellation()
        let params = NWParameters.tcp
        params.includePeerToPeer = true
        let conn = NWConnection(to: endpoint, using: params)
        return try await withTaskCancellationHandler {
            try Task.checkCancellation()
            return try await exchange(env, payload: payload, over: conn)
        } onCancel: {
            conn.cancel()
        }
    }

    private func exchange(_ env: FrameEnvelope, payload: Data, over conn: NWConnection) async throws -> (FrameEnvelope, Data) {
        let queue = DispatchQueue(label: "app.keyfold.lan-sync-client", qos: .userInitiated)

        defer { conn.cancel() }
        queue.asyncAfter(deadline: .now() + 12) { [weak conn] in conn?.cancel() }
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

        let encoded = try FrameCodec.encode(header: env, payload: payload)
        let (respEnv, respPayload): (FrameEnvelope, Data)
        if let current {
            guard let identity = await current(), identity.space == spaceID else { throw SyncEngineError.locked }
            let nonce = try RustCryptoCore.generateRootKey().base64EncodedString()
            let hello = FrameEnvelope(op: "HELLO3", tag: identity.tag, nonce: nonce)
            try await FrameCodec.send(FrameCodec.encode(header: hello), over: conn)
            let (ack, _) = try await FrameCodec.receiveFrame(over: conn)
            guard ack.op == "HELLO3_OK", let tag = ack.tag, let s = ack.nonce,
                  let link = identity.contacts[tag] else { throw LANPeerError.fingerprintMismatch }
            let channel = try LANChannel(link: link, client: identity.tag, server: tag, challenge: nonce, response: s)
            guard channel.verify(ack.proof), pin.accept(link.deviceID),
                  await current()?.contacts[tag] == link else { throw LANPeerError.fingerprintMismatch }
            try await FrameCodec.send(channel.seal(encoded, reply: false), over: conn)
            (respEnv, respPayload) = try await FrameCodec.receiveSecure(over: conn, channel: channel, reply: true)
            try Task.checkCancellation()
            guard await current()?.contacts[tag] == link else { throw SyncEngineError.locked }
            guard respEnv.op == env.op + "_OK" else { throw LANPeerError.malformedFrame }
        } else {
            guard env.op == "PAIR_INFO" || env.op == "PAIR_SUBMIT" else { throw LANPeerError.fingerprintMismatch }
            try await FrameCodec.send(encoded, over: conn)
            (respEnv, respPayload) = try await FrameCodec.receiveFrame(over: conn)
        }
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

    public func exchangeCheckpoint(
        localHeads: [String],
        localLocked: Bool = false,
        localObjectDigest: String? = nil
    ) async throws -> PeerCheckpointResult {
        let (resp, _) = try await request(
            FrameEnvelope(
                op: "CHECKPOINT",
                spaceID: spaceID,
                heads: localHeads,
                locked: localLocked,
                objectDigest: localObjectDigest
            )
        )
        return PeerCheckpointResult(
            deviceName: resp.deviceName ?? "可信设备",
            remoteHeads: resp.heads ?? [],
            remoteLocked: resp.locked ?? false,
            remoteObjectDigest: resp.objectDigest,
            remoteObjectCount: resp.objectCount
        )
    }

    public func fetchPairingOffer() async throws -> PairingOfferDTO {
        let (resp, _) = try await request(FrameEnvelope(op: "PAIR_INFO"))
        guard let offer = resp.pairingOffer else { throw LANPeerError.pairingNotActive }
        return offer
    }

    public func submitPairingPayload(
        encapsulatedKey: Data,
        aad: Data,
        ciphertext: Data, linkSecret: Data, offer: PairingOfferDTO
    ) async throws -> String {
        let (resp, _) = try await request(
            FrameEnvelope(
                op: "PAIR_SUBMIT",
                encapsulatedKeyBase64: encapsulatedKey.base64EncodedString(),
                aadBase64: aad.base64EncodedString()
            ),
            payload: ciphertext
        )
        guard resp.op == "PAIR_OK", let id = resp.tag, LANIdentity.validID(id),
              LANIdentity.verified(resp.proof, key: linkSecret, label: "paired/" + offer.sessionNonceBase64 + "/" + id)
        else { throw LANPeerError.fingerprintMismatch }
        return id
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

private final class PeerPin: @unchecked Sendable {
    private let lock = NSLock()
    private var id: String?
    var deviceID: String? { lock.withLock { id } }
    func accept(_ remote: String) -> Bool {
        lock.withLock {
            if id == nil { id = remote }
            return id == remote
        }
    }
}
