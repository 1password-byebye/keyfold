import CryptoKit
import Foundation
import KeyfoldTransport

public enum SynologyNetworkSafety: Equatable, Sendable {
    case privateOrVPN
    case publicExposureWarning
    case invalidURL
}

public enum SynologyHubError: Error, Equatable, Sendable {
    case invalidURL
    case unauthorized
    case conflictImmutableOverwrite
    case httpStatus(Int)
    case payloadExceedsLimit
    case malformedResponse
}

/// How the sync center answered a request for access. Raw values match `keyfold_hub_join_answer`.
public enum HubAccessAnswer: Int32, Sendable {
    case waiting, approved, rejected, unknown
}

/// Why a request for access could not be made. `key` is the locale key of the text to show.
struct HubAccessError: Error, Equatable {
    let key: String
}

/// Optional store-and-forward Synology DSM / self-hosted sync center client
/// implementing `CiphertextTransport` (`protocol/README.md` v0 draft).
///
/// Security invariants:
/// - Never transmits master password, Secret Key, or plaintext vault data.
/// - Authenticates solely with per-device independent service credentials.
/// - Enforces response size caps before decoding and SHA-256 verification via `SealedObject`.
public final class SynologyHubClient: CiphertextTransport, Sendable {
    public let baseURL: URL
    public let spaceID: String
    public let deviceAuthTokenProvider: @Sendable () async throws -> String
    private let session: URLSession

    public init(
        baseURL: URL,
        spaceID: String,
        session: URLSession = .shared,
        deviceAuthTokenProvider: @escaping @Sendable () async throws -> String
    ) {
        self.baseURL = baseURL
        self.spaceID = spaceID
        self.session = session
        self.deviceAuthTokenProvider = deviceAuthTokenProvider
    }

    /// Evaluates whether an endpoint is a private LAN / VPN address per Synology security advice.
    /// Remote non-loopback endpoints MUST use HTTPS; `http://127.0.0.1` / `http://localhost`
    /// is permitted strictly for local loopback testing with `keyfold-syncd`.
    public static func evaluateNetworkSafety(urlString: String) -> SynologyNetworkSafety {
        guard let url = URL(string: urlString),
              let scheme = url.scheme?.lowercased(),
              let host = url.host?.lowercased(),
              !host.isEmpty else {
            return .invalidURL
        }
        let isLoopback = (host == "localhost" || host == "127.0.0.1" || host == "::1")
        if scheme == "http" {
            return isLoopback ? .privateOrVPN : .invalidURL
        }
        guard scheme == "https" else {
            return .invalidURL
        }
        if isLoopback
            || host.hasSuffix(".local")
            || host.hasSuffix(".arpa")
            || host.hasSuffix(".internal")
            || host.hasSuffix(".ts.net")
            || host.hasPrefix("192.168.")
            || host.hasPrefix("10.")
            || host.hasPrefix("100.")
            || host.hasPrefix("172.16.")
            || host.hasPrefix("fc")
            || host.hasPrefix("fd") {
            return .privateOrVPN
        }
        return .publicExposureWarning
    }

    public struct SpaceSummary: Decodable, Sendable, Equatable {
        public let space: String
        public let objectCount: Int
        public let objectDigest: String
        public let hasRootWrap: Bool

        private enum CodingKeys: String, CodingKey {
            case space
            case objectCount = "object_count"
            case objectDigest = "object_digest"
            case hasRootWrap = "has_root_wrap"
        }
    }

    /// Lightweight space digest poll for locked-state blind sync without full object pagination.
    public func fetchSummary() async throws -> SpaceSummary {
        let url = baseURL.appendingPathComponent("v0/spaces/\(spaceID)/summary")
        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.timeoutInterval = 8
        req.setValue("Bearer \(try await deviceAuthTokenProvider())", forHTTPHeaderField: "Authorization")
        let (data, resp) = try await session.data(for: req)
        try validateHTTP(resp)
        guard data.count <= 4096 else { throw SynologyHubError.payloadExceedsLimit }
        return try JSONDecoder().decode(SpaceSummary.self, from: data)
    }

    /// Verifies connectivity to `/v0/health` without transmitting any vault secrets.
    public func checkHealth() async throws -> Bool {
        let url = baseURL.appendingPathComponent("v0/health")
        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.timeoutInterval = 8
        let (_, resp) = try await session.data(for: req)
        guard let http = resp as? HTTPURLResponse else { return false }
        return http.statusCode == 200
    }

    /// Asks an administrator for access to this space. The returned token works after approval.
    func requestAccess(deviceName: String) async throws -> (token: String, code: String) {
        var req = URLRequest(url: baseURL.appendingPathComponent("v0/enroll"))
        req.httpMethod = "POST"
        req.timeoutInterval = 8
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try RustCryptoCore.hubJoinRequest(deviceName: deviceName, space: spaceID)
        let (data, resp) = try await session.data(for: req)
        guard let http = resp as? HTTPURLResponse else { throw SynologyHubError.malformedResponse }
        return try RustCryptoCore.hubJoinRequested(status: http.statusCode, body: data)
    }

    /// Asks whether the request was approved. Waiting does not count as a failed login.
    func accessAnswer() async throws -> HubAccessAnswer {
        var req = URLRequest(url: baseURL.appendingPathComponent("v0/enroll"))
        req.httpMethod = "GET"
        req.timeoutInterval = 8
        req.setValue("Bearer \(try await deviceAuthTokenProvider())", forHTTPHeaderField: "Authorization")
        let (data, resp) = try await session.data(for: req)
        guard let http = resp as? HTTPURLResponse else { throw SynologyHubError.malformedResponse }
        return RustCryptoCore.hubJoinAnswer(status: http.statusCode, body: data)
    }

    /// Uploads the encrypted 115-byte `KFW1` wrapped root key envelope (still blind ciphertext).
    public func putRootWrap(_ envelope: Data, predecessors: String = "") async throws {
        let url = baseURL.appendingPathComponent("v0/spaces/\(spaceID)/root-wrap")
        var req = URLRequest(url: url)
        req.httpMethod = "PUT"
        req.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        req.setValue("Bearer \(try await deviceAuthTokenProvider())", forHTTPHeaderField: "Authorization")
        if !predecessors.isEmpty { req.setValue(predecessors, forHTTPHeaderField: "If-Match") }
        req.httpBody = envelope
        let (_, resp) = try await session.data(for: req)
        guard let http = resp as? HTTPURLResponse else { throw SynologyHubError.malformedResponse }
        if http.statusCode == 201 || http.statusCode == 204 { return }
        if http.statusCode == 412 { throw SyncEngineError.wrapConflict }
        if http.statusCode == 401 || http.statusCode == 403 { throw SynologyHubError.unauthorized }
        throw SynologyHubError.httpStatus(http.statusCode)
    }

    /// Downloads the encrypted `KFW1` wrapped root key envelope for emergency-kit recovery.
    public func fetchRootWrap() async throws -> Data {
        let url = baseURL.appendingPathComponent("v0/spaces/\(spaceID)/root-wrap")
        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.setValue("Bearer \(try await deviceAuthTokenProvider())", forHTTPHeaderField: "Authorization")
        let (data, resp) = try await session.data(for: req)
        guard let http = resp as? HTTPURLResponse else { throw SynologyHubError.malformedResponse }
        if http.statusCode == 404 { throw TransportError.missingObject }
        try validateHTTP(resp)
        guard data.count <= 256 else { throw SynologyHubError.payloadExceedsLimit }
        guard RustCryptoCore.wrapMatchesSpace(data, space: spaceID) else { throw TransportError.mismatchedContent }
        return data
    }

    private struct PageResponse: Decodable {
        let ids: [String]
        let next: String?
    }

    public func list(after cursor: Data?) async throws -> ObjectPage {
        var components = URLComponents(
            url: baseURL.appendingPathComponent("v0/spaces/\(spaceID)/objects"),
            resolvingAgainstBaseURL: false
        )
        if let cursor, let cursorStr = String(data: cursor, encoding: .utf8), !cursorStr.isEmpty {
            components?.queryItems = [URLQueryItem(name: "after", value: cursorStr)]
        }
        guard let url = components?.url else { throw SynologyHubError.invalidURL }
        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.setValue("Bearer \(try await deviceAuthTokenProvider())", forHTTPHeaderField: "Authorization")

        let (data, resp) = try await session.data(for: req)
        try validateHTTP(resp)
        let decoded = try JSONDecoder().decode(PageResponse.self, from: data)
        let ids = try decoded.ids.map { hex -> ObjectID in
            guard let raw = Data(hexString: hex) else { throw TransportError.invalidID }
            return try ObjectID(digest: raw)
        }
        return ObjectPage(ids: ids, next: decoded.next.map { Data($0.utf8) })
    }

    public func put(_ object: SealedObject) async throws {
        let hexID = object.id.digest.map { String(format: "%02x", $0) }.joined()
        let url = baseURL.appendingPathComponent("v0/spaces/\(spaceID)/objects/\(hexID)")
        var req = URLRequest(url: url)
        req.httpMethod = "PUT"
        req.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        req.setValue("Bearer \(try await deviceAuthTokenProvider())", forHTTPHeaderField: "Authorization")
        req.httpBody = object.bytes

        let (_, resp) = try await session.data(for: req)
        guard let http = resp as? HTTPURLResponse else { throw SynologyHubError.malformedResponse }
        if http.statusCode == 201 || http.statusCode == 204 { return }
        if http.statusCode == 401 || http.statusCode == 403 { throw SynologyHubError.unauthorized }
        if http.statusCode == 409 { throw SynologyHubError.conflictImmutableOverwrite }
        throw SynologyHubError.httpStatus(http.statusCode)
    }

    public func fetch(_ id: ObjectID, limit: Int) async throws -> Data {
        let hexID = id.digest.map { String(format: "%02x", $0) }.joined()
        let url = baseURL.appendingPathComponent("v0/spaces/\(spaceID)/objects/\(hexID)")
        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.setValue("Bearer \(try await deviceAuthTokenProvider())", forHTTPHeaderField: "Authorization")

        let (bytesStream, resp) = try await session.bytes(for: req)
        guard let http = resp as? HTTPURLResponse else { throw SynologyHubError.malformedResponse }
        if http.statusCode == 404 { throw TransportError.missingObject }
        try validateHTTP(resp)
        if http.expectedContentLength > Int64(limit) {
            throw TransportError.invalidLength
        }
        // Stream and enforce cap BEFORE full allocation (`CiphertextTransport` contract).
        var buffer = Data()
        for try await byte in bytesStream {
            if buffer.count >= limit {
                throw TransportError.invalidLength
            }
            buffer.append(byte)
        }
        return buffer
    }

    private func validateHTTP(_ response: URLResponse) throws {
        guard let http = response as? HTTPURLResponse else { throw SynologyHubError.malformedResponse }
        if http.statusCode == 401 || http.statusCode == 403 { throw SynologyHubError.unauthorized }
        guard (200..<300).contains(http.statusCode) else {
            throw SynologyHubError.httpStatus(http.statusCode)
        }
    }
}

private extension Data {
    init?(hexString: String) {
        guard hexString.count == 64 else { return nil }
        var data = Data(capacity: 32)
        var idx = hexString.startIndex
        while idx < hexString.endIndex {
            let next = hexString.index(idx, offsetBy: 2)
            guard let byte = UInt8(hexString[idx..<next], radix: 16) else { return nil }
            data.append(byte)
            idx = next
        }
        self = data
    }
}
