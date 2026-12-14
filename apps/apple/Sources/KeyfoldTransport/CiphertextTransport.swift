import CryptoKit
import Foundation

/// Identifies immutable bytes. The hash is not proof of authenticity or freshness.
public struct ObjectID: Hashable, Sendable {
    public let digest: Data

    public init(digest: Data) throws {
        guard digest.count == SHA256.byteCount else { throw TransportError.invalidID }
        self.digest = digest
    }
}

public enum TransportError: Error, Equatable {
    case invalidID
    case invalidLength
    case mismatchedContent
    case missingObject
}

/// Only the vault layer may supply outgoing bytes. Shape and hash checks cannot
/// determine whether input was encrypted. Inbound data still needs authentication.
public struct SealedObject: Sendable, Equatable {
    public let id: ObjectID
    public let bytes: Data

    public init(sealedBytes: Data, limit: Int) throws {
        guard !sealedBytes.isEmpty, sealedBytes.count <= limit else {
            throw TransportError.invalidLength
        }
        self.bytes = sealedBytes
        self.id = try ObjectID(digest: Data(SHA256.hash(data: sealedBytes)))
    }
}

/// A page is an untrusted discovery hint. A cursor is local to one endpoint.
public struct ObjectPage: Sendable {
    public let ids: [ObjectID]
    public let next: Data?

    public init(ids: [ObjectID], next: Data?) {
        self.ids = ids
        self.next = next
    }
}

/// Each instance is bound to one opaque vault namespace and one remote party.
/// A device and an optional store-and-forward hub implement the same operations.
/// Credentials to access the transport never unlock the vault.
public protocol CiphertextTransport: Sendable {
    func list(after cursor: Data?) async throws -> ObjectPage
    func put(_ object: SealedObject) async throws
    /// Implementations must enforce the cap *during* streaming, before allocation.
    func fetch(_ id: ObjectID, limit: Int) async throws -> Data
}

extension CiphertextTransport {
    /// Check the transport-level ID only. The caller still verifies the author,
    /// vault, signature, authenticated encryption and history before accepting.
    public func fetchMatching(_ id: ObjectID, limit: Int) async throws -> SealedObject {
        let received = try await fetch(id, limit: limit)
        let object = try SealedObject(sealedBytes: received, limit: limit)
        guard object.id == id else { throw TransportError.mismatchedContent }
        return object
    }
}
