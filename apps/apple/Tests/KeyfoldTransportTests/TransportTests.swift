import CryptoKit
import Foundation
import Testing
import KeyfoldTransport

// The store never sees encryption keys. These fixtures run entirely in memory.
private actor MemoryStore: CiphertextTransport {
    private var objects: [ObjectID: Data] = [:]

    func list(after cursor: Data?) -> ObjectPage {
        ObjectPage(ids: Array(objects.keys), next: nil)
    }

    func put(_ object: SealedObject) {
        if objects[object.id] == nil { objects[object.id] = object.bytes }
    }

    func fetch(_ id: ObjectID, limit: Int) throws -> Data {
        guard let bytes = objects[id] else { throw TransportError.missingObject }
        guard bytes.count <= limit else { throw TransportError.invalidLength }
        return bytes
    }

    func replaceBytesForTest(_ id: ObjectID, with data: Data) {
        objects[id] = data
    }
}

// Synthetic AES-GCM messages exercise the transport boundary. This is not a
// production vault format, pairing protocol or device key distribution scheme.
private let limit = 4096
private let scope = Data("test-vault/epoch-1".utf8)
private let example = Data("synthetic payload for transport tests".utf8)

private func sealFixture(using key: SymmetricKey) throws -> SealedObject {
    let box = try AES.GCM.seal(example, using: key, authenticating: scope)
    let bytes = try #require(box.combined)
    return try SealedObject(sealedBytes: bytes, limit: limit)
}

private func openFixture(_ object: SealedObject, using key: SymmetricKey, context: Data = scope) throws -> Data {
    try AES.GCM.open(AES.GCM.SealedBox(combined: object.bytes), using: key, authenticating: context)
}

@Test func peerAndHubCarryIdenticalCiphertext() async throws {
    let clientKey = SymmetricKey(size: .bits256)
    let outgoing = try sealFixture(using: clientKey)
    let peer = MemoryStore()
    let hub = MemoryStore()
    let secondDevice = MemoryStore()
    try #require(outgoing.bytes.range(of: example) == nil)
    await peer.put(outgoing)
    let direct = try await peer.fetchMatching(outgoing.id, limit: limit)
    await hub.put(direct)
    await hub.put(direct)
    let page = await hub.list(after: nil)
    #expect(page.ids == [outgoing.id])
    let delayed = try await hub.fetchMatching(outgoing.id, limit: limit)
    await secondDevice.put(delayed)
    let received = try await secondDevice.fetchMatching(outgoing.id, limit: limit)
    #expect(received == outgoing)
    #expect(try openFixture(direct, using: clientKey) == example)
    #expect(try openFixture(received, using: clientKey) == example)
}

@Test func changedBytesAndRehashedForgeryAreRejected() async throws {
    let clientKey = SymmetricKey(size: .bits256)
    let original = try sealFixture(using: clientKey)
    let hub = MemoryStore()
    await hub.put(original)
    var changed = original.bytes
    changed[changed.index(before: changed.endIndex)] ^= 1
    await hub.replaceBytesForTest(original.id, with: changed)
    await #expect(throws: TransportError.mismatchedContent) {
        try await hub.fetchMatching(original.id, limit: limit)
    }
    // Even with a matching new hash the attacker cannot generate a valid tag.
    let forged = try SealedObject(sealedBytes: changed, limit: limit)
    await hub.put(forged)
    let fetched = try await hub.fetchMatching(forged.id, limit: limit)
    #expect(throws: CryptoKitError.self) { try openFixture(fetched, using: clientKey) }
}

@Test func incorrectKeyOrVaultCannotOpenFixture() throws {
    let key = SymmetricKey(size: .bits256)
    let object = try sealFixture(using: key)
    #expect(throws: CryptoKitError.self) {
        try openFixture(object, using: SymmetricKey(size: .bits256))
    }
    #expect(throws: CryptoKitError.self) {
        try openFixture(object, using: key, context: Data("another-vault".utf8))
    }
}

@Test func invalidInputsAndMissingObjectsFailClosed() async throws {
    #expect(throws: TransportError.invalidID) { try ObjectID(digest: Data([0])) }
    #expect(throws: TransportError.invalidLength) {
        try SealedObject(sealedBytes: Data(), limit: limit)
    }
    let hub = MemoryStore()
    let object = try sealFixture(using: SymmetricKey(size: .bits256))
    await #expect(throws: TransportError.missingObject) {
        try await hub.fetchMatching(object.id, limit: limit)
    }
    await hub.put(object)
    await #expect(throws: TransportError.invalidLength) {
        try await hub.fetchMatching(object.id, limit: 1)
    }
}
