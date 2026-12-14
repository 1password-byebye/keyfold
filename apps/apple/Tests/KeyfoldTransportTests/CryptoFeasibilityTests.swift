import CryptoKit
import Foundation
import KeyfoldTransport
import Testing

// Isolated feasibility checks with public vectors and temporary keys only.
// These are NOT a pairing protocol, vault format or production password KDF.
private let envelopeContext = Data("keyfold-test/vault-A/wrap/1".utf8)
private let pairingContext = Data("keyfold-test/enroll/1".utf8)

@Test func bothUnlockInputsMatterForTheWrappedVaultKey() throws {
    // Precomputed by OpenSSL Argon2id v1.3: 65536 KiB, t=3, p=4, output 32.
    // Salt: 16 repetitions of 0x02. P and secret K: 32 repetitions each of
    // (0x01,0x03), (0x04,0x03), (0x01,0x04). No AD. Public synthetic fixtures.
    let inputs = [
        "5FyjdXgYTScQaNLtSwTBguwsPtRLZe5Ycljf6KVfK3E=",
        "Vw/koFa9eEzTlB79JIVRXE2qR6tdZspKy6gLhICEvKo=",
        "wmZIu03ZUfSZQJyZKr4v4d4A4CaIKqRpY3FfrGFGib4="
    ]
    let keys = try inputs.map { value in
        let data = try #require(Data(base64Encoded: value))
        return SymmetricKey(data: data)
    }
    let vault = SymmetricKey(size: .bits256)
    let bytes = vault.withUnsafeBytes { Data($0) }
    let wrapped = try AES.GCM.seal(bytes, using: keys[0], authenticating: envelopeContext)
    let opened = try AES.GCM.open(wrapped, using: keys[0], authenticating: envelopeContext)
    #expect(SymmetricKey(data: opened) == vault)
    for wrongKey in keys.dropFirst() {
        #expect(throws: CryptoKitError.self) {
            try AES.GCM.open(wrapped, using: wrongKey, authenticating: envelopeContext)
        }
    }
}

@Test func sensitiveFieldsLeaveMemoryOnlyAsCiphertextInFixture() throws {
    // Deliberately no databases or production storage APIs in this fixture.
    let fields = ["test-title-123", "site.invalid", "test-user-456", "synthetic-pass-789", "test-note-321"]
    let record = try JSONEncoder().encode(fields)
    let context = Data("keyfold-test/vault-A/revision-7".utf8)
    let objectKey = SymmetricKey(size: .bits256)
    let box = try AES.GCM.seal(record, using: objectKey, authenticating: context)
    let bytes = try #require(box.combined)
    let object = try SealedObject(sealedBytes: bytes, limit: 4096)
    let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try object.bytes.write(to: url, options: [.withoutOverwriting])
    defer { try? FileManager.default.removeItem(at: url) }
    let stored = try Data(contentsOf: url)
    for field in fields {
        #expect(stored.range(of: Data(field.utf8)) == nil)
    }
    let received = try AES.GCM.SealedBox(combined: stored)
    let plaintext = try AES.GCM.open(received, using: objectKey, authenticating: context)
    #expect(try JSONDecoder().decode([String].self, from: plaintext) == fields)
    #expect(throws: CryptoKitError.self) {
        try AES.GCM.open(received, using: objectKey, authenticating: Data("different-vault".utf8))
    }
}

#if compiler(>=6.2)
@available(iOS 26, macOS 26, *)
@Test func hybridHPKERequiresMatchingRecipientAndContext() throws {
    // Recipient identity is assumed to be verified out-of-band in this test.
    let receiver = try XWingMLKEM768X25519.PrivateKey.generate()
    let other = try XWingMLKEM768X25519.PrivateKey.generate()
    let suite = HPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256
    let challenge = Data(UUID().uuidString.utf8)
    let secret = SymmetricKey(size: .bits256)
    var sender = try HPKE.Sender(recipientKey: receiver.publicKey, ciphersuite: suite, info: pairingContext)
    let encrypted = try sender.seal(secret.withUnsafeBytes { Data($0) }, authenticating: challenge)
    let encapsulation = sender.encapsulatedKey
    func receive(_ key: XWingMLKEM768X25519.PrivateKey, _ message: Data, _ aad: Data) throws -> SymmetricKey {
        var recipient = try HPKE.Recipient(privateKey: key, ciphersuite: suite,
                                           info: pairingContext, encapsulatedKey: encapsulation)
        return SymmetricKey(data: try recipient.open(message, authenticating: aad))
    }
    #expect(try receive(receiver, encrypted, challenge) == secret)
    #expect(throws: (any Error).self) { try receive(other, encrypted, challenge) }
    #expect(throws: (any Error).self) { try receive(receiver, encrypted, Data("different".utf8)) }
    var changed = encrypted
    // HPKE may return a slice with a non-zero start index.
    changed[changed.startIndex] ^= 1
    #expect(throws: (any Error).self) { try receive(receiver, changed, challenge) }
}

@available(iOS 26, macOS 26, *)
@Test func authorizationRequiresBothExpectedSigningKeysAndUnchangedBytes() throws {
    // Only the signature primitives are being evaluated. No enrollment decisions
    // or public keys are trusted from the transport, no wire encoding is selected.
    let classical = P256.Signing.PrivateKey()
    let postQuantum = try MLDSA65.PrivateKey()
    let differentSigner = try MLDSA65.PrivateKey()
    let message = Data("keyfold-test/enroll/1/synthetic-invitation".utf8)
    let sig1 = try classical.signature(for: message)
    let sig2 = try postQuantum.signature(for: message, context: pairingContext)
    func verify(_ bytes: Data, _ first: P256.Signing.PublicKey, _ second: MLDSA65.PublicKey) -> Bool {
        first.isValidSignature(sig1, for: bytes)
            && second.isValidSignature(sig2, for: bytes, context: pairingContext)
    }
    #expect(verify(message, classical.publicKey, postQuantum.publicKey))
    #expect(!verify(message, classical.publicKey, differentSigner.publicKey))
    #expect(!verify(message, P256.Signing.PrivateKey().publicKey, postQuantum.publicKey))
    #expect(!verify(message + Data([1]), classical.publicKey, postQuantum.publicKey))
}
#endif
