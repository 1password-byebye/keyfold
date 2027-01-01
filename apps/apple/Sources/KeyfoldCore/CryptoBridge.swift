import CryptoKit
import Foundation
import KeyfoldCoreFFI

public enum KeyfoldCryptoError: Error, Equatable, Sendable {
    case nullPointer
    case randomSourceFailed
    case invalidPassword
    case invalidSecretKey
    case invalidKdfParams
    case invalidGeneration
    case invalidLength
    case malformedEncoding
    case authenticationFailed
    case scopeMismatch
    case pairingExpired
    case pairingConsumed
    case invalidTotp
    case primitiveError
    case ffiPanic
    case unknown(Int32)

    static func from(code: Int32) -> KeyfoldCryptoError {
        switch code {
        case KF_ERR_NULL_POINTER: return .nullPointer
        case KF_ERR_RANDOM_SOURCE: return .randomSourceFailed
        case KF_ERR_INVALID_PASSWORD: return .invalidPassword
        case KF_ERR_INVALID_SECRET_KEY: return .invalidSecretKey
        case KF_ERR_INVALID_KDF_PARAMS: return .invalidKdfParams
        case KF_ERR_INVALID_GENERATION: return .invalidGeneration
        case KF_ERR_INVALID_LENGTH: return .invalidLength
        case KF_ERR_MALFORMED_ENCODING: return .malformedEncoding
        case KF_ERR_AUTH_FAILED: return .authenticationFailed
        case KF_ERR_SCOPE_MISMATCH: return .scopeMismatch
        case KF_ERR_PAIRING_EXPIRED: return .pairingExpired
        case KF_ERR_PAIRING_CONSUMED: return .pairingConsumed
        case KF_ERR_INVALID_TOTP: return .invalidTotp
        case KF_ERR_PRIMITIVE: return .primitiveError
        case KF_ERR_PANIC: return .ffiPanic
        default: return .unknown(code)
        }
    }
}

public enum HistoryObserveResult: Equatable, Sendable {
    case alreadySeen
    case singleHead
    case preserveBranches
}

public enum HistoryObserveError: Error, Equatable, Sendable {
    case wrongScope
    case inconsistentHistory
    case missingParent(Data)
    case unexpected(Int32)
}

public struct SealedRecordOutput: Sendable, Equatable {
    public let sealedBytes: Data
    public let objectID: Data

    public var objectIDHex: String {
        objectID.map { String(format: "%02x", $0) }.joined()
    }
}

public struct OpenedRecordOutput: Sendable, Equatable {
    public let plaintext: Data
    public let revisionID: Data
    public let authorDeviceID: Data
    public let parents: [Data]

    public init(plaintext: Data, revisionID: Data, authorDeviceID: Data, parents: [Data] = []) {
        self.plaintext = plaintext
        self.revisionID = revisionID
        self.authorDeviceID = authorDeviceID
        self.parents = parents
    }
}

public struct TotpOutput: Sendable, Equatable {
    public let digits: String
    public let remainingSeconds: UInt32

    public var formatted: String {
        guard digits.count == 6 else { return digits }
        let idx = digits.index(digits.startIndex, offsetBy: 3)
        return "\(digits[..<idx]) \(digits[idx...])"
    }
}

public struct PasskeyCreatedOutput: Sendable, Equatable {
    public let credentialID: Data
    public let privateKeyPkcs8: Data
    public let authenticatorData: Data
    public let attestationObject: Data
    public let publicKeySpkiDer: Data
}

public struct PasskeyAssertionOutput: Sendable, Equatable {
    public let authenticatorData: Data
    public let signatureDer: Data
}

public extension Data {
    /// RFC 4648 §5 Base64URL encoding without `=` padding (WebAuthn & FIDO CXF wire format).
    func base64URLEncodedString() -> String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Decodes either Base64URL (padded or unpadded) or standard Base64.
    init?(base64URLFlexible raw: String) {
        var s = raw
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = s.count % 4
        if rem == 2 {
            s.append("==")
        } else if rem == 3 {
            s.append("=")
        } else if rem == 1 {
            return nil
        }
        self.init(base64Encoded: s)
    }
}

/// Safe Swift 6 facade over the audited Rust `keyfold-crypto` & `keyfold-sync` core.
public enum RustCryptoCore {
    static let inventoryPages = Int(keyfold_inventory_pages())
    static let inventoryIDs = Int(keyfold_inventory_ids())
    static let recordVersion = keyfold_record_version()

    static func supportsRecord(_ bytes: Data) -> Bool {
        bytes.withUnsafeBytes { keyfold_record_supported($0.bindMemory(to: UInt8.self).baseAddress, bytes.count) == 1 }
    }

    static func headFirst(_ a: Date, _ left: Data, _ b: Date, _ right: Data) -> Bool {
        guard left.count == 32, right.count == 32,
              let first = Int64(exactly: (a.timeIntervalSince1970 * 1000).rounded()),
              let second = Int64(exactly: (b.timeIntervalSince1970 * 1000).rounded()) else { return false }
        return left.withUnsafeBytes { l in
            right.withUnsafeBytes { r in
                keyfold_head_first(first,
                    l.bindMemory(to: UInt8.self).baseAddress,
                    second,
                    r.bindMemory(to: UInt8.self).baseAddress) == 1
            }
        }
    }

    static func wrapMatchesSpace(_ envelope: Data, space: String) -> Bool {
        envelope.withUnsafeBytes { data in
            Data(space.utf8).withUnsafeBytes { name in
                keyfold_wrap_matches_space(data.bindMemory(to: UInt8.self).baseAddress, data.count,
                    name.bindMemory(to: UInt8.self).baseAddress, name.count) == 1
            }
        }
    }

    static func hubJoinRequest(deviceName: String, space: String) throws -> Data {
        try hubJoinOutput { out in
            Data(deviceName.utf8).withUnsafeBytes { name in
                Data(space.utf8).withUnsafeBytes { space in
                    keyfold_hub_join_request(name.bindMemory(to: UInt8.self).baseAddress, name.count,
                        space.bindMemory(to: UInt8.self).baseAddress, space.count, out)
                }
            }
        }
    }

    /// Reads the reply to a new request for access.
    static func hubJoinRequested(status: Int, body: Data) throws -> (token: String, code: String) {
        let reply = try hubJoinOutput { out in
            body.withUnsafeBytes {
                keyfold_hub_join_requested(Int32(clamping: status), $0.bindMemory(to: UInt8.self).baseAddress, $0.count, out)
            }
        }
        let parts = String(decoding: reply, as: UTF8.self).split(separator: "\n").map(String.init)
        guard parts.count == 2 else { throw KeyfoldCryptoError.malformedEncoding }
        return (parts[0], parts[1])
    }

    static func hubJoinAnswer(status: Int, body: Data) -> HubAccessAnswer {
        let answer = body.withUnsafeBytes {
            keyfold_hub_join_answer(Int32(clamping: status), $0.bindMemory(to: UInt8.self).baseAddress, $0.count)
        }
        return HubAccessAnswer(rawValue: answer) ?? .unknown
    }

    /// Code 1 carries the locale key of a user-facing error in the output buffer.
    private static func hubJoinOutput(_ call: (UnsafeMutablePointer<KeyfoldBuffer>) -> Int32) throws -> Data {
        var buffer = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        defer { keyfold_buffer_free(buffer) }
        let code = call(&buffer)
        let bytes = buffer.ptr.map { Data(bytes: $0, count: buffer.len) } ?? Data()
        if code == 1 { throw HubAccessError(key: String(decoding: bytes, as: UTF8.self)) }
        guard code == KF_OK else { throw KeyfoldCryptoError.from(code: code) }
        return bytes
    }

    static func batchManifest(_ data: Data, reading: Bool) throws -> Data {
        var output = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        let code = data.withUnsafeBytes {
            keyfold_batch_manifest($0.bindMemory(to: UInt8.self).baseAddress, $0.count, reading ? 1 : 0, &output)
        }
        try check(code)
        return takeDataAndFree(output)
    }

    static func graphHeads(_ input: Data) throws -> Data {
        var output = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        let code = input.withUnsafeBytes {
            keyfold_graph_heads($0.bindMemory(to: UInt8.self).baseAddress, $0.count, &output)
        }
        try check(code)
        return takeDataAndFree(output)
    }

    /// Which versions of an item the user has to choose from. One byte per version goes in
    /// (see `keyfold_ffi.h`), and one comes out: 1 for a choice.
    static func conflictChoices(_ versions: Data) throws -> Data {
        var output = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        let code = versions.withUnsafeBytes {
            keyfold_conflict_choices($0.bindMemory(to: UInt8.self).baseAddress, $0.count, &output)
        }
        try check(code)
        return takeDataAndFree(output)
    }

    static func wrapHistory(_ history: Data, current: Data, next: Data = Data()) throws -> Data {
        var result = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        let code = history.withUnsafeBytes { h in
            current.withUnsafeBytes { old in
                next.withUnsafeBytes { new in
                    keyfold_wrap_history(h.bindMemory(to: UInt8.self).baseAddress, h.count,
                        old.bindMemory(to: UInt8.self).baseAddress, old.count,
                        new.bindMemory(to: UInt8.self).baseAddress, new.count, &result)
                }
            }
        }
        try check(code)
        return takeDataAndFree(result)
    }

    public static let recommendedMemoryKiB: UInt32 = 65_536 // 64 MiB (RFC 9106 §4)
    public static let recommendedIterations: UInt32 = 3
    public static let recommendedLanes: UInt32 = 4

    private static func takeDataAndFree(_ buf: KeyfoldBuffer) -> Data {
        defer { keyfold_buffer_free(buf) }
        guard let ptr = buf.ptr, buf.len > 0 else { return Data() }
        return Data(bytes: ptr, count: buf.len)
    }

    private static func check(_ code: Int32) throws {
        guard code == KF_OK else {
            throw KeyfoldCryptoError.from(code: code)
        }
    }

    static var quickNow: Int64 { Int64(Date().timeIntervalSince1970) }

    static func quickInfo(_ ticket: Data = Data(), _ field: Int32, now: Int64 = quickNow) -> Int {
        ticket.withUnsafeBytes { ptr in
            Int(keyfold_quick_info(ptr.bindMemory(to: UInt8.self).baseAddress, ticket.count, now, field))
        }
    }

    static func quickAction(_ action: Int32, secret: Data, envelope: Data, ticket: Data = Data(),
                            mode: Int = 0, hours: Int = 0, verified: Int64 = 0,
                            now: Int64 = quickNow) throws -> Data {
        guard let mode = Int32(exactly: mode), let hours = Int32(exactly: hours) else {
            throw KeyfoldCryptoError.invalidLength
        }
        var buf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        try ticket.withUnsafeBytes { t in
            try secret.withUnsafeBytes { s in
                try envelope.withUnsafeBytes { e in
                    try check(keyfold_quick_action(
                        action, mode, hours, verified, now,
                        t.bindMemory(to: UInt8.self).baseAddress, ticket.count,
                        s.bindMemory(to: UInt8.self).baseAddress, secret.count,
                        e.bindMemory(to: UInt8.self).baseAddress, envelope.count, &buf
                    ))
                }
            }
        }
        return takeDataAndFree(buf)
    }

    // MARK: - Key Generation & Emergency Kit Encoding

    public static func generateSecretKey() throws -> Data {
        var out = Data(count: 32)
        let rc = out.withUnsafeMutableBytes { ptr in
            keyfold_generate_secret_key(ptr.bindMemory(to: UInt8.self).baseAddress)
        }
        try check(rc)
        return out
    }

    public static func formatSecretKey(_ secretKey: Data) throws -> String {
        guard secretKey.count == 32 else { throw KeyfoldCryptoError.invalidSecretKey }
        var buf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        let rc = secretKey.withUnsafeBytes { ptr in
            keyfold_format_secret_key(ptr.bindMemory(to: UInt8.self).baseAddress, &buf)
        }
        try check(rc)
        let utf8 = takeDataAndFree(buf)
        guard let str = String(data: utf8, encoding: .utf8) else {
            throw KeyfoldCryptoError.malformedEncoding
        }
        return str
    }

    public static func parseSecretKey(_ formatted: String) throws -> Data {
        let utf8 = Data(formatted.utf8)
        var out = Data(count: 32)
        let rc = utf8.withUnsafeBytes { inPtr in
            out.withUnsafeMutableBytes { outPtr in
                keyfold_parse_secret_key(
                    inPtr.bindMemory(to: UInt8.self).baseAddress,
                    utf8.count,
                    outPtr.bindMemory(to: UInt8.self).baseAddress
                )
            }
        }
        try check(rc)
        return out
    }

    public static func generateRootKey() throws -> Data {
        var out = Data(count: 32)
        let rc = out.withUnsafeMutableBytes { ptr in
            keyfold_generate_root_key(ptr.bindMemory(to: UInt8.self).baseAddress)
        }
        try check(rc)
        return out
    }

    public static func generateVaultID() throws -> Data {
        var out = Data(count: 16)
        let rc = out.withUnsafeMutableBytes { ptr in
            keyfold_generate_vault_id(ptr.bindMemory(to: UInt8.self).baseAddress)
        }
        try check(rc)
        return out
    }

    // MARK: - Argon2id v1.3 KDF

    public static func deriveUnlockKey(
        masterPassword: String,
        secretKey: Data,
        salt: Data,
        memoryKiB: UInt32 = recommendedMemoryKiB,
        iterations: UInt32 = recommendedIterations,
        lanes: UInt32 = recommendedLanes
    ) throws -> Data {
        guard secretKey.count == 32 else { throw KeyfoldCryptoError.invalidSecretKey }
        guard salt.count == 16 else { throw KeyfoldCryptoError.invalidLength }
        let pwData = Data(masterPassword.utf8)
        var out = Data(count: 32)
        let rc = pwData.withUnsafeBytes { pwPtr in
            secretKey.withUnsafeBytes { skPtr in
                salt.withUnsafeBytes { saltPtr in
                    out.withUnsafeMutableBytes { outPtr in
                        keyfold_derive_unlock_key(
                            pwPtr.bindMemory(to: UInt8.self).baseAddress,
                            pwData.count,
                            skPtr.bindMemory(to: UInt8.self).baseAddress,
                            saltPtr.bindMemory(to: UInt8.self).baseAddress,
                            memoryKiB,
                            iterations,
                            lanes,
                            outPtr.bindMemory(to: UInt8.self).baseAddress
                        )
                    }
                }
            }
        }
        try check(rc)
        return out
    }

    // MARK: - Authenticated Root Key Wrap / Unwrap

    public static func wrapRootKey(
        rootKey: Data,
        masterPassword: String,
        secretKey: Data,
        vaultID: Data,
        generation: UInt32,
        memoryKiB: UInt32 = recommendedMemoryKiB,
        iterations: UInt32 = recommendedIterations,
        lanes: UInt32 = recommendedLanes
    ) throws -> Data {
        guard rootKey.count == 32, secretKey.count == 32, vaultID.count == 16 else {
            throw KeyfoldCryptoError.invalidLength
        }
        let pwData = Data(masterPassword.utf8)
        var outBuf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        let rc = rootKey.withUnsafeBytes { rkPtr in
            pwData.withUnsafeBytes { pwPtr in
                secretKey.withUnsafeBytes { skPtr in
                    vaultID.withUnsafeBytes { vidPtr in
                        keyfold_wrap_root_key(
                            rkPtr.bindMemory(to: UInt8.self).baseAddress,
                            pwPtr.bindMemory(to: UInt8.self).baseAddress,
                            pwData.count,
                            skPtr.bindMemory(to: UInt8.self).baseAddress,
                            vidPtr.bindMemory(to: UInt8.self).baseAddress,
                            generation,
                            memoryKiB,
                            iterations,
                            lanes,
                            &outBuf
                        )
                    }
                }
            }
        }
        try check(rc)
        return takeDataAndFree(outBuf)
    }

    public static func unwrapRootKey(
        envelope: Data,
        masterPassword: String,
        secretKey: Data,
        expectedVaultID: Data
    ) throws -> (rootKey: Data, generation: UInt32) {
        guard secretKey.count == 32, expectedVaultID.count == 16 else {
            throw KeyfoldCryptoError.invalidLength
        }
        let pwData = Data(masterPassword.utf8)
        var outRoot = Data(count: 32)
        var outGen: UInt32 = 0
        let rc = envelope.withUnsafeBytes { envPtr in
            pwData.withUnsafeBytes { pwPtr in
                secretKey.withUnsafeBytes { skPtr in
                    expectedVaultID.withUnsafeBytes { vidPtr in
                        outRoot.withUnsafeMutableBytes { rkPtr in
                            keyfold_unwrap_root_key(
                                envPtr.bindMemory(to: UInt8.self).baseAddress,
                                envelope.count,
                                pwPtr.bindMemory(to: UInt8.self).baseAddress,
                                pwData.count,
                                skPtr.bindMemory(to: UInt8.self).baseAddress,
                                vidPtr.bindMemory(to: UInt8.self).baseAddress,
                                rkPtr.bindMemory(to: UInt8.self).baseAddress,
                                &outGen
                            )
                        }
                    }
                }
            }
        }
        try check(rc)
        return (outRoot, outGen)
    }

    // MARK: - Sealed Immutable Vault Records

    public static func sealItemRecord(
        rootKey: Data,
        vaultID: Data,
        generation: UInt32,
        revisionID: Data,
        parents: [Data] = [],
        authorDeviceID: Data,
        plaintext: Data
    ) throws -> SealedRecordOutput {
        guard rootKey.count == 32, vaultID.count == 16, revisionID.count == 32, authorDeviceID.count == 16 else {
            throw KeyfoldCryptoError.invalidLength
        }
        guard parents.count <= 2, parents.allSatisfy({ $0.count == 32 }) else {
            throw KeyfoldCryptoError.invalidLength
        }
        var outBuf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        var outObjID = Data(count: 32)
        let p1 = parents.first ?? Data(count: 32)
        let p2 = parents.count == 2 ? parents[1] : Data(count: 32)

        let rc = rootKey.withUnsafeBytes { rkPtr in
            vaultID.withUnsafeBytes { vidPtr in
                revisionID.withUnsafeBytes { revPtr in
                    p1.withUnsafeBytes { p1Ptr in
                        p2.withUnsafeBytes { p2Ptr in
                            authorDeviceID.withUnsafeBytes { devPtr in
                                plaintext.withUnsafeBytes { ptPtr in
                                    outObjID.withUnsafeMutableBytes { oidPtr in
                                        keyfold_seal_item_record(
                                            rkPtr.bindMemory(to: UInt8.self).baseAddress,
                                            vidPtr.bindMemory(to: UInt8.self).baseAddress,
                                            generation,
                                            revPtr.bindMemory(to: UInt8.self).baseAddress,
                                            UInt8(parents.count),
                                            parents.isEmpty ? nil : p1Ptr.bindMemory(to: UInt8.self).baseAddress,
                                            parents.count < 2 ? nil : p2Ptr.bindMemory(to: UInt8.self).baseAddress,
                                            devPtr.bindMemory(to: UInt8.self).baseAddress,
                                            ptPtr.bindMemory(to: UInt8.self).baseAddress,
                                            plaintext.count,
                                            &outBuf,
                                            oidPtr.bindMemory(to: UInt8.self).baseAddress
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        try check(rc)
        return SealedRecordOutput(sealedBytes: takeDataAndFree(outBuf), objectID: outObjID)
    }

    public static func openItemRecord(
        rootKey: Data,
        expectedVaultID: Data,
        expectedGeneration: UInt32,
        sealedBytes: Data
    ) throws -> OpenedRecordOutput {
        guard rootKey.count == 32, expectedVaultID.count == 16 else {
            throw KeyfoldCryptoError.invalidLength
        }
        var outBuf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        var outRev = Data(count: 32)
        var outAuthor = Data(count: 16)
        let rc = rootKey.withUnsafeBytes { rkPtr in
            expectedVaultID.withUnsafeBytes { vidPtr in
                sealedBytes.withUnsafeBytes { sPtr in
                    outRev.withUnsafeMutableBytes { revPtr in
                        outAuthor.withUnsafeMutableBytes { authPtr in
                            keyfold_open_item_record(
                                rkPtr.bindMemory(to: UInt8.self).baseAddress,
                                vidPtr.bindMemory(to: UInt8.self).baseAddress,
                                expectedGeneration,
                                sPtr.bindMemory(to: UInt8.self).baseAddress,
                                sealedBytes.count,
                                &outBuf,
                                revPtr.bindMemory(to: UInt8.self).baseAddress,
                                authPtr.bindMemory(to: UInt8.self).baseAddress
                            )
                        }
                    }
                }
            }
        }
        try check(rc)
        let parents = try Self.extractAuthenticatedParents(from: sealedBytes)
        return OpenedRecordOutput(
            plaintext: takeDataAndFree(outBuf),
            revisionID: outRev,
            authorDeviceID: outAuthor,
            parents: parents
        )
    }

    /// Parses parent revision IDs from a `KFR1` record AFTER `openItemRecord` has
    /// authenticated the entire header via AES-256-GCM AAD.
    private static func extractAuthenticatedParents(from sealedBytes: Data) throws -> [Data] {
        // KFR1(4) + version(1) + kind(1) + vault_id(16) + key_gen(4) + revision_id(32) = 58
        guard sealedBytes.count > 58 else { throw KeyfoldCryptoError.malformedEncoding }
        let base = sealedBytes.startIndex
        let count = Int(sealedBytes[base + 58])
        switch count {
        case 0:
            return []
        case 1:
            guard sealedBytes.count >= 59 + 32 else { throw KeyfoldCryptoError.malformedEncoding }
            return [Data(sealedBytes[(base + 59)..<(base + 91)])]
        case 2:
            guard sealedBytes.count >= 59 + 64 else { throw KeyfoldCryptoError.malformedEncoding }
            return [
                Data(sealedBytes[(base + 59)..<(base + 91)]),
                Data(sealedBytes[(base + 91)..<(base + 123)])
            ]
        default:
            throw KeyfoldCryptoError.malformedEncoding
        }
    }

    /// Computes the deterministic 32-byte sync history scope via Rust `keyfold_sync_compute_scope`
    /// (shared across iOS, macOS, Android, and Windows).
    public static func computeSyncScope(vaultID: Data, generation: UInt32) -> Data {
        guard vaultID.count == 16 else { return Data(count: 32) }
        var out = Data(count: 32)
        let rc = vaultID.withUnsafeBytes { vPtr in
            out.withUnsafeMutableBytes { outPtr in
                keyfold_sync_compute_scope(
                    vPtr.bindMemory(to: UInt8.self).baseAddress,
                    generation,
                    outPtr.bindMemory(to: UInt8.self).baseAddress
                )
            }
        }
        return rc == KF_OK ? out : Data(count: 32)
    }

    /// Encodes a canonical `KFS1` sync wire frame via Rust `keyfold_wire_encode_frame`.
    public static func encodeWireFrame(headerJSON: Data, payload: Data = Data()) throws -> Data {
        var outBuf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        let rc = headerJSON.withUnsafeBytes { hPtr in
            payload.withUnsafeBytes { pPtr in
                keyfold_wire_encode_frame(
                    hPtr.bindMemory(to: UInt8.self).baseAddress,
                    headerJSON.count,
                    payload.isEmpty ? nil : pPtr.bindMemory(to: UInt8.self).baseAddress,
                    payload.count,
                    &outBuf
                )
            }
        }
        try check(rc)
        return takeDataAndFree(outBuf)
    }

    /// Decodes a canonical `KFS1` sync wire frame body via Rust `keyfold_wire_decode_frame`.
    public static func decodeWireFrame(body: Data) throws -> (headerJSON: Data, payload: Data) {
        var hdrBuf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        var payBuf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        let rc = body.withUnsafeBytes { bPtr in
            keyfold_wire_decode_frame(
                bPtr.bindMemory(to: UInt8.self).baseAddress,
                body.count,
                &hdrBuf,
                &payBuf
            )
        }
        try check(rc)
        return (takeDataAndFree(hdrBuf), takeDataAndFree(payBuf))
    }

    /// Builds canonical X-Wing pairing AAD via Rust `keyfold_pairing_build_aad`.
    public static func buildPairingAAD(sessionNonce: Data) throws -> Data {
        guard sessionNonce.count == 16 else { throw KeyfoldCryptoError.invalidLength }
        var outBuf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        let rc = sessionNonce.withUnsafeBytes { nPtr in
            keyfold_pairing_build_aad(nPtr.bindMemory(to: UInt8.self).baseAddress, &outBuf)
        }
        try check(rc)
        return takeDataAndFree(outBuf)
    }

    /// Reads structural scope metadata (`vault_id`, `key_generation`) from a `KFW1` envelope
    /// before password unwrapping (still authenticated via AAD during `unwrapRootKey`).
    public static func parseRootWrapHeader(_ envelope: Data) throws -> (vaultID: Data, generation: UInt32) {
        guard envelope.count >= 25 else { throw KeyfoldCryptoError.malformedEncoding }
        let base = envelope.startIndex
        guard Data(envelope[base..<(base + 4)]) == Data("KFW1".utf8),
              envelope[base + 4] == 1 else {
            throw KeyfoldCryptoError.malformedEncoding
        }
        let vaultID = Data(envelope[(base + 5)..<(base + 21)])
        let b0 = UInt32(envelope[base + 21]) << 24
        let b1 = UInt32(envelope[base + 22]) << 16
        let b2 = UInt32(envelope[base + 23]) << 8
        let b3 = UInt32(envelope[base + 24])
        let gen = b0 | b1 | b2 | b3
        guard gen >= 1 else { throw KeyfoldCryptoError.invalidGeneration }
        return (vaultID, gen)
    }

    // MARK: - Post-Quantum ML-DSA-65 (FIPS 204)

    public static func generateMlDsa65KeyPair() throws -> (seed: Data, publicKey: Data) {
        var seed = Data(count: 32)
        var pkBuf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        let rc = seed.withUnsafeMutableBytes { sPtr in
            keyfold_mldsa65_keygen(sPtr.bindMemory(to: UInt8.self).baseAddress, &pkBuf)
        }
        try check(rc)
        return (seed, takeDataAndFree(pkBuf))
    }

    public static func signMlDsa65(seed: Data, context: Data, message: Data) throws -> Data {
        guard seed.count == 32 else { throw KeyfoldCryptoError.invalidLength }
        var sigBuf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        let rc = seed.withUnsafeBytes { sPtr in
            context.withUnsafeBytes { cPtr in
                message.withUnsafeBytes { mPtr in
                    keyfold_mldsa65_sign(
                        sPtr.bindMemory(to: UInt8.self).baseAddress,
                        cPtr.bindMemory(to: UInt8.self).baseAddress,
                        context.count,
                        mPtr.bindMemory(to: UInt8.self).baseAddress,
                        message.count,
                        &sigBuf
                    )
                }
            }
        }
        try check(rc)
        return takeDataAndFree(sigBuf)
    }

    public static func verifyMlDsa65(
        publicKey: Data,
        context: Data,
        message: Data,
        signature: Data
    ) -> Bool {
        let rc = publicKey.withUnsafeBytes { pkPtr in
            context.withUnsafeBytes { cPtr in
                message.withUnsafeBytes { mPtr in
                    signature.withUnsafeBytes { sigPtr in
                        keyfold_mldsa65_verify(
                            pkPtr.bindMemory(to: UInt8.self).baseAddress,
                            publicKey.count,
                            cPtr.bindMemory(to: UInt8.self).baseAddress,
                            context.count,
                            mPtr.bindMemory(to: UInt8.self).baseAddress,
                            message.count,
                            sigPtr.bindMemory(to: UInt8.self).baseAddress,
                            signature.count
                        )
                    }
                }
            }
        }
        return rc == KF_OK
    }

    // MARK: - Post-Quantum Hybrid X-Wing HPKE

    public static func generateXWingKeyPair() throws -> (seed: Data, publicKey: Data) {
        var seed = Data(count: 32)
        var pk = Data(count: 1216)
        let rc = seed.withUnsafeMutableBytes { sPtr in
            pk.withUnsafeMutableBytes { pkPtr in
                keyfold_xwing_keygen(
                    sPtr.bindMemory(to: UInt8.self).baseAddress,
                    pkPtr.bindMemory(to: UInt8.self).baseAddress
                )
            }
        }
        try check(rc)
        return (seed, pk)
    }

    public static func sealXWingHPKE(
        recipientPublicKey: Data,
        info: Data,
        aad: Data,
        plaintext: Data
    ) throws -> (encapsulatedKey: Data, ciphertext: Data) {
        guard recipientPublicKey.count == 1216 else { throw KeyfoldCryptoError.invalidLength }
        var enc = Data(count: 1120)
        var ctBuf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        let rc = recipientPublicKey.withUnsafeBytes { pkPtr in
            info.withUnsafeBytes { iPtr in
                aad.withUnsafeBytes { aPtr in
                    plaintext.withUnsafeBytes { ptPtr in
                        enc.withUnsafeMutableBytes { ePtr in
                            keyfold_xwing_hpke_seal(
                                pkPtr.bindMemory(to: UInt8.self).baseAddress,
                                iPtr.bindMemory(to: UInt8.self).baseAddress,
                                info.count,
                                aPtr.bindMemory(to: UInt8.self).baseAddress,
                                aad.count,
                                ptPtr.bindMemory(to: UInt8.self).baseAddress,
                                plaintext.count,
                                ePtr.bindMemory(to: UInt8.self).baseAddress,
                                &ctBuf
                            )
                        }
                    }
                }
            }
        }
        try check(rc)
        return (enc, takeDataAndFree(ctBuf))
    }

    public static func openXWingHPKE(
        recipientSeed: Data,
        encapsulatedKey: Data,
        info: Data,
        aad: Data,
        ciphertext: Data
    ) throws -> Data {
        guard recipientSeed.count == 32, encapsulatedKey.count == 1120 else {
            throw KeyfoldCryptoError.invalidLength
        }
        var ptBuf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        let rc = recipientSeed.withUnsafeBytes { sPtr in
            encapsulatedKey.withUnsafeBytes { ePtr in
                info.withUnsafeBytes { iPtr in
                    aad.withUnsafeBytes { aPtr in
                        ciphertext.withUnsafeBytes { cPtr in
                            keyfold_xwing_hpke_open(
                                sPtr.bindMemory(to: UInt8.self).baseAddress,
                                ePtr.bindMemory(to: UInt8.self).baseAddress,
                                iPtr.bindMemory(to: UInt8.self).baseAddress,
                                info.count,
                                aPtr.bindMemory(to: UInt8.self).baseAddress,
                                aad.count,
                                cPtr.bindMemory(to: UInt8.self).baseAddress,
                                ciphertext.count,
                                &ptBuf
                            )
                        }
                    }
                }
            }
        }
        try check(rc)
        return takeDataAndFree(ptBuf)
    }

    public static func sessionFingerprint(
        senderPublicKey: Data,
        receiverPublicKey: Data,
        challenge: Data,
        vaultID: Data,
        generation: UInt32,
        expiresAt: UInt64
    ) throws -> String {
        guard challenge.count == 32, vaultID.count == 16 else {
            throw KeyfoldCryptoError.invalidLength
        }
        var buf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        let rc = senderPublicKey.withUnsafeBytes { sPtr in
            receiverPublicKey.withUnsafeBytes { rPtr in
                challenge.withUnsafeBytes { chPtr in
                    vaultID.withUnsafeBytes { vPtr in
                        keyfold_session_fingerprint(
                            sPtr.bindMemory(to: UInt8.self).baseAddress,
                            senderPublicKey.count,
                            rPtr.bindMemory(to: UInt8.self).baseAddress,
                            receiverPublicKey.count,
                            chPtr.bindMemory(to: UInt8.self).baseAddress,
                            vPtr.bindMemory(to: UInt8.self).baseAddress,
                            generation,
                            expiresAt,
                            &buf
                        )
                    }
                }
            }
        }
        try check(rc)
        let utf8 = takeDataAndFree(buf)
        guard let str = String(data: utf8, encoding: .utf8) else {
            throw KeyfoldCryptoError.malformedEncoding
        }
        return str
    }

    // MARK: - Password Generator & Offline TOTP

    public static func generatePassword(length: Int = 22, includeSymbols: Bool = true) throws -> String {
        var buf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        try check(keyfold_generate_password(length, includeSymbols, &buf))
        let utf8 = takeDataAndFree(buf)
        guard let str = String(data: utf8, encoding: .utf8) else {
            throw KeyfoldCryptoError.malformedEncoding
        }
        return str
    }

    public static func generatePassphrase(wordCount: Int = 4) throws -> String {
        var buf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        try check(keyfold_generate_passphrase(wordCount, &buf))
        let utf8 = takeDataAndFree(buf)
        guard let str = String(data: utf8, encoding: .utf8) else {
            throw KeyfoldCryptoError.malformedEncoding
        }
        return str
    }

    public static func suggestMasterPassword() throws -> String {
        var buf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        try check(keyfold_master_password_suggest(&buf))
        guard let phrase = String(data: takeDataAndFree(buf), encoding: .utf8) else {
            throw KeyfoldCryptoError.malformedEncoding
        }
        return phrase
    }

    public static func computeTotp(
        base32Secret: String,
        timestamp: UInt64 = UInt64(Date().timeIntervalSince1970),
        period: UInt64 = 30,
        useSha256: Bool = false
    ) throws -> TotpOutput {
        let utf8 = Data(base32Secret.utf8)
        var buf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        var rem: UInt32 = 0
        let rc = utf8.withUnsafeBytes { ptr in
            keyfold_compute_totp(
                ptr.bindMemory(to: UInt8.self).baseAddress,
                utf8.count,
                timestamp,
                period,
                useSha256 ? 1 : 0,
                &buf,
                &rem
            )
        }
        try check(rc)
        let digitsData = takeDataAndFree(buf)
        guard let digits = String(data: digitsData, encoding: .utf8) else {
            throw KeyfoldCryptoError.malformedEncoding
        }
        return TotpOutput(digits: digits, remainingSeconds: rem)
    }

    // MARK: - WebAuthn / FIDO2 Synced Passkeys (ES256 P-256 · PKCS#8 · CTAP2 CBOR)

    public static func passkeyCreate(rpID: String, userVerified: Bool = true) throws -> PasskeyCreatedOutput {
        let rpBytes = Data(rpID.utf8)
        var outCredId = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        var outPkcs8 = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        var outAuthData = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        var outAttObj = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        var outSpki = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)

        let rc = rpBytes.withUnsafeBytes { ptr in
            keyfold_passkey_create(
                ptr.bindMemory(to: UInt8.self).baseAddress,
                rpBytes.count,
                userVerified,
                &outCredId,
                &outPkcs8,
                &outAuthData,
                &outAttObj,
                &outSpki
            )
        }
        guard rc == KF_OK else {
            keyfold_buffer_free(outCredId)
            keyfold_buffer_free(outPkcs8)
            keyfold_buffer_free(outAuthData)
            keyfold_buffer_free(outAttObj)
            keyfold_buffer_free(outSpki)
            throw KeyfoldCryptoError.from(code: rc)
        }
        return PasskeyCreatedOutput(
            credentialID: takeDataAndFree(outCredId),
            privateKeyPkcs8: takeDataAndFree(outPkcs8),
            authenticatorData: takeDataAndFree(outAuthData),
            attestationObject: takeDataAndFree(outAttObj),
            publicKeySpkiDer: takeDataAndFree(outSpki)
        )
    }

    public static func passkeySignAssertion(
        privateKeyPkcs8Der: Data,
        rpID: String,
        clientDataHash: Data,
        userVerified: Bool = true
    ) throws -> PasskeyAssertionOutput {
        guard clientDataHash.count == 32 else { throw KeyfoldCryptoError.invalidLength }
        let rpBytes = Data(rpID.utf8)
        var outAuthData = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        var outSigDer = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)

        let rc = privateKeyPkcs8Der.withUnsafeBytes { pkPtr in
            rpBytes.withUnsafeBytes { rpPtr in
                clientDataHash.withUnsafeBytes { cdhPtr in
                    keyfold_passkey_sign_assertion(
                        pkPtr.bindMemory(to: UInt8.self).baseAddress,
                        privateKeyPkcs8Der.count,
                        rpPtr.bindMemory(to: UInt8.self).baseAddress,
                        rpBytes.count,
                        cdhPtr.bindMemory(to: UInt8.self).baseAddress,
                        userVerified,
                        &outAuthData,
                        &outSigDer
                    )
                }
            }
        }
        guard rc == KF_OK else {
            keyfold_buffer_free(outAuthData)
            keyfold_buffer_free(outSigDer)
            throw KeyfoldCryptoError.from(code: rc)
        }
        return PasskeyAssertionOutput(
            authenticatorData: takeDataAndFree(outAuthData),
            signatureDer: takeDataAndFree(outSigDer)
        )
    }

    public static func passkeyValidateRpID(_ rpID: String, originHost: String) throws -> String {
        let rpBytes = Data(rpID.utf8)
        let hostBytes = Data(originHost.utf8)
        var outNorm = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        let rc = rpBytes.withUnsafeBytes { rpPtr in
            hostBytes.withUnsafeBytes { hostPtr in
                keyfold_passkey_validate_rp_id(
                    rpPtr.bindMemory(to: UInt8.self).baseAddress,
                    rpBytes.count,
                    hostPtr.bindMemory(to: UInt8.self).baseAddress,
                    hostBytes.count,
                    &outNorm
                )
            }
        }
        try check(rc)
        let data = takeDataAndFree(outNorm)
        guard let str = String(data: data, encoding: .utf8) else {
            throw KeyfoldCryptoError.malformedEncoding
        }
        return str
    }

    public static func passkeyValidateWebOrigin(
        _ origin: String,
        originHost: String,
        rpID: String
    ) throws -> (rpID: String, origin: String) {
        let originBytes = Data(origin.utf8)
        let hostBytes = Data(originHost.utf8)
        let rpBytes = Data(rpID.utf8)
        var outRp = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        var outOrigin = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        let rc = originBytes.withUnsafeBytes { origPtr in
            hostBytes.withUnsafeBytes { hostPtr in
                rpBytes.withUnsafeBytes { rpPtr in
                    keyfold_passkey_validate_web_origin(
                        origPtr.bindMemory(to: UInt8.self).baseAddress,
                        originBytes.count,
                        hostPtr.bindMemory(to: UInt8.self).baseAddress,
                        hostBytes.count,
                        rpPtr.bindMemory(to: UInt8.self).baseAddress,
                        rpBytes.count,
                        &outRp,
                        &outOrigin
                    )
                }
            }
        }
        guard rc == KF_OK else {
            keyfold_buffer_free(outRp)
            keyfold_buffer_free(outOrigin)
            throw KeyfoldCryptoError.from(code: rc)
        }
        let rpData = takeDataAndFree(outRp)
        let origData = takeDataAndFree(outOrigin)
        guard let normRp = String(data: rpData, encoding: .utf8),
              let normOrig = String(data: origData, encoding: .utf8) else {
            throw KeyfoldCryptoError.malformedEncoding
        }
        return (normRp, normOrig)
    }

    static func completedPasskeyTimes(_ preferred: PasskeyRecord, _ other: PasskeyRecord) -> (Int64, Int64) {
        let times = keyfold_complete_passkey_times(
            preferred.createdAtMs, preferred.lastUsedAtMs, other.createdAtMs, other.lastUsedAtMs
        )
        return (times.created_at_ms, times.last_used_at_ms)
    }

    static func passwordCaptureRank(_ saved: String, submitted: String) -> UInt8 {
        keyfold_password_capture_rank(!saved.isEmpty, saved.utf8.elementsEqual(submitted.utf8))
    }

    static func passkeyIsAutofillDomain(_ normalizedRp: String) -> Bool {
        let bytes = Data(normalizedRp.utf8)
        return bytes.withUnsafeBytes { ptr in
            keyfold_passkey_is_autofill_domain(ptr.bindMemory(to: UInt8.self).baseAddress, bytes.count)
        }
    }

    public static func passkeyValidatePkcs8(_ der: Data) throws -> Data {
        var outDer = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        let rc = der.withUnsafeBytes { ptr in
            keyfold_passkey_validate_pkcs8(
                ptr.bindMemory(to: UInt8.self).baseAddress,
                der.count,
                &outDer
            )
        }
        try check(rc)
        return takeDataAndFree(outDer)
    }

    /// Whether any URL line in `raw` carries embedded `user:pass@` authority credentials,
    /// delegating directly to Rust core's `url_has_embedded_userinfo` (`F793`).
    public static func urlHasEmbeddedUserinfo(_ raw: String) -> Bool {
        let utf8 = Data(raw.utf8)
        return utf8.withUnsafeBytes { ptr in
            keyfold_url_has_embedded_userinfo(
                ptr.bindMemory(to: UInt8.self).baseAddress,
                utf8.count
            )
        }
    }

    static func isStructuredAddressSection(_ name: String, count: Int, hasParts: Bool) -> Bool {
        let bytes = Array(name.utf8)
        return bytes.withUnsafeBufferPointer {
            keyfold_cxf_is_structured_address_section($0.baseAddress, $0.count, count, hasParts)
        }
    }

    static func keepAddressText(_ label: String, structured: Bool, hasSection: Bool) -> Bool {
        let bytes = Array(label.utf8)
        return bytes.withUnsafeBufferPointer {
            keyfold_cxf_keep_address_text($0.baseAddress, $0.count, structured, hasSection)
        }
    }

    /// Whether `label` is a built-in default primary OTP label across shipped languages,
    /// delegating directly to Rust core's `is_default_primary_totp_label` (`F842`).
    public static func isDefaultTotpLabel(_ label: String) -> Bool {
        let utf8 = Data(label.utf8)
        return utf8.withUnsafeBytes { ptr in
            keyfold_is_default_totp_label(
                ptr.bindMemory(to: UInt8.self).baseAddress,
                utf8.count
            )
        }
    }

    struct ExchangeOTP: Decodable {
        enum Algorithm: String, Decodable { case sha1, sha256, sha512 }
        let secret: String
        let period: UInt16
        let digits: UInt16
        let algorithm: Algorithm
        let issuer: String?
        let account: String?
    }

    static func parseExchangeOTPs(_ raw: String) -> [ExchangeOTP]? {
        let utf8 = Data(raw.utf8)
        var output = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        let rc = utf8.withUnsafeBytes { ptr in
            keyfold_parse_exchange_otps(ptr.bindMemory(to: UInt8.self).baseAddress, ptr.count, &output)
        }
        guard rc == KF_OK else {
            keyfold_buffer_free(output)
            return nil
        }
        var data = takeDataAndFree(output)
        defer { data.resetBytes(in: 0..<data.count) }
        return try? JSONDecoder().decode([ExchangeOTP].self, from: data)
    }

    private struct ParsedOtpImportDTO: Decodable {
        let secret: String
        let storedValue: String
        let issuer: String?
        let account: String?
        let useSha256: Bool
        let period: UInt64
        let digits: Int
    }

    /// Strictly parses ONE interactive OTP import input (standalone URI with at most one matched
    /// outer delimiter pair, single-entry Google migration URI, or raw Base32 seed), delegating
    /// directly to Rust core's `parse_single_otp_import` (`F854`/`F868`).
    public static func parseSingleOtpImport(_ raw: String) -> ParsedOTPConfig? {
        let utf8 = Data(raw.utf8)
        var outBuf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        let rc = utf8.withUnsafeBytes { ptr in
            keyfold_parse_single_otp_import(
                ptr.bindMemory(to: UInt8.self).baseAddress,
                utf8.count,
                &outBuf
            )
        }
        guard rc == KF_OK else {
            keyfold_buffer_free(outBuf)
            return nil
        }
        var jsonData = takeDataAndFree(outBuf)
        defer { jsonData.resetBytes(in: 0..<jsonData.count) }
        guard let dto = try? JSONDecoder().decode(ParsedOtpImportDTO.self, from: jsonData) else {
            return nil
        }
        return ParsedOTPConfig(
            secret: dto.secret,
            storedValue: dto.storedValue,
            issuer: dto.issuer,
            account: dto.account,
            useSha256: dto.useSha256,
            period: dto.period,
            digits: dto.digits
        )
    }
}

/// Safe Swift wrapper around `keyfold_sync::History` DAG tracked in Rust.
public final class RustSyncHistory: @unchecked Sendable {
    private let lock = NSLock()
    private var handle: OpaquePointer?

    public init(scope: Data, checkpoint: Data) throws {
        guard scope.count == 32, checkpoint.count == 32 else {
            throw KeyfoldCryptoError.invalidLength
        }
        let ptr = scope.withUnsafeBytes { sPtr in
            checkpoint.withUnsafeBytes { cPtr in
                keyfold_history_new(
                    sPtr.bindMemory(to: UInt8.self).baseAddress,
                    cPtr.bindMemory(to: UInt8.self).baseAddress
                )
            }
        }
        guard let ptr else { throw KeyfoldCryptoError.primitiveError }
        self.handle = ptr
    }

    deinit {
        lock.lock()
        defer { lock.unlock() }
        if let handle {
            keyfold_history_free(handle)
            self.handle = nil
        }
    }

    public func observeAuthenticated(
        scope: Data,
        revisionID: Data,
        parents: [Data]
    ) throws -> HistoryObserveResult {
        guard scope.count == 32, revisionID.count == 32, (1...2).contains(parents.count),
              parents.allSatisfy({ $0.count == 32 }) else {
            throw KeyfoldCryptoError.invalidLength
        }
        lock.lock()
        defer { lock.unlock() }
        guard let handle else { throw KeyfoldCryptoError.nullPointer }

        var missing = Data(count: 32)
        let p1 = parents[0]
        let p2 = parents.count == 2 ? parents[1] : Data(count: 32)
        let rc = scope.withUnsafeBytes { sPtr in
            revisionID.withUnsafeBytes { rPtr in
                p1.withUnsafeBytes { p1Ptr in
                    p2.withUnsafeBytes { p2Ptr in
                        missing.withUnsafeMutableBytes { mPtr in
                            keyfold_history_observe(
                                handle,
                                sPtr.bindMemory(to: UInt8.self).baseAddress,
                                rPtr.bindMemory(to: UInt8.self).baseAddress,
                                UInt8(parents.count),
                                p1Ptr.bindMemory(to: UInt8.self).baseAddress,
                                parents.count == 2 ? p2Ptr.bindMemory(to: UInt8.self).baseAddress : nil,
                                mPtr.bindMemory(to: UInt8.self).baseAddress
                            )
                        }
                    }
                }
            }
        }
        switch rc {
        case KF_HIST_ALREADY_SEEN: return .alreadySeen
        case KF_HIST_SINGLE_HEAD: return .singleHead
        case KF_HIST_PRESERVE_BRANCHES: return .preserveBranches
        case KF_HIST_WRONG_SCOPE: throw HistoryObserveError.wrongScope
        case KF_HIST_INCONSISTENT: throw HistoryObserveError.inconsistentHistory
        case KF_HIST_MISSING_PARENT: throw HistoryObserveError.missingParent(missing)
        default: throw HistoryObserveError.unexpected(rc)
        }
    }

    public func heads() throws -> [Data] {
        lock.lock()
        defer { lock.unlock() }
        guard let handle else { throw KeyfoldCryptoError.nullPointer }
        var buf = KeyfoldBuffer(ptr: nil, len: 0, cap: 0)
        let rc = keyfold_history_heads(handle, &buf)
        guard rc == KF_OK else { throw KeyfoldCryptoError.from(code: rc) }
        defer { keyfold_buffer_free(buf) }
        guard let ptr = buf.ptr, buf.len > 0 else { return [] }
        let raw = Data(bytes: ptr, count: buf.len)
        var result: [Data] = []
        var offset = 0
        while offset + 32 <= raw.count {
            result.append(raw.subdata(in: offset..<(offset + 32)))
            offset += 32
        }
        return result
    }
}
