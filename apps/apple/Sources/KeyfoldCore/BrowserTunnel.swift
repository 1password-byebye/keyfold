#if os(macOS)
import CryptoKit
import Foundation

enum BrowserError: String, Error {
    case invalid_frame, invalid_client, approval_required, vault_locked, unknown_op
    case invalid_domain, domain_mismatch_blocked, item_not_found, missing_fields, missing_purpose
    case identity_changed, duplicate, save_failed, grant_failed
    case importInProgress = "migrate.busy"

    static func responseCode(for error: Error) -> String {
        if (error as? VaultActionError) == .importInProgress { return importInProgress.rawValue }
        if (error as? VaultActionError) == .invalidServerAddress { return "editor.invalidServerAddress" }
        if (error as? VaultActionError) == .invalidDatabaseAddress { return "editor.invalidDatabaseAddress" }
        return (error as? BrowserError ?? .save_failed).rawValue
    }
}

typealias BrowserJSON = [String: Any]

// KFNM1, compatible with the Web Crypto and Rust implementations. Encryption
// terminates here, never in the process started by Native Messaging.
struct BrowserTunnel {
    let reply: BrowserJSON
    let code: String
    let binding: Data
    let pairingKey: SymmetricKey
    private let incoming: SymmetricKey
    private let outgoing: SymmetricKey
    private var receiveSeq: UInt64 = 1
    private var sendSeq: UInt64 = 1

    init(hello: BrowserJSON) throws {
        guard hello["type"] as? String == "hello", hello["v"] as? Int == 1,
              let epk = Data(base64Encoded: hello.string("client_epk_b64")), epk.count == 65,
              let nonce = Data(base64Encoded: hello.string("client_nonce_b64")), nonce.count == 16
        else { throw BrowserError.invalid_frame }
        let client = try P256.KeyAgreement.PublicKey(x963Representation: epk)
        let host = P256.KeyAgreement.PrivateKey()
        let hostKey = host.publicKey.x963Representation
        let hostNonce = SymmetricKey(size: .bits128).withUnsafeBytes { Data($0) }
        let shared = try host.sharedSecretFromKeyAgreement(with: client)
        let transcript = Data("keyfold/v0/native-messaging/kfnm1".utf8) + epk + hostKey + nonce + hostNonce
        let salt = Data(SHA256.hash(data: transcript))
        binding = salt
        func derive(_ name: String, count: Int = 32) -> SymmetricKey {
            shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: salt,
                sharedInfo: Data(("keyfold/kfnm1/" + name).utf8), outputByteCount: count)
        }
        incoming = derive("ext-to-host")
        outgoing = derive("host-to-ext")
        pairingKey = derive("browser-pairing-v1")
        let num = derive("sas-code", count: 4).withUnsafeBytes {
            $0.loadUnaligned(as: UInt32.self).bigEndian % 1_000_000
        }
        code = String(format: "%03u %03u", num / 1000, num % 1000)
        reply = ["v": 1, "type": "hello_ok", "protocol": "KFNM1", "sas_code": code,
                 "host_epk_b64": hostKey.base64EncodedString(), "host_nonce_b64": hostNonce.base64EncodedString()]
    }

    private func aad(_ direction: String, _ seq: UInt64) -> Data {
        Data(("KFNM1|" + direction + "|").utf8) + withUnsafeBytes(of: seq.bigEndian) { Data($0) }
    }

    mutating func open(_ frame: BrowserJSON) throws -> BrowserJSON {
        guard frame.string("type") == "enc", frame["seq"] as? UInt64 == receiveSeq,
              let iv = Data(base64Encoded: frame.string("iv_b64")), iv.count == 12,
              let cipher = Data(base64Encoded: frame.string("ct_b64")), cipher.count >= 16
        else { throw BrowserError.invalid_frame }
        let box = try AES.GCM.SealedBox(combined: iv + cipher)
        let plain = try AES.GCM.open(box, using: incoming, authenticating: aad("C2H", receiveSeq))
        guard let request = try JSONSerialization.jsonObject(with: plain) as? BrowserJSON
        else { throw BrowserError.invalid_frame }
        receiveSeq += 1
        return request
    }

    mutating func seal(_ message: BrowserJSON) throws -> Data {
        let box = try AES.GCM.seal(JSONSerialization.data(withJSONObject: message),
                                   using: outgoing, authenticating: aad("H2C", sendSeq))
        let envelope: BrowserJSON = [
            "v": 1, "type": "enc", "seq": sendSeq,
            "iv_b64": Data(box.nonce).base64EncodedString(),
            "ct_b64": (box.ciphertext + box.tag).base64EncodedString()
        ]
        sendSeq += 1
        return try JSONSerialization.data(withJSONObject: envelope)
    }
}

extension Dictionary where Key == String, Value == Any {
    func string(_ key: String) -> String { self[key] as? String ?? "" }
}
#endif
