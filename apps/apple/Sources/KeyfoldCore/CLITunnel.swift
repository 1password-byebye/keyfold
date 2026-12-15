#if os(macOS)
import CryptoKit
import Foundation

/// Domain-separated `KFCLI1` encrypted tunnel (ECDH P-256 + HKDF-SHA-256 + AES-256-GCM).
///
/// Byte-for-byte compatible with Rust `TunnelDomain::CliKfcli1` in `core/native-host/src/tunnel.rs`,
/// and strictly cryptographically non-interchangeable with browser `KFNM1` tunnels.
struct CLITunnel {
    let reply: BrowserJSON
    let code: String
    let binding: Data
    let pairingKey: SymmetricKey
    private let incoming: SymmetricKey
    private let outgoing: SymmetricKey
    private var receiveSeq: UInt64 = 1
    private var sendSeq: UInt64 = 1

    init(hello: BrowserJSON) throws {
        guard hello["type"] as? String == "hello",
              hello["v"] as? Int == 1,
              hello["protocol"] as? String == "KFCLI1",
              let epk = Data(base64Encoded: hello.string("client_epk_b64")), epk.count == 65,
              let nonce = Data(base64Encoded: hello.string("client_nonce_b64")), nonce.count == 16
        else { throw CLIError.simple(.invalidRequest, "Invalid KFCLI1 hello frame") }

        let client = try P256.KeyAgreement.PublicKey(x963Representation: epk)
        let host = P256.KeyAgreement.PrivateKey()
        let hostKey = host.publicKey.x963Representation
        let hostNonce = SymmetricKey(size: .bits128).withUnsafeBytes { Data($0) }
        let shared = try host.sharedSecretFromKeyAgreement(with: client)
        let transcript = Data("keyfold/v1/cli-tunnel/kfcli1".utf8) + epk + hostKey + nonce + hostNonce
        let salt = Data(SHA256.hash(data: transcript))
        binding = salt

        func derive(_ name: String, count: Int = 32) -> SymmetricKey {
            shared.hkdfDerivedSymmetricKey(
                using: SHA256.self,
                salt: salt,
                sharedInfo: Data(("keyfold/kfcli1/" + name).utf8),
                outputByteCount: count
            )
        }

        incoming = derive("cli-to-host")
        outgoing = derive("host-to-cli")
        pairingKey = derive("cli-pairing-v1")
        let num = derive("sas-code", count: 4).withUnsafeBytes {
            $0.loadUnaligned(as: UInt32.self).bigEndian % 1_000_000
        }
        code = String(format: "%03u %03u", num / 1000, num % 1000)
        reply = [
            "v": 1,
            "type": "hello_ok",
            "protocol": "KFCLI1",
            "sas_code": code,
            "host_epk_b64": hostKey.base64EncodedString(),
            "host_nonce_b64": hostNonce.base64EncodedString(),
        ]
    }

    private func aad(_ direction: String, _ seq: UInt64) -> Data {
        Data(("KFCLI1|" + direction + "|").utf8) + withUnsafeBytes(of: seq.bigEndian) { Data($0) }
    }

    mutating func openData(_ frame: BrowserJSON) throws -> Data {
        let seqNum: UInt64?
        if let u = frame["seq"] as? UInt64 {
            seqNum = u
        } else if let i = frame["seq"] as? Int, i >= 0 {
            seqNum = UInt64(i)
        } else {
            seqNum = nil
        }
        guard frame.string("type") == "enc",
              seqNum == receiveSeq,
              let iv = Data(base64Encoded: frame.string("iv_b64")), iv.count == 12,
              let cipher = Data(base64Encoded: frame.string("ct_b64")), cipher.count >= 16
        else { throw CLIError.simple(.invalidRequest, "Invalid or replayed KFCLI1 frame") }

        let box = try AES.GCM.SealedBox(combined: iv + cipher)
        let plain = try AES.GCM.open(box, using: incoming, authenticating: aad("C2H", receiveSeq))
        receiveSeq += 1
        return plain
    }

    mutating func sealData(_ plaintext: Data) throws -> Data {
        let box = try AES.GCM.seal(plaintext, using: outgoing, authenticating: aad("H2C", sendSeq))
        let envelope: BrowserJSON = [
            "v": 1,
            "type": "enc",
            "seq": sendSeq,
            "iv_b64": Data(box.nonce).base64EncodedString(),
            "ct_b64": (box.ciphertext + box.tag).base64EncodedString(),
        ]
        sendSeq += 1
        return try JSONSerialization.data(withJSONObject: envelope)
    }

    mutating func open(_ frame: BrowserJSON) throws -> BrowserJSON {
        let plain = try openData(frame)
        guard let request = try JSONSerialization.jsonObject(with: plain) as? BrowserJSON
        else { throw CLIError.simple(.invalidRequest, "Malformed KFCLI1 inner JSON") }
        return request
    }

    mutating func seal(_ message: BrowserJSON) throws -> Data {
        try sealData(JSONSerialization.data(withJSONObject: message))
    }
}
#endif
