import CryptoKit
import Foundation

// Every connection authenticates a single request. DNS-SD is only a routing hint.
// Never transmit a vault ID, object inventory or checkpoint before authentication.
struct LANIdentity: Sendable {
    struct Link: Sendable, Equatable {
        let deviceID: String
        let name: String
        let key: Data
    }
    let space: String
    let tag: String
    let contacts: [String: Link]

    static func mac(_ key: Data, _ label: String) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: Data(("keyfold/lan/2/" + label).utf8), using: SymmetricKey(data: key)))
    }

    static func verified(_ proof: String?, key: Data, label: String) -> Bool {
        guard let proof, let bytes = Data(base64Encoded: proof), bytes.count == 32 else { return false }
        return HMAC<SHA256>.isValidAuthenticationCode(bytes, authenticating: Data(("keyfold/lan/2/" + label).utf8), using: SymmetricKey(data: key))
    }

    static func validID(_ id: String) -> Bool {
        id.utf8.count == 32 && id.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    init(profile: IdentityProfile, root: Data) {
        let local = profile.localDeviceID.map { String(format: "%02x", $0) }.joined()
        func tagFor(_ id: String) -> String {
            "kf2-" + Self.mac(root, "discover/" + id).prefix(16).map { String(format: "%02x", $0) }.joined()
        }
        space = profile.spaceIDString
        tag = tagFor(local)
        var contacts = [String: Link]()
        for peer in profile.trustedPeers {
            let id = peer.deviceIDHex
            guard Self.validID(id), id != local, let seed = profile.lanLinks?[id], seed.count == 32 else { continue }
            let binding = [local, id].sorted().joined(separator: "/")
            let key = Self.mac(root, "link/" + space + "/" + binding + "/" + seed.base64EncodedString())
            contacts[tagFor(id)] = Link(deviceID: id, name: peer.name, key: key)
        }
        self.contacts = contacts
    }
}

struct LANChannel: Sendable {
    let link: LANIdentity.Link
    let transcript: String
    init(link: LANIdentity.Link, client: String, server: String, challenge: String, response: String) throws {
        guard client != server, Data(base64Encoded: challenge)?.count == 32,
              Data(base64Encoded: response)?.count == 32 else { throw LANPeerError.malformedFrame }
        self.link = link
        self.transcript = [client, server, challenge, response].joined(separator: ":")
    }
    var proof: String { LANIdentity.mac(link.key, "server/" + transcript).base64EncodedString() }
    func verify(_ proof: String?) -> Bool {
        LANIdentity.verified(proof, key: link.key, label: "server/" + transcript)
    }
    private func key(_ reply: Bool) -> SymmetricKey {
        SymmetricKey(data: LANIdentity.mac(link.key, (reply ? "reply/" : "request/") + transcript))
    }
    // Length-prefixed nonce || ciphertext || GCM tag. Plaintext is the KFS1 body.
    func seal(_ frame: Data, reply: Bool) throws -> Data {
        guard let sealed = try AES.GCM.seal(frame.dropFirst(4), using: key(reply)).combined else {
            throw LANPeerError.malformedFrame
        }
        var n = UInt32(sealed.count).bigEndian
        return withUnsafeBytes(of: &n) { Data($0) } + sealed
    }
    func open(_ data: Data, reply: Bool) throws -> Data {
        try AES.GCM.open(AES.GCM.SealedBox(combined: data), using: key(reply))
    }
}
