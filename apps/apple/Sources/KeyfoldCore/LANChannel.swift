import CryptoKit
import Foundation

// LAN v3 authenticated blind-ciphertext channel with strict key separation.
//
// Security invariants:
// - NEVER requires `VaultRootKey` (supports locked-state blind ciphertext sync).
// - Discovery tags rotate every hour (`kf3-<16B HMAC>`) with +-1h clock-skew window
//   so devices cannot be tracked long-term across public Wi-Fi networks.
// - Per-pair link keys derive exclusively from the 256-bit X-Wing paired `linkSecret`,
//   preserving strict pairwise isolation (Device C cannot impersonate Device B).
// - Channel frames are AES-256-GCM encrypted with the full handshake transcript bound as AAD.
struct LANIdentity: Sendable {
    struct Link: Sendable, Equatable {
        let deviceID: String
        let name: String
        let key: Data
    }

    let profileID: UUID
    let space: String
    let vaultID: Data
    let keyGeneration: UInt32
    let isLocked: Bool
    let tag: String
    /// All accepted peer tags across `[hour - 1, hour, hour + 1]` mapped to pairwise link keys.
    let contacts: [String: Link]
    /// Current-hour canonical tag per peer deviceID (used for UI short labels & diagnostics).
    let peerTags: [String: String]

    static func mac(_ key: Data, _ label: String) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: Data(("keyfold/lan/3/" + label).utf8), using: SymmetricKey(data: key)))
    }

    static func verified(_ proof: String?, key: Data, label: String) -> Bool {
        guard let proof, let bytes = Data(base64Encoded: proof), bytes.count == 32 else { return false }
        return HMAC<SHA256>.isValidAuthenticationCode(bytes, authenticating: Data(("keyfold/lan/3/" + label).utf8), using: SymmetricKey(data: key))
    }

    static func validID(_ id: String) -> Bool {
        id.utf8.count == 32 && id.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    static func hourBucket(for date: Date = Date()) -> Int64 {
        Int64(floor(date.timeIntervalSince1970 / 3600.0))
    }

    static func discoveryTag(discoveryKey: Data, deviceID: String, hour: Int64) -> String {
        "kf3-" + mac(discoveryKey, "discover/" + deviceID + "/" + String(hour))
            .prefix(16)
            .map { String(format: "%02x", $0) }
            .joined()
    }

    static func linkKey(linkSecret: Data, space: String, localID: String, remoteID: String) -> Data {
        let binding = [localID, remoteID].sorted().joined(separator: "/")
        return mac(linkSecret, "link/" + space + "/" + binding)
    }

    init?(profile: IdentityProfile, isLocked: Bool, now: Date = Date()) {
        guard let discoveryKey = profile.lanDiscoveryKey, discoveryKey.count == 32 else { return nil }
        let local = profile.localDeviceID.map { String(format: "%02x", $0) }.joined()
        guard Self.validID(local) else { return nil }
        let hour = Self.hourBucket(for: now)
        self.profileID = profile.id
        self.space = profile.spaceIDString
        self.vaultID = profile.vaultID
        self.keyGeneration = profile.keyGeneration
        self.isLocked = isLocked
        self.tag = Self.discoveryTag(discoveryKey: discoveryKey, deviceID: local, hour: hour)

        var contacts = [String: Link]()
        var peerTags = [String: String]()
        for peer in profile.trustedPeers {
            let id = peer.deviceIDHex
            guard Self.validID(id), id != local, let seed = profile.lanLinks?[id], seed.count == 32 else { continue }
            let key = Self.linkKey(linkSecret: seed, space: space, localID: local, remoteID: id)
            let link = Link(deviceID: id, name: peer.name, key: key)
            for h in (hour - 1)...(hour + 1) {
                let peerTag = Self.discoveryTag(discoveryKey: discoveryKey, deviceID: id, hour: h)
                contacts[peerTag] = link
            }
            peerTags[id] = Self.discoveryTag(discoveryKey: discoveryKey, deviceID: id, hour: hour)
        }
        self.contacts = contacts
        self.peerTags = peerTags
    }
}

struct LANChannel: Sendable {
    let link: LANIdentity.Link
    let transcript: String
    private let aad: Data

    init(link: LANIdentity.Link, client: String, server: String, challenge: String, response: String) throws {
        guard client != server,
              Data(base64Encoded: challenge)?.count == 32,
              Data(base64Encoded: response)?.count == 32 else {
            throw LANPeerError.malformedFrame
        }
        self.link = link
        self.transcript = [client, server, challenge, response].joined(separator: ":")
        self.aad = Data(transcript.utf8)
    }

    var proof: String { LANIdentity.mac(link.key, "server/" + transcript).base64EncodedString() }

    func verify(_ proof: String?) -> Bool {
        LANIdentity.verified(proof, key: link.key, label: "server/" + transcript)
    }

    private func key(_ reply: Bool) -> SymmetricKey {
        SymmetricKey(data: LANIdentity.mac(link.key, (reply ? "reply/" : "request/") + transcript))
    }

    // Length-prefixed nonce(12) || ciphertext || GCM tag(16), authenticating `transcript` as AAD.
    func seal(_ frame: Data, reply: Bool) throws -> Data {
        guard let sealed = try AES.GCM.seal(frame.dropFirst(4), using: key(reply), authenticating: aad).combined else {
            throw LANPeerError.malformedFrame
        }
        var n = UInt32(sealed.count).bigEndian
        return withUnsafeBytes(of: &n) { Data($0) } + sealed
    }

    func open(_ data: Data, reply: Bool) throws -> Data {
        try AES.GCM.open(AES.GCM.SealedBox(combined: data), using: key(reply), authenticating: aad)
    }
}
