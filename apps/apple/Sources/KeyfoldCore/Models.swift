import Foundation

/// Identifies the honest synchronization assurance level shown to the user.
/// Per `protocol/README.md`, hub sync alone is NEVER displayed as "verified latest".
public enum HonestSyncState: Sendable, Equatable {
    case localOnly
    case queued(count: Int)
    case p2pVerified(peerName: String, verifiedAt: Date)
    case hubUnverified(endpointHost: String, pendingUploads: Int, lastSyncAt: Date?)
    case hubOffline(endpointHost: String, pendingUploads: Int)
    case concurrentConflict(branchCount: Int, itemTitle: String)
    case historyGapPaused(missingParentShortHex: String)
}

/// Supported local identity icon choices matching `docs/design/ios/vault.js`.
public enum IdentityGlyph: String, CaseIterable, Codable, Sendable, Equatable {
    case user
    case work
    case house
    case shield
    case star

    public var label: String {
        switch self {
        case .user: return "个人"
        case .work: return "工作"
        case .house: return "家庭"
        case .shield: return "盾牌"
        case .star: return "星标"
        }
    }

    public var sfSymbol: String {
        switch self {
        case .user: return "person.fill"
        case .work: return "briefcase"
        case .house: return "house"
        case .shield: return "checkmark.shield"
        case .star: return "star"
        }
    }
}

public struct TrustedPeer: Identifiable, Codable, Sendable, Equatable {
    public let id: UUID
    public var name: String
    public var deviceIDHex: String
    public var p256Fingerprint: String
    public var mldsa65Fingerprint: String
    public var lastVerifiedAt: Date?

    public init(
        id: UUID = UUID(),
        name: String,
        deviceIDHex: String,
        p256Fingerprint: String,
        mldsa65Fingerprint: String,
        lastVerifiedAt: Date? = nil
    ) {
        self.id = id
        self.name = name
        self.deviceIDHex = deviceIDHex
        self.p256Fingerprint = p256Fingerprint
        self.mldsa65Fingerprint = mldsa65Fingerprint
        self.lastVerifiedAt = lastVerifiedAt
    }
}

public struct SynologyHubConfig: Codable, Sendable, Equatable {
    public var endpointURL: String
    public var tlsFingerprint: String
    public var deviceAuthPublicKeyFingerprint: String
    /// Independent device service token for sync hub access ONLY (never vault password/Secret Key).
    public var authToken: String
    public var isApprovedByDSM: Bool
    public var isSimulatedOffline: Bool
    public var lastSyncedAt: Date?

    public init(
        endpointURL: String,
        tlsFingerprint: String,
        deviceAuthPublicKeyFingerprint: String,
        authToken: String = "keyfold-dev-token",
        isApprovedByDSM: Bool = false,
        isSimulatedOffline: Bool = false,
        lastSyncedAt: Date? = nil
    ) {
        self.endpointURL = endpointURL
        self.tlsFingerprint = tlsFingerprint
        self.deviceAuthPublicKeyFingerprint = deviceAuthPublicKeyFingerprint
        self.authToken = authToken
        self.isApprovedByDSM = isApprovedByDSM
        self.isSimulatedOffline = isSimulatedOffline
        self.lastSyncedAt = lastSyncedAt
    }

    private enum CodingKeys: String, CodingKey {
        case endpointURL, tlsFingerprint, deviceAuthPublicKeyFingerprint, authToken, isApprovedByDSM, isSimulatedOffline, lastSyncedAt
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.endpointURL = try c.decode(String.self, forKey: .endpointURL)
        self.tlsFingerprint = try c.decode(String.self, forKey: .tlsFingerprint)
        self.deviceAuthPublicKeyFingerprint = try c.decode(String.self, forKey: .deviceAuthPublicKeyFingerprint)
        self.authToken = try c.decodeIfPresent(String.self, forKey: .authToken) ?? "keyfold-dev-token"
        self.isApprovedByDSM = try c.decode(Bool.self, forKey: .isApprovedByDSM)
        self.isSimulatedOffline = try c.decode(Bool.self, forKey: .isSimulatedOffline)
        self.lastSyncedAt = try c.decodeIfPresent(Date.self, forKey: .lastSyncedAt)
    }

    public var hostDisplay: String {
        if let url = URL(string: endpointURL), let host = url.host {
            if let port = url.port {
                return "\(host):\(port)"
            }
            return host
        }
        return endpointURL
    }
}

/// Preserved concurrent branches for a single logical `LoginItem.id` produced by `core/sync::History`.
public struct ConflictBranch: Identifiable, Sendable, Equatable {
    public let id: UUID
    public let itemTitle: String
    public let domain: String
    public let branches: [LoginItem]

    public init(id: UUID, itemTitle: String, domain: String, branches: [LoginItem]) {
        self.id = id
        self.itemTitle = itemTitle
        self.domain = domain
        self.branches = branches
    }
}

public enum SyncChannelKind: String, Sendable, Equatable {
    case peerDirect
    case synologyHub
}

public struct SyncRunSummary: Sendable, Equatable {
    public let channel: SyncChannelKind
    public let uploadedCount: Int
    public let downloadedCount: Int
    public let skippedCount: Int
    public let conflictCount: Int
    public let missingParentHex: String?
    public let checkpointVerified: Bool
    public let logLines: [String]

    public init(
        channel: SyncChannelKind,
        uploadedCount: Int,
        downloadedCount: Int,
        skippedCount: Int,
        conflictCount: Int,
        missingParentHex: String?,
        checkpointVerified: Bool,
        logLines: [String]
    ) {
        self.channel = channel
        self.uploadedCount = uploadedCount
        self.downloadedCount = downloadedCount
        self.skippedCount = skippedCount
        self.conflictCount = conflictCount
        self.missingParentHex = missingParentHex
        self.checkpointVerified = checkpointVerified
        self.logLines = logLines
    }
}

/// Opaque non-sensitive sync bookkeeping persisted per space (`sync-state.json`).
/// Stores ONLY content-addressed SHA-256 hex IDs — zero plaintext credentials or domains.
public struct SyncPersistenceState: Codable, Sendable, Equatable {
    public var uploadedPeerObjectIDs: Set<String>
    public var uploadedHubObjectIDs: Set<String>
    public var lastVerifiedHeadHexes: [String]

    public init(
        uploadedPeerObjectIDs: Set<String> = [],
        uploadedHubObjectIDs: Set<String> = [],
        lastVerifiedHeadHexes: [String] = []
    ) {
        self.uploadedPeerObjectIDs = uploadedPeerObjectIDs
        self.uploadedHubObjectIDs = uploadedHubObjectIDs
        self.lastVerifiedHeadHexes = lastVerifiedHeadHexes
    }
}

/// Non-sensitive local profile metadata. Display name stays strictly local on device;
/// sync centers only see the opaque random `spaceIDString`.
public struct IdentityProfile: Identifiable, Codable, Sendable, Equatable {
    public let id: UUID
    public let vaultID: Data // 16 random bytes
    public var displayName: String
    public var glyph: IdentityGlyph
    public var keyGeneration: UInt32
    public var localDeviceID: Data // 16 random bytes
    public var createdAt: Date
    public var trustedPeers: [TrustedPeer]
    public var synologyHub: SynologyHubConfig?
    public var lastPeerVerifiedAt: Date?
    public var pendingPeerCount: Int
    public var pendingHubCount: Int
    public var hasConflict: Bool
    public var conflictItemTitle: String?
    public var missingParentHex: String?
    /// Per exact domain default account ID (`domain -> LoginItem.id`).
    public var defaultAccountIDs: [String: UUID]

    public init(
        id: UUID = UUID(),
        vaultID: Data,
        displayName: String,
        glyph: IdentityGlyph = .user,
        keyGeneration: UInt32 = 1,
        localDeviceID: Data,
        createdAt: Date = Date(),
        trustedPeers: [TrustedPeer] = [],
        synologyHub: SynologyHubConfig? = nil,
        lastPeerVerifiedAt: Date? = nil,
        pendingPeerCount: Int = 0,
        pendingHubCount: Int = 0,
        hasConflict: Bool = false,
        conflictItemTitle: String? = nil,
        missingParentHex: String? = nil,
        defaultAccountIDs: [String: UUID] = [:]
    ) {
        self.id = id
        self.vaultID = vaultID
        self.displayName = displayName
        self.glyph = glyph
        self.keyGeneration = keyGeneration
        self.localDeviceID = localDeviceID
        self.createdAt = createdAt
        self.trustedPeers = trustedPeers
        self.synologyHub = synologyHub
        self.lastPeerVerifiedAt = lastPeerVerifiedAt
        self.pendingPeerCount = pendingPeerCount
        self.pendingHubCount = pendingHubCount
        self.hasConflict = hasConflict
        self.conflictItemTitle = conflictItemTitle
        self.missingParentHex = missingParentHex
        self.defaultAccountIDs = defaultAccountIDs
    }

    public var spaceIDString: String {
        "sp_" + vaultID.map { String(format: "%02x", $0) }.joined()
    }

    public var shortSpaceID: String {
        let full = spaceIDString
        guard full.count > 14 else { return full }
        return "\(full.prefix(9))…\(full.suffix(4))"
    }

    public var totalQueueCount: Int {
        max(pendingPeerCount, pendingHubCount)
    }

    public var honestSyncState: HonestSyncState {
        if let missing = missingParentHex {
            return .historyGapPaused(missingParentShortHex: missing)
        }
        if hasConflict {
            return .concurrentConflict(branchCount: 2, itemTitle: conflictItemTitle ?? "账号")
        }
        if let hub = synologyHub, hub.isApprovedByDSM, hub.isSimulatedOffline {
            return .hubOffline(endpointHost: hub.hostDisplay, pendingUploads: pendingHubCount)
        }
        if totalQueueCount > 0 && (!trustedPeers.isEmpty || synologyHub?.isApprovedByDSM == true) {
            return .queued(count: totalQueueCount)
        }
        if let peer = trustedPeers.first, let verifiedAt = lastPeerVerifiedAt {
            if let hub = synologyHub, let hubAt = hub.lastSyncedAt, hubAt > verifiedAt {
                return .hubUnverified(endpointHost: hub.hostDisplay, pendingUploads: pendingHubCount, lastSyncAt: hubAt)
            }
            return .p2pVerified(peerName: peer.name, verifiedAt: verifiedAt)
        }
        if let hub = synologyHub, hub.isApprovedByDSM {
            return .hubUnverified(endpointHost: hub.hostDisplay, pendingUploads: pendingHubCount, lastSyncAt: hub.lastSyncedAt)
        }
        return .localOnly
    }
}

// MARK: - Custom Account Fields & Sections ("添加更多")

/// All 8 custom field types specified in `docs/design/ios/fields.js`.
public enum ExtraFieldType: String, CaseIterable, Codable, Sendable, Equatable {
    case question
    case password
    case otp
    case text
    case url
    case email
    case tel
    case address

    public var title: String {
        switch self {
        case .question: return "安全问题"
        case .password: return "密码"
        case .otp: return "一次性密码"
        case .text: return "文本"
        case .url: return "网址 (URL)"
        case .email: return "电子邮件"
        case .tel: return "电话"
        case .address: return "地址"
        }
    }

    public var defaultLabel: String {
        switch self {
        case .question: return ""
        case .url: return "网址"
        default: return title
        }
    }

    public var sfSymbol: String {
        switch self {
        case .question: return "questionmark.circle"
        case .password: return "key"
        case .otp: return "timer"
        case .text: return "text.alignleft"
        case .url: return "link"
        case .email: return "envelope"
        case .tel: return "phone"
        case .address: return "mappin.and.ellipse"
        }
    }

    public var isSecret: Bool {
        self == .question || self == .password
    }

    public var copyActionTitle: String {
        self == .question ? "答案" : title
    }
}

/// Single custom field scoped strictly to one credential and encrypted inside its sealed record.
public struct ExtraField: Identifiable, Codable, Sendable, Equatable {
    public let id: UUID
    public var type: ExtraFieldType
    public var label: String
    public var value: String
    public var region: String
    public var postal: String

    public init(
        id: UUID = UUID(),
        type: ExtraFieldType,
        label: String,
        value: String = "",
        region: String = "",
        postal: String = ""
    ) {
        self.id = id
        self.type = type
        self.label = label
        self.value = value
        self.region = region
        self.postal = postal
    }

    public var displayPreview: String {
        if type.isSecret { return "••••••••••" }
        if type == .otp { return value.isEmpty ? "未设置" : "已设置" }
        if type == .address {
            return [region, value, postal]
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
                .joined(separator: " ")
        }
        return value
    }
}

/// Custom field section within one account (`name == ""` represents ungrouped top-level fields).
public struct FieldSection: Identifiable, Codable, Sendable, Equatable {
    public let id: UUID
    public var name: String
    public var fields: [ExtraField]

    public init(id: UUID = UUID(), name: String = "", fields: [ExtraField] = []) {
        self.id = id
        self.name = name
        self.fields = fields
    }

    public var isUngrouped: Bool {
        name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }
}

/// Decrypted account record held strictly in memory while the owning identity is unlocked.
public struct LoginItem: Identifiable, Codable, Sendable, Equatable {
    public let id: UUID
    public var title: String
    public var domain: String
    public var username: String
    public var password: String
    public var notes: String
    public var isFavorite: Bool
    public var sections: [FieldSection]
    public var updatedAt: Date
    public var lastUsedAt: Date
    public var revisionID: Data // 32 bytes
    public var objectIDHex: String
    public var authorDeviceName: String
    public var keyGeneration: UInt32
    public var dualSignatureVerified: Bool

    public init(
        id: UUID = UUID(),
        title: String,
        domain: String,
        username: String,
        password: String,
        totpSecret: String = "",
        notes: String = "",
        isFavorite: Bool = false,
        sections: [FieldSection]? = nil,
        updatedAt: Date = Date(),
        lastUsedAt: Date = Date(),
        revisionID: Data,
        objectIDHex: String = "",
        authorDeviceName: String = "本机",
        keyGeneration: UInt32 = 1,
        dualSignatureVerified: Bool = true
    ) {
        self.id = id
        self.title = title
        self.domain = domain
        self.username = username
        self.password = password
        self.notes = notes
        self.isFavorite = isFavorite
        if let sections, !sections.isEmpty {
            self.sections = sections
        } else {
            var baseFields: [ExtraField] = []
            if !totpSecret.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                baseFields.append(ExtraField(type: .otp, label: "动态验证码", value: totpSecret))
            }
            self.sections = [FieldSection(name: "", fields: baseFields)]
        }
        self.updatedAt = updatedAt
        self.lastUsedAt = lastUsedAt
        self.revisionID = revisionID
        self.objectIDHex = objectIDHex
        self.authorDeviceName = authorDeviceName
        self.keyGeneration = keyGeneration
        self.dualSignatureVerified = dualSignatureVerified
    }

    /// Returns the first configured OTP field across sections (for platform default hero card).
    public var primaryOTPField: ExtraField? {
        sections.flatMap(\.fields).first(where: { $0.type == .otp && !$0.value.isEmpty })
    }

    /// True when the account has named custom groups or non-OTP custom fields (uses compact header).
    public var hasExtendedFields: Bool {
        sections.contains { section in
            !section.isUngrouped || section.fields.contains(where: { $0.type != .otp })
        }
    }

    public var shortRevisionHex: String {
        let prefix = revisionID.prefix(4).map { String(format: "%02x", $0) }.joined()
        return "rev_\(prefix)"
    }
}

/// Platform entry grouped strictly by exact domain inside a single local identity.
public struct PlatformGroup: Identifiable, Sendable, Equatable {
    public var id: String { domain }
    public let domain: String
    public let accounts: [LoginItem]

    public var primaryAccount: LoginItem { accounts[0] }
    public var title: String { primaryAccount.title }
    public var isFavorite: Bool { accounts.contains(where: \.isFavorite) }
    public var isMultiAccount: Bool { accounts.count > 1 }
    public var mostRecentUse: Date { accounts.map(\.lastUsedAt).max() ?? primaryAccount.updatedAt }
}

/// Holds sensitive key bytes in memory and explicitly wipes them on lock/deinit.
public final class MutableSecretBox: @unchecked Sendable {
    private let lock = NSLock()
    private var bytes: [UInt8]

    public init(_ data: Data) {
        self.bytes = [UInt8](data)
    }

    public func withBytes<T>(_ body: (Data) throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body(Data(bytes))
    }

    public func wipe() {
        lock.lock()
        defer { lock.unlock() }
        for i in bytes.indices {
            bytes[i] = 0
        }
        bytes.removeAll(keepingCapacity: false)
    }

    deinit {
        wipe()
    }
}
