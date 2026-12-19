import Foundation

/// Identifies the honest synchronization assurance level shown to the user.
/// Per `protocol/README.md`, hub sync alone is NEVER displayed as "verified latest".
public enum HonestSyncState: Sendable, Equatable {
    case localOnly
    case queued(count: Int)
    case p2pVerified(peerName: String, verifiedAt: Date)
    case peerDeliveredPendingUnlock(peerName: String, deliveredAt: Date)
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
        case .work: return "briefcase.fill"
        case .house: return "house.fill"
        case .shield: return "checkmark.shield.fill"
        case .star: return "star.fill"
        }
    }
}

// MARK: - Multi-Vault Support (1..N Vaults per Unlocked Account/Identity)

/// Icon choices for vaults inside an account. Wire raw values match Android, Windows, and Chrome.
public enum VaultIcon: String, CaseIterable, Codable, Sendable, Equatable {
    case lock
    case user
    case work
    case house
    case server
    case creditCard
    case shield
    case star
    case folder

    public var sfSymbol: String {
        switch self {
        case .lock: return "lock.fill"
        case .user: return "person.fill"
        case .work: return "briefcase.fill"
        case .house: return "house.fill"
        case .server: return "server.rack"
        case .creditCard: return "creditcard.fill"
        case .shield: return "checkmark.shield.fill"
        case .star: return "star.fill"
        case .folder: return "folder.fill"
        }
    }
}

/// Accent colors for vaults harmonized with Indigo 21. Wire raw values match Android, Windows, and Chrome.
public enum VaultColor: String, CaseIterable, Codable, Sendable, Equatable {
    case indigo
    case emerald
    case amber
    case rose
    case violet
    case teal
    case slate

    public var hex: String {
        switch self {
        case .indigo: return "#3157EB"
        case .emerald: return "#10B981"
        case .amber: return "#F59E0B"
        case .rose: return "#F43F5E"
        case .violet: return "#8B5CF6"
        case .teal: return "#14B8A6"
        case .slate: return "#64748B"
        }
    }
}

/// Strategy when deleting a vault that may still contain items.
public enum VaultDeleteStrategy: Sendable, Equatable {
    case moveItems(targetVaultID: UUID)
    case deleteItems
}

/// Encrypted, DAG-synced vault container belonging to an account (`IdentityProfile`).
/// Persisted as a standard `KFR1` sealed record (`"recordType": "vault"`) inside the account space.
public struct VaultRecord: Identifiable, Codable, Sendable, Equatable {
    public let id: UUID
    public var name: String
    public var icon: VaultIcon
    public var color: VaultColor
    public var notes: String
    public var isDefault: Bool
    public var isDeleted: Bool
    public var createdAt: Date
    public var updatedAt: Date
    public var revisionID: Data // 32 bytes
    public var objectIDHex: String
    public var authorDeviceName: String
    public var keyGeneration: UInt32
    /// Runtime-only current DAG head revisions populated by `SyncEngine` so concurrent vault edits merge cleanly.
    public var headRevisionIDs: [Data]

    public init(
        id: UUID = UUID(),
        name: String,
        icon: VaultIcon = .lock,
        color: VaultColor = .indigo,
        notes: String = "",
        isDefault: Bool = false,
        isDeleted: Bool = false,
        createdAt: Date = Date(),
        updatedAt: Date = Date(),
        revisionID: Data,
        objectIDHex: String = "",
        authorDeviceName: String = "本机",
        keyGeneration: UInt32 = 1,
        headRevisionIDs: [Data] = []
    ) {
        self.id = id
        self.name = name
        self.icon = icon
        self.color = color
        self.notes = notes
        self.isDefault = isDefault
        self.isDeleted = isDeleted
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.revisionID = revisionID
        self.objectIDHex = objectIDHex
        self.authorDeviceName = authorDeviceName
        self.keyGeneration = keyGeneration
        self.headRevisionIDs = headRevisionIDs.isEmpty ? [revisionID] : headRevisionIDs
    }

    private enum CodingKeys: String, CodingKey {
        case recordType
        case id
        case name
        case icon
        case color
        case notes
        case isDefault
        case isDeleted
        case createdAtMs
        case updatedAtMs
        case revisionIDBase64
        case objectIDHex
        case authorDeviceName
        case keyGeneration
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let recordType = try c.decode(String.self, forKey: .recordType)
        guard recordType == "vault" else {
            throw DecodingError.dataCorruptedError(forKey: .recordType, in: c, debugDescription: "Expected vault recordType")
        }
        let idString = try c.decode(String.self, forKey: .id)
        guard let uuid = UUID(uuidString: idString) else {
            throw DecodingError.dataCorruptedError(forKey: .id, in: c, debugDescription: "Invalid vault UUID")
        }
        self.id = uuid
        self.name = try c.decode(String.self, forKey: .name)
        self.icon = (try? c.decode(VaultIcon.self, forKey: .icon)) ?? .lock
        self.color = (try? c.decode(VaultColor.self, forKey: .color)) ?? .indigo
        self.notes = (try? c.decode(String.self, forKey: .notes)) ?? ""
        self.isDefault = (try? c.decode(Bool.self, forKey: .isDefault)) ?? false
        self.isDeleted = (try? c.decode(Bool.self, forKey: .isDeleted)) ?? false
        let createdMs = try c.decode(Int64.self, forKey: .createdAtMs)
        let updatedMs = try c.decode(Int64.self, forKey: .updatedAtMs)
        self.createdAt = Date(timeIntervalSince1970: Double(createdMs) / 1000.0)
        self.updatedAt = Date(timeIntervalSince1970: Double(updatedMs) / 1000.0)
        let revB64 = try c.decode(String.self, forKey: .revisionIDBase64)
        guard let revData = Data(base64Encoded: revB64), revData.count == 32 else {
            throw DecodingError.dataCorruptedError(forKey: .revisionIDBase64, in: c, debugDescription: "Invalid revisionIDBase64")
        }
        self.revisionID = revData
        self.objectIDHex = (try? c.decode(String.self, forKey: .objectIDHex)) ?? ""
        self.authorDeviceName = (try? c.decode(String.self, forKey: .authorDeviceName)) ?? "本机"
        self.keyGeneration = (try? c.decode(UInt32.self, forKey: .keyGeneration)) ?? 1
        self.headRevisionIDs = [revData]
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode("vault", forKey: .recordType)
        try c.encode(id.uuidString.lowercased(), forKey: .id)
        try c.encode(name, forKey: .name)
        try c.encode(icon, forKey: .icon)
        try c.encode(color, forKey: .color)
        try c.encode(notes, forKey: .notes)
        try c.encode(isDefault, forKey: .isDefault)
        try c.encode(isDeleted, forKey: .isDeleted)
        try c.encode(Int64((createdAt.timeIntervalSince1970 * 1000.0).rounded()), forKey: .createdAtMs)
        try c.encode(Int64((updatedAt.timeIntervalSince1970 * 1000.0).rounded()), forKey: .updatedAtMs)
        try c.encode(revisionID.base64EncodedString(), forKey: .revisionIDBase64)
        try c.encode(objectIDHex, forKey: .objectIDHex)
        try c.encode(authorDeviceName, forKey: .authorDeviceName)
        try c.encode(keyGeneration, forKey: .keyGeneration)
    }
}

public struct TrustedPeer: Identifiable, Codable, Sendable, Equatable {
    public let id: UUID
    public var name: String
    public var deviceIDHex: String
    public var lastVerifiedAt: Date?
    public var lastCiphertextDeliveredAt: Date?
    // Optional so profiles saved before per-peer queue tracking still decode.
    var pendingVersions: Int?

    public init(
        id: UUID = UUID(),
        name: String,
        deviceIDHex: String,
        lastVerifiedAt: Date? = nil,
        lastCiphertextDeliveredAt: Date? = nil
    ) {
        self.id = id
        self.name = name
        self.deviceIDHex = deviceIDHex
        self.lastVerifiedAt = lastVerifiedAt
        self.lastCiphertextDeliveredAt = lastCiphertextDeliveredAt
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
    public let peerLockedDelivered: Bool
    public let logLines: [String]

    public init(
        channel: SyncChannelKind,
        uploadedCount: Int,
        downloadedCount: Int,
        skippedCount: Int,
        conflictCount: Int,
        missingParentHex: String?,
        checkpointVerified: Bool,
        peerLockedDelivered: Bool = false,
        logLines: [String]
    ) {
        self.channel = channel
        self.uploadedCount = uploadedCount
        self.downloadedCount = downloadedCount
        self.skippedCount = skippedCount
        self.conflictCount = conflictCount
        self.missingParentHex = missingParentHex
        self.checkpointVerified = checkpointVerified
        self.peerLockedDelivered = peerLockedDelivered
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
    public var lastPeerDeliveredAt: Date?
    public var pendingPeerCount: Int
    public var pendingHubCount: Int
    public var hasConflict: Bool
    public var conflictItemTitle: String?
    public var missingParentHex: String?
    /// Allows exchanging opaque KFR1 ciphertext with paired peers & hub while this device is locked.
    public var syncWhileLocked: Bool
    /// Count of blind KFR1 objects downloaded while locked, awaiting AEAD + DAG verification on unlock.
    public var unverifiedLockedObjectCount: Int
    /// Per group/domain default account ID (`groupKey/domain -> LoginItem.id`).
    public var defaultAccountIDs: [String: UUID]
    // Only persisted inside sealedLocalSettings. Never written in plaintext to profiles.json.
    var lanDiscoveryKey: Data?
    var lanLinks: [String: Data]?
    var sealedLocalSettings: Data?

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
        lastPeerDeliveredAt: Date? = nil,
        pendingPeerCount: Int = 0,
        pendingHubCount: Int = 0,
        hasConflict: Bool = false,
        conflictItemTitle: String? = nil,
        missingParentHex: String? = nil,
        syncWhileLocked: Bool = true,
        unverifiedLockedObjectCount: Int = 0,
        defaultAccountIDs: [String: UUID] = [:],
        lanDiscoveryKey: Data? = nil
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
        self.lastPeerDeliveredAt = lastPeerDeliveredAt
        self.pendingPeerCount = pendingPeerCount
        self.pendingHubCount = pendingHubCount
        self.hasConflict = hasConflict
        self.conflictItemTitle = conflictItemTitle
        self.missingParentHex = missingParentHex
        self.syncWhileLocked = syncWhileLocked
        self.unverifiedLockedObjectCount = unverifiedLockedObjectCount
        self.defaultAccountIDs = defaultAccountIDs
        self.lanDiscoveryKey = lanDiscoveryKey
    }

    private enum CodingKeys: String, CodingKey {
        case id, vaultID, displayName, glyph, keyGeneration, localDeviceID, createdAt
        case trustedPeers, synologyHub, lastPeerVerifiedAt, lastPeerDeliveredAt
        case pendingPeerCount, pendingHubCount, hasConflict, conflictItemTitle, missingParentHex
        case syncWhileLocked, unverifiedLockedObjectCount, defaultAccountIDs
        case lanDiscoveryKey, lanLinks, sealedLocalSettings
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decode(UUID.self, forKey: .id)
        self.vaultID = try c.decode(Data.self, forKey: .vaultID)
        self.displayName = try c.decode(String.self, forKey: .displayName)
        self.glyph = try c.decodeIfPresent(IdentityGlyph.self, forKey: .glyph) ?? .user
        self.keyGeneration = try c.decodeIfPresent(UInt32.self, forKey: .keyGeneration) ?? 1
        self.localDeviceID = try c.decode(Data.self, forKey: .localDeviceID)
        self.createdAt = try c.decodeIfPresent(Date.self, forKey: .createdAt) ?? Date()
        self.trustedPeers = try c.decodeIfPresent([TrustedPeer].self, forKey: .trustedPeers) ?? []
        self.synologyHub = try c.decodeIfPresent(SynologyHubConfig.self, forKey: .synologyHub)
        self.lastPeerVerifiedAt = try c.decodeIfPresent(Date.self, forKey: .lastPeerVerifiedAt)
        self.lastPeerDeliveredAt = try c.decodeIfPresent(Date.self, forKey: .lastPeerDeliveredAt)
        self.pendingPeerCount = try c.decodeIfPresent(Int.self, forKey: .pendingPeerCount) ?? 0
        self.pendingHubCount = try c.decodeIfPresent(Int.self, forKey: .pendingHubCount) ?? 0
        self.hasConflict = try c.decodeIfPresent(Bool.self, forKey: .hasConflict) ?? false
        self.conflictItemTitle = try c.decodeIfPresent(String.self, forKey: .conflictItemTitle)
        self.missingParentHex = try c.decodeIfPresent(String.self, forKey: .missingParentHex)
        self.syncWhileLocked = try c.decodeIfPresent(Bool.self, forKey: .syncWhileLocked) ?? true
        self.unverifiedLockedObjectCount = try c.decodeIfPresent(Int.self, forKey: .unverifiedLockedObjectCount) ?? 0
        self.defaultAccountIDs = try c.decodeIfPresent([String: UUID].self, forKey: .defaultAccountIDs) ?? [:]
        self.lanDiscoveryKey = try c.decodeIfPresent(Data.self, forKey: .lanDiscoveryKey)
        self.lanLinks = try c.decodeIfPresent([String: Data].self, forKey: .lanLinks)
        self.sealedLocalSettings = try c.decodeIfPresent(Data.self, forKey: .sealedLocalSettings)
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
        let verifiedPeer = lastPeerVerifiedAt.flatMap { ts in
            trustedPeers.first(where: { $0.lastVerifiedAt == ts }).map { ($0, ts) }
        }
        let deliveredPeer = lastPeerDeliveredAt.flatMap { ts in
            trustedPeers.first(where: { $0.lastCiphertextDeliveredAt == ts }).map { ($0, ts) }
        }
        if let (peer, verifiedAt) = verifiedPeer,
           deliveredPeer == nil || verifiedAt >= deliveredPeer!.1 {
            if let hub = synologyHub, let hubAt = hub.lastSyncedAt, hubAt > verifiedAt {
                return .hubUnverified(endpointHost: hub.hostDisplay, pendingUploads: pendingHubCount, lastSyncAt: hubAt)
            }
            return .p2pVerified(peerName: peer.name, verifiedAt: verifiedAt)
        }
        if let (peer, deliveredAt) = deliveredPeer {
            if let hub = synologyHub, let hubAt = hub.lastSyncedAt, hubAt > deliveredAt {
                return .hubUnverified(endpointHost: hub.hostDisplay, pendingUploads: pendingHubCount, lastSyncAt: hubAt)
            }
            return .peerDeliveredPendingUnlock(peerName: peer.name, deliveredAt: deliveredAt)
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

    public init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(String.self)
        guard let field = Self(rawValue: raw.lowercased()) else {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "Unknown extra field type")
        }
        self = field
    }

    public var title: String {
        switch self {
        case .question: return kfTr("field.question")
        case .password: return kfTr("field.password")
        case .otp: return kfTr("field.otp")
        case .text: return kfTr("field.text")
        case .url: return kfTr("field.url")
        case .email: return kfTr("field.email")
        case .tel: return kfTr("field.tel")
        case .address: return kfTr("field.address")
        }
    }

    public var defaultLabel: String {
        switch self {
        case .question: return ""
        case .url: return kfTr("field.url")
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
        self == .question ? kfTr("field.answerLabel") : title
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

    /// Returns a copy with updated field values while preserving the existing field `id` and `type`
    /// so protected primary username identity (`PRIMARY_PROTECTED_USERNAME_FIELD_ID`) survives edits (`F1133`).
    public func updating(
        label: String,
        value: String,
        region: String = "",
        postal: String = ""
    ) -> ExtraField {
        ExtraField(
            id: id,
            type: type,
            label: label,
            value: value,
            region: region,
            postal: postal
        )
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

// MARK: - Multi-Kind Vault Items (Web Login, API AK/SK, Server/SSH, Database, Secure Note)

/// Vault entry category supporting both web logins (multi-domain safe-site autofill) and
/// server/developer credentials (AK/SK, SSH, Database, Secure Notes).
public enum VaultItemKind: String, CaseIterable, Codable, Sendable, Equatable {
    case login
    case apiCredential
    case server
    case database
    case secureNote

    public var title: String {
        switch self {
        case .login: return kfTr("kind.login")
        case .apiCredential: return kfTr("kind.apiCredential")
        case .server: return kfTr("kind.server")
        case .database: return kfTr("kind.database")
        case .secureNote: return kfTr("kind.secureNote")
        }
    }

    public var shortTitle: String {
        switch self {
        case .login: return kfTr("kind.loginShort")
        case .apiCredential: return kfTr("kind.apiCredentialShort")
        case .server: return kfTr("kind.serverShort")
        case .database: return kfTr("kind.databaseShort")
        case .secureNote: return kfTr("kind.secureNoteShort")
        }
    }

    public var sfSymbol: String {
        switch self {
        case .login: return "globe"
        case .apiCredential: return "key.horizontal"
        case .server: return "terminal"
        case .database: return "cylinder.split.1x2"
        case .secureNote: return "doc.text"
        }
    }

    public var usernameLabel: String {
        switch self {
        case .login: return kfTr("kind.userLabel.login")
        case .apiCredential: return kfTr("kind.userLabel.apiCredential")
        case .server: return kfTr("kind.userLabel.server")
        case .database: return kfTr("kind.userLabel.database")
        case .secureNote: return kfTr("kind.userLabel.secureNote")
        }
    }

    public var passwordLabel: String {
        switch self {
        case .login: return kfTr("kind.pwLabel.login")
        case .apiCredential: return kfTr("kind.pwLabel.apiCredential")
        case .server: return kfTr("kind.pwLabel.server")
        case .database: return kfTr("kind.pwLabel.database")
        case .secureNote: return kfTr("kind.pwLabel.secureNote")
        }
    }
}

/// Optional structured metadata for developer & infrastructure credentials (`devMeta` JSON key).
public struct DevCredentialMeta: Codable, Sendable, Equatable {
    public var provider: String
    public var endpoint: String
    public var envPrefix: String
    public var expiresAt: String
    public var scope: String
    public var host: String
    public var port: String
    public var sshPrivateKey: String
    public var sshPublicKey: String
    public var jumpHost: String
    public var dbEngine: String
    public var databaseName: String
    public var sslMode: String
    public var noteFormat: String

    public init(
        provider: String = "",
        endpoint: String = "",
        envPrefix: String = "",
        expiresAt: String = "",
        scope: String = "",
        host: String = "",
        port: String = "",
        sshPrivateKey: String = "",
        sshPublicKey: String = "",
        jumpHost: String = "",
        dbEngine: String = "",
        databaseName: String = "",
        sslMode: String = "",
        noteFormat: String = ""
    ) {
        self.provider = provider
        self.endpoint = endpoint
        self.envPrefix = envPrefix
        self.expiresAt = expiresAt
        self.scope = scope
        self.host = host
        self.port = port
        self.sshPrivateKey = sshPrivateKey
        self.sshPublicKey = sshPublicKey
        self.jumpHost = jumpHost
        self.dbEngine = dbEngine
        self.databaseName = databaseName
        self.sslMode = sslMode
        self.noteFormat = noteFormat
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.provider = (try? c.decode(String.self, forKey: .provider)) ?? ""
        self.endpoint = (try? c.decode(String.self, forKey: .endpoint)) ?? ""
        self.envPrefix = (try? c.decode(String.self, forKey: .envPrefix)) ?? ""
        self.expiresAt = (try? c.decode(String.self, forKey: .expiresAt)) ?? ""
        self.scope = (try? c.decode(String.self, forKey: .scope)) ?? ""
        self.host = (try? c.decode(String.self, forKey: .host)) ?? ""
        self.port = (try? c.decode(String.self, forKey: .port)) ?? ""
        self.sshPrivateKey = (try? c.decode(String.self, forKey: .sshPrivateKey)) ?? ""
        self.sshPublicKey = (try? c.decode(String.self, forKey: .sshPublicKey)) ?? ""
        self.jumpHost = (try? c.decode(String.self, forKey: .jumpHost)) ?? ""
        self.dbEngine = (try? c.decode(String.self, forKey: .dbEngine)) ?? ""
        self.databaseName = (try? c.decode(String.self, forKey: .databaseName)) ?? ""
        self.sslMode = (try? c.decode(String.self, forKey: .sslMode)) ?? ""
        self.noteFormat = (try? c.decode(String.self, forKey: .noteFormat)) ?? ""
    }

    public static func defaultPort(forDbEngine engine: String) -> String {
        let lower = engine.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if lower.contains("mysql") || lower.contains("maria") { return "3306" }
        if lower.contains("redis") { return "6379" }
        if lower.contains("mongo") { return "27017" }
        return "5432"
    }

    private static func splitHostPort(_ raw: String) -> (host: String, port: String) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return ("", "") }
        if trimmed.hasPrefix("["), let closeIdx = trimmed.firstIndex(of: "]") {
            let h = String(trimmed[trimmed.index(after: trimmed.startIndex)..<closeIdx])
            let after = trimmed[trimmed.index(after: closeIdx)...]
            if after.hasPrefix(":") {
                let p = String(after.dropFirst())
                if !p.isEmpty && p.count <= 5 && p.allSatisfy(\.isASCII) && p.allSatisfy(\.isNumber) {
                    return (h, p)
                }
            }
            return (h, "")
        }
        let colonCount = trimmed.filter { $0 == ":" }.count
        if colonCount == 1, let colonIdx = trimmed.lastIndex(of: ":") {
            let h = String(trimmed[..<colonIdx]).trimmingCharacters(in: .whitespacesAndNewlines)
            let p = String(trimmed[trimmed.index(after: colonIdx)...]).trimmingCharacters(in: .whitespacesAndNewlines)
            if !p.isEmpty && p.count <= 5 && p.allSatisfy(\.isASCII) && p.allSatisfy(\.isNumber) {
                return (h, p)
            }
        }
        return (trimmed, "")
    }

    /// Formats core-resolved effective `host` + `port` into a compact single-line address
    /// (`10.24.0.15` or `10.24.0.15:2222`, omitting default port 22 without exposing a superseded
    /// inline port, `F1261`).
    public var formattedServerAddress: String {
        let ep = RustMigrationCore.resolveDevEndpoint(host: host, port: port)
        guard !ep.host.isEmpty else { return "" }
        if ep.port.isEmpty || ep.port == "22" { return ep.host }
        return "\(ep.uriHost):\(ep.port)"
    }

    /// Parses `host[:port]` (or `[user@]host[:port]` / `ssh://...`) into `host` + `port` while preserving unshown fields.
    public func applyingServerAddress(_ raw: String, currentUsername: String) -> (meta: DevCredentialMeta, username: String) {
        var copy = self
        var resolvedUser = currentUsername.trimmingCharacters(in: .whitespacesAndNewlines)
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.lowercased().hasPrefix("ssh://") {
            s = String(s.dropFirst(6))
        }
        if let slashIdx = s.firstIndex(of: "/") {
            s = String(s[..<slashIdx])
        }
        if let atIdx = s.lastIndex(of: "@") {
            let u = String(s[..<atIdx]).trimmingCharacters(in: .whitespacesAndNewlines)
            if resolvedUser.isEmpty && !u.isEmpty {
                resolvedUser = u
            }
            s = String(s[s.index(after: atIdx)...])
        }
        let (h, p) = Self.splitHostPort(s)
        copy.host = h
        copy.port = h.isEmpty ? "" : (p.isEmpty ? "22" : p)
        return (copy, resolvedUser)
    }

    /// Core-resolved endpoint & explicit-first database fields (`F1261`/`F1291`).
    public var resolvedDevEndpoint: RustMigrationCore.ResolvedDevEndpoint {
        RustMigrationCore.resolveDevEndpoint(
            host: host,
            port: port,
            jumpHost: jumpHost,
            dbEngine: dbEngine,
            databaseName: databaseName
        )
    }

    /// Formats core-resolved effective `host`, `port`, and `databaseName` into `host[:port][/db]` (`F1261`/`F1291`).
    public var formattedDatabaseAddress: String {
        let ep = resolvedDevEndpoint
        guard !ep.uriHost.isEmpty else { return "" }
        let db = ep.databaseName
        let hostPart = ep.port.isEmpty ? ep.uriHost : "\(ep.uriHost):\(ep.port)"
        return db.isEmpty ? hostPart : "\(hostPart)/\(db)"
    }

    /// Parses `host[:port][/db]` or a full DSN (`postgresql://user:pass@host:5432/db?sslmode=require`)
    /// into structured `DevCredentialMeta` fields while preserving unshown fields.
    public func applyingDatabaseAddress(
        _ raw: String,
        selectedEngine: String = "",
        currentUsername: String,
        currentPassword: String
    ) -> (meta: DevCredentialMeta, username: String, password: String) {
        var copy = self
        var engine = selectedEngine.trimmingCharacters(in: .whitespacesAndNewlines)
        if engine.isEmpty { engine = copy.dbEngine.trimmingCharacters(in: .whitespacesAndNewlines) }
        var resolvedUser = currentUsername.trimmingCharacters(in: .whitespacesAndNewlines)
        var resolvedPass = currentPassword
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)

        if let schemeRange = s.range(of: "://") {
            let scheme = s[..<schemeRange.lowerBound].lowercased()
            if scheme.hasPrefix("postgres") {
                engine = "PostgreSQL"
            } else if scheme.hasPrefix("mysql") || scheme.hasPrefix("maria") {
                engine = "MySQL"
            } else if scheme.hasPrefix("redis") {
                engine = "Redis"
                if scheme == "rediss" && copy.sslMode.isEmpty {
                    copy.sslMode = "require"
                }
            } else if scheme.hasPrefix("mongo") {
                engine = "MongoDB"
            }
            s = String(s[schemeRange.upperBound...])
        }

        if let qIdx = s.firstIndex(of: "?") {
            let query = String(s[s.index(after: qIdx)...])
            s = String(s[..<qIdx])
            for pair in query.split(separator: "&") {
                let parts = pair.split(separator: "=", maxSplits: 1)
                guard parts.count == 2 else { continue }
                let k = parts[0].lowercased()
                let v = String(parts[1]).removingPercentEncoding ?? String(parts[1])
                if k == "sslmode" && !v.isEmpty {
                    copy.sslMode = v
                } else if (k == "ssl" || k == "tls") && (v.lowercased() == "true" || v == "1") && copy.sslMode.isEmpty {
                    copy.sslMode = "require"
                }
            }
        }

        var dbName = ""
        if let slashIdx = s.firstIndex(of: "/") {
            dbName = String(s[s.index(after: slashIdx)...]).trimmingCharacters(in: CharacterSet(charactersIn: "/ "))
            s = String(s[..<slashIdx])
        }

        if let atIdx = s.lastIndex(of: "@") {
            let userInfo = String(s[..<atIdx])
            s = String(s[s.index(after: atIdx)...])
            if let colonIdx = userInfo.firstIndex(of: ":") {
                let u = String(userInfo[..<colonIdx]).removingPercentEncoding ?? String(userInfo[..<colonIdx])
                let pw = String(userInfo[userInfo.index(after: colonIdx)...]).removingPercentEncoding
                    ?? String(userInfo[userInfo.index(after: colonIdx)...])
                if resolvedUser.isEmpty && !u.isEmpty { resolvedUser = u }
                if resolvedPass.isEmpty && !pw.isEmpty { resolvedPass = pw }
            } else {
                let u = userInfo.removingPercentEncoding ?? userInfo
                if resolvedUser.isEmpty && !u.isEmpty { resolvedUser = u }
            }
        }

        let (h, p) = Self.splitHostPort(s)
        if engine.isEmpty {
            switch p {
            case "3306": engine = "MySQL"
            case "6379": engine = "Redis"
            case "27017": engine = "MongoDB"
            case "5432": engine = "PostgreSQL"
            default: break
            }
        }
        copy.dbEngine = engine
        copy.host = h
        if h.isEmpty {
            copy.port = ""
        } else if !p.isEmpty {
            copy.port = p
        } else {
            copy.port = engine.isEmpty ? "" : Self.defaultPort(forDbEngine: engine)
        }
        copy.databaseName = dbName
        return (copy, resolvedUser, resolvedPass)
    }
}

/// Synced WebAuthn / FIDO2 Passkey stored inside a `LoginItem` (1Password-compatible model:
/// a login item may contain a passkey alone with no password, or passkey + password + TOTP).
/// Private key material is sealed inside the encrypted `KFR1` record and redacted in `Debug`.
public struct PasskeyRecord: Identifiable, Codable, Sendable, Equatable, CustomDebugStringConvertible {
    public var id: String { credentialId }
    public var credentialId: String
    public var rpId: String
    public var rpName: String
    public var userHandle: String
    public var userName: String
    public var userDisplayName: String
    public var privateKeyPkcs8: String
    public var coseAlgorithm: Int32
    public var createdAtMs: Int64
    public var lastUsedAtMs: Int64
    public var origin: String
    public var hmacSecret: String

    public init(
        credentialId: String,
        rpId: String,
        rpName: String = "",
        userHandle: String = "",
        userName: String = "",
        userDisplayName: String = "",
        privateKeyPkcs8: String,
        coseAlgorithm: Int32 = -7,
        createdAtMs: Int64 = Int64((Date().timeIntervalSince1970 * 1000.0).rounded()),
        lastUsedAtMs: Int64 = Int64((Date().timeIntervalSince1970 * 1000.0).rounded()),
        origin: String = "",
        hmacSecret: String = ""
    ) {
        self.credentialId = credentialId
        self.rpId = rpId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        self.rpName = rpName
        self.userHandle = userHandle
        self.userName = userName
        self.userDisplayName = userDisplayName
        self.privateKeyPkcs8 = privateKeyPkcs8
        self.coseAlgorithm = coseAlgorithm
        self.createdAtMs = createdAtMs
        self.lastUsedAtMs = lastUsedAtMs
        self.origin = origin.isEmpty ? "https://\(self.rpId)" : origin
        self.hmacSecret = hmacSecret
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.credentialId = try c.decode(String.self, forKey: .credentialId)
        self.rpId = (try c.decode(String.self, forKey: .rpId)).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        self.rpName = (try? c.decode(String.self, forKey: .rpName)) ?? ""
        self.userHandle = (try? c.decode(String.self, forKey: .userHandle)) ?? ""
        self.userName = (try? c.decode(String.self, forKey: .userName)) ?? ""
        self.userDisplayName = (try? c.decode(String.self, forKey: .userDisplayName)) ?? ""
        self.privateKeyPkcs8 = try c.decode(String.self, forKey: .privateKeyPkcs8)
        self.coseAlgorithm = (try? c.decode(Int32.self, forKey: .coseAlgorithm)) ?? -7
        self.createdAtMs = (try? c.decode(Int64.self, forKey: .createdAtMs)) ?? 0
        self.lastUsedAtMs = (try? c.decode(Int64.self, forKey: .lastUsedAtMs)) ?? self.createdAtMs
        let rawOrigin = (try? c.decode(String.self, forKey: .origin)) ?? ""
        self.origin = rawOrigin.isEmpty ? "https://\(self.rpId)" : rawOrigin
        self.hmacSecret = (try? c.decode(String.self, forKey: .hmacSecret)) ?? ""
    }

    public var credentialIDData: Data? { Data(base64URLFlexible: credentialId) }
    public var userHandleData: Data { Data(base64URLFlexible: userHandle) ?? Data() }
    public var privateKeyPkcs8Data: Data? { Data(base64URLFlexible: privateKeyPkcs8) }

    public var createdAt: Date? {
        createdAtMs > 0 ? Date(timeIntervalSince1970: Double(createdAtMs) / 1000.0) : nil
    }

    public var lastUsedAt: Date? {
        lastUsedAtMs > 0 ? Date(timeIntervalSince1970: Double(lastUsedAtMs) / 1000.0) : nil
    }

    public var displayAccountLabel: String {
        if !userName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return userName }
        if !userDisplayName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return userDisplayName }
        return rpId
    }

    public var debugDescription: String {
        "PasskeyRecord(rpId: \(rpId), user: \(userName), credId: \(credentialId.prefix(8))..., key: [REDACTED])"
    }
}

/// Decrypted vault record held strictly in memory while the owning identity is unlocked.
public struct LoginItem: Identifiable, Codable, Sendable, Equatable {
    public static let recentlyDeletedRetentionDays: Int = 30
    public static let recentlyDeletedRetentionInterval: TimeInterval = TimeInterval(recentlyDeletedRetentionDays * 24 * 60 * 60)

    public let id: UUID
    public var vaultID: UUID
    public var isDeleted: Bool
    public var deletedAt: Date?
    public var isPermanentlyDeleted: Bool
    public var isArchived: Bool
    public var archivedAt: Date?
    public var itemKind: VaultItemKind
    public var title: String
    public var domains: [String]
    public var username: String

    /// Primary domain (first entry in `domains`, or empty string when no domain is bound).
    public var domain: String {
        get { domains.first ?? "" }
        set {
            let clean = newValue.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if clean.isEmpty {
                domains = []
            } else if domains.isEmpty {
                domains = [clean]
            } else {
                domains[0] = clean
            }
        }
    }
    public var password: String
    public var notes: String
    public var devMeta: DevCredentialMeta
    public var isFavorite: Bool
    public var sections: [FieldSection]
    public var passkeys: [PasskeyRecord]
    public var updatedAt: Date
    public var lastUsedAt: Date
    public var revisionID: Data // 32 bytes
    public var objectIDHex: String
    public var authorDeviceName: String
    public var keyGeneration: UInt32
    public var dualSignatureVerified: Bool
    /// Runtime-only current DAG head revisions populated by `SyncEngine` so lifecycle transitions merge cleanly.
    public var headRevisionIDs: [Data]

    public init(
        id: UUID = UUID(),
        vaultID: UUID,
        isDeleted: Bool = false,
        deletedAt: Date? = nil,
        isPermanentlyDeleted: Bool = false,
        isArchived: Bool = false,
        archivedAt: Date? = nil,
        itemKind: VaultItemKind = .login,
        title: String,
        domains: [String],
        username: String,
        password: String,
        totpSecret: String = "",
        notes: String = "",
        devMeta: DevCredentialMeta = DevCredentialMeta(),
        isFavorite: Bool = false,
        sections: [FieldSection]? = nil,
        passkeys: [PasskeyRecord] = [],
        updatedAt: Date = Date(),
        lastUsedAt: Date = Date(),
        revisionID: Data,
        objectIDHex: String = "",
        authorDeviceName: String = "本机",
        keyGeneration: UInt32 = 1,
        dualSignatureVerified: Bool = true,
        headRevisionIDs: [Data] = []
    ) {
        self.id = id
        self.vaultID = vaultID
        self.isDeleted = isDeleted
        self.deletedAt = deletedAt
        self.isPermanentlyDeleted = isPermanentlyDeleted
        self.isArchived = isArchived
        self.archivedAt = archivedAt
        self.itemKind = itemKind
        self.title = title
        self.domains = domains
        self.username = username
        self.password = password
        self.notes = notes
        self.devMeta = devMeta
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
        self.passkeys = passkeys
        self.updatedAt = updatedAt
        self.lastUsedAt = lastUsedAt
        self.revisionID = revisionID
        self.objectIDHex = objectIDHex
        self.authorDeviceName = authorDeviceName
        self.keyGeneration = keyGeneration
        self.dualSignatureVerified = dualSignatureVerified
        self.headRevisionIDs = headRevisionIDs.isEmpty ? [revisionID] : headRevisionIDs
    }

    public init(
        id: UUID = UUID(),
        vaultID: UUID,
        isDeleted: Bool = false,
        deletedAt: Date? = nil,
        isPermanentlyDeleted: Bool = false,
        isArchived: Bool = false,
        archivedAt: Date? = nil,
        itemKind: VaultItemKind = .login,
        title: String,
        domain: String,
        username: String,
        password: String,
        totpSecret: String = "",
        notes: String = "",
        devMeta: DevCredentialMeta = DevCredentialMeta(),
        isFavorite: Bool = false,
        sections: [FieldSection]? = nil,
        passkeys: [PasskeyRecord] = [],
        updatedAt: Date = Date(),
        lastUsedAt: Date = Date(),
        revisionID: Data,
        objectIDHex: String = "",
        authorDeviceName: String = "本机",
        keyGeneration: UInt32 = 1,
        dualSignatureVerified: Bool = true,
        headRevisionIDs: [Data] = []
    ) {
        let trimmed = domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        self.init(
            id: id,
            vaultID: vaultID,
            isDeleted: isDeleted,
            deletedAt: deletedAt,
            isPermanentlyDeleted: isPermanentlyDeleted,
            isArchived: isArchived,
            archivedAt: archivedAt,
            itemKind: itemKind,
            title: title,
            domains: trimmed.isEmpty ? [] : [trimmed],
            username: username,
            password: password,
            totpSecret: totpSecret,
            notes: notes,
            devMeta: devMeta,
            isFavorite: isFavorite,
            sections: sections,
            passkeys: passkeys,
            updatedAt: updatedAt,
            lastUsedAt: lastUsedAt,
            revisionID: revisionID,
            objectIDHex: objectIDHex,
            authorDeviceName: authorDeviceName,
            keyGeneration: keyGeneration,
            dualSignatureVerified: dualSignatureVerified,
            headRevisionIDs: headRevisionIDs
        )
    }

    private enum CodingKeys: String, CodingKey {
        case recordType
        case id
        case vaultId
        case isDeleted
        case deletedAtMs
        case isPermanentlyDeleted
        case isArchived
        case archivedAtMs
        case itemKind
        case title
        case domains
        case username
        case password
        case notes
        case devMeta
        case isFavorite
        case sections
        case passkeys
        case updatedAtMs
        case lastUsedAtMs
        case revisionIDBase64
        case objectIDHex
        case authorDeviceName
        case keyGeneration
        case dualSignatureVerified
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let recordType = try c.decode(String.self, forKey: .recordType)
        guard recordType == "item" else {
            throw DecodingError.dataCorruptedError(forKey: .recordType, in: c, debugDescription: "Expected item recordType")
        }
        let idStr = try c.decode(String.self, forKey: .id)
        guard let uuid = UUID(uuidString: idStr) else {
            throw DecodingError.dataCorruptedError(forKey: .id, in: c, debugDescription: "Invalid item UUID")
        }
        let vaultStr = try c.decode(String.self, forKey: .vaultId)
        guard let vaultUUID = UUID(uuidString: vaultStr) else {
            throw DecodingError.dataCorruptedError(forKey: .vaultId, in: c, debugDescription: "Invalid vaultId UUID")
        }
        self.id = uuid
        self.vaultID = vaultUUID
        self.isDeleted = (try? c.decode(Bool.self, forKey: .isDeleted)) ?? false
        if let deletedMs = try? c.decodeIfPresent(Int64.self, forKey: .deletedAtMs) {
            self.deletedAt = Date(timeIntervalSince1970: Double(deletedMs) / 1000.0)
        } else {
            self.deletedAt = nil
        }
        self.isPermanentlyDeleted = (try? c.decode(Bool.self, forKey: .isPermanentlyDeleted)) ?? false
        self.isArchived = (try? c.decode(Bool.self, forKey: .isArchived)) ?? false
        if let archivedMs = try? c.decodeIfPresent(Int64.self, forKey: .archivedAtMs) {
            self.archivedAt = Date(timeIntervalSince1970: Double(archivedMs) / 1000.0)
        } else {
            self.archivedAt = nil
        }
        self.itemKind = (try? c.decode(VaultItemKind.self, forKey: .itemKind)) ?? .login
        self.title = try c.decode(String.self, forKey: .title)
        let rawDomains = (try? c.decode([String].self, forKey: .domains)) ?? []
        var cleanDomains: [String] = []
        var seen: Set<String> = []
        for entry in rawDomains {
            let trimmed = entry.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !trimmed.isEmpty && seen.insert(trimmed).inserted {
                cleanDomains.append(trimmed)
            }
        }
        self.domains = cleanDomains
        self.username = (try? c.decode(String.self, forKey: .username)) ?? ""
        self.password = (try? c.decode(String.self, forKey: .password)) ?? ""
        self.notes = (try? c.decode(String.self, forKey: .notes)) ?? ""
        self.devMeta = (try? c.decode(DevCredentialMeta.self, forKey: .devMeta)) ?? DevCredentialMeta()
        self.isFavorite = (try? c.decode(Bool.self, forKey: .isFavorite)) ?? false
        self.sections = (try? c.decode([FieldSection].self, forKey: .sections)) ?? [FieldSection(name: "", fields: [])]
        self.passkeys = (try? c.decode([PasskeyRecord].self, forKey: .passkeys)) ?? []
        let updatedMs = try c.decode(Int64.self, forKey: .updatedAtMs)
        let lastUsedMs = (try? c.decode(Int64.self, forKey: .lastUsedAtMs)) ?? updatedMs
        self.updatedAt = Date(timeIntervalSince1970: Double(updatedMs) / 1000.0)
        self.lastUsedAt = Date(timeIntervalSince1970: Double(lastUsedMs) / 1000.0)
        let revB64 = try c.decode(String.self, forKey: .revisionIDBase64)
        guard let revData = Data(base64Encoded: revB64), revData.count == 32 else {
            throw DecodingError.dataCorruptedError(forKey: .revisionIDBase64, in: c, debugDescription: "Invalid revisionIDBase64")
        }
        self.revisionID = revData
        self.objectIDHex = (try? c.decode(String.self, forKey: .objectIDHex)) ?? ""
        self.authorDeviceName = (try? c.decode(String.self, forKey: .authorDeviceName)) ?? "本机"
        self.keyGeneration = (try? c.decode(UInt32.self, forKey: .keyGeneration)) ?? 1
        self.dualSignatureVerified = (try? c.decode(Bool.self, forKey: .dualSignatureVerified)) ?? true
        self.headRevisionIDs = [revData]
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode("item", forKey: .recordType)
        try c.encode(id.uuidString.lowercased(), forKey: .id)
        try c.encode(vaultID.uuidString.lowercased(), forKey: .vaultId)
        try c.encode(isDeleted, forKey: .isDeleted)
        if let deletedAt {
            try c.encode(Int64((deletedAt.timeIntervalSince1970 * 1000.0).rounded()), forKey: .deletedAtMs)
        }
        if isPermanentlyDeleted {
            try c.encode(true, forKey: .isPermanentlyDeleted)
        }
        if isArchived {
            try c.encode(true, forKey: .isArchived)
        }
        if let archivedAt {
            try c.encode(Int64((archivedAt.timeIntervalSince1970 * 1000.0).rounded()), forKey: .archivedAtMs)
        }
        try c.encode(itemKind, forKey: .itemKind)
        try c.encode(title, forKey: .title)
        try c.encode(domains, forKey: .domains)
        try c.encode(username, forKey: .username)
        try c.encode(password, forKey: .password)
        try c.encode(notes, forKey: .notes)
        try c.encode(devMeta, forKey: .devMeta)
        try c.encode(isFavorite, forKey: .isFavorite)
        try c.encode(sections, forKey: .sections)
        if !passkeys.isEmpty {
            try c.encode(passkeys, forKey: .passkeys)
        }
        try c.encode(Int64((updatedAt.timeIntervalSince1970 * 1000.0).rounded()), forKey: .updatedAtMs)
        try c.encode(Int64((lastUsedAt.timeIntervalSince1970 * 1000.0).rounded()), forKey: .lastUsedAtMs)
        try c.encode(revisionID.base64EncodedString(), forKey: .revisionIDBase64)
        try c.encode(objectIDHex, forKey: .objectIDHex)
        try c.encode(authorDeviceName, forKey: .authorDeviceName)
        try c.encode(keyGeneration, forKey: .keyGeneration)
        try c.encode(dualSignatureVerified, forKey: .dualSignatureVerified)
    }

    public func isExpiredInRecentlyDeleted(at now: Date = Date()) -> Bool {
        guard isDeleted, !isPermanentlyDeleted, let deletedAt else { return false }
        return now.timeIntervalSince(deletedAt) >= Self.recentlyDeletedRetentionInterval
    }

    public func daysRemainingInRecentlyDeleted(at now: Date = Date()) -> Int {
        guard let deletedAt else { return 0 }
        let remaining = Self.recentlyDeletedRetentionInterval - now.timeIntervalSince(deletedAt)
        if remaining <= 0 { return 0 }
        return min(Self.recentlyDeletedRetentionDays, max(1, Int(ceil(remaining / 86_400.0))))
    }

    public var hasPasskeys: Bool {
        itemKind == .login && !passkeys.isEmpty
    }

    /// True when this login item uses passkey authentication with no traditional password (1Password model).
    public var isPasskeyOnly: Bool {
        hasPasskeys && password.isEmpty
    }

    public func passkeys(matchingRpID rpID: String) -> [PasskeyRecord] {
        guard itemKind == .login, !passkeys.isEmpty else { return [] }
        let norm = rpID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !norm.isEmpty else { return [] }
        return passkeys.filter { $0.rpId == norm }
    }

    /// Unique grouping key: registrable site domain for domain-bound logins; isolated item key otherwise.
    public var groupKey: String {
        if itemKind == .login {
            if let primary = domains.first, !primary.isEmpty {
                return DomainDirectory.registrableDomain(for: primary)
            }
            if let rp = passkeys.first?.rpId, !rp.isEmpty {
                return DomainDirectory.registrableDomain(for: rp)
            }
        }
        return "item:\(id.uuidString)"
    }

    /// Highest specificity match rank (`3` exact, `2` direct subdomain/parent, `1` same site) or `nil`.
    public func matchRank(for host: String) -> Int? {
        guard itemKind == .login else { return nil }
        return DomainDirectory.matchRank(savedDomains: domains, targetHost: host)
    }

    public func matchesDomain(_ host: String) -> Bool {
        matchRank(for: host) != nil
    }

    /// Concise display label for domains (e.g. `apple.com +1` when multiple domains exist).
    public var displayDomainsSummary: String {
        guard let first = domains.first, !first.isEmpty else { return "" }
        if domains.count > 1 {
            return "\(first) +\(domains.count - 1)"
        }
        return first
    }

    /// Name shown wherever one account has to be told apart from its siblings
    /// (switcher chips, default-account pickers, toasts). Usernames are optional.
    public var accountLabel: String {
        username.isEmpty ? kfTr("account.noUsername") : username
    }

    /// Human-readable subtitle tailored to the item kind.
    public var subtitleText: String {
        switch itemKind {
        case .login:
            return username.isEmpty ? displayDomainsSummary : username
        case .apiCredential:
            let parts = [devMeta.provider, username, devMeta.endpoint]
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            return parts.isEmpty ? "API / AK-SK" : parts.prefix(2).joined(separator: " · ")
        case .server:
            let rawHost = devMeta.host.isEmpty ? domain : devMeta.host
            let ep = RustMigrationCore.resolveDevEndpoint(host: rawHost, port: devMeta.port)
            let addr = (ep.port.isEmpty || ep.port == "22") ? ep.host : "\(ep.uriHost):\(ep.port)"
            return username.isEmpty ? addr : "\(username)@\(addr)"
        case .database:
            let ep = resolvedDevEndpoint
            let eng = ep.dbEngine
            let host = ep.host.isEmpty ? devMeta.host : ep.host
            let target = ep.databaseName.isEmpty ? host : "\(host)/\(ep.databaseName)"
            return eng.isEmpty ? target : "\(eng) · \(target)"
        case .secureNote:
            let fmt = devMeta.noteFormat.trimmingCharacters(in: .whitespacesAndNewlines)
            if !fmt.isEmpty && fmt.lowercased() != "text" {
                return "\(kfTr("kind.secureNoteShort")) · \(fmt.uppercased())"
            }
            return kfTr("kind.secureNote")
        }
    }

    /// Core-resolved effective network endpoint (`host`, RFC 3986 `uriHost`, `port`, single-line
    /// SSH `-J` `jumpHost`, and explicit-first Database `dbEngine`/`databaseName`/`defaultDbPort`)
    /// without mutating stored display `devMeta` (`F1256`/`F1271`/`F1291`).
    public var resolvedDevEndpoint: RustMigrationCore.ResolvedDevEndpoint {
        devMeta.resolvedDevEndpoint
    }

    /// One-click developer snippet (ENV export / SSH command / DB DSN / Note text).
    public var quickCopySnippet: (label: String, value: String)? {
        switch itemKind {
        case .login:
            return nil
        case .apiCredential:
            let prefix = devMeta.envPrefix.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            let p = prefix.isEmpty ? "API" : prefix
            if !username.isEmpty {
                var lines = [
                    "export \(p)_ACCESS_KEY_ID='\(username)'",
                    "export \(p)_SECRET_ACCESS_KEY='\(password)'"
                ]
                if !devMeta.endpoint.isEmpty {
                    lines.append("export \(p)_REGION='\(devMeta.endpoint)'")
                }
                return (kfTr("dev.quickCopyExport"), lines.joined(separator: "\n"))
            } else if !password.isEmpty {
                return (kfTr("dev.quickCopyExport"), "export \(p)_API_KEY='\(password)'")
            }
            return nil
        case .server:
            guard !devMeta.host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
            let ep = resolvedDevEndpoint
            guard !ep.host.isEmpty else { return nil }
            let user = username.isEmpty ? "root" : username
            let portArg = (!ep.port.isEmpty && ep.port != "22") ? " -p \(ep.port)" : ""
            let jumpArg = !ep.jumpHost.isEmpty ? " -J \(ep.jumpHost)" : ""
            return (kfTr("dev.quickCopySsh"), "ssh\(jumpArg) \(user)@\(ep.host)\(portArg)")
        case .database:
            guard !devMeta.host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
            let ep = resolvedDevEndpoint
            guard !ep.uriHost.isEmpty else { return nil }
            let host = ep.uriHost
            let eng = ep.dbEngine.lowercased()
            let port = ep.port
            let db = ep.databaseName
            if eng.contains("redis") {
                let p = port.isEmpty ? "6379" : port
                let auth = password.isEmpty ? "" : ":\(password)@"
                return ("\(kfTr("dev.quickCopyDb")) (Redis)", "redis://\(auth)\(host):\(p)/\(db.isEmpty ? "0" : db)")
            } else if eng.contains("mongo") {
                let p = port.isEmpty ? "27017" : port
                return ("\(kfTr("dev.quickCopyDb")) (MongoDB)", "mongodb://\(username):\(password)@\(host):\(p)/\(db)")
            } else if eng.contains("mysql") || eng.contains("maria") {
                let p = port.isEmpty ? "3306" : port
                return ("\(kfTr("dev.quickCopyDb")) (MySQL)", "mysql://\(username):\(password)@\(host):\(p)/\(db)")
            } else {
                let p = port.isEmpty ? "5432" : port
                let ssl = devMeta.sslMode.isEmpty ? "" : "?sslmode=\(devMeta.sslMode)"
                return ("\(kfTr("dev.quickCopyDb")) (PostgreSQL)", "postgresql://\(username):\(password)@\(host):\(p)/\(db)\(ssl)")
            }
        case .secureNote:
            return notes.isEmpty ? nil : (kfTr("dev.quickCopyNote"), notes)
        }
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

/// Vault list group: registrable-domain grouped accounts for `.login`, or single first-class item for dev/domainless records.
public struct PlatformGroup: Identifiable, Sendable, Equatable {
    public var id: String { domain }
    /// Group key (`registrableDomain` for domain-bound logins, `"item:<uuid>"` otherwise).
    public let domain: String
    public let accounts: [LoginItem]

    public var primaryAccount: LoginItem { accounts[0] }
    public var itemKind: VaultItemKind { primaryAccount.itemKind }
    public var title: String { primaryAccount.title }
    public var isFavorite: Bool { accounts.contains(where: \.isFavorite) }
    public var isMultiAccount: Bool { itemKind == .login && accounts.count > 1 }
    public var mostRecentUse: Date { accounts.map(\.lastUsedAt).max() ?? primaryAccount.updatedAt }
    public var allDomains: [String] {
        var out: [String] = []
        var seen: Set<String> = []
        for acc in accounts {
            for d in acc.domains where !d.isEmpty && seen.insert(d).inserted {
                out.append(d)
            }
        }
        return out
    }
    public var displayDomain: String {
        if let first = allDomains.first {
            return allDomains.count > 1 ? "\(first) +\(allDomains.count - 1)" : first
        }
        return primaryAccount.domain
    }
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
