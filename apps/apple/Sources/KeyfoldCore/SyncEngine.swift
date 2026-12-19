import CryptoKit
import Foundation
import KeyfoldTransport

/// Errors surfaced by the end-to-end authenticated `SyncEngine`.
public enum SyncEngineError: LocalizedError, Equatable, Sendable {
    case locked
    case busy
    case paginationLoopDetected
    case tooManyPages
    case remoteObjectRejected(String)
    case historyGapDetected(missingParentHex: String)

    public var errorDescription: String? {
        switch self {
        case .locked:
            return "请先解锁保险库，再同步。"
        case .busy:
            return "正在同步，请稍后再试"
        case .paginationLoopDetected:
            return "一直收到相同的数据，已停止同步。请稍后再试。"
        case .tooManyPages:
            return "收到的数据过多，同步已暂停。"
        case .remoteObjectRejected(let reason):
            return "收到的记录未通过安全检查，已拒绝保存。（\(reason)）"
        case .historyGapDetected(let missing):
            return "缺少版本 \(missing)，同步已暂停。本机记录已保留。"
        }
    }
}

/// Decrypted, authenticated vault state reconstructed strictly from immutable `.kfobj` records
/// validated through Rust `keyfold-crypto` + `keyfold-sync::History`.
public struct ReconstructedVaultState: Sendable, Equatable {
    public let vaults: [VaultRecord]
    public let items: [LoginItem]
    public let archivedItems: [LoginItem]
    public let deletedItems: [LoginItem]
    public let expiredDeletedItems: [LoginItem]
    public let conflicts: [ConflictBranch]
    /// All non-permanently-deleted DAG head branches for multi-head items (including trashed items
    /// that do not appear in UI `conflicts`) so restoring concurrently deleted items losslessly
    /// unions passkeys across every merged parent revision (`F339`).
    public let itemHeadBranches: [UUID: [LoginItem]]
    public let headRevisionHexes: [String]
    public let missingParentHex: String?
    /// Exact SHA-256 digest of the `.kfobj` IDs actually loaded into this snapshot (`F342`),
    /// eliminating any TOCTOU window against concurrent AutoFill extension writes.
    public let objectsDigest: String

    public init(
        vaults: [VaultRecord],
        items: [LoginItem],
        archivedItems: [LoginItem] = [],
        deletedItems: [LoginItem] = [],
        expiredDeletedItems: [LoginItem] = [],
        conflicts: [ConflictBranch],
        itemHeadBranches: [UUID: [LoginItem]] = [:],
        headRevisionHexes: [String],
        missingParentHex: String?,
        objectsDigest: String = ""
    ) {
        self.vaults = vaults
        self.items = items
        self.archivedItems = archivedItems
        self.deletedItems = deletedItems
        self.expiredDeletedItems = expiredDeletedItems
        self.conflicts = conflicts
        self.itemHeadBranches = itemHeadBranches
        self.headRevisionHexes = headRevisionHexes
        self.missingParentHex = missingParentHex
        self.objectsDigest = objectsDigest
    }
}

/// Result of direct-peer checkpoint verification after exchanging ciphertext objects.
public enum CheckpointOutcome: Sendable, Equatable {
    /// Remote peer is unlocked and its decrypted DAG heads match ours identically.
    case verified
    /// Remote peer is locked (`syncWhileLocked == true`); byte-level ciphertext inventory
    /// digest matches ours, and AEAD + DAG verification will run when the peer unlocks.
    case peerLockedDelivered
    /// Heads or object digest still differ (e.g. concurrent edit during sync).
    case mismatch
}

/// Core 5-step authenticated sync engine implementing `protocol/README.md`:
/// 1. Transport layer checks size cap & SHA-256 content digest (`fetchMatching`).
/// 2. Rust `keyfold-crypto` authenticates vault scope, generation, AAD & AES-256-GCM tag.
/// 3. Rust `core/sync::History` validates parent lineage, detects `MissingParent`, and
///    preserves concurrent multi-head branches (`PreserveBranches`) without timestamp-wins overwrite.
/// 4. Atomic local persistence of authenticated ciphertext objects + opaque sync manifest.
/// 5. Honest status classification (hub sync NEVER claims "verified latest").
public enum SyncEngine {
    public static let maxObjectBytes: Int = 4 * 1024 * 1024 // 4 MiB
    public static let maxPaginationPages: Int = 256
    public static let maxLockedSpaceBytes: UInt64 = 256 * 1024 * 1024 // 256 MiB
    public static let maxLockedObjectCount: Int = 50_000

    /// Validates canonical encrypted `KFR1` framing, header `vault_id`, `key_generation`,
    /// and exact `SHA-256` content addressing WITHOUT ever touching `VaultRootKey`.
    public static func validateBlindKFR1(
        _ bytes: Data,
        expectedVaultID: Data,
        expectedGeneration: UInt32,
        expectedObjectIDHex: String
    ) -> Bool {
        guard expectedVaultID.count == 16,
              bytes.count >= 107,
              bytes.count <= maxObjectBytes else { return false }
        let b = [UInt8](bytes)
        // Magic "KFR1" + version 1 + RecordKind in 1...3
        guard b[0] == 0x4B, b[1] == 0x46, b[2] == 0x52, b[3] == 0x31,
              b[4] == 1,
              (1...3).contains(b[5]) else { return false }
        // Header vault_id [6..<22] MUST match target space vaultID
        guard Data(b[6..<22]) == expectedVaultID else { return false }
        // Header key_generation [22..<26] (big-endian u32)
        let keyGen = (UInt32(b[22]) << 24) | (UInt32(b[23]) << 16) | (UInt32(b[24]) << 8) | UInt32(b[25])
        guard keyGen >= 1, keyGen == expectedGeneration else { return false }
        // Parent count [58] in 0...2
        let parentCount = Int(b[58])
        guard parentCount <= 2 else { return false }
        if parentCount == 2 {
            guard b[59..<91] != b[91..<123] else { return false }
        }
        let ctLenOffset = 59 + parentCount * 32 + 16 + 12
        guard b.count >= ctLenOffset + 4 else { return false }
        let ctLen = Int(
            (UInt32(b[ctLenOffset]) << 24)
            | (UInt32(b[ctLenOffset + 1]) << 16)
            | (UInt32(b[ctLenOffset + 2]) << 8)
            | UInt32(b[ctLenOffset + 3])
        )
        guard ctLen >= 16, ctLenOffset + 4 + ctLen == b.count else { return false }
        let actualHex = Data(SHA256.hash(data: bytes)).hexLowercased
        return actualHex == expectedObjectIDHex.lowercased()
    }

    /// Blind ciphertext bidirectional sync executed while locked (zero `VaultRootKey` in RAM).
    /// Exchanges immutable `.kfobj` objects, strictly verifying `KFR1` framing, `vaultID`,
    /// `keyGeneration`, exact `SHA-256`, and storage quotas before append-only persistence.
    public static func syncBlindWhileLocked(
        transport: any CiphertextTransport,
        channel: SyncChannelKind,
        vaultID: Data,
        generation: UInt32,
        spaceID: String,
        storage: EncryptedVaultStorage
    ) async throws -> (uploaded: Int, downloaded: Int, skipped: Int, objectDigest: String) {
        var syncState = storage.loadSyncState(spaceID: spaceID)
        let localObjectIDs = try storage.listSealedObjectIDs(spaceID: spaceID)
        let localIDSet = Set(localObjectIDs)

        var remoteIDs: [ObjectID] = []
        var seenRemoteHex: Set<String> = []
        var seenCursors: Set<Data> = []
        var cursor: Data? = nil
        var pageCount = 0

        while true {
            pageCount += 1
            if pageCount > maxPaginationPages {
                throw SyncEngineError.tooManyPages
            }
            let page = try await transport.list(after: cursor)
            for oid in page.ids {
                let hex = oid.digest.hexLowercased
                if seenRemoteHex.insert(hex).inserted {
                    remoteIDs.append(oid)
                }
            }
            guard let nextCursor = page.next, !nextCursor.isEmpty else { break }
            if !seenCursors.insert(nextCursor).inserted {
                throw SyncEngineError.paginationLoopDetected
            }
            cursor = nextCursor
        }

        var uploadedCount = 0
        var skippedCount = 0
        for hexID in localObjectIDs {
            if seenRemoteHex.contains(hexID) {
                skippedCount += 1
                continue
            }
            let rawBytes = try storage.loadSealedObject(objectIDHex: hexID, spaceID: spaceID)
            guard validateBlindKFR1(rawBytes, expectedVaultID: vaultID, expectedGeneration: generation, expectedObjectIDHex: hexID) else {
                throw TransportError.mismatchedContent
            }
            let sealedObj = try SealedObject(sealedBytes: rawBytes, limit: maxObjectBytes)
            try await transport.put(sealedObj)
            uploadedCount += 1
            if channel == .peerDirect {
                syncState.uploadedPeerObjectIDs.insert(hexID)
            } else {
                syncState.uploadedHubObjectIDs.insert(hexID)
            }
        }

        let missingRemoteIDs = remoteIDs.filter { !localIDSet.contains($0.digest.hexLowercased) }
        var downloadedCount = 0
        var currentBytes = storage.totalObjectsBytes(spaceID: spaceID)
        var currentCount = localObjectIDs.count

        for oid in missingRemoteIDs {
            try Task.checkCancellation()
            let hex = oid.digest.hexLowercased
            guard currentCount < maxLockedObjectCount else {
                throw SyncEngineError.remoteObjectRejected("locked_object_quota_exceeded")
            }
            let obj = try await transport.fetchMatching(oid, limit: maxObjectBytes)
            guard validateBlindKFR1(obj.bytes, expectedVaultID: vaultID, expectedGeneration: generation, expectedObjectIDHex: hex) else {
                throw SyncEngineError.remoteObjectRejected("invalid_kfr1_or_vault_mismatch")
            }
            let nextBytes = currentBytes &+ UInt64(obj.bytes.count)
            guard nextBytes <= maxLockedSpaceBytes else {
                throw SyncEngineError.remoteObjectRejected("locked_storage_quota_exceeded")
            }
            if !storage.hasSealedObject(objectIDHex: hex, spaceID: spaceID) {
                try storage.saveSealedObject(obj.bytes, objectIDHex: hex, spaceID: spaceID)
                currentBytes = nextBytes
                currentCount += 1
                downloadedCount += 1
            }
            if channel == .peerDirect {
                syncState.uploadedPeerObjectIDs.insert(hex)
            } else {
                syncState.uploadedHubObjectIDs.insert(hex)
            }
        }

        try storage.saveSyncState(syncState, spaceID: spaceID)
        let digest = try storage.objectsDigest(spaceID: spaceID)
        return (uploadedCount, downloadedCount, skippedCount, digest)
    }

    private enum DecodedPayload: Sendable {
        case vault(VaultRecord)
        case item(LoginItem)
    }

    private struct RecordEnvelopeDiscriminator: Decodable {
        let recordType: String
    }

    private struct AuthenticatedRecord: Sendable {
        let objectIDHex: String
        let sealedBytes: Data
        let payload: DecodedPayload
        let revisionID: Data
        let parents: [Data]
        let authorDeviceID: Data
    }

    /// Reconstructs decrypted items, real multi-head conflicts, and missing-parent checks
    /// from all authenticated `.kfobj` objects on disk for one vault space.
    public static func reconstructVaultState(
        rootKey: Data,
        vaultID: Data,
        generation: UInt32,
        spaceID: String,
        storage: EncryptedVaultStorage,
        now: Date = Date()
    ) throws -> ReconstructedVaultState {
        let sealedObjects = try storage.loadAllSealedObjects(spaceID: spaceID)
        let snapshotDigest = EncryptedVaultStorage.digest(forObjectIDs: sealedObjects.map(\.objectIDHex))
        let records = try authenticateRecords(
            sealedObjects,
            rootKey: rootKey,
            vaultID: vaultID,
            generation: generation
        )
        return try evaluateHistory(
            records: records,
            vaultID: vaultID,
            generation: generation,
            now: now,
            objectsDigest: snapshotDigest
        )
    }

    /// Runs a full bidirectional encrypted sync cycle over ANY `CiphertextTransport`
    /// (both `LANPeerTransport` and `SynologyHubClient` exchange identical `.kfobj` bytes).
    public static func sync(
        transport: any CiphertextTransport,
        channel: SyncChannelKind,
        rootKey: Data,
        vaultID: Data,
        generation: UInt32,
        spaceID: String,
        storage: EncryptedVaultStorage,
        checkpointVerifier: (@Sendable ([String], String) async throws -> CheckpointOutcome)? = nil
    ) async throws -> (summary: SyncRunSummary, reconstructed: ReconstructedVaultState) {
        var logs: [String] = []
        var syncState = storage.loadSyncState(spaceID: spaceID)

        // A different peer or a replacement hub may have no copies of previously
        // uploaded objects. Only this destination's current inventory can skip PUTs.
        let localObjectIDs = try storage.listSealedObjectIDs(spaceID: spaceID)
        let localIDSet = Set(localObjectIDs)
        var remoteIDs: [ObjectID] = []
        var seenRemoteHex: Set<String> = []
        var seenCursors: Set<Data> = []
        var cursor: Data? = nil
        var pageCount = 0

        while true {
            pageCount += 1
            if pageCount > maxPaginationPages {
                throw SyncEngineError.tooManyPages
            }
            let page = try await transport.list(after: cursor)
            for oid in page.ids {
                let hex = oid.digest.hexLowercased
                if seenRemoteHex.insert(hex).inserted {
                    remoteIDs.append(oid)
                }
            }
            guard let nextCursor = page.next, !nextCursor.isEmpty else {
                break
            }
            if !seenCursors.insert(nextCursor).inserted {
                throw SyncEngineError.paginationLoopDetected
            }
            cursor = nextCursor
        }

        var uploadedCount = 0
        var skippedCount = 0

        for hexID in localObjectIDs {
            if seenRemoteHex.contains(hexID) {
                skippedCount += 1
                continue
            }
            let rawBytes = try storage.loadSealedObject(objectIDHex: hexID, spaceID: spaceID)
            let sealedObj = try SealedObject(sealedBytes: rawBytes, limit: maxObjectBytes)
            guard sealedObj.id.digest.hexLowercased == hexID else { throw TransportError.mismatchedContent }
            try await transport.put(sealedObj)
            uploadedCount += 1
            if channel == .peerDirect {
                syncState.uploadedPeerObjectIDs.insert(hexID)
            } else {
                syncState.uploadedHubObjectIDs.insert(hexID)
            }
        }
        logs.append("[1/4] 已上传 \(uploadedCount) 项，跳过 \(skippedCount) 项已有内容。")

        // Step 3 & 4: Fetch missing remote objects (size cap + SHA-256 check), then authenticate via Rust AEAD BEFORE persisting!
        let missingRemoteIDs = remoteIDs.filter { !localIDSet.contains($0.digest.hexLowercased) }
        var fetchedVerified: [(objectIDHex: String, bytes: Data)] = []

        for oid in missingRemoteIDs {
            let obj = try await transport.fetchMatching(oid, limit: maxObjectBytes)
            let hex = obj.id.digest.hexLowercased
            // Authenticate via Rust AES-256-GCM + scope + AAD BEFORE accepting onto disk!
            do {
                _ = try RustCryptoCore.openItemRecord(
                    rootKey: rootKey,
                    expectedVaultID: vaultID,
                    expectedGeneration: generation,
                    sealedBytes: obj.bytes
                )
            } catch {
                throw SyncEngineError.remoteObjectRejected("\(error)")
            }
            fetchedVerified.append((hex, obj.bytes))
        }
        logs.append("[2/4] 已下载并检查 \(fetchedVerified.count) 项更新。")

        // Step 5: Evaluate combined DAG via Rust `core/sync::History` BEFORE committing remote objects!
        try Task.checkCancellation()
        let existingLocal = try storage.loadAllSealedObjects(spaceID: spaceID)
        // An inbound transfer may have committed some of the same objects while we fetched.
        let existingIDs = Set(existingLocal.map(\.objectIDHex))
        fetchedVerified.removeAll { existingIDs.contains($0.objectIDHex) }
        let combinedRaw = existingLocal + fetchedVerified
        let combinedDigest = EncryptedVaultStorage.digest(forObjectIDs: combinedRaw.map(\.objectIDHex))
        let allAuthRecords = try authenticateRecords(
            combinedRaw,
            rootKey: rootKey,
            vaultID: vaultID,
            generation: generation
        )
        let reconstructed = try evaluateHistory(
            records: allAuthRecords,
            vaultID: vaultID,
            generation: generation,
            objectsDigest: combinedDigest
        )

        if let missingParent = reconstructed.missingParentHex {
            // Protocol invariant: missing parent PAUSES sync and keeps local verified state untouched!
            logs.append("[3/4] 缺少版本 \(missingParent)，同步已暂停。本机记录已保留。")
            let localOnlyReconstructed = try reconstructVaultState(
                rootKey: rootKey,
                vaultID: vaultID,
                generation: generation,
                spaceID: spaceID,
                storage: storage
            )
            let summary = SyncRunSummary(
                channel: channel,
                uploadedCount: uploadedCount,
                downloadedCount: 0,
                skippedCount: skippedCount,
                conflictCount: localOnlyReconstructed.conflicts.count,
                missingParentHex: missingParent,
                checkpointVerified: false,
                logLines: logs
            )
            return (summary, ReconstructedVaultState(
                vaults: localOnlyReconstructed.vaults,
                items: localOnlyReconstructed.items,
                archivedItems: localOnlyReconstructed.archivedItems,
                deletedItems: localOnlyReconstructed.deletedItems,
                expiredDeletedItems: localOnlyReconstructed.expiredDeletedItems,
                conflicts: localOnlyReconstructed.conflicts,
                itemHeadBranches: localOnlyReconstructed.itemHeadBranches,
                headRevisionHexes: localOnlyReconstructed.headRevisionHexes,
                missingParentHex: missingParent,
                objectsDigest: localOnlyReconstructed.objectsDigest
            ))
        }

        // Persist authenticated remote objects atomically now that history is verified.
        try Task.checkCancellation()
        for (hex, bytes) in fetchedVerified {
            try storage.saveSealedObject(bytes, objectIDHex: hex, spaceID: spaceID)
            if channel == .peerDirect {
                syncState.uploadedPeerObjectIDs.insert(hex)
            } else {
                syncState.uploadedHubObjectIDs.insert(hex)
            }
        }

        if reconstructed.conflicts.isEmpty {
            logs.append("[3/4] 已检查 \(reconstructed.items.count) 条记录，没有版本冲突。")
        } else {
            logs.append("[3/4] 有 \(reconstructed.conflicts.count) 条记录在多台设备上被修改。所有版本均已保留，请选择要使用的版本。")
        }

        // Step 6: Optional direct-peer checkpoint verification (hubs NEVER grant verified status).
        var checkpointVerified = false
        var peerLockedDelivered = false
        if channel == .peerDirect {
            let localDigest = try storage.objectsDigest(spaceID: spaceID)
            let outcome = try await checkpointVerifier?(reconstructed.headRevisionHexes, localDigest) ?? .mismatch
            switch outcome {
            case .verified:
                checkpointVerified = true
                syncState.lastVerifiedHeadHexes = reconstructed.headRevisionHexes
                logs.append("[4/4] 两台设备上的记录一致。")
            case .peerLockedDelivered:
                peerLockedDelivered = true
                logs.append("[4/4] 密文已送达对方设备，待对方解锁后完成解密与一致性核验。")
            case .mismatch:
                logs.append("[4/4] 两台设备的记录还不一致，请再次同步。")
            }
        } else {
            logs.append("[4/4] 已与同步中心同步，尚未和其他设备核对。请定期与已配对的设备直接同步。")
        }

        try storage.saveSyncState(syncState, spaceID: spaceID)

        let summary = SyncRunSummary(
            channel: channel,
            uploadedCount: uploadedCount,
            downloadedCount: fetchedVerified.count,
            skippedCount: skippedCount,
            conflictCount: reconstructed.conflicts.count,
            missingParentHex: nil,
            checkpointVerified: checkpointVerified,
            peerLockedDelivered: peerLockedDelivered,
            logLines: logs
        )
        return (summary, reconstructed)
    }

    // MARK: - Private Rust Crypto + Rust Sync History Evaluation

    private static func authenticateRecords(
        _ sealedObjects: [(objectIDHex: String, bytes: Data)],
        rootKey: Data,
        vaultID: Data,
        generation: UInt32
    ) throws -> [AuthenticatedRecord] {
        let decoder = JSONDecoder()
        var byRevision: [Data: AuthenticatedRecord] = [:]

        for (objHex, bytes) in sealedObjects {
            let opened = try RustCryptoCore.openItemRecord(
                rootKey: rootKey,
                expectedVaultID: vaultID,
                expectedGeneration: generation,
                sealedBytes: bytes
            )
            guard Data(SHA256.hash(data: bytes)).hexLowercased == objHex else { throw TransportError.mismatchedContent }
            let env = try decoder.decode(RecordEnvelopeDiscriminator.self, from: opened.plaintext)
            let payload: DecodedPayload
            switch env.recordType {
            case "vault":
                var v = try decoder.decode(VaultRecord.self, from: opened.plaintext)
                v.objectIDHex = objHex
                v.revisionID = opened.revisionID
                payload = .vault(v)
            case "item":
                var item = try decoder.decode(LoginItem.self, from: opened.plaintext)
                item.objectIDHex = objHex
                item.revisionID = opened.revisionID
                payload = .item(item)
            default:
                throw KeyfoldCryptoError.malformedEncoding
            }
            byRevision[opened.revisionID] = AuthenticatedRecord(
                objectIDHex: objHex,
                sealedBytes: bytes,
                payload: payload,
                revisionID: opened.revisionID,
                parents: opened.parents,
                authorDeviceID: opened.authorDeviceID
            )
        }
        return Array(byRevision.values)
    }

    private enum DAGResult {
        case resolved(headIDs: [Data])
        case missingParent(shortHex: String)
    }

    private static func evaluateEntityDAG(
        records: [AuthenticatedRecord],
        scope: Data
    ) throws -> DAGResult {
        let byRev = Dictionary(uniqueKeysWithValues: records.map { ($0.revisionID, $0) })

        for rec in records {
            for parentRev in rec.parents where byRev[parentRev] == nil {
                return .missingParent(shortHex: "rev_" + parentRev.prefix(4).hexLowercased)
            }
        }

        let roots = records
            .filter { $0.parents.isEmpty }
            .sorted { $0.revisionID.hexLowercased < $1.revisionID.hexLowercased }

        guard let genesis = roots.first else {
            if let firstParent = records.first?.parents.first {
                return .missingParent(shortHex: "rev_" + firstParent.prefix(4).hexLowercased)
            }
            return .resolved(headIDs: [])
        }

        let history = try RustSyncHistory(scope: scope, checkpoint: genesis.revisionID)
        var observed: Set<Data> = [genesis.revisionID]
        var remaining = records.filter { $0.revisionID != genesis.revisionID }

        var extraRoots: [AuthenticatedRecord] = []
        remaining.removeAll { rec in
            if rec.parents.isEmpty {
                extraRoots.append(rec)
                return true
            }
            return false
        }

        while !remaining.isEmpty {
            var progressed = false
            var nextRemaining: [AuthenticatedRecord] = []

            for rec in remaining {
                if rec.parents.allSatisfy({ observed.contains($0) }) {
                    do {
                        _ = try history.observeAuthenticated(
                            scope: scope,
                            revisionID: rec.revisionID,
                            parents: rec.parents
                        )
                        observed.insert(rec.revisionID)
                        progressed = true
                    } catch HistoryObserveError.missingParent(let missing) {
                        return .missingParent(shortHex: "rev_" + missing.prefix(4).hexLowercased)
                    }
                } else {
                    nextRemaining.append(rec)
                }
            }

            if !progressed {
                if let missing = nextRemaining.first?.parents.first(where: { !observed.contains($0) }) {
                    return .missingParent(shortHex: "rev_" + missing.prefix(4).hexLowercased)
                }
                break
            }
            remaining = nextRemaining
        }

        var headIDs = try history.heads()
        for extra in extraRoots where !headIDs.contains(extra.revisionID) {
            headIDs.append(extra.revisionID)
        }
        return .resolved(headIDs: headIDs)
    }

    private static func evaluateHistory(
        records: [AuthenticatedRecord],
        vaultID: Data,
        generation: UInt32,
        now: Date = Date(),
        objectsDigest: String = ""
    ) throws -> ReconstructedVaultState {
        let scope = RustCryptoCore.computeSyncScope(vaultID: vaultID, generation: generation)
        let resolvedDigest = objectsDigest.isEmpty
            ? EncryptedVaultStorage.digest(forObjectIDs: records.map(\.objectIDHex))
            : objectsDigest

        var vaultGroups: [UUID: [AuthenticatedRecord]] = [:]
        var itemGroups: [UUID: [AuthenticatedRecord]] = [:]
        for rec in records {
            switch rec.payload {
            case .vault(let v):
                vaultGroups[v.id, default: []].append(rec)
            case .item(let it):
                itemGroups[it.id, default: []].append(rec)
            }
        }

        var resolvedVaults: [VaultRecord] = []
        var resolvedItems: [LoginItem] = []
        var archivedItems: [LoginItem] = []
        var deletedItems: [LoginItem] = []
        var expiredDeletedItems: [LoginItem] = []
        var conflicts: [ConflictBranch] = []
        var itemHeadBranches: [UUID: [LoginItem]] = [:]
        var allHeads: [String] = []

        // 1. Evaluate Vault DAGs
        for (_, vaultRecs) in vaultGroups {
            let byRev = Dictionary(uniqueKeysWithValues: vaultRecs.map { ($0.revisionID, $0) })
            switch try evaluateEntityDAG(records: vaultRecs, scope: scope) {
            case .missingParent(let shortHex):
                return ReconstructedVaultState(
                    vaults: [], items: [], conflicts: [], headRevisionHexes: [], missingParentHex: shortHex
                )
            case .resolved(let headIDs):
                allHeads.append(contentsOf: headIDs.map(\.hexLowercased))
                let headVaults: [VaultRecord] = headIDs
                    .compactMap { rev -> VaultRecord? in
                        guard case .vault(let v) = byRev[rev]?.payload else { return nil }
                        return v
                    }
                    .sorted { a, b in
                        if a.updatedAt != b.updatedAt { return a.updatedAt > b.updatedAt }
                        return a.revisionID.hexLowercased < b.revisionID.hexLowercased
                    }
                if var primary = headVaults.first, !primary.isDeleted {
                    primary.headRevisionIDs = headIDs
                    resolvedVaults.append(primary)
                }
            }
        }

        resolvedVaults.sort { a, b in
            if a.isDefault != b.isDefault { return a.isDefault && !b.isDefault }
            if a.createdAt != b.createdAt { return a.createdAt < b.createdAt }
            let cmp = a.name.localizedCompare(b.name)
            if cmp != .orderedSame { return cmp == .orderedAscending }
            return a.id.uuidString.lowercased() < b.id.uuidString.lowercased()
        }

        // Normalize default vault guarantee when multiple vaults claim isDefault due to concurrent edits.
        if let firstDefaultIdx = resolvedVaults.firstIndex(where: \.isDefault) {
            for idx in resolvedVaults.indices where idx != firstDefaultIdx {
                resolvedVaults[idx].isDefault = false
            }
        } else if !resolvedVaults.isEmpty {
            resolvedVaults[0].isDefault = true
        }

        let activeVaultIDs = Set(resolvedVaults.map(\.id))
        let fallbackVaultID = resolvedVaults.first(where: \.isDefault)?.id ?? resolvedVaults.first?.id

        // 2. Evaluate Item DAGs
        for (itemID, itemRecords) in itemGroups {
            let byRev = Dictionary(uniqueKeysWithValues: itemRecords.map { ($0.revisionID, $0) })
            switch try evaluateEntityDAG(records: itemRecords, scope: scope) {
            case .missingParent(let shortHex):
                return ReconstructedVaultState(
                    vaults: [], items: [], conflicts: [], headRevisionHexes: [], missingParentHex: shortHex
                )
            case .resolved(let headIDs):
                allHeads.append(contentsOf: headIDs.map(\.hexLowercased))
                let headItems: [LoginItem] = headIDs
                    .compactMap { rev -> LoginItem? in
                        guard case .item(let it) = byRev[rev]?.payload else { return nil }
                        return it
                    }
                    .sorted { a, b in
                        if a.updatedAt != b.updatedAt { return a.updatedAt > b.updatedAt }
                        return a.revisionID.hexLowercased < b.revisionID.hexLowercased
                    }

                guard !headItems.isEmpty else { continue }
                let activeHeads = headItems.filter { !$0.isDeleted && !$0.isPermanentlyDeleted && !$0.isArchived }
                let archivedHeads = headItems.filter { !$0.isDeleted && !$0.isPermanentlyDeleted && $0.isArchived }
                let trashedHeads = headItems.filter {
                    $0.isDeleted && !$0.isPermanentlyDeleted && $0.deletedAt != nil && !$0.isExpiredInRecentlyDeleted(at: now)
                }
                let expiredHeads = headItems.filter { $0.isExpiredInRecentlyDeleted(at: now) }

                func normalizeVault(_ item: inout LoginItem) {
                    item.headRevisionIDs = headIDs
                    if !activeVaultIDs.contains(item.vaultID), let fallback = fallbackVaultID {
                        item.vaultID = fallback
                    }
                }

                if headItems.count > 1 {
                    let nonPurged = headItems.filter { !$0.isPermanentlyDeleted }
                    if !nonPurged.isEmpty {
                        itemHeadBranches[itemID] = nonPurged
                    }
                }

                if var primary = activeHeads.first {
                    normalizeVault(&primary)
                    resolvedItems.append(primary)
                    if headItems.count > 1 {
                        conflicts.append(ConflictBranch(
                            id: itemID,
                            itemTitle: primary.title,
                            domain: primary.domain,
                            branches: headItems
                        ))
                    }
                } else if var primary = archivedHeads.first {
                    normalizeVault(&primary)
                    archivedItems.append(primary)
                    if headItems.count > 1 {
                        conflicts.append(ConflictBranch(
                            id: itemID,
                            itemTitle: primary.title,
                            domain: primary.domain,
                            branches: headItems
                        ))
                    }
                } else if var primary = trashedHeads.first {
                    normalizeVault(&primary)
                    deletedItems.append(primary)
                } else if var expired = expiredHeads.first {
                    normalizeVault(&expired)
                    expiredDeletedItems.append(expired)
                }
            }
        }

        resolvedItems.sort { $0.lastUsedAt > $1.lastUsedAt }
        archivedItems.sort { ($0.archivedAt ?? $0.updatedAt) > ($1.archivedAt ?? $1.updatedAt) }
        deletedItems.sort { ($0.deletedAt ?? $0.updatedAt) > ($1.deletedAt ?? $1.updatedAt) }
        conflicts.sort { $0.itemTitle.localizedCompare($1.itemTitle) == .orderedAscending }
        allHeads.sort()

        return ReconstructedVaultState(
            vaults: resolvedVaults,
            items: resolvedItems,
            archivedItems: archivedItems,
            deletedItems: deletedItems,
            expiredDeletedItems: expiredDeletedItems,
            conflicts: conflicts,
            itemHeadBranches: itemHeadBranches,
            headRevisionHexes: allHeads,
            missingParentHex: nil,
            objectsDigest: resolvedDigest
        )
    }
}

extension Data {
    var hexLowercased: String {
        map { String(format: "%02x", $0) }.joined()
    }
}
