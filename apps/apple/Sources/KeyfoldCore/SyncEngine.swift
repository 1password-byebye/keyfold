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
            return "保险库已锁定，无法执行认证同步"
        case .busy:
            return "正在同步，请稍后再试"
        case .paginationLoopDetected:
            return "远端分页游标出现循环，已安全终止同步"
        case .tooManyPages:
            return "远端对象页数超出安全上限，已暂停同步"
        case .remoteObjectRejected(let reason):
            return "远端对象未通过端到端密码认证：\(reason)"
        case .historyGapDetected(let missing):
            return "检测到缺失的前序历史版本（\(missing)），已暂停同步并保留本机副本"
        }
    }
}

/// Decrypted, authenticated vault state reconstructed strictly from immutable `.kfobj` records
/// validated through Rust `keyfold-crypto` + `keyfold-sync::History`.
public struct ReconstructedVaultState: Sendable, Equatable {
    public let items: [LoginItem]
    public let conflicts: [ConflictBranch]
    public let headRevisionHexes: [String]
    public let missingParentHex: String?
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

    private struct AuthenticatedRecord: Sendable {
        let objectIDHex: String
        let sealedBytes: Data
        let item: LoginItem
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
        storage: EncryptedVaultStorage
    ) throws -> ReconstructedVaultState {
        let sealedObjects = try storage.loadAllSealedObjects(spaceID: spaceID)
        let records = try authenticateRecords(
            sealedObjects,
            rootKey: rootKey,
            vaultID: vaultID,
            generation: generation
        )
        return try evaluateHistory(records: records, vaultID: vaultID, generation: generation)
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
        checkpointVerifier: (@Sendable ([String]) async throws -> Bool)? = nil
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
        logs.append("[1/4] 本地密文对象推送：上传 \(uploadedCount) 个，幂等跳过 \(skippedCount) 个（同密文不可变对象）")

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
        logs.append("[2/4] 远端清单拉取：下载并验签 \(fetchedVerified.count) 个新密文对象（SHA-256 + AES-256-GCM AAD 通过）")

        // Step 5: Evaluate combined DAG via Rust `core/sync::History` BEFORE committing remote objects!
        try Task.checkCancellation()
        let existingLocal = try storage.loadAllSealedObjects(spaceID: spaceID)
        // An inbound transfer may have committed some of the same objects while we fetched.
        let existingIDs = Set(existingLocal.map(\.objectIDHex))
        fetchedVerified.removeAll { existingIDs.contains($0.objectIDHex) }
        let combinedRaw = existingLocal + fetchedVerified
        let allAuthRecords = try authenticateRecords(
            combinedRaw,
            rootKey: rootKey,
            vaultID: vaultID,
            generation: generation
        )
        let reconstructed = try evaluateHistory(
            records: allAuthRecords,
            vaultID: vaultID,
            generation: generation
        )

        if let missingParent = reconstructed.missingParentHex {
            // Protocol invariant: missing parent PAUSES sync and keeps local verified state untouched!
            logs.append("[3/4] ✗ [core/sync] MissingParent(\(missingParent)) → 已暂停同步，保留本机已验证副本")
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
                items: localOnlyReconstructed.items,
                conflicts: localOnlyReconstructed.conflicts,
                headRevisionHexes: localOnlyReconstructed.headRevisionHexes,
                missingParentHex: missingParent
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
            logs.append("[3/4] [core/sync] 历史校验通过（SingleHead，\(reconstructed.items.count) 条账号无冲突）")
        } else {
            logs.append("[3/4] [core/sync] PreserveBranches：检测到 \(reconstructed.conflicts.count) 处并发冲突，所有分支版本均已完整保留")
        }

        // Step 6: Optional direct-peer checkpoint verification (hubs NEVER grant verified status).
        var checkpointVerified = false
        if channel == .peerDirect {
            checkpointVerified = try await checkpointVerifier?(reconstructed.headRevisionHexes) ?? false
            if checkpointVerified {
                syncState.lastVerifiedHeadHexes = reconstructed.headRevisionHexes
                logs.append("[4/4] ✓ 端到端直连检查点核对一致，状态已升级为「已与对端直连核验」")
            } else {
                logs.append("[4/4] ⚠ 对端检查点存在差异，等待再次同步核对")
            }
        } else {
            logs.append("[4/4] ✓ 自建中心同步完成（按诚实状态原则标注为「未独立核验」，请定期直连可信设备核对）")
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
            var item = try decoder.decode(LoginItem.self, from: opened.plaintext)
            item.objectIDHex = objHex
            item.revisionID = opened.revisionID
            byRevision[opened.revisionID] = AuthenticatedRecord(
                objectIDHex: objHex,
                sealedBytes: bytes,
                item: item,
                revisionID: opened.revisionID,
                parents: opened.parents,
                authorDeviceID: opened.authorDeviceID
            )
        }
        return Array(byRevision.values)
    }

    private static func evaluateHistory(
        records: [AuthenticatedRecord],
        vaultID: Data,
        generation: UInt32
    ) throws -> ReconstructedVaultState {
        let scope = RustCryptoCore.computeSyncScope(vaultID: vaultID, generation: generation)
        let grouped = Dictionary(grouping: records, by: { $0.item.id })

        var resolvedItems: [LoginItem] = []
        var conflicts: [ConflictBranch] = []
        var allHeads: [String] = []

        for (itemID, itemRecords) in grouped {
            let byRev = Dictionary(uniqueKeysWithValues: itemRecords.map { ($0.revisionID, $0) })

            // Check if any parent referenced by a revision is missing from the known set -> MissingParent!
            for rec in itemRecords {
                for parentRev in rec.parents {
                    if byRev[parentRev] == nil {
                        let shortMissing = "rev_" + parentRev.prefix(4).hexLowercased
                        return ReconstructedVaultState(
                            items: [],
                            conflicts: [],
                            headRevisionHexes: [],
                            missingParentHex: shortMissing
                        )
                    }
                }
            }

            // Locate genesis revision(s) (0 parents).
            let roots = itemRecords
                .filter { $0.parents.isEmpty }
                .sorted { $0.revisionID.hexLowercased < $1.revisionID.hexLowercased }

            guard let genesis = roots.first else {
                // Non-empty record set without a genesis root means missing ancestor.
                if let firstParent = itemRecords.first?.parents.first {
                    let shortMissing = "rev_" + firstParent.prefix(4).hexLowercased
                    return ReconstructedVaultState(
                        items: [],
                        conflicts: [],
                        headRevisionHexes: [],
                        missingParentHex: shortMissing
                    )
                }
                continue
            }

            // Replay into Rust `core/sync::History` in topological order!
            let history = try RustSyncHistory(scope: scope, checkpoint: genesis.revisionID)
            var observed: Set<Data> = [genesis.revisionID]
            var remaining = itemRecords.filter { $0.revisionID != genesis.revisionID }

            // Handle rare case of multiple independent roots for the same logical UUID gracefully.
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
                            let shortMissing = "rev_" + missing.prefix(4).hexLowercased
                            return ReconstructedVaultState(
                                items: [],
                                conflicts: [],
                                headRevisionHexes: [],
                                missingParentHex: shortMissing
                            )
                        }
                    } else {
                        nextRemaining.append(rec)
                    }
                }

                if !progressed {
                    // Remaining nodes have an unresolvable/missing ancestor.
                    if let missing = nextRemaining.first?.parents.first(where: { !observed.contains($0) }) {
                        let shortMissing = "rev_" + missing.prefix(4).hexLowercased
                        return ReconstructedVaultState(
                            items: [],
                            conflicts: [],
                            headRevisionHexes: [],
                            missingParentHex: shortMissing
                        )
                    }
                    break
                }
                remaining = nextRemaining
            }

            var headIDs = try history.heads()
            for extra in extraRoots where !headIDs.contains(extra.revisionID) {
                headIDs.append(extra.revisionID)
            }

            let headItems: [LoginItem] = headIDs
                .compactMap { byRev[$0]?.item }
                .sorted { a, b in
                    if a.updatedAt != b.updatedAt { return a.updatedAt > b.updatedAt }
                    return a.revisionID.hexLowercased < b.revisionID.hexLowercased
                }

            allHeads.append(contentsOf: headIDs.map(\.hexLowercased))

            if let primary = headItems.first {
                resolvedItems.append(primary)
            }
            if headItems.count > 1, let first = headItems.first {
                conflicts.append(ConflictBranch(
                    id: itemID,
                    itemTitle: first.title,
                    domain: first.domain,
                    branches: headItems
                ))
            }
        }

        resolvedItems.sort { $0.lastUsedAt > $1.lastUsedAt }
        conflicts.sort { $0.itemTitle.localizedCompare($1.itemTitle) == .orderedAscending }
        allHeads.sort()

        return ReconstructedVaultState(
            items: resolvedItems,
            conflicts: conflicts,
            headRevisionHexes: allHeads,
            missingParentHex: nil
        )
    }
}

extension Data {
    var hexLowercased: String {
        map { String(format: "%02x", $0) }.joined()
    }
}
