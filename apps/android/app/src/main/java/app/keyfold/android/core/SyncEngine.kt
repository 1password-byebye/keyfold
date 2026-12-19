package app.keyfold.android.core

import com.google.gson.Gson
import com.google.gson.JsonParser
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.util.Base64
import kotlin.math.roundToLong

class TransportException(message: String) : Exception(message)

data class ObjectPage(val ids: List<String>, val next: String?)

data class SealedObject(val idHex: String, val bytes: ByteArray) {
    companion object {
        fun verified(sealedBytes: ByteArray, limit: Int): SealedObject {
            if (sealedBytes.isEmpty() || sealedBytes.size > limit) {
                throw TransportException("记录过大，无法同步（${sealedBytes.size} 字节）。")
            }
            val digestHex = RustCryptoCore.sha256(sealedBytes).toHexLower()
            return SealedObject(digestHex, sealedBytes)
        }
    }
}

/**
 * Channel-agnostic ciphertext transport contract (`protocol/README.md` v0).
 * Implemented identically by LAN direct peer sync and Synology/Self-hosted `keyfold-syncd`.
 */
interface CiphertextTransport {
    suspend fun list(afterCursor: String?): ObjectPage
    suspend fun put(obj: SealedObject)
    suspend fun fetch(objectIdHex: String, limit: Int): ByteArray

    suspend fun fetchMatching(objectIdHex: String, limit: Int): SealedObject {
        val raw = fetch(objectIdHex, limit)
        val obj = SealedObject.verified(raw, limit)
        if (obj.idHex != objectIdHex.lowercase()) {
            throw TransportException("收到的记录未通过完整性检查，已拒绝保存。")
        }
        return obj
    }
}

data class ReconstructedVaultState(
    val vaults: List<VaultRecord>,
    val items: List<LoginItem>,
    val archivedItems: List<LoginItem> = emptyList(),
    val deletedItems: List<LoginItem> = emptyList(),
    val expiredDeletedItems: List<LoginItem> = emptyList(),
    val conflicts: List<ConflictBranch>,
    val itemHeadBranches: Map<String, List<LoginItem>> = emptyMap(),
    val headRevisionHexes: List<String>,
    val missingParentHex: String?,
    val objectsDigest: String = ""
)

enum class CheckpointOutcome {
    VERIFIED,
    PEER_LOCKED_DELIVERED,
    MISMATCH
}

data class BlindSyncResult(
    val uploaded: Int,
    val downloaded: Int,
    val skipped: Int,
    val objectDigest: String
)

/**
 * 5-step authenticated sync engine implementing `protocol/README.md` on top of Rust `keyfold-crypto`
 * and `keyfold-sync::History`.
 */
object SyncEngine {
    const val MAX_OBJECT_BYTES = 4 * 1024 * 1024
    const val MAX_LOCKED_SPACE_BYTES = 256L * 1024L * 1024L
    const val MAX_LOCKED_OBJECT_COUNT = 50_000
    private const val MAX_PAGES = 256
    private val gson = Gson()

    /**
     * Validates canonical encrypted `KFR1` framing, header `vault_id`, `key_generation`,
     * and exact `SHA-256` content addressing WITHOUT ever touching `VaultRootKey`.
     */
    fun validateBlindKFR1(
        bytes: ByteArray,
        expectedVaultId: ByteArray,
        expectedGeneration: Int,
        expectedObjectIdHex: String
    ): Boolean {
        if (expectedVaultId.size != 16 || bytes.size < 107 || bytes.size > MAX_OBJECT_BYTES) return false
        if (bytes[0] != 0x4B.toByte() || bytes[1] != 0x46.toByte() ||
            bytes[2] != 0x52.toByte() || bytes[3] != 0x31.toByte()
        ) return false
        if (bytes[4] != 1.toByte()) return false
        val kind = bytes[5].toInt() and 0xFF
        if (kind !in 1..3) return false
        for (i in 0 until 16) {
            if (bytes[6 + i] != expectedVaultId[i]) return false
        }
        val keyGen = ((bytes[22].toInt() and 0xFF) shl 24) or
            ((bytes[23].toInt() and 0xFF) shl 16) or
            ((bytes[24].toInt() and 0xFF) shl 8) or
            (bytes[25].toInt() and 0xFF)
        if (keyGen < 1 || keyGen != expectedGeneration) return false
        val parentCount = bytes[58].toInt() and 0xFF
        if (parentCount > 2) return false
        if (parentCount == 2) {
            var same = true
            for (i in 0 until 32) {
                if (bytes[59 + i] != bytes[91 + i]) {
                    same = false
                    break
                }
            }
            if (same) return false
        }
        val ctLenOffset = 59 + parentCount * 32 + 16 + 12
        if (bytes.size < ctLenOffset + 4) return false
        val ctLen = ((bytes[ctLenOffset].toInt() and 0xFF) shl 24) or
            ((bytes[ctLenOffset + 1].toInt() and 0xFF) shl 16) or
            ((bytes[ctLenOffset + 2].toInt() and 0xFF) shl 8) or
            (bytes[ctLenOffset + 3].toInt() and 0xFF)
        if (ctLen < 16 || ctLenOffset + 4 + ctLen != bytes.size) return false
        val actualHex = RustCryptoCore.sha256(bytes).toHexLower()
        return actualHex == expectedObjectIdHex.lowercase()
    }

    /**
     * Blind ciphertext bidirectional sync executed while locked (zero `VaultRootKey` in RAM).
     */
    suspend fun syncBlindWhileLocked(
        transport: CiphertextTransport,
        channel: SyncChannelKind,
        vaultId: ByteArray,
        generation: Int,
        spaceId: String,
        storage: EncryptedVaultStorage
    ): BlindSyncResult {
        val syncState = storage.loadSyncState(spaceId)
        val localIds = storage.listSealedObjectIds(spaceId)
        val localSet = localIds.toSet()
        val uploadedSet = if (channel == SyncChannelKind.PEER_DIRECT) {
            syncState.uploadedPeerObjectIDs
        } else {
            syncState.uploadedHubObjectIDs
        }

        val remoteIds = mutableListOf<String>()
        val seenRemote = mutableSetOf<String>()
        val seenCursors = mutableSetOf<String>()
        var cursor: String? = null
        var pageCount = 0
        while (true) {
            pageCount++
            if (pageCount > MAX_PAGES) throw TransportException("远端分页超过安全上限，已暂停同步")
            val page = transport.list(cursor)
            for (id in page.ids) {
                val lower = id.lowercase()
                if (seenRemote.add(lower)) remoteIds.add(lower)
            }
            val next = page.next
            if (next.isNullOrEmpty()) break
            if (!seenCursors.add(next)) throw TransportException("远端分页游标循环，已安全终止")
            cursor = next
        }

        var uploadedCount = 0
        var skippedCount = 0
        for (hex in localIds) {
            if (seenRemote.contains(hex)) {
                skippedCount++
                continue
            }
            val raw = storage.loadSealedObject(hex, spaceId) ?: continue
            if (!validateBlindKFR1(raw, vaultId, generation, hex)) {
                throw TransportException("本机记录未通过完整性检查，同步已暂停。")
            }
            val sealedObj = SealedObject.verified(raw, MAX_OBJECT_BYTES)
            transport.put(sealedObj)
            uploadedCount++
            uploadedSet.add(hex)
        }

        val missingIds = remoteIds.filter { !localSet.contains(it) }
        var downloadedCount = 0
        var currentBytes = storage.totalObjectsBytes(spaceId)
        var currentCount = localIds.size

        for (id in missingIds) {
            currentCoroutineContext().ensureActive()
            if (currentCount >= MAX_LOCKED_OBJECT_COUNT) {
                throw TransportException("锁定同步对象数量超出安全配额")
            }
            val obj = transport.fetchMatching(id, MAX_OBJECT_BYTES)
            if (!validateBlindKFR1(obj.bytes, vaultId, generation, id)) {
                throw TransportException("收到的密文信封格式或空间不匹配，已拒绝保存。")
            }
            val nextBytes = currentBytes + obj.bytes.size.toLong()
            if (nextBytes > MAX_LOCKED_SPACE_BYTES) {
                throw TransportException("锁定同步存储容量超出安全配额")
            }
            if (storage.loadSealedObject(obj.idHex, spaceId) == null) {
                storage.saveSealedObject(obj.bytes, obj.idHex, spaceId)
                currentBytes = nextBytes
                currentCount++
                downloadedCount++
            }
            uploadedSet.add(obj.idHex)
        }

        storage.saveSyncState(syncState, spaceId)
        val digest = storage.objectsDigest(spaceId)
        return BlindSyncResult(uploadedCount, downloadedCount, skippedCount, digest)
    }

    private sealed class DecodedPayload {
        data class Vault(val vault: VaultRecord) : DecodedPayload()
        data class Item(val item: LoginItem) : DecodedPayload()
    }

    private data class AuthenticatedRecord(
        val objectIdHex: String,
        val sealedBytes: ByteArray,
        val payload: DecodedPayload,
        val revisionId: ByteArray,
        val parents: List<ByteArray>
    )

    fun reconstructVaultState(
        rootKey: ByteArray,
        vaultId: ByteArray,
        generation: Int,
        spaceId: String,
        storage: EncryptedVaultStorage,
        nowMs: Long = System.currentTimeMillis()
    ): ReconstructedVaultState {
        val sealed = storage.loadAllSealedObjectsStrict(spaceId)
        val snapshotDigest = EncryptedVaultStorage.digestForObjectIds(sealed.map { it.first })
        val records = authenticateRecords(sealed, rootKey, vaultId, generation)
        return evaluateHistory(records, vaultId, generation, nowMs, objectsDigest = snapshotDigest)
    }

    suspend fun sync(
        transport: CiphertextTransport,
        channel: SyncChannelKind,
        rootKey: ByteArray,
        vaultId: ByteArray,
        generation: Int,
        spaceId: String,
        storage: EncryptedVaultStorage,
        checkpointVerifier: (suspend (List<String>, String) -> CheckpointOutcome)? = null
    ): Pair<SyncRunSummary, ReconstructedVaultState> {
        val logs = mutableListOf<String>()
        val syncState = storage.loadSyncState(spaceId)

        // Upload history is shared by channel, not by destination. Compare
        // this peer's current inventory even if another peer already has a copy.
        val localIds = storage.listSealedObjectIds(spaceId)
        val localSet = localIds.toSet()
        val uploadedSet = if (channel == SyncChannelKind.PEER_DIRECT) {
            syncState.uploadedPeerObjectIDs
        } else {
            syncState.uploadedHubObjectIDs
        }

        val remoteIds = mutableListOf<String>()
        val seenRemote = mutableSetOf<String>()
        val seenCursors = mutableSetOf<String>()
        var cursor: String? = null
        var pageCount = 0
        while (true) {
            pageCount++
            if (pageCount > MAX_PAGES) throw TransportException("远端分页超过安全上限，已暂停同步")
            val page = transport.list(cursor)
            for (id in page.ids) {
                val lower = id.lowercase()
                if (seenRemote.add(lower)) remoteIds.add(lower)
            }
            val next = page.next
            if (next.isNullOrEmpty()) break
            if (!seenCursors.add(next)) throw TransportException("远端分页游标循环，已安全终止")
            cursor = next
        }

        var uploadedCount = 0
        var skippedCount = 0
        for (hex in localIds) {
            if (seenRemote.contains(hex)) {
                skippedCount++
                continue
            }
            val raw = storage.loadSealedObject(hex, spaceId) ?: continue
            val sealedObj = SealedObject.verified(raw, MAX_OBJECT_BYTES)
            if (sealedObj.idHex != hex) throw TransportException("本机记录未通过完整性检查，同步已暂停。")
            transport.put(sealedObj)
            uploadedCount++
            uploadedSet.add(hex)
        }
        logs.add("[1/4] 已上传 $uploadedCount 项，跳过 $skippedCount 项已有内容。")

        // Step 3 & 4: Fetch missing objects (size cap + SHA-256), then authenticate via Rust AES-256-GCM BEFORE saving!
        val missingIds = remoteIds.filter { !localSet.contains(it) }
        val verifiedRemote = mutableListOf<Pair<String, ByteArray>>()
        for (id in missingIds) {
            val obj = transport.fetchMatching(id, MAX_OBJECT_BYTES)
            RustCryptoCore.openItemRecord(rootKey, vaultId, generation, obj.bytes)
            verifiedRemote.add(obj.idHex to obj.bytes)
        }
        logs.add("[2/4] 已下载并检查 ${verifiedRemote.size} 项更新。")

        // Step 5: Evaluate combined history DAG via Rust `core/sync::History` BEFORE committing!
        val existingLocal = storage.loadAllSealedObjectsStrict(spaceId)
        val committed = existingLocal.mapTo(hashSetOf()) { it.first }
        verifiedRemote.removeAll { it.first in committed }
        val combinedSealed = existingLocal + verifiedRemote
        val combinedDigest = EncryptedVaultStorage.digestForObjectIds(combinedSealed.map { it.first })
        val combinedAuth = authenticateRecords(combinedSealed, rootKey, vaultId, generation)
        val reconstructed = evaluateHistory(combinedAuth, vaultId, generation, objectsDigest = combinedDigest)

        if (reconstructed.missingParentHex != null) {
            logs.add("[3/4] 缺少版本 ${reconstructed.missingParentHex}，同步已暂停。本机记录已保留。")
            val localOnly = reconstructVaultState(rootKey, vaultId, generation, spaceId, storage)
            val summary = SyncRunSummary(
                channel = channel,
                uploadedCount = uploadedCount,
                downloadedCount = 0,
                skippedCount = skippedCount,
                conflictCount = localOnly.conflicts.size,
                missingParentHex = reconstructed.missingParentHex,
                checkpointVerified = false,
                logLines = logs
            )
            return summary to localOnly.copy(missingParentHex = reconstructed.missingParentHex)
        }

        // Persist authenticated remote objects atomically now that history is validated.
        currentCoroutineContext().ensureActive()
        for ((hex, bytes) in verifiedRemote) {
            storage.saveSealedObject(bytes, hex, spaceId)
            uploadedSet.add(hex)
        }

        if (reconstructed.conflicts.isEmpty()) {
            logs.add("[3/4] 已检查 ${reconstructed.items.size} 条记录，没有版本冲突。")
        } else {
            logs.add("[3/4] 有 ${reconstructed.conflicts.size} 条记录在多台设备上被修改。所有版本均已保留，请选择要使用的版本。")
        }

        var checkpointVerified = false
        var peerLockedDelivered = false
        val updatedState = if (channel == SyncChannelKind.PEER_DIRECT) {
            val localDigest = storage.objectsDigest(spaceId)
            val outcome = checkpointVerifier?.invoke(reconstructed.headRevisionHexes, localDigest)
                ?: CheckpointOutcome.MISMATCH
            when (outcome) {
                CheckpointOutcome.VERIFIED -> {
                    checkpointVerified = true
                    logs.add("[4/4] 两台设备上的记录一致。")
                    syncState.copy(lastVerifiedHeadHexes = reconstructed.headRevisionHexes)
                }
                CheckpointOutcome.PEER_LOCKED_DELIVERED -> {
                    peerLockedDelivered = true
                    logs.add("[4/4] 密文已送达对方设备，待对方解锁后完成解密与一致性核验。")
                    syncState
                }
                CheckpointOutcome.MISMATCH -> {
                    logs.add("[4/4] 两台设备的记录还不一致，请再次同步。")
                    syncState
                }
            }
        } else {
            logs.add("[4/4] 已与同步中心同步，尚未和其他设备核对。请定期与已配对的设备直接同步。")
            syncState
        }
        storage.saveSyncState(updatedState, spaceId)

        val summary = SyncRunSummary(
            channel = channel,
            uploadedCount = uploadedCount,
            downloadedCount = verifiedRemote.size,
            skippedCount = skippedCount,
            conflictCount = reconstructed.conflicts.size,
            missingParentHex = null,
            checkpointVerified = checkpointVerified,
            peerLockedDelivered = peerLockedDelivered,
            logLines = logs
        )
        return summary to reconstructed
    }

    internal fun decodeVault(plaintext: ByteArray): VaultRecord {
        val json = JsonParser.parseString(plaintext.toString(Charsets.UTF_8)).asJsonObject
        val type = json.get("recordType")?.asString
        if (type != "vault") throw TransportException("无效的保险库记录类型。")
        val vault = gson.fromJson(json, VaultRecord::class.java)
        return vault.normalized()
    }

    internal fun decodeItem(plaintext: ByteArray): LoginItem {
        val json = JsonParser.parseString(plaintext.toString(Charsets.UTF_8)).asJsonObject
        val type = json.get("recordType")?.asString
        if (type != "item") throw TransportException("无效的条目记录类型。")
        val item = gson.fromJson(json, LoginItem::class.java)
        if (item.vaultId.isBlank()) throw TransportException("条目缺少所属保险库标识。")
        return item.normalized()
    }

    private fun authenticateRecords(
        sealedObjects: List<Pair<String, ByteArray>>,
        rootKey: ByteArray,
        vaultId: ByteArray,
        generation: Int
    ): List<AuthenticatedRecord> {
        val byRevHex = linkedMapOf<String, AuthenticatedRecord>()
        for ((objHex, bytes) in sealedObjects) {
            val opened = RustCryptoCore.openItemRecord(rootKey, vaultId, generation, bytes)
            if (RustCryptoCore.sha256(bytes).toHexLower() != objHex) {
                throw TransportException("本机记录未通过完整性检查。")
            }
            val revB64 = java.util.Base64.getEncoder().encodeToString(opened.revisionId)
            val json = JsonParser.parseString(opened.plaintext.toString(Charsets.UTF_8)).asJsonObject
            val payload: DecodedPayload = when (json.get("recordType")?.asString) {
                "vault" -> {
                    val decoded = gson.fromJson(json, VaultRecord::class.java).normalized()
                        .copy(objectIDHex = objHex, revisionIDBase64 = revB64)
                    DecodedPayload.Vault(decoded)
                }
                "item" -> {
                    val decoded = gson.fromJson(json, LoginItem::class.java).normalized()
                        .copy(objectIDHex = objHex, revisionIDBase64 = revB64)
                    if (decoded.vaultId.isBlank()) {
                        throw TransportException("条目缺少所属保险库标识。")
                    }
                    DecodedPayload.Item(decoded)
                }
                else -> throw TransportException("无法识别的记录类型。")
            }
            byRevHex[opened.revisionId.toHexLower()] = AuthenticatedRecord(
                objectIdHex = objHex,
                sealedBytes = bytes,
                payload = payload,
                revisionId = opened.revisionId,
                parents = opened.parents
            )
        }
        return byRevHex.values.toList()
    }

    private sealed class DagOutcome {
        data class Resolved(val headHexes: List<String>) : DagOutcome()
        data class MissingParent(val shortHex: String) : DagOutcome()
    }

    private fun evaluateEntityDag(
        entityRecs: List<AuthenticatedRecord>,
        scope: ByteArray
    ): DagOutcome {
        val byRevHex = entityRecs.associateBy { it.revisionId.toHexLower() }
        for (rec in entityRecs) {
            for (p in rec.parents) {
                if (!byRevHex.containsKey(p.toHexLower())) {
                    return DagOutcome.MissingParent("rev_" + p.take(4).toByteArray().toHexLower())
                }
            }
        }
        val roots = entityRecs.filter { it.parents.isEmpty() }.sortedBy { it.revisionId.toHexLower() }
        val genesis = roots.firstOrNull() ?: run {
            val missing = entityRecs.firstOrNull()?.parents?.firstOrNull()
            return if (missing != null) {
                DagOutcome.MissingParent("rev_" + missing.take(4).toByteArray().toHexLower())
            } else {
                DagOutcome.Resolved(emptyList())
            }
        }

        val headHexes = mutableListOf<String>()
        RustSyncHistory(scope, genesis.revisionId).use { history ->
            val observed = mutableSetOf(genesis.revisionId.toHexLower())
            val extraRoots = mutableListOf<AuthenticatedRecord>()
            var remaining = entityRecs.filter { it.revisionId.toHexLower() != genesis.revisionId.toHexLower() }
                .filter { rec ->
                    if (rec.parents.isEmpty()) {
                        extraRoots.add(rec)
                        false
                    } else true
                }

            while (remaining.isNotEmpty()) {
                var progressed = false
                val nextRemaining = mutableListOf<AuthenticatedRecord>()
                for (rec in remaining) {
                    if (rec.parents.all { observed.contains(it.toHexLower()) }) {
                        try {
                            history.observeAuthenticated(scope, rec.revisionId, rec.parents)
                            observed.add(rec.revisionId.toHexLower())
                            progressed = true
                        } catch (e: HistoryObserveException.MissingParent) {
                            return DagOutcome.MissingParent("rev_" + e.missingParentId.take(4).toByteArray().toHexLower())
                        }
                    } else {
                        nextRemaining.add(rec)
                    }
                }
                if (!progressed) {
                    val missing = nextRemaining.firstOrNull()?.parents?.firstOrNull { !observed.contains(it.toHexLower()) }
                    if (missing != null) {
                        return DagOutcome.MissingParent("rev_" + missing.take(4).toByteArray().toHexLower())
                    }
                    break
                }
                remaining = nextRemaining
            }

            history.heads().forEach { headHexes.add(it.toHexLower()) }
            extraRoots.forEach { r ->
                val h = r.revisionId.toHexLower()
                if (!headHexes.contains(h)) headHexes.add(h)
            }
        }
        return DagOutcome.Resolved(headHexes)
    }

    private fun evaluateHistory(
        records: List<AuthenticatedRecord>,
        vaultId: ByteArray,
        generation: Int,
        nowMs: Long = System.currentTimeMillis(),
        objectsDigest: String = ""
    ): ReconstructedVaultState {
        val scope = RustCryptoCore.computeSyncScope(vaultId, generation)
        val resolvedDigest = objectsDigest.ifEmpty {
            EncryptedVaultStorage.digestForObjectIds(records.map { it.objectIdHex })
        }

        val vaultGroups = linkedMapOf<String, MutableList<AuthenticatedRecord>>()
        val itemGroups = linkedMapOf<String, MutableList<AuthenticatedRecord>>()
        for (rec in records) {
            when (val p = rec.payload) {
                is DecodedPayload.Vault -> vaultGroups.getOrPut(p.vault.id) { mutableListOf() }.add(rec)
                is DecodedPayload.Item -> itemGroups.getOrPut(p.item.id) { mutableListOf() }.add(rec)
            }
        }

        val resolvedVaults = mutableListOf<VaultRecord>()
        val resolvedItems = mutableListOf<LoginItem>()
        val archivedItems = mutableListOf<LoginItem>()
        val deletedItems = mutableListOf<LoginItem>()
        val expiredDeletedItems = mutableListOf<LoginItem>()
        val conflicts = mutableListOf<ConflictBranch>()
        val itemHeadBranches = linkedMapOf<String, List<LoginItem>>()
        val allHeads = mutableListOf<String>()

        // 1. Evaluate Vault DAGs
        for ((_, vaultRecs) in vaultGroups) {
            val byRevHex = vaultRecs.associateBy { it.revisionId.toHexLower() }
            when (val outcome = evaluateEntityDag(vaultRecs, scope)) {
                is DagOutcome.MissingParent -> return ReconstructedVaultState(
                    vaults = emptyList(),
                    items = emptyList(),
                    conflicts = emptyList(),
                    headRevisionHexes = emptyList(),
                    missingParentHex = outcome.shortHex
                )
                is DagOutcome.Resolved -> {
                    allHeads.addAll(outcome.headHexes)
                    val headVaults = outcome.headHexes.mapNotNull { hex ->
                        (byRevHex[hex]?.payload as? DecodedPayload.Vault)?.vault
                    }.sortedWith(
                        compareByDescending<VaultRecord> { it.updatedAtMs }
                            .thenBy { it.revisionID.toHexLower() }
                    )
                    val primary = headVaults.firstOrNull()
                    if (primary != null && !primary.isDeleted) {
                        val headRevBytes = outcome.headHexes.mapNotNull { byRevHex[it]?.revisionId }
                        resolvedVaults.add(primary.copy(headRevisionIDs = headRevBytes))
                    }
                }
            }
        }

        resolvedVaults.sortWith(
            compareByDescending<VaultRecord> { it.isDefault }
                .thenBy { it.createdAtMs }
                .thenBy { it.name.lowercase() }
                .thenBy { it.id }
        )

        val normalizedVaults = if (resolvedVaults.isEmpty()) {
            emptyList()
        } else {
            val defaultIdx = resolvedVaults.indexOfFirst { it.isDefault }.takeIf { it >= 0 } ?: 0
            resolvedVaults.mapIndexed { idx, v -> v.copy(isDefault = idx == defaultIdx) }
        }
        val activeVaultIds = normalizedVaults.mapTo(hashSetOf()) { it.id }
        val fallbackVaultId = normalizedVaults.firstOrNull { it.isDefault }?.id ?: normalizedVaults.firstOrNull()?.id
        val b64 = Base64.getEncoder()

        // 2. Evaluate Item DAGs
        for ((itemId, itemRecs) in itemGroups) {
            val byRevHex = itemRecs.associateBy { it.revisionId.toHexLower() }
            when (val outcome = evaluateEntityDag(itemRecs, scope)) {
                is DagOutcome.MissingParent -> return ReconstructedVaultState(
                    vaults = emptyList(),
                    items = emptyList(),
                    conflicts = emptyList(),
                    headRevisionHexes = emptyList(),
                    missingParentHex = outcome.shortHex
                )
                is DagOutcome.Resolved -> {
                    allHeads.addAll(outcome.headHexes)
                    val headB64 = outcome.headHexes.mapNotNull { hex ->
                        byRevHex[hex]?.revisionId?.let { b64.encodeToString(it) }
                    }
                    val headItems = outcome.headHexes.mapNotNull { hex ->
                        (byRevHex[hex]?.payload as? DecodedPayload.Item)?.item
                    }.sortedWith(
                        compareByDescending<LoginItem> { it.updatedAtMs }
                            .thenBy { it.revisionID.toHexLower() }
                    )
                    if (headItems.isEmpty()) continue
                    val activeHeads = headItems.filter { !it.isDeleted && !it.isPermanentlyDeleted && !it.isArchived }
                    val archivedHeads = headItems.filter { !it.isDeleted && !it.isPermanentlyDeleted && it.isArchived }
                    val trashedHeads = headItems.filter {
                        it.isDeleted && !it.isPermanentlyDeleted && it.deletedAtMs != null && !it.isExpiredInRecentlyDeleted(nowMs)
                    }
                    val expiredHeads = headItems.filter { it.isExpiredInRecentlyDeleted(nowMs) }

                    fun normalizeItem(item: LoginItem): LoginItem {
                        val withVault = if (item.vaultId !in activeVaultIds && fallbackVaultId != null) {
                            item.copy(vaultId = fallbackVaultId)
                        } else item
                        return withVault.copy(headRevisionIDsBase64 = headB64)
                    }

                    if (headItems.size > 1) {
                        val nonPurged = headItems.filter { !it.isPermanentlyDeleted }
                        if (nonPurged.isNotEmpty()) {
                            itemHeadBranches[itemId] = nonPurged
                        }
                    }

                    when {
                        activeHeads.isNotEmpty() -> {
                            val primary = normalizeItem(activeHeads.first())
                            resolvedItems.add(primary)
                            if (headItems.size > 1) {
                                conflicts.add(ConflictBranch(itemId, primary.title, primary.domain, headItems))
                            }
                        }
                        archivedHeads.isNotEmpty() -> {
                            val primary = normalizeItem(archivedHeads.first())
                            archivedItems.add(primary)
                            if (headItems.size > 1) {
                                conflicts.add(ConflictBranch(itemId, primary.title, primary.domain, headItems))
                            }
                        }
                        trashedHeads.isNotEmpty() -> {
                            deletedItems.add(normalizeItem(trashedHeads.first()))
                        }
                        expiredHeads.isNotEmpty() -> {
                            expiredDeletedItems.add(normalizeItem(expiredHeads.first()))
                        }
                    }
                }
            }
        }

        return ReconstructedVaultState(
            vaults = normalizedVaults,
            items = resolvedItems.sortedByDescending { it.lastUsedAtMs },
            archivedItems = archivedItems.sortedByDescending { it.archivedAtMs ?: it.updatedAtMs },
            deletedItems = deletedItems.sortedByDescending { it.deletedAtMs ?: it.updatedAtMs },
            expiredDeletedItems = expiredDeletedItems,
            conflicts = conflicts.sortedBy { it.itemTitle.lowercase() },
            itemHeadBranches = itemHeadBranches,
            headRevisionHexes = allHeads.sorted(),
            missingParentHex = null,
            objectsDigest = resolvedDigest
        )
    }
}
