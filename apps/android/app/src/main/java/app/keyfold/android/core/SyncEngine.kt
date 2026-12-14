package app.keyfold.android.core

import com.google.gson.Gson
import com.google.gson.JsonParser
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlin.math.roundToLong

class TransportException(message: String) : Exception(message)

data class ObjectPage(val ids: List<String>, val next: String?)

data class SealedObject(val idHex: String, val bytes: ByteArray) {
    companion object {
        fun verified(sealedBytes: ByteArray, limit: Int): SealedObject {
            if (sealedBytes.isEmpty() || sealedBytes.size > limit) {
                throw TransportException("密文对象体积超过限制 (${sealedBytes.size} bytes)")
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
            throw TransportException("远端密文对象 SHA-256 摘要不匹配，已拒收")
        }
        return obj
    }
}

data class ReconstructedVaultState(
    val items: List<LoginItem>,
    val conflicts: List<ConflictBranch>,
    val headRevisionHexes: List<String>,
    val missingParentHex: String?
)

/**
 * 5-step authenticated sync engine implementing `protocol/README.md` on top of Rust `keyfold-crypto`
 * and `keyfold-sync::History`.
 */
object SyncEngine {
    const val MAX_OBJECT_BYTES = 4 * 1024 * 1024
    private const val MAX_PAGES = 256
    private val gson = Gson()

    private data class AuthenticatedRecord(
        val objectIdHex: String,
        val sealedBytes: ByteArray,
        val item: LoginItem,
        val revisionId: ByteArray,
        val parents: List<ByteArray>
    )

    fun reconstructVaultState(
        rootKey: ByteArray,
        vaultId: ByteArray,
        generation: Int,
        spaceId: String,
        storage: EncryptedVaultStorage
    ): ReconstructedVaultState {
        val sealed = storage.loadAllSealedObjects(spaceId)
        val records = authenticateRecords(sealed, rootKey, vaultId, generation)
        return evaluateHistory(records, vaultId, generation)
    }

    suspend fun sync(
        transport: CiphertextTransport,
        channel: SyncChannelKind,
        rootKey: ByteArray,
        vaultId: ByteArray,
        generation: Int,
        spaceId: String,
        storage: EncryptedVaultStorage,
        checkpointVerifier: (suspend (List<String>) -> Boolean)? = null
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
            if (sealedObj.idHex != hex) throw TransportException("本机密文内容摘要不匹配，已暂停同步")
            transport.put(sealedObj)
            uploadedCount++
            uploadedSet.add(hex)
        }
        logs.add("[1/4] 本地密文推送：上传 $uploadedCount 个，幂等跳过 $skippedCount 个（同密文不可变对象）")

        // Step 3 & 4: Fetch missing objects (size cap + SHA-256), then authenticate via Rust AES-256-GCM BEFORE saving!
        val missingIds = remoteIds.filter { !localSet.contains(it) }
        val verifiedRemote = mutableListOf<Pair<String, ByteArray>>()
        for (id in missingIds) {
            val obj = transport.fetchMatching(id, MAX_OBJECT_BYTES)
            RustCryptoCore.openItemRecord(rootKey, vaultId, generation, obj.bytes)
            verifiedRemote.add(obj.idHex to obj.bytes)
        }
        logs.add("[2/4] 远端密文拉取：下载并验签 ${verifiedRemote.size} 个对象（SHA-256 + AES-256-GCM AAD 通过）")

        // Step 5: Evaluate combined history DAG via Rust `core/sync::History` BEFORE committing!
        val existingLocal = storage.loadAllSealedObjects(spaceId)
        val committed = existingLocal.mapTo(hashSetOf()) { it.first }
        verifiedRemote.removeAll { it.first in committed }
        val combinedAuth = authenticateRecords(existingLocal + verifiedRemote, rootKey, vaultId, generation)
        val reconstructed = evaluateHistory(combinedAuth, vaultId, generation)

        if (reconstructed.missingParentHex != null) {
            logs.add("[3/4] ✗ [core/sync] MissingParent(${reconstructed.missingParentHex}) → 已暂停同步，保留本机副本")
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
            logs.add("[3/4] [core/sync] 历史校验通过（SingleHead，${reconstructed.items.size} 条账号无冲突）")
        } else {
            logs.add("[3/4] [core/sync] PreserveBranches：保留 ${reconstructed.conflicts.size} 处并发分支冲突，等待手动双父合并")
        }

        var checkpointVerified = false
        val updatedState = if (channel == SyncChannelKind.PEER_DIRECT) {
            checkpointVerified = checkpointVerifier?.invoke(reconstructed.headRevisionHexes) ?: false
            if (checkpointVerified) {
                logs.add("[4/4] ✓ 直连检查点核对一致，状态已升级为「已与对端直连核验」")
                syncState.copy(lastVerifiedHeadHexes = reconstructed.headRevisionHexes)
            } else {
                logs.add("[4/4] ⚠ 对端检查点存在差异，等待再次同步核对")
                syncState
            }
        } else {
            logs.add("[4/4] ✓ 自建中心同步完成（诚实标注为「未独立核验」，请定期与可信设备直连核对）")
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
            logLines = logs
        )
        return summary to reconstructed
    }

    // Swift's default Date encoding uses seconds since 2001-01-01. Normalize
    // before Gson constructs LoginItem, whose non-null fields have no JVM defaults.
    internal fun decodeItem(plaintext: ByteArray): LoginItem {
        val json = JsonParser.parseString(plaintext.toString(Charsets.UTF_8)).asJsonObject
        for (field in listOf("updatedAt", "lastUsedAt")) {
            if (!json.has(field + "Ms") && json.has(field)) {
                val seconds = json.get(field).asDouble
                json.addProperty(field + "Ms", (seconds * 1000).roundToLong() + 978307200000L)
            }
        }
        val item = gson.fromJson(json, LoginItem::class.java)
        // UUID strings written by Swift are upper case. A later edit must remain
        // in the same history even when its author changes platforms.
        return item.normalized().copy(id = item.id.lowercase())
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
                throw TransportException("本机密文内容摘要不匹配")
            }
            val decoded = decodeItem(opened.plaintext)
            val revB64 = java.util.Base64.getEncoder().encodeToString(opened.revisionId)
            val normalized = decoded.copy(objectIDHex = objHex, revisionIDBase64 = revB64)
            byRevHex[opened.revisionId.toHexLower()] = AuthenticatedRecord(
                objectIdHex = objHex,
                sealedBytes = bytes,
                item = normalized,
                revisionId = opened.revisionId,
                parents = opened.parents
            )
        }
        return byRevHex.values.toList()
    }

    private fun evaluateHistory(
        records: List<AuthenticatedRecord>,
        vaultId: ByteArray,
        generation: Int
    ): ReconstructedVaultState {
        val scope = RustCryptoCore.computeSyncScope(vaultId, generation)
        val grouped = records.groupBy { it.item.id }

        val resolvedItems = mutableListOf<LoginItem>()
        val conflicts = mutableListOf<ConflictBranch>()
        val allHeads = mutableListOf<String>()

        for ((itemId, itemRecs) in grouped) {
            val byRevHex = itemRecs.associateBy { it.revisionId.toHexLower() }

            // Check missing parent references upfront.
            for (rec in itemRecs) {
                for (p in rec.parents) {
                    if (!byRevHex.containsKey(p.toHexLower())) {
                        return ReconstructedVaultState(
                            emptyList(), emptyList(), emptyList(),
                            "rev_" + p.take(4).toByteArray().toHexLower()
                        )
                    }
                }
            }

            val roots = itemRecs.filter { it.parents.isEmpty() }.sortedBy { it.revisionId.toHexLower() }
            val genesis = roots.firstOrNull() ?: run {
                val missing = itemRecs.firstOrNull()?.parents?.firstOrNull()
                if (missing != null) {
                    return ReconstructedVaultState(
                        emptyList(), emptyList(), emptyList(),
                        "rev_" + missing.take(4).toByteArray().toHexLower()
                    )
                }
                return@run null
            } ?: continue

            val headHexes = mutableListOf<String>()
            RustSyncHistory(scope, genesis.revisionId).use { history ->
                val observed = mutableSetOf(genesis.revisionId.toHexLower())
                val extraRoots = mutableListOf<AuthenticatedRecord>()
                var remaining = itemRecs.filter { it.revisionId.toHexLower() != genesis.revisionId.toHexLower() }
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
                                return ReconstructedVaultState(
                                    emptyList(), emptyList(), emptyList(),
                                    "rev_" + e.missingParentId.take(4).toByteArray().toHexLower()
                                )
                            }
                        } else {
                            nextRemaining.add(rec)
                        }
                    }
                    if (!progressed) {
                        val missing = nextRemaining.firstOrNull()?.parents?.firstOrNull { !observed.contains(it.toHexLower()) }
                        if (missing != null) {
                            return ReconstructedVaultState(
                                emptyList(), emptyList(), emptyList(),
                                "rev_" + missing.take(4).toByteArray().toHexLower()
                            )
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

            allHeads.addAll(headHexes)
            val headItems = headHexes.mapNotNull { byRevHex[it]?.item }
                .sortedWith(compareByDescending<LoginItem> { it.updatedAtMs }.thenBy { it.revisionID.toHexLower() })

            headItems.firstOrNull()?.let { resolvedItems.add(it) }
            if (headItems.size > 1) {
                conflicts.add(ConflictBranch(itemId, headItems[0].title, headItems[0].domain, headItems))
            }
        }

        return ReconstructedVaultState(
            items = resolvedItems.sortedByDescending { it.lastUsedAtMs },
            conflicts = conflicts.sortedBy { it.itemTitle.lowercase() },
            headRevisionHexes = allHeads.sorted(),
            missingParentHex = null
        )
    }
}
