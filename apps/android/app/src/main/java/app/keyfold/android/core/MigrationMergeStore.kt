package app.keyfold.android.core

import com.google.gson.Gson
import com.google.gson.GsonBuilder
import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.util.UUID

// Committing a migration preview is decided by the Rust core (`core/migration/src/merge`).
// This file holds the two things the core cannot do itself: perform its operations against the
// Android vault, and turn its outcome into the report the screens show.
//
// Every JSON text in here carries passwords and passkey private keys. None of it may be logged,
// stored outside the sealed vault records, or copied into an exception message.

/** Name of the vault the engine asks for when the identity has none. */
private const val DEFAULT_VAULT_NAME = "Personal"

/** Label of the field that holds an imported item's own one-time code. */
private const val OTP_FIELD_LABEL = "OTP"

/** Name of an imported item that has neither a title nor an address. */
private const val DEFAULT_ITEM_TITLE = "Imported Item"

private const val MAX_REPORTED_ERRORS = 10

private const val VAULT_LOCKED = "Vault is locked"
private const val SESSION_CHANGED = "Session locked or switched"

/** Same wording the vault uses when it refuses a write for a session that has ended. */
private const val WRITES_ABORTED = "会话已切换或已锁定，已中止剩余迁移写入"

// Stable refusal codes of the core (`merge/store.rs`, `merge/session.rs`).
private const val ERR_TARGET_MISSING = "merge.target_missing"
private const val ERR_TARGET_CHANGED = "merge.target_changed"
private const val ERR_STORE_UNREADABLE = "merge.store_unreadable"
private const val ERR_SESSION_CLOSED = "merge.session_closed"
private const val ERR_PASSKEY_CONFLICT = "merge.passkey_conflict"
private const val ERR_DAMAGED_SOURCE_ITEM = "merge.damaged_source_item"

/** HTML escaping is off so the text sent to the core is plain JSON; nulls are left out. */
private val mergeGson: Gson = GsonBuilder().disableHtmlEscaping().create()

/** The core's refusal codes and the shared text each one is shown as. */
private val MERGE_ERROR_KEYS = listOf(
    ERR_TARGET_CHANGED to "migrate.errTargetChanged",
    ERR_TARGET_MISSING to "migrate.errTargetMissing",
    ERR_STORE_UNREADABLE to "migrate.errStoreUnreadable",
    ERR_SESSION_CLOSED to "migrate.errSessionClosed",
    ERR_PASSKEY_CONFLICT to "migrate.errPasskeyConflict",
    ERR_DAMAGED_SOURCE_ITEM to "migrate.errDamagedSourceItem",
)

/** The core's refusal codes in the user's language. `text` looks a shared key up. */
private fun localizeMergeError(message: String, text: (String) -> String): String =
    MERGE_ERROR_KEYS.fold(message) { shown, (code, key) ->
        if (shown.contains(code)) shown.replace(code, text(key)) else shown
    }

private fun JsonObject.text(key: String): String? =
    get(key)?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString

private fun JsonObject.flag(key: String): Boolean =
    get(key)?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isBoolean }?.asBoolean ?: false

private fun JsonObject.count(key: String): Long? =
    get(key)?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isNumber }?.asLong

private fun JsonObject.child(key: String): JsonObject? = get(key)?.takeIf { it.isJsonObject }?.asJsonObject

private fun JsonObject.list(key: String): JsonArray = get(key)?.takeIf { it.isJsonArray }?.asJsonArray ?: JsonArray()

private fun accepted(fill: JsonObject.() -> Unit = {}): JsonObject =
    JsonObject().apply {
        addProperty("ok", true)
        fill()
    }

/** `fatal` tells the engine the session is gone and nothing further may be written. */
private fun refused(fatal: Boolean, message: String): JsonObject =
    JsonObject().apply {
        addProperty("ok", false)
        addProperty("fatal", fatal)
        addProperty("message", message)
    }

/** One item's contribution to the vault fingerprint (FNV-1a over id and revision). */
private fun itemMark(id: String, revision: String): Long {
    var h = -0x340d631b7bdddcdbL
    for (c in id) h = (h xor c.code.toLong()) * 0x100000001b3L
    h = (h xor 0x1F) * 0x100000001b3L
    for (c in revision) h = (h xor c.code.toLong()) * 0x100000001b3L
    return h
}

/** The vault list's fingerprint: which vaults there are, their names, and which one is the default. */
private fun vaultsMark(vaults: List<VaultRecord>): Long =
    vaults.fold(0L) { acc, v ->
        var h = itemMark(v.id, v.revisionIDBase64)
        h = (h xor 0x1F) * 0x100000001b3L
        h = (h xor (if (v.isDefault) 1L else 0L)) * 0x100000001b3L
        h = (h xor 0x1F) * 0x100000001b3L
        for (c in v.name) h = (h xor c.code.toLong()) * 0x100000001b3L
        acc + h
    }

private fun LoginItem.isActive(): Boolean = !isDeleted && !isArchived

/**
 * The Android vault as the core merge engine uses it (`MergeStore` in `merge/store.rs`).
 *
 * It answers one operation at a time and decides nothing: which item to write, where, and with
 * what content all come from the engine. Its own duties are the ones only the platform can
 * carry out: keep the commit inside one unlocked session, refuse a write whose target moved on,
 * and tell the engine when the vault changed behind its back.
 *
 * A running commit has the vault to itself (`VaultController.beginImport`), so nothing should
 * change behind its back any more. The revision checks and the checkpoint remain as a safeguard.
 */
internal class VaultMergeStore(
    private val controller: VaultController,
    /** Session this commit is bound to. A lock or identity switch ends the commit. */
    private val sessionEpoch: Long,
    /**
     * What `VaultController.beginImport` handed the running commit. The vault takes no other
     * writes while the commit runs, and this is how it tells the commit's own.
     */
    private val importToken: Any? = null
) {
    /** Item records written with a deferred refresh; the caller refreshes once at the end. */
    var deferredWrites: Int = 0
        private set

    /** Order-independent digest of the active item revisions as this commit last read or wrote them. */
    private var fingerprint = 0L

    /**
     * Controller item-state generation when [fingerprint] was last synced, or `-1L` when a
     * foreign rebuild invalidated it and the next checkpoint must recompute revisions (`F927`).
     */
    private var fingerprintGeneration = -1L

    /** [vaultsMark] of the vault list as this commit last read or wrote it. */
    private var vaultFingerprint = 0L

    /**
     * The vault list [vaultFingerprint] describes, or null when it has to be compared again.
     * The controller replaces the list on every vault state rebuild (`F861`).
     */
    private var vaultFingerprintSource: List<VaultRecord>? = null

    /** Conflict membership for the snapshot most recently loaded by this merge. */
    private var conflictedIds: Set<String> = emptySet()

    /** Performs one engine operation and returns its reply. Never throws. */
    fun perform(op: JsonObject): JsonObject =
        try {
            when (op.text("op")) {
                "load" -> load()
                "checkpoint" -> checkpoint(op)
                "createVault" -> createVault(op)
                "saveItem" -> saveItem(op)
                "setFavorite" -> setFavorite(op)
                // An operation this build does not know: stop instead of guessing.
                else -> refused(fatal = true, ERR_STORE_UNREADABLE)
            }
        } catch (e: VaultActionException) {
            refused(fatal = e.kind == VaultActionException.Kind.LOCKED, e.message)
        } catch (e: Throwable) {
            refused(fatal = false, e.message ?: e::class.java.simpleName)
        }

    private fun sessionGone(): String? =
        when {
            !controller.uiState.value.isUnlocked -> VAULT_LOCKED
            controller.currentSessionEpoch() != sessionEpoch -> SESSION_CHANGED
            else -> null
        }

    private fun rememberItems(items: List<LoginItem>, generation: Long) {
        fingerprintGeneration = generation
        fingerprint = items.filter { it.isActive() }.fold(0L) { acc, i -> acc + itemMark(i.id, i.revisionIDBase64) }
    }

    private fun rememberVaults(vaults: List<VaultRecord>) {
        vaultFingerprintSource = vaults
        vaultFingerprint = vaultsMark(vaults)
    }

    /**
     * Folds one of this commit's own writes into the fingerprint, so it is not seen as foreign.
     * [beforeGeneration] is the controller's item generation when the write ran.
     */
    private fun recordOwnWrite(beforeGeneration: Long, replaced: LoginItem?, saved: LoginItem) {
        deferredWrites += 1
        if (replaced != null) fingerprint -= itemMark(replaced.id, replaced.revisionIDBase64)
        fingerprint += itemMark(saved.id, saved.revisionIDBase64)
        // Keep the fast path only when no foreign rebuild happened before our own write. Had a
        // foreign rebuild already incremented the generation, keep it dirty so the next checkpoint
        // still compares revisions against the rebuilt state.
        fingerprintGeneration = if (beforeGeneration == fingerprintGeneration) {
            controller.currentItemsGenerationForImport()
        } else {
            -1L
        }
    }

    @Suppress("USELESS_ELVIS")
    private fun hasConcurrentHeads(item: LoginItem): Boolean =
        (item.headRevisionIDsBase64 ?: emptyList()).size > 1 ||
            item.id in conflictedIds

    /** A stored item in the engine's form, with its passkey private keys. */
    @Suppress("USELESS_ELVIS")
    private fun itemJson(stored: LoginItem): JsonObject {
        val item = controller.rehydratePasskeys(stored)
        return JsonObject().apply {
            addProperty("id", item.id)
            addProperty("vaultId", item.vaultId)
            addProperty("itemKind", item.resolvedItemKind.raw)
            addProperty("title", item.title)
            add("domains", mergeGson.toJsonTree(item.resolvedDomains))
            addProperty("username", item.username)
            addProperty("password", item.password)
            addProperty("notes", item.notes)
            add("devMeta", mergeGson.toJsonTree(item.resolvedDevMeta))
            addProperty("isFavorite", item.isFavorite)
            add("sections", mergeGson.toJsonTree(item.sections ?: emptyList<FieldSection>()))
            add("passkeys", mergeGson.toJsonTree(item.resolvedPasskeys))
            addProperty("revision", item.revisionIDBase64)
            addProperty("inConflict", hasConcurrentHeads(item))
        }
    }

    @Suppress("USELESS_ELVIS")
    private fun vaultJson(vault: VaultRecord): JsonObject =
        JsonObject().apply {
            addProperty("id", vault.id)
            addProperty("name", vault.name)
            addProperty("notes", vault.notes)
            addProperty("isDeleted", vault.isDeleted)
            addProperty("isDefault", vault.isDefault)
            addProperty("inConflict", (vault.headRevisionIDs ?: emptyList()).size > 1)
        }

    private fun load(): JsonObject =
        synchronized(controller) {
            sessionGone()?.let { return refused(fatal = true, it) }
            // Duplicates and skips are decided on this state, so it must be complete and current.
            try {
                controller.syncFromSharedStorageIfChangedStrict()
            } catch (e: Throwable) {
                return refused(fatal = false, e.message ?: "Shared storage incomplete")
            }
            sessionGone()?.let { return refused(fatal = true, it) }
            val state = controller.uiState.value
            val currentItems = controller.currentItemsForImport()
            conflictedIds = state.conflicts.mapTo(HashSet(state.conflicts.size)) { it.id }
            val defaultVaultId = state.defaultVault?.id
            val vaults = JsonArray()
            state.vaults.forEach { vaults.add(vaultJson(it)) }
            val items = JsonArray()
            currentItems.filter { it.isActive() }.forEach { items.add(itemJson(it)) }
            rememberItems(currentItems, controller.currentItemsGenerationForImport())
            rememberVaults(state.vaults)
            accepted {
                add(
                    "state",
                    JsonObject().apply {
                        add("vaults", vaults)
                        if (defaultVaultId != null) addProperty("defaultVaultId", defaultVaultId)
                        add("items", items)
                        // Always sent, also when empty: the core does not read a state without it.
                        add("setAsidePasskeys", mergeGson.toJsonTree(controller.setAsidePasskeysForMerge()))
                    }
                )
            }
        }

    private fun checkpoint(op: JsonObject): JsonObject =
        synchronized(controller) {
            if (sessionGone() != null) {
                val remaining = ((op.count("total") ?: 0L) - (op.count("done") ?: 0L)).coerceAtLeast(0L)
                return refused(fatal = true, "$SESSION_CHANGED; aborted remaining $remaining items")
            }
            val state = controller.uiState.value
            val vaultsChanged = if (state.vaults === vaultFingerprintSource) {
                false
            } else {
                val expectedVaults = vaultFingerprint
                rememberVaults(state.vaults)
                vaultFingerprint != expectedVaults
            }
            val currentGen = controller.currentItemsGenerationForImport()
            if (currentGen == fingerprintGeneration) return accepted { addProperty("changed", vaultsChanged) }
            // The list was rebuilt externally. Only a different set of revisions means a foreign change.
            val expected = fingerprint
            rememberItems(controller.currentItemsForImport(), currentGen)
            accepted { addProperty("changed", vaultsChanged || fingerprint != expected) }
        }

    private fun createVault(op: JsonObject): JsonObject {
        val icon = when (op.text("iconKey")) {
            "work" -> VaultIcon.WORK
            "server" -> VaultIcon.SERVER
            "house" -> VaultIcon.HOUSE
            "creditCard" -> VaultIcon.CREDIT_CARD
            "user" -> VaultIcon.USER
            else -> VaultIcon.FOLDER
        }
        val palette = VaultColor.entries
        val color = palette[Math.floorMod(op.count("paletteIndex") ?: 0L, palette.size.toLong()).toInt()]
        return synchronized(controller) {
            val beforeVaults = controller.uiState.value.vaults
            val vaultsWereKnown = beforeVaults === vaultFingerprintSource || vaultsMark(beforeVaults) == vaultFingerprint
            val created = controller.createVault(
                name = op.text("name").orEmpty(),
                icon = icon,
                color = color,
                notes = op.text("notes").orEmpty(),
                markAsDefault = op.flag("markAsDefault"),
                expectedSessionEpoch = sessionEpoch,
                importToken = importToken
            )
            // The commit's own vault is not a foreign change. A list that had already moved on
            // is not taken over, so the next checkpoint still reports it.
            if (vaultsWereKnown) {
                rememberVaults(controller.uiState.value.vaults)
            } else {
                vaultFingerprintSource = null
            }
            accepted { add("vault", vaultJson(created)) }
        }
    }

    /** The content of a `saveItem` operation, read without ever quoting it in an error. */
    private class ItemContent(json: JsonObject) {
        val vaultId: String? = json.text("vaultId")?.takeIf { it.isNotBlank() }
        val kind: VaultItemKind = VaultItemKind.fromRaw(json.text("itemKind"))
        val title: String = json.text("title").orEmpty()
        val domains: List<String> = json.list("domains").mapNotNull { d ->
            d.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString
        }
        val username: String = json.text("username").orEmpty()
        val password: String = json.text("password").orEmpty()
        val notes: String = json.text("notes").orEmpty()
        val devMeta: DevCredentialMeta =
            (json.child("devMeta")?.let { mergeGson.fromJson(it, DevCredentialMeta::class.java) } ?: DevCredentialMeta()).safe()
        val isFavorite: Boolean = json.flag("isFavorite")
        val sections: List<FieldSection> = json.list("sections").mapNotNull { s ->
            val sec = s.takeIf { it.isJsonObject }?.asJsonObject ?: return@mapNotNull null
            FieldSection(
                id = sec.text("id")?.takeIf { it.isNotBlank() } ?: UUID.randomUUID().toString().lowercase(),
                name = sec.text("name").orEmpty(),
                fields = sec.list("fields").mapNotNull { f ->
                    val field = f.takeIf { it.isJsonObject }?.asJsonObject ?: return@mapNotNull null
                    ExtraField(
                        id = field.text("id")?.takeIf { it.isNotBlank() } ?: UUID.randomUUID().toString().lowercase(),
                        type = when (field.text("type")) {
                            "question" -> ExtraFieldType.QUESTION
                            "password" -> ExtraFieldType.PASSWORD
                            "otp" -> ExtraFieldType.OTP
                            "url" -> ExtraFieldType.URL
                            "email" -> ExtraFieldType.EMAIL
                            "tel" -> ExtraFieldType.TEL
                            "address" -> ExtraFieldType.ADDRESS
                            else -> ExtraFieldType.TEXT
                        },
                        label = field.text("label").orEmpty(),
                        value = field.text("value").orEmpty(),
                        region = field.text("region").orEmpty(),
                        postal = field.text("postal").orEmpty()
                    )
                }
            )
        }
        val passkeys: List<PasskeyRecord> = json.list("passkeys").map { pk ->
            mergeGson.fromJson(pk, PasskeyRecord::class.java).safe()
        }
    }

    private fun saveItem(op: JsonObject): JsonObject {
        val existingId = op.text("existingId")
        val expectedRevision = op.text("expectedRevision")
        val content = try {
            ItemContent(op.child("item") ?: return refused(fatal = false, ERR_STORE_UNREADABLE))
        } catch (_: Throwable) {
            // Parser messages can quote the text they choked on; keep them out of the report.
            return refused(fatal = false, ERR_STORE_UNREADABLE)
        }
        // `saveLoginItem` does not take the controller monitor for its whole run. Holding it here
        // keeps the revision check and the write one step, as the engine's contract requires.
        return synchronized(controller) {
            // Checked first: after a lock the vault is empty, which must not read as "item gone".
            if (sessionGone() != null) return refused(fatal = true, WRITES_ABORTED)
            val beforeGen = controller.currentItemsGenerationForImport()
            val stored = existingId?.let { id -> controller.currentActiveItemByIdForImport(id) }
            if (existingId != null && (stored == null || stored.revisionIDBase64 != expectedRevision)) {
                return accepted { addProperty("stale", true) }
            }
            val saved = try {
                controller.saveLoginItem(
                    existingId = stored?.id,
                    vaultId = content.vaultId ?: stored?.vaultId,
                    itemKind = content.kind,
                    title = content.title,
                    domains = content.domains,
                    username = content.username,
                    password = content.password,
                    notes = content.notes,
                    devMeta = content.devMeta,
                    sections = content.sections,
                    passkeys = if (content.kind == VaultItemKind.LOGIN) content.passkeys else emptyList(),
                    // A star is only ever added; without one the vault keeps or derives its own.
                    isFavoriteOverride = if (content.isFavorite) true else null,
                    deferRefresh = true,
                    expectedSessionEpoch = sessionEpoch,
                    mergeExistingPasskeys = false,
                    expectedBaseRevisionBase64 = stored?.revisionIDBase64,
                    skipPreSync = true,
                    allowDuplicateUsername = op.flag("allowDuplicateUsername"),
                    importToken = importToken
                )
            } catch (e: VaultActionException) {
                if (e.kind == VaultActionException.Kind.CONCURRENT_MODIFICATION) {
                    return accepted { addProperty("stale", true) }
                }
                throw e
            }
            recordOwnWrite(beforeGen, stored, saved)
            accepted { add("item", itemJson(saved)) }
        }
    }

    private fun setFavorite(op: JsonObject): JsonObject =
        synchronized(controller) {
            if (sessionGone() != null) return refused(fatal = true, WRITES_ABORTED)
            val itemId = op.text("itemId")
            val beforeGen = controller.currentItemsGenerationForImport()
            val stored = itemId?.let { controller.currentActiveItemByIdForImport(it) }
                ?: return refused(fatal = false, ERR_TARGET_MISSING)
            if (stored.isFavorite) return accepted { add("item", itemJson(stored)) }
            val live = controller.rehydratePasskeys(stored)
            // Android has no per-item favorite call; the item is saved again as it is, starred.
            val saved = controller.saveLoginItem(
                existingId = live.id,
                vaultId = live.vaultId,
                itemKind = live.resolvedItemKind,
                title = live.title,
                domains = live.resolvedDomains,
                username = live.username,
                password = live.password,
                notes = live.notes,
                devMeta = live.resolvedDevMeta,
                sections = live.sections,
                passkeys = live.resolvedPasskeys,
                isFavoriteOverride = true,
                deferRefresh = true,
                expectedSessionEpoch = sessionEpoch,
                mergeExistingPasskeys = false,
                expectedBaseRevisionBase64 = live.revisionIDBase64,
                skipPreSync = true,
                // The account already exists under this name; starring it creates no duplicate.
                allowDuplicateUsername = true,
                importToken = importToken
            )
            recordOwnWrite(beforeGen, stored, saved)
            accepted { add("item", itemJson(saved)) }
        }
}

/**
 * Runs one commit in the core merge engine against this vault and reports what it did.
 *
 * The commit is exclusive: from here until it returns, however it ends, the identity's vault
 * takes writes from this commit only. Edits and a second commit are refused with `migrate.busy`,
 * and sync waits until the commit is over. Locking and switching identity are never held up;
 * they end the commit, as before.
 *
 * [afterOperation] is a test seam. It runs after each store operation, outside the controller's
 * monitor, with the operation's name.
 */
internal fun VaultController.commitMigrationThroughCore(
    preview: MigrationPreviewDTO,
    dedupPolicy: String,
    preserveSourceVaults: Boolean,
    targetVaultId: String?,
    expectedSessionEpoch: Long?,
    afterOperation: ((String) -> Unit)? = null
): MigrationCommitReport {
    fun nothingWritten(reason: String) = MigrationCommitReport(0, 0, 0, preview.items.size, 0, listOf(reason))

    if (!uiState.value.isUnlocked) return nothingWritten(VAULT_LOCKED)
    if (expectedSessionEpoch != null && currentSessionEpoch() != expectedSessionEpoch) {
        return nothingWritten(SESSION_CHANGED)
    }
    val lockedSessionEpoch = expectedSessionEpoch ?: currentSessionEpoch()
    val lockedProfileId = currentProfileIdForSession(lockedSessionEpoch)

    val importToken = try {
        beginImport(lockedSessionEpoch)
    } catch (e: VaultActionException) {
        return nothingWritten(e.message)
    }
    try {
        return driveMergeEngine(
            preview, dedupPolicy, preserveSourceVaults, targetVaultId, lockedSessionEpoch, lockedProfileId, importToken, afterOperation
        )
    } finally {
        endImport(importToken)
    }
}

/**
 * The engine names an operation, [VaultMergeStore] performs it, the reply goes back, until the
 * engine answers `done` or `failed`. A lock or identity switch makes the store refuse fatally,
 * which stops the engine before its next write.
 */
private fun VaultController.driveMergeEngine(
    preview: MigrationPreviewDTO,
    dedupPolicy: String,
    preserveSourceVaults: Boolean,
    targetVaultId: String?,
    lockedSessionEpoch: Long,
    lockedProfileId: String?,
    importToken: Any,
    afterOperation: ((String) -> Unit)?
): MigrationCommitReport {
    val total = preview.items.size
    val summary = preview.summary
    val request = JsonObject().apply {
        // The full preview, passkey private keys included: never the redacted UI projection.
        add("items", mergeGson.toJsonTree(preview.items))
        addProperty("dedupPolicy", dedupPolicy)
        // "single" sends every item to the chosen vault. "preserve" keeps the source vaults and
        // sends only the items without one there.
        addProperty("vaultMode", if (preserveSourceVaults) "preserve" else "single")
        if (targetVaultId != null) addProperty("targetVaultId", targetVaultId)
        add("vaultNotes", mergeGson.toJsonTree(summary.safeVaultNotes))
        addProperty("defaultVaultName", DEFAULT_VAULT_NAME)
        addProperty("otpFieldLabel", OTP_FIELD_LABEL)
        addProperty("defaultItemTitle", DEFAULT_ITEM_TITLE)
    }

    val store = VaultMergeStore(controller = this, sessionEpoch = lockedSessionEpoch, importToken = importToken)
    val handle = LongArray(1)
    var outcome: JsonObject? = null
    var driverFailure: String? = null
    var refreshFailed = false
    try {
        var op = JsonParser.parseString(RustCryptoCore.mergeBegin(mergeGson.toJson(request), handle)).asJsonObject
        while (true) {
            val name = op.text("op")
            if (name == "done" || name == "failed") {
                outcome = op
                break
            }
            val reply = mergeGson.toJson(store.perform(op))
            afterOperation?.invoke(name.orEmpty())
            op = JsonParser.parseString(RustCryptoCore.mergeStep(handle[0], reply)).asJsonObject
        }
    } catch (e: KeyfoldCryptoException) {
        driverFailure = "Migration engine refused the request (code ${e.code})"
    } catch (_: Throwable) {
        // A parser message could quote the operation it failed on, secrets included.
        driverFailure = "Migration engine reply could not be read"
    } finally {
        RustCryptoCore.mergeFree(handle[0])
        if (store.deferredWrites > 0) {
            try {
                finishDeferredBatchRefresh(
                    store.deferredWrites,
                    expectedSessionEpoch = lockedSessionEpoch,
                    originalProfileId = lockedProfileId
                )
            } catch (_: Throwable) {
                refreshFailed = true
            }
        } else {
            finishDeferredBatchRefresh(0, expectedSessionEpoch = lockedSessionEpoch)
        }
    }

    val counts = outcome?.child("report")
    fun counted(key: String): Int = (counts?.count(key) ?: 0L).coerceIn(0L, Int.MAX_VALUE.toLong()).toInt()
    // The core's count already includes the items a stopped commit never reached. Without a
    // report the commit never started, so nothing was written and every item failed.
    val failed = if (counts != null) counted("failedCount") else total
    val errors = (counts?.list("errors") ?: JsonArray())
        .mapNotNull { e -> e.takeIf { it.isJsonPrimitive }?.asString }
        .map { localizeMergeError(it, ::localizedText) }
        .take(MAX_REPORTED_ERRORS)
        .toMutableList()
    fun addError(message: String) {
        if (errors.size < MAX_REPORTED_ERRORS) errors.add(message)
    }

    val finished = outcome?.text("op") == "done"
    if (!finished) {
        // The commit stopped early. What was stored stays stored and is counted above.
        addError(driverFailure ?: localizeMergeError(outcome?.text("message") ?: ERR_SESSION_CLOSED, ::localizedText))
    }
    // A refresh error is not another failed item. Keep the core's persisted counts.
    if (refreshFailed) {
        if (errors.size >= MAX_REPORTED_ERRORS) errors.removeAt(errors.lastIndex)
        errors.add(0, localizedText("migrate.errStoreUnreadable"))
    }
    return MigrationCommitReport(
        importedCount = counted("importedCount"),
        updatedCount = counted("updatedCount"),
        skippedCount = counted("skippedCount"),
        failedCount = failed,
        createdVaultsCount = counted("createdVaultsCount"),
        refreshFailed = refreshFailed,
        errors = errors
    )
}
