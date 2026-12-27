package app.keyfold.android.core

import android.app.Activity
import android.content.Context
import android.os.Build
import com.google.gson.Gson
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.util.Arrays
import java.util.Base64
import java.util.UUID

data class VaultUiState(
    val profiles: List<IdentityProfile> = emptyList(),
    val selectedProfileId: String? = null,
    val isUnlocked: Boolean = false,
    val isBusy: Boolean = false,
    val isSyncing: Boolean = false,
    val vaults: List<VaultRecord> = emptyList(),
    val selectedVaultId: String? = null,
    val items: List<LoginItem> = emptyList(),
    val archivedItems: List<LoginItem> = emptyList(),
    val deletedItems: List<LoginItem> = emptyList(),
    val conflicts: List<ConflictBranch> = emptyList(),
    val lastErrorMessage: String? = null,
    val syncActivityLog: List<String> = emptyList(),
    val isPrivacyShieldActive: Boolean = false,
    val lanListeningPort: Int? = null,
    val activePairingOffer: PairingOfferDTO? = null,
    val activePairingFingerprint: String? = null,
    val pairingCode: String? = null,
    val lastPairedNotice: String? = null,
    val lockedSyncNotice: String? = null,
    /** True while a migration import has the vault to itself; the app covers its screen meanwhile. */
    val isImportInProgress: Boolean = false,
    /** Grows when a backup is saved, so that open screens read its time again. */
    val backupsSaved: Int = 0
) {
    val activeProfile: IdentityProfile?
        get() = profiles.firstOrNull { it.id == selectedProfileId } ?: profiles.firstOrNull()

    val defaultVault: VaultRecord?
        get() = vaults.firstOrNull { it.isDefault } ?: vaults.firstOrNull()

    val activeVault: VaultRecord?
        get() = selectedVaultId?.let { id -> vaults.firstOrNull { it.id == id } }
}

/**
 * Top-level multi-identity vault controller bridging Jetpack Compose screens to the shared Rust
 * `keyfold-crypto` + `keyfold-sync` core, Android Keystore, and zero-plaintext local storage.
 */
class VaultController(
    private val secretStore: SecretKeyStore,
    private val storage: EncryptedVaultStorage,
    private val appContext: Context? = null,
    private val deviceDisplayNameOverride: String? = null
) {
    private val gson = Gson()
    private val _uiState = MutableStateFlow(VaultUiState())
    val uiState: StateFlow<VaultUiState> = _uiState.asStateFlow()

    val nsdLocator: NsdPeerLocator = NsdPeerLocator(appContext)
    val pairingLocator = NsdPeerLocator(appContext)
    private val manualPeers = MutableStateFlow<List<DiscoveredLanPeer>>(emptyList())
    private var automaticLan: LanAutoSync? = null
    private val syncMutex = Mutex()

    private var catalogError: Exception? = null
    @Volatile private var passwordVerifiedAt = 0L
    internal val canConfigureQuickUnlock get() = passwordVerifiedAt > 0L
    /** The password typed for this session would not be accepted as a new one. Memory only. */
    @Volatile private var typedPasswordIsWeak = false
    internal val shouldReplaceMasterPassword get() = passwordVerifiedAt > 0L && typedPasswordIsWeak

    private fun requireStrongPassword(password: String, identityName: String) {
        val found = RustCryptoCore.assessMasterPassword(password, identityName)
        if (found.isAccepted) return
        val reason = if (found.missing > 0) "masterPassword.tooShort" else "masterPassword.guessable"
        throw VaultActionException(VaultActionException.Kind.WEAK_MASTER_PASSWORD, localizedText(reason))
    }
    internal fun deviceUnlock(profile: IdentityProfile): DeviceUnlock? =
        appContext?.let { DeviceUnlock(it, profile.spaceIDString) }

    @Volatile private var activeRootKey: MutableSecretBox? = null

    @Synchronized private fun lanIdentities(): List<LanIdentity> {
        val state = _uiState.value
        if (state.isUnlocked) {
            val profile = state.activeProfile ?: return emptyList()
            val id = LanIdentity.from(profile, isLocked = false) ?: return emptyList()
            return if (id.contacts.isEmpty()) emptyList() else listOf(id)
        }
        return state.profiles.mapNotNull { profile ->
            if (!profile.syncWhileLocked) return@mapNotNull null
            val id = LanIdentity.from(profile, isLocked = true) ?: return@mapNotNull null
            if (id.contacts.isEmpty()) null else id
        }
    }

    @Synchronized private fun lanIdentity(): LanIdentity? {
        val state = _uiState.value
        val profile = state.activeProfile ?: return null
        if (!state.isUnlocked) return null
        return LanIdentity.from(profile, isLocked = false)
    }

    private fun advertisement(): String? {
        val state = _uiState.value
        state.activePairingOffer?.serviceName?.let { return it }
        if (state.isUnlocked) {
            return lanIdentity()?.takeIf { it.contacts.isNotEmpty() }?.tag
        }
        state.activeProfile?.takeIf { it.syncWhileLocked }?.let { active ->
            LanIdentity.from(active, isLocked = true)?.takeIf { it.contacts.isNotEmpty() }?.tag?.let { return it }
        }
        return lanIdentities().firstOrNull()?.tag
    }

    fun lanDeviceLabel(): String? = lanIdentity()?.tag?.takeLast(6)

    fun lanLabel(peer: TrustedPeer): String? =
        lanIdentity()?.peerTags?.get(peer.deviceIDHex)?.takeLast(6)

    fun pairedServiceNames(): Set<String> = lanIdentity()?.peerTags?.values?.toSet().orEmpty()

    fun recognizedPeers(candidates: List<DiscoveredLanPeer>): List<DiscoveredLanPeer> {
        val identity = lanIdentity() ?: return emptyList()
        return candidates.mapNotNull { p ->
            val link = identity.contacts[p.id] ?: return@mapNotNull null
            p.copy(displayName = link.name + " · " + p.id.takeLast(6))
        }
    }
    private var lanServer: LanPeerSyncServer? = null
    private var tagRotationJob: Job? = null

    private var expiry: Job? = null
    private val pairingLock = Any()
    private var currentPairingSession: EphemeralPairingSession? = null

    private val headsLock = Any()
    private val cachedHeadsBySpace = mutableMapOf<String, List<String>>()
    private val sessionEpoch = java.util.concurrent.atomic.AtomicLong(1L)
    /** Monotonic generation incremented whenever `_uiState.value.items` is rebuilt or replaced. */
    private var itemsStateGeneration: Long = 0L

    private class DeferredSiteFavState(
        var latestItemId: String,
        var latestUsedAtMs: Long,
        var latestFavorite: Boolean,
        var defaultFavorite: Boolean?
    )

    /**
     * In-batch index maintained during `deferRefresh = true` migration writes (`F927`/`F935`) so
     * each saved item updates in O(1) amortized time while matching `SyncEngine`'s
     * `sortedByDescending { it.lastUsedAtMs }` primary-item selection for site favorite inheritance.
     */
    internal class DeferredBatchIndex(
        val sessionEpoch: Long,
        val baseGeneration: Long,
        val baseUiItems: List<LoginItem>,
        val defaultAccountIDs: Map<String, String>
    ) {
        val items: ArrayList<LoginItem> = ArrayList(baseUiItems)
        val indexById: HashMap<String, Int> = HashMap((baseUiItems.size * 4) / 3 + 16)
        private val siteFavorites: HashMap<Pair<String, String>, DeferredSiteFavState> = HashMap()
        private val dirtySiteKeys: HashSet<Pair<String, String>> = HashSet()

        init {
            for (idx in items.indices) {
                val it = items[idx]
                indexById[it.id] = idx
                indexLoginSite(it)
            }
        }

        private fun indexLoginSite(it: LoginItem) {
            if (it.resolvedItemKind != VaultItemKind.LOGIN || it.isDeleted || it.isArchived) return
            val gk = it.groupKey
            if (gk.isEmpty()) return
            val key = it.vaultId to gk
            val existing = siteFavorites[key]
            val isDefault = defaultAccountIDs[gk] == it.id
            if (existing == null) {
                siteFavorites[key] = DeferredSiteFavState(
                    latestItemId = it.id,
                    latestUsedAtMs = it.lastUsedAtMs,
                    latestFavorite = it.isFavorite,
                    defaultFavorite = if (isDefault) it.isFavorite else null
                )
            } else {
                if (it.lastUsedAtMs > existing.latestUsedAtMs) {
                    existing.latestItemId = it.id
                    existing.latestUsedAtMs = it.lastUsedAtMs
                    existing.latestFavorite = it.isFavorite
                }
                if (isDefault) {
                    existing.defaultFavorite = it.isFavorite
                }
            }
        }

        fun findById(id: String): LoginItem? {
            val idx = indexById[id] ?: return null
            return items.getOrNull(idx)
        }

        fun isSiteFavorite(vaultId: String, groupKey: String): Boolean {
            if (groupKey.isEmpty()) return false
            val key = vaultId to groupKey
            if (dirtySiteKeys.remove(key)) {
                siteFavorites.remove(key)
                for (it in items) {
                    if (it.resolvedItemKind == VaultItemKind.LOGIN &&
                        !it.isDeleted &&
                        !it.isArchived &&
                        it.vaultId == vaultId &&
                        it.groupKey == groupKey
                    ) {
                        indexLoginSite(it)
                    }
                }
            }
            val state = siteFavorites[key] ?: return false
            return state.defaultFavorite ?: state.latestFavorite
        }

        fun recordWrite(savedItem: LoginItem) {
            val existingIdx = indexById[savedItem.id]
            val oldItem = if (existingIdx != null) items[existingIdx] else null
            if (existingIdx != null) {
                items[existingIdx] = savedItem
            } else {
                indexById[savedItem.id] = items.size
                items.add(savedItem)
            }
            if (oldItem != null && oldItem.resolvedItemKind == VaultItemKind.LOGIN && !oldItem.isDeleted && !oldItem.isArchived) {
                val oldGk = oldItem.groupKey
                if (oldGk.isNotEmpty()) {
                    val oldKey = oldItem.vaultId to oldGk
                    val newGk = if (savedItem.resolvedItemKind == VaultItemKind.LOGIN && !savedItem.isDeleted && !savedItem.isArchived) {
                        savedItem.groupKey
                    } else {
                        ""
                    }
                    if (savedItem.vaultId != oldItem.vaultId || newGk != oldGk) {
                        val oldState = siteFavorites[oldKey]
                        if (oldState != null && (oldState.latestItemId == oldItem.id || defaultAccountIDs[oldGk] == oldItem.id)) {
                            siteFavorites.remove(oldKey)
                            dirtySiteKeys.add(oldKey)
                        }
                    }
                }
            }
            if (savedItem.resolvedItemKind == VaultItemKind.LOGIN && !savedItem.isDeleted && !savedItem.isArchived) {
                val gk = savedItem.groupKey
                if (gk.isNotEmpty()) {
                    val key = savedItem.vaultId to gk
                    if (key !in dirtySiteKeys) {
                        val cur = siteFavorites[key]
                        val isDefault = defaultAccountIDs[gk] == savedItem.id
                        if (cur == null) {
                            siteFavorites[key] = DeferredSiteFavState(
                                latestItemId = savedItem.id,
                                latestUsedAtMs = savedItem.lastUsedAtMs,
                                latestFavorite = savedItem.isFavorite,
                                defaultFavorite = if (isDefault) savedItem.isFavorite else null
                            )
                        } else if (cur.latestItemId == savedItem.id && savedItem.lastUsedAtMs < cur.latestUsedAtMs) {
                            // A local overwrite can predate another device's second-most-recent account.
                            // Resolve the new leader lazily, including the explicit default if present.
                            siteFavorites.remove(key)
                            dirtySiteKeys.add(key)
                        } else {
                            if (savedItem.lastUsedAtMs >= cur.latestUsedAtMs) {
                                cur.latestItemId = savedItem.id
                                cur.latestUsedAtMs = savedItem.lastUsedAtMs
                                cur.latestFavorite = savedItem.isFavorite
                            }
                            if (isDefault) {
                                cur.defaultFavorite = savedItem.isFavorite
                            }
                        }
                    }
                }
            }
        }
    }

    private var deferredBatchIndex: DeferredBatchIndex? = null

    private fun clearDeferredBatchIndex() {
        deferredBatchIndex = null
    }

    private fun activeDeferredBatchOrNull(): DeferredBatchIndex? {
        val batch = deferredBatchIndex ?: return null
        val curItems = _uiState.value.items
        if (batch.sessionEpoch != sessionEpoch.get() ||
            batch.baseGeneration != itemsStateGeneration ||
            batch.baseUiItems !== curItems
        ) {
            deferredBatchIndex = null
            return null
        }
        return batch
    }

    private fun ensureDeferredBatchIndex(): DeferredBatchIndex {
        activeDeferredBatchOrNull()?.let { return it }
        val batch = DeferredBatchIndex(
            sessionEpoch = sessionEpoch.get(),
            baseGeneration = itemsStateGeneration,
            baseUiItems = _uiState.value.items,
            defaultAccountIDs = activeProfile?.defaultAccountIDs ?: emptyMap()
        )
        deferredBatchIndex = batch
        return batch
    }

    @Synchronized internal fun currentItemsGenerationForImport(): Long = itemsStateGeneration

    @Synchronized internal fun currentItemsForImport(): List<LoginItem> =
        activeDeferredBatchOrNull()?.items ?: _uiState.value.items

    @Synchronized internal fun currentActiveItemByIdForImport(id: String): LoginItem? {
        val item = activeDeferredBatchOrNull()?.findById(id)
            ?: _uiState.value.items.firstOrNull { it.id == id }
        return item?.takeIf { !it.isDeleted && !it.isArchived }
    }

    @Synchronized internal fun currentProfileIdForSession(expectedEpoch: Long): String? =
        if (sessionEpoch.get() == expectedEpoch && _uiState.value.isUnlocked) activeProfile?.id else null

    private data class StoredMigrationPreview(
        val epoch: Long,
        val preview: MigrationPreviewDTO
    )

    private val passkeySecretsLock = Any()
    private val unlockedPasskeySecrets = HashMap<String, Pair<String, String>>()
    private val storedMigrationPreviews = HashMap<String, StoredMigrationPreview>()

    internal fun currentSessionEpoch(): Long = sessionEpoch.get()

    private fun passkeySecretKey(
        itemId: String,
        revisionIdBase64: String,
        rpId: String,
        credentialId: String
    ): String = "${itemId.lowercase()}|$revisionIdBase64|${rpId.lowercase()}|$credentialId"

    internal fun cacheAndRedactPasskeys(item: LoginItem): LoginItem {
        val rawPasskeys = item.resolvedPasskeys
        if (rawPasskeys.isEmpty()) return item
        val revKey = item.revisionIDBase64
        val redacted = synchronized(passkeySecretsLock) {
            rawPasskeys.map { pk ->
                val safePk = pk.safe()
                val k = passkeySecretKey(item.id, revKey, safePk.rpId, safePk.credentialId)
                if (safePk.privateKeyPkcs8.isNotEmpty() || safePk.hmacSecret.isNotEmpty()) {
                    unlockedPasskeySecrets[k] = Pair(safePk.privateKeyPkcs8, safePk.hmacSecret)
                }
                safePk.copy(privateKeyPkcs8 = "", hmacSecret = "")
            }
        }
        return item.copy(passkeys = redacted)
    }

    /**
     * Rehydrates ONLY redacted UI passkey records (`privateKeyPkcs8.isEmpty()`) from the exact
     * revision-scoped secret cache (`F196`/`F199`), never attaching stale cached HMAC secrets
     * onto a newly written full passkey credential.
     */
    internal fun rehydratePasskeys(
        item: LoginItem,
        fallbackRevisionsBase64: List<String> = emptyList()
    ): LoginItem {
        val rawPasskeys = item.resolvedPasskeys
        if (rawPasskeys.isEmpty()) return item
        val candidates = listOf(item.revisionIDBase64) + fallbackRevisionsBase64
        val hydrated = synchronized(passkeySecretsLock) {
            rawPasskeys.map { pk ->
                val safePk = pk.safe()
                if (safePk.privateKeyPkcs8.isNotEmpty()) return@map safePk
                for (rev in candidates) {
                    val k = passkeySecretKey(item.id, rev, safePk.rpId, safePk.credentialId)
                    val sec = unlockedPasskeySecrets[k]
                    if (sec != null) {
                        return@map safePk.copy(
                            privateKeyPkcs8 = sec.first,
                            hmacSecret = safePk.hmacSecret.ifEmpty { sec.second }
                        )
                    }
                }
                safePk
            }
        }
        return item.copy(passkeys = hydrated)
    }

    private var lastSyncedObjectsDigest: String? = null
    private var itemHeadBranches: Map<String, List<LoginItem>> = emptyMap()

    /**
     * Detects out-of-instance writes into the shared encrypted vault directory (for example,
     * `MainActivity` deleting a passkey in split-screen while `KeyfoldPasskeyActivity` holds an
     * unlocked controller instance) and refreshes state + passkey secret cache (`F346`).
     */
    @Synchronized
    internal fun syncFromSharedStorageIfChanged() {
        runCatching { syncFromSharedStorageIfChangedStrict() }
    }

    /**
     * Strict shared-storage refresh for security-critical paths (passkey signing/mutation, export,
     * vault deletion): fails closed if disk digest or reconstruction fails OR if missing parents
     * prevented updating the in-memory snapshot to `currentDigest` (`F359`).
     */
    @Synchronized
    internal fun syncFromSharedStorageIfChangedStrict() {
        val profile = activeProfile ?: return
        if (!_uiState.value.isUnlocked) return
        val currentDigest = storage.objectsDigestStrict(profile.spaceIDString)
        val cachedDigest = synchronized(passkeySecretsLock) { lastSyncedObjectsDigest }
        if (currentDigest != cachedDigest) {
            refreshReconstructedStateIfUnlocked(allowAutoPurge = false)
            val updatedDigest = synchronized(passkeySecretsLock) { lastSyncedObjectsDigest }
            if (updatedDigest != currentDigest) {
                throw VaultActionException(
                    VaultActionException.Kind.SHARED_STORAGE_INCOMPLETE,
                    "共享存储同步尚未完整，已中止此安全操作"
                )
            }
        }
    }

    private fun installHeadBranchesAndDigest(state: ReconstructedVaultState) {
        val redactedHeadMap = LinkedHashMap<String, List<LoginItem>>()
        for ((itemId, branches) in state.itemHeadBranches) {
            redactedHeadMap[itemId] = branches.map { cacheAndRedactPasskeys(it) }
        }
        synchronized(passkeySecretsLock) {
            itemHeadBranches = redactedHeadMap
            lastSyncedObjectsDigest = state.objectsDigest.ifEmpty { null }
        }
    }

    /**
     * The passkeys of everything this identity holds outside its active items: archived items,
     * items in the trash, and every version of an item whose concurrent versions are not resolved
     * (resolving them joins the passkeys of all versions). An import is never written to any of
     * them; the core reads them so that a passkey one of them holds is not stored a second time
     * under another private key.
     */
    @Synchronized
    internal fun setAsidePasskeysForMerge(): List<PasskeyRecord> {
        val state = _uiState.value
        val headBranches = synchronized(passkeySecretsLock) { itemHeadBranches.values.flatten() }
        return (state.archivedItems + state.deletedItems + headBranches + state.conflicts.flatMap { it.branches })
            .filter { !it.isPermanentlyDeleted }
            .flatMap { rehydratePasskeys(it).resolvedPasskeys }
    }

    @Synchronized
    internal fun rehydratedActiveItemsForExport(expectedSessionEpoch: Long? = null): List<LoginItem> {
        if (!_uiState.value.isUnlocked) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "Vault is locked")
        }
        if (expectedSessionEpoch != null && sessionEpoch.get() != expectedSessionEpoch) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "Session locked or switched")
        }
        syncFromSharedStorageIfChangedStrict()
        return _uiState.value.items
            .filter { !it.isDeleted && !it.isArchived }
            .map { rehydratePasskeys(it) }
    }

    @Synchronized
    internal fun storeMigrationPreview(
        preview: MigrationPreviewDTO,
        expectedSessionEpoch: Long? = null
    ): Pair<String, MigrationPreviewDTO> {
        val epoch = sessionEpoch.get()
        if (!_uiState.value.isUnlocked || (expectedSessionEpoch != null && epoch != expectedSessionEpoch)) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "会话已切换或已锁定，请重新选择迁移文件")
        }
        val redacted = preview.redactedForUI()
        val previewId = UUID.randomUUID().toString()
        synchronized(passkeySecretsLock) {
            storedMigrationPreviews[previewId] = StoredMigrationPreview(epoch, preview)
        }
        return previewId to redacted
    }

    internal fun takeStoredMigrationPreview(previewId: String): Pair<Long, MigrationPreviewDTO>? {
        if (!_uiState.value.isUnlocked) return null
        val epoch = sessionEpoch.get()
        return synchronized(passkeySecretsLock) {
            val stored = storedMigrationPreviews.remove(previewId) ?: return@synchronized null
            if (stored.epoch != epoch) null else (stored.epoch to stored.preview)
        }
    }

    fun discardStoredMigrationPreview(previewId: String) {
        synchronized(passkeySecretsLock) {
            storedMigrationPreviews.remove(previewId)
        }
    }

    private fun clearSessionPasskeyAndPreviewStores() {
        synchronized(passkeySecretsLock) {
            unlockedPasskeySecrets.clear()
            storedMigrationPreviews.clear()
            itemHeadBranches = emptyMap()
            lastSyncedObjectsDigest = null
        }
    }

    init {
        reloadProfiles()
    }

    val activeProfile: IdentityProfile?
        get() = _uiState.value.activeProfile

    fun reloadProfiles() {
        try {
            val loaded = storage.loadProfiles(secretStore)
            catalogError = null
            _uiState.update { state ->
                state.copy(
                    profiles = loaded,
                    selectedProfileId = state.selectedProfileId ?: loaded.firstOrNull()?.id
                )
            }
        } catch (e: Exception) {
            catalogError = e
            _uiState.update { it.copy(lastErrorMessage = "无法读取本机身份目录：${e.message}") }
        }
    }

    fun clearError() {
        _uiState.update { it.copy(lastErrorMessage = null) }
    }

    fun clearPairedNotice() {
        _uiState.update { it.copy(lastPairedNotice = null) }
    }

    private val transientLockLock = Any()

    @Volatile
    private var transientAutoLockSkipDeadlineNs: Long? = null
    private var transientLockTimerJob: Job? = null

    fun setPrivacyShield(active: Boolean) {
        _uiState.update { it.copy(isPrivacyShieldActive = active) }
    }

    /**
     * Monotonic clock that ALSO advances across Android deep sleep (`elapsedRealtimeNanos`),
     * falling back to `System.nanoTime()` only on pure JVM host unit tests (`F180`).
     */
    private fun monotonicSleepAwareNanos(): Long =
        runCatching { android.os.SystemClock.elapsedRealtimeNanos() }
            .getOrElse { System.nanoTime() }

    /**
     * Briefly defers `onStop()` auto-lock when the user explicitly opens an OS system dialog
     * (MediaProjection screen-window chooser, Photo Picker, or SAF Document Picker).
     * Uses a sleep-aware monotonic clock (`elapsedRealtimeNanos`) so neither backward wall-clock
     * changes nor device deep sleep can extend the unlock window past its hard deadline (`F164`/`F180`).
     */
    fun allowTransientSystemCapture(durationMs: Long = 20_000L) {
        synchronized(transientLockLock) {
            transientLockTimerJob?.cancel()
            transientLockTimerJob = null
            val clampedNs = durationMs.coerceIn(5_000L, 30_000L) * 1_000_000L
            transientAutoLockSkipDeadlineNs = monotonicSleepAwareNanos() + clampedNs
        }
    }

    fun consumeTransientSystemCaptureLockBypass(): Boolean {
        synchronized(transientLockLock) {
            val deadline = transientAutoLockSkipDeadlineNs ?: return false
            val remainingNs = deadline - monotonicSleepAwareNanos()
            if (remainingNs <= 0L) {
                transientAutoLockSkipDeadlineNs = null
                transientLockTimerJob?.cancel()
                transientLockTimerJob = null
                return false
            }
            transientLockTimerJob?.cancel()
            transientLockTimerJob = CoroutineScope(Dispatchers.Default).launch {
                while (true) {
                    val remNs = synchronized(transientLockLock) {
                        if (transientAutoLockSkipDeadlineNs != deadline) return@launch
                        deadline - monotonicSleepAwareNanos()
                    }
                    if (remNs <= 0L) break
                    delay((remNs / 1_000_000L).coerceAtLeast(1L))
                }
                val shouldLock = synchronized(transientLockLock) {
                    if (transientAutoLockSkipDeadlineNs == deadline && (deadline - monotonicSleepAwareNanos()) <= 0L) {
                        transientAutoLockSkipDeadlineNs = null
                        transientLockTimerJob = null
                        true
                    } else {
                        false
                    }
                }
                if (shouldLock) {
                    setPrivacyShield(true)
                    lockCurrentSession()
                }
            }
            return true
        }
    }

    fun onForegroundResumeFromTransientCapture() {
        val expired = synchronized(transientLockLock) {
            transientLockTimerJob?.cancel()
            transientLockTimerJob = null
            val deadline = transientAutoLockSkipDeadlineNs
            transientAutoLockSkipDeadlineNs = null
            deadline != null && (deadline - monotonicSleepAwareNanos()) <= 0L
        }
        if (expired) {
            lockCurrentSession()
        }
        // Activity is now back in the foreground (`F632`): ALWAYS clear the privacy shield AFTER
        // completing any expired-session lock so the locked Master Password screen is usable
        // rather than trapping the user behind `PrivacyShieldOverlay`!
        setPrivacyShield(false)
    }

    fun clearTransientSystemCaptureLockBypass() {
        synchronized(transientLockLock) {
            transientLockTimerJob?.cancel()
            transientLockTimerJob = null
            transientAutoLockSkipDeadlineNs = null
        }
    }

    // MARK: - Exclusive migration import

    /** The token of one running import, and the space directory it has to itself. */
    private class ImportHold(val spaceKey: String)

    private fun importBusy() = VaultActionException(
        VaultActionException.Kind.IMPORT_IN_PROGRESS,
        KeyfoldI18n.tr(appContext, "migrate.busy")
    )

    /** A shared text in the language the user chose, for code that reports on this vault. */
    internal fun localizedText(key: String): String = KeyfoldI18n.tr(appContext, key)

    /**
     * Gives the unlocked identity's vault to one migration import. Until [endImport], sealed
     * records are stored only when they carry the returned token, and sync waits; every other
     * write is refused with `migrate.busy`. A second import is refused the same way.
     *
     * Locking never waits for the import: it ends the session as always, and the import stops
     * at its next operation.
     */
    internal fun beginImport(expectedSessionEpoch: Long): Any {
        // Under the monitor, so an edit that is half way through its records finishes first.
        val hold = synchronized(this) {
            val profile = activeProfile
            if (!_uiState.value.isUnlocked || profile == null || sessionEpoch.get() != expectedSessionEpoch) {
                throw sessionEnded()
            }
            val mine = ImportHold(storage.spaceKey(profile.spaceIDString))
            val taken = synchronized(importHolds) { importHolds.putIfAbsent(mine.spaceKey, mine) == null }
            if (!taken) throw importBusy()
            mine
        }
        _uiState.update { it.copy(isImportInProgress = true) }
        // A sync that is already running finishes first. Any sync started later waits on this
        // mutex and runs as soon as the import ends, so nothing it would bring is lost.
        try {
            while (!syncMutex.tryLock(hold)) {
                if (sessionEpoch.get() != expectedSessionEpoch) throw sessionEnded()
                Thread.sleep(20)
            }
        } catch (e: Throwable) {
            synchronized(importHolds) { importHolds.remove(hold.spaceKey, hold) }
            _uiState.update { it.copy(isImportInProgress = false) }
            throw e
        }
        return hold
    }

    /** Ends the import started by [beginImport]. Must run however the import ended. */
    internal fun endImport(importToken: Any) {
        val hold = importToken as? ImportHold ?: return
        synchronized(importHolds) { importHolds.remove(hold.spaceKey, hold) }
        _uiState.update { it.copy(isImportInProgress = false) }
        syncMutex.unlock(hold)
        // Peers whose records were turned away meanwhile are asked again.
        synchronized(this) { automaticLan?.changed() }
    }

    /**
     * The one place this controller stores a sealed record. While a migration import holds the
     * space, only that import's own writes ([importToken]) are stored; anything else is refused.
     */
    private fun storeSealedObject(bytes: ByteArray, objectIdHex: String, spaceId: String, importToken: Any? = null) {
        val stored = synchronized(importHolds) {
            val holder = importHolds[storage.spaceKey(spaceId)]
            if (holder != null && holder !== importToken) {
                false
            } else {
                storage.saveSealedObject(bytes, objectIdHex, spaceId)
                true
            }
        }
        if (!stored) throw importBusy()
    }

    // MARK: - Multi-Vault Management

    fun selectVault(vaultId: String?) {
        _uiState.update { state ->
            val valid = vaultId?.takeIf { id -> state.vaults.any { it.id == id } }
            state.copy(selectedVaultId = valid)
        }
    }

    fun vaultById(vaultId: String): VaultRecord? =
        _uiState.value.vaults.firstOrNull { it.id == vaultId }

    fun itemCountInVault(vaultId: String): Int =
        _uiState.value.items.count { it.vaultId == vaultId }

    private fun ensureDefaultVaultId(importToken: Any? = null): String {
        _uiState.value.defaultVault?.let { return it.id }
        val defaultName = KeyfoldI18n.tr(appContext, "vault.defaultName")
            .takeIf { it.isNotBlank() && it != "vault.defaultName" } ?: "个人"
        return createVault(
            name = defaultName, icon = VaultIcon.USER, color = VaultColor.INDIGO, notes = "", markAsDefault = true,
            importToken = importToken
        ).id
    }

    private fun mergeParentsForVault(vault: VaultRecord): List<ByteArray> {
        val primary = vault.revisionID
        val other = vault.headRevisionIDs.firstOrNull { !it.contentEquals(primary) }
        return if (other != null) listOf(primary, other) else listOf(primary)
    }

    @Synchronized
    private fun sealAndWriteVaultRecord(
        input: VaultRecord,
        parents: List<ByteArray>,
        importToken: Any? = null
    ): VaultRecord {
        val rootBox = activeRootKey
        val profile = activeProfile
        if (!_uiState.value.isUnlocked || rootBox == null || profile == null) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定，请先解锁")
        }
        val payload = gson.toJson(input.normalized()).toByteArray(Charsets.UTF_8)
        val sealed = rootBox.withBytes { rk ->
            RustCryptoCore.sealItemRecord(
                rootKey = rk,
                vaultId = profile.vaultID,
                generation = profile.keyGeneration,
                revisionId = input.revisionID,
                parents = parents,
                authorDeviceId = profile.localDeviceID,
                plaintext = payload
            )
        }
        storeSealedObject(sealed.sealedBytes, sealed.objectIdHex, profile.spaceIDString, importToken)
        return input.copy(objectIDHex = sealed.objectIdHex)
    }

    private fun unionPasskeyRecords(
        primary: List<PasskeyRecord>,
        branches: List<LoginItem>
    ): List<PasskeyRecord> {
        val merged = mutableListOf<PasskeyRecord>()
        val allRecords = primary + branches.flatMap { rehydratePasskeys(it).resolvedPasskeys }
        for (pk in allRecords) {
            val idx = merged.indexOfFirst {
                it.credentialId == pk.credentialId && it.rpId.equals(pk.rpId, ignoreCase = true)
            }
            if (idx >= 0) {
                val ex = merged[idx]
                val healedEx = if (ex.privateKeyPkcs8.isEmpty() && pk.privateKeyPkcs8.isNotEmpty()) {
                    ex.copy(privateKeyPkcs8 = pk.privateKeyPkcs8)
                } else {
                    ex
                }
                if (healedEx.privateKeyPkcs8 == pk.privateKeyPkcs8) {
                    val (created, lastUsed) = RustCryptoCore.completedPasskeyTimes(healedEx, pk)
                    merged[idx] = healedEx.copy(
                        hmacSecret = mergeCompatibleHmac(fallback = pk.hmacSecret, preferred = healedEx.hmacSecret),
                        userHandle = healedEx.userHandle.ifEmpty { pk.userHandle },
                        userName = healedEx.userName.ifEmpty { pk.userName },
                        userDisplayName = healedEx.userDisplayName.ifEmpty { pk.userDisplayName },
                        rpName = healedEx.rpName.ifEmpty { pk.rpName },
                        origin = healedEx.origin.ifEmpty { pk.origin },
                        createdAtMs = created,
                        lastUsedAtMs = lastUsed
                    )
                } else if (healedEx !== ex) {
                    merged[idx] = healedEx
                }
            } else {
                merged.add(pk)
            }
        }
        return merged
    }

    @Synchronized
    private fun sealAndWriteItemRecord(input: LoginItem, parents: List<ByteArray>): LoginItem {
        val rootBox = activeRootKey
        val profile = activeProfile
        if (!_uiState.value.isUnlocked || rootBox == null || profile == null) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定，请先解锁")
        }
        val parentRevB64s = parents.map { Base64.getEncoder().encodeToString(it) }
        var hydrated = rehydratePasskeys(input, fallbackRevisionsBase64 = parentRevB64s)
        // Whenever a lifecycle write (archive/unarchive/delete/restore/deleteVault) collapses
        // multiple DAG heads, losslessly union passkeys from ALL non-permanently-deleted parent
        // revisions (including concurrently deleted heads omitted from UI `conflicts`, `F214`/`F339`).
        if (!hydrated.isPermanentlyDeleted &&
            hydrated.resolvedItemKind == VaultItemKind.LOGIN &&
            parents.size >= 2
        ) {
            val allCandidateBranches = synchronized(passkeySecretsLock) {
                itemHeadBranches[hydrated.id]
            } ?: _uiState.value.conflicts.firstOrNull { it.id == hydrated.id }?.branches
            val nonPurged = allCandidateBranches?.filter { !it.isPermanentlyDeleted }.orEmpty()
            if (nonPurged.isNotEmpty()) {
                val parentSet = parentRevB64s.toSet()
                val mergedBranches = nonPurged.filter { it.revisionIDBase64 in parentSet }
                val mergedPasskeys = unionPasskeyRecords(
                    hydrated.resolvedPasskeys,
                    mergedBranches.ifEmpty { nonPurged }
                )
                hydrated = hydrated.copy(passkeys = mergedPasskeys)
            }
        }
        // Fail closed: NEVER seal a non-purged Login containing an un-rehydrated empty passkey key (`F358`).
        if (!hydrated.isPermanentlyDeleted &&
            hydrated.resolvedItemKind == VaultItemKind.LOGIN &&
            hydrated.resolvedPasskeys.any { it.privateKeyPkcs8.isBlank() }
        ) {
            throw VaultActionException(
                VaultActionException.Kind.MISSING_PASSKEY_PRIVATE_KEY,
                "通行密钥私钥未能恢复，已拒绝写入不完整记录"
            )
        }
        val payload = gson.toJson(hydrated.normalized()).toByteArray(Charsets.UTF_8)
        val sealed = rootBox.withBytes { rk ->
            RustCryptoCore.sealItemRecord(
                rootKey = rk,
                vaultId = profile.vaultID,
                generation = profile.keyGeneration,
                revisionId = hydrated.revisionID,
                parents = parents,
                authorDeviceId = profile.localDeviceID,
                plaintext = payload
            )
        }
        storeSealedObject(sealed.sealedBytes, sealed.objectIdHex, profile.spaceIDString)
        return cacheAndRedactPasskeys(hydrated.copy(objectIDHex = sealed.objectIdHex))
    }

    @Synchronized
    fun createVault(
        name: String,
        icon: VaultIcon = VaultIcon.LOCK,
        color: VaultColor = VaultColor.INDIGO,
        notes: String = "",
        markAsDefault: Boolean = false,
        expectedSessionEpoch: Long? = null,
        /** Only the running migration import has one; see [beginImport]. */
        importToken: Any? = null
    ): VaultRecord {
        val profile = activeProfile
        if (!_uiState.value.isUnlocked || profile == null) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定，请先解锁")
        }
        if (expectedSessionEpoch != null && sessionEpoch.get() != expectedSessionEpoch) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "会话已切换或已锁定，已中止剩余迁移写入")
        }
        val trimmed = name.trim()
        if (trimmed.isEmpty()) {
            throw VaultActionException(VaultActionException.Kind.EMPTY_VAULT_NAME, KeyfoldI18n.tr(appContext, "vault.errEmptyName"))
        }
        val currentVaults = _uiState.value.vaults
        val trimmedNorm = normalizeNfcLowercase(trimmed)
        if (currentVaults.any { normalizeNfcLowercase(it.name) == trimmedNorm }) {
            throw VaultActionException(VaultActionException.Kind.DUPLICATE_VAULT_NAME, KeyfoldI18n.tr(appContext, "vault.errDuplicateName"))
        }

        val now = System.currentTimeMillis()
        val enc = Base64.getEncoder()
        val shouldBeDefault = markAsDefault || currentVaults.isEmpty()
        var written = 0

        if (shouldBeDefault) {
            for (oldDef in currentVaults.filter { it.isDefault }) {
                val demoted = oldDef.copy(
                    isDefault = false,
                    updatedAtMs = now,
                    revisionIDBase64 = enc.encodeToString(RustCryptoCore.generateRootKey()),
                    authorDeviceName = currentDeviceDisplayName()
                )
                sealAndWriteVaultRecord(demoted, mergeParentsForVault(oldDef), importToken)
                written++
            }
        }

        val created = VaultRecord(
            id = UUID.randomUUID().toString().lowercase(),
            name = trimmed,
            icon = icon,
            color = color,
            notes = notes.trim(),
            isDefault = shouldBeDefault,
            isDeleted = false,
            createdAtMs = now,
            updatedAtMs = now,
            revisionIDBase64 = enc.encodeToString(RustCryptoCore.generateRootKey()),
            authorDeviceName = currentDeviceDisplayName(),
            keyGeneration = profile.keyGeneration
        )
        val saved = sealAndWriteVaultRecord(created, emptyList(), importToken)
        written++
        refreshAfterLocalWrites(written, expectedSessionEpoch, profile.id)
        return _uiState.value.vaults.firstOrNull { it.id == saved.id } ?: saved
    }

    @Synchronized
    fun updateVault(
        vaultId: String,
        name: String,
        icon: VaultIcon,
        color: VaultColor,
        notes: String,
        isDefault: Boolean? = null
    ): VaultRecord {
        if (!_uiState.value.isUnlocked) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定，请先解锁")
        }
        val currentVaults = _uiState.value.vaults
        val existing = currentVaults.firstOrNull { it.id == vaultId }
            ?: throw VaultActionException(VaultActionException.Kind.VAULT_NOT_FOUND, KeyfoldI18n.tr(appContext, "vault.errInvalidTarget"))
        val trimmed = name.trim()
        if (trimmed.isEmpty()) {
            throw VaultActionException(VaultActionException.Kind.EMPTY_VAULT_NAME, KeyfoldI18n.tr(appContext, "vault.errEmptyName"))
        }
        if (currentVaults.any { it.id != vaultId && it.name.equals(trimmed, ignoreCase = true) }) {
            throw VaultActionException(VaultActionException.Kind.DUPLICATE_VAULT_NAME, KeyfoldI18n.tr(appContext, "vault.errDuplicateName"))
        }

        val now = System.currentTimeMillis()
        val enc = Base64.getEncoder()
        val nextDefault = isDefault ?: existing.isDefault
        var written = 0

        if (nextDefault && !existing.isDefault) {
            for (oldDef in currentVaults.filter { it.id != vaultId && it.isDefault }) {
                val demoted = oldDef.copy(
                    isDefault = false,
                    updatedAtMs = now,
                    revisionIDBase64 = enc.encodeToString(RustCryptoCore.generateRootKey()),
                    authorDeviceName = currentDeviceDisplayName()
                )
                sealAndWriteVaultRecord(demoted, mergeParentsForVault(oldDef))
                written++
            }
        }

        val updated = existing.copy(
            name = trimmed,
            icon = icon,
            color = color,
            notes = notes.trim(),
            isDefault = nextDefault || (existing.isDefault && currentVaults.size == 1),
            updatedAtMs = now,
            revisionIDBase64 = enc.encodeToString(RustCryptoCore.generateRootKey()),
            authorDeviceName = currentDeviceDisplayName()
        )
        val saved = sealAndWriteVaultRecord(updated, mergeParentsForVault(existing))
        written++
        refreshReconstructedStateIfUnlocked(newVersions = written)
        return _uiState.value.vaults.firstOrNull { it.id == saved.id } ?: saved
    }

    @Synchronized
    fun deleteVault(vaultId: String, strategy: VaultDeleteStrategy) {
        if (!_uiState.value.isUnlocked) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定，请先解锁")
        }
        // Refresh shared storage BEFORE enumerating vaults/items so passkeys created in another
        // Activity/controller inside this vault are tombstoned or moved too (`F360`).
        syncFromSharedStorageIfChangedStrict()
        val currentVaults = _uiState.value.vaults
        val target = currentVaults.firstOrNull { it.id == vaultId }
            ?: throw VaultActionException(VaultActionException.Kind.VAULT_NOT_FOUND, KeyfoldI18n.tr(appContext, "vault.errInvalidTarget"))
        if (currentVaults.size <= 1) {
            throw VaultActionException(VaultActionException.Kind.CANNOT_DELETE_LAST_VAULT, KeyfoldI18n.tr(appContext, "vault.errLastVault"))
        }

        val now = System.currentTimeMillis()
        val enc = Base64.getEncoder()
        val vaultItems = (_uiState.value.items + _uiState.value.archivedItems).filter { it.vaultId == vaultId }
        var written = 0
        var promotedId: String? = null

        when (strategy) {
            is VaultDeleteStrategy.MoveItems -> {
                val destId = strategy.targetVaultId
                if (destId == vaultId || currentVaults.none { it.id == destId }) {
                    throw VaultActionException(VaultActionException.Kind.INVALID_TARGET_VAULT, KeyfoldI18n.tr(appContext, "vault.errInvalidTarget"))
                }
                promotedId = destId
                for (item in vaultItems) {
                    val moved = rehydratePasskeys(item).copy(
                        vaultId = destId,
                        updatedAtMs = now,
                        revisionIDBase64 = enc.encodeToString(RustCryptoCore.generateRootKey()),
                        authorDeviceName = currentDeviceDisplayName()
                    )
                    sealAndWriteItemRecord(moved, mergeParentsForItem(item))
                    written++
                }
            }
            VaultDeleteStrategy.DeleteItems -> {
                for (item in vaultItems) {
                    val tombstone = rehydratePasskeys(item).copy(
                        isDeleted = true,
                        deletedAtMs = now,
                        isPermanentlyDeleted = false,
                        isArchived = false,
                        archivedAtMs = null,
                        updatedAtMs = now,
                        revisionIDBase64 = enc.encodeToString(RustCryptoCore.generateRootKey()),
                        authorDeviceName = currentDeviceDisplayName()
                    )
                    sealAndWriteItemRecord(tombstone, mergeParentsForItem(item))
                    written++
                }
            }
        }

        if (target.isDefault) {
            val promote = promotedId?.let { pid -> currentVaults.firstOrNull { it.id == pid } }
                ?: currentVaults.firstOrNull { it.id != vaultId }
            if (promote != null && !promote.isDefault) {
                val promoted = promote.copy(
                    isDefault = true,
                    updatedAtMs = now,
                    revisionIDBase64 = enc.encodeToString(RustCryptoCore.generateRootKey()),
                    authorDeviceName = currentDeviceDisplayName()
                )
                sealAndWriteVaultRecord(promoted, mergeParentsForVault(promote))
                written++
            }
        }

        val deletedVault = target.copy(
            isDeleted = true,
            isDefault = false,
            updatedAtMs = now,
            revisionIDBase64 = enc.encodeToString(RustCryptoCore.generateRootKey()),
            authorDeviceName = currentDeviceDisplayName()
        )
        sealAndWriteVaultRecord(deletedVault, mergeParentsForVault(target))
        written++

        if (_uiState.value.selectedVaultId == vaultId) {
            _uiState.update { it.copy(selectedVaultId = null) }
        }
        refreshReconstructedStateIfUnlocked(newVersions = written)
    }

    @Synchronized
    fun moveItem(itemId: String, targetVaultId: String): LoginItem {
        if (!_uiState.value.isUnlocked) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定，请先解锁")
        }
        syncFromSharedStorageIfChangedStrict()
        if (_uiState.value.vaults.none { it.id == targetVaultId }) {
            throw VaultActionException(VaultActionException.Kind.INVALID_TARGET_VAULT, KeyfoldI18n.tr(appContext, "vault.errInvalidTarget"))
        }
        val oldItem = _uiState.value.items.firstOrNull { it.id == itemId }
            ?: throw VaultActionException(VaultActionException.Kind.EMPTY_REQUIRED_FIELDS, "未找到记录")
        if (oldItem.vaultId == targetVaultId) return oldItem
        val moved = rehydratePasskeys(oldItem).copy(
            vaultId = targetVaultId,
            updatedAtMs = System.currentTimeMillis(),
            revisionIDBase64 = Base64.getEncoder().encodeToString(RustCryptoCore.generateRootKey()),
            authorDeviceName = currentDeviceDisplayName()
        )
        return persistSealedUpdate(moved, previousRevision = oldItem.revisionID)
    }

    @Synchronized
    fun archiveItem(itemId: String, nowMs: Long = System.currentTimeMillis()): LoginItem {
        if (!_uiState.value.isUnlocked) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定，请先解锁")
        }
        syncFromSharedStorageIfChangedStrict()
        val oldItem = _uiState.value.items.firstOrNull { it.id == itemId }
            ?: throw VaultActionException(VaultActionException.Kind.EMPTY_REQUIRED_FIELDS, "未找到记录")
        val archived = rehydratePasskeys(oldItem).copy(
            isArchived = true,
            archivedAtMs = nowMs,
            isDeleted = false,
            deletedAtMs = null,
            isPermanentlyDeleted = false,
            updatedAtMs = nowMs,
            revisionIDBase64 = Base64.getEncoder().encodeToString(RustCryptoCore.generateRootKey()),
            authorDeviceName = currentDeviceDisplayName()
        )
        val saved = sealAndWriteItemRecord(archived, mergeParentsForItem(oldItem))
        refreshReconstructedStateIfUnlocked(newVersions = 1)
        return _uiState.value.archivedItems.firstOrNull { it.id == saved.id } ?: saved
    }

    @Synchronized
    fun unarchiveItem(itemId: String, nowMs: Long = System.currentTimeMillis()): LoginItem {
        if (!_uiState.value.isUnlocked) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定，请先解锁")
        }
        syncFromSharedStorageIfChangedStrict()
        val oldItem = _uiState.value.archivedItems.firstOrNull { it.id == itemId }
            ?: throw VaultActionException(VaultActionException.Kind.EMPTY_REQUIRED_FIELDS, "未找到存档记录")
        val targetVaultId = if (_uiState.value.vaults.any { it.id == oldItem.vaultId }) {
            oldItem.vaultId
        } else {
            ensureDefaultVaultId()
        }
        val restored = rehydratePasskeys(oldItem).copy(
            vaultId = targetVaultId,
            isArchived = false,
            archivedAtMs = null,
            isDeleted = false,
            deletedAtMs = null,
            isPermanentlyDeleted = false,
            updatedAtMs = nowMs,
            lastUsedAtMs = nowMs,
            revisionIDBase64 = Base64.getEncoder().encodeToString(RustCryptoCore.generateRootKey()),
            authorDeviceName = currentDeviceDisplayName()
        )
        val saved = sealAndWriteItemRecord(restored, mergeParentsForItem(oldItem))
        refreshReconstructedStateIfUnlocked(newVersions = 1)
        return _uiState.value.items.firstOrNull { it.id == saved.id } ?: saved
    }

    @Synchronized
    fun deleteItem(itemId: String, nowMs: Long = System.currentTimeMillis()) {
        if (!_uiState.value.isUnlocked) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定，请先解锁")
        }
        syncFromSharedStorageIfChangedStrict()
        val oldItem = _uiState.value.items.firstOrNull { it.id == itemId }
            ?: _uiState.value.archivedItems.firstOrNull { it.id == itemId }
            ?: return
        val tombstone = rehydratePasskeys(oldItem).copy(
            isDeleted = true,
            deletedAtMs = nowMs,
            isPermanentlyDeleted = false,
            isArchived = false,
            archivedAtMs = null,
            updatedAtMs = nowMs,
            revisionIDBase64 = Base64.getEncoder().encodeToString(RustCryptoCore.generateRootKey()),
            authorDeviceName = currentDeviceDisplayName()
        )
        sealAndWriteItemRecord(tombstone, mergeParentsForItem(oldItem))
        refreshReconstructedStateIfUnlocked(newVersions = 1)
    }

    @Synchronized
    fun restoreDeletedItem(itemId: String, nowMs: Long = System.currentTimeMillis()): LoginItem {
        if (!_uiState.value.isUnlocked) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定，请先解锁")
        }
        syncFromSharedStorageIfChangedStrict()
        val oldItem = _uiState.value.deletedItems.firstOrNull { it.id == itemId }
            ?: throw VaultActionException(VaultActionException.Kind.EMPTY_REQUIRED_FIELDS, "未找到最近删除的记录")
        val targetVaultId = if (_uiState.value.vaults.any { it.id == oldItem.vaultId }) {
            oldItem.vaultId
        } else {
            ensureDefaultVaultId()
        }
        // Rehydrate primary branch passkey private keys BEFORE replacing `revisionIDBase64` (`F358`).
        val restored = rehydratePasskeys(oldItem).copy(
            vaultId = targetVaultId,
            isDeleted = false,
            deletedAtMs = null,
            isPermanentlyDeleted = false,
            isArchived = false,
            archivedAtMs = null,
            updatedAtMs = nowMs,
            lastUsedAtMs = nowMs,
            revisionIDBase64 = Base64.getEncoder().encodeToString(RustCryptoCore.generateRootKey()),
            authorDeviceName = currentDeviceDisplayName()
        )
        val saved = sealAndWriteItemRecord(restored, mergeParentsForItem(oldItem))
        refreshReconstructedStateIfUnlocked(newVersions = 1)
        return _uiState.value.items.firstOrNull { it.id == saved.id } ?: saved
    }

    @Synchronized
    fun permanentlyDeleteItem(itemId: String, nowMs: Long = System.currentTimeMillis()) {
        if (!_uiState.value.isUnlocked) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定，请先解锁")
        }
        syncFromSharedStorageIfChangedStrict()
        val oldItem = _uiState.value.deletedItems.firstOrNull { it.id == itemId }
            ?: _uiState.value.archivedItems.firstOrNull { it.id == itemId }
            ?: _uiState.value.items.firstOrNull { it.id == itemId }
            ?: return
        val purged = makePermanentTombstone(oldItem, nowMs)
        sealAndWriteItemRecord(purged, mergeParentsForItem(oldItem))
        refreshReconstructedStateIfUnlocked(newVersions = 1)
    }

    @Synchronized
    fun emptyRecentlyDeleted(nowMs: Long = System.currentTimeMillis()): Int {
        if (!_uiState.value.isUnlocked) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定，请先解锁")
        }
        syncFromSharedStorageIfChangedStrict()
        val targets = _uiState.value.deletedItems
        if (targets.isEmpty()) return 0
        for (oldItem in targets) {
            val purged = makePermanentTombstone(oldItem, nowMs)
            sealAndWriteItemRecord(purged, mergeParentsForItem(oldItem))
        }
        refreshReconstructedStateIfUnlocked(newVersions = targets.size)
        return targets.size
    }

    @Synchronized
    fun purgeExpiredDeletedItems(nowMs: Long = System.currentTimeMillis()): Int {
        val rootBox = activeRootKey ?: throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定，请先解锁")
        val profile = activeProfile ?: throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定，请先解锁")
        if (!_uiState.value.isUnlocked) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定，请先解锁")
        }
        val state = rootBox.withBytes { rk ->
            SyncEngine.reconstructVaultState(
                rootKey = rk,
                vaultId = profile.vaultID,
                generation = profile.keyGeneration,
                spaceId = profile.spaceIDString,
                storage = storage,
                nowMs = nowMs
            )
        }
        if (state.expiredDeletedItems.isEmpty()) return 0
        return purgeExpiredItemsInternal(state.expiredDeletedItems, nowMs)
    }

    private fun purgeExpiredItemsInternal(expired: List<LoginItem>, nowMs: Long): Int {
        if (!_uiState.value.isUnlocked || expired.isEmpty()) return 0
        for (oldItem in expired) {
            val purged = makePermanentTombstone(oldItem, nowMs)
            sealAndWriteItemRecord(purged, mergeParentsForItem(oldItem))
        }
        refreshReconstructedStateIfUnlocked(newVersions = expired.size, allowAutoPurge = false, nowMs = nowMs)
        return expired.size
    }

    private fun makePermanentTombstone(oldItem: LoginItem, nowMs: Long): LoginItem = LoginItem(
        id = oldItem.id,
        vaultId = oldItem.vaultId,
        isDeleted = true,
        deletedAtMs = oldItem.deletedAtMs ?: nowMs,
        isPermanentlyDeleted = true,
        isArchived = false,
        archivedAtMs = null,
        itemKind = oldItem.resolvedItemKind,
        title = "",
        domains = emptyList(),
        username = "",
        password = "",
        notes = "",
        devMeta = DevCredentialMeta(),
        isFavorite = false,
        sections = emptyList(),
        updatedAtMs = nowMs,
        lastUsedAtMs = oldItem.lastUsedAtMs,
        revisionIDBase64 = Base64.getEncoder().encodeToString(RustCryptoCore.generateRootKey()),
        authorDeviceName = currentDeviceDisplayName(),
        keyGeneration = activeProfile?.keyGeneration ?: oldItem.keyGeneration,
        dualSignatureVerified = false
    )

    private fun mergeParentsForItem(item: LoginItem): List<ByteArray> {
        // Always keep `item.revisionID` as parent #0 so 3+ head restores never omit the primary branch (`F358`).
        val primary = item.revisionID
        val other = item.headRevisionBytes().firstOrNull { !it.contentEquals(primary) }
        return if (other != null) listOf(primary, other) else listOf(primary)
    }

    // MARK: - Platform Grouping & Multi-Kind Isolation

    /**
     * Domain/subdomain/eTLD+1 lookup strictly restricted to `VaultItemKind.LOGIN` so developer
     * credentials (AK/SK, SSH private keys, database passwords, secure notes) NEVER appear in autofill.
     */
    fun accounts(forDomain: String, vaultId: String? = null): List<LoginItem> {
        val state = _uiState.value
        val normalized = DomainDirectory.normalizeDomainInput(forDomain) ?: return emptyList()
        val reg = DomainDirectory.registrableDomain(normalized)
        val scored = state.items.mapIndexedNotNull { idx, item ->
            if (item.resolvedItemKind != VaultItemKind.LOGIN) return@mapIndexedNotNull null
            if (vaultId != null && item.vaultId != vaultId) return@mapIndexedNotNull null
            val rank = item.matchRank(normalized) ?: return@mapIndexedNotNull null
            Triple(idx, rank, item)
        }
        if (scored.isEmpty()) return emptyList()
        val defaults = state.activeProfile?.defaultAccountIDs ?: emptyMap()
        val preferredId = defaults[normalized] ?: defaults[reg]
        return scored.sortedWith { a, b ->
            val aPref = (a.third.id == preferredId) || (preferredId == null && defaults[a.third.groupKey] == a.third.id)
            val bPref = (b.third.id == preferredId) || (preferredId == null && defaults[b.third.groupKey] == b.third.id)
            when {
                aPref != bPref -> if (aPref) -1 else 1
                a.second != b.second -> b.second.compareTo(a.second)
                else -> a.first.compareTo(b.first)
            }
        }.map { it.third }
    }

    fun accountsForGroupKey(groupKey: String, vaultId: String? = null): List<LoginItem> {
        if (groupKey.startsWith("item:")) {
            val targetId = groupKey.removePrefix("item:")
            return _uiState.value.items.filter { it.id == targetId && (vaultId == null || it.vaultId == vaultId) }
        }
        val state = _uiState.value
        val normalized = DomainDirectory.extractHostRaw(groupKey)
        if (normalized.isEmpty()) return emptyList()
        val matched = state.items
            .filter {
                it.resolvedItemKind == VaultItemKind.LOGIN &&
                    it.groupKey == normalized &&
                    (vaultId == null || it.vaultId == vaultId)
            }
            .toMutableList()
        if (matched.isEmpty()) return emptyList()
        val defaultId = state.activeProfile?.defaultAccountIDs?.get(normalized)
        if (defaultId != null) {
            val idx = matched.indexOfFirst { it.id == defaultId }
            if (idx > 0) {
                val primary = matched.removeAt(idx)
                matched.add(0, primary)
            }
        }
        return matched
    }

    fun suggestPlatformName(rawDomains: List<String>, vaultId: String? = null): String? {
        val normalized = DomainDirectory.normalizeDomainsLossy(rawDomains)
        for (host in normalized) {
            val existing = accounts(host, vaultId).firstOrNull()
                ?: if (vaultId != null) accounts(host, null).firstOrNull() else null
            if (existing != null && existing.title.isNotBlank()) {
                return existing.title
            }
        }
        return DomainDirectory.suggestPlatformName(rawDomains)
    }

    fun platformGroups(
        query: String = "",
        sortOrder: VaultSortOrder = VaultSortOrder.RECENT,
        kindFilter: VaultItemKind? = null,
        vaultId: String? = null
    ): List<PlatformGroup> {
        val q = query.trim().lowercase()
        val state = _uiState.value
        val candidates = state.items.filter { item ->
            (vaultId == null || item.vaultId == vaultId) &&
                (kindFilter == null || item.resolvedItemKind == kindFilter)
        }

        val orderedKeys = linkedSetOf<String>()
        for (item in candidates) orderedKeys.add(item.groupKey)

        val groups = orderedKeys.mapNotNull { key ->
            val all = accountsForGroupKey(key, vaultId).filter { kindFilter == null || it.resolvedItemKind == kindFilter }
            val filtered = if (q.isEmpty()) all else all.filter { acc ->
                val meta = acc.resolvedDevMeta
                acc.title.lowercase().contains(q)
                    || acc.resolvedDomains.any { it.contains(q) }
                    || acc.username.lowercase().contains(q)
                    || acc.subtitleText.lowercase().contains(q)
                    || meta.provider.lowercase().contains(q)
                    || meta.host.lowercase().contains(q)
                    || meta.databaseName.lowercase().contains(q)
                    || meta.endpoint.lowercase().contains(q)
                    || meta.scope.lowercase().contains(q)
                    || (acc.resolvedItemKind == VaultItemKind.SECURE_NOTE && acc.notes.lowercase().contains(q))
            }
            if (filtered.isEmpty()) null else PlatformGroup(key, filtered)
        }

        return when (sortOrder) {
            VaultSortOrder.ALPHABETICAL -> groups.sortedBy { it.title.lowercase() }
            VaultSortOrder.RECENT -> groups.sortedByDescending { it.mostRecentUseMs }
        }
    }

    fun favoritePlatforms(vaultId: String? = null): List<PlatformGroup> =
        platformGroups("", VaultSortOrder.RECENT, null, vaultId).filter { it.isFavorite }

    fun setDefaultAccount(accountId: String, domain: String) {
        val profile = activeProfile ?: return
        val normalized = DomainDirectory.extractHostRaw(domain)
        if (normalized.isEmpty()) return
        val target = _uiState.value.items.firstOrNull {
            it.id == accountId && it.resolvedItemKind == VaultItemKind.LOGIN
        } ?: return
        if (target.groupKey != normalized && !target.matchesDomain(normalized)) return
        updateProfileFields(profile.id) { latest ->
            val newDefaults = latest.defaultAccountIDs.toMutableMap().apply {
                put(normalized, accountId)
                if (target.groupKey != normalized && !target.groupKey.startsWith("item:")) {
                    put(target.groupKey, accountId)
                }
            }
            latest.copy(defaultAccountIDs = newDefaults)
        }
    }

    @Synchronized
    fun togglePlatformFavorite(domain: String) {
        if (!_uiState.value.isUnlocked) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定，请先解锁")
        }
        val platformAccounts = accountsForGroupKey(domain.trim())
        if (platformAccounts.isEmpty()) return
        val newFav = platformAccounts.none { it.isFavorite }

        for (acc in platformAccounts) {
            val previousRev = acc.revisionID
            val newRev = RustCryptoCore.generateRootKey()
            val updated = acc.copy(
                isFavorite = newFav,
                updatedAtMs = System.currentTimeMillis(),
                revisionIDBase64 = Base64.getEncoder().encodeToString(newRev)
            )
            persistSealedUpdate(updated, previousRevision = previousRev)
        }
    }

    fun markAccountUsed(accountId: String) {
        _uiState.update { state ->
            val updated = state.items.map {
                if (it.id == accountId) it.copy(lastUsedAtMs = System.currentTimeMillis()) else it
            }
            state.copy(items = updated)
        }
    }

    internal fun markPasskeyUsed(accountId: String, rpId: String, credentialId: String) {
        val now = System.currentTimeMillis()
        _uiState.update { state ->
            val updated = state.items.map { item ->
                if (item.id != accountId) {
                    item
                } else {
                    val updatedPks = item.resolvedPasskeys.map { pk ->
                        if (pk.credentialId == credentialId && pk.rpId.equals(rpId, ignoreCase = true)) {
                            pk.copy(lastUsedAtMs = now)
                        } else {
                            pk
                        }
                    }
                    item.copy(lastUsedAtMs = now, passkeys = updatedPks)
                }
            }
            state.copy(items = updated)
        }
    }

    // MARK: - Stage 1: Create New Isolated Identity

    suspend fun createIdentity(
        displayName: String,
        glyph: IdentityGlyph,
        masterPassword: String
    ): CreatedIdentityReceipt {
        catalogError?.let { throw it }
        val trimmed = displayName.trim()
        if (trimmed.isEmpty()) throw KeyfoldCryptoException(KF_ERR_INVALID_LENGTH)
        if (_uiState.value.profiles.any { it.displayName == trimmed }) {
            throw VaultActionException(VaultActionException.Kind.DUPLICATE_IDENTITY_NAME, "请选择其他名称，以便区分身份")
        }
        if (masterPassword.isEmpty()) throw KeyfoldCryptoException(KF_ERR_INVALID_PASSWORD)
        requireStrongPassword(masterPassword, trimmed)

        lockCurrentSession()
        _uiState.update { it.copy(isBusy = true, lastErrorMessage = null) }

        try {
            val crypto = withContext(Dispatchers.Default) {
                val vaultId = RustCryptoCore.generateVaultID()
                val deviceId = RustCryptoCore.generateVaultID()
                val secretKey = RustCryptoCore.generateSecretKey()
                val rootKey = RustCryptoCore.generateRootKey()
                val formattedSk = RustCryptoCore.formatSecretKey(secretKey)
                val wrappedRoot = RustCryptoCore.wrapRootKey(
                    rootKey = rootKey,
                    masterPassword = masterPassword,
                    secretKey = secretKey,
                    vaultId = vaultId,
                    generation = 1
                )
                Triple(Triple(vaultId, deviceId, secretKey), Triple(rootKey, wrappedRoot, formattedSk), Unit)
            }
            val (vaultId, deviceId, secretKey) = crypto.first
            val (rootKey, wrappedRoot, formattedSk) = crypto.second

            try {
                secretStore.saveSecretKey(secretKey, vaultId)
            } finally {
                Arrays.fill(secretKey, 0)
            }

            val enc = Base64.getEncoder()
            val discoveryKey = RustCryptoCore.generateRootKey()
            val profile = IdentityProfile(
                vaultIDBase64 = enc.encodeToString(vaultId),
                displayName = trimmed,
                glyph = glyph,
                keyGeneration = 1,
                localDeviceIDBase64 = enc.encodeToString(deviceId),
                lanDiscoveryKey = enc.encodeToString(discoveryKey)
            )
            storage.saveWrappedRootKey(wrappedRoot, profile.spaceIDString)

            val updatedProfiles = storage.upsertProfileAtomically(secretStore, profile)

            activeRootKey?.wipe()
            activeRootKey = MutableSecretBox(rootKey)
            passwordVerifiedAt = QuickPolicy.now()
            typedPasswordIsWeak = false
            Arrays.fill(rootKey, 0)

            _uiState.update {
                it.copy(
                    profiles = updatedProfiles,
                    selectedProfileId = profile.id,
                    vaults = emptyList(),
                    selectedVaultId = null,
                    items = emptyList(),
                    archivedItems = emptyList(),
                    deletedItems = emptyList(),
                    conflicts = emptyList(),
                    isUnlocked = true,
                    isBusy = false
                )
            }
            val defaultName = KeyfoldI18n.tr(appContext, "vault.defaultName")
                .takeIf { it.isNotBlank() && it != "vault.defaultName" } ?: "个人"
            createVault(name = defaultName, icon = VaultIcon.USER, color = VaultColor.INDIGO, notes = "", markAsDefault = true)
            lanServer?.advertise(advertisement())

            val groups = formattedSk.split("-").drop(1)
            return CreatedIdentityReceipt(profile, formattedSk, groups)
        } catch (e: Exception) {
            _uiState.update { it.copy(isBusy = false, lastErrorMessage = e.message) }
            throw e
        }
    }

    /**
     * Re-wraps the existing random `VaultRootKey` under a new Master Password with a fresh Argon2id salt & nonce.
     */
    suspend fun changeMasterPassword(currentPassword: String, newPassword: String) {
        val profile = activeProfile
        if (!_uiState.value.isUnlocked || profile == null) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定，请先解锁")
        }
        if (newPassword.isEmpty()) throw KeyfoldCryptoException(KF_ERR_INVALID_PASSWORD)
        requireStrongPassword(newPassword, profile.displayName)
        val epoch = currentSessionEpoch()
        val original = storage.loadWrappedRootKey(profile.spaceIDString)

        _uiState.update { it.copy(isBusy = true, lastErrorMessage = null) }
        try {
            val newEnvelope = withVerifiedMasterPassword(profile, currentPassword) { unwrapped, secretKey ->
                RustCryptoCore.wrapRootKey(
                    rootKey = unwrapped.rootKey,
                    masterPassword = newPassword,
                    secretKey = secretKey,
                    vaultId = profile.vaultID,
                    generation = unwrapped.generation
                )
            }
            synchronized(this) {
                if (currentProfileIdForSession(epoch) != profile.id ||
                    !storage.loadWrappedRootKey(profile.spaceIDString).contentEquals(original)) throw sessionEnded()
                storage.rewrap(profile.spaceIDString, original, newEnvelope)
                runCatching { deviceUnlock(profile)?.remove() }
                passwordVerifiedAt = QuickPolicy.now()
                typedPasswordIsWeak = false
            }
            _uiState.update { it.copy(isBusy = false) }
        } catch (e: Exception) {
            _uiState.update { it.copy(isBusy = false, lastErrorMessage = e.message) }
            throw e
        }
    }

    private suspend fun <T> withVerifiedMasterPassword(
        profile: IdentityProfile,
        password: String,
        action: (UnwrappedRootKey, ByteArray) -> T
    ): T = withContext(Dispatchers.Default) {
        val existingEnvelope = storage.loadWrappedRootKey(profile.spaceIDString)
        val secretKey = secretStore.loadSecretKey(profile.vaultID)
        try {
            val unwrapped = try {
                RustCryptoCore.unwrapRootKey(existingEnvelope, password, secretKey, profile.vaultID)
            } catch (_: Exception) {
                throw VaultActionException(VaultActionException.Kind.WRONG_CURRENT_PASSWORD, "当前主密码验证失败")
            }
            try {
                action(unwrapped, secretKey)
            } finally {
                Arrays.fill(unwrapped.rootKey, 0)
            }
        } finally {
            Arrays.fill(secretKey, 0)
        }
    }

    /** The asynchronous password check only authorizes the session that requested it. */
    internal suspend fun verifiedEmergencyKit(password: String): EmergencyKitDocumentPayload? {
        val epoch = currentSessionEpoch()
        val profile = activeProfile ?: return null
        if (password.isEmpty() || currentProfileIdForSession(epoch) != profile.id) return null
        withVerifiedMasterPassword(profile, password) { _, _ -> Unit }
        return synchronized(this) {
            if (currentProfileIdForSession(epoch) == profile.id) loadEmergencyKitPayloadForActiveProfile() else null
        }
    }

    fun loadEmergencyKitGroupsForActiveProfile(): List<String> =
        loadEmergencyKitPayloadForActiveProfile().groups

    fun loadEmergencyKitPayloadForActiveProfile(): EmergencyKitDocumentPayload {
        val profile = activeProfile ?: throw VaultActionException(VaultActionException.Kind.LOCKED, "未选择身份")
        val sk = secretStore.loadSecretKey(profile.vaultID)
        return try {
            val formatted = RustCryptoCore.formatSecretKey(sk)
            EmergencyKitDocumentPayload(
                profileName = profile.displayName,
                spaceId = profile.spaceIDString,
                emergencyKitString = formatted,
                groups = formatted.split("-").drop(1),
                createdAtMs = profile.createdAtMs
            )
        } finally {
            Arrays.fill(sk, 0)
        }
    }

    fun hasEmergencyKitItemInVault(): Boolean {
        val state = _uiState.value
        val profile = activeProfile
        if (!state.isUnlocked || profile == null) return false
        return state.items.any {
            it.resolvedItemKind == VaultItemKind.SECURE_NOTE &&
                it.resolvedDevMeta.noteFormat == EMERGENCY_KIT_NOTE_FORMAT &&
                it.domain == profile.spaceIDString
        }
    }

    /**
     * Saves (or updates in-place) the active identity's offline Emergency Kit as an encrypted
     * `SECURE_NOTE` in the default vault. Never stores the Master Password and is strictly
     * isolated from Android Autofill.
     */
    @Synchronized
    fun saveEmergencyKitToDefaultVault(): LoginItem {
        val profile = activeProfile
        if (!_uiState.value.isUnlocked || profile == null) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定，请先解锁")
        }
        val payload = loadEmergencyKitPayloadForActiveProfile()
        val existing = _uiState.value.items.firstOrNull {
            it.resolvedItemKind == VaultItemKind.SECURE_NOTE &&
                it.resolvedDevMeta.noteFormat == EMERGENCY_KIT_NOTE_FORMAT &&
                it.domain == profile.spaceIDString
        }
        val targetVaultId = existing?.vaultId ?: ensureDefaultVaultId()
        val section = FieldSection(
            name = KeyfoldI18n.tr(appContext, "auth.emergencyKit"),
            fields = listOf(
                ExtraField(
                    type = ExtraFieldType.PASSWORD,
                    label = KeyfoldI18n.tr(appContext, "kit.fieldSecretKey"),
                    value = payload.emergencyKitString
                ),
                ExtraField(
                    type = ExtraFieldType.TEXT,
                    label = KeyfoldI18n.tr(appContext, "kit.fieldSpaceId"),
                    value = payload.spaceId
                ),
                ExtraField(
                    type = ExtraFieldType.TEXT,
                    label = KeyfoldI18n.tr(appContext, "kit.fieldIdentity"),
                    value = payload.profileName
                )
            )
        )
        val saved = saveLoginItem(
            existingId = existing?.id,
            vaultId = targetVaultId,
            itemKind = VaultItemKind.SECURE_NOTE,
            title = KeyfoldI18n.tr(appContext, "kit.itemTitle", "name" to payload.profileName),
            domain = payload.spaceId,
            username = "",
            password = "",
            notes = KeyfoldI18n.tr(appContext, "kit.itemNotes"),
            devMeta = DevCredentialMeta(noteFormat = EMERGENCY_KIT_NOTE_FORMAT),
            sections = listOf(section)
        )
        if (!saved.isFavorite) {
            runCatching { togglePlatformFavorite(saved.groupKey) }
        }
        return _uiState.value.items.firstOrNull { it.id == saved.id } ?: saved
    }

    // MARK: - Stage 2: Multi-Identity Unlock & Strict Wipe on Switch

    private fun sessionEnded() = VaultActionException(VaultActionException.Kind.LOCKED, "Session locked or switched")

    internal suspend fun configureQuickUnlock(activity: Activity, mode: Int, hours: Int) {
        val epoch = currentSessionEpoch()
        val profile = activeProfile ?: throw sessionEnded()
        val store = deviceUnlock(profile) ?: throw sessionEnded()
        synchronized(this) {
            if (currentProfileIdForSession(epoch) != profile.id) throw sessionEnded()
            if (mode == 0) {
                store.remove()
                return
            }
            check(canConfigureQuickUnlock)
        }
        if (Build.VERSION.SDK_INT < 28) throw sessionEnded()
        val envelope = storage.loadWrappedRootKey(profile.spaceIDString)
        store.enroll(activity, mode) { seal ->
            synchronized(this) {
                if (currentProfileIdForSession(epoch) != profile.id ||
                    !storage.loadWrappedRootKey(profile.spaceIDString).contentEquals(envelope)) throw sessionEnded()
                val root = activeRootKey ?: throw sessionEnded()
                val pair = root.withBytes {
                    KeyfoldNative.quickAction(1, mode, hours, passwordVerifiedAt, QuickPolicy.now(), byteArrayOf(), it, envelope)
                }
                try { seal(pair) } finally { pair.fill(0) }
            }
        }
    }

    suspend fun unlockSelectedIdentity(masterPassword: String): Boolean = unlock(masterPassword, null)

    internal suspend fun unlockWithDevice(activity: Activity): Boolean = unlock(null, activity)

    private suspend fun unlock(masterPassword: String?, activity: Activity?): Boolean {
        val profile = activeProfile ?: run {
            _uiState.update { it.copy(lastErrorMessage = "未选择要解锁的身份") }
            return false
        }
        if (_uiState.value.isBusy || _uiState.value.isUnlocked) return false
        if (masterPassword != null && masterPassword.isEmpty()) {
            _uiState.update { it.copy(lastErrorMessage = "请输入主密码") }
            return false
        }

        val startedEpoch = sessionEpoch.get()
        val startedProfileId = profile.id
        _uiState.update { it.copy(isBusy = true, lastErrorMessage = null) }
        val device = deviceUnlock(profile)
        val record = if (activity != null) device?.read() else null
        var pending: ByteArray? = null
        return try {
            val wrappedEnvelope = storage.loadWrappedRootKey(profile.spaceIDString)
            val unwrapped = if (activity != null) {
                if (Build.VERSION.SDK_INT < 28 || device == null || record == null) throw sessionEnded()
                UnwrappedRootKey(device.open(activity, record, wrappedEnvelope), profile.keyGeneration)
            } else {
                val secretKey = secretStore.loadSecretKey(profile.vaultID)
                try {
                    withContext(Dispatchers.Default) {
                        RustCryptoCore.unwrapRootKey(wrappedEnvelope, requireNotNull(masterPassword), secretKey, profile.vaultID)
                            .also { pending = it.rootKey }
                    }
                } finally {
                    secretKey.fill(0)
                }
            }
            val rootKey = unwrapped.rootKey
            pending = rootKey
            val state = withContext(Dispatchers.Default) {
                SyncEngine.reconstructVaultState(
                    rootKey = rootKey, vaultId = profile.vaultID, generation = unwrapped.generation,
                    spaceId = profile.spaceIDString, storage = storage
                )
            }

            // Atomically verify no lock or identity switch occurred while Argon2id/reconstruction ran.
            val installed = synchronized(this) {
                if (sessionEpoch.get() != startedEpoch || _uiState.value.selectedProfileId != startedProfileId ||
                    !storage.loadWrappedRootKey(profile.spaceIDString).contentEquals(wrappedEnvelope) ||
                    (record != null && device?.current(record) != true)) {
                    Arrays.fill(rootKey, 0)
                    if (sessionEpoch.get() == startedEpoch && activeProfile?.id == startedProfileId) {
                        val message = if (record?.remaining == 0) "quick.expired" else "quick.failed"
                        _uiState.update { it.copy(isBusy = false, lastErrorMessage = KeyfoldI18n.tr(appContext, message)) }
                    }
                    false
                } else {
                    activeRootKey?.wipe()
                    activeRootKey = MutableSecretBox(rootKey)
                    passwordVerifiedAt = if (masterPassword != null) QuickPolicy.now() else 0L
                    typedPasswordIsWeak = masterPassword != null &&
                        !RustCryptoCore.assessMasterPassword(masterPassword, profile.displayName).isAccepted
                    if (masterPassword != null) runCatching { device?.renew(rootKey, wrappedEnvelope) }
                    Arrays.fill(rootKey, 0)
                    sessionEpoch.incrementAndGet()

                    updateCachedHeads(state.headRevisionHexes, profile.spaceIDString)
                    // Patch ONLY unlock-derived status fields onto the latest on-disk profile so
                    // an independent controller (e.g. `KeyfoldPasskeyActivity`) NEVER clobbers
                    // sibling identities or concurrent sync/config updates from `MainActivity` (`R27`).
                    updateProfileFields(profile.id) { latest ->
                        latest.copy(
                            hasConflict = state.conflicts.isNotEmpty(),
                            conflictItemTitle = state.conflicts.firstOrNull()?.itemTitle,
                            missingParentHex = state.missingParentHex,
                            unverifiedLockedObjectCount = 0
                        )
                    }
                    clearSessionPasskeyAndPreviewStores()
                    val redactedItems = state.items.map { cacheAndRedactPasskeys(it) }
                    val redactedArchived = state.archivedItems.map { cacheAndRedactPasskeys(it) }
                    val redactedDeleted = state.deletedItems.map { cacheAndRedactPasskeys(it) }
                    val redactedConflicts = state.conflicts.map { cb ->
                        cb.copy(branches = cb.branches.map { cacheAndRedactPasskeys(it) })
                    }
                    installHeadBranchesAndDigest(state)
                    _uiState.update {
                        val keptSelected = it.selectedVaultId?.takeIf { sel -> state.vaults.any { v -> v.id == sel } }
                        it.copy(
                            vaults = state.vaults,
                            selectedVaultId = keptSelected,
                            items = redactedItems,
                            archivedItems = redactedArchived,
                            deletedItems = redactedDeleted,
                            conflicts = redactedConflicts,
                            isUnlocked = true,
                            isBusy = false,
                            lockedSyncNotice = null
                        )
                    }
                    true
                }
            }
            if (!installed) return false
            if (state.expiredDeletedItems.isNotEmpty()) {
                runCatching { purgeExpiredItemsInternal(state.expiredDeletedItems, System.currentTimeMillis()) }
            }
            lanServer?.advertise(advertisement())
            true
        } catch (e: Exception) {
            val message = when {
                activity != null -> KeyfoldI18n.tr(appContext, if (record?.remaining == 0) "quick.expired" else "quick.failed")
                e is KeyfoldCryptoException && e.code == KF_ERR_AUTH_FAILED -> KeyfoldI18n.tr(appContext, "auth.errWrongPw")
                e is KeystoreNotFoundException -> e.message
                else -> "无法解锁。${e.message}"
            }
            if (sessionEpoch.get() == startedEpoch) {
                _uiState.update { it.copy(isBusy = false, lastErrorMessage = message) }
            }
            if (e is kotlinx.coroutines.CancellationException) throw e
            false
        } finally {
            pending?.fill(0)
        }
    }

    fun switchIdentity(profileId: String) {
        val state = _uiState.value
        if (state.profiles.none { it.id == profileId }) return
        if (state.selectedProfileId == profileId && state.isUnlocked) return
        lockCurrentSession()
        _uiState.update { it.copy(selectedProfileId = profileId, lastErrorMessage = null) }
    }

    @Synchronized fun lockCurrentSession() {
        sessionEpoch.incrementAndGet()
        itemsStateGeneration += 1L
        clearDeferredBatchIndex()
        clearSessionPasskeyAndPreviewStores()
        stopAutomaticLanSync()
        manualPeers.value = emptyList()
        activeRootKey?.wipe()
        activeRootKey = null
        passwordVerifiedAt = 0L
        cancelReceivingPairing()
        _uiState.update {
            it.copy(
                vaults = emptyList(),
                selectedVaultId = null,
                items = emptyList(),
                archivedItems = emptyList(),
                deletedItems = emptyList(),
                conflicts = emptyList(),
                isUnlocked = false
            )
        }
        lanServer?.advertise(advertisement())
    }

    @Synchronized fun setSyncWhileLocked(enabled: Boolean) {
        val profile = activeProfile ?: return
        updateProfileFields(profile.id) { latest -> latest.copy(syncWhileLockedRaw = enabled) }
        lanServer?.advertise(advertisement())
    }

    @Synchronized fun prepareLockedPassiveSync() {
        if (_uiState.value.isUnlocked) return
        if (lanIdentities().isEmpty()) {
            lanServer?.advertise(advertisement())
            return
        }
        startLANServer()
        lanServer?.advertise(advertisement())
    }

    // MARK: - Save / Edit Encrypted Login Item (Multi-Account & 8-Type Custom Sections)

    companion object {
        const val EMERGENCY_KIT_NOTE_FORMAT = "emergency-kit"

        /**
         * Spaces a migration import has to itself, by storage directory. Shared by the whole
         * process because the passkey activity writes the same files through a controller of
         * its own. Guarded by itself; a record is checked and stored under the same lock.
         */
        private val importHolds = HashMap<String, ImportHold>()

        fun isValidExactDomain(domain: String): Boolean = DomainDirectory.isValidNormalizedHost(domain)

        /**
         * Matches Apple `VaultController.computePairingOfferFingerprint` byte-for-byte
         * so Android ↔ iOS ↔ macOS produce identical 6-group verification fingerprints.
         */
        fun computePairingOfferFingerprint(offer: PairingOfferDTO): String {
            val pk = offer.xwingPublicKey ?: throw KeyfoldCryptoException(KF_ERR_MALFORMED_ENCODING)
            val nonce = offer.sessionNonce ?: throw KeyfoldCryptoException(KF_ERR_MALFORMED_ENCODING)
            val bindingId = RustCryptoCore.sha256(pk).copyOfRange(0, 16)
            val challengePrefix = "keyfold/v0/pair-challenge:".toByteArray(Charsets.UTF_8)
            val challengeInput = ByteArray(challengePrefix.size + nonce.size).apply {
                System.arraycopy(challengePrefix, 0, this, 0, challengePrefix.size)
                System.arraycopy(nonce, 0, this, challengePrefix.size, nonce.size)
            }
            val challenge32 = RustCryptoCore.sha256(challengeInput)
            return RustCryptoCore.sessionFingerprint(
                senderPublicKey = "keyfold/v0/pair-offer".toByteArray(Charsets.UTF_8),
                receiverPublicKey = pk,
                challenge = challenge32,
                vaultId = bindingId,
                generation = 1,
                expiresAt = offer.expiresAtUnix
            )
        }
    }

    fun saveLoginItem(
        existingId: String? = null,
        vaultId: String? = null,
        itemKind: VaultItemKind = VaultItemKind.LOGIN,
        title: String,
        domain: String = "",
        domains: List<String>? = null,
        username: String,
        password: String,
        notes: String = "",
        devMeta: DevCredentialMeta = DevCredentialMeta(),
        sections: List<FieldSection>? = null,
        passkeys: List<PasskeyRecord>? = null,
        isFavoriteOverride: Boolean? = null,
        deferRefresh: Boolean = false,
        expectedSessionEpoch: Long? = null,
        mergeExistingPasskeys: Boolean = false,
        expectedBaseRevisionBase64: String? = null,
        skipPreSync: Boolean = false,
        allowDuplicateUsername: Boolean = false,
        /** Only the running migration import has one; see [beginImport]. */
        importToken: Any? = null
    ): LoginItem {
        val profile = activeProfile
        if (!_uiState.value.isUnlocked || profile == null) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定，请先解锁")
        }
        if (expectedSessionEpoch != null && sessionEpoch.get() != expectedSessionEpoch) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "会话已切换或已锁定，已中止剩余迁移写入")
        }
        if (!deferRefresh && !skipPreSync) {
            syncFromSharedStorageIfChangedStrict()
        }

        val deferredBatch = if (deferRefresh) ensureDeferredBatchIndex() else null
        val oldItem = existingId?.let { id ->
            deferredBatch?.findById(id) ?: _uiState.value.items.firstOrNull { it.id == id }
        }
        if (expectedBaseRevisionBase64 != null && oldItem?.revisionIDBase64 != expectedBaseRevisionBase64) {
            throw VaultActionException(
                VaultActionException.Kind.CONCURRENT_MODIFICATION,
                "条目已被其他进程修改，请重试"
            )
        }
        val activeVaults = _uiState.value.vaults
        val resolvedVaultId: String = when {
            vaultId != null -> {
                if (activeVaults.none { it.id == vaultId }) {
                    throw VaultActionException(VaultActionException.Kind.INVALID_TARGET_VAULT, KeyfoldI18n.tr(appContext, "vault.errInvalidTarget"))
                }
                vaultId
            }
            oldItem != null && activeVaults.any { it.id == oldItem.vaultId } -> oldItem.vaultId
            _uiState.value.selectedVaultId != null && activeVaults.any { it.id == _uiState.value.selectedVaultId } -> _uiState.value.selectedVaultId!!
            else -> ensureDefaultVaultId(importToken)
        }

        val rawDomains = domains ?: if (domain.isBlank()) emptyList() else listOf(domain)
        val cleanDomains: List<String> = when (itemKind) {
            VaultItemKind.LOGIN, VaultItemKind.API_CREDENTIAL -> {
                DomainDirectory.normalizeDomains(rawDomains)
                    ?: throw VaultActionException(
                        VaultActionException.Kind.INVALID_DOMAIN,
                        KeyfoldI18n.tr(appContext, "editor.invalidDomain")
                    )
            }
            VaultItemKind.SERVER, VaultItemKind.DATABASE, VaultItemKind.SECURE_NOTE -> {
                rawDomains.map { it.trim().lowercase() }.filter { it.isNotEmpty() }.distinct()
            }
        }
        val cleanDomain = cleanDomains.firstOrNull() ?: ""
        // Rust already prepared these fields for import and compared those exact values.
        val importing = importToken is ImportHold
        val cleanUser = if (importing) username else username.trim()
        val cleanNotes = if (importing) notes else notes.trim()
        val cleanMeta = devMeta.safe()
        val targetGroupKey = if (itemKind == VaultItemKind.LOGIN && cleanDomain.isNotEmpty()) {
            DomainDirectory.registrableDomain(cleanDomain)
        } else {
            null
        }
        // During deferred migration batches (`allowDuplicateUsername == true`, `F927`), derive site
        // favorite inheritance from the O(1) `DeferredBatchIndex` instead of scanning every item
        // and recomputing registrable domains per write.
        val inheritedSiteFavorite: Boolean
        val existingSiteInVault: List<LoginItem>
        if (deferredBatch != null && allowDuplicateUsername) {
            existingSiteInVault = emptyList()
            inheritedSiteFavorite = if (isFavoriteOverride == null && oldItem == null && targetGroupKey != null) {
                deferredBatch.isSiteFavorite(resolvedVaultId, targetGroupKey)
            } else {
                false
            }
        } else if (deferredBatch != null) {
            existingSiteInVault = targetGroupKey?.let { gk ->
                val normalized = DomainDirectory.extractHostRaw(gk)
                if (normalized.isEmpty()) {
                    emptyList()
                } else {
                    deferredBatch.items.filter {
                        it.resolvedItemKind == VaultItemKind.LOGIN &&
                            !it.isDeleted &&
                            !it.isArchived &&
                            it.groupKey == normalized &&
                            it.vaultId == resolvedVaultId
                    }
                }
            } ?: emptyList()
            inheritedSiteFavorite = if (isFavoriteOverride == null && oldItem == null && targetGroupKey != null) {
                deferredBatch.isSiteFavorite(resolvedVaultId, targetGroupKey)
            } else {
                false
            }
        } else {
            existingSiteInVault = targetGroupKey?.let { accountsForGroupKey(it, resolvedVaultId) } ?: emptyList()
            inheritedSiteFavorite = existingSiteInVault.firstOrNull()?.isFavorite ?: false
        }

        val cleanTitle = (if (importing) title else title.trim()).ifEmpty {
            if (itemKind == VaultItemKind.LOGIN && cleanDomains.isNotEmpty()) {
                suggestPlatformName(cleanDomains, resolvedVaultId) ?: cleanDomain
            } else {
                ""
            }
        }

        if (cleanTitle.isEmpty()) {
            throw VaultActionException(VaultActionException.Kind.EMPTY_REQUIRED_FIELDS, "请填写条目名称")
        }

        // Usernames, passwords and keys are optional for every kind; only the name, the host of
        // a server / database and the body of a secure note identify a record.
        when (itemKind) {
            VaultItemKind.LOGIN -> {
                // Updating an ALREADY-existing `keep_both` duplicate-username Login without changing
                // its `(vaultId, username, domains)` identity MUST remain allowed so passkey
                // removal/registration and item edits stay manageable (`F424`).
                val unchangedLoginIdentity = oldItem != null &&
                    oldItem.resolvedItemKind == VaultItemKind.LOGIN &&
                    oldItem.vaultId == resolvedVaultId &&
                    oldItem.username.trim() == cleanUser &&
                    oldItem.resolvedDomains.map { it.trim().lowercase() }.filter { it.isNotEmpty() }.toSet() ==
                    cleanDomains.map { it.trim().lowercase() }.filter { it.isNotEmpty() }.toSet()
                // Accounts without a username cannot collide with each other.
                // Verify domain overlap via full Rust PSL so distinct registrable domains under
                // multi-label ccSLDs (e.g. a.co.ke vs b.co.ke) never falsely collide.
                if (!allowDuplicateUsername && !unchangedLoginIdentity && cleanUser.isNotEmpty() && cleanDomains.isNotEmpty() &&
                    existingSiteInVault.any { existing ->
                        if (existing.username != cleanUser || existing.id == existingId) return@any false
                        cleanDomains.any { d ->
                            existing.resolvedDomains.any { ed ->
                                ed.equals(d, ignoreCase = true) ||
                                    runCatching { RustCryptoCore.passkeyValidateRpId(ed, d) }.isSuccess ||
                                    runCatching { RustCryptoCore.passkeyValidateRpId(d, ed) }.isSuccess
                            }
                        }
                    }
                ) {
                    throw VaultActionException(VaultActionException.Kind.DUPLICATE_USERNAME, "这个用户名已存在，请打开原账号编辑")
                }
            }

            VaultItemKind.API_CREDENTIAL -> Unit

            VaultItemKind.SERVER, VaultItemKind.DATABASE -> {
                val server = itemKind == VaultItemKind.SERVER
                if (cleanMeta.host.isBlank() && (!server || cleanDomain.isEmpty()) &&
                    !RustCryptoCore.canSaveUnboundEndpoint(importing, itemKind, oldItem)
                ) {
                    val message = if (server) "请填写服务器主机地址或 IP" else "请填写数据库主机地址"
                    throw VaultActionException(VaultActionException.Kind.EMPTY_REQUIRED_FIELDS, message)
                }
            }

            VaultItemKind.SECURE_NOTE -> {
                if (cleanNotes.isEmpty() && password.isEmpty()) {
                    throw VaultActionException(VaultActionException.Kind.EMPTY_REQUIRED_FIELDS, "请填写加密笔记或密钥正文")
                }
            }
        }

        val revBytes = RustCryptoCore.generateRootKey()
        val now = System.currentTimeMillis()
        var normalizedSections = if (!sections.isNullOrEmpty()) {
            sections
        } else {
            listOf(FieldSection(name = "", fields = emptyList()))
        }

        if (!importing && itemKind == VaultItemKind.DATABASE && oldItem?.resolvedItemKind == VaultItemKind.DATABASE) {
            RustCryptoCore.displacedDatabaseAddress(oldItem.resolvedDevMeta, cleanMeta.host)?.let { retained ->
                normalizedSections = normalizedSections + FieldSection(fields = listOf(retained))
            }
        }

        val item = LoginItem(
            id = existingId ?: UUID.randomUUID().toString().lowercase(),
            vaultId = resolvedVaultId,
            isDeleted = false,
            itemKind = itemKind,
            title = cleanTitle,
            domains = cleanDomains,
            username = cleanUser,
            password = password,
            notes = cleanNotes,
            devMeta = cleanMeta,
            isFavorite = isFavoriteOverride ?: oldItem?.isFavorite ?: inheritedSiteFavorite,
            sections = normalizedSections,
            passkeys = if (itemKind == VaultItemKind.LOGIN) {
                val baseList = (passkeys ?: oldItem?.resolvedPasskeys ?: emptyList()).map { it.safe() }
                if (mergeExistingPasskeys && oldItem != null) {
                    val byKey = LinkedHashMap<String, PasskeyRecord>()
                    baseList.forEach { byKey["${it.rpId.lowercase()}|${it.credentialId}"] = it }
                    oldItem.resolvedPasskeys.forEach { livePk ->
                        val safePk = livePk.safe()
                        val k = "${safePk.rpId.lowercase()}|${safePk.credentialId}"
                        if (k !in byKey) byKey[k] = safePk
                    }
                    byKey.values.toList()
                } else {
                    baseList
                }
            } else {
                emptyList()
            },
            updatedAtMs = now,
            lastUsedAtMs = now,
            revisionIDBase64 = Base64.getEncoder().encodeToString(revBytes),
            authorDeviceName = currentDeviceDisplayName(),
            keyGeneration = profile.keyGeneration,
            dualSignatureVerified = false
        )

        return persistSealedUpdate(
            item,
            previousRevision = oldItem?.revisionID,
            deferRefresh = deferRefresh,
            expectedSessionEpoch = expectedSessionEpoch,
            importToken = importToken
        )
    }

    /**
     * Atomically registers a newly generated passkey onto the latest shared-storage state under
     * `VaultController`'s synchronized monitor (`F357`/`F359`), avoiding stale-list overwrites
     * when another controller concurrently edited the same Login.
     */
    @Synchronized
    internal fun registerPasskeyAtomically(
        record: PasskeyRecord,
        validatedRp: String,
        cleanRpName: String,
        cleanUser: String,
        attachToItemId: String?,
        vaultId: String?,
        excludedCredentialIds: List<String>,
        expectedSessionEpoch: Long
    ): LoginItem {
        if (!_uiState.value.isUnlocked || sessionEpoch.get() != expectedSessionEpoch) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "Vault is locked")
        }
        refreshPasskeyStorage()
        val items = _uiState.value.items
        if (excludedCredentialIds.isNotEmpty() &&
            passkeyCandidatesInSnapshot(items, validatedRp, excludedCredentialIds).isNotEmpty()
        ) {
            throw KeyfoldCryptoException(KF_ERR_SCOPE_MISMATCH)
        }
        val existing = if (attachToItemId != null) {
            items.firstOrNull { it.id == attachToItemId && it.resolvedItemKind == VaultItemKind.LOGIN }
                ?: throw KeyfoldCryptoException(KF_ERR_SCOPE_MISMATCH)
        } else if (cleanUser.isNotEmpty()) {
            val rpCandidates = items.filter { item ->
                if (item.resolvedItemKind != VaultItemKind.LOGIN || item.isDeleted || item.isArchived) return@filter false
                if (vaultId != null && item.vaultId != vaultId) return@filter false
                val exUser = item.username.trim()
                item.resolvedDomains.any { d ->
                    domainMatchesPasskeyRp(d, validatedRp) || domainMatchesPasskeyRp(validatedRp, d)
                } || item.resolvedPasskeys.any { ep ->
                    val epUser = ep.userName.trim()
                    ep.rpId.equals(validatedRp, ignoreCase = true) &&
                        (exUser.isEmpty() || epUser.isEmpty() || sameUserIgnoringAsciiCase(exUser, epUser))
                }
            }
            // Only ASCII letters fold, as in the core: `ı` and `i`, or `É` and `é`, are two accounts.
            rpCandidates.firstOrNull { it.username.trim() == cleanUser }
                ?: rpCandidates.firstOrNull { sameUserIgnoringAsciiCase(it.username.trim(), cleanUser) }
        } else {
            null
        }
        val rpDomains = if (RustCryptoCore.passkeyIsAutofillDomain(validatedRp)) listOf(validatedRp) else emptyList()
        return if (existing != null) {
            val nextPasskeys = existing.resolvedPasskeys.filter {
                !(it.credentialId == record.credentialId && it.rpId.equals(record.rpId, ignoreCase = true))
            } + record
            val existingHasSecret = existing.password.isNotEmpty() || existing.primaryOTPField != null
            val nextDomains = if (existingHasSecret) {
                existing.resolvedDomains
            } else {
                (existing.resolvedDomains + rpDomains).distinct()
            }
            val existingHasProtectedUsername = existing.sections.orEmpty().hasProtectedPrimaryUsername()
            val resolvedUsername = if (existing.username.trim().isEmpty() && !existingHasProtectedUsername) {
                cleanUser
            } else {
                existing.username
            }
            saveLoginItem(
                existingId = existing.id,
                vaultId = existing.vaultId,
                itemKind = VaultItemKind.LOGIN,
                title = existing.title,
                domains = nextDomains,
                username = resolvedUsername,
                password = existing.password,
                notes = existing.notes,
                devMeta = existing.resolvedDevMeta,
                sections = existing.sections,
                passkeys = nextPasskeys,
                expectedBaseRevisionBase64 = existing.revisionIDBase64,
                skipPreSync = true,
                // Existing passkey-only and password logins can share this username.
                allowDuplicateUsername = true
            )
        } else {
            val title = cleanRpName.ifEmpty {
                suggestPlatformName(listOf(validatedRp), vaultId) ?: validatedRp
            }
            saveLoginItem(
                existingId = null,
                vaultId = vaultId,
                itemKind = VaultItemKind.LOGIN,
                title = title,
                domains = rpDomains,
                username = cleanUser,
                password = "",
                notes = "",
                devMeta = DevCredentialMeta(),
                sections = null,
                passkeys = listOf(record),
                skipPreSync = true
            )
        }
    }

    /**
     * Atomically removes a passkey under `VaultController`'s synchronized monitor so concurrent
     * LAN sync or passkey updates on the same Login item can never be lost via TOCTOU (`F181`).
     */
    @Synchronized
    internal fun removePasskeyAtomically(
        itemId: String,
        rpId: String? = null,
        credentialId: String
    ): LoginItem {
        if (!_uiState.value.isUnlocked) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定，请先解锁")
        }
        syncFromSharedStorageIfChangedStrict()
        val latest = _uiState.value.items.firstOrNull {
            it.id == itemId && it.resolvedItemKind == VaultItemKind.LOGIN && !it.isDeleted
        } ?: throw KeyfoldCryptoException(KF_ERR_SCOPE_MISMATCH)
        val normRp = rpId?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
        val existingPasskeys = latest.resolvedPasskeys
        val remaining = existingPasskeys.filter { pk ->
            if (normRp != null) {
                !(pk.credentialId == credentialId && pk.rpId.equals(normRp, ignoreCase = true))
            } else {
                pk.credentialId != credentialId
            }
        }
        if (remaining.size == existingPasskeys.size) {
            throw KeyfoldCryptoException(KF_ERR_SCOPE_MISMATCH)
        }
        return saveLoginItem(
            existingId = latest.id,
            vaultId = latest.vaultId,
            itemKind = latest.resolvedItemKind,
            title = latest.title,
            domains = latest.resolvedDomains,
            username = latest.username,
            password = latest.password,
            notes = latest.notes,
            devMeta = latest.resolvedDevMeta,
            sections = latest.sections,
            passkeys = remaining,
            expectedBaseRevisionBase64 = latest.revisionIDBase64,
            skipPreSync = true
        )
    }

    @Synchronized internal fun finishDeferredBatchRefresh(
        writtenCount: Int,
        expectedSessionEpoch: Long? = null,
        originalProfileId: String? = null
    ) {
        clearDeferredBatchIndex()
        refreshAfterLocalWrites(writtenCount, expectedSessionEpoch, originalProfileId)
    }

    private fun refreshAfterLocalWrites(writtenCount: Int, expectedSessionEpoch: Long?, originalProfileId: String?) {
        if (writtenCount <= 0) return
        // The writes belong to the original profile regardless of the state of
        // the UI. A failed inventory read must not discard their sync counts.
        val sameSession = expectedSessionEpoch == null || sessionEpoch.get() == expectedSessionEpoch
        val pid = checkNotNull(originalProfileId ?: activeProfile?.id?.takeIf { sameSession })
        val recorded = updateProfileFields(pid) { latest ->
            val merged = latest.queueVersions(writtenCount)
            if (merged.synologyHub?.isApprovedByDSM == true) {
                merged.copy(pendingHubCount = merged.pendingHubCount + writtenCount)
            } else merged
        }
        check(recorded)
        if (sameSession && activeProfile?.id == pid && _uiState.value.isUnlocked) {
            refreshReconstructedStateIfUnlocked(localWritesRecorded = true, requireCompleteState = true)
        }
    }

    @Synchronized private fun persistSealedUpdate(
        input: LoginItem,
        previousRevision: ByteArray? = null,
        additionalParentRevision: ByteArray? = null,
        deferRefresh: Boolean = false,
        expectedSessionEpoch: Long? = null,
        importToken: Any? = null
    ): LoginItem {
        val rootBox = activeRootKey
        val profile = activeProfile
        if (!_uiState.value.isUnlocked || rootBox == null || profile == null) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定，请先解锁")
        }
        if (expectedSessionEpoch != null && sessionEpoch.get() != expectedSessionEpoch) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "会话已切换或已锁定，已中止剩余迁移写入")
        }

        val parents = mutableListOf<ByteArray>()
        if (previousRevision != null) parents.add(previousRevision)
        if (additionalParentRevision != null &&
            (previousRevision == null || !additionalParentRevision.contentEquals(previousRevision))
        ) {
            parents.add(additionalParentRevision)
        }

        val parentRevB64s = parents.map { Base64.getEncoder().encodeToString(it) }
        val hydrated = rehydratePasskeys(input, fallbackRevisionsBase64 = parentRevB64s)
        if (!hydrated.isPermanentlyDeleted &&
            hydrated.resolvedItemKind == VaultItemKind.LOGIN &&
            hydrated.resolvedPasskeys.any { it.privateKeyPkcs8.isBlank() }
        ) {
            throw VaultActionException(
                VaultActionException.Kind.MISSING_PASSKEY_PRIVATE_KEY,
                "通行密钥私钥未能恢复，已拒绝写入不完整记录"
            )
        }
        val payload = gson.toJson(hydrated).toByteArray(Charsets.UTF_8)
        val sealed = rootBox.withBytes { rk ->
            RustCryptoCore.sealItemRecord(
                rootKey = rk,
                vaultId = profile.vaultID,
                generation = profile.keyGeneration,
                revisionId = hydrated.revisionID,
                parents = parents,
                authorDeviceId = profile.localDeviceID,
                plaintext = payload
            )
        }
        // Persist ciphertext to disk BEFORE mutating in-memory secret cache (`F201`).
        storeSealedObject(sealed.sealedBytes, sealed.objectIdHex, profile.spaceIDString, importToken)
        val savedItem = cacheAndRedactPasskeys(hydrated.copy(objectIDHex = sealed.objectIdHex))

        if (deferRefresh) {
            ensureDeferredBatchIndex().recordWrite(savedItem)
        } else {
            clearDeferredBatchIndex()
            refreshReconstructedStateIfUnlocked(newVersions = 1)
        }
        return savedItem
    }

    @Synchronized private fun refreshReconstructedStateIfUnlocked(
        newVersions: Int = 0,
        localWritesRecorded: Boolean = false,
        requireCompleteState: Boolean = false,
        from: String? = null,
        allowAutoPurge: Boolean = true,
        nowMs: Long = System.currentTimeMillis()
    ) {
        val rootBox = activeRootKey ?: return
        val profile = activeProfile ?: return
        if (!_uiState.value.isUnlocked) return

        val state = rootBox.withBytes { rk ->
            SyncEngine.reconstructVaultState(
                rootKey = rk,
                vaultId = profile.vaultID,
                generation = profile.keyGeneration,
                spaceId = profile.spaceIDString,
                storage = storage,
                nowMs = nowMs
            )
        }
        // Hash-ordered PUTs can deliver children first. Never publish a partial history as an empty vault.
        // Patch ONLY state-derived status & pending sync counters onto the latest on-disk profile
        // (`F517`) so concurrent `MainActivity` config edits (`defaultAccountIDs`, `synologyHub`)
        // are NEVER rolled back when `KeyfoldPasskeyActivity` registers a passkey!
        if (state.missingParentHex != null) {
            updateProfileFields(profile.id) { latest ->
                var merged = latest.copy(
                    missingParentHex = if (from != null) state.missingParentHex else state.missingParentHex ?: latest.missingParentHex
                )
                if (newVersions > 0) {
                    merged = merged.queueVersions(newVersions)
                    if (from == null && merged.synologyHub?.isApprovedByDSM == true) {
                        merged = merged.copy(pendingHubCount = merged.pendingHubCount + newVersions)
                    }
                }
                merged
            }
            if (requireCompleteState) {
                throw VaultActionException(
                    VaultActionException.Kind.SHARED_STORAGE_INCOMPLETE,
                    "共享存储同步尚未完整，已中止此安全操作"
                )
            }
            return
        }
        updateCachedHeads(state.headRevisionHexes, profile.spaceIDString)
        var mergedMissingParentHex: String? = null
        updateProfileFields(profile.id) { latest ->
            var merged = latest.copy(
                missingParentHex = if (from != null) state.missingParentHex else state.missingParentHex ?: latest.missingParentHex,
                hasConflict = state.conflicts.isNotEmpty(),
                conflictItemTitle = state.conflicts.firstOrNull()?.itemTitle
            )
            if (newVersions > 0) {
                merged = merged.queueVersions(newVersions)
                if (from == null && merged.synologyHub?.isApprovedByDSM == true) {
                    merged = merged.copy(pendingHubCount = merged.pendingHubCount + newVersions)
                }
            }
            mergedMissingParentHex = merged.missingParentHex
            merged
        }
        if ((newVersions > 0 || localWritesRecorded) && mergedMissingParentHex == null) automaticLan?.changed(except = from)
        synchronized(passkeySecretsLock) { unlockedPasskeySecrets.clear() }
        val redactedItems = state.items.map { cacheAndRedactPasskeys(it) }
        val redactedArchived = state.archivedItems.map { cacheAndRedactPasskeys(it) }
        val redactedDeleted = state.deletedItems.map { cacheAndRedactPasskeys(it) }
        val redactedConflicts = state.conflicts.map { cb ->
            cb.copy(branches = cb.branches.map { cacheAndRedactPasskeys(it) })
        }
        installHeadBranchesAndDigest(state)
        itemsStateGeneration += 1L
        clearDeferredBatchIndex()
        _uiState.update {
            val keptSelected = it.selectedVaultId?.takeIf { sel -> state.vaults.any { v -> v.id == sel } }
            it.copy(
                vaults = state.vaults,
                selectedVaultId = keptSelected,
                items = redactedItems,
                archivedItems = redactedArchived,
                deletedItems = redactedDeleted,
                conflicts = redactedConflicts
            )
        }
        if (allowAutoPurge && state.expiredDeletedItems.isNotEmpty()) {
            runCatching { purgeExpiredItemsInternal(state.expiredDeletedItems, nowMs) }
        }
    }

    private fun updateCachedHeads(heads: List<String>, spaceId: String) {
        synchronized(headsLock) {
            cachedHeadsBySpace[spaceId] = heads
        }
    }

    // MARK: - Stage 3: Real SyncEngine, LAN Direct P2P, X-Wing Pairing & Synology Syncd

    @Synchronized internal fun prepareForLANSync(candidates: StateFlow<List<DiscoveredLanPeer>> = nsdLocator.discoveredPeers) {
        val identity = lanIdentity() ?: return
        if (identity.contacts.isEmpty()) return
        val localId = activeProfile?.localDeviceID?.toHexLower() ?: return
        startLANServer()
        stopAutomaticLanSync()
        nsdLocator.startBrowsing(identity.contacts.keys)
        val routes = combine(manualPeers, candidates) { manual, discovered -> manual + discovered }
        automaticLan = LanAutoSync(localId, identity.contacts.mapValues { it.value.deviceID }, routes) { host, port, tag ->
            syncWithLANPeer(host, port, serviceName = tag)
        }
    }

    // Keep the authenticated routing hint only for this unlock. NSD wins when both are available.
    private fun rememberAddress(deviceID: String, host: String, port: Int) {
        val entry = lanIdentity()?.contacts?.entries?.firstOrNull { it.value.deviceID == deviceID } ?: return
        val peer = DiscoveredLanPeer(entry.key, entry.value.name, host.trim(), port)
        manualPeers.update { peers -> peers.filterNot { it.id == peer.id } + peer }
    }

    private fun stopAutomaticLanSync() {
        automaticLan?.stop()
        automaticLan = null
        nsdLocator.stopBrowsing()
    }

    private fun IdentityProfile.queueVersions(count: Int): IdentityProfile {
        val peers = trustedPeers.map {
            if (lanLinks?.containsKey(it.deviceIDHex) == true) it.copy(pendingVersions = it.pendingVersions + count) else it
        }
        return copy(trustedPeers = peers, pendingPeerCount = peers.maxOfOrNull { it.pendingVersions } ?: 0)
    }

    private fun IdentityProfile.verifiedWith(id: String, notifyAutomaticLan: Boolean = true): IdentityProfile {
        if (notifyAutomaticLan) {
            automaticLan?.verified(id)
        }
        val now = System.currentTimeMillis()
        val peers = trustedPeers.map {
            if (it.deviceIDHex == id) it.copy(lastVerifiedAtMs = now, pendingVersions = 0) else it
        }
        return copy(trustedPeers = peers, lastPeerVerifiedAtMs = now,
            pendingPeerCount = peers.maxOfOrNull { it.pendingVersions } ?: 0)
    }

    private fun IdentityProfile.deliveredTo(id: String, notifyAutomaticLan: Boolean = true): IdentityProfile {
        if (notifyAutomaticLan) {
            automaticLan?.verified(id)
        }
        val now = System.currentTimeMillis()
        val peers = trustedPeers.map {
            if (it.deviceIDHex == id) it.copy(lastCiphertextDeliveredAtMs = now, pendingVersions = 0) else it
        }
        return copy(trustedPeers = peers, lastPeerDeliveredAtMs = now,
            pendingPeerCount = peers.maxOfOrNull { it.pendingVersions } ?: 0)
    }

    private fun startTagRotationTimer() {
        tagRotationJob?.cancel()
        tagRotationJob = CoroutineScope(Dispatchers.Default).launch {
            while (true) {
                val nowMs = System.currentTimeMillis()
                val nextHourMs = (Math.floorDiv(nowMs, 3_600_000L) + 1L) * 3_600_000L + 2_000L
                delay((nextHourMs - nowMs).coerceAtLeast(5_000L))
                synchronized(this@VaultController) {
                    if (lanServer == null) return@launch
                    lanServer?.advertise(advertisement())
                }
            }
        }
    }

    @Synchronized fun startLANServer(port: Int = 0, advertiseNsd: Boolean = true): Int {
        lanServer?.let { existing ->
            if (existing.boundPort > 0) {
                _uiState.update { it.copy(lanListeningPort = existing.boundPort) }
                return existing.boundPort
            }
        }
        val deviceName = currentDeviceDisplayName()
        val delegate = object : LanPeerSyncServer.Delegate {
            override fun identities(): List<LanIdentity> = lanIdentities()
            override val sessionLock: Any get() = this@VaultController
            override fun deviceName(): String = deviceName

            override fun listObjects(spaceId: String, after: String?): ObjectPage {
                val all = storage.listSealedObjectIds(spaceId)
                val filtered = if (after != null) all.filter { it > after } else all
                val page = filtered.take(100)
                val next = if (filtered.size > 100) page.lastOrNull() else null
                return ObjectPage(page, next)
            }

            override fun fetchObject(spaceId: String, objectId: String): ByteArray? =
                storage.loadSealedObject(objectId, spaceId)

            override fun receiveObject(spaceId: String, peerId: String, objectId: String, bytes: ByteArray): Boolean =
                synchronized(this@VaultController) {
                    val state = _uiState.value
                    if (state.isUnlocked) {
                        val p = state.activeProfile ?: return false
                        val box = activeRootKey ?: return false
                        if (p.spaceIDString != spaceId) return false
                        return try {
                            box.withBytes { RustCryptoCore.openItemRecord(it, p.vaultID, p.keyGeneration, bytes) }
                            if (storage.loadSealedObject(objectId, spaceId) != null) return true
                            // Refused while an import holds the vault: the peer is told
                            // "rejected", keeps the record, and offers it again.
                            storeSealedObject(bytes, objectId, spaceId)
                            refreshReconstructedStateIfUnlocked(newVersions = 1, from = peerId)
                            true
                        } catch (_: Exception) { false }
                    }
                    // Locked blind-ciphertext mode: ZERO VaultRootKey touched!
                    val lockedProfile = state.profiles.firstOrNull {
                        it.spaceIDString == spaceId && it.syncWhileLocked && it.lanLinks?.containsKey(peerId) == true
                    } ?: return false
                    if (!SyncEngine.validateBlindKFR1(bytes, lockedProfile.vaultID, lockedProfile.keyGeneration, objectId)) {
                        return false
                    }
                    if (storage.loadSealedObject(objectId, spaceId) != null) return true
                    val currentCount = storage.listSealedObjectIds(spaceId).size
                    val currentBytes = storage.totalObjectsBytes(spaceId)
                    if (currentCount >= SyncEngine.MAX_LOCKED_OBJECT_COUNT ||
                        currentBytes + bytes.size.toLong() > SyncEngine.MAX_LOCKED_SPACE_BYTES
                    ) {
                        return false
                    }
                    return try {
                        storeSealedObject(bytes, objectId, spaceId)
                        updateProfileFields(lockedProfile.id) { latest ->
                            latest.copy(unverifiedLockedObjectCount = latest.unverifiedLockedObjectCount + 1)
                        }
                        true
                    } catch (_: Exception) { false }
                }

            override fun exchangeCheckpoint(
                spaceId: String,
                peerId: String,
                remote: List<String>,
                remoteLocked: Boolean,
                remoteDigest: String?
            ): PeerCheckpointReply {
                val ids = storage.listSealedObjectIds(spaceId)
                val digest = storage.objectsDigest(spaceId)
                val state = _uiState.value
                if (state.isUnlocked) {
                    val p = state.activeProfile
                    if (p != null && p.spaceIDString == spaceId) {
                        // Refresh from shared storage before confirming checkpoint (`F538`) so a new
                        // passkey written by `KeyfoldPasskeyActivity` is NEVER masked by stale heads!
                        val cachedDigest = synchronized(passkeySecretsLock) { lastSyncedObjectsDigest }
                        if (cachedDigest != digest) {
                            runCatching { syncFromSharedStorageIfChangedStrict() }
                        }
                        val refreshedIds = storage.listSealedObjectIds(spaceId)
                        val refreshedDigest = storage.objectsDigest(spaceId)
                        val updatedDigest = synchronized(passkeySecretsLock) { lastSyncedObjectsDigest }
                        val headsFresh = refreshedDigest.isNotEmpty() && updatedDigest == refreshedDigest
                        val local = if (headsFresh) {
                            synchronized(headsLock) { cachedHeadsBySpace[spaceId].orEmpty() }
                        } else {
                            emptyList()
                        }
                        var replyHeads = local
                        var replyDigest = refreshedDigest
                        var replyCount = refreshedIds.size
                        // Re-verify `objectsDigest` INSIDE the cross-process catalog lock (`F556`)
                        // so any passkey written by `KeyfoldPasskeyActivity` after `refreshedDigest`
                        // was sampled NEVER has its `pendingVersions` cleared or stale heads confirmed!
                        if (headsFresh && !remoteLocked && p.missingParentHex == null && local.toSet() == remote.toSet()) {
                            var verifiedUnderLock = false
                            var staleDigestUnderLock: String? = null
                            val persisted = updateProfileFields(p.id) { latest ->
                                val lockDigest = storage.objectsDigest(spaceId)
                                if (lockDigest.isEmpty() || lockDigest != refreshedDigest || latest.missingParentHex != null) {
                                    staleDigestUnderLock = lockDigest
                                    latest
                                } else {
                                    verifiedUnderLock = true
                                    latest.verifiedWith(peerId, notifyAutomaticLan = false)
                                }
                            }
                            if (persisted && verifiedUnderLock) {
                                automaticLan?.verified(peerId)
                            } else if (staleDigestUnderLock != null) {
                                replyHeads = emptyList()
                                replyDigest = staleDigestUnderLock!!
                                replyCount = storage.listSealedObjectIds(spaceId).size
                            }
                        }
                        return PeerCheckpointReply(heads = replyHeads, locked = false, objectDigest = replyDigest, objectCount = replyCount)
                    }
                    val local = synchronized(headsLock) { cachedHeadsBySpace[spaceId].orEmpty() }
                    return PeerCheckpointReply(heads = local, locked = false, objectDigest = digest, objectCount = ids.size)
                }
                val eligible = state.profiles.any {
                    it.spaceIDString == spaceId && it.syncWhileLocked && it.lanLinks?.containsKey(peerId) == true
                }
                return if (eligible) {
                    PeerCheckpointReply(heads = emptyList(), locked = true, objectDigest = digest, objectCount = ids.size)
                } else {
                    PeerCheckpointReply(heads = emptyList(), locked = true, objectDigest = "", objectCount = 0)
                }
            }

            override fun activePairingSession(): EphemeralPairingSession? = synchronized(pairingLock) {
                currentPairingSession
            }

            override fun onPairingRejected(session: EphemeralPairingSession) {
                synchronized(this@VaultController) {
                    if (synchronized(pairingLock) { currentPairingSession === session }) cancelReceivingPairing()
                }
            }

            override fun onPairingReceived(payload: PairingSecretPayload, session: EphemeralPairingSession): String? =
                synchronized(this@VaultController) {
                    if (synchronized(pairingLock) { currentPairingSession !== session }) return null
                    runCatching { importPairedPayload(payload) }.getOrNull()
                }
        }

        val server = LanPeerSyncServer(
            context = if (advertiseNsd) appContext else null,
            advertiseName = if (advertiseNsd) advertisement() else null,
            requestedPort = port,
            delegate = delegate
        )
        val bound = server.start()
        lanServer = server
        if (advertiseNsd) startTagRotationTimer()
        _uiState.update { it.copy(lanListeningPort = bound) }
        return bound
    }

    @Synchronized fun stopLANServer() {
        stopAutomaticLanSync()
        tagRotationJob?.cancel()
        tagRotationJob = null
        manualPeers.value = emptyList()
        cancelReceivingPairing()
        lanServer?.stop()
        lanServer = null
        _uiState.update { it.copy(lanListeningPort = null) }
    }

    suspend fun syncWithTransport(
        transport: CiphertextTransport,
        channel: SyncChannelKind,
        checkpointVerifier: (suspend (List<String>, String) -> CheckpointOutcome)? = null
    ): SyncRunSummary {
        val session = activeRootKey
        return syncMutex.withLock {
            if (activeRootKey !== session) throw VaultActionException(VaultActionException.Kind.LOCKED, "身份已切换")
            performSync(transport, channel, checkpointVerifier)
        }
    }

    private suspend fun performSync(
        transport: CiphertextTransport,
        channel: SyncChannelKind,
        checkpointVerifier: (suspend (List<String>, String) -> CheckpointOutcome)?
    ): SyncRunSummary {
        val rootBox = activeRootKey
        val profile = activeProfile
        if (!_uiState.value.isUnlocked || rootBox == null || profile == null) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定，无法同步")
        }

        val initialHeads = synchronized(headsLock) { cachedHeadsBySpace[profile.spaceIDString] }
        val preSyncProfile = runCatching {
            storage.loadProfiles(secretStore).firstOrNull { it.id == profile.id }
        }.getOrNull() ?: profile
        _uiState.update { it.copy(isSyncing = true) }
        return try {
            val rootKeyCopy = rootBox.withBytes { it.copyOf() }
            val (summary, reconstructed) = try {
                SyncEngine.sync(
                    transport = transport,
                    channel = channel,
                    rootKey = rootKeyCopy,
                    vaultId = profile.vaultID,
                    generation = profile.keyGeneration,
                    spaceId = profile.spaceIDString,
                    storage = storage,
                    checkpointVerifier = checkpointVerifier
                )
            } finally {
                Arrays.fill(rootKeyCopy, 0)
            }

            synchronized(this) {
                if (!_uiState.value.isUnlocked || activeRootKey !== rootBox || activeProfile?.id != profile.id) {
                    throw VaultActionException(VaultActionException.Kind.LOCKED, "同步期间已锁定或切换身份")
                }
                if (summary.missingParentHex != null) {
                    val targetId = (activeProfile ?: profile).id
                    updateProfileFields(targetId) { latest ->
                        latest.copy(missingParentHex = summary.missingParentHex)
                    }
                    _uiState.update { it.copy(syncActivityLog = summary.logLines) }
                    return summary
                }
                fun currentHeads() = synchronized(headsLock) { cachedHeadsBySpace[profile.spaceIDString] }
                val snapshot = reconstructed.headRevisionHexes.toSet()
                val changed = currentHeads().orEmpty().toSet() != snapshot
                // Detect BOTH in-memory head mutations AND out-of-controller `KeyfoldPasskeyActivity`
                // writes to shared storage while `checkpointVerifier` awaited (`F538`/`F539`).
                val postSyncDiskDigest = runCatching { storage.objectsDigestStrict(profile.spaceIDString) }.getOrNull()
                val diskDiverged = reconstructed.objectsDigest.isNotEmpty() && postSyncDiskDigest != reconstructed.objectsDigest
                if (initialHeads != currentHeads() || diskDiverged) {
                    refreshReconstructedStateIfUnlocked()
                    val refreshedDigest = runCatching { storage.objectsDigestStrict(profile.spaceIDString) }.getOrNull()
                    if (snapshot != currentHeads().orEmpty().toSet() ||
                        (reconstructed.objectsDigest.isNotEmpty() && refreshedDigest != reconstructed.objectsDigest)
                    ) {
                        automaticLan?.changed()
                        val log = listOf("同步时有新的更改，将在下次同步时核对。")
                        _uiState.update { it.copy(syncActivityLog = log) }
                        return summary.copy(checkpointVerified = false, logLines = log)
                    }
                }
                updateCachedHeads(reconstructed.headRevisionHexes, profile.spaceIDString)
                val id = (transport as? LanPeerTransport)?.peerID
                if (changed) {
                    automaticLan?.changed(except = id)
                }
                val prePeerPending = id?.let { pid ->
                    preSyncProfile.trustedPeers.firstOrNull { it.deviceIDHex == pid }?.pendingVersions
                } ?: 0
                val preHubPending = preSyncProfile.pendingHubCount
                var clearPeerPendingAfterMerge = false
                val persistedSyncProfile = updateProfileFields(profile.id) { latest ->
                    var merged = latest.copy(
                        hasConflict = reconstructed.conflicts.isNotEmpty(),
                        conflictItemTitle = reconstructed.conflicts.firstOrNull()?.itemTitle,
                        missingParentHex = summary.missingParentHex
                    )
                    if (changed) {
                        merged = merged.queueVersions(maxOf(1, summary.downloadedCount))
                    }
                    if (channel == SyncChannelKind.PEER_DIRECT) {
                        val curPeerPending = id?.let { pid ->
                            latest.trustedPeers.firstOrNull { it.deviceIDHex == pid }?.pendingVersions
                        } ?: 0
                        val concurrentDelta = maxOf(0, curPeerPending - prePeerPending)
                        merged = when {
                            summary.checkpointVerified && id != null -> merged.verifiedWith(id, notifyAutomaticLan = false)
                            summary.peerLockedDelivered && id != null -> merged.deliveredTo(id, notifyAutomaticLan = false)
                            else -> merged.copy(lastPeerVerifiedAtMs = null)
                        }
                        if (id != null && concurrentDelta > 0 && (summary.checkpointVerified || summary.peerLockedDelivered)) {
                            val restoredPeers = merged.trustedPeers.map { peer ->
                                if (peer.deviceIDHex == id) peer.copy(pendingVersions = concurrentDelta) else peer
                            }
                            merged = merged.copy(
                                trustedPeers = restoredPeers,
                                pendingPeerCount = restoredPeers.maxOfOrNull { it.pendingVersions } ?: 0
                            )
                        }
                        clearPeerPendingAfterMerge = (id != null && concurrentDelta == 0 && (summary.checkpointVerified || summary.peerLockedDelivered))
                    } else {
                        val hub = merged.synologyHub?.copy(lastSyncedAtMs = System.currentTimeMillis(), isSimulatedOffline = false)
                        merged = merged.copy(
                            pendingHubCount = maxOf(0, merged.pendingHubCount - preHubPending),
                            synologyHub = hub
                        )
                    }
                    merged
                }
                if (persistedSyncProfile && clearPeerPendingAfterMerge && id != null) {
                    automaticLan?.verified(id)
                }
                synchronized(passkeySecretsLock) { unlockedPasskeySecrets.clear() }
                val redactedItems = reconstructed.items.map { cacheAndRedactPasskeys(it) }
                val redactedArchived = reconstructed.archivedItems.map { cacheAndRedactPasskeys(it) }
                val redactedDeleted = reconstructed.deletedItems.map { cacheAndRedactPasskeys(it) }
                val redactedConflicts = reconstructed.conflicts.map { cb ->
                    cb.copy(branches = cb.branches.map { cacheAndRedactPasskeys(it) })
                }
                installHeadBranchesAndDigest(reconstructed)
                _uiState.update {
                    val keptSelected = it.selectedVaultId?.takeIf { sel -> reconstructed.vaults.any { v -> v.id == sel } }
                    it.copy(
                        vaults = reconstructed.vaults,
                        selectedVaultId = keptSelected,
                        items = redactedItems,
                        archivedItems = redactedArchived,
                        deletedItems = redactedDeleted,
                        conflicts = redactedConflicts,
                        syncActivityLog = summary.logLines
                    )
                }
                if (reconstructed.expiredDeletedItems.isNotEmpty()) {
                    runCatching { purgeExpiredItemsInternal(reconstructed.expiredDeletedItems, System.currentTimeMillis()) }
                }
            }
            summary
        } finally {
            _uiState.update { it.copy(isSyncing = false) }
        }
    }

    suspend fun syncWithLANPeer(
        host: String, port: Int, serviceName: String? = null
    ): SyncRunSummary {
        val box = activeRootKey ?: throw LanPeerException("请先解锁")
        val identity = lanIdentity() ?: throw LanPeerException("请先解锁")
        if (identity.contacts.isEmpty()) throw LanPeerException("请先完成面对面配对")
        val expected = serviceName?.let {
            identity.contacts[it]?.deviceID ?: throw LanPeerException("这台设备未配对")
        }
        val transport = LanPeerTransport(host.trim(), port, identity.space, expected) {
            if (activeRootKey === box) lanIdentity() else null
        }
        val result = syncWithTransport(transport, SyncChannelKind.PEER_DIRECT, checkpointVerifier = { heads, localDigest ->
            val remote = transport.exchangeCheckpoint(heads, localLocked = false, localObjectDigest = localDigest)
            if (remote.remoteLocked) {
                if (remote.remoteObjectDigest == localDigest) CheckpointOutcome.PEER_LOCKED_DELIVERED
                else CheckpointOutcome.MISMATCH
            } else {
                if (heads.toSet() == remote.remoteHeads.toSet()) CheckpointOutcome.VERIFIED
                else CheckpointOutcome.MISMATCH
            }
        })
        if (serviceName == null && (result.checkpointVerified || result.peerLockedDelivered)) synchronized(this) {
            if (activeRootKey === box) transport.peerID?.let { rememberAddress(it, host, port) }
        }
        return result
    }

    // MARK: - Face-to-Face X-Wing HPKE Pairing

    private fun replacePairingSession(session: EphemeralPairingSession?) {
        synchronized(pairingLock) {
            currentPairingSession?.cancel()
            currentPairingSession = session
        }
    }

    @Synchronized fun startReceivingPairing(port: Int = 0, advertiseNsd: Boolean = true): Triple<Int, PairingOfferDTO, String> {
        val boundPort = startLANServer(port = port, advertiseNsd = advertiseNsd)
        val session = EphemeralPairingSession(receiverDeviceName = currentDeviceDisplayName())
        expiry?.cancel()
        expiry = CoroutineScope(Dispatchers.Default).launch {
            delay(180_000)
            synchronized(this@VaultController) {
                if (synchronized(pairingLock) { currentPairingSession === session }) cancelReceivingPairing()
            }
        }
        replacePairingSession(session)
        val fp = computePairingOfferFingerprint(session.offer)
        _uiState.update {
            it.copy(
                activePairingOffer = session.offer, lastPairedNotice = null,
                activePairingFingerprint = fp, pairingCode = session.code
            )
        }
        lanServer?.advertise(advertisement())
        return Triple(boundPort, session.offer, fp)
    }

    @Synchronized fun cancelReceivingPairing() {
        expiry?.cancel()
        expiry = null
        replacePairingSession(null)
        _uiState.update {
            it.copy(activePairingOffer = null, activePairingFingerprint = null, pairingCode = null)
        }
        lanServer?.advertise(advertisement())
    }

    suspend fun fetchPeerPairingOffer(host: String, port: Int): Pair<PairingOfferDTO, String> {
        val transport = LanPeerTransport(host.trim(), port, activeProfile?.spaceIDString ?: "")
        val offer = transport.fetchPairingOffer()
        require(offer.protocolVersion == 2)
        val fp = computePairingOfferFingerprint(offer)
        return offer to fp
    }

    suspend fun completeXWingPairingAsSender(
        offer: PairingOfferDTO, host: String, port: Int, code: String, manualAddress: Boolean = false
    ): String {
        require(offer.protocolVersion == 2 && code.matches(Regex("[0-9]{8}")) &&
            offer.expiresAtUnix >= System.currentTimeMillis() / 1000)
        val box = activeRootKey ?: throw LanPeerException("请先解锁")
        val linkSecret = RustCryptoCore.generateRootKey()
        val profile = activeProfile
        if (!_uiState.value.isUnlocked || profile == null) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "请先解锁要配对的身份")
        }
        val recipientPk = offer.xwingPublicKey ?: throw KeyfoldCryptoException(KF_ERR_MALFORMED_ENCODING)
        val sessionNonce = offer.sessionNonce ?: throw KeyfoldCryptoException(KF_ERR_MALFORMED_ENCODING)

        val secretKey = secretStore.loadSecretKey(profile.vaultID)
        val wrappedRoot = storage.loadWrappedRootKey(profile.spaceIDString)
        val discoveryKeyBytes = profile.lanDiscoveryKey
            ?.let { runCatching { Base64.getDecoder().decode(it) }.getOrNull() }
            ?.takeIf { it.size == 32 }
            ?: RustCryptoCore.generateRootKey().also { fresh ->
                synchronized(this) {
                    activeProfile?.takeIf { it.id == profile.id }?.let { cur ->
                        persistPairing(cur.copy(lanDiscoveryKey = Base64.getEncoder().encodeToString(fresh)))
                    }
                }
            }
        val payload = try {
            PairingSecretPayload.fromBytes(
                vaultId = profile.vaultID,
                displayName = profile.displayName,
                glyphRaw = profile.glyph.raw,
                keyGeneration = profile.keyGeneration,
                secretKey = secretKey,
                wrappedRootKey = wrappedRoot,
                linkSecret = linkSecret,
                lanDiscoveryKey = discoveryKeyBytes,
                senderDeviceName = currentDeviceDisplayName(),
                senderDeviceIDHex = profile.localDeviceID.toHexLower()
            )
        } finally {
            Arrays.fill(secretKey, 0)
        }

        val plaintext = gson.toJson(payload).toByteArray(Charsets.UTF_8)
        val aad = RustCryptoCore.buildPairingAad(sessionNonce)
        val sealed = try {
            RustCryptoCore.sealXWingHPKE(
                recipientPublicKey = recipientPk,
                info = ("keyfold/v2/pair-lan/" + code).toByteArray(Charsets.UTF_8),
                aad = aad,
                plaintext = plaintext
            )
        } finally {
            Arrays.fill(plaintext, 0)
        }

        val transport = LanPeerTransport(host.trim(), port, profile.spaceIDString)
        val remote = transport.submitPairingPayload(sealed.encapsulatedKey, aad, sealed.ciphertext, linkSecret, offer)
        synchronized(this) {
            val current = activeProfile ?: throw LanPeerException("身份已切换")
            require(box === activeRootKey && current.id == profile.id && remote != current.localDeviceID.toHexLower())
            val paired = bind(current, remote, offer.receiverDeviceName, payload.linkSecret, _uiState.value.items.size)
            persistPairing(paired)
            if (manualAddress) rememberAddress(remote, host, port)
            lanServer?.advertise(advertisement())
        }
        return offer.receiverDeviceName
    }

    private fun bind(p: IdentityProfile, remote: String, name: String, seed: String, pending: Int = 0): IdentityProfile {
        val peer = TrustedPeer(name = name, deviceIDHex = remote, pendingVersions = pending)
        return p.copy(trustedPeers = p.trustedPeers.filterNot { it.deviceIDHex == remote } + peer,
            pendingPeerCount = maxOf(p.pendingPeerCount, pending),
            lanLinks = p.lanLinks.orEmpty() + (remote to seed), lastPeerVerifiedAtMs = null)
    }

    private fun persistPairing(profile: IdentityProfile) {
        val merged = storage.upsertProfileAtomically(secretStore, profile)
        _uiState.update { it.copy(profiles = merged) }
    }

    private fun importPairedPayload(payload: PairingSecretPayload): String {
        catalogError?.let { throw it }
        val vaultId = payload.vaultIDBytes
        val secret = payload.secretKeyBytes
        val wrap = payload.wrappedRootKeyBytes
        val enc = Base64.getEncoder()
        val profile = try {
            val discoveryKey = Base64.getDecoder().decode(payload.lanDiscoveryKey)
            require(vaultId.size == 16 && secret.size == 32 && Base64.getDecoder().decode(payload.linkSecret).size == 32 &&
                discoveryKey.size == 32 &&
                wrap.size == 115 && wrap.copyOf(4).contentEquals("KFW1".toByteArray()) &&
                LanIdentity.validID(payload.senderDeviceIDHex) && payload.keyGeneration > 0)
            val existing = _uiState.value.profiles.firstOrNull { it.vaultID.contentEquals(vaultId) }
            if (existing != null) {
                val original = secretStore.loadSecretKey(vaultId)
                try {
                    require(existing.keyGeneration == payload.keyGeneration && java.security.MessageDigest.isEqual(original, secret))
                } finally { original.fill(0) }
                if (existing.lanDiscoveryKey == null) existing.copy(lanDiscoveryKey = payload.lanDiscoveryKey) else existing
            } else {
                val created = IdentityProfile(
                    vaultIDBase64 = enc.encodeToString(vaultId), displayName = payload.displayName,
                    glyph = IdentityGlyph.fromRaw(payload.glyphRaw), keyGeneration = payload.keyGeneration,
                    localDeviceIDBase64 = enc.encodeToString(RustCryptoCore.generateVaultID()),
                    lanDiscoveryKey = payload.lanDiscoveryKey
                )
                secretStore.saveSecretKey(secret, vaultId)
                storage.saveWrappedRootKey(wrap, created.spaceIDString)
                created
            }
        } finally { secret.fill(0) }
        val local = profile.localDeviceID.toHexLower()
        require(local != payload.senderDeviceIDHex)
        persistPairing(bind(profile, payload.senderDeviceIDHex, payload.senderDeviceName, payload.linkSecret))
        lockCurrentSession()
        _uiState.update { it.copy(selectedProfileId = profile.id, lastPairedNotice = "已接收配对身份，请输入主密码解锁") }
        lanServer?.advertise(advertisement())
        return local
    }

    // MARK: - Explicit 2-Parent Conflict Merge (`PreserveBranches -> SingleHead`)

    fun resolveConflict(
        itemId: String,
        title: String,
        domain: String = "",
        domains: List<String>? = null,
        username: String,
        password: String,
        notes: String,
        sections: List<FieldSection>,
        itemKind: VaultItemKind? = null,
        devMeta: DevCredentialMeta? = null,
        passkeys: List<PasskeyRecord>? = null,
        selectedRevisionIDBase64: String? = null
    ): LoginItem {
        val profile = activeProfile
        if (!_uiState.value.isUnlocked || profile == null) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定")
        }
        val conflict = _uiState.value.conflicts.firstOrNull { it.id == itemId }
            ?: throw VaultActionException(VaultActionException.Kind.EMPTY_REQUIRED_FIELDS, "未找到待合并的冲突记录")
        val selected = conflict.branches.firstOrNull {
            selectedRevisionIDBase64 == null || it.revisionIDBase64 == selectedRevisionIDBase64
        } ?: throw VaultActionException(VaultActionException.Kind.EMPTY_REQUIRED_FIELDS, "未找到待合并的冲突记录")
        val other = conflict.branches.firstOrNull { it.revisionIDBase64 != selected.revisionIDBase64 }
            ?: throw VaultActionException(VaultActionException.Kind.EMPTY_REQUIRED_FIELDS, "冲突分支数量不足")
        val parents = listOf(selected, other)

        val revBytes = RustCryptoCore.generateRootKey()
        val now = System.currentTimeMillis()
        val resolvedKind = itemKind ?: selected.resolvedItemKind
        val resolvedMeta = (devMeta ?: selected.resolvedDevMeta).safe()
        val resolvedVaultId = parents.firstOrNull { b ->
            _uiState.value.vaults.any { it.id == b.vaultId }
        }?.vaultId ?: ensureDefaultVaultId()
        val resolvedDomains = if (domains != null) {
            DomainDirectory.normalizeDomainsLossy(domains)
        } else {
            val d = domain.trim().lowercase()
            if (d.isEmpty()) emptyList() else listOf(d)
        }
        val resolvedPasskeys = when {
            resolvedKind != VaultItemKind.LOGIN -> emptyList()
            passkeys != null -> passkeys.map { it.safe() }
            else -> unionPasskeyRecords(emptyList(), parents)
        }
        val merged = LoginItem(
            id = itemId,
            vaultId = resolvedVaultId,
            isDeleted = false,
            itemKind = resolvedKind,
            title = title.trim(),
            domains = resolvedDomains,
            username = username.trim(),
            password = password,
            notes = notes.trim(),
            devMeta = resolvedMeta,
            isFavorite = conflict.branches.any { it.isFavorite },
            sections = if (sections.isEmpty()) listOf(FieldSection(name = "", fields = emptyList())) else sections,
            passkeys = resolvedPasskeys,
            updatedAtMs = now,
            lastUsedAtMs = now,
            revisionIDBase64 = Base64.getEncoder().encodeToString(revBytes),
            authorDeviceName = currentDeviceDisplayName(),
            keyGeneration = profile.keyGeneration,
            dualSignatureVerified = false
        )

        val saved = persistSealedUpdate(
            merged,
            previousRevision = selected.revisionID,
            additionalParentRevision = other.revisionID
        )
        _uiState.update {
            it.copy(syncActivityLog = it.syncActivityLog + "已保存所选版本 ${saved.shortRevisionHex}，冲突已解决。")
        }
        return saved
    }

    /**
     * Generates a REAL cryptographic two-branch concurrent conflict on the first account
     * so users can verify real Rust `core/sync` `PreserveBranches` detection & 2-parent merge.
     */
    fun triggerConcurrentConflictDemo() {
        val rootBox = activeRootKey ?: return
        val profile = activeProfile ?: return
        if (!_uiState.value.isUnlocked) return

        val rawBase = _uiState.value.items.firstOrNull()
        val base = rawBase?.let { rehydratePasskeys(it) }
        if (base != null) {
            try {
                val remoteDeviceId = RustCryptoCore.generateVaultID()
                val localRev = RustCryptoCore.generateRootKey()
                val remoteRev = RustCryptoCore.generateRootKey()
                val remoteName = "MacBook Pro"
                val enc = Base64.getEncoder()

                val localBranch = base.copy(
                    revisionIDBase64 = enc.encodeToString(localRev),
                    password = "${base.password}_android",
                    notes = (if (base.notes.isEmpty()) "" else "${base.notes}\n") + "本机 Android 离线更新了密码",
                    updatedAtMs = System.currentTimeMillis(),
                    authorDeviceName = currentDeviceDisplayName()
                )
                val remoteBranch = base.copy(
                    revisionIDBase64 = enc.encodeToString(remoteRev),
                    password = "${base.password}_mac",
                    notes = (if (base.notes.isEmpty()) "" else "${base.notes}\n") + "$remoteName 离线更新了密码",
                    updatedAtMs = System.currentTimeMillis() - 30_000L,
                    authorDeviceName = remoteName
                )

                val (sealedLocal, sealedRemote) = rootBox.withBytes { rk ->
                    val a = RustCryptoCore.sealItemRecord(
                        rootKey = rk,
                        vaultId = profile.vaultID,
                        generation = profile.keyGeneration,
                        revisionId = localRev,
                        parents = listOf(base.revisionID),
                        authorDeviceId = profile.localDeviceID,
                        plaintext = gson.toJson(localBranch).toByteArray(Charsets.UTF_8)
                    )
                    val b = RustCryptoCore.sealItemRecord(
                        rootKey = rk,
                        vaultId = profile.vaultID,
                        generation = profile.keyGeneration,
                        revisionId = remoteRev,
                        parents = listOf(base.revisionID),
                        authorDeviceId = remoteDeviceId,
                        plaintext = gson.toJson(remoteBranch).toByteArray(Charsets.UTF_8)
                    )
                    a to b
                }
                storeSealedObject(sealedLocal.sealedBytes, sealedLocal.objectIdHex, profile.spaceIDString)
                storeSealedObject(sealedRemote.sealedBytes, sealedRemote.objectIdHex, profile.spaceIDString)
                refreshReconstructedStateIfUnlocked(newVersions = 2)
                _uiState.update {
                    it.copy(
                        syncActivityLog = listOf(
                            "$remoteName 上的版本 ${remoteBranch.shortRevisionHex} 与本机版本 ${localBranch.shortRevisionHex} 不同。",
                            "两个版本都已保留，请选择要使用的版本。"
                        )
                    )
                }
                return
            } catch (e: Exception) {
                _uiState.update { it.copy(lastErrorMessage = "构造冲突测试失败：${e.message}") }
            }
        }
        updateProfileFields(profile.id) { latest -> latest.copy(hasConflict = true) }
    }

    // MARK: - Offline Emergency Kit Recovery (`KF1-...` + Master Password + KFW1)

    suspend fun recoverIdentity(
        displayName: String,
        glyph: IdentityGlyph = IdentityGlyph.USER,
        emergencyKit: String,
        masterPassword: String,
        wrappedRootKeyEnvelope: ByteArray,
        synologyEndpoint: String? = null,
        synologyToken: String? = null
    ): IdentityProfile {
        catalogError?.let { throw it }
        val trimmed = displayName.trim()
        if (trimmed.isEmpty()) throw KeyfoldCryptoException(KF_ERR_INVALID_LENGTH)
        if (masterPassword.isEmpty()) throw KeyfoldCryptoException(KF_ERR_INVALID_PASSWORD)

        val startedEpoch = currentSessionEpoch()
        _uiState.update { it.copy(isBusy = true, lastErrorMessage = null) }
        try {
            val (vaultId, generation, secretKey, rootKey) = withContext(Dispatchers.Default) {
                val sk = RustCryptoCore.parseSecretKey(emergencyKit)
                val header = RustCryptoCore.parseRootWrapHeader(wrappedRootKeyEnvelope)
                val unwrapped = RustCryptoCore.unwrapRootKey(
                    envelope = wrappedRootKeyEnvelope,
                    masterPassword = masterPassword,
                    secretKey = sk,
                    expectedVaultId = header.vaultId
                )
                Quadruple(header.vaultId, unwrapped.generation, sk, unwrapped.rootKey)
            }

            val hubCfg = if (!synologyEndpoint.isNullOrBlank()) {
                SynologyHubConfig(
                    endpointURL = synologyEndpoint.trim(),
                    tlsFingerprint = "verified-on-connect",
                    deviceAuthPublicKeyFingerprint = "P256:android",
                    authToken = synologyToken?.ifBlank { "keyfold-dev-token" } ?: "keyfold-dev-token",
                    isApprovedByDSM = true
                )
            } else null
            try {
                return installRecovered(
                    freshProfile(vaultId, trimmed, glyph, generation, hubCfg),
                    masterPassword, secretKey, rootKey, wrappedRootKeyEnvelope, startedEpoch
                )
            } finally {
                Arrays.fill(secretKey, 0)
                Arrays.fill(rootKey, 0)
            }
        } catch (e: Exception) {
            val message = (e as? VaultBackupException)?.let { localizedText(it.key) } ?: e.message
            _uiState.update { it.copy(isBusy = false, lastErrorMessage = message) }
            throw e
        }
    }

    private fun freshProfile(
        vaultId: ByteArray, name: String, glyph: IdentityGlyph, generation: Int, hub: SynologyHubConfig? = null
    ): IdentityProfile {
        val enc = Base64.getEncoder()
        return IdentityProfile(
            vaultIDBase64 = enc.encodeToString(vaultId),
            displayName = name,
            glyph = glyph,
            keyGeneration = generation,
            localDeviceIDBase64 = enc.encodeToString(RustCryptoCore.generateVaultID()),
            synologyHub = hub,
            lanDiscoveryKey = enc.encodeToString(RustCryptoCore.generateRootKey())
        )
    }

    /**
     * Installs an identity whose root key was just opened, and unlocks it. An identity that is
     * already in the catalog keeps its own settings. Leaving the app locks it, and a recovery
     * that is still running must not open the vault afterwards, so [startedEpoch] has to match.
     */
    @Synchronized private fun installRecovered(
        fresh: IdentityProfile, masterPassword: String, secretKey: ByteArray, rootKey: ByteArray,
        envelope: ByteArray, startedEpoch: Long
    ): IdentityProfile {
        if (sessionEpoch.get() != startedEpoch) throw VaultBackupException("backup.restoreLocked")
        val profile = _uiState.value.profiles.firstOrNull { it.vaultIDBase64 == fresh.vaultIDBase64 } ?: fresh
        secretStore.saveSecretKey(secretKey, profile.vaultID)
        storage.saveWrappedRootKey(envelope, profile.spaceIDString)
        runCatching { deviceUnlock(profile)?.remove() }
        val persistedProfiles = storage.upsertProfileAtomically(secretStore, profile)

        if (_uiState.value.selectedProfileId != profile.id) lockCurrentSession()
        activeRootKey?.wipe()
        activeRootKey = MutableSecretBox(rootKey)
        passwordVerifiedAt = QuickPolicy.now()
        typedPasswordIsWeak = !RustCryptoCore.assessMasterPassword(masterPassword, profile.displayName).isAccepted
        _uiState.update {
            it.copy(
                profiles = persistedProfiles,
                selectedProfileId = profile.id,
                isUnlocked = true,
                isBusy = false
            )
        }
        lanServer?.advertise(advertisement())
        refreshReconstructedStateIfUnlocked()
        return profile
    }

    // MARK: - One-File Backup (`.kfbackup`)

    /** `null` while locked: whether records changed is known only after unlocking. */
    internal fun backupStatus(): VaultBackupStatus? {
        val state = _uiState.value
        val profile = state.activeProfile
        if (!state.isUnlocked || profile == null) return null
        val last = storage.loadLastBackup(profile.spaceIDString)
        val wrap = runCatching { storage.loadWrappedRootKey(profile.spaceIDString) }.getOrDefault(ByteArray(0))
        val digest = synchronized(passkeySecretsLock) { lastSyncedObjectsDigest }.orEmpty()
        val changed = last?.fingerprint != BackupBridge.fingerprint(digest, wrap)
        return VaultBackupStatus(
            lastAtMs = last?.atMs,
            changed = changed,
            remind = KeyfoldNative.backupReminder(
                state.items.isNotEmpty() || state.archivedItems.isNotEmpty(),
                profile.trustedPeers.isNotEmpty() || profile.synologyHub?.lastSyncedAtMs != null,
                last?.atMs ?: -1L, changed, System.currentTimeMillis()
            )
        )
    }

    /**
     * Reads, verifies and encrypts everything before the user picks a place for the file.
     * Android moves the app to the background for that, which may lock it.
     */
    internal suspend fun prepareBackup(): PreparedBackup {
        val epoch = currentSessionEpoch()
        return withContext(Dispatchers.IO) {
            backupFileAccess {
                val (profile, root) = synchronized(this@VaultController) {
                    activeProfile?.takeIf { currentProfileIdForSession(epoch) == it.id } to activeRootKey
                }
                if (profile == null || root == null) throw VaultBackupException("backup.sessionChanged")
                val space = profile.spaceIDString
                val (wrap, objects) = try {
                    storage.loadWrappedRootKey(space) to storage.loadAllSealedObjectsStrict(space)
                } catch (_: Exception) {
                    throw VaultBackupException("backup.localDamaged")
                }
                val createdMs = System.currentTimeMillis()
                val file = try {
                    root.withBytes { key ->
                        BackupBridge.build(key, wrap, createdMs, profile.displayName, profile.glyph.raw, objects.map { it.second })
                    }
                } catch (_: VaultActionException) {
                    throw VaultBackupException("backup.sessionChanged")
                }
                if (currentProfileIdForSession(epoch) != profile.id) throw VaultBackupException("backup.sessionChanged")
                val day = java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.US).format(java.util.Date(createdMs))
                val digest = EncryptedVaultStorage.digestForObjectIds(objects.map { it.first })
                PreparedBackup(
                    file = file,
                    fileName = KeyfoldNative.backupFileName(profile.displayName.toByteArray(), day.toByteArray()),
                    spaceId = space,
                    last = LastBackup(createdMs, BackupBridge.fingerprint(digest, wrap))
                )
            }
        }
    }

    /** Call once the file is written. Failing to note the time only means an earlier reminder. */
    internal fun rememberBackup(prepared: PreparedBackup) {
        runCatching { storage.saveLastBackup(prepared.last, prepared.spaceId) }
        _uiState.update { it.copy(backupsSaved = it.backupsSaved + 1) }
    }

    /**
     * Restores a complete identity without a sync hub. Nothing on this device changes
     * until the password, the emergency kit and every record in the file are verified.
     */
    internal suspend fun restoreBackup(file: ByteArray, emergencyKit: String, masterPassword: String): IdentityProfile {
        catalogError?.let { throw it }
        val startedEpoch = currentSessionEpoch()
        _uiState.update { it.copy(isBusy = true, lastErrorMessage = null) }
        try {
            return withContext(Dispatchers.IO) {
                backupFileAccess {
                    val wrap = BackupBridge.wrappedRoot(file)
                    val vaultId = RustCryptoCore.parseRootWrapHeader(wrap).vaultId
                    val secretKey = try {
                        RustCryptoCore.parseSecretKey(emergencyKit)
                    } catch (_: KeyfoldCryptoException) {
                        throw VaultBackupException("backup.badKit")
                    }
                    try {
                        if (hasUsableIdentity(vaultId)) throw VaultBackupException("backup.exists")
                        val opened = try {
                            RustCryptoCore.unwrapRootKey(wrap, masterPassword, secretKey, vaultId)
                        } catch (_: KeyfoldCryptoException) {
                            throw VaultBackupException("backup.wrongSecret")
                        }
                        try {
                            installBackup(file, wrap, vaultId, secretKey, opened, masterPassword, startedEpoch)
                        } finally {
                            Arrays.fill(opened.rootKey, 0)
                        }
                    } finally {
                        Arrays.fill(secretKey, 0)
                    }
                }
            }
        } finally {
            _uiState.update { it.copy(isBusy = false) }
        }
    }

    private fun installBackup(
        file: ByteArray, wrap: ByteArray, vaultId: ByteArray, secretKey: ByteArray, opened: UnwrappedRootKey,
        masterPassword: String, startedEpoch: Long
    ): IdentityProfile {
        val backup = BackupBridge.open(file, opened.rootKey)
        val fresh = freshProfile(vaultId, backup.name, IdentityGlyph.fromRaw(backup.glyph), opened.generation)
        val space = fresh.spaceIDString
        val hadSpace = storage.hasSpace(space)
        val hadKey = secretStore.hasSecretKey(vaultId)
        try {
            storage.IncomingBatch(space).use { batch ->
                for ((id, bytes) in backup.objects) batch.stage(bytes, id)
                batch.commit()
            }
            val state = SyncEngine.reconstructVaultState(
                rootKey = opened.rootKey, vaultId = vaultId, generation = opened.generation, spaceId = space, storage = storage
            )
            if (state.missingParentHex != null || state.vaults.isEmpty()) throw VaultBackupException("backup.damaged")
            val profile = installRecovered(fresh, masterPassword, secretKey, opened.rootKey, wrap, startedEpoch)
            val digest = EncryptedVaultStorage.digestForObjectIds(backup.objects.map { it.first })
            // The data is back. Failing to note the backup time only means an earlier reminder.
            runCatching { storage.saveLastBackup(LastBackup(backup.createdMs, BackupBridge.fingerprint(digest, wrap)), space) }
            return profile
        } catch (e: Exception) {
            if (_uiState.value.profiles.none { it.vaultIDBase64 == fresh.vaultIDBase64 }) {
                if (!hadSpace) storage.deleteSpace(space)
                if (!hadKey) secretStore.deleteSecretKey(vaultId)
            }
            throw e
        }
    }

    /** A backup may hold an older password. It must never replace a working identity. */
    private fun hasUsableIdentity(vaultId: ByteArray): Boolean {
        val profile = _uiState.value.profiles.firstOrNull { it.vaultID.contentEquals(vaultId) } ?: return false
        return runCatching {
            secretStore.loadSecretKey(vaultId).fill(0)
            storage.loadWrappedRootKey(profile.spaceIDString)
        }.isSuccess
    }

    /**
     * Fetches the encrypted `KFW1` root wrap from a self-hosted `keyfold-syncd` / Synology Hub,
     * unwraps it offline with the 14-group Emergency Kit + Master Password, then pulls all sealed objects.
     */
    suspend fun recoverIdentityFromHub(
        displayName: String,
        glyph: IdentityGlyph = IdentityGlyph.USER,
        emergencyKit: String,
        masterPassword: String,
        spaceId: String,
        endpointUrl: String,
        authToken: String
    ): IdentityProfile {
        val cleanSpace = spaceId.trim()
        if (!cleanSpace.startsWith("sp_") || cleanSpace.length != 35) {
            throw KeyfoldCryptoException(KF_ERR_MALFORMED_ENCODING)
        }
        val client = SynologyHubClient(
            baseUrl = endpointUrl.trim(),
            spaceId = cleanSpace,
            authTokenProvider = { authToken.ifBlank { "keyfold-dev-token" } }
        )
        val wrappedRoot = client.fetchRootWrap()
        val profile = recoverIdentity(
            displayName = displayName,
            glyph = glyph,
            emergencyKit = emergencyKit,
            masterPassword = masterPassword,
            wrappedRootKeyEnvelope = wrappedRoot,
            synologyEndpoint = endpointUrl.trim(),
            synologyToken = authToken
        )
        val summary = syncWithTransport(client, SyncChannelKind.SYNOLOGY_HUB)
        if (summary.missingParentHex != null || _uiState.value.vaults.isEmpty()) {
            throw TransportException(localizedText("sync.restoreIncomplete"))
        }
        return profile
    }

    // MARK: - Synology / Self-Hosted `keyfold-syncd` Hub Operations

    fun initiateSynologyBinding(
        endpointUrl: String, authToken: String = "keyfold-dev-token", requestCode: String? = null
    ) {
        val profile = activeProfile ?: return
        val hub = SynologyHubConfig(
            endpointURL = endpointUrl.trim(),
            tlsFingerprint = "3E77 9BF1 81A4 5D28 700E 3AB2 1190 44FC 68ED 10B7 2C55 8A94 1B3D 75C6 09FA 24B1",
            deviceAuthPublicKeyFingerprint = "P256:android-${profile.localDeviceID.take(4).toByteArray().toHexLower()}",
            authToken = authToken.ifBlank { "keyfold-dev-token" },
            isApprovedByDSM = false,
            isSimulatedOffline = false,
            lastSyncedAtMs = null,
            requestCode = requestCode
        )
        updateProfileFields(profile.id) { latest -> latest.copy(synologyHub = hub) }
    }

    fun approveSynologyBinding() {
        val profile = activeProfile ?: return
        if (profile.synologyHub == null) return
        val initialPending = maxOf(1, _uiState.value.items.size)
        updateProfileFields(profile.id) { latest ->
            val latestHub = latest.synologyHub ?: return@updateProfileFields latest
            latest.copy(
                synologyHub = latestHub.copy(isApprovedByDSM = true, requestCode = null),
                pendingHubCount = maxOf(latest.pendingHubCount, initialPending)
            )
        }
    }

    /**
     * Asks the sync center for access. An administrator approves it in the center's console.
     * Returns the text to show when the request could not be made.
     */
    suspend fun requestHubAccess(endpointUrl: String): String? {
        val profile = activeProfile ?: return null
        if (!_uiState.value.isUnlocked || profile.synologyHub?.isApprovedByDSM == true) return null
        val endpoint = endpointUrl.trim()
        if (SynologyHubClient.evaluateNetworkSafety(endpoint) == SynologyNetworkSafety.INVALID_URL) {
            return localizedText("sync.hubAddressInvalid")
        }
        val request = try {
            SynologyHubClient(endpoint, profile.spaceIDString, { "" }).requestAccess(currentDeviceDisplayName())
        } catch (e: CancellationException) {
            throw e
        } catch (e: HubAccessException) {
            return localizedText(e.key)
        } catch (_: Exception) {
            return localizedText("sync.hubAskOffline")
        }
        // Locked or switched meanwhile. The unused request expires in the center.
        if (!_uiState.value.isUnlocked || activeProfile?.id != profile.id) return null
        initiateSynologyBinding(endpoint, request.token, request.code)
        return null
    }

    /**
     * Checks a request that is still waiting. A rejection removes it from this device. The caller
     * starts the first sync after [HubAccessAnswer.APPROVED].
     */
    suspend fun checkHubAccess(): HubAccessAnswer {
        val profile = activeProfile ?: return HubAccessAnswer.UNKNOWN
        val hub = profile.synologyHub?.takeIf { it.isWaitingForApproval } ?: return HubAccessAnswer.UNKNOWN
        if (!_uiState.value.isUnlocked) return HubAccessAnswer.UNKNOWN
        val answer = try {
            SynologyHubClient(hub.endpointURL, profile.spaceIDString, { hub.authToken }).accessAnswer()
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            return HubAccessAnswer.UNKNOWN
        }
        val latest = activeProfile?.takeIf { it.id == profile.id && _uiState.value.isUnlocked }?.synologyHub
        if (latest?.isWaitingForApproval != true || latest.authToken != hub.authToken) return HubAccessAnswer.UNKNOWN
        when (answer) {
            HubAccessAnswer.APPROVED -> approveSynologyBinding()
            HubAccessAnswer.REJECTED -> cancelHubRequest()
            HubAccessAnswer.WAITING, HubAccessAnswer.UNKNOWN -> Unit
        }
        return answer
    }

    fun cancelHubRequest() {
        val profile = activeProfile ?: return
        updateProfileFields(profile.id) { latest ->
            if (latest.synologyHub?.isWaitingForApproval == true) latest.copy(synologyHub = null) else latest
        }
    }

    suspend fun runSynologyAsyncSync() {
        val profile = activeProfile ?: return
        val hub = profile.synologyHub ?: return
        if (!_uiState.value.isUnlocked || !hub.isApprovedByDSM) return

        val client = SynologyHubClient(
            baseUrl = hub.endpointURL,
            spaceId = profile.spaceIDString,
            authTokenProvider = { hub.authToken }
        )
        try {
            storage.uploadWrap(profile.spaceIDString, client)
            if (!_uiState.value.isUnlocked || activeProfile?.id != profile.id) return
            syncWithTransport(client, SyncChannelKind.SYNOLOGY_HUB)
        } catch (e: Exception) {
            if (!_uiState.value.isUnlocked || activeProfile?.id != profile.id) return
            if (e.message in setOf("sync.wrapConflict", "sync.unsupportedRecord", "sync.invalidHistory", "sync.inventoryLimit")) {
                val message = localizedText(e.message.orEmpty())
                _uiState.update { it.copy(lastErrorMessage = message, syncActivityLog = listOf(message)) }
                return
            }
            updateProfileFields(profile.id) { latest ->
                val latestHub = latest.synologyHub ?: return@updateProfileFields latest
                latest.copy(synologyHub = latestHub.copy(isSimulatedOffline = true))
            }
            _uiState.update {
                it.copy(
                    syncActivityLog = listOf(
                        "[离线保护] 无法连接自建中心 ${hub.hostDisplay}：${e.message}",
                        "更改已保存在本机，网络恢复后可继续同步。"
                    )
                )
            }
        }
    }

    /**
     * Blind-ciphertext bidirectional Synology Hub sync while LOCKED (zero VaultRootKey, zero SecretKey).
     * Polls `/v0/spaces/{space}/summary` first to skip pagination when digests already match.
     */
    suspend fun syncSynologyHubWhileLocked(profileId: String? = null): Pair<Int, Int>? = syncMutex.withLock {
        if (_uiState.value.isUnlocked) return@withLock null
        val profile = if (profileId != null) {
            _uiState.value.profiles.firstOrNull { it.id == profileId }
        } else {
            activeProfile
        } ?: return@withLock null
        val hub = profile.synologyHub ?: return@withLock null
        if (!profile.syncWhileLocked || !hub.isApprovedByDSM) return@withLock null

        _uiState.update { it.copy(isSyncing = true) }
        val client = SynologyHubClient(
            baseUrl = hub.endpointURL,
            spaceId = profile.spaceIDString,
            authTokenProvider = { hub.authToken }
        )
        try {
            val preHubPending = runCatching {
                storage.loadProfiles(secretStore).firstOrNull { it.id == profile.id }?.pendingHubCount
            }.getOrNull() ?: profile.pendingHubCount
            val localDigest = storage.objectsDigest(profile.spaceIDString)
            storage.uploadWrap(profile.spaceIDString, client)
            val summary = runCatching { client.fetchSummary() }.getOrNull()
            if (summary != null && summary.object_digest == localDigest && summary.has_root_wrap) {
                if (_uiState.value.isUnlocked) return@withLock null
                updateProfileFields(profile.id) { latest ->
                    val latestHub = latest.synologyHub?.copy(
                        lastSyncedAtMs = System.currentTimeMillis(),
                        isSimulatedOffline = false
                    )
                    latest.copy(
                        pendingHubCount = maxOf(0, latest.pendingHubCount - preHubPending),
                        synologyHub = latestHub
                    )
                }
                val notice = KeyfoldI18n.tr(appContext, "sync.lockedSyncDone", "up" to 0, "down" to 0)
                _uiState.update { it.copy(lockedSyncNotice = notice) }
                return@withLock (0 to 0)
            }
            val result = SyncEngine.syncBlindWhileLocked(
                transport = client,
                channel = SyncChannelKind.SYNOLOGY_HUB,
                vaultId = profile.vaultID,
                generation = profile.keyGeneration,
                spaceId = profile.spaceIDString,
                storage = storage
            )
            if (_uiState.value.isUnlocked) return@withLock null
            updateProfileFields(profile.id) { latest ->
                val latestHub = latest.synologyHub?.copy(
                    lastSyncedAtMs = System.currentTimeMillis(),
                    isSimulatedOffline = false
                )
                latest.copy(
                    pendingHubCount = maxOf(0, latest.pendingHubCount - preHubPending),
                    unverifiedLockedObjectCount = latest.unverifiedLockedObjectCount + result.downloaded,
                    synologyHub = latestHub
                )
            }
            val notice = KeyfoldI18n.tr(
                appContext,
                "sync.lockedSyncDone",
                "up" to result.uploaded,
                "down" to result.downloaded
            )
            _uiState.update { it.copy(lockedSyncNotice = notice) }
            result.uploaded to result.downloaded
        } catch (e: Exception) {
            if (e.message == "sync.wrapConflict" && !_uiState.value.isUnlocked && activeProfile?.id == profile.id) {
                _uiState.update { it.copy(lockedSyncNotice = localizedText("sync.wrapConflict")) }
                return@withLock null
            }
            if (!_uiState.value.isUnlocked) {
                updateProfileFields(profile.id) { latest ->
                    val latestHub = latest.synologyHub ?: return@updateProfileFields latest
                    latest.copy(synologyHub = latestHub.copy(isSimulatedOffline = true))
                }
            }
            null
        } finally {
            _uiState.update { it.copy(isSyncing = false) }
        }
    }

    fun toggleSynologyOfflineDemo() {
        val profile = activeProfile ?: return
        if (profile.synologyHub == null) return
        updateProfileFields(profile.id) { latest ->
            val latestHub = latest.synologyHub ?: return@updateProfileFields latest
            latest.copy(synologyHub = latestHub.copy(isSimulatedOffline = !latestHub.isSimulatedOffline))
        }
    }

    fun triggerHistoryGapDemo() {
        val profile = activeProfile ?: return
        updateProfileFields(profile.id) { latest -> latest.copy(missingParentHex = "rev_84c1e20d") }
        _uiState.update {
            it.copy(
                syncActivityLog = listOf(
                    "[保护阻断] 群晖返回历史缺少前序版本 rev_84c1e20d",
                    "缺少部分记录，同步已暂停。本机记录已保留。"
                )
            )
        }
    }

    fun clearHistoryGapDemo() {
        val profile = activeProfile ?: return
        updateProfileFields(profile.id) { latest -> latest.copy(missingParentHex = null) }
    }

    fun unbindSynologyHub() {
        val profile = activeProfile ?: return
        updateProfileFields(profile.id) { latest ->
            latest.copy(
                synologyHub = null,
                pendingHubCount = 0,
                missingParentHex = null
            )
        }
    }

    fun hasLocalSecretKey(profile: IdentityProfile): Boolean = secretStore.hasSecretKey(profile.vaultID)

    /**
     * Reloads the shared `profiles.json` catalog from disk so an independent controller
     * (`KeyfoldPasskeyActivity`) picks up newly added identities or config updates from
     * `MainActivity` without overwriting them (`R27`).
     */
    @Synchronized
    fun reloadProfilesFromStorage() {
        val loaded = runCatching { storage.loadProfiles(secretStore) }.getOrNull() ?: return
        catalogError = null
        _uiState.update { state ->
            val keptSelected = state.selectedProfileId?.takeIf { sel -> loaded.any { it.id == sel } }
                ?: loaded.firstOrNull()?.id
            state.copy(profiles = loaded, selectedProfileId = keptSelected)
        }
    }

    private fun updateProfileFields(profileId: String, transform: (IdentityProfile) -> IdentityProfile): Boolean {
        if (catalogError != null) return false
        return try {
            val merged = storage.updateProfileAtomically(secretStore, profileId, transform)
            _uiState.update { state ->
                val keptSelected = state.selectedProfileId?.takeIf { sel -> merged.any { it.id == sel } }
                    ?: merged.firstOrNull()?.id
                state.copy(profiles = merged, selectedProfileId = keptSelected)
            }
            true
        } catch (e: Exception) {
            _uiState.update { state ->
                state.copy(lastErrorMessage = "本机身份设置保存失败：${e.message}")
            }
            false
        }
    }

    private fun currentDeviceDisplayName(): String {
        if (!deviceDisplayNameOverride.isNullOrBlank()) return deviceDisplayNameOverride
        val model = runCatching { Build.MODEL }.getOrNull()
        return if (!model.isNullOrBlank()) model else "Android"
    }

    private data class Quadruple<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)
}

fun List<FieldSection>.hasProtectedPrimaryUsername(): Boolean {
    val sentinelId = RustCryptoCore.primaryProtectedUsernameFieldId()
    return asSequence()
        .flatMap { it.fields.asSequence() }
        .any {
            it.type == ExtraFieldType.PASSWORD &&
                it.id.equals(sentinelId, ignoreCase = true) &&
                it.value.trim().isNotEmpty()
        }
}
