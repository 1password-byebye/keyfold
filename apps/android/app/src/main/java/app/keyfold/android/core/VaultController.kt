package app.keyfold.android.core

import android.content.Context
import android.os.Build
import com.google.gson.Gson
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
    val lockedSyncNotice: String? = null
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

    @Volatile
    private var transientAutoLockSkipUntilMs: Long = 0L

    fun setPrivacyShield(active: Boolean) {
        _uiState.update { it.copy(isPrivacyShieldActive = active) }
    }

    /**
     * Briefly defers `onStop()` auto-lock when the user explicitly opens an OS system dialog
     * (MediaProjection screen-window chooser or Photo Picker) for offline QR code capture.
     */
    fun allowTransientSystemCapture(durationMs: Long = 20_000L) {
        transientAutoLockSkipUntilMs = System.currentTimeMillis() + durationMs.coerceIn(5_000L, 30_000L)
    }

    fun consumeTransientSystemCaptureLockBypass(): Boolean {
        val now = System.currentTimeMillis()
        return now < transientAutoLockSkipUntilMs
    }

    fun clearTransientSystemCaptureLockBypass() {
        transientAutoLockSkipUntilMs = 0L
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

    private fun ensureDefaultVaultId(): String {
        _uiState.value.defaultVault?.let { return it.id }
        val defaultName = KeyfoldI18n.tr(appContext, "vault.defaultName")
            .takeIf { it.isNotBlank() && it != "vault.defaultName" } ?: "个人"
        return createVault(name = defaultName, icon = VaultIcon.USER, color = VaultColor.INDIGO, notes = "", markAsDefault = true).id
    }

    private fun mergeParentsForVault(vault: VaultRecord): List<ByteArray> {
        val heads = vault.headRevisionIDs
        return when {
            heads.size >= 2 -> listOf(heads[0], heads[1])
            heads.size == 1 -> listOf(heads[0])
            else -> listOf(vault.revisionID)
        }
    }

    @Synchronized
    private fun sealAndWriteVaultRecord(input: VaultRecord, parents: List<ByteArray>): VaultRecord {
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
        storage.saveSealedObject(sealed.sealedBytes, sealed.objectIdHex, profile.spaceIDString)
        return input.copy(objectIDHex = sealed.objectIdHex)
    }

    @Synchronized
    private fun sealAndWriteItemRecord(input: LoginItem, parents: List<ByteArray>): LoginItem {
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
        storage.saveSealedObject(sealed.sealedBytes, sealed.objectIdHex, profile.spaceIDString)
        return input.copy(objectIDHex = sealed.objectIdHex)
    }

    @Synchronized
    fun createVault(
        name: String,
        icon: VaultIcon = VaultIcon.LOCK,
        color: VaultColor = VaultColor.INDIGO,
        notes: String = "",
        markAsDefault: Boolean = false
    ): VaultRecord {
        val profile = activeProfile
        if (!_uiState.value.isUnlocked || profile == null) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定，请先解锁")
        }
        val trimmed = name.trim()
        if (trimmed.isEmpty()) {
            throw VaultActionException(VaultActionException.Kind.EMPTY_VAULT_NAME, KeyfoldI18n.tr(appContext, "vault.errEmptyName"))
        }
        val currentVaults = _uiState.value.vaults
        if (currentVaults.any { it.name.equals(trimmed, ignoreCase = true) }) {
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
                sealAndWriteVaultRecord(demoted, mergeParentsForVault(oldDef))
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
        val saved = sealAndWriteVaultRecord(created, emptyList())
        written++
        refreshReconstructedStateIfUnlocked(newVersions = written)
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
                    val moved = item.copy(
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
                    val tombstone = item.copy(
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
        if (_uiState.value.vaults.none { it.id == targetVaultId }) {
            throw VaultActionException(VaultActionException.Kind.INVALID_TARGET_VAULT, KeyfoldI18n.tr(appContext, "vault.errInvalidTarget"))
        }
        val oldItem = _uiState.value.items.firstOrNull { it.id == itemId }
            ?: throw VaultActionException(VaultActionException.Kind.EMPTY_REQUIRED_FIELDS, "未找到记录")
        if (oldItem.vaultId == targetVaultId) return oldItem
        val moved = oldItem.copy(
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
        val oldItem = _uiState.value.items.firstOrNull { it.id == itemId }
            ?: throw VaultActionException(VaultActionException.Kind.EMPTY_REQUIRED_FIELDS, "未找到记录")
        val archived = oldItem.copy(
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
        val oldItem = _uiState.value.archivedItems.firstOrNull { it.id == itemId }
            ?: throw VaultActionException(VaultActionException.Kind.EMPTY_REQUIRED_FIELDS, "未找到存档记录")
        val targetVaultId = if (_uiState.value.vaults.any { it.id == oldItem.vaultId }) {
            oldItem.vaultId
        } else {
            ensureDefaultVaultId()
        }
        val restored = oldItem.copy(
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
        val oldItem = _uiState.value.items.firstOrNull { it.id == itemId }
            ?: _uiState.value.archivedItems.firstOrNull { it.id == itemId }
            ?: return
        val tombstone = oldItem.copy(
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
        val oldItem = _uiState.value.deletedItems.firstOrNull { it.id == itemId }
            ?: throw VaultActionException(VaultActionException.Kind.EMPTY_REQUIRED_FIELDS, "未找到最近删除的记录")
        val targetVaultId = if (_uiState.value.vaults.any { it.id == oldItem.vaultId }) {
            oldItem.vaultId
        } else {
            ensureDefaultVaultId()
        }
        val restored = oldItem.copy(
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
        dualSignatureVerified = true
    )

    private fun mergeParentsForItem(item: LoginItem): List<ByteArray> {
        val heads = item.headRevisionBytes()
        return if (heads.size >= 2) listOf(heads[0], heads[1]) else listOf(heads.firstOrNull() ?: item.revisionID)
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
        val newDefaults = profile.defaultAccountIDs.toMutableMap().apply {
            put(normalized, accountId)
            if (target.groupKey != normalized && !target.groupKey.startsWith("item:")) {
                put(target.groupKey, accountId)
            }
        }
        updateProfile(profile.copy(defaultAccountIDs = newDefaults))
    }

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

            val updatedProfiles = _uiState.value.profiles + profile
            storage.saveProfiles(updatedProfiles, secretStore)

            activeRootKey?.wipe()
            activeRootKey = MutableSecretBox(rootKey)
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

        _uiState.update { it.copy(isBusy = true, lastErrorMessage = null) }
        try {
            val secretKey = secretStore.loadSecretKey(profile.vaultID)
            val existingEnvelope = storage.loadWrappedRootKey(profile.spaceIDString)

            val newEnvelope = withContext(Dispatchers.Default) {
                try {
                    val unwrapped = try {
                        RustCryptoCore.unwrapRootKey(existingEnvelope, currentPassword, secretKey, profile.vaultID)
                    } catch (_: Exception) {
                        throw VaultActionException(VaultActionException.Kind.WRONG_CURRENT_PASSWORD, "当前主密码验证失败")
                    }
                    try {
                        RustCryptoCore.wrapRootKey(
                            rootKey = unwrapped.rootKey,
                            masterPassword = newPassword,
                            secretKey = secretKey,
                            vaultId = profile.vaultID,
                            generation = unwrapped.generation
                        )
                    } finally {
                        Arrays.fill(unwrapped.rootKey, 0)
                    }
                } finally {
                    Arrays.fill(secretKey, 0)
                }
            }
            storage.saveWrappedRootKey(newEnvelope, profile.spaceIDString)
            _uiState.update { it.copy(isBusy = false) }
        } catch (e: Exception) {
            _uiState.update { it.copy(isBusy = false, lastErrorMessage = e.message) }
            throw e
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

    suspend fun unlockSelectedIdentity(masterPassword: String): Boolean {
        val profile = activeProfile ?: run {
            _uiState.update { it.copy(lastErrorMessage = "未选择要解锁的身份") }
            return false
        }
        if (masterPassword.isEmpty()) {
            _uiState.update { it.copy(lastErrorMessage = "请输入主密码") }
            return false
        }

        _uiState.update { it.copy(isBusy = true, lastErrorMessage = null) }
        return try {
            val secretKey = secretStore.loadSecretKey(profile.vaultID)
            val wrappedEnvelope = storage.loadWrappedRootKey(profile.spaceIDString)

            val (rootKey, state) = withContext(Dispatchers.Default) {
                try {
                    val unwrapped = RustCryptoCore.unwrapRootKey(
                        envelope = wrappedEnvelope,
                        masterPassword = masterPassword,
                        secretKey = secretKey,
                        expectedVaultId = profile.vaultID
                    )
                    val reconstructed = SyncEngine.reconstructVaultState(
                        rootKey = unwrapped.rootKey,
                        vaultId = profile.vaultID,
                        generation = unwrapped.generation,
                        spaceId = profile.spaceIDString,
                        storage = storage
                    )
                    unwrapped.rootKey to reconstructed
                } finally {
                    Arrays.fill(secretKey, 0)
                }
            }

            activeRootKey?.wipe()
            activeRootKey = MutableSecretBox(rootKey)
            Arrays.fill(rootKey, 0)

            updateCachedHeads(state.headRevisionHexes, profile.spaceIDString)
            val updated = profile.copy(
                hasConflict = state.conflicts.isNotEmpty(),
                conflictItemTitle = state.conflicts.firstOrNull()?.itemTitle,
                missingParentHex = state.missingParentHex,
                unverifiedLockedObjectCount = 0
            )
            updateProfile(updated)
            _uiState.update {
                val keptSelected = it.selectedVaultId?.takeIf { sel -> state.vaults.any { v -> v.id == sel } }
                it.copy(
                    vaults = state.vaults,
                    selectedVaultId = keptSelected,
                    items = state.items,
                    archivedItems = state.archivedItems,
                    deletedItems = state.deletedItems,
                    conflicts = state.conflicts,
                    isUnlocked = true,
                    isBusy = false,
                    lockedSyncNotice = null
                )
            }
            if (state.expiredDeletedItems.isNotEmpty()) {
                runCatching { purgeExpiredItemsInternal(state.expiredDeletedItems, System.currentTimeMillis()) }
            }
            lanServer?.advertise(advertisement())
            true
        } catch (e: KeyfoldCryptoException) {
            val msg = if (e.code == KF_ERR_AUTH_FAILED) {
                KeyfoldI18n.tr(appContext, "auth.errWrongPw")
            } else {
                "无法解锁。${e.message}"
            }
            _uiState.update { it.copy(isBusy = false, lastErrorMessage = msg) }
            false
        } catch (e: KeystoreNotFoundException) {
            _uiState.update { it.copy(isBusy = false, lastErrorMessage = e.message) }
            false
        } catch (e: Exception) {
            _uiState.update { it.copy(isBusy = false, lastErrorMessage = "无法解锁。${e.message}") }
            false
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
        stopAutomaticLanSync()
        manualPeers.value = emptyList()
        activeRootKey?.wipe()
        activeRootKey = null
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
        updateProfile(profile.copy(syncWhileLockedRaw = enabled))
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
        sections: List<FieldSection>? = null
    ): LoginItem {
        val profile = activeProfile
        if (!_uiState.value.isUnlocked || profile == null) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定，请先解锁")
        }

        val oldItem = existingId?.let { id -> _uiState.value.items.firstOrNull { it.id == id } }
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
            else -> ensureDefaultVaultId()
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
        val cleanUser = username.trim()
        val cleanMeta = devMeta.safe()
        val targetGroupKey = if (itemKind == VaultItemKind.LOGIN && cleanDomain.isNotEmpty()) {
            DomainDirectory.registrableDomain(cleanDomain)
        } else {
            null
        }
        val existingSiteInVault = targetGroupKey?.let { accountsForGroupKey(it, resolvedVaultId) } ?: emptyList()

        val cleanTitle = title.trim().ifEmpty {
            if (itemKind == VaultItemKind.LOGIN && cleanDomains.isNotEmpty()) {
                suggestPlatformName(cleanDomains, resolvedVaultId) ?: cleanDomain
            } else {
                ""
            }
        }

        if (cleanTitle.isEmpty()) {
            throw VaultActionException(VaultActionException.Kind.EMPTY_REQUIRED_FIELDS, "请填写条目名称")
        }

        when (itemKind) {
            VaultItemKind.LOGIN -> {
                if (cleanUser.isEmpty() || password.isEmpty()) {
                    throw VaultActionException(VaultActionException.Kind.EMPTY_REQUIRED_FIELDS, "请填写平台名称、用户名和密码")
                }
                if (cleanDomains.isNotEmpty() && existingSiteInVault.any { it.username == cleanUser && it.id != existingId }) {
                    throw VaultActionException(VaultActionException.Kind.DUPLICATE_USERNAME, "这个用户名已存在，请打开原账号编辑")
                }
            }

            VaultItemKind.API_CREDENTIAL -> {
                if (cleanUser.isEmpty() && password.isEmpty()) {
                    throw VaultActionException(VaultActionException.Kind.EMPTY_REQUIRED_FIELDS, "请填写 Access Key (AK) 或 Secret Key / Token")
                }
            }

            VaultItemKind.SERVER -> {
                if (cleanMeta.host.trim().isEmpty() && cleanDomain.isEmpty()) {
                    throw VaultActionException(VaultActionException.Kind.EMPTY_REQUIRED_FIELDS, "请填写服务器主机地址或 IP")
                }
                if (cleanUser.isEmpty() && password.isEmpty() && cleanMeta.sshPrivateKey.trim().isEmpty()) {
                    throw VaultActionException(VaultActionException.Kind.EMPTY_REQUIRED_FIELDS, "请填写 SSH 用户名、密码或私钥 PEM")
                }
            }

            VaultItemKind.DATABASE -> {
                if (cleanMeta.host.trim().isEmpty()) {
                    throw VaultActionException(VaultActionException.Kind.EMPTY_REQUIRED_FIELDS, "请填写数据库主机地址")
                }
            }

            VaultItemKind.SECURE_NOTE -> {
                if (notes.trim().isEmpty() && password.isEmpty()) {
                    throw VaultActionException(VaultActionException.Kind.EMPTY_REQUIRED_FIELDS, "请填写加密笔记或密钥正文")
                }
            }
        }

        val revBytes = RustCryptoCore.generateRootKey()
        val now = System.currentTimeMillis()
        val normalizedSections = if (!sections.isNullOrEmpty()) {
            sections
        } else {
            listOf(FieldSection(name = "", fields = emptyList()))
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
            notes = notes.trim(),
            devMeta = cleanMeta,
            isFavorite = oldItem?.isFavorite ?: existingSiteInVault.firstOrNull()?.isFavorite ?: false,
            sections = normalizedSections,
            updatedAtMs = now,
            lastUsedAtMs = now,
            revisionIDBase64 = Base64.getEncoder().encodeToString(revBytes),
            authorDeviceName = currentDeviceDisplayName(),
            keyGeneration = profile.keyGeneration,
            dualSignatureVerified = true
        )

        return persistSealedUpdate(item, previousRevision = oldItem?.revisionID)
    }

    @Synchronized private fun persistSealedUpdate(
        input: LoginItem,
        previousRevision: ByteArray? = null,
        additionalParentRevision: ByteArray? = null
    ): LoginItem {
        val rootBox = activeRootKey
        val profile = activeProfile
        if (!_uiState.value.isUnlocked || rootBox == null || profile == null) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定，请先解锁")
        }

        val parents = mutableListOf<ByteArray>()
        if (previousRevision != null) parents.add(previousRevision)
        if (additionalParentRevision != null &&
            (previousRevision == null || !additionalParentRevision.contentEquals(previousRevision))
        ) {
            parents.add(additionalParentRevision)
        }

        val payload = gson.toJson(input).toByteArray(Charsets.UTF_8)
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
        val savedItem = input.copy(objectIDHex = sealed.objectIdHex)
        storage.saveSealedObject(sealed.sealedBytes, sealed.objectIdHex, profile.spaceIDString)

        refreshReconstructedStateIfUnlocked(newVersions = 1)
        return savedItem
    }

    @Synchronized private fun refreshReconstructedStateIfUnlocked(
        newVersions: Int = 0,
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
        var updated = profile.copy(
            missingParentHex = if (from != null) state.missingParentHex else state.missingParentHex ?: profile.missingParentHex
        )
        if (newVersions > 0) {
            updated = updated.queueVersions(newVersions)
            if (from == null && updated.synologyHub?.isApprovedByDSM == true) {
                updated = updated.copy(pendingHubCount = updated.pendingHubCount + newVersions)
            }
        }
        // Hash-ordered PUTs can deliver children first. Never publish a partial history as an empty vault.
        if (state.missingParentHex != null) {
            updateProfile(updated)
            return
        }
        updateCachedHeads(state.headRevisionHexes, profile.spaceIDString)
        if (newVersions > 0 && updated.missingParentHex == null) automaticLan?.changed(except = from)
        updateProfile(updated.copy(hasConflict = state.conflicts.isNotEmpty(),
            conflictItemTitle = state.conflicts.firstOrNull()?.itemTitle))
        _uiState.update {
            val keptSelected = it.selectedVaultId?.takeIf { sel -> state.vaults.any { v -> v.id == sel } }
            it.copy(
                vaults = state.vaults,
                selectedVaultId = keptSelected,
                items = state.items,
                archivedItems = state.archivedItems,
                deletedItems = state.deletedItems,
                conflicts = state.conflicts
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

    private fun IdentityProfile.verifiedWith(id: String): IdentityProfile {
        automaticLan?.verified(id)
        val now = System.currentTimeMillis()
        val peers = trustedPeers.map {
            if (it.deviceIDHex == id) it.copy(lastVerifiedAtMs = now, pendingVersions = 0) else it
        }
        return copy(trustedPeers = peers, lastPeerVerifiedAtMs = now,
            pendingPeerCount = peers.maxOfOrNull { it.pendingVersions } ?: 0)
    }

    private fun IdentityProfile.deliveredTo(id: String): IdentityProfile {
        automaticLan?.verified(id)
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
                            storage.saveSealedObject(bytes, objectId, spaceId)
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
                        storage.saveSealedObject(bytes, objectId, spaceId)
                        updateProfile(lockedProfile.copy(unverifiedLockedObjectCount = lockedProfile.unverifiedLockedObjectCount + 1))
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
                    val local = synchronized(headsLock) { cachedHeadsBySpace[spaceId].orEmpty() }
                    val p = state.activeProfile
                    if (p != null && p.spaceIDString == spaceId && !remoteLocked &&
                        p.missingParentHex == null && local.toSet() == remote.toSet()
                    ) {
                        updateProfile(p.verifiedWith(peerId))
                    }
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
                    updateProfile((activeProfile ?: profile).copy(missingParentHex = summary.missingParentHex))
                    _uiState.update { it.copy(syncActivityLog = summary.logLines) }
                    return summary
                }
                fun currentHeads() = synchronized(headsLock) { cachedHeadsBySpace[profile.spaceIDString] }
                val snapshot = reconstructed.headRevisionHexes.toSet()
                val changed = currentHeads().orEmpty().toSet() != snapshot
                if (initialHeads != currentHeads()) {
                    refreshReconstructedStateIfUnlocked()
                    if (snapshot != currentHeads().orEmpty().toSet()) {
                        automaticLan?.changed()
                        val log = listOf("同步时有新的更改，将在下次同步时核对。")
                        _uiState.update { it.copy(syncActivityLog = log) }
                        return summary.copy(checkpointVerified = false, logLines = log)
                    }
                }
                updateCachedHeads(reconstructed.headRevisionHexes, profile.spaceIDString)
                var updated = (activeProfile ?: profile).copy(
                    hasConflict = reconstructed.conflicts.isNotEmpty(),
                    conflictItemTitle = reconstructed.conflicts.firstOrNull()?.itemTitle,
                    missingParentHex = summary.missingParentHex
                )
                val id = (transport as? LanPeerTransport)?.peerID
                if (changed) {
                    updated = updated.queueVersions(maxOf(1, summary.downloadedCount))
                    automaticLan?.changed(except = id)
                }
                if (channel == SyncChannelKind.PEER_DIRECT) {
                    updated = when {
                        summary.checkpointVerified && id != null -> updated.verifiedWith(id)
                        summary.peerLockedDelivered && id != null -> updated.deliveredTo(id)
                        else -> updated.copy(lastPeerVerifiedAtMs = null)
                    }
                } else {
                    val hub = updated.synologyHub?.copy(lastSyncedAtMs = System.currentTimeMillis(), isSimulatedOffline = false)
                    updated = updated.copy(pendingHubCount = 0, synologyHub = hub)
                }
                updateProfile(updated)
                _uiState.update {
                    val keptSelected = it.selectedVaultId?.takeIf { sel -> reconstructed.vaults.any { v -> v.id == sel } }
                    it.copy(
                        vaults = reconstructed.vaults,
                        selectedVaultId = keptSelected,
                        items = reconstructed.items,
                        archivedItems = reconstructed.archivedItems,
                        deletedItems = reconstructed.deletedItems,
                        conflicts = reconstructed.conflicts,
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
        val profiles = _uiState.value.profiles.toMutableList()
        val i = profiles.indexOfFirst { it.id == profile.id }
        if (i < 0) profiles.add(profile) else profiles[i] = profile
        storage.saveProfiles(profiles, secretStore)
        _uiState.update { it.copy(profiles = profiles) }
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
        devMeta: DevCredentialMeta? = null
    ): LoginItem {
        val profile = activeProfile
        if (!_uiState.value.isUnlocked || profile == null) {
            throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定")
        }
        val conflict = _uiState.value.conflicts.firstOrNull { it.id == itemId }
            ?: throw VaultActionException(VaultActionException.Kind.EMPTY_REQUIRED_FIELDS, "未找到待合并的冲突记录")
        if (conflict.branches.size < 2) {
            throw VaultActionException(VaultActionException.Kind.EMPTY_REQUIRED_FIELDS, "冲突分支数量不足")
        }

        val revBytes = RustCryptoCore.generateRootKey()
        val now = System.currentTimeMillis()
        val resolvedKind = itemKind ?: conflict.branches[0].resolvedItemKind
        val resolvedMeta = (devMeta ?: conflict.branches[0].resolvedDevMeta).safe()
        val resolvedVaultId = conflict.branches.firstOrNull { b ->
            _uiState.value.vaults.any { it.id == b.vaultId }
        }?.vaultId ?: ensureDefaultVaultId()
        val resolvedDomains = if (domains != null) {
            DomainDirectory.normalizeDomainsLossy(domains)
        } else {
            val d = domain.trim().lowercase()
            if (d.isEmpty()) emptyList() else listOf(d)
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
            updatedAtMs = now,
            lastUsedAtMs = now,
            revisionIDBase64 = Base64.getEncoder().encodeToString(revBytes),
            authorDeviceName = currentDeviceDisplayName(),
            keyGeneration = profile.keyGeneration,
            dualSignatureVerified = true
        )

        val saved = persistSealedUpdate(
            merged,
            previousRevision = conflict.branches[0].revisionID,
            additionalParentRevision = conflict.branches[1].revisionID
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

        val base = _uiState.value.items.firstOrNull()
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
                storage.saveSealedObject(sealedLocal.sealedBytes, sealedLocal.objectIdHex, profile.spaceIDString)
                storage.saveSealedObject(sealedRemote.sealedBytes, sealedRemote.objectIdHex, profile.spaceIDString)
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
        updateProfile(profile.copy(hasConflict = true))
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

            try {
                secretStore.saveSecretKey(secretKey, vaultId)
            } finally {
                Arrays.fill(secretKey, 0)
            }

            val localDevId = RustCryptoCore.generateVaultID()
            val hubCfg = if (!synologyEndpoint.isNullOrBlank()) {
                SynologyHubConfig(
                    endpointURL = synologyEndpoint.trim(),
                    tlsFingerprint = "verified-on-connect",
                    deviceAuthPublicKeyFingerprint = "P256:android",
                    authToken = synologyToken?.ifBlank { "keyfold-dev-token" } ?: "keyfold-dev-token",
                    isApprovedByDSM = true
                )
            } else null

            val list = _uiState.value.profiles.toMutableList()
            val existing = list.firstOrNull { it.vaultID.contentEquals(vaultId) }
            val profile = existing ?: run {
                val enc = Base64.getEncoder()
                val created = IdentityProfile(
                    vaultIDBase64 = enc.encodeToString(vaultId),
                    displayName = trimmed,
                    glyph = glyph,
                    keyGeneration = generation,
                    localDeviceIDBase64 = enc.encodeToString(localDevId),
                    synologyHub = hubCfg,
                    lanDiscoveryKey = enc.encodeToString(RustCryptoCore.generateRootKey())
                )
                list.add(created)
                created
            }

            storage.saveWrappedRootKey(wrappedRootKeyEnvelope, profile.spaceIDString)
            storage.saveProfiles(list, secretStore)

            if (_uiState.value.selectedProfileId != profile.id) lockCurrentSession()
            activeRootKey?.wipe()
            activeRootKey = MutableSecretBox(rootKey)
            Arrays.fill(rootKey, 0)

            _uiState.update {
                it.copy(
                    profiles = list,
                    selectedProfileId = profile.id,
                    isUnlocked = true,
                    isBusy = false
                )
            }
            lanServer?.advertise(advertisement())
            refreshReconstructedStateIfUnlocked()
            return profile
        } catch (e: Exception) {
            _uiState.update { it.copy(isBusy = false, lastErrorMessage = e.message) }
            throw e
        }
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
        syncWithTransport(client, SyncChannelKind.SYNOLOGY_HUB)
        return profile
    }

    // MARK: - Synology / Self-Hosted `keyfold-syncd` Hub Operations

    fun initiateSynologyBinding(endpointUrl: String, authToken: String = "keyfold-dev-token") {
        val profile = activeProfile ?: return
        val hub = SynologyHubConfig(
            endpointURL = endpointUrl.trim(),
            tlsFingerprint = "3E77 9BF1 81A4 5D28 700E 3AB2 1190 44FC 68ED 10B7 2C55 8A94 1B3D 75C6 09FA 24B1",
            deviceAuthPublicKeyFingerprint = "P256:android-${profile.localDeviceID.take(4).toByteArray().toHexLower()}",
            authToken = authToken.ifBlank { "keyfold-dev-token" },
            isApprovedByDSM = false,
            isSimulatedOffline = false,
            lastSyncedAtMs = null
        )
        updateProfile(profile.copy(synologyHub = hub))
    }

    fun approveSynologyBinding() {
        val profile = activeProfile ?: return
        val hub = profile.synologyHub ?: return
        updateProfile(
            profile.copy(
                synologyHub = hub.copy(isApprovedByDSM = true),
                pendingHubCount = maxOf(1, _uiState.value.items.size)
            )
        )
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
            runCatching { storage.loadWrappedRootKey(profile.spaceIDString) }.getOrNull()?.let { wrap ->
                client.putRootWrap(wrap)
            }
            syncWithTransport(client, SyncChannelKind.SYNOLOGY_HUB)
        } catch (e: Exception) {
            if (!_uiState.value.isUnlocked || activeProfile?.id != profile.id) return
            updateProfile((activeProfile ?: return).copy(synologyHub = hub.copy(isSimulatedOffline = true)))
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
            val localDigest = storage.objectsDigest(profile.spaceIDString)
            val summary = runCatching { client.fetchSummary() }.getOrNull()
            if (summary != null && summary.object_digest == localDigest && summary.has_root_wrap) {
                if (_uiState.value.isUnlocked) return@withLock null
                updateProfile(
                    profile.copy(
                        pendingHubCount = 0,
                        synologyHub = hub.copy(lastSyncedAtMs = System.currentTimeMillis(), isSimulatedOffline = false)
                    )
                )
                val notice = KeyfoldI18n.tr(appContext, "sync.lockedSyncDone", "up" to 0, "down" to 0)
                _uiState.update { it.copy(lockedSyncNotice = notice) }
                return@withLock (0 to 0)
            }
            runCatching { storage.loadWrappedRootKey(profile.spaceIDString) }.getOrNull()?.let { wrap ->
                client.putRootWrap(wrap)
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
            val latest = _uiState.value.profiles.firstOrNull { it.id == profile.id } ?: profile
            val latestHub = latest.synologyHub ?: hub
            updateProfile(
                latest.copy(
                    pendingHubCount = 0,
                    unverifiedLockedObjectCount = latest.unverifiedLockedObjectCount + result.downloaded,
                    synologyHub = latestHub.copy(lastSyncedAtMs = System.currentTimeMillis(), isSimulatedOffline = false)
                )
            )
            val notice = KeyfoldI18n.tr(
                appContext,
                "sync.lockedSyncDone",
                "up" to result.uploaded,
                "down" to result.downloaded
            )
            _uiState.update { it.copy(lockedSyncNotice = notice) }
            result.uploaded to result.downloaded
        } catch (_: Exception) {
            if (!_uiState.value.isUnlocked) {
                val latest = _uiState.value.profiles.firstOrNull { it.id == profile.id }
                val latestHub = latest?.synologyHub
                if (latest != null && latestHub != null) {
                    updateProfile(latest.copy(synologyHub = latestHub.copy(isSimulatedOffline = true)))
                }
            }
            null
        } finally {
            _uiState.update { it.copy(isSyncing = false) }
        }
    }

    fun toggleSynologyOfflineDemo() {
        val profile = activeProfile ?: return
        val hub = profile.synologyHub ?: return
        updateProfile(profile.copy(synologyHub = hub.copy(isSimulatedOffline = !hub.isSimulatedOffline)))
    }

    fun triggerHistoryGapDemo() {
        val profile = activeProfile ?: return
        updateProfile(profile.copy(missingParentHex = "rev_84c1e20d"))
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
        updateProfile(profile.copy(missingParentHex = null))
    }

    fun unbindSynologyHub() {
        val profile = activeProfile ?: return
        updateProfile(
            profile.copy(
                synologyHub = null,
                pendingHubCount = 0,
                missingParentHex = null
            )
        )
    }

    fun hasLocalSecretKey(profile: IdentityProfile): Boolean = secretStore.hasSecretKey(profile.vaultID)

    private fun updateProfile(updated: IdentityProfile) {
        if (catalogError != null) return
        _uiState.update { state ->
            val idx = state.profiles.indexOfFirst { it.id == updated.id }
            if (idx < 0) state
            else {
                val list = state.profiles.toMutableList()
                list[idx] = updated
                try {
                    storage.saveProfiles(list, secretStore)
                    state.copy(profiles = list)
                } catch (e: Exception) {
                    state.copy(profiles = list, lastErrorMessage = "本机身份设置保存失败：${e.message}")
                }
            }
        }
    }

    private fun currentDeviceDisplayName(): String {
        if (!deviceDisplayNameOverride.isNullOrBlank()) return deviceDisplayNameOverride
        val model = runCatching { Build.MODEL }.getOrNull()
        return if (!model.isNullOrBlank()) model else "Android"
    }

    private data class Quadruple<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)
}
