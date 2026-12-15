package app.keyfold.android.core

import com.google.gson.Gson
import com.google.gson.reflect.TypeToken
import java.io.File
import java.util.Base64

/**
 * Zero-plaintext on-disk persistence for encrypted Keyfold vaults on Android.
 *
 * Security invariants:
 * - Stored strictly inside private `filesDir/Keyfold/` (excluded from Android Backup via manifest).
 * - Filenames are opaque random `sp_<32-hex>` and content-addressed `<sha256>.kfobj`.
 * - ZERO plaintext titles, domains, usernames, passwords, TOTP seeds, or custom fields on disk.
 */
class EncryptedVaultStorage(private val rootDir: File) {
    private val gson = Gson()

    init {
        rootDir.mkdirs()
    }

    private val profilesFile: File get() = File(rootDir, "profiles.json")

    private fun spaceDir(spaceId: String): File = File(File(rootDir, "spaces"), spaceId).apply { mkdirs() }
    private fun objectsDir(spaceId: String): File = File(spaceDir(spaceId), "objects").apply { mkdirs() }

    private fun atomicWrite(target: File, data: ByteArray) {
        target.parentFile?.mkdirs()
        val tmp = File(target.parentFile, "${target.name}.tmp")
        tmp.writeBytes(data)
        if (!tmp.renameTo(target)) {
            target.writeBytes(data)
            tmp.delete()
        }
    }

    private data class LocalSettings(
        val hub: SynologyHubConfig?,
        val defaults: Map<String, String>,
        val links: Map<String, String>?,
        val discoveryKey: String? = null
    )

    // Distinct from every 16-byte vault ID. The key stays on this device in
    // Android Keystore, independent of the paired Secret Key and vault root.
    private fun settingsKeyId(profile: IdentityProfile): ByteArray =
        "keyfold/local-settings/v1".toByteArray() + profile.vaultID + profile.localDeviceID

    fun loadProfiles(keys: SecretKeyStore): List<IdentityProfile> {
        if (!profilesFile.exists()) return emptyList()
        val type = object : TypeToken<List<IdentityProfile>>() {}.type
        val disk = gson.fromJson<List<IdentityProfile>>(profilesFile.readText(), type)
        val profiles = disk.map { profile ->
            val sealed = profile.sealedLocalSettings ?: return@map profile
            val key = keys.loadSecretKey(settingsKeyId(profile))
            try {
                val opened = RustCryptoCore.openItemRecord(
                    key, profile.vaultID, profile.keyGeneration, Base64.getDecoder().decode(sealed)
                )
                val settings = gson.fromJson(opened.plaintext.toString(Charsets.UTF_8), LocalSettings::class.java)
                profile.copy(
                    synologyHub = settings.hub,
                    defaultAccountIDs = settings.defaults,
                    lanLinks = settings.links,
                    lanDiscoveryKey = settings.discoveryKey,
                    sealedLocalSettings = null
                )
            } finally {
                key.fill(0)
            }
        }
        // Re-seal legacy settings only after every entry has loaded successfully.
        if (disk.any { it.synologyHub != null || it.defaultAccountIDs.isNotEmpty() || it.conflictItemTitle != null }) {
            saveProfiles(profiles, keys)
        }
        return profiles
    }

    fun saveProfiles(profiles: List<IdentityProfile>, keys: SecretKeyStore) {
        val disk = profiles.map { profile ->
            val entry = profile.copy(conflictItemTitle = null)
            if (profile.synologyHub == null && profile.defaultAccountIDs.isEmpty() && profile.lanLinks == null && profile.lanDiscoveryKey == null) return@map entry
            val account = settingsKeyId(profile)
            val key = if (keys.hasSecretKey(account)) {
                keys.loadSecretKey(account)
            } else {
                RustCryptoCore.generateRootKey().also { keys.saveSecretKey(it, account) }
            }
            try {
                val settings = LocalSettings(
                    hub = profile.synologyHub,
                    defaults = profile.defaultAccountIDs,
                    links = profile.lanLinks,
                    discoveryKey = profile.lanDiscoveryKey
                )
                val sealed = RustCryptoCore.sealItemRecord(
                    rootKey = key, vaultId = profile.vaultID, generation = profile.keyGeneration,
                    revisionId = RustCryptoCore.generateRootKey(), authorDeviceId = profile.localDeviceID,
                    plaintext = gson.toJson(settings).toByteArray()
                )
                entry.copy(synologyHub = null, defaultAccountIDs = emptyMap(),
                    sealedLocalSettings = Base64.getEncoder().encodeToString(sealed.sealedBytes))
            } finally {
                key.fill(0)
            }
        }
        atomicWrite(profilesFile, gson.toJson(disk).toByteArray())
    }

    fun saveWrappedRootKey(envelope: ByteArray, spaceId: String) {
        atomicWrite(File(spaceDir(spaceId), "root-key.kfwrap"), envelope)
    }

    fun loadWrappedRootKey(spaceId: String): ByteArray =
        File(spaceDir(spaceId), "root-key.kfwrap").readBytes()

    fun saveSealedObject(bytes: ByteArray, objectIdHex: String, spaceId: String) {
        val target = File(objectsDir(spaceId), "$objectIdHex.kfobj")
        if (!target.exists()) {
            atomicWrite(target, bytes)
        }
    }

    fun loadAllSealedObjects(spaceId: String): List<Pair<String, ByteArray>> {
        val dir = objectsDir(spaceId)
        val files = dir.listFiles { f -> f.isFile && f.extension == "kfobj" } ?: return emptyList()
        return files.sortedBy { it.name }.map { f -> f.nameWithoutExtension to f.readBytes() }
    }

    fun listSealedObjectIds(spaceId: String): List<String> {
        val dir = objectsDir(spaceId)
        val files = dir.listFiles { f -> f.isFile && f.extension == "kfobj" } ?: return emptyList()
        return files.map { it.nameWithoutExtension.lowercase() }.sorted()
    }

    /** Canonical space object inventory digest (`SHA-256` of sorted lowercase IDs separated by `\n`). */
    fun objectsDigest(spaceId: String): String {
        val md = java.security.MessageDigest.getInstance("SHA-256")
        for (id in listSealedObjectIds(spaceId)) {
            md.update(id.toByteArray(Charsets.UTF_8))
            md.update(byteArrayOf('\n'.code.toByte()))
        }
        return md.digest().toHexLower()
    }

    fun totalObjectsBytes(spaceId: String): Long {
        val dir = objectsDir(spaceId)
        val files = dir.listFiles { f -> f.isFile && f.extension == "kfobj" } ?: return 0L
        return files.sumOf { it.length().coerceAtLeast(0L) }
    }

    fun loadSealedObject(objectIdHex: String, spaceId: String): ByteArray? {
        val f = File(objectsDir(spaceId), "$objectIdHex.kfobj")
        return if (f.exists()) f.readBytes() else null
    }

    fun loadSyncState(spaceId: String): SyncPersistenceState {
        val f = File(spaceDir(spaceId), "sync-state.json")
        if (!f.exists()) return SyncPersistenceState()
        return try {
            gson.fromJson(f.readText(Charsets.UTF_8), SyncPersistenceState::class.java) ?: SyncPersistenceState()
        } catch (_: Exception) {
            SyncPersistenceState()
        }
    }

    fun saveSyncState(state: SyncPersistenceState, spaceId: String) {
        atomicWrite(File(spaceDir(spaceId), "sync-state.json"), gson.toJson(state).toByteArray(Charsets.UTF_8))
    }
}
