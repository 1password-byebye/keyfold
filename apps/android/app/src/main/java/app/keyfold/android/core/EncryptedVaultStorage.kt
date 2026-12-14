package app.keyfold.android.core

import com.google.gson.Gson
import com.google.gson.reflect.TypeToken
import java.io.File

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

    fun loadProfiles(): List<IdentityProfile> {
        if (!profilesFile.exists()) return emptyList()
        val type = object : TypeToken<List<IdentityProfile>>() {}.type
        return gson.fromJson<List<IdentityProfile>>(profilesFile.readText(Charsets.UTF_8), type) ?: emptyList()
    }

    fun saveProfiles(profiles: List<IdentityProfile>) {
        atomicWrite(profilesFile, gson.toJson(profiles).toByteArray(Charsets.UTF_8))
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
        return files.map { it.nameWithoutExtension }.sorted()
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
