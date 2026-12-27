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

    /** Names a space's directory the same way for every storage instance that points at it. */
    internal fun spaceKey(spaceId: String): String {
        val dir = File(File(rootDir, "spaces"), spaceId)
        return runCatching { dir.canonicalPath }.getOrDefault(dir.absolutePath)
    }

    private fun atomicWrite(target: File, data: ByteArray) {
        val parent = requireNotNull(target.parentFile)
        parent.mkdirs()
        val tmp = File.createTempFile("kf-", ".tmp", parent)
        try {
            tmp.outputStream().use { stream ->
                stream.write(data)
                stream.fd.sync()
            }
            // Same-directory atomic replacement. Propagate failure without touching the old file.
            java.nio.file.Files.move(tmp.toPath(), target.toPath(),
                java.nio.file.StandardCopyOption.ATOMIC_MOVE, java.nio.file.StandardCopyOption.REPLACE_EXISTING)
        } finally {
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

    fun loadProfiles(keys: SecretKeyStore): List<IdentityProfile> = synchronized(PROFILES_LOCK) {
        loadProfilesLocked(keys)
    }

    private fun loadProfilesLocked(keys: SecretKeyStore): List<IdentityProfile> {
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
            saveProfilesLocked(profiles, keys)
        }
        return profiles
    }

    /**
     * Atomically reloads the latest `profiles.json` under a process-wide lock, applies [transform]
     * ONLY to the target [profileId] (preserving sibling identities and concurrent edits made by
     * another `VaultController`, e.g. `MainActivity` vs `KeyfoldPasskeyActivity`, `R27`), persists
     * the merged catalog, and returns the updated list.
     */
    fun updateProfileAtomically(
        keys: SecretKeyStore,
        profileId: String,
        transform: (IdentityProfile) -> IdentityProfile
    ): List<IdentityProfile> = synchronized(PROFILES_LOCK) {
        val current = loadProfilesLocked(keys).toMutableList()
        val idx = current.indexOfFirst { it.id == profileId }
        if (idx < 0) return@synchronized current
        current[idx] = transform(current[idx])
        saveProfilesLocked(current, keys)
        current
    }

    /**
     * Atomically reloads the latest `profiles.json` under [PROFILES_LOCK], replaces or appends
     * [profile] by ID (preserving concurrent additions/edits to sibling identities), and persists.
     */
    fun upsertProfileAtomically(
        keys: SecretKeyStore,
        profile: IdentityProfile
    ): List<IdentityProfile> = synchronized(PROFILES_LOCK) {
        val current = loadProfilesLocked(keys).toMutableList()
        val idx = current.indexOfFirst { it.id == profile.id }
        if (idx < 0) current.add(profile) else current[idx] = profile
        saveProfilesLocked(current, keys)
        current
    }

    fun saveProfiles(profiles: List<IdentityProfile>, keys: SecretKeyStore) = synchronized(PROFILES_LOCK) {
        saveProfilesLocked(profiles, keys)
    }

    private fun saveProfilesLocked(profiles: List<IdentityProfile>, keys: SecretKeyStore) {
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

    private fun wrapHistory(space: String): ByteArray {
        val path = File(spaceDir(space), "wrap-history")
        return if (path.exists()) path.readBytes() else byteArrayOf()
    }

    internal fun rewrap(space: String, current: ByteArray, next: ByteArray) {
        val history = KeyfoldNative.wrapHistory(wrapHistory(space), current, next)
        atomicWrite(File(spaceDir(space), "wrap-history"), history)
        saveWrappedRootKey(next, space)
    }

    internal suspend fun uploadWrap(space: String, client: SynologyHubClient) {
        val envelope = loadWrappedRootKey(space)
        val tags = KeyfoldNative.wrapHistory(wrapHistory(space), envelope, byteArrayOf())
        client.putRootWrap(envelope, String(tags, Charsets.US_ASCII))
    }

    fun loadWrappedRootKey(spaceId: String): ByteArray =
        File(spaceDir(spaceId), "root-key.kfwrap").readBytes()

    internal inner class IncomingBatch(space: String) : java.io.Closeable {
        val dir = File(objectsDir(space), ".batch-" + java.util.UUID.randomUUID())
        val ids = mutableListOf<String>()
        private var published = false

        fun stage(bytes: ByteArray, id: String) {
            if (RustCryptoCore.sha256(bytes).toHexLower() != id) throw TransportException("sync.invalidHistory")
            if (ids.isEmpty() && !dir.mkdir()) throw java.io.IOException("settings.failed")
            atomicWrite(File(dir, "$id.kfobj"), bytes)
            ids.add(id)
        }

        fun commit() {
            if (ids.isEmpty()) return
            val marker = KeyfoldNative.batchManifest(ids.joinToString("\n").toByteArray(), false)
            atomicWrite(File(dir, "commit"), marker)
            published = true
            resumeBatch(dir)
        }

        override fun close() {
            if (!published) dir.deleteRecursively()
        }
    }

    private fun resumeBatch(batch: File) {
        val marker = File(batch, "commit").toPath()
        val raw = try {
            java.nio.file.Files.readAllBytes(marker)
        } catch (_: java.nio.file.NoSuchFileException) {
            return
        }
        val ids = KeyfoldNative.batchManifest(raw, true).toString(Charsets.US_ASCII).split('\n')
        for (id in ids) {
            val src = File(batch, "$id.kfobj")
            val dst = File(batch.parentFile, "$id.kfobj")
            val exists = dst.exists()
            val bytes = (if (exists) dst else src).readBytes()
            if (RustCryptoCore.sha256(bytes).toHexLower() != id) throw TransportException("sync.invalidHistory")
            if (!exists) {
                java.nio.file.Files.move(src.toPath(), dst.toPath(), java.nio.file.StandardCopyOption.ATOMIC_MOVE)
            } else {
                java.nio.file.Files.deleteIfExists(src.toPath())
            }
        }
        java.nio.file.Files.delete(marker)
        batch.delete()
    }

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

    /**
     * Strict NIO directory enumeration for vault reconstruction & security-sensitive refresh (`F386`/`F400`):
     * - Returns empty ONLY when `Files.newDirectoryStream` throws `NoSuchFileException` (truly non-existent space).
     * - Propagates `AccessDeniedException` / `NotDirectoryException` / `IOException` when the objects directory
     *   or any parent directory is unreadable/untraversable OR when `.kfobj` attribute lookup fails.
     */
    private fun listStrictKfobjPaths(spaceId: String, replay: Boolean = true): List<java.nio.file.Path> {
        val dirPath = File(File(File(rootDir, "spaces"), spaceId), "objects").toPath()
        val stream = try {
            java.nio.file.Files.newDirectoryStream(dirPath)
        } catch (_: java.nio.file.NoSuchFileException) {
            return emptyList()
        }
        var rescan = false
        val paths = mutableListOf<java.nio.file.Path>()
        stream.use { ds ->
            for (entry in ds) {
                val name = entry.fileName?.toString() ?: continue
                if (replay && name.startsWith(".batch-")) {
                    if (!java.nio.file.Files.isDirectory(entry, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                        throw TransportException("sync.invalidHistory")
                    }
                    resumeBatch(entry.toFile())
                    rescan = true
                }
                if (!name.endsWith(".kfobj")) continue
                val attrs = java.nio.file.Files.readAttributes(
                    entry,
                    java.nio.file.attribute.BasicFileAttributes::class.java
                )
                if (attrs.isRegularFile) {
                    paths.add(entry)
                }
            }
        }
        if (rescan) return listStrictKfobjPaths(spaceId, replay = false)
        paths.sortBy { it.fileName.toString() }
        return paths
    }

    fun loadAllSealedObjectsStrict(spaceId: String): List<Pair<String, ByteArray>> {
        return listStrictKfobjPaths(spaceId).map { p ->
            val fileName = p.fileName.toString()
            val stem = fileName.removeSuffix(".kfobj")
            stem to java.nio.file.Files.readAllBytes(p)
        }
    }

    fun listSealedObjectIds(spaceId: String): List<String> {
        val dir = objectsDir(spaceId)
        val files = dir.listFiles { f -> f.isFile && f.extension == "kfobj" } ?: return emptyList()
        return files.map { it.nameWithoutExtension.lowercase() }.sorted()
    }

    fun listSealedObjectIdsStrict(spaceId: String): List<String> {
        return listStrictKfobjPaths(spaceId)
            .map { p -> p.fileName.toString().removeSuffix(".kfobj").lowercase() }
            .sorted()
    }

    /** Canonical space object inventory digest (`SHA-256` of sorted lowercase IDs separated by `\n`). */
    fun objectsDigest(spaceId: String): String =
        digestForObjectIds(listSealedObjectIds(spaceId))

    /** Strict variant that propagates directory enumeration errors instead of hashing an empty list (`F386`). */
    fun objectsDigestStrict(spaceId: String): String =
        digestForObjectIds(listSealedObjectIdsStrict(spaceId))

    companion object {
        private val PROFILES_LOCK = Any()

        fun digestForObjectIds(ids: Collection<String>): String {
            val md = java.security.MessageDigest.getInstance("SHA-256")
            for (id in ids.distinct().sorted()) {
                md.update(id.toByteArray(Charsets.UTF_8))
                md.update(byteArrayOf('\n'.code.toByte()))
            }
            return md.digest().toHexLower()
        }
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

    internal fun hasSpace(spaceId: String): Boolean = File(File(rootDir, "spaces"), spaceId).exists()

    internal fun deleteSpace(spaceId: String) {
        File(File(rootDir, "spaces"), spaceId).deleteRecursively()
    }

    private fun lastBackupFile(spaceId: String) = File(spaceDir(spaceId), "backup-state.json")

    internal fun loadLastBackup(spaceId: String): LastBackup? = runCatching {
        gson.fromJson(lastBackupFile(spaceId).readText(), LastBackup::class.java)
    }.getOrNull()

    internal fun saveLastBackup(last: LastBackup, spaceId: String) {
        atomicWrite(lastBackupFile(spaceId), gson.toJson(last).toByteArray())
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
