package app.keyfold.android

import app.keyfold.android.core.BackupBridge
import app.keyfold.android.core.EncryptedVaultStorage
import app.keyfold.android.core.IdentityGlyph
import app.keyfold.android.core.InMemorySecretStore
import app.keyfold.android.core.LastBackup
import app.keyfold.android.core.VaultBackupException
import app.keyfold.android.core.VaultController
import app.keyfold.android.core.VaultUiState
import app.keyfold.android.core.readBackupHead
import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VaultBackupTest {
    private val root = Files.createTempDirectory("kf_backup").toFile()
    private val password = "synthetic-backup-password"

    private class Phone(val dir: File) {
        val secrets = InMemorySecretStore()
        val storage = EncryptedVaultStorage(dir)
        val vault = VaultController(secrets, storage, deviceDisplayNameOverride = "Fixture")
        val state: VaultUiState get() = vault.uiState.value
        val files: Set<String> get() = dir.walkTopDown().filter { it.isFile }.map { it.relativeTo(dir).path }.toSet()
    }

    private fun phone(name: String) = Phone(File(root, name))

    private suspend fun expect(key: String, block: suspend () -> Unit) {
        val error = runCatching { block() }.exceptionOrNull()
        assertEquals(key, (error as? VaultBackupException)?.key)
    }

    @After
    fun cleanUp() {
        root.deleteRecursively()
    }

    /** Lost phone: only the backup file, the emergency kit and the master password survive. */
    @Test
    fun backupFileRestoresEverythingOnANewPhone() = runBlocking {
        val old = phone("old")
        val receipt = old.vault.createIdentity("Backup Owner", IdentityGlyph.STAR, password)
        val kit = receipt.emergencyKitString
        val space = receipt.profile.spaceIDString
        assertEquals(false, old.vault.backupStatus()?.remind)
        val kept = old.vault.saveLoginItem(title = "kept", domain = "backup.example", username = "alice", password = "one")
        old.vault.saveLoginItem(
            existingId = kept.id, title = "kept", domain = "backup.example", username = "alice", password = "two"
        )
        val trashed = old.vault.saveLoginItem(title = "trashed", domain = "backup.example", username = "bob", password = "x")
        old.vault.deleteItem(trashed.id)
        assertEquals(true, old.vault.backupStatus()?.remind)
        assertNull(old.vault.backupStatus()?.lastAtMs)

        val prepared = old.vault.prepareBackup()
        assertTrue(prepared.fileName.startsWith("Keyfold-Backup-Backup-Owner-2") && prepared.fileName.endsWith(".kfbackup"))
        val plain = String(prepared.file, Charsets.ISO_8859_1)
        for (secret in listOf("Backup Owner", "backup.example", password, kit)) assertFalse(plain.contains(secret))
        // Only a file that was really written counts. The app may be locked by then.
        assertNull(old.vault.backupStatus()?.lastAtMs)
        old.vault.lockCurrentSession()
        assertNull(old.vault.backupStatus())
        expect("backup.sessionChanged") { old.vault.prepareBackup() }
        old.vault.rememberBackup(prepared)
        assertTrue(old.vault.unlockSelectedIdentity(password))
        old.vault.backupStatus().let {
            assertNotNull(it?.lastAtMs)
            assertEquals(false, it?.changed)
            assertEquals(false, it?.remind)
        }

        // A week later, a change brings the reminder back. A paired hub or device would not need it.
        val weekAgo = prepared.last.atMs - 8L * 24 * 3600 * 1000
        old.storage.saveLastBackup(LastBackup(weekAgo, prepared.last.fingerprint), space)
        assertEquals(false, old.vault.backupStatus()?.remind)

        // The same identity is still usable here, so an older copy must not replace it.
        old.vault.changeMasterPassword(password, "newer-synthetic-phrase")
        assertEquals(true, old.vault.backupStatus()?.changed)
        assertEquals(true, old.vault.backupStatus()?.remind)
        old.vault.lockCurrentSession()
        expect("backup.exists") { old.vault.restoreBackup(prepared.file, kit, password) }
        assertTrue(old.vault.unlockSelectedIdentity("newer-synthetic-phrase"))

        val new = phone("new")
        val untouched = new.files
        val otherKit = phone("other").vault.createIdentity("Other", IdentityGlyph.USER, password).emergencyKitString
        val damaged = prepared.file.copyOf().also { it[it.size / 2] = (it[it.size / 2].toInt() xor 1).toByte() }
        for ((file, card, typed, key) in listOf(
            Attempt(prepared.file, kit, "wrong", "backup.wrongSecret"),
            Attempt(prepared.file, otherKit, password, "backup.wrongSecret"),
            Attempt(prepared.file, "KF1-NOPE", password, "backup.badKit"),
            Attempt(damaged, kit, password, "backup.damaged"),
            Attempt(prepared.file.copyOf(prepared.file.size - 1), kit, password, "backup.damaged"),
            Attempt(ByteArray(0), kit, password, "backup.damaged"),
        )) {
            expect(key) { new.vault.restoreBackup(file, card, typed) }
            assertEquals(untouched, new.files)
            assertFalse(new.secrets.hasSecretKey(receipt.profile.vaultID))
            assertTrue(new.state.profiles.isEmpty() && !new.state.isUnlocked && !new.state.isBusy)
        }

        val profile = new.vault.restoreBackup(prepared.file, kit, password)
        assertEquals("Backup Owner" to IdentityGlyph.STAR, profile.displayName to profile.glyph)
        assertTrue(new.state.isUnlocked && !new.state.isBusy)
        assertEquals(old.state.items, new.state.items)
        assertEquals(listOf("two"), new.state.items.map { it.password })
        assertEquals(old.state.deletedItems, new.state.deletedItems)
        assertEquals(1, new.state.deletedItems.size)
        // Revision IDs are byte arrays, which never compare equal, so compare the stored fields.
        fun VaultUiState.stored() = vaults.map { it.copy(headRevisionIDs = emptyList()) }
        assertEquals(old.state.stored(), new.state.stored())
        assertEquals(false, new.vault.backupStatus()?.changed)
        assertEquals(prepared.last.atMs, new.vault.backupStatus()?.lastAtMs)
        new.vault.saveLoginItem(title = "after", domain = "backup.example", username = "carol", password = "y")
        new.vault.lockCurrentSession()
        assertTrue(new.vault.unlockSelectedIdentity(password))
        assertEquals(2, new.state.items.size)
    }

    private data class Attempt(val file: ByteArray, val kit: String, val password: String, val key: String)

    private val windowsFile: ByteArray
        get() = generateSequence(File("").absoluteFile) { it.parentFile }
            .map { File(it, "core/crypto/tests/backup-v1.kfbackup") }.first { it.exists() }.readBytes()
    private val windowsKit = "KF1-UPMC-56EC-XJ74-DSWX-JMDW-JMJK-UFXX-83SX-NMBL-BXFM-MS4R-52KA-AB89-A386"

    @Test
    fun restoresABackupMadeOnWindows() = runBlocking {
        val new = phone("new")
        val profile = new.vault.restoreBackup(windowsFile, windowsKit, password)
        assertEquals("Synthetic Windows" to IdentityGlyph.HOUSE, profile.displayName to profile.glyph)
        assertEquals(listOf("second"), new.state.items.map { it.password })
    }

    /** Leaving the app locks it. A restore that is still running must not open the vault behind the lock. */
    @Test
    fun lockingDuringARestoreLeavesNothingBehind() = runBlocking {
        val new = phone("new")
        val untouched = new.files
        val restore = async(Dispatchers.Default) {
            runCatching { new.vault.restoreBackup(windowsFile, windowsKit, password) }
        }
        new.vault.uiState.first { it.isBusy }
        new.vault.lockCurrentSession()
        assertEquals("backup.restoreLocked", (restore.await().exceptionOrNull() as? VaultBackupException)?.key)
        assertEquals(untouched, new.files)
        assertTrue(new.state.profiles.isEmpty() && !new.state.isUnlocked && !new.state.isBusy)
        new.vault.restoreBackup(windowsFile, windowsKit, password)
        assertTrue(new.state.isUnlocked)
    }

    @Test
    fun aLargeUnrelatedFileIsRecognizedByItsStart() {
        val head = readBackupHead((windowsFile + ByteArray(4_000_000)).inputStream())
        assertEquals(128 * 1024, head.size)
        assertArrayEquals(BackupBridge.wrappedRoot(windowsFile), BackupBridge.wrappedRoot(head))
        val error = runCatching { BackupBridge.wrappedRoot(readBackupHead(ByteArray(4_000_000).inputStream())) }
        assertEquals("backup.damaged", (error.exceptionOrNull() as? VaultBackupException)?.key)
    }
}
