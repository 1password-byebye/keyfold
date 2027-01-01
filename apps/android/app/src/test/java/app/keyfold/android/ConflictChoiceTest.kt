package app.keyfold.android

import app.keyfold.android.core.EncryptedVaultStorage
import app.keyfold.android.core.IdentityGlyph
import app.keyfold.android.core.InMemorySecretStore
import app.keyfold.android.core.MigratedVaultItemDTO
import app.keyfold.android.core.MigrationPreviewDTO
import app.keyfold.android.core.MigrationSummaryDTO
import app.keyfold.android.core.VaultActionException
import app.keyfold.android.core.VaultController
import app.keyfold.android.core.commitMigrationThroughCore
import java.io.File
import java.nio.file.Files
import java.util.Base64
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ConflictChoiceTest {
    /**
     * Three devices change the same items before they sync. A version that was deleted for good holds
     * nothing: it is never offered, and the only version left with content stays without a question.
     */
    @Test
    fun aVersionDeletedForGoodIsNoChoiceInAConflict() = runBlocking {
        val root = Files.createTempDirectory("keyfold-purged").toFile()
        try {
            val secrets = InMemorySecretStore()
            val masterPassword = "synthetic-conflict-phrase-2026!"
            fun open(name: String) = VaultController(secrets, EncryptedVaultStorage(File(root, name)), deviceDisplayNameOverride = name)
            fun save(device: VaultController, title: String, password: String, over: String? = null) = device.saveLoginItem(
                existingId = over, title = title, domains = listOf("${title.lowercase()}.example"),
                username = "$title-user", password = password
            ).id

            val a = open("a")
            a.createIdentity("Conflict", IdentityGlyph.USER, masterPassword)
            val space = a.activeProfile!!.spaceIDString
            val (kept, both, archived, trashed, shelved) =
                listOf("Kept", "Both", "Archived", "Trashed", "Shelved").map { save(a, it, "old") }
            val merged = List(9) { save(a, "Merged$it", "old") }
            for (name in listOf("b", "c")) File(root, "a").copyRecursively(File(root, name))
            val b = open("b")
            val c = open("c")
            for (device in listOf(b, c)) assertTrue(device.unlockSelectedIdentity(masterPassword))
            fun sync() {
                for ((from, to) in listOf("b" to "a", "c" to "a", "a" to "b", "a" to "c")) {
                    val target = EncryptedVaultStorage(File(root, to))
                    EncryptedVaultStorage(File(root, from)).loadAllSealedObjectsStrict(space)
                        .forEach { (id, bytes) -> target.saveSealedObject(bytes, id, space) }
                }
                for (device in listOf(a, b, c)) device.syncFromSharedStorageIfChangedStrict()
            }

            for (id in listOf(kept, both, archived)) {
                c.deleteItem(id)
                c.permanentlyDeleteItem(id)
            }
            for (id in listOf(trashed, shelved)) c.deleteItem(id)
            save(a, "Both", "from a", over = both)
            save(b, "Both", "from b", over = both)
            save(b, "Kept", "Kept-pw", over = kept)
            save(b, "Trashed", "from b", over = trashed)
            for (id in listOf(archived, shelved)) b.archiveItem(id)
            sync()

            fun choices(device: VaultController) = device.uiState.value.conflicts
                .associate { conflict -> conflict.itemTitle to conflict.branches.map { it.password }.sorted() }
            fun password(device: VaultController, id: String) = device.uiState.value.items.single { it.id == id }.password
            for (device in listOf(a, b, c)) {
                assertEquals(
                    mapOf(
                        "Both" to listOf("from a", "from b"), "Trashed" to listOf("from b", "old"),
                        "Shelved" to listOf("old", "old")
                    ),
                    choices(device)
                )
                assertEquals("Kept-pw", password(device, kept))
                assertEquals(listOf("old", "old"), device.uiState.value.archivedItems.map { it.password })
            }

            // Not even by its ID can the empty version be saved over the item.
            for (id in listOf(kept, both)) {
                val item = a.uiState.value.items.single { it.id == id }
                val offered = a.uiState.value.conflicts.flatMap { it.branches }.map { it.revisionIDBase64 } + item.revisionIDBase64
                val empty = item.headRevisionBytes().map { Base64.getEncoder().encodeToString(it) }.single { it !in offered }
                assertThrows(VaultActionException::class.java) {
                    a.resolveConflict(
                        itemId = id, title = "", username = "", password = "", notes = "", sections = emptyList(),
                        selectedRevisionIDBase64 = empty
                    )
                }
                assertEquals(item.password, password(a, id))
            }

            // Choosing one of the others settles it everywhere.
            val chosen = a.uiState.value.conflicts.single { it.id == both }.branches.single { it.password == "from b" }
            a.resolveConflict(
                itemId = both, title = chosen.title, domains = chosen.domains, username = chosen.username,
                password = chosen.password, notes = chosen.notes, sections = chosen.sections,
                selectedRevisionIDBase64 = chosen.revisionIDBase64
            )
            sync()
            for (device in listOf(a, b, c)) {
                assertEquals(setOf("Shelved", "Trashed"), choices(device).keys)
                assertEquals("from b", password(device, both))
            }

            // An import knows the item that is left, too.
            val again = MigratedVaultItemDTO(
                sourceId = "again", title = "Kept", domains = listOf("kept.example"), username = "Kept-user", password = "Kept-pw"
            )
            val preview = MigrationPreviewDTO(
                detectedFormat = "fido_cxf_v1", summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1), items = listOf(again)
            )
            val report = a.commitMigrationThroughCore(preview, "skip", true, null, null)
            assertEquals(report.errors.toString(), 0 to 1, report.importedCount to report.skippedCount)

            for (device in listOf(a, b)) for ((n, id) in merged.withIndex()) {
                if (n < 6) save(device, "Merged$n", "new", over = id) else device.deleteItem(id)
            }
            // Whoever still wants it gone deletes it once more. Now no other version is left.
            // Of the rest, the version deleted for good is the latest.
            for (id in merged + kept) {
                c.deleteItem(id)
                c.permanentlyDeleteItem(id)
            }
            sync()
            for (device in listOf(a, b, c)) {
                val state = device.uiState.value
                val shown = state.items + state.archivedItems + state.deletedItems + state.conflicts.flatMap { it.branches }
                assertTrue(shown.none { it.id == kept })
            }

            // Both other devices still have a version of the rest. The empty one does not take its place in a merge:
            // one step puts the item away, or brings it back.
            for (id in merged.subList(0, 3)) a.archiveItem(id)
            for (id in merged.subList(3, 6)) a.deleteItem(id)
            for (id in merged.subList(6, 9)) a.restoreDeletedItem(id)
            assertEquals(setOf("Shelved", "Trashed"), choices(a).keys)
        } finally {
            root.deleteRecursively()
        }
    }
}
