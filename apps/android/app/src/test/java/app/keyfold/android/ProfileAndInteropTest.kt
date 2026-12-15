package app.keyfold.android

import app.keyfold.android.core.EncryptedVaultStorage
import app.keyfold.android.core.ExtraFieldType
import app.keyfold.android.core.IdentityProfile
import app.keyfold.android.core.InMemorySecretStore
import app.keyfold.android.core.KeystoreNotFoundException
import app.keyfold.android.core.SyncEngine
import app.keyfold.android.core.SynologyHubConfig
import com.google.gson.Gson
import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ProfileAndInteropTest {
    @Test
    fun appleItemPreservesDatesFieldsAndHistoryID() {
        val data = """
            {"recordType":"item","id":"CBECEDFA-9292-4155-8233-43FD41F3DE44",
             "vaultId":"AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA","isDeleted":false,
             "itemKind":"login","title":"Interop","domains":["interop.test","alt.interop.test"],
             "username":"alice","password":"pw","notes":"",
             "updatedAtMs":1700000000123,"lastUsedAtMs":1700000000456,
             "revisionIDBase64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
             "sections":[{"id":"914F1B02-ED0F-4C3D-A8BA-44F2536C3C5E","name":"Test",
             "fields":[{"id":"CA8DF560-5E3A-45C7-AA18-C185AC81FE16","type":"password",
             "label":"PIN","value":"example","region":"","postal":""}]}]}
        """.trimIndent()
        val item = SyncEngine.decodeItem(data.toByteArray())
        assertEquals("cbecedfa-9292-4155-8233-43fd41f3de44", item.id)
        assertEquals("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", item.vaultId)
        assertEquals(listOf("interop.test", "alt.interop.test"), item.resolvedDomains)
        assertEquals(1700000000123L, item.updatedAtMs)
        assertEquals(1700000000456L, item.lastUsedAtMs)
        assertEquals(ExtraFieldType.PASSWORD, item.sections.single().fields.single().type)
        assertEquals("example", item.sections.single().fields.single().value)
        assertTrue(item.revisionID.contentEquals(ByteArray(32)))
        assertFalse(item.isArchived)
        assertFalse(item.isPermanentlyDeleted)

        val lifecycleData = """
            {"recordType":"item","id":"CBECEDFA-9292-4155-8233-43FD41F3DE44",
             "vaultId":"AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA","isDeleted":true,
             "deletedAtMs":1700000005000,"isPermanentlyDeleted":false,"isArchived":true,
             "archivedAtMs":1700000004000,"itemKind":"login","title":"Interop",
             "domains":["interop.test"],"username":"alice","password":"pw","notes":"",
             "updatedAtMs":1700000005000,"lastUsedAtMs":1700000000456,
             "revisionIDBase64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
        """.trimIndent()
        val lifecycleItem = SyncEngine.decodeItem(lifecycleData.toByteArray())
        assertTrue(lifecycleItem.isDeleted)
        assertEquals(1700000005000L, lifecycleItem.deletedAtMs)
        assertFalse(lifecycleItem.isPermanentlyDeleted)
        assertTrue(lifecycleItem.isArchived)
        assertEquals(1700000004000L, lifecycleItem.archivedAtMs)
    }

    @Test
    fun legacyCatalogProtectsSettingsAndRetainsDefaults() {
        val dir = Files.createTempDirectory("kf-profile-test").toFile()
        try {
            val storage = EncryptedVaultStorage(dir)
            val keys = InMemorySecretStore()
            val hub = SynologyHubConfig("https://private-hub.test", "test", "test", "token-marker-8123")
            val profile = IdentityProfile(
                vaultIDBase64 = "AQEBAQEBAQEBAQEBAQEBAQ==", displayName = "test",
                localDeviceIDBase64 = "AgICAgICAgICAgICAgICAg==", synologyHub = hub,
                conflictItemTitle = "conflict-marker-8123", defaultAccountIDs = mapOf("default-site.test" to "id")
            )
            val file = File(dir, "profiles.json")
            file.writeText(Gson().toJson(listOf(profile)))
            storage.loadProfiles(keys)
            val data = file.readText()
            for (marker in listOf(hub.authToken, "private-hub.test", "default-site.test", "conflict-marker-8123")) {
                assertFalse(data.contains(marker))
            }
            assertThrows(KeystoreNotFoundException::class.java) { storage.loadProfiles(InMemorySecretStore()) }
            assertEquals(data, file.readText())
            val restored = storage.loadProfiles(keys).single()
            assertEquals(hub, restored.synologyHub)
            assertEquals(profile.defaultAccountIDs, restored.defaultAccountIDs)
            assertTrue(storage.listSealedObjectIds(profile.spaceIDString).isEmpty())
        } finally {
            dir.deleteRecursively()
        }
    }
}
