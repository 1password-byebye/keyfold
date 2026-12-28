package app.keyfold.android

import app.keyfold.android.core.AppUpdater
import app.keyfold.android.core.UpdateException
import app.keyfold.android.core.UpdateJob
import app.keyfold.android.core.UpdateOffer
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.security.MessageDigest
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AppUpdaterTest {
    private val root = Files.createTempDirectory("kf_update").toFile()
    private val saved = File(root, "update.json")
    private val downloads = File(root, "updates")
    private val apk = "the next version".toByteArray()
    private val offer = UpdateOffer(
        "0.1.0-beta.2", "https://example.test/notes", "https://example.test/Keyfold.apk",
        MessageDigest.getInstance("SHA-256").digest(apk).joinToString("") { "%02x".format(it) }, apk.size.toLong()
    )
    private val requests = mutableListOf<String>()
    private var served = apk
    private var online = true

    private fun open(version: String = "0.1.0-beta.1", selfUpdate: Boolean = true) = AppUpdater(
        version, selfUpdate, saved, downloads, CoroutineScope(Dispatchers.Unconfined),
        fetch = { url, limit, out, progress ->
            requests += url
            if (!online) throw IOException("offline")
            val body = if (url.endsWith("/update/preview.json")) "signed".toByteArray() else served
            assertTrue(body.size <= limit)
            out.write(body)
            progress(body.size.toLong())
        },
        check = { current, manifest ->
            if (String(manifest) != "signed") throw UpdateException("update.errorUntrusted")
            offer.takeIf { current != offer.version }
        }
    )

    @After
    fun cleanUp() {
        root.deleteRecursively()
    }

    @Test
    fun nothingIsFetchedBeforeTheUserAgrees() {
        val updater = open()
        assertNull(updater.state.value.auto)
        updater.checkIfDue()
        updater.download()
        updater.setAuto(false)
        updater.checkIfDue()
        assertEquals(emptyList<String>(), requests)
        updater.setAuto(true)
        assertEquals(1, requests.size)
        updater.checkIfDue()
        assertEquals("once a day", 1, requests.size)
    }

    @Test
    fun aReleaseIsDownloadedRememberedAndForgottenAfterTheUpdate() {
        val updater = open()
        updater.checkNow()
        assertEquals(offer, updater.state.value.offer)
        assertFalse(updater.state.value.ready)
        updater.download()
        assertTrue(updater.state.value.ready)
        val file = File(downloads, "Keyfold-0.1.0-beta.2.apk")
        assertArrayEquals(apk, file.readBytes())

        // Android can end the app at any time, also while its installer is open.
        val restarted = open().state.value
        assertEquals(offer, restarted.offer)
        assertTrue(restarted.ready && restarted.checkedAt > 0)
        assertEquals(2, requests.size)

        val replaced = open(offer.version).state.value
        assertNull(replaced.offer)
        assertFalse(replaced.ready || downloads.exists())
    }

    @Test
    fun failuresAreShownOnlyWhenTheUserAsked() {
        online = false
        val updater = open()
        updater.setAuto(true)
        assertEquals(listOf(UpdateJob.IDLE, null), updater.state.value.let { listOf(it.job, it.error) })
        updater.checkIfDue()
        assertEquals("a failed check waits", 1, requests.size)
        updater.checkNow()
        assertEquals("update.errorNetwork", updater.state.value.error)

        online = true
        updater.checkNow()
        assertNull(updater.state.value.error)
        served = "another version".toByteArray()
        updater.download()
        assertEquals("update.errorDamaged", updater.state.value.error)
        assertFalse(updater.state.value.ready)
        assertEquals(emptyList<String>(), downloads.list()?.toList())
    }

    @Test
    fun developmentAndStoreBuildsNeverUpdate() {
        for (updater in listOf(open("0.1.0-dev"), open(selfUpdate = false))) {
            assertFalse(updater.state.value.supported)
            updater.setAuto(true)
            updater.checkNow()
        }
        assertEquals(emptyList<String>(), requests)
    }
}
