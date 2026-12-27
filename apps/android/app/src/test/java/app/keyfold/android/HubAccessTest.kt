package app.keyfold.android

import app.keyfold.android.core.EncryptedVaultStorage
import app.keyfold.android.core.HubAccessAnswer
import app.keyfold.android.core.IdentityGlyph
import app.keyfold.android.core.InMemorySecretStore
import app.keyfold.android.core.VaultController
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import kotlin.concurrent.thread

class HubAccessTest {
    private fun answer(socket: Socket, reply: Pair<Int, String>, seen: MutableList<Triple<String, String, String?>>) {
        val input = socket.getInputStream().bufferedReader()
        val (method, path) = input.readLine().split(' ')
        val headers = generateSequence { input.readLine().takeIf { it.isNotEmpty() } }
            .associate { it.substringBefore(':').lowercase() to it.substringAfter(':').trim() }
        repeat(headers["content-length"]?.toInt() ?: 0) { input.read() }
        seen += Triple(method, path, headers["authorization"])
        val body = reply.second
        socket.getOutputStream().write(
            "HTTP/1.1 ${reply.first} X\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n$body".toByteArray()
        )
    }

    @Test
    fun requestWaitsUntilAnAdministratorAnswers() = runTest {
        var reply = 500 to ""
        val seen = mutableListOf<Triple<String, String, String?>>()
        val server = ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))
        thread(isDaemon = true) {
            while (!server.isClosed) runCatching { server.accept().use { answer(it, reply, seen) } }
        }
        val dir = Files.createTempDirectory("hub-access").toFile()
        try {
            val secrets = InMemorySecretStore()
            val vault = VaultController(secrets, EncryptedVaultStorage(dir), deviceDisplayNameOverride = "Pixel 9")
            vault.createIdentity("Hub", IdentityGlyph.HOUSE, "correct-Vessel-orbit-9184")
            val address = "http://127.0.0.1:${server.localPort}"
            val token = "kfd_" + "0a".repeat(32)
            val accepted = 202 to """{"status":"pending_approval","device_id":"dev_1","code":"0A1B2C","token":"$token"}"""

            // Nothing leaves the device for an unencrypted address.
            assertNotNull(vault.requestHubAccess("http://192.168.1.10:8443"))
            assertTrue(seen.isEmpty())

            for (bad in listOf(429 to "{}", 404 to "<html>", 202 to """{"token":"x","code":"0A1B2C"}""")) {
                reply = bad
                assertNotNull(vault.requestHubAccess(address))
                assertNull(vault.activeProfile?.synologyHub)
            }

            reply = accepted
            assertNull(vault.requestHubAccess(" $address "))
            val hub = vault.activeProfile?.synologyHub
            assertTrue(hub?.isWaitingForApproval == true)
            assertEquals("0A1B2C", hub?.requestCode)
            assertEquals(token, hub?.authToken)
            assertEquals(Triple("POST", "/v0/enroll", null), seen.last())
            // The token must not reach the plain profile list, and the request survives a restart.
            assertFalse(File(dir, "profiles.json").readText().contains(token))
            val reloaded = VaultController(secrets, EncryptedVaultStorage(dir), deviceDisplayNameOverride = "Pixel 9")
            assertEquals("0A1B2C", reloaded.activeProfile?.synologyHub?.requestCode)

            // A proxy error is not an answer.
            for (other in listOf(502 to "<html>", 404 to "<html>", 200 to """{"status":"pending_approval"}""")) {
                reply = other
                vault.checkHubAccess()
                assertTrue(vault.activeProfile?.synologyHub?.isWaitingForApproval == true)
            }
            assertEquals(Triple("GET", "/v0/enroll", "Bearer $token"), seen.last())

            reply = 404 to """{"error":"enroll_not_found"}"""
            assertEquals(HubAccessAnswer.REJECTED, vault.checkHubAccess())
            assertNull(vault.activeProfile?.synologyHub)

            reply = accepted
            assertNull(vault.requestHubAccess(address))
            reply = 200 to """{"status":"approved"}"""
            assertEquals(HubAccessAnswer.APPROVED, vault.checkHubAccess())
            val connected = vault.activeProfile?.synologyHub
            assertTrue(connected?.isApprovedByDSM == true)
            assertNull(connected?.requestCode)
            assertEquals(token, connected?.authToken)
            // Cancelling a request must never disconnect an approved center.
            vault.cancelHubRequest()
            assertNotNull(vault.activeProfile?.synologyHub)
        } finally {
            server.close()
            dir.deleteRecursively()
        }
    }
}
