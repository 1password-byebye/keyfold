package app.keyfold.android

import app.keyfold.android.core.*
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.nio.file.Files

class LanIsolationTest {
    @Test fun unrelatedVaultCannotReceiveOrBecomeTrusted() = runBlocking {
        val dir = Files.createTempDirectory("kf-lan").toFile()
        val a = VaultController(InMemorySecretStore(), EncryptedVaultStorage(File(dir, "a")), deviceDisplayNameOverride = "Same")
        val b = VaultController(InMemorySecretStore(), EncryptedVaultStorage(File(dir, "b")), deviceDisplayNameOverride = "Same")
        try {
            for (v in listOf(a,b)) v.createIdentity("Same", IdentityGlyph.USER, "same-test-phrase")
            a.saveLoginItem(title = "QA", domain = "qa.test", username = "user", password = "fixture")
            val port = b.startLANServer(advertiseNsd = false)
            val sent = runCatching { a.syncWithLANPeer("127.0.0.1", port) }
            assertTrue(sent.isFailure)
            assertFalse(File(dir, "b/spaces/" + a.activeProfile!!.spaceIDString).exists())
            assertTrue(a.activeProfile!!.trustedPeers.isEmpty())
            assertTrue(b.uiState.value.items.isEmpty())
        } finally {
            b.stopLANServer()
            dir.deleteRecursively()
        }
    }

    @Test fun sameVaultNeedsSeparatePairingAndRejectsStaleAddresses() = runBlocking {
        val dir = Files.createTempDirectory("kf-company").toFile()
        val keys = InMemorySecretStore()
        val a = VaultController(keys, EncryptedVaultStorage(File(dir, "a")), deviceDisplayNameOverride = "Same")
        val b = VaultController(InMemorySecretStore(), EncryptedVaultStorage(File(dir, "b")), deviceDisplayNameOverride = "Same")
        val c = VaultController(InMemorySecretStore(), EncryptedVaultStorage(File(dir, "c")), deviceDisplayNameOverride = "Same")
        val pw = "fixture-phrase-lan"
        val host = "127.0.0.1"
        suspend fun pair(device: VaultController): Int {
            val (port, offer) = device.startReceivingPairing(advertiseNsd = false)
            a.completeXWingPairingAsSender(offer, host, port, device.uiState.value.pairingCode!!)
            assertTrue(device.unlockSelectedIdentity(pw))
            return port
        }
        try {
            a.createIdentity("Same", IdentityGlyph.USER, pw)
            val (port, offer) = b.startReceivingPairing(advertiseNsd = false)
            val wrong = if (b.uiState.value.pairingCode == "00000000") "11111111" else "00000000"
            assertTrue(runCatching { a.completeXWingPairingAsSender(offer, host, port, wrong) }.isFailure)
            assertTrue(b.uiState.value.profiles.isEmpty())
            assertNull(b.uiState.value.pairingCode)
            val bPort = pair(b)
            val bName = a.pairedServiceNames().single()
            val cPort = pair(c)
            val cName = (a.pairedServiceNames() - bName).single()
            val entries = (1..500).map { DiscoveredLanPeer("kf2-" + it.toString().padStart(32, '0'), "Same", host, cPort) }
            val legit = DiscoveredLanPeer(bName, "Same", host, bPort)
            assertEquals(1, a.recognizedPeers(entries + legit).size)
            val catalog = File(dir, "a/profiles.json").readText()
            assertTrue(a.activeProfile!!.lanLinks!!.values.none { it in catalog })
            a.saveLoginItem(title = "QA", domain = "qa.test", username = "user", password = "fixture")
            // Both devices know the vault key. An address intended for B must not deliver to C.
            assertTrue(runCatching { a.syncWithLANPeer(host, cPort, bName) }.isFailure)
            assertTrue(c.uiState.value.items.isEmpty())
            assertTrue(a.syncWithLANPeer(host, bPort, bName).checkpointVerified)
            assertTrue(runCatching { b.syncWithLANPeer(host, cPort) }.isFailure)
            assertTrue(c.uiState.value.items.isEmpty())
            b.lockCurrentSession()
            assertTrue(runCatching { a.syncWithLANPeer(host, bPort, bName) }.isFailure)
            a.lockCurrentSession()
            val fresh = VaultController(keys, EncryptedVaultStorage(File(dir, "a")))
            assertTrue(fresh.unlockSelectedIdentity(pw))
            assertEquals(setOf(bName,cName), fresh.pairedServiceNames())
            assertTrue(fresh.syncWithLANPeer(host, cPort, cName).checkpointVerified)
            assertEquals(1, c.uiState.value.items.size)
        } finally {
            b.stopLANServer()
            c.stopLANServer()
            dir.deleteRecursively()
        }
    }
}
