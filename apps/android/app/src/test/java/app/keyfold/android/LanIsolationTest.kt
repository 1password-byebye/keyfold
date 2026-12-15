package app.keyfold.android

import app.keyfold.android.core.*
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.nio.file.Files

class LanIsolationTest {
    @Test fun automaticSyncOnDiscoverySaveAndReconnect() = runBlocking {
        val dir = Files.createTempDirectory("kf-auto").toFile()
        val a = VaultController(InMemorySecretStore(), EncryptedVaultStorage(File(dir, "a")), deviceDisplayNameOverride = "A")
        val b = VaultController(InMemorySecretStore(), EncryptedVaultStorage(File(dir, "b")), deviceDisplayNameOverride = "B")
        val pw = "fixture-phrase-auto"
        val host = "127.0.0.1"
        suspend fun waitFor(check: () -> Boolean) {
            withTimeout(8_000) { while (!check()) delay(40) }
        }
        try {
            a.createIdentity("Shared", IdentityGlyph.USER, pw)
            val item = a.saveLoginItem(title = "Test", domain = "one.test", username = "user", password = "initial")
            val (portB, offer) = b.startReceivingPairing(advertiseNsd = false)
            a.completeXWingPairingAsSender(offer, host, portB, b.uiState.value.pairingCode!!)
            val portA = a.startLANServer(advertiseNsd = false)
            val nameB = a.pairedServiceNames().single()
            val peerB = DiscoveredLanPeer(nameB, "B", host, portB)
            val nearA = MutableStateFlow(listOf(peerB.copy(id = "kf-pair-ffffffff")))
            a.prepareForLANSync(nearA)
            assertTrue(b.unlockSelectedIdentity(pw))
            assertTrue(b.uiState.value.items.isEmpty())
            val nameA = b.pairedServiceNames().single()
            val nearB = MutableStateFlow(listOf(DiscoveredLanPeer(nameA, "A", host, portA)))
            b.prepareForLANSync(nearB)
            nearA.value = listOf(peerB)
            waitFor { b.uiState.value.items.size == 1 && a.activeProfile!!.pendingPeerCount == 0 }
            for (i in 1..3) {
                b.saveLoginItem(existingId = item.id, title = "Test", domain = "one.test", username = "user", password = "edit-$i")
            }
            b.togglePlatformFavorite("one.test")
            waitFor {
                a.uiState.value.items.single().let { it.password == "edit-3" && it.isFavorite }
                    && b.activeProfile!!.pendingPeerCount == 0
            }
            val verified = a.activeProfile!!.lastPeerVerifiedAtMs
            nearA.value = listOf(peerB.copy(discoveredAtMs = peerB.discoveredAtMs + 1000))
            delay(1_500)
            assertEquals(verified, a.activeProfile!!.lastPeerVerifiedAtMs)
            nearA.value = emptyList()
            b.lockCurrentSession()
            a.saveLoginItem(title = "Offline", domain = "two.test", username = "user", password = "fixture")
            delay(600)
            assertTrue(b.uiState.value.items.isEmpty())
            assertEquals(1, a.activeProfile!!.pendingPeerCount)
            assertTrue(b.unlockSelectedIdentity(pw))
            nearA.value = listOf(peerB)
            waitFor { b.uiState.value.items.size == 2 && a.activeProfile!!.pendingPeerCount == 0 }
        } finally {
            a.stopLANServer()
            b.stopLANServer()
            dir.deleteRecursively()
        }
    }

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
            val entries = (1..500).map { DiscoveredLanPeer("kf3-" + it.toString().padStart(32, '0'), "Same", host, cPort) }
            val legit = DiscoveredLanPeer(bName, "Same", host, bPort)
            assertEquals(1, a.recognizedPeers(entries + legit).size)
            val catalog = File(dir, "a/profiles.json").readText()
            assertTrue(a.activeProfile!!.lanLinks!!.values.none { it in catalog })
            assertFalse(catalog.contains(a.activeProfile!!.lanDiscoveryKey!!))
            a.saveLoginItem(title = "QA", domain = "qa.test", username = "user", password = "fixture")
            // Both devices know the vault key. An address intended for B must not deliver to C.
            assertTrue(runCatching { a.syncWithLANPeer(host, cPort, bName) }.isFailure)
            assertTrue(c.uiState.value.items.isEmpty())
            assertTrue(a.syncWithLANPeer(host, bPort, bName).checkpointVerified)
            assertTrue(runCatching { b.syncWithLANPeer(host, cPort) }.isFailure)
            assertTrue(c.uiState.value.items.isEmpty())

            // Locked B with default syncWhileLocked=true accepts blind ciphertext push (zero VaultRootKey in RAM)!
            b.lockCurrentSession()
            a.saveLoginItem(title = "WhileLocked", domain = "locked.test", username = "bob", password = "secret-while-locked")
            val delivered = a.syncWithLANPeer(host, bPort, bName)
            assertTrue(delivered.peerLockedDelivered)
            assertFalse(delivered.checkpointVerified)
            val bPeer = a.activeProfile!!.trustedPeers.first { it.deviceIDHex == b.activeProfile!!.localDeviceID.toHexLower() }
            assertEquals(0, bPeer.pendingVersions)
            assertTrue(bPeer.lastCiphertextDeliveredAtMs != null)
            // C still has 2 unsynced edits, so overall profile state honestly stays Queued(2).
            assertTrue(a.activeProfile!!.honestSyncState is HonestSyncState.Queued)
            assertTrue(b.uiState.value.items.isEmpty())
            assertTrue(delivered.uploadedCount >= 1)
            assertEquals(delivered.uploadedCount, b.activeProfile!!.unverifiedLockedObjectCount)
            // Unlock B offline -> immediately decrypts the item received while locked!
            assertTrue(b.unlockSelectedIdentity(pw))
            assertEquals(0, b.activeProfile!!.unverifiedLockedObjectCount)
            assertEquals(2, b.uiState.value.items.size)
            assertEquals("secret-while-locked", b.uiState.value.items.first { it.domain == "locked.test" }.password)

            // Disabling syncWhileLocked causes locked B to reject sync cleanly.
            b.setSyncWhileLocked(false)
            b.lockCurrentSession()
            assertTrue(runCatching { a.syncWithLANPeer(host, bPort, bName) }.isFailure)

            // Unlocking a DIFFERENT identity on B strictly blocks A even if paired identity has syncWhileLocked=true!
            assertTrue(b.unlockSelectedIdentity(pw))
            b.setSyncWhileLocked(true)
            b.createIdentity("Other", IdentityGlyph.WORK, pw)
            assertTrue(runCatching { a.syncWithLANPeer(host, bPort, bName) }.isFailure)

            a.lockCurrentSession()
            val fresh = VaultController(keys, EncryptedVaultStorage(File(dir, "a")))
            assertTrue(fresh.unlockSelectedIdentity(pw))
            assertEquals(setOf(bName, cName), fresh.pairedServiceNames())
            assertTrue(fresh.syncWithLANPeer(host, cPort, cName).checkpointVerified)
            assertEquals(2, c.uiState.value.items.size)
        } finally {
            b.stopLANServer()
            c.stopLANServer()
            dir.deleteRecursively()
        }
    }

    @Test fun hourlyTagRotationAndBlindKfr1Validation() {
        val vid = RustCryptoCore.generateVaultID()
        val local = RustCryptoCore.generateVaultID()
        val remote = RustCryptoCore.generateVaultID()
        val remoteHex = remote.toHexLower()
        val discoveryKey = RustCryptoCore.generateRootKey()
        val linkSecret = RustCryptoCore.generateRootKey()
        val enc = java.util.Base64.getEncoder()
        val profile = IdentityProfile(
            vaultIDBase64 = enc.encodeToString(vid),
            displayName = "Skew",
            localDeviceIDBase64 = enc.encodeToString(local),
            trustedPeers = listOf(TrustedPeer(name = "Peer", deviceIDHex = remoteHex)),
            lanDiscoveryKey = enc.encodeToString(discoveryKey),
            lanLinks = mapOf(remoteHex to enc.encodeToString(linkSecret))
        )
        val baseMs = 1_760_000_000_000L
        val baseHour = LanIdentity.hourBucket(baseMs)
        val idNow = LanIdentity.from(profile, isLocked = true, nowMs = baseMs)!!
        val idNext = LanIdentity.from(profile, isLocked = true, nowMs = baseMs + 3_600_000L)!!
        assertTrue(idNow.tag.startsWith("kf3-"))
        assertNotEquals(idNow.tag, idNext.tag)
        for (delta in listOf(-1L, 0L, 1L)) {
            val peerTag = LanIdentity.discoveryTag(discoveryKey, remoteHex, baseHour + delta)
            assertEquals(remoteHex, idNow.contacts[peerTag]?.deviceID)
        }
        assertNull(idNow.contacts[LanIdentity.discoveryTag(discoveryKey, remoteHex, baseHour - 2L)])
        assertNull(idNow.contacts[LanIdentity.discoveryTag(discoveryKey, remoteHex, baseHour + 2L)])

        // Blind KFR1 validation accepts valid envelope and rejects wrong vaultID / generation / plaintext
        val root = RustCryptoCore.generateRootKey()
        val sealed = RustCryptoCore.sealItemRecord(
            rootKey = root,
            vaultId = vid,
            generation = 1,
            revisionId = RustCryptoCore.generateRootKey(),
            authorDeviceId = local,
            plaintext = """{"recordType":"item"}""".toByteArray()
        )
        assertTrue(SyncEngine.validateBlindKFR1(sealed.sealedBytes, vid, 1, sealed.objectIdHex))
        assertFalse(SyncEngine.validateBlindKFR1(sealed.sealedBytes, RustCryptoCore.generateVaultID(), 1, sealed.objectIdHex))
        assertFalse(SyncEngine.validateBlindKFR1(sealed.sealedBytes, vid, 2, sealed.objectIdHex))
        assertFalse(SyncEngine.validateBlindKFR1("""{"password":"plain"}""".toByteArray(), vid, 1, sealed.objectIdHex))
    }

    @Test fun lockedPeerDeliveredStateTransitionsHonestSyncState() = runBlocking {
        val dir = Files.createTempDirectory("kf-locked-state").toFile()
        val a = VaultController(InMemorySecretStore(), EncryptedVaultStorage(File(dir, "a")), deviceDisplayNameOverride = "Mac")
        val b = VaultController(InMemorySecretStore(), EncryptedVaultStorage(File(dir, "b")), deviceDisplayNameOverride = "Phone")
        val pw = "locked-state-phrase"
        val host = "127.0.0.1"
        try {
            a.createIdentity("Solo", IdentityGlyph.USER, pw)
            val (bPort, offer) = b.startReceivingPairing(advertiseNsd = false)
            a.completeXWingPairingAsSender(offer, host, bPort, b.uiState.value.pairingCode!!)
            assertTrue(b.unlockSelectedIdentity(pw))
            val bName = a.pairedServiceNames().single()

            // Lock B, push from A -> A must report PeerDeliveredPendingUnlock (never P2PVerified).
            b.lockCurrentSession()
            a.saveLoginItem(title = "OfflinePush", domain = "offline.test", username = "alice", password = "blind-ciphertext-pw")
            val delivered = a.syncWithLANPeer(host, bPort, bName)
            assertTrue(delivered.peerLockedDelivered)
            assertFalse(delivered.checkpointVerified)
            assertTrue(a.activeProfile!!.honestSyncState is HonestSyncState.PeerDeliveredPendingUnlock)
            assertTrue(delivered.uploadedCount >= 1)
            assertEquals(delivered.uploadedCount, b.activeProfile!!.unverifiedLockedObjectCount)

            // Unlock B completely offline (no network call) -> decrypts immediately & clears badge.
            assertTrue(b.unlockSelectedIdentity(pw))
            assertEquals(0, b.activeProfile!!.unverifiedLockedObjectCount)
            assertEquals(1, b.uiState.value.items.size)
            assertEquals("blind-ciphertext-pw", b.uiState.value.items.first().password)

            // Subsequent sync after B unlocks upgrades A to P2PVerified.
            val verified = a.syncWithLANPeer(host, bPort, bName)
            assertTrue(verified.checkpointVerified)
            assertFalse(verified.peerLockedDelivered)
            assertTrue(a.activeProfile!!.honestSyncState is HonestSyncState.P2pVerified)
        } finally {
            b.stopLANServer()
            dir.deleteRecursively()
        }
    }
}
