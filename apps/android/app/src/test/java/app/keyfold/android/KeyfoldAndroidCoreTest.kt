package app.keyfold.android

import app.keyfold.android.core.CheckpointOutcome
import app.keyfold.android.core.CiphertextTransport
import app.keyfold.android.core.SyncEngine
import app.keyfold.android.core.DevCredentialMeta
import app.keyfold.android.core.EncryptedVaultStorage
import app.keyfold.android.core.ExtraField
import app.keyfold.android.core.ExtraFieldType
import app.keyfold.android.core.FieldSection
import app.keyfold.android.core.HonestSyncState
import app.keyfold.android.core.IdentityGlyph
import app.keyfold.android.core.InMemorySecretStore
import app.keyfold.android.core.KF_ERR_AUTH_FAILED
import app.keyfold.android.core.KF_ERR_INVALID_SECRET_KEY
import app.keyfold.android.core.KF_ERR_SCOPE_MISMATCH
import app.keyfold.android.core.KeyfoldCryptoException
import app.keyfold.android.core.LoginItem
import app.keyfold.android.core.ObjectPage
import app.keyfold.android.core.RustCryptoCore
import app.keyfold.android.core.SealedObject
import app.keyfold.android.core.SyncChannelKind
import app.keyfold.android.core.SynologyHubClient
import app.keyfold.android.core.SynologyNetworkSafety
import app.keyfold.android.core.TransportException
import app.keyfold.android.core.VaultActionException
import app.keyfold.android.core.VaultColor
import app.keyfold.android.core.VaultController
import app.keyfold.android.core.VaultDeleteStrategy
import app.keyfold.android.core.VaultIcon
import app.keyfold.android.core.VaultItemKind
import app.keyfold.android.core.toHexLower
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.Base64

class KeyfoldAndroidCoreTest {

    private fun newTempDir(prefix: String): File =
        Files.createTempDirectory(prefix).toFile().apply { deleteOnExit() }

    @Test
    fun testRustCryptoCorePrimitivesAndRFC6238Totp() {
        val sk = RustCryptoCore.generateSecretKey()
        assertEquals(32, sk.size)

        val formatted = RustCryptoCore.formatSecretKey(sk)
        assertTrue(formatted.startsWith("KF1-"))
        val groups = formatted.split("-").drop(1)
        assertEquals(14, groups.size)
        assertArrayEquals(sk, RustCryptoCore.parseSecretKey(formatted))

        // Corrupted checksum must be rejected by Rust core
        val tampered = formatted.dropLast(1) + if (formatted.endsWith("A")) "B" else "A"
        try {
            RustCryptoCore.parseSecretKey(tampered)
            fail("Expected corrupted Emergency Kit checksum to fail")
        } catch (e: KeyfoldCryptoException) {
            assertEquals(KF_ERR_INVALID_SECRET_KEY, e.code)
        }

        // KFW1 Argon2id + AES-256-GCM wrap / unwrap
        val rk = RustCryptoCore.generateRootKey()
        val vid = RustCryptoCore.generateVaultID()
        val wrapped = RustCryptoCore.wrapRootKey(
            rootKey = rk,
            masterPassword = "correct-horse-battery-staple",
            secretKey = sk,
            vaultId = vid,
            generation = 1
        )
        assertEquals(115, wrapped.size)
        assertEquals("KFW1", String(wrapped.copyOfRange(0, 4), Charsets.US_ASCII))

        val unwrapped = RustCryptoCore.unwrapRootKey(wrapped, "correct-horse-battery-staple", sk, vid)
        assertArrayEquals(rk, unwrapped.rootKey)
        assertEquals(1, unwrapped.generation)

        try {
            RustCryptoCore.unwrapRootKey(wrapped, "wrong-password", sk, vid)
            fail("Expected wrong password to fail authentication")
        } catch (e: KeyfoldCryptoException) {
            assertEquals(KF_ERR_AUTH_FAILED, e.code)
        }

        val otherVid = RustCryptoCore.generateVaultID()
        try {
            RustCryptoCore.unwrapRootKey(wrapped, "correct-horse-battery-staple", sk, otherVid)
            fail("Expected mismatched VaultId to fail scope check")
        } catch (e: KeyfoldCryptoException) {
            assertEquals(KF_ERR_SCOPE_MISMATCH, e.code)
        }

        // RFC 6238 SHA-1 test vector ("12345678901234567890" Base32 = GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ, t=59 -> 287082)
        val totp = RustCryptoCore.computeTotp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", timestampSeconds = 59L)
        assertEquals("287082", totp.digits)

        val pw = RustCryptoCore.generatePassword(24, true)
        assertEquals(24, pw.length)
        val phrase = RustCryptoCore.generatePassphrase(4)
        // Format: word1-word2-word3-word4-1234! (4 words + 1 unbiased digit+symbol suffix)
        assertEquals(5, phrase.split("-").size)
    }

    @Test
    fun testWireFramingXWingHpkeAndMlDsa65() {
        // Canonical KFS1 wire framing from shared Rust core/sync::wire
        val header = """{"op":"LIST","spaceID":"sp_deadbeef"}""".toByteArray(Charsets.UTF_8)
        val payload = "opaque-ciphertext-bytes".toByteArray(Charsets.UTF_8)
        val framed = RustCryptoCore.encodeWireFrame(header, payload)
        assertEquals("KFS1", String(framed.copyOfRange(4, 8), Charsets.US_ASCII))

        // Strip 4-byte length prefix and decode body via Rust core
        val body = framed.copyOfRange(4, framed.size)
        val decoded = RustCryptoCore.decodeWireFrame(body)
        assertArrayEquals(header, decoded.headerJson)
        assertArrayEquals(payload, decoded.payload)

        // Corrupted KFS1 magic must fail closed
        val badBody = body.copyOf().apply { this[0] = 'X'.code.toByte() }
        try {
            RustCryptoCore.decodeWireFrame(badBody)
            fail("Expected invalid KFS1 magic to throw")
        } catch (_: KeyfoldCryptoException) {
        }

        // X-Wing HPKE (ML-KEM-768 + X25519)
        val xwing = RustCryptoCore.generateXWingKeyPair()
        assertEquals(32, xwing.seed.size)
        assertEquals(1216, xwing.publicKey.size)
        val nonce = RustCryptoCore.generateVaultID()
        val aad = RustCryptoCore.buildPairingAad(nonce)
        val info = "keyfold/v0/pair-lan".toByteArray(Charsets.UTF_8)
        val secretMsg = "secret-key-transfer".toByteArray(Charsets.UTF_8)

        val sealed = RustCryptoCore.sealXWingHPKE(xwing.publicKey, info, aad, secretMsg)
        assertEquals(1120, sealed.encapsulatedKey.size)
        val opened = RustCryptoCore.openXWingHPKE(xwing.seed, sealed.encapsulatedKey, info, aad, sealed.ciphertext)
        assertArrayEquals(secretMsg, opened)

        // Tampered AAD must fail
        val badAad = aad.copyOf().apply { this[0] = (this[0].toInt() xor 0xFF).toByte() }
        try {
            RustCryptoCore.openXWingHPKE(xwing.seed, sealed.encapsulatedKey, info, badAad, sealed.ciphertext)
            fail("Expected tampered AAD to fail X-Wing HPKE open")
        } catch (e: KeyfoldCryptoException) {
            assertEquals(KF_ERR_AUTH_FAILED, e.code)
        }

        // FIPS 204 ML-DSA-65 dual-signature component
        val dsa = RustCryptoCore.generateMlDsa65KeyPair()
        assertEquals(32, dsa.seed.size)
        assertEquals(1952, dsa.publicKey.size)
        val ctx = "keyfold/v0/checkpoint".toByteArray(Charsets.UTF_8)
        val msg = "checkpoint-digest".toByteArray(Charsets.UTF_8)
        val sig = RustCryptoCore.signMlDsa65(dsa.seed, ctx, msg)
        assertEquals(3309, sig.size)
        assertTrue(RustCryptoCore.verifyMlDsa65(dsa.publicKey, ctx, msg, sig))
        assertFalse(RustCryptoCore.verifyMlDsa65(dsa.publicKey, ctx, "tampered".toByteArray(), sig))
    }

    @Test
    fun testMultiIdentityIsolationZeroPlaintextDiskAndPasswordRotation() = runBlocking {
        val dir = newTempDir("kf_android_isolation")
        val controller = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dir), deviceDisplayNameOverride = "Pixel 9")

        val p1 = controller.createIdentity("个人", IdentityGlyph.USER, "personal-master-pw-1").profile
        val secretTitle = "GitHub Enterprise Vault"
        val secretUser = "alice.secret@example.org"
        val secretPass = "UltraSecretPass!9988"
        val secretOtp = "JBSWY3DPEHPK3PXP"
        val secretAnswer = "GoldenRetriever2026"

        controller.saveLoginItem(
            title = secretTitle,
            domain = "github.com",
            username = secretUser,
            password = secretPass,
            notes = "ConfidentialRecoveryNote7744",
            sections = listOf(
                FieldSection(
                    name = "安全校验",
                    fields = listOf(
                        ExtraField(type = ExtraFieldType.OTP, label = "2FA", value = secretOtp),
                        ExtraField(type = ExtraFieldType.QUESTION, label = "宠物名字", value = secretAnswer)
                    )
                )
            )
        )

        // Create second isolated identity (locks first automatically)
        val p2 = controller.createIdentity("工作", IdentityGlyph.WORK, "work-master-pw-2").profile
        assertEquals(0, controller.uiState.value.items.size)
        controller.saveLoginItem(
            title = "Corp SSO",
            domain = "sso.corp.internal",
            username = "bob@corp.internal",
            password = "WorkOnlyPassword#42"
        )

        // Switch back to Personal -> must lock immediately & wipe Work items
        controller.switchIdentity(p1.id)
        assertFalse(controller.uiState.value.isUnlocked)
        assertTrue(controller.uiState.value.items.isEmpty())

        // Wrong password fails; correct password restores Personal items cleanly
        assertFalse(controller.unlockSelectedIdentity("work-master-pw-2"))
        assertTrue(controller.unlockSelectedIdentity("personal-master-pw-1"))
        assertEquals(1, controller.uiState.value.items.size)
        assertEquals(secretPass, controller.uiState.value.items.first().password)

        // Rotate Master Password
        controller.changeMasterPassword("personal-master-pw-1", "rotated-new-master-pw-9")
        controller.lockCurrentSession()
        assertFalse(controller.unlockSelectedIdentity("personal-master-pw-1"))
        assertTrue(controller.unlockSelectedIdentity("rotated-new-master-pw-9"))
        assertEquals(secretPass, controller.uiState.value.items.first().password)

        // Scan EVERY SINGLE FILE on disk: ZERO plaintext secrets allowed!
        val forbidden = listOf(
            secretTitle, secretUser, secretPass, secretOtp, secretAnswer,
            "ConfidentialRecoveryNote7744", "WorkOnlyPassword#42", "bob@corp.internal", "github.com"
        )
        dir.walkTopDown().filter { it.isFile }.forEach { file ->
            val rawText = String(file.readBytes(), Charsets.ISO_8859_1)
            for (needle in forbidden) {
                assertFalse("Plaintext '$needle' leaked in ${file.name}!", rawText.contains(needle))
            }
        }
        assertNotNull(p2)
    }

    @Test
    fun testOnlyIdentifyingFieldsAreRequiredWhenSavingItems() = runBlocking {
        val dir = newTempDir("kf_android_optional_fields")
        val controller = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dir), deviceDisplayNameOverride = "Pixel 9")
        controller.createIdentity("可选字段", IdentityGlyph.USER, "optional-pw-123")

        // A login needs neither a username nor a password: a name, or just a domain, is enough.
        val unnamed = controller.saveLoginItem(title = "", domain = "github.com", username = "", password = "")
        assertTrue(unnamed.title.isNotEmpty())
        assertEquals("github.com", unnamed.subtitleText)

        // Username-less accounts on one platform never count as duplicates of each other…
        val second = controller.saveLoginItem(title = "GitHub", domain = "github.com", username = "", password = "")
        assertTrue(unnamed.id != second.id)
        controller.saveLoginItem(title = "GitHub", domain = "github.com", username = "dev", password = "")
        assertEquals(3, controller.accountsForGroupKey("github.com").size)
        // …while a repeated, non-empty username still does.
        try {
            controller.saveLoginItem(title = "GitHub", domain = "github.com", username = "dev", password = "x")
            fail("Expected duplicate username to throw")
        } catch (e: VaultActionException) {
            assertEquals(VaultActionException.Kind.DUPLICATE_USERNAME, e.kind)
        }

        // What identifies a record stays required.
        val stillRequired = listOf<() -> Unit>(
            { controller.saveLoginItem(title = " ", username = "dev", password = "pw") },
            { controller.saveLoginItem(itemKind = VaultItemKind.SERVER, title = "Bastion", username = "root", password = "pw") },
            { controller.saveLoginItem(itemKind = VaultItemKind.DATABASE, title = "Orders", username = "rw", password = "pw") },
            { controller.saveLoginItem(itemKind = VaultItemKind.SECURE_NOTE, title = "Empty note", username = "", password = "") }
        )
        stillRequired.forEach { save ->
            try {
                save()
                fail("Expected a missing identifying field to throw")
            } catch (e: VaultActionException) {
                assertEquals(VaultActionException.Kind.EMPTY_REQUIRED_FIELDS, e.kind)
            }
        }
        controller.saveLoginItem(itemKind = VaultItemKind.API_CREDENTIAL, title = "Token later", username = "", password = "")
        controller.saveLoginItem(
            itemKind = VaultItemKind.SERVER, title = "Bastion", username = "", password = "",
            devMeta = DevCredentialMeta(host = "10.0.0.8")
        )
        Unit
    }

    @Test
    fun testMultiAccountExactDomainAndAll8CustomFieldTypes() = runBlocking {
        val dir = newTempDir("kf_android_multi_account")
        val controller = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dir), deviceDisplayNameOverride = "Pixel 9")
        controller.createIdentity("个人", IdentityGlyph.USER, "multi-pw-123")

        val allEightFields = listOf(
            ExtraField(type = ExtraFieldType.QUESTION, label = "出生地", value = "Hangzhou"),
            ExtraField(type = ExtraFieldType.PASSWORD, label = "独立恢复口令", value = "Recovery#8877"),
            ExtraField(type = ExtraFieldType.OTP, label = "TOTP", value = "JBSWY3DPEHPK3PXP"),
            ExtraField(type = ExtraFieldType.TEXT, label = "工号", value = "KF-0042"),
            ExtraField(type = ExtraFieldType.URL, label = "后台入口", value = "https://admin.github.com"),
            ExtraField(type = ExtraFieldType.EMAIL, label = "备用邮箱", value = "backup@example.com"),
            ExtraField(type = ExtraFieldType.TEL, label = "绑定手机", value = "+86 13800138000"),
            ExtraField(type = ExtraFieldType.ADDRESS, label = "账单地址", value = "西湖大道 1 号", region = "浙江省杭州市", postal = "310000")
        )

        val acc1 = controller.saveLoginItem(
            title = "GitHub",
            domain = "github.com",
            username = "dev@example.com",
            password = "pw1",
            sections = listOf(
                FieldSection(name = "", fields = allEightFields.take(3)),
                FieldSection(name = "扩展资料", fields = allEightFields.drop(3))
            )
        )
        val acc2 = controller.saveLoginItem(
            title = "GitHub",
            domain = "github.com",
            username = "ops@example.com",
            password = "pw2"
        )

        // Duplicate username on exact same domain must be rejected
        try {
            controller.saveLoginItem(title = "GitHub", domain = "github.com", username = "dev@example.com", password = "pw3")
            fail("Expected duplicate username to throw")
        } catch (e: VaultActionException) {
            assertEquals(VaultActionException.Kind.DUPLICATE_USERNAME, e.kind)
        }

        // Punycode homograph & malformed host must be rejected; URLs normalize cleanly
        try {
            controller.saveLoginItem(title = "Bad", domain = "xn--githb-9ua.com", username = "x", password = "y")
            fail("Expected Punycode homograph to throw")
        } catch (e: VaultActionException) {
            assertEquals(VaultActionException.Kind.INVALID_DOMAIN, e.kind)
        }
        try {
            controller.saveLoginItem(title = "BadWord", domain = "notadomain", username = "x", password = "y")
            fail("Expected invalid domain word to throw")
        } catch (e: VaultActionException) {
            assertEquals(VaultActionException.Kind.INVALID_DOMAIN, e.kind)
        }

        // Multi-domain Apple login + automatic platform name recognition + subdomain matching
        val appleAcc = controller.saveLoginItem(
            title = "",
            domains = listOf("https://account.apple.com/auth", "icloud.com"),
            username = "dev@icloud.com",
            password = "apple-pw"
        )
        assertEquals("Apple", appleAcc.title)
        assertEquals(listOf("account.apple.com", "icloud.com"), appleAcc.resolvedDomains)
        assertEquals(appleAcc.id, controller.accounts("developer.apple.com").first().id)
        assertEquals(appleAcc.id, controller.accounts("www.icloud.com").first().id)
        assertTrue(controller.accounts("apple.com.evil.net").isEmpty())
        assertEquals("阿里云", app.keyfold.android.core.DomainDirectory.suggestPlatformName("https://ram.console.aliyun.com", "zh-Hans"))
        assertEquals("Alibaba Cloud", app.keyfold.android.core.DomainDirectory.suggestPlatformName("https://ram.console.aliyun.com", "en"))
        assertEquals(null, app.keyfold.android.core.DomainDirectory.matchRank("a.github.io", "b.github.io"))

        // Domainless login is also allowed (no exact domain required)
        val localApp = controller.saveLoginItem(
            title = "Local App",
            domains = emptyList(),
            username = "local-u",
            password = "local-pw"
        )
        assertTrue(localApp.resolvedDomains.isEmpty())

        // Switch default account and toggle platform favorite (tests fresh revisionId in RustSyncHistory)
        controller.setDefaultAccount(acc2.id, "github.com")
        assertEquals(acc2.id, controller.accounts("github.com").first().id)
        assertEquals(acc2.id, controller.accounts("gist.github.com").first().id)

        controller.togglePlatformFavorite("github.com")
        assertEquals(1, controller.favoritePlatforms().size)

        // Lock & re-unlock -> all 8 field types & both sections decrypt intact
        controller.lockCurrentSession()
        assertTrue(controller.unlockSelectedIdentity("multi-pw-123"))
        val restored = controller.accounts("github.com").first { it.id == acc1.id }
        val flattened = restored.sections.flatMap { it.fields }
        assertEquals(8, flattened.size)
        assertEquals("浙江省杭州市 西湖大道 1 号 310000", flattened.first { it.type == ExtraFieldType.ADDRESS }.displayPreview)
        assertEquals("扩展资料", restored.sections[1].name)
    }

    @Test
    fun testRealTcpLanXWingPairingSyncConflictAndTwoParentMerge() = runBlocking {
        val dirA = newTempDir("kf_android_devA")
        val dirB = newTempDir("kf_android_devB")
        val devA = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dirA), deviceDisplayNameOverride = "Pixel 9 Pro")
        val devB = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dirB), deviceDisplayNameOverride = "MacBook Pro")

        val masterPw = "pair-and-sync-master-2026"
        devA.createIdentity("个人", IdentityGlyph.USER, masterPw)
        val initial = devA.saveLoginItem(
            title = "Cloudflare",
            domain = "cloudflare.com",
            username = "admin@example.com",
            password = "v1-initial-password"
        )

        // 1. Real TCP X-Wing HPKE Face-to-Face Pairing (Device B receives, Device A sends)
        val (portB, _, receiverFp) = devB.startReceivingPairing(port = 0, advertiseNsd = false)
        try {
            val (fetchedOffer, senderFp) = devA.fetchPeerPairingOffer("127.0.0.1", portB)
            // Mutual 6-group verification fingerprint MUST match byte-for-byte
            assertEquals(receiverFp, senderFp)

            val peerName = devA.completeXWingPairingAsSender(fetchedOffer, "127.0.0.1", portB, devB.uiState.value.pairingCode!!)
            assertEquals("MacBook Pro", peerName)

            // Device B now holds the paired profile locked until Master Password is entered
            assertFalse(devB.uiState.value.isUnlocked)
            assertTrue(devB.unlockSelectedIdentity(masterPw))

            // 2. Real TCP KFS1 Ciphertext Sync: Device A starts server, Device B pulls
            val portA = devA.startLANServer(port = 0, advertiseNsd = false)
            val sync1 = devB.syncWithLANPeer("127.0.0.1", portA)
            assertEquals(2, sync1.downloadedCount) // 1 default VaultRecord + 1 LoginItem
            assertEquals(0, sync1.conflictCount)
            assertEquals("v1-initial-password", devB.uiState.value.items.first().password)
            assertTrue(devB.activeProfile?.honestSyncState is HonestSyncState.P2pVerified)

            // 3. Concurrent Offline Edits on BOTH devices -> Rust core/sync PreserveBranches!
            devA.saveLoginItem(
                existingId = initial.id,
                title = "Cloudflare",
                domain = "cloudflare.com",
                username = "admin@example.com",
                password = "v2-from-android"
            )
            devB.saveLoginItem(
                existingId = initial.id,
                title = "Cloudflare",
                domain = "cloudflare.com",
                username = "admin@example.com",
                password = "v2-from-mac"
            )

            // Sync Device B <-> Device A over TCP -> BOTH diverging encrypted revisions preserved!
            val syncConflict = devB.syncWithLANPeer("127.0.0.1", portA)
            assertEquals(1, syncConflict.conflictCount)
            assertEquals(1, devB.uiState.value.conflicts.size)
            assertTrue(devB.activeProfile?.honestSyncState is HonestSyncState.ConcurrentConflict)

            // 4. Explicit 2-Parent Merge on Device B -> collapses PreserveBranches to SingleHead
            val conflict = devB.uiState.value.conflicts.first()
            assertEquals(2, conflict.branches.size)
            devB.resolveConflict(
                itemId = conflict.id,
                title = "Cloudflare",
                domain = "cloudflare.com",
                username = "admin@example.com",
                password = "v3-merged-final",
                notes = "Merged from Android + Mac",
                sections = conflict.branches.first().sections
            )
            assertTrue(devB.uiState.value.conflicts.isEmpty())

            // 5. Sync merged record back to Device A -> BOTH devices converge cleanly to SingleHead!
            val syncConverge = devB.syncWithLANPeer("127.0.0.1", portA)
            assertEquals(0, syncConverge.conflictCount)
            // Re-sync from A side to confirm convergence
            assertEquals("v3-merged-final", devA.uiState.value.items.first().password)
            assertTrue(devA.uiState.value.conflicts.isEmpty())
            assertEquals("v3-merged-final", devB.uiState.value.items.first().password)
        } finally {
            devA.stopLANServer()
            devB.stopLANServer()
        }
    }

    @Test
    fun testHonestHubSyncMissingParentPauseAndOfflineEmergencyKitRecovery() = runBlocking {
        // Network safety classifier
        assertEquals(SynologyNetworkSafety.PRIVATE_OR_VPN, SynologyHubClient.evaluateNetworkSafety("https://nas.home.arpa:8443"))
        assertEquals(SynologyNetworkSafety.PRIVATE_OR_VPN, SynologyHubClient.evaluateNetworkSafety("http://127.0.0.1:8443"))
        assertEquals(SynologyNetworkSafety.PRIVATE_OR_VPN, SynologyHubClient.evaluateNetworkSafety("http://10.0.2.2:8443"))
        assertEquals(SynologyNetworkSafety.INVALID_URL, SynologyHubClient.evaluateNetworkSafety("http://192.168.1.50:8443"))
        assertEquals(SynologyNetworkSafety.PUBLIC_EXPOSURE_WARNING, SynologyHubClient.evaluateNetworkSafety("https://vault.public-example.com"))

        val dir = newTempDir("kf_android_hub_and_recovery")
        val storage = EncryptedVaultStorage(dir)
        val controller = VaultController(InMemorySecretStore(), storage, deviceDisplayNameOverride = "Pixel 9")
        val receipt = controller.createIdentity("家庭", IdentityGlyph.HOUSE, "family-master-pw")
        val item = controller.saveLoginItem(
            title = "Notion",
            domain = "notion.so",
            username = "home@example.com",
            password = "notion-secret-pw"
        )

        // In-memory blind ciphertext hub
        val blindHubObjects = linkedMapOf<String, ByteArray>()
        val hubTransport = object : CiphertextTransport {
            override suspend fun list(afterCursor: String?): ObjectPage =
                ObjectPage(blindHubObjects.keys.sorted(), null)

            override suspend fun put(obj: SealedObject) {
                blindHubObjects[obj.idHex] = obj.bytes
            }

            override suspend fun fetch(objectIdHex: String, limit: Int): ByteArray =
                blindHubObjects[objectIdHex] ?: throw TransportException("missing")
        }

        controller.initiateSynologyBinding("https://nas.home.arpa:8443")
        controller.approveSynologyBinding()
        val hubSummary = controller.syncWithTransport(hubTransport, SyncChannelKind.SYNOLOGY_HUB)
        assertEquals(2, hubSummary.uploadedCount) // 1 default VaultRecord + 1 LoginItem
        assertNull(hubSummary.missingParentHex)
        assertEquals(0, controller.syncWithTransport(hubTransport, SyncChannelKind.SYNOLOGY_HUB).uploadedCount)
        // The same channel can point to another, empty, server.
        blindHubObjects.clear()
        assertEquals(2, controller.syncWithTransport(hubTransport, SyncChannelKind.SYNOLOGY_HUB).uploadedCount)
        val mismatch = controller.syncWithTransport(hubTransport, SyncChannelKind.PEER_DIRECT, checkpointVerifier = { _, _ -> CheckpointOutcome.MISMATCH })
        assertFalse(mismatch.checkpointVerified)
        assertNull(controller.activeProfile?.lastPeerVerifiedAtMs)
        // Honest status MUST be HubUnverified, NEVER P2pVerified!
        assertTrue(controller.activeProfile?.honestSyncState is HonestSyncState.HubUnverified)

        // Simulate MissingParent attack / gap from untrusted hub:
        // Inject an encrypted child referencing a nonexistent parent revision ID
        val orphanRev = RustCryptoCore.generateRootKey()
        val missingParentRev = RustCryptoCore.generateRootKey()
        val wrapped = storage.loadWrappedRootKey(receipt.profile.spaceIDString)
        val sk = RustCryptoCore.parseSecretKey(receipt.emergencyKitString)
        val unwrapped = RustCryptoCore.unwrapRootKey(wrapped, "family-master-pw", sk, receipt.profile.vaultID)
        val orphanJson = com.google.gson.Gson().toJson(
            item.copy(revisionIDBase64 = Base64.getEncoder().encodeToString(orphanRev), password = "orphan-pw")
        ).toByteArray(Charsets.UTF_8)
        val orphanSealed = RustCryptoCore.sealItemRecord(
            rootKey = unwrapped.rootKey,
            vaultId = receipt.profile.vaultID,
            generation = 1,
            revisionId = orphanRev,
            parents = listOf(missingParentRev),
            authorDeviceId = receipt.profile.localDeviceID,
            plaintext = orphanJson
        )
        blindHubObjects[orphanSealed.objectIdHex] = orphanSealed.sealedBytes

        val gapSummary = controller.syncWithTransport(hubTransport, SyncChannelKind.SYNOLOGY_HUB)
        assertNotNull(gapSummary.missingParentHex)
        assertEquals(0, gapSummary.downloadedCount)
        assertTrue(controller.activeProfile?.honestSyncState is HonestSyncState.HistoryGapPaused)
        // Local verified password must NOT be overwritten
        assertEquals("notion-secret-pw", controller.uiState.value.items.first().password)

        // Remove bad orphan and verify Offline Emergency Kit (`KF1-...`) Recovery onto a brand-new phone!
        blindHubObjects.remove(orphanSealed.objectIdHex)
        val freshDir = newTempDir("kf_android_fresh_recovery")
        val freshPhone = VaultController(InMemorySecretStore(), EncryptedVaultStorage(freshDir), deviceDisplayNameOverride = "New Pixel")
        freshPhone.recoverIdentity(
            displayName = "恢复的家庭库",
            glyph = IdentityGlyph.HOUSE,
            emergencyKit = receipt.emergencyKitString,
            masterPassword = "family-master-pw",
            wrappedRootKeyEnvelope = wrapped
        )
        assertTrue(freshPhone.uiState.value.isUnlocked)
        val recoveredSync = freshPhone.syncWithTransport(hubTransport, SyncChannelKind.SYNOLOGY_HUB)
        assertEquals(2, recoveredSync.downloadedCount) // 1 default VaultRecord + 1 LoginItem
        assertEquals("notion-secret-pw", freshPhone.uiState.value.items.first().password)
        val stale = controller.syncWithTransport(hubTransport, SyncChannelKind.PEER_DIRECT) { _, _ ->
            controller.saveLoginItem(existingId = item.id, title = item.title, domain = item.domain,
                username = item.username, password = "edited-in-flight")
            CheckpointOutcome.VERIFIED
        }
        assertFalse(stale.checkpointVerified)
        assertEquals("edited-in-flight", controller.uiState.value.items.single().password)
        assertEquals(1, controller.activeProfile?.pendingHubCount)
        assertEquals(1, controller.syncWithTransport(hubTransport, SyncChannelKind.SYNOLOGY_HUB).uploadedCount)

        // Locked freshPhone pulls the latest blind ciphertext from hub WITHOUT holding VaultRootKey,
        // then unlocks offline and sees "edited-in-flight"!
        freshPhone.lockCurrentSession()
        assertFalse(freshPhone.uiState.value.isUnlocked)
        val blindPull = SyncEngine.syncBlindWhileLocked(
            transport = hubTransport,
            channel = SyncChannelKind.SYNOLOGY_HUB,
            vaultId = receipt.profile.vaultID,
            generation = receipt.profile.keyGeneration,
            spaceId = receipt.profile.spaceIDString,
            storage = EncryptedVaultStorage(freshDir)
        )
        assertEquals(1, blindPull.downloaded)
        assertTrue(freshPhone.unlockSelectedIdentity("family-master-pw"))
        assertEquals("edited-in-flight", freshPhone.uiState.value.items.single().password)
    }

    @Test
    fun testDeveloperCredentialsEncryptedRoundTripQuickCopyAndAutofillIsolation() = runBlocking {
        val dir = newTempDir("kf_android_dev_creds")
        val controller = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dir), deviceDisplayNameOverride = "Pixel 9")
        controller.createIdentity("DevOps", IdentityGlyph.WORK, "dev-master-2026!")

        // 1. Standard Web Login
        controller.saveLoginItem(
            itemKind = VaultItemKind.LOGIN,
            title = "Aliyun Console",
            domain = "aliyun.com",
            username = "ops@company.dev",
            password = "ConsolePass#1"
        )

        // 2. API AK/SK with console domain set — MUST NEVER appear in accounts("aliyun.com")
        val ak = controller.saveLoginItem(
            itemKind = VaultItemKind.API_CREDENTIAL,
            title = "阿里云生产 OSS",
            domain = "aliyun.com",
            username = "LTAI5tAndroidAK001",
            password = "AndroidSuperSecretSK9988",
            devMeta = DevCredentialMeta(
                provider = "Aliyun OSS",
                endpoint = "cn-hangzhou",
                envPrefix = "OSS",
                scope = "oss:PutObject"
            )
        )

        // 3. Server / SSH with PEM key (empty domain allowed!)
        val sshPem = "-----BEGIN OPENSSH PRIVATE KEY-----\nANDROID_TEST_SSH_PEM_SECRET\n-----END OPENSSH PRIVATE KEY-----"
        val srv = controller.saveLoginItem(
            itemKind = VaultItemKind.SERVER,
            title = "生产节点-01",
            domain = "",
            username = "deploy",
            password = "",
            devMeta = DevCredentialMeta(
                host = "10.24.0.15",
                port = "2222",
                sshPrivateKey = sshPem,
                jumpHost = "bastion.internal"
            )
        )

        // 4. Database
        val db = controller.saveLoginItem(
            itemKind = VaultItemKind.DATABASE,
            title = "订单主库 PG",
            domain = "",
            username = "orders_rw",
            password = "PgAndroidSecret#88",
            devMeta = DevCredentialMeta(
                host = "pg-prod.internal",
                port = "5432",
                dbEngine = "PostgreSQL",
                databaseName = "orders_prod",
                sslMode = "require"
            )
        )

        // 5. Secure Note (.env)
        val note = controller.saveLoginItem(
            itemKind = VaultItemKind.SECURE_NOTE,
            title = "支付网关 .env",
            domain = "",
            username = "prod-env",
            password = "",
            notes = "STRIPE_WEBHOOK_SECRET=whsec_android_secret_123",
            devMeta = DevCredentialMeta(noteFormat = "env")
        )

        // Strict Autofill Isolation: ONLY the LOGIN item is returned!
        val autofill = controller.accounts("aliyun.com")
        assertEquals(1, autofill.size)
        assertEquals(VaultItemKind.LOGIN, autofill.first().resolvedItemKind)
        assertEquals("ops@company.dev", autofill.first().username)

        // Quick-copy developer snippets
        assertTrue(ak.quickCopySnippet!!.second.contains("export OSS_ACCESS_KEY_ID='LTAI5tAndroidAK001'"))
        assertTrue(ak.quickCopySnippet!!.second.contains("export OSS_SECRET_ACCESS_KEY='AndroidSuperSecretSK9988'"))
        assertEquals("ssh -J bastion.internal deploy@10.24.0.15 -p 2222", srv.quickCopySnippet!!.second)
        assertEquals(
            "postgresql://orders_rw:PgAndroidSecret#88@pg-prod.internal:5432/orders_prod?sslmode=require",
            db.quickCopySnippet!!.second
        )
        assertEquals("STRIPE_WEBHOOK_SECRET=whsec_android_secret_123", note.quickCopySnippet!!.second)

        // Filtering & Search across devMeta
        assertEquals(1, controller.platformGroups(kindFilter = VaultItemKind.API_CREDENTIAL).size)
        assertEquals(1, controller.platformGroups(kindFilter = VaultItemKind.SERVER).size)
        assertEquals(1, controller.platformGroups(kindFilter = VaultItemKind.DATABASE).size)
        assertEquals(1, controller.platformGroups(kindFilter = VaultItemKind.SECURE_NOTE).size)
        assertEquals(1, controller.platformGroups(query = "10.24.0.15").size)
        assertEquals(1, controller.platformGroups(query = "orders_prod").size)

        // Favorite toggle works for non-login items via groupKey
        controller.togglePlatformFavorite(ak.groupKey)
        assertTrue(controller.uiState.value.items.first { it.id == ak.id }.isFavorite)

        // Zero plaintext scan across ALL files on disk
        val forbidden = listOf(
            "LTAI5tAndroidAK001", "AndroidSuperSecretSK9988",
            "ANDROID_TEST_SSH_PEM_SECRET", "PgAndroidSecret#88", "whsec_android_secret_123"
        )
        dir.walkTopDown().filter { it.isFile }.forEach { f ->
            val raw = String(f.readBytes(), Charsets.ISO_8859_1)
            for (needle in forbidden) {
                assertFalse("Plaintext '$needle' leaked in ${f.name}!", raw.contains(needle))
            }
        }

        // Lock & re-unlock from Rust KFR1 ciphertext on disk
        controller.lockCurrentSession()
        assertTrue(controller.uiState.value.items.isEmpty())
        assertTrue(controller.unlockSelectedIdentity("dev-master-2026!"))
        assertEquals(5, controller.uiState.value.items.size)
        val reloadedAk = controller.uiState.value.items.first { it.id == ak.id }
        assertEquals(VaultItemKind.API_CREDENTIAL, reloadedAk.resolvedItemKind)
        assertEquals("Aliyun OSS", reloadedAk.resolvedDevMeta.provider)
        assertEquals("AndroidSuperSecretSK9988", reloadedAk.password)

        val reloadedSrv = controller.uiState.value.items.first { it.id == srv.id }
        assertEquals(sshPem, reloadedSrv.resolvedDevMeta.sshPrivateKey)

        // Canonical JSON decoding: missing optional itemKind & devMeta decode safely without NPE
        val canonicalJson = """
            {"id":"legacy-1","title":"Canonical","domains":["canonical.example.com","alt.example.com"],"username":"old","password":"pw","revisionIDBase64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
        """.trimIndent()
        val decodedCanonical = com.google.gson.Gson().fromJson(canonicalJson, LoginItem::class.java).normalized()
        assertEquals(VaultItemKind.LOGIN, decodedCanonical.resolvedItemKind)
        assertEquals("", decodedCanonical.resolvedDevMeta.provider)
        assertEquals(listOf("canonical.example.com", "alt.example.com"), decodedCanonical.resolvedDomains)
        assertEquals("example.com", decodedCanonical.groupKey)
    }

    @Test
    fun testOtpAuthParserAndZxingQrDecodingNormalAndDarkMode() {
        val uri = "otpauth://totp/GitHub:alice%40example.com?secret=gezd-gnbv-gy3t-qojq-gezd-gnbv-gy3t-qojq&issuer=GitHub&algorithm=SHA1&digits=6&period=30"
        val parsed = app.keyfold.android.core.OtpAuthParser.parse(uri)
        assertNotNull(parsed)
        assertEquals("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", parsed!!.secret)
        assertEquals("GitHub", parsed.issuer)
        assertEquals("alice@example.com", parsed.account)
        assertEquals(30L, parsed.period)
        assertFalse(parsed.useSha256)

        val embedded = app.keyfold.android.core.OtpAuthParser.parse("2FA 链接：otpauth://totp/Cloudflare:ops@dev.io?secret=JBSWY3DPEHPK3PXP&issuer=Cloudflare 请保存")
        assertEquals("JBSWY3DPEHPK3PXP", embedded?.secret)
        assertEquals("Cloudflare", embedded?.issuer)
        assertEquals("ops@dev.io", embedded?.account)

        assertEquals("JBSWY3DPEHPK3PXP", app.keyfold.android.core.OtpAuthParser.parse("  jbsw y3dp ehpk 3pxp ")?.secret)
        assertNull(app.keyfold.android.core.OtpAuthParser.parse("otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP&counter=1"))

        // Generate a real QR matrix using ZXing QRCodeWriter (both normal and inverted dark-mode)
        val matrix = com.google.zxing.qrcode.QRCodeWriter().encode(
            uri,
            com.google.zxing.BarcodeFormat.QR_CODE,
            320,
            320
        )
        val w = matrix.width
        val h = matrix.height
        val normalPixels = IntArray(w * h)
        val invertedPixels = IntArray(w * h)
        for (y in 0 until h) {
            for (x in 0 until w) {
                val black = matrix[x, y]
                normalPixels[y * w + x] = if (black) 0xFF000000.toInt() else 0xFFFFFFFF.toInt()
                invertedPixels[y * w + x] = if (black) 0xFFFFFFFF.toInt() else 0xFF000000.toInt()
            }
        }

        val decodedNormal = app.keyfold.android.core.ZxingQrDecoder.decodeQrFromArgbPixels(normalPixels, w, h)
        assertEquals(uri, decodedNormal)
        val decodedDark = app.keyfold.android.core.ZxingQrDecoder.decodeQrFromArgbPixels(invertedPixels, w, h)
        assertEquals(uri, decodedDark)

        val totp = RustCryptoCore.computeTotp(parsed.secret, timestampSeconds = 59L)
        assertEquals("287082", totp.digits)
    }

    @Test
    fun testFiveLanguageAndroidStringsXmlParityAndKeyMapping() {
        assertEquals("kf_otp_liveValid", app.keyfold.android.core.KeyfoldI18n.toAndroidResourceName("otp.liveValid"))
        assertEquals("kf_perm_android_screenQrTitle", app.keyfold.android.core.KeyfoldI18n.toAndroidResourceName("perm.android.screenQrTitle"))

        val resDirs = listOf("values", "values-zh-rCN", "values-zh-rTW", "values-en", "values-ja", "values-ru")
        val candidates = listOf(File("src/main/res"), File("app/src/main/res"))
        val resRoot = candidates.firstOrNull { it.isDirectory }
            ?: error("Could not locate Android res directory from ${File(".").absolutePath}")

        val tagRegex = Regex("""<string\s+name="([^"]+)"[^>]*>([^<]+)</string>""")
        var baselineKeys: Set<String>? = null
        val samples = mutableMapOf<String, String>()

        for (dirName in resDirs) {
            val xmlFile = File(File(resRoot, dirName), "strings.xml")
            assertTrue("Missing ${xmlFile.path}", xmlFile.isFile)
            val content = xmlFile.readText(Charsets.UTF_8)
            val entries = tagRegex.findAll(content).associate { it.groupValues[1] to it.groupValues[2] }
            assertTrue("$dirName should contain >= 310 localized keys", entries.size >= 310)
            assertTrue("$dirName missing kf_otp_liveValid", entries.containsKey("kf_otp_liveValid"))
            assertTrue("$dirName missing kf_perm_android_screenQrTitle", entries.containsKey("kf_perm_android_screenQrTitle"))
            samples[dirName] = entries.getValue("kf_otp_liveValid")
            if (baselineKeys == null) {
                baselineKeys = entries.keys
            } else {
                assertEquals("Key parity mismatch in $dirName/strings.xml", baselineKeys, entries.keys)
            }
        }

        // Verify distinct translations across all 5 languages
        assertTrue(samples.getValue("values-zh-rCN").contains("验证码"))
        assertTrue(samples.getValue("values-zh-rTW").contains("驗證碼"))
        assertTrue(samples.getValue("values-en").contains("Valid"))
        assertTrue(samples.getValue("values-ja").contains("有効"))
        assertTrue(samples.getValue("values-ru").contains("Верно"))
    }

    @Test
    fun testConsolidatedServerAndDatabaseAddressParsingPreservesHiddenFields() {
        val existingSrv = DevCredentialMeta(
            host = "10.0.0.1",
            port = "2222",
            sshPublicKey = "ssh-ed25519 AAAA",
            jumpHost = "bastion.corp"
        )
        assertEquals("10.0.0.1:2222", existingSrv.formattedServerAddress)

        val (srvMeta, srvUser) = existingSrv.applyingServerAddress("ssh://deploy@10.24.0.15:2200", "")
        assertEquals("10.24.0.15", srvMeta.host)
        assertEquals("2200", srvMeta.port)
        assertEquals("deploy", srvUser)
        assertEquals("bastion.corp", srvMeta.jumpHost)
        assertEquals("ssh-ed25519 AAAA", srvMeta.sshPublicKey)

        val (defaultSrv, _) = existingSrv.applyingServerAddress("prod-02.internal", "ops")
        assertEquals("prod-02.internal", defaultSrv.host)
        assertEquals("22", defaultSrv.port)
        assertEquals("prod-02.internal", defaultSrv.formattedServerAddress)

        val existingDb = DevCredentialMeta(
            host = "pg-old.internal",
            port = "5432",
            dbEngine = "PostgreSQL",
            databaseName = "orders",
            sslMode = "verify-full"
        )
        assertEquals("pg-old.internal:5432/orders", existingDb.formattedDatabaseAddress)

        val (dsnMeta, dsnUser, dsnPass) = DevCredentialMeta().applyingDatabaseAddress(
            raw = "postgresql://admin:P%40ss+1@pg-prod.internal:5432/orders_prod?sslmode=require",
            selectedEngine = "MySQL",
            currentUsername = "",
            currentPassword = ""
        )
        assertEquals("PostgreSQL", dsnMeta.dbEngine)
        assertEquals("pg-prod.internal", dsnMeta.host)
        assertEquals("5432", dsnMeta.port)
        assertEquals("orders_prod", dsnMeta.databaseName)
        assertEquals("require", dsnMeta.sslMode)
        assertEquals("admin", dsnUser)
        assertEquals("P@ss+1", dsnPass)
    }

    @Test
    fun testMultiVaultCRUDMoveDeleteStrategiesAndCrossDeviceSync() = runBlocking {
        val dirA = newTempDir("kf_android_mv_a")
        val dirB = newTempDir("kf_android_mv_b")
        val devA = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dirA), deviceDisplayNameOverride = "Pixel 9")
        val devB = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dirB), deviceDisplayNameOverride = "Tablet")
        val pw = "android-multi-vault-2026!"

        // 1. Account creation seeds default vault
        devA.createIdentity("Alice", IdentityGlyph.USER, pw)
        assertEquals(1, devA.uiState.value.vaults.size)
        val personal = devA.uiState.value.defaultVault!!
        assertTrue(personal.isDefault)

        // Cannot delete last vault
        try {
            devA.deleteVault(personal.id, VaultDeleteStrategy.DeleteItems)
            fail("Expected CANNOT_DELETE_LAST_VAULT")
        } catch (e: VaultActionException) {
            assertEquals(VaultActionException.Kind.CANNOT_DELETE_LAST_VAULT, e.kind)
        }

        // 2. Create Work & DevOps vaults; duplicate name rejected
        val work = devA.createVault("Work", VaultIcon.WORK, VaultColor.EMERALD, "Team vault")
        val devops = devA.createVault("DevOps", VaultIcon.SERVER, VaultColor.AMBER, "Infra")
        assertEquals(3, devA.uiState.value.vaults.size)
        try {
            devA.createVault("work", VaultIcon.LOCK, VaultColor.SLATE)
            fail("Expected DUPLICATE_VAULT_NAME")
        } catch (e: VaultActionException) {
            assertEquals(VaultActionException.Kind.DUPLICATE_VAULT_NAME, e.kind)
        }

        // Rename & recolor Work -> Engineering
        val eng = devA.updateVault(work.id, "Engineering", VaultIcon.SHIELD, VaultColor.TEAL, "Eng notes", null)
        assertEquals("Engineering", eng.name)
        assertEquals(VaultColor.TEAL, eng.color)

        // 3. Save items into distinct vaults & verify vault-scoped filtering and cross-vault same-username isolation
        val personalGh = devA.saveLoginItem(
            vaultId = personal.id,
            title = "GitHub Personal",
            domain = "github.com",
            username = "alice@example.com",
            password = "PersonalPw!1"
        )
        val engGh = devA.saveLoginItem(
            vaultId = eng.id,
            title = "GitHub Eng",
            domain = "github.com",
            username = "alice@example.com",
            password = "EngPw!2"
        )
        val bastion = devA.saveLoginItem(
            vaultId = devops.id,
            itemKind = VaultItemKind.SERVER,
            title = "Prod Bastion",
            domain = "",
            username = "deploy",
            password = "BastionPw!3",
            devMeta = DevCredentialMeta(host = "10.0.0.10", port = "22")
        )
        assertEquals(1, devA.itemCountInVault(personal.id))
        assertEquals(1, devA.itemCountInVault(eng.id))
        assertEquals(1, devA.itemCountInVault(devops.id))
        assertEquals(listOf(personalGh.id), devA.accounts("github.com", personal.id).map { it.id })
        assertEquals(listOf(engGh.id), devA.accounts("github.com", eng.id).map { it.id })

        // 4. Move item across vaults
        val moved = devA.moveItem(bastion.id, eng.id)
        assertEquals(eng.id, moved.vaultId)
        assertEquals(2, devA.itemCountInVault(eng.id))
        assertEquals(0, devA.itemCountInVault(devops.id))

        // 5. Pair & sync over real TCP LAN KFS1
        val (portB, _, _) = devB.startReceivingPairing(port = 0, advertiseNsd = false)
        try {
            val (offer, _) = devA.fetchPeerPairingOffer("127.0.0.1", portB)
            devA.completeXWingPairingAsSender(offer, "127.0.0.1", portB, devB.uiState.value.pairingCode!!)
            assertTrue(devB.unlockSelectedIdentity(pw))
            val portA = devA.startLANServer(port = 0, advertiseNsd = false)
            devB.syncWithLANPeer("127.0.0.1", portA)
            assertEquals(3, devB.uiState.value.vaults.size)
            assertEquals(3, devB.uiState.value.items.size)
            assertEquals("Engineering", devB.vaultById(moved.vaultId)?.name)

            // 6. Strategy A: Delete default vault moving items to Engineering -> Engineering promoted to default
            devA.deleteVault(personal.id, VaultDeleteStrategy.MoveItems(eng.id))
            assertEquals(2, devA.uiState.value.vaults.size)
            assertEquals(eng.id, devA.uiState.value.defaultVault?.id)
            assertEquals(eng.id, devA.uiState.value.items.first { it.id == personalGh.id }.vaultId)

            // 7. Strategy B: Delete DevOps WITH its item -> tombstones persist across sync & unlock
            val doomed = devA.saveLoginItem(
                vaultId = devops.id,
                title = "Temp Secret",
                domain = "temp.internal",
                username = "tmp",
                password = "TempPw!4"
            )
            devA.deleteVault(devops.id, VaultDeleteStrategy.DeleteItems)
            assertEquals(1, devA.uiState.value.vaults.size)
            assertNull(devA.uiState.value.items.firstOrNull { it.id == doomed.id })

            devB.syncWithLANPeer("127.0.0.1", portA)
            assertEquals(1, devB.uiState.value.vaults.size)
            assertEquals(eng.id, devB.uiState.value.defaultVault?.id)
            assertNull(devB.uiState.value.items.firstOrNull { it.id == doomed.id })
            assertEquals(3, devB.uiState.value.items.size)

            devB.lockCurrentSession()
            assertTrue(devB.unlockSelectedIdentity(pw))
            assertEquals(1, devB.uiState.value.vaults.size)
            assertEquals(3, devB.uiState.value.items.size)
        } finally {
            devA.stopLANServer()
            devB.stopLANServer()
        }
    }

    @Test
    fun testEmergencyKitEncryptedVaultStorageIdempotencyAndAutofillIsolation() = runBlocking {
        val dir = newTempDir("kf_android_kit_vault")
        val controller = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dir), deviceDisplayNameOverride = "Pixel 9")
        val masterPw = "AndroidMasterPass_NeverInKit_2026!"
        val receipt = controller.createIdentity("个人/测试", IdentityGlyph.USER, masterPw)

        assertTrue(app.keyfold.android.core.EmergencyKitExporter.suggestedFilename("个人/测试").endsWith(".pdf"))
        val payload = controller.loadEmergencyKitPayloadForActiveProfile()
        assertEquals(receipt.emergencyKitString, payload.emergencyKitString)
        assertEquals(14, payload.groups.size)

        assertFalse(controller.hasEmergencyKitItemInVault())
        val stored = controller.saveEmergencyKitToDefaultVault()
        assertTrue(controller.hasEmergencyKitItemInVault())
        assertEquals(VaultItemKind.SECURE_NOTE, stored.resolvedItemKind)
        assertEquals(controller.uiState.value.defaultVault?.id, stored.vaultId)
        assertTrue(stored.isFavorite)
        assertEquals(VaultController.EMERGENCY_KIT_NOTE_FORMAT, stored.resolvedDevMeta.noteFormat)
        assertEquals("", stored.password)
        assertFalse(stored.notes.contains(masterPw))
        val secretField = stored.sections.flatMap { it.fields }.first { it.type == ExtraFieldType.PASSWORD }
        assertEquals(receipt.emergencyKitString, secretField.value)

        // Idempotent re-save updates in-place
        val storedAgain = controller.saveEmergencyKitToDefaultVault()
        assertEquals(stored.id, storedAgain.id)
        assertEquals(1, controller.uiState.value.items.size)

        // Strictly isolated from Autofill
        assertTrue(controller.accounts(receipt.profile.spaceIDString).isEmpty())

        // Zero plaintext leak on disk
        dir.walkTopDown().filter { it.isFile }.forEach { f ->
            val raw = String(f.readBytes(), Charsets.ISO_8859_1)
            assertFalse("Emergency Kit leaked in ${f.name}!", raw.contains(receipt.emergencyKitString))
            assertFalse("Master Password leaked in ${f.name}!", raw.contains(masterPw))
        }

        // Survives lock & fresh unlock
        controller.lockCurrentSession()
        assertTrue(controller.unlockSelectedIdentity(masterPw))
        assertTrue(controller.hasEmergencyKitItemInVault())
        val reloadedSecret = controller.uiState.value.items.first().sections.flatMap { it.fields }.first { it.type == ExtraFieldType.PASSWORD }
        assertEquals(receipt.emergencyKitString, reloadedSecret.value)
    }

    @Test
    fun archiveRecentlyDeletedRetentionExpiryAndP2PSync() = runBlocking {
        val dirA = Files.createTempDirectory("kf-and-lifecycle-a").toFile()
        val dirB = Files.createTempDirectory("kf-and-lifecycle-b").toFile()
        val devA = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dirA), deviceDisplayNameOverride = "Pixel A")
        val devB = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dirB), deviceDisplayNameOverride = "Pixel B")
        try {
            val pw = "android-lifecycle-2026!"
            devA.createIdentity("Lifecycle", IdentityGlyph.USER, pw)
            val work = devA.createVault("Work", VaultIcon.WORK, VaultColor.EMERALD)

            val keep = devA.saveLoginItem(title = "GitHub", domain = "github.com", username = "keep@dev", password = "pw1")
            val arch = devA.saveLoginItem(vaultId = work.id, title = "Old Jira", domain = "jira-archive.test", username = "arch@dev", password = "pw2")
            val trash = devA.saveLoginItem(title = "Temp Portal", domain = "temp-portal.test", username = "trash@dev", password = "pw3")
            val perm = devA.saveLoginItem(title = "Burn After", domain = "burn-after.test", username = "burn@dev", password = "pw4")
            assertEquals(4, devA.uiState.value.items.size)

            // 1. Archive & Unarchive + autofill isolation
            val archived = devA.archiveItem(arch.id)
            assertTrue(archived.isArchived)
            assertNotNull(archived.archivedAtMs)
            assertEquals(3, devA.uiState.value.items.size)
            assertEquals(1, devA.uiState.value.archivedItems.size)
            assertTrue(devA.accounts("jira-archive.test").isEmpty())

            val unarchived = devA.unarchiveItem(arch.id)
            assertFalse(unarchived.isArchived)
            assertEquals(4, devA.uiState.value.items.size)
            assertTrue(devA.uiState.value.archivedItems.isEmpty())
            assertEquals(1, devA.accounts("jira-archive.test").size)
            devA.archiveItem(arch.id)

            // 2. Soft-delete to Recently Deleted (30-day retention) & Restore
            val t0 = System.currentTimeMillis()
            devA.deleteItem(trash.id, nowMs = t0)
            assertEquals(2, devA.uiState.value.items.size)
            assertEquals(1, devA.uiState.value.deletedItems.size)
            assertTrue(devA.accounts("temp-portal.test").isEmpty())
            val trashed = devA.uiState.value.deletedItems.single()
            assertEquals(30, trashed.daysRemainingInRecentlyDeleted(t0))
            assertEquals(1, trashed.daysRemainingInRecentlyDeleted(t0 + 29L * 86_400_000L))
            assertFalse(trashed.isExpiredInRecentlyDeleted(t0 + 29L * 86_400_000L))
            assertTrue(trashed.isExpiredInRecentlyDeleted(t0 + 30L * 86_400_000L))

            val restored = devA.restoreDeletedItem(trash.id)
            assertFalse(restored.isDeleted)
            assertNull(restored.deletedAtMs)
            assertEquals(3, devA.uiState.value.items.size)
            assertTrue(devA.uiState.value.deletedItems.isEmpty())
            devA.deleteItem(trash.id, nowMs = t0)

            // 3. Permanent delete
            devA.deleteItem(perm.id, nowMs = t0)
            assertEquals(2, devA.uiState.value.deletedItems.size)
            devA.permanentlyDeleteItem(perm.id)
            assertEquals(1, devA.uiState.value.deletedItems.size)
            assertNull(devA.uiState.value.items.firstOrNull { it.id == perm.id })
            assertNull(devA.uiState.value.deletedItems.firstOrNull { it.id == perm.id })

            // 4. Lock wipes archivedItems & deletedItems from RAM; unlock reconstructs
            devA.lockCurrentSession()
            assertTrue(devA.uiState.value.items.isEmpty())
            assertTrue(devA.uiState.value.archivedItems.isEmpty())
            assertTrue(devA.uiState.value.deletedItems.isEmpty())
            assertTrue(devA.unlockSelectedIdentity(pw))
            assertEquals(listOf(keep.id), devA.uiState.value.items.map { it.id })
            assertEquals(listOf(arch.id), devA.uiState.value.archivedItems.map { it.id })
            assertEquals(listOf(trash.id), devA.uiState.value.deletedItems.map { it.id })

            // 5. Real LAN P2P sync replicates lifecycle states
            val (portB, _, _) = devB.startReceivingPairing(port = 0, advertiseNsd = false)
            val (offer, _) = devA.fetchPeerPairingOffer("127.0.0.1", portB)
            devA.completeXWingPairingAsSender(offer, "127.0.0.1", portB, devB.uiState.value.pairingCode!!)
            assertTrue(devB.unlockSelectedIdentity(pw))
            val portA = devA.startLANServer(port = 0, advertiseNsd = false)
            devB.syncWithLANPeer("127.0.0.1", portA)
            assertEquals(listOf(keep.id), devB.uiState.value.items.map { it.id })
            assertEquals(listOf(arch.id), devB.uiState.value.archivedItems.map { it.id })
            assertEquals(listOf(trash.id), devB.uiState.value.deletedItems.map { it.id })

            // 6. Auto-purge after 30 days
            assertEquals(0, devA.purgeExpiredDeletedItems(nowMs = t0 + 29L * 86_400_000L))
            assertEquals(1, devA.uiState.value.deletedItems.size)
            assertEquals(1, devA.purgeExpiredDeletedItems(nowMs = t0 + 30L * 86_400_000L + 60_000L))
            assertTrue(devA.uiState.value.deletedItems.isEmpty())

            // 7. Delete archived item & empty Recently Deleted
            devA.deleteItem(arch.id)
            assertTrue(devA.uiState.value.archivedItems.isEmpty())
            assertEquals(1, devA.uiState.value.deletedItems.size)
            assertEquals(1, devA.emptyRecentlyDeleted())
            assertTrue(devA.uiState.value.deletedItems.isEmpty())
        } finally {
            devA.stopLANServer()
            devB.stopLANServer()
            dirA.deleteRecursively()
            dirB.deleteRecursively()
        }
    }
}
