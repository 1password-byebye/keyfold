package app.keyfold.android

import app.keyfold.android.core.CheckpointOutcome
import app.keyfold.android.core.CiphertextTransport
import app.keyfold.android.core.SyncEngine
import app.keyfold.android.core.DevCredentialMeta
import app.keyfold.android.core.DiscoveredLanPeer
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
import app.keyfold.android.core.MasterPasswordStrength
import app.keyfold.android.core.MigratedExtraFieldDTO
import app.keyfold.android.core.MigratedFieldSectionDTO
import app.keyfold.android.core.MigratedVaultItemDTO
import app.keyfold.android.core.MigrationPreviewDTO
import app.keyfold.android.core.MigrationSummaryDTO
import app.keyfold.android.core.ObjectPage
import app.keyfold.android.core.PasskeyCreationDelivery
import app.keyfold.android.core.PasskeyCredentialHelpers
import app.keyfold.android.core.PasskeyFailureReason
import app.keyfold.android.core.PasskeyRecord
import app.keyfold.android.core.PasskeyVerificationException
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
import app.keyfold.android.core.awaitStoredMigrationPreview
import app.keyfold.android.core.commitMigrationPreview
import app.keyfold.android.core.commitMigrationThroughCore
import app.keyfold.android.core.commitStoredMigrationPreview
import app.keyfold.android.core.detectAndroidImportProvider
import app.keyfold.android.core.exportVaultAsCxfJson
import app.keyfold.android.core.loadPasskeyCandidates
import app.keyfold.android.core.matchingPasskeys
import app.keyfold.android.core.parseAndStoreMigrationPreview
import app.keyfold.android.core.parseMigrationBytes
import app.keyfold.android.core.previewPickedFile
import app.keyfold.android.core.PICKED_FILE_MAX_MIB
import app.keyfold.android.core.pickedFileFailureKey
import app.keyfold.android.core.readPickedMigrationFile
import app.keyfold.android.core.withPasskeySessionIO
import app.keyfold.android.core.KF_ERR_MIGRATION_TOO_MANY_ITEMS
import app.keyfold.android.core.registerPasskey
import app.keyfold.android.core.removePasskey
import app.keyfold.android.core.toBase64UrlNoPad
import app.keyfold.android.core.signPasskeyAssertion
import app.keyfold.android.core.toHexLower
import java.security.MessageDigest
import kotlin.concurrent.thread
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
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
    fun settingsKitRequiresTheCurrentPasswordAndUnlockedSession() = runBlocking {
        val dir = newTempDir("kf_settings_kit")
        val controller = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dir), deviceDisplayNameOverride = "Fixture")
        try {
            val password = java.util.UUID.randomUUID().toString()
            controller.createIdentity("Fixture", IdentityGlyph.USER, password)
            assertNull(controller.verifiedEmergencyKit(""))
            assertTrue(runCatching { controller.verifiedEmergencyKit("wrong") }.isFailure)
            assertTrue(controller.verifiedEmergencyKit(password)?.profileName == "Fixture")
            controller.lockCurrentSession()
            assertTrue(controller.verifiedEmergencyKit(password) == null)
        } finally {
            controller.lockCurrentSession()
            dir.deleteRecursively()
        }
    }

    /** The rule guards new passwords only: an identity that already has a weak one keeps opening. */
    @Test
    fun newMasterPasswordsAreCheckedAndExistingOnesStillOpen() = runBlocking {
        val dir = newTempDir("kf_master_password_rule")
        val secrets = InMemorySecretStore()
        val storage = EncryptedVaultStorage(dir)
        val controller = VaultController(secrets, storage, deviceDisplayNameOverride = "Fixture")
        suspend fun refused(block: suspend () -> Unit) {
            val error = runCatching { block() }.exceptionOrNull()
            assertEquals(VaultActionException.Kind.WEAK_MASTER_PASSWORD, (error as? VaultActionException)?.kind)
        }
        try {
            assertEquals(MasterPasswordStrength(0, 12), RustCryptoCore.assessMasterPassword("", ""))
            assertEquals(MasterPasswordStrength(1, 6), RustCryptoCore.assessMasterPassword("vT9#kq", ""))
            assertEquals(MasterPasswordStrength(1, 0), RustCryptoCore.assessMasterPassword("password1234", ""))
            assertFalse(RustCryptoCore.assessMasterPassword("zhangwei-8264", "ZhangWei").isAccepted)
            assertEquals(4, RustCryptoCore.assessMasterPassword(RustCryptoCore.suggestMasterPassword(), "").level)

            val strong = "synthetic-lantern-orchard"
            for (password in listOf("vT9#kqLw2!x", "Password2024!", "Synthetic-2024")) {
                refused { controller.createIdentity("Synthetic", IdentityGlyph.USER, password) }
            }
            assertTrue(controller.uiState.value.profiles.isEmpty())
            val profile = controller.createIdentity("Synthetic", IdentityGlyph.USER, strong).profile
            refused { controller.changeMasterPassword(strong, "qwertyuiop12") }
            assertFalse(controller.shouldReplaceMasterPassword)

            // Stand in for an identity created before the rule existed.
            val secret = secrets.loadSecretKey(profile.vaultID)
            val opened = RustCryptoCore.unwrapRootKey(
                storage.loadWrappedRootKey(profile.spaceIDString), strong, secret, profile.vaultID
            )
            controller.lockCurrentSession()
            storage.saveWrappedRootKey(
                RustCryptoCore.wrapRootKey(
                    rootKey = opened.rootKey, masterPassword = "1234", secretKey = secret,
                    vaultId = profile.vaultID, generation = opened.generation
                ),
                profile.spaceIDString
            )
            assertTrue(controller.unlockSelectedIdentity("1234"))
            assertTrue(controller.shouldReplaceMasterPassword)
            controller.lockCurrentSession()
            assertFalse(controller.shouldReplaceMasterPassword)
            assertTrue(controller.unlockSelectedIdentity("1234"))
            controller.changeMasterPassword("1234", strong)
            assertFalse(controller.shouldReplaceMasterPassword)
        } finally {
            controller.lockCurrentSession()
            dir.deleteRecursively()
        }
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
        controller.createIdentity("DevOps", IdentityGlyph.WORK, "synthetic-devops-phrase")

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
        assertTrue(ak.quickCopySnippet!!.value.contains("export OSS_ACCESS_KEY_ID='LTAI5tAndroidAK001'"))
        assertTrue(ak.quickCopySnippet!!.value.contains("export OSS_SECRET_ACCESS_KEY='AndroidSuperSecretSK9988'"))
        assertEquals("ssh -J bastion.internal deploy@10.24.0.15 -p 2222", srv.quickCopySnippet!!.value)
        assertNull(db.quickCopySnippet)
        assertEquals("STRIPE_WEBHOOK_SECRET=whsec_android_secret_123", note.quickCopySnippet!!.value)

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
        assertTrue(controller.unlockSelectedIdentity("synthetic-devops-phrase"))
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
    fun editingAFieldKeepsLiteralNamesAndSecrets() {
        val name = ExtraField("6b667572-6c0f-4000-8000-000000000001", ExtraFieldType.TEXT, "Renamed")
        assertEquals(" Sales ", name.editedValue(" Sales "))
        assertEquals(" ", name.editedValue(" "))
        assertEquals("Sales", ExtraField(type = ExtraFieldType.TEXT, label = "databaseName").editedValue(" Sales "))
        assertEquals(" ", ExtraField(type = ExtraFieldType.PASSWORD, label = "Secret").editedValue(" "))
    }

    @Test
    fun testConsolidatedServerAndDatabaseAddressParsingPreservesHiddenFields() {
        val malformed = RustCryptoCore.resolveDevEndpoint("db.example", "70000")
        assertEquals("70000", malformed.dbDisplayPort)
        assertEquals("", malformed.port)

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

        val (supplemented, _) = DevCredentialMeta(port = "2222").applyingServerAddress("app.example", "ops")
        assertEquals("app.example:2222", supplemented.formattedServerAddress)
        val (defaultSrv, _) = existingSrv.applyingServerAddress("prod-02.internal", "ops")
        assertEquals("prod-02.internal", defaultSrv.host)
        assertEquals("22", defaultSrv.port)
        assertEquals("prod-02.internal", defaultSrv.formattedServerAddress)

        val retainedPort = ExtraField(
            id = "6b667572-6c12-4000-8000-000000000001", type = ExtraFieldType.PASSWORD, label = "Port", value = "2222"
        )
        val sections = listOf(FieldSection(fields = listOf(retainedPort)))
        val boundServer = DevCredentialMeta().applyingServerAddress("app.example", "ops", sections).first
        assertEquals("", boundServer.port)
        val engine = retainedPort.copy(id = "6b667572-6c14-4000-8000-000000000002", label = "Engine", value = "MySQL")
        val renamedDb = DevCredentialMeta(host = "db.example", port = "5432").applyingDatabaseAddress(
            "db.example:5432/Reports", currentUsername = "", currentPassword = "",
            sections = listOf(FieldSection(fields = listOf(engine)))
        ).first
        assertEquals("", renamedDb.dbEngine)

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
            val pw = "synthetic-cycle-phrase!"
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

    @Test
    fun registerPasskeysWithoutAnAutofillDomain() = runBlocking {
        val dir = Files.createTempDirectory("kf-passkey-rp").toFile()
        val controller = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dir), deviceDisplayNameOverride = "Pixel")
        try {
            controller.createIdentity("PasskeyUser", IdentityGlyph.USER, "passkey-master-2026!")
            val rp = "xn--bcher-kva.de"
            fun register() = controller.registerPasskey(
                rpId = rp, originHost = rp, rpName = "Books", userName = "alice",
                userDisplayName = "Alice", userHandle = "user-1".toByteArray()
            )
            val first = register().item
            val second = register().item
            assertEquals(first.id, second.id)
            assertTrue(first.resolvedDomains.isEmpty() && second.resolvedDomains.isEmpty())
            assertEquals(listOf(rp, rp), second.resolvedPasskeys.map { it.rpId })
        } finally {
            controller.stopLANServer()
            dir.deleteRecursively()
        }
    }

    @Test
    fun testPasskeyRegisterSignCxfRoundTripAndImportRules() = runBlocking {
        val dirA = Files.createTempDirectory("kf-and-passkey-a").toFile()
        val dirB = Files.createTempDirectory("kf-and-passkey-b").toFile()
        val storeA = InMemorySecretStore()
        val storeB = InMemorySecretStore()
        val controllerA = VaultController(storeA, EncryptedVaultStorage(dirA), deviceDisplayNameOverride = "Pixel A")
        val controllerB = VaultController(storeB, EncryptedVaultStorage(dirB), deviceDisplayNameOverride = "Pixel B")
        try {
            val pw = "passkey-master-2026!"
            controllerA.createIdentity("PasskeyUser", IdentityGlyph.USER, pw)

            // 1. Register standalone passwordless Passkey (1Password-compatible Login item with password == "")
            val reg = controllerA.registerPasskey(
                rpId = "github.com",
                originHost = "login.github.com",
                rpName = "GitHub",
                userName = "alice@example.com",
                userDisplayName = "Alice",
                userHandle = "alice-handle-01".toByteArray(Charsets.UTF_8)
            )
            assertTrue(reg.item.hasPasskeys)
            assertTrue(reg.item.isPasskeyOnly)
            assertEquals("", reg.item.password)
            assertEquals(1, reg.item.resolvedPasskeys.size)
            assertTrue(reg.created.attestationObject.isNotEmpty())

            // Verify zero plaintext private key leaks in register result (`F144`), Compose UI StateFlow (`F114`), & disk
            assertEquals("", reg.passkey.privateKeyPkcs8)
            assertTrue(reg.created.privateKeyPkcs8.isEmpty())
            assertTrue(controllerA.uiState.value.items.flatMap { it.resolvedPasskeys }.all {
                it.privateKeyPkcs8.isEmpty() && it.hmacSecret.isEmpty()
            })
            val cxfForKeyCheck = controllerA.exportVaultAsCxfJson()
            val exportedPreviewForKey = controllerA.parseMigrationBytes("cxf", "check.cxf", cxfForKeyCheck.toByteArray(Charsets.UTF_8))
            val rawPkcs8B64 = exportedPreviewForKey.items.single().passkeys.single().privateKeyPkcs8
            assertTrue(rawPkcs8B64.isNotEmpty())
            dirA.walkTopDown().filter { it.isFile }.forEach { f ->
                val raw = String(f.readBytes(), Charsets.ISO_8859_1)
                assertFalse("Passkey private key leaked in ${f.name}!", raw.contains(rawPkcs8B64))
            }

            // 2. Match & sign WebAuthn assertion
            val matches = controllerA.matchingPasskeys("github.com")
            assertEquals(1, matches.size)
            assertEquals(reg.passkey.credentialId, matches.first().second.credentialId)

            val cdh = MessageDigest.getInstance("SHA-256").digest("challenge-bytes".toByteArray(Charsets.UTF_8))
            val signed = controllerA.signPasskeyAssertion(
                itemId = reg.item.id,
                credentialId = reg.passkey.credentialId,
                rpId = "github.com",
                originHost = "github.com",
                clientDataHash = cdh
            )
            assertTrue(signed.assertion.authenticatorData.size >= 37)
            assertTrue(signed.assertion.signatureDer.size >= 64)

            // 3. Phishing rpId spoofing MUST be rejected
            try {
                controllerA.signPasskeyAssertion(
                    itemId = reg.item.id,
                    credentialId = reg.passkey.credentialId,
                    rpId = "github.com",
                    originHost = "github.com.evil.net",
                    clientDataHash = cdh
                )
                fail("Expected cross-site origin spoofing to fail")
            } catch (_: KeyfoldCryptoException) {
                // expected
            }

            // 4. Export as FIDO CXF v1 JSON & parse back
            val cxfJson = controllerA.exportVaultAsCxfJson()
            assertTrue(cxfJson.contains("\"passkey\""))
            val preview = controllerA.parseMigrationBytes("cxf", "keyfold-passkeys.cxf", cxfJson.toByteArray(Charsets.UTF_8))
            assertEquals(1, preview.summary.passkeyCount)
            assertEquals(1, preview.items.size)

            // 5. A login made of a passkey alone is stored as its own item, beside the password login
            //    the vault already has for the same account. Nothing of it lands on that login.
            controllerB.createIdentity("TargetUser", IdentityGlyph.WORK, pw)
            val existingLogin = controllerB.saveLoginItem(
                title = "GitHub",
                domain = "github.com",
                username = "alice@example.com",
                password = "my-existing-password-99"
            )
            assertFalse(existingLogin.hasPasskeys)

            val report = controllerB.commitMigrationPreview(preview, dedupPolicy = "skip", preserveSourceVaults = false)
            assertEquals(1, report.importedCount)
            assertEquals(0, report.failedCount)

            val untouchedLogin = controllerB.uiState.value.items.single { it.id == existingLogin.id }
            assertEquals("my-existing-password-99", untouchedLogin.password)
            assertFalse(untouchedLogin.hasPasskeys)
            assertEquals(existingLogin.revisionIDBase64, untouchedLogin.revisionIDBase64)
            val importedPasskeyLogin = controllerB.uiState.value.items.single { it.id != existingLogin.id }
            assertTrue(importedPasskeyLogin.isPasskeyOnly)
            assertEquals("alice@example.com", importedPasskeyLogin.username)
            assertEquals(reg.passkey.credentialId, importedPasskeyLogin.resolvedPasskeys.single().credentialId)

            // The same file again is the same item, and "skip" writes nothing.
            val reportAgain = controllerB.commitMigrationPreview(preview, dedupPolicy = "skip", preserveSourceVaults = false)
            assertEquals(0, reportAgain.importedCount)
            assertEquals(1, reportAgain.skippedCount)
            assertEquals(0, reportAgain.failedCount)
            assertEquals(2, controllerB.uiState.value.items.size)

            // Imported passkey can sign assertions immediately on the target device
            val signedOnB = controllerB.signPasskeyAssertion(
                itemId = importedPasskeyLogin.id,
                credentialId = reg.passkey.credentialId,
                rpId = "github.com",
                originHost = "github.com",
                clientDataHash = cdh
            )
            assertTrue(signedOnB.assertion.signatureDer.size >= 64)

            // 6. Remove passkey preserves password-only login cleanly (scoped by rpId + credentialId).
            //    The password login gets a passkey of its own the daily way: registering one onto it.
            val ownPasskey = controllerB.registerPasskey(
                rpId = "github.com",
                originHost = "github.com",
                rpName = "GitHub",
                userName = "alice@example.com",
                userDisplayName = "Alice",
                userHandle = "alice-handle-02".toByteArray(Charsets.UTF_8),
                attachToItemId = existingLogin.id
            )
            assertEquals(existingLogin.id, ownPasskey.item.id)
            assertTrue(ownPasskey.item.hasPasskeys)
            assertFalse(ownPasskey.item.isPasskeyOnly)
            val afterRemove = controllerB.removePasskey(existingLogin.id, "github.com", ownPasskey.passkey.credentialId)
            assertFalse(afterRemove.hasPasskeys)
            assertEquals("my-existing-password-99", afterRemove.password)
            // The rest of this test starts from the password login alone.
            controllerB.deleteItem(importedPasskeyLogin.id)
            assertEquals(listOf(existingLogin.id), controllerB.uiState.value.items.map { it.id })

            // 6b. Privileged browser allowlist (release cert only; spoofed pkg/cert rejected)
            assertTrue(
                PasskeyCredentialHelpers.isPrivilegedBrowser(
                    "com.android.chrome",
                    setOf("F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83")
                )
            )
            assertFalse(PasskeyCredentialHelpers.isPrivilegedBrowser("com.android.chrome", setOf("00:11:22")))
            assertFalse(
                PasskeyCredentialHelpers.isPrivilegedBrowser(
                    "com.evil.spoof",
                    setOf("F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83")
                )
            )

            // 7. Redacted toString() never leaks privateKeyPkcs8
            assertFalse(reg.created.toString().contains(rawPkcs8B64))
            assertFalse(reg.toString().contains(rawPkcs8B64))
            assertTrue(reg.created.toString().contains("[REDACTED]"))

            // 8. WebAuthn pubKeyCredParams, excludeCredentials/allowCredentials Base64URL canonicalization (`F135`),
            //    browser origin, & DAL helpers
            assertTrue(PasskeyCredentialHelpers.isEs256Supported("""{"pubKeyCredParams":[{"type":"public-key","alg":-7}]}"""))
            assertFalse(PasskeyCredentialHelpers.isEs256Supported("""{"pubKeyCredParams":[{"type":"public-key","alg":-257}]}"""))
            val paddedFilter = PasskeyCredentialHelpers.extractCredentialIdFilter(
                """{"excludeCredentials":[{"type":"public-key","id":"AQIDBA=="},{"type":"public-key","id":"BQYHCA"}]}""",
                "excludeCredentials"
            )
            assertTrue(paddedFilter.restricted)
            assertFalse(paddedFilter.malformed)
            assertEquals(listOf("AQIDBA", "BQYHCA"), paddedFilter.normalizedIds)
            val invalidAllow = PasskeyCredentialHelpers.extractCredentialIdFilter(
                """{"allowCredentials":[{"type":"public-key","id":""}]}""",
                "allowCredentials"
            )
            assertTrue(invalidAllow.restricted)
            assertTrue(invalidAllow.malformed)
            assertTrue(invalidAllow.normalizedIds.isEmpty())
            assertTrue(
                controllerA.matchingPasskeys("github.com", invalidAllow.normalizedIds, restricted = invalidAllow.restricted)
                    .isEmpty()
            )
            // Padded Base64URL allowCredentials MUST still match stored unpadded credentialId!
            val paddedCredId = reg.passkey.credentialId + "=="
            assertEquals(
                1,
                controllerA.matchingPasskeys("github.com", listOf(paddedCredId), restricted = true).size
            )
            val verifiedBrowser = PasskeyCredentialHelpers.validateBrowserOrigin("https://login.github.com:443", "github.com")
            assertEquals("github.com", verifiedBrowser.validatedRpId)
            assertEquals("login.github.com", verifiedBrowser.originHost)
            assertEquals("https://login.github.com", verifiedBrowser.clientDataOrigin)
            // `F1116`: Preserve a single trailing DNS root dot & non-default port in WebAuthn origin
            // while still normalizing RP ID via the shared Rust core.
            val fqdnBrowser = PasskeyCredentialHelpers.validateBrowserOrigin("https://login.example.com.:8443", "example.com")
            assertEquals("example.com", fqdnBrowser.validatedRpId)
            assertEquals("login.example.com", fqdnBrowser.originHost)
            assertEquals("https://login.example.com.:8443", fqdnBrowser.clientDataOrigin)
            val fqdnDefaultPort = PasskeyCredentialHelpers.validateBrowserOrigin("https://login.example.com.:443", "")
            assertEquals("login.example.com", fqdnDefaultPort.validatedRpId)
            assertEquals("https://login.example.com.", fqdnDefaultPort.clientDataOrigin)
            try {
                PasskeyCredentialHelpers.validateBrowserOrigin("http://localhost.:3000", "localhost")
                fail("Trailing-dot loopback HTTP origin must be rejected")
            } catch (_: SecurityException) {
                // expected
            }
            try {
                PasskeyCredentialHelpers.validateBrowserOrigin("http://github.com", "github.com")
                fail("Non-loopback HTTP origin must be rejected")
            } catch (_: SecurityException) {
                // expected
            }
            try {
                PasskeyCredentialHelpers.validateBrowserOrigin("", "github.com")
                fail("Empty origin must fail closed")
            } catch (_: SecurityException) {
                // expected
            }
            val (fpUpper, _) = PasskeyCredentialHelpers.computeCertHashes("test-cert-bytes".toByteArray(Charsets.UTF_8))
            val dalJson = """
                [{
                  "relation": ["delegate_permission/common.get_login_creds"],
                  "target": {
                    "namespace": "android_app",
                    "package_name": "com.example.bank",
                    "sha256_cert_fingerprints": ["$fpUpper"]
                  }
                }]
            """.trimIndent()
            assertEquals(fpUpper, PasskeyCredentialHelpers.verifyAssetLinksJson(dalJson, "com.example.bank", setOf(fpUpper)))
            assertNull(PasskeyCredentialHelpers.verifyAssetLinksJson(dalJson, "com.evil.phish", setOf(fpUpper)))
            assertNull(PasskeyCredentialHelpers.verifyAssetLinksJson(dalJson, "com.example.bank", setOf("00:11:22")))

            // 9. An incoming item is never taken apart and never lands on another item:
            //    (a) Distinct domains with same title+username NEVER merge
            //    (b) Same credentialId on different rpId NEVER merges
            //    (c) A passkey-only item for the account of a password login is stored beside it, even
            //        under "skip": the login keeps its password, notes & TOTP and gains nothing
            val bankLogin = controllerB.saveLoginItem(
                title = "Portal",
                domains = listOf("bank-a.example"),
                username = "alice@example.com",
                password = "bank-secret-password",
                notes = "Keep this bank note",
                sections = listOf(
                    FieldSection(
                        name = "",
                        fields = listOf(
                            ExtraField(type = ExtraFieldType.OTP, label = "OTP", value = "JBSWY3DPEHPK3PXP")
                        )
                    )
                )
            )
            val otherSitePasskey = PasskeyRecord(
                credentialId = reg.passkey.credentialId,
                rpId = "bank-b.example",
                userHandle = reg.passkey.userHandle,
                userName = "alice@example.com",
                privateKeyPkcs8 = rawPkcs8B64
            )
            val distinctDomainPreview = MigrationPreviewDTO(
                providerId = "cxf",
                detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1, passkeyCount = 1),
                items = listOf(
                    MigratedVaultItemDTO(
                        itemKind = "login",
                        title = "Portal",
                        domains = listOf("bank-b.example"),
                        username = "alice@example.com",
                        passkeys = listOf(otherSitePasskey)
                    )
                )
            )
            val distinctReport = controllerB.commitMigrationPreview(distinctDomainPreview, dedupPolicy = "skip", preserveSourceVaults = false)
            assertEquals(1, distinctReport.importedCount)

            val passkeyOnlyPreview = MigrationPreviewDTO(
                providerId = "cxf",
                detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1, passkeyCount = 1),
                items = listOf(
                    MigratedVaultItemDTO(
                        itemKind = "login",
                        title = "Portal",
                        domains = listOf("bank-a.example"),
                        username = "alice@example.com",
                        password = "",
                        notes = "",
                        passkeys = listOf(otherSitePasskey.copy(rpId = "bank-a.example", credentialId = "cred-bank-a-001"))
                    )
                )
            )
            val idsBeforeBankPasskey = controllerB.uiState.value.items.map { it.id }.toSet()
            val passkeyOnlyReport = controllerB.commitMigrationPreview(passkeyOnlyPreview, dedupPolicy = "skip", preserveSourceVaults = false)
            assertEquals(1, passkeyOnlyReport.importedCount)
            assertEquals(0, passkeyOnlyReport.failedCount)
            val preservedBank = controllerB.uiState.value.items.single { it.id == bankLogin.id }
            assertEquals("bank-secret-password", preservedBank.password)
            assertEquals("Keep this bank note", preservedBank.notes)
            assertEquals("JBSWY3DPEHPK3PXP", preservedBank.primaryOTPField?.value)
            assertEquals(bankLogin.revisionIDBase64, preservedBank.revisionIDBase64)
            assertFalse(preservedBank.hasPasskeys)
            val bankPasskeyLogin = controllerB.uiState.value.items.single { it.id !in idsBeforeBankPasskey }
            assertTrue(bankPasskeyLogin.isPasskeyOnly)
            assertEquals(listOf("bank-a.example"), bankPasskeyLogin.resolvedDomains)
            assertEquals("cred-bank-a-001", bankPasskeyLogin.resolvedPasskeys.single().credentialId)

            // Replaying the same passkey-only record skips it without a new revision.
            val repeated = controllerB.commitMigrationPreview(passkeyOnlyPreview, dedupPolicy = "skip", preserveSourceVaults = false)
            assertEquals(0, repeated.importedCount)
            assertEquals(1, repeated.skippedCount)
            assertEquals(
                listOf("cred-bank-a-001"),
                controllerB.uiState.value.items.single { it.id == bankPasskeyLogin.id }.resolvedPasskeys.map { it.credentialId }
            )
            assertFalse(controllerB.uiState.value.items.single { it.id == bankLogin.id }.hasPasskeys)

            // Survives lock & full DAG reconstruction after the batch commit
            controllerB.lockCurrentSession()
            assertTrue(controllerB.unlockSelectedIdentity(pw))
            val reloadedBank = controllerB.uiState.value.items.single { it.id == bankLogin.id }
            assertEquals("bank-secret-password", reloadedBank.password)
            assertEquals("JBSWY3DPEHPK3PXP", reloadedBank.primaryOTPField?.value)
            assertFalse(reloadedBank.hasPasskeys)
            assertEquals(1, controllerB.uiState.value.items.single { it.id == bankPasskeyLogin.id }.resolvedPasskeys.size)

            // 10. Round 2 regressions: cross-vault normal Login isolation, Server/DB host dedup,
            //     multi-RP passkey-only item never touching the password login, and scoped removePasskey
            val crossVaultAndDbPreview = MigrationPreviewDTO(
                providerId = "cxf",
                detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 4, loginCount = 2, databaseCount = 2),
                items = listOf(
                    MigratedVaultItemDTO(
                        sourceVault = "VaultAlpha", itemKind = "login", title = "CorpSSO",
                        domains = listOf("sso.corp.example"), username = "ops@corp.example", password = "pw-alpha"
                    ),
                    MigratedVaultItemDTO(
                        sourceVault = "VaultBeta", itemKind = "login", title = "CorpSSO",
                        domains = listOf("sso.corp.example"), username = "ops@corp.example", password = "pw-beta"
                    ),
                    MigratedVaultItemDTO(
                        sourceVault = "VaultAlpha", itemKind = "database", title = "PostgreSQL",
                        username = "postgres", password = "pg-prod-pw",
                        devMeta = DevCredentialMeta(host = "pg-prod.internal", port = "5432", dbEngine = "PostgreSQL")
                    ),
                    MigratedVaultItemDTO(
                        sourceVault = "VaultAlpha", itemKind = "database", title = "PostgreSQL",
                        username = "postgres", password = "pg-staging-pw",
                        devMeta = DevCredentialMeta(host = "pg-staging.internal", port = "5432", dbEngine = "PostgreSQL")
                    )
                )
            )
            val cvRep = controllerB.commitMigrationPreview(crossVaultAndDbPreview, dedupPolicy = "skip", preserveSourceVaults = true)
            assertEquals(4, cvRep.importedCount)
            assertEquals(0, cvRep.skippedCount)
            assertEquals(2, controllerB.uiState.value.items.count { it.title == "CorpSSO" })
            assertEquals(2, controllerB.uiState.value.items.count { it.title == "PostgreSQL" })

            // A multi-RP passkey-only item is the passkey-only "Portal" item of step 9, never the password
            // login: "skip" writes nothing, "skip" writes it whole onto that passkey-only item, and
            // the password login gains neither a passkey nor the unrelated RP.
            val multiRpPreview = MigrationPreviewDTO(
                providerId = "cxf",
                detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1, passkeyCount = 2),
                items = listOf(
                    MigratedVaultItemDTO(
                        itemKind = "login", title = "Portal",
                        domains = listOf("bank-a.example", "unrelated-rp.example"),
                        username = "alice@example.com",
                        passkeys = listOf(
                            otherSitePasskey.copy(rpId = "bank-a.example", credentialId = "cred-bank-a-002"),
                            otherSitePasskey.copy(rpId = "unrelated-rp.example", credentialId = "cred-unrelated-001")
                        )
                    )
                )
            )
            val mrRep = controllerB.commitMigrationPreview(multiRpPreview, dedupPolicy = "skip", preserveSourceVaults = false)
            assertEquals(1, mrRep.importedCount)
            assertEquals(0, mrRep.skippedCount)
            val bankPasskeysAfterMulti = controllerB.uiState.value.items.single { it.id == bankPasskeyLogin.id }
            assertEquals("cred-bank-a-001", bankPasskeysAfterMulti.resolvedPasskeys.single().credentialId)
            val separate = controllerB.uiState.value.items.single { it.resolvedPasskeys.any { key -> key.credentialId == "cred-bank-a-002" } }
            assertEquals(setOf("cred-bank-a-002", "cred-unrelated-001"), separate.resolvedPasskeys.map { it.credentialId }.toSet())
            assertTrue(separate.isPasskeyOnly)
            val bankAfterMulti = controllerB.uiState.value.items.single { it.id == bankLogin.id }
            assertEquals(listOf("bank-a.example"), bankAfterMulti.resolvedDomains)
            assertFalse(bankAfterMulti.resolvedDomains.contains("unrelated-rp.example"))
            assertFalse(bankAfterMulti.hasPasskeys)
            assertEquals("bank-secret-password", bankAfterMulti.password)

            // 11. Round 3 regressions:
            //     (a) 1Password CSV with OTPAuth MUST NOT be misclassified as Apple Passwords CSV!
            val opCsvBytes = "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes,Type\nGitHub,https://github.com,u,p,JBSWY3DPEHPK3PXP,false,false,,n,Login\n".toByteArray()
            assertEquals("onepassword", detectAndroidImportProvider("1password-export.csv", opCsvBytes))
            val appleCsvBytes = "Title,URL,Username,Password,Notes,OTPAuth\nGitHub,https://github.com,u,p,n,otpauth://totp/GH?secret=JBSWY3DPEHPK3PXP\n".toByteArray()
            assertEquals("apple_passwords", detectAndroidImportProvider("Passwords.csv", appleCsvBytes))

            //     (b) Empty userHandle rejected in registerPasskey; PSL prevents a.co.ke / b.co.ke collision;
            //         a passkey-only item never widens the password login's domains nor adds fields to it,
            // A second record with other custom fields leaves the first one unchanged.
            try {
                controllerB.registerPasskey(
                    rpId = "example.org", originHost = "example.org",
                    userName = "bad", userHandle = ByteArray(0)
                )
                fail("Expected empty userHandle to fail")
            } catch (_: KeyfoldCryptoException) {
                // expected
            }
            val coKeA = controllerB.saveLoginItem(
                itemKind = VaultItemKind.LOGIN, title = "Kenya A", domains = listOf("a.co.ke"),
                username = "shared@ke.example", password = "KenyaPassword!1",
                sections = listOf(FieldSection(name = "", fields = listOf(
                    ExtraField(type = ExtraFieldType.PASSWORD, label = "Recovery PIN", value = "554433")
                )))
            )
            val keBPreview = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1, passkeyCount = 1),
                items = listOf(MigratedVaultItemDTO(
                    itemKind = "login", title = "Kenya B", domains = listOf("b.co.ke"),
                    username = "shared@ke.example",
                    passkeys = listOf(otherSitePasskey.copy(rpId = "b.co.ke", credentialId = "cred-ke-b-001"))
                ))
            )
            val keBRep = controllerB.commitMigrationPreview(keBPreview, dedupPolicy = "skip", preserveSourceVaults = false)
            assertEquals(1, keBRep.importedCount) // MUST NOT collide with a.co.ke!

            val keAPreview = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1, passkeyCount = 1),
                items = listOf(MigratedVaultItemDTO(
                    itemKind = "login", title = "Kenya A", domains = listOf("a.co.ke", "evil-scope.example"),
                    username = "shared@ke.example",
                    sections = listOf(MigratedFieldSectionDTO(name = "", fields = listOf(
                        MigratedExtraFieldDTO(type = "text", label = "Dept", value = "SecOps")
                    ))),
                    passkeys = listOf(otherSitePasskey.copy(rpId = "a.co.ke", userName = "shared@ke.example", credentialId = "cred-ke-a-001"))
                ))
            )
            val idsBeforeKeA = controllerB.uiState.value.items.map { it.id }.toSet()
            val keARep = controllerB.commitMigrationPreview(keAPreview, dedupPolicy = "skip", preserveSourceVaults = false)
            assertEquals(1, keARep.importedCount)
            val reloadedKeA = controllerB.uiState.value.items.single { it.id == coKeA.id }
            assertEquals(listOf("a.co.ke"), reloadedKeA.resolvedDomains) // NEVER widened to evil-scope.example!
            assertEquals("KenyaPassword!1", reloadedKeA.password)
            assertTrue(reloadedKeA.sections.flatMap { it.fields }.any { it.value == "554433" })
            assertFalse(reloadedKeA.sections.flatMap { it.fields }.any { it.value == "SecOps" })
            assertFalse(reloadedKeA.hasPasskeys)
            val keAPasskeyLogin = controllerB.uiState.value.items.single { it.id !in idsBeforeKeA }
            assertTrue(keAPasskeyLogin.isPasskeyOnly)
            assertEquals("cred-ke-a-001", keAPasskeyLogin.resolvedPasskeys.single().credentialId)
            assertTrue(keAPasskeyLogin.sections.flatMap { it.fields }.any { it.value == "SecOps" })
            // A different field makes a distinct item.
            val keAAgain = keAPreview.copy(items = keAPreview.items.map { item ->
                item.copy(sections = listOf(MigratedFieldSectionDTO(name = "", fields = listOf(
                    MigratedExtraFieldDTO(type = "text", label = "Team", value = "Blue")
                ))))
            })
            val keAAgainRep = controllerB.commitMigrationPreview(keAAgain, dedupPolicy = "skip", preserveSourceVaults = false)
            assertEquals(1, keAAgainRep.importedCount)
            assertEquals(0, keAAgainRep.skippedCount)
            val keAPasskeyAfter = controllerB.uiState.value.items.single { it.id == keAPasskeyLogin.id }
            assertTrue(keAPasskeyAfter.sections.flatMap { it.fields }.any { it.value == "SecOps" })
            assertFalse(keAPasskeyAfter.sections.flatMap { it.fields }.any { it.value == "Blue" })
            assertTrue(controllerB.uiState.value.items.any { it.id != keAPasskeyLogin.id && it.sections.flatMap { s -> s.fields }.any { field -> field.value == "Blue" } })
            assertEquals(1, keAPasskeyAfter.resolvedPasskeys.size)

            // 12. Round 4 regressions:
            //     (a) Session-stored migration preview redacts private keys in UI DTO (`F114`) yet commits & signs!
            //     (b) Bidirectional PSL auto-attach in registerPasskey (`login.subtest.example` -> `subtest.example`, `F126`);
            //     (c) registerPasskey enforces excludedCredentialIds (`F136`).
            val (storedId, redactedPreview) = controllerB.parseAndStoreMigrationPreview(
                "cxf", "keyfold-passkeys.cxf", cxfJson.toByteArray(Charsets.UTF_8)
            )
            assertTrue(redactedPreview.items.flatMap { it.passkeys }.all { it.privateKeyPkcs8.isEmpty() })
            val idsBeforeStored = controllerB.uiState.value.items.map { it.id }.toSet()
            val storedRep = controllerB.commitStoredMigrationPreview(storedId, dedupPolicy = "skip", preserveSourceVaults = false)
            assertEquals(1, storedRep.importedCount)
            assertEquals(0, storedRep.failedCount)
            val storedPasskeyLogin = controllerB.uiState.value.items.single { it.id !in idsBeforeStored }
            assertTrue(storedPasskeyLogin.isPasskeyOnly)
            assertTrue(
                controllerB.signPasskeyAssertion(
                    itemId = storedPasskeyLogin.id,
                    credentialId = reg.passkey.credentialId,
                    rpId = "github.com",
                    originHost = "github.com",
                    clientDataHash = cdh
                ).assertion.signatureDer.size >= 64
            )
            assertTrue(controllerB.uiState.value.items.flatMap { it.resolvedPasskeys }.all { it.privateKeyPkcs8.isEmpty() })

            val subBase = controllerB.saveLoginItem(
                itemKind = VaultItemKind.LOGIN, title = "SubTest",
                domains = listOf("subtest.example"), username = "dev@subtest.example",
                password = "SubPassword!9"
            )
            val subReg = controllerB.registerPasskey(
                rpId = "login.subtest.example", originHost = "login.subtest.example",
                userName = "dev@subtest.example", userHandle = "sub-u".toByteArray(Charsets.UTF_8)
            )
            assertEquals(subBase.id, subReg.item.id)
            try {
                controllerB.registerPasskey(
                    rpId = "login.subtest.example", originHost = "login.subtest.example",
                    userName = "dev@subtest.example", userHandle = "sub-u".toByteArray(Charsets.UTF_8),
                    excludedCredentialIds = listOf(subReg.passkey.credentialId)
                )
                fail("Expected excludedCredentialIds to reject duplicate registration")
            } catch (_: KeyfoldCryptoException) {
                // expected
            }

            // 13. Round 5 regressions:
            // A new password with a narrower scope keeps only its own sites.
            //     (b) Stale expectedSessionEpoch aborts commitMigrationPreview (`F163`).
            val narrowOld = controllerB.saveLoginItem(
                itemKind = VaultItemKind.LOGIN, title = "Narrow Scope",
                domains = listOf("narrow-a.example", "narrow-b.example"),
                username = "alice@narrow.example", password = "OldPassword!1"
            )
            val narrowPreview = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1, passkeyCount = 1),
                items = listOf(MigratedVaultItemDTO(
                    itemKind = "login", title = "Narrow Scope", domains = listOf("narrow-a.example"),
                    username = "alice@narrow.example", password = "NewNarrowPassword!2",
                    passkeys = listOf(otherSitePasskey.copy(rpId = "narrow-a.example", userName = "alice@narrow.example", credentialId = "cred-narrow-01"))
                ))
            )
            val narrowRep = controllerB.commitMigrationPreview(narrowPreview, dedupPolicy = "skip", preserveSourceVaults = false)
            assertEquals(1, narrowRep.importedCount)
            assertEquals(narrowOld.password, controllerB.uiState.value.items.single { it.id == narrowOld.id }.password)
            val narrowAfter = controllerB.uiState.value.items.single { it.id != narrowOld.id && it.password == "NewNarrowPassword!2" }
            assertEquals("NewNarrowPassword!2", narrowAfter.password)
            assertEquals(listOf("narrow-a.example"), narrowAfter.resolvedDomains)

            val staleRep = controllerB.commitMigrationPreview(
                narrowPreview,
                dedupPolicy = "skip",
                preserveSourceVaults = false,
                expectedSessionEpoch = controllerB.currentSessionEpoch() + 999L
            )
            assertEquals(1, staleRep.failedCount)
            assertEquals(0, staleRep.importedCount)

            // 14. Round 6 regressions:
            //     (a) `F170`: Domainless existing Login MUST NEVER exact-match a domain/RP-bearing Login by title;
            // A new password with a narrower scope keeps only its own sites.
            // The original OTP keeps its initial site, even when a new password lists more sites.
            // A passkey with different HMAC metadata is stored independently.
            //     (e) `F184`: `parseAndStoreMigrationPreview` rejects stale `expectedSessionEpoch` atomically.
            val domainlessNoteLogin = controllerB.saveLoginItem(
                itemKind = VaultItemKind.LOGIN, title = "Shared Title Portal",
                domains = emptyList(), username = "alice@portal.example",
                password = "DomainlessSecret!99"
            )
            val domainBearingIncoming = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1, passkeyCount = 1),
                items = listOf(MigratedVaultItemDTO(
                    itemKind = "login", title = "Shared Title Portal",
                    domains = listOf("portal.example"), username = "alice@portal.example",
                    passkeys = listOf(otherSitePasskey.copy(rpId = "portal.example", userName = "alice@portal.example", credentialId = "cred-portal-r6"))
                ))
            )
            val f170Rep = controllerB.commitMigrationPreview(domainBearingIncoming, dedupPolicy = "skip", preserveSourceVaults = false)
            assertEquals(1, f170Rep.importedCount) // MUST create a separate Login, NOT bind domainless password to portal.example!
            val reloadedDomainless = controllerB.uiState.value.items.single { it.id == domainlessNoteLogin.id }
            assertTrue(reloadedDomainless.resolvedDomains.isEmpty())
            assertEquals("DomainlessSecret!99", reloadedDomainless.password)

            val f168Existing = controllerB.saveLoginItem(
                itemKind = VaultItemKind.LOGIN, title = "R6 Old RP",
                domains = listOf("r6-a.example", "r6-b.example"), username = "alice@r6.example",
                password = "OldR6Password!1",
                passkeys = listOf(otherSitePasskey.copy(rpId = "r6-b.example", userName = "alice@r6.example", credentialId = "cred-r6-oldb"))
            )
            val f168Preview = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1),
                items = listOf(MigratedVaultItemDTO(
                    itemKind = "login", title = "R6 Old RP", domains = listOf("r6-a.example"),
                    username = "alice@r6.example", password = "NewR6Password!2"
                ))
            )
            val f168Rep = controllerB.commitMigrationPreview(f168Preview, dedupPolicy = "skip", preserveSourceVaults = false)
            assertEquals(1, f168Rep.importedCount)
            assertEquals(f168Existing.password, controllerB.uiState.value.items.single { it.id == f168Existing.id }.password)
            val f168After = controllerB.uiState.value.items.single { it.id != f168Existing.id && it.password == "NewR6Password!2" }
            assertEquals("NewR6Password!2", f168After.password)
            assertEquals(listOf("r6-a.example"), f168After.resolvedDomains)

            val f169OtpBase = controllerB.saveLoginItem(
                itemKind = VaultItemKind.LOGIN, title = "R6 NonPasskey OTP",
                domains = listOf("r6-otp.example"), username = "otp@r6.example",
                password = "OldOtpPassword!1",
                sections = listOf(FieldSection(name = "", fields = listOf(
                    ExtraField(type = ExtraFieldType.OTP, label = "TOTP", value = "JBSWY3DPEHPK3PXP")
                )))
            )
            val f169Preview = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1),
                items = listOf(MigratedVaultItemDTO(
                    itemKind = "login", title = "R6 NonPasskey OTP", domains = listOf("r6-otp.example", "evil.example"),
                    username = "otp@r6.example", password = "RotatedOtpPassword!2"
                ))
            )
            val f169Rep = controllerB.commitMigrationPreview(f169Preview, dedupPolicy = "skip", preserveSourceVaults = false)
            assertEquals(1, f169Rep.importedCount)
            val f169After = controllerB.uiState.value.items.single { it.id == f169OtpBase.id }
            assertEquals(listOf("r6-otp.example"), f169After.resolvedDomains)

            // A passkey with different HMAC metadata is stored independently.
            controllerB.saveLoginItem(
                itemKind = VaultItemKind.LOGIN, title = "R6 HMAC Keep",
                domains = listOf("r6-hmac.example"), username = "hmac@r6.example",
                password = "",
                passkeys = listOf(otherSitePasskey.copy(
                    rpId = "r6-hmac.example", userName = "hmac@r6.example",
                    credentialId = "cred-r6-hmac", hmacSecret = "AQIDBA:BQYHCA"
                ))
            )
            val f176Preview = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1, passkeyCount = 1),
                items = listOf(MigratedVaultItemDTO(
                    itemKind = "login", title = "R6 HMAC Keep", domains = listOf("r6-hmac.example"),
                    username = "hmac@r6.example",
                    passkeys = listOf(otherSitePasskey.copy(
                        rpId = "r6-hmac.example", userName = "hmac@r6.example",
                        credentialId = "cred-r6-hmac", hmacSecret = ""
                    ))
                ))
            )
            val f176Rep = controllerB.commitMigrationPreview(f176Preview, dedupPolicy = "skip", preserveSourceVaults = false)
            assertEquals(1, f176Rep.importedCount)
            val exportedR6 = controllerB.exportVaultAsCxfJson()
            assertTrue(exportedR6.contains("AQIDBA") && exportedR6.contains("BQYHCA"))

            // `F184`: Stale session epoch MUST fail closed when storing migration preview!
            try {
                controllerB.parseAndStoreMigrationPreview(
                    "cxf", "keyfold-passkeys.cxf", cxfJson.toByteArray(Charsets.UTF_8),
                    expectedSessionEpoch = controllerB.currentSessionEpoch() + 999L
                )
                fail("Expected stale session epoch to throw LOCKED")
            } catch (e: VaultActionException) {
                assertEquals(VaultActionException.Kind.LOCKED, e.kind)
            }

            // 15. Round 7 regressions:
            //     (a) `F191`: registerPasskey attaching to password Login MUST NOT widen domains;
            // The existing sections and whitespace-only secrets remain untouched.
            //     (c) `F200`: Field-wise HMAC merge preserves credWithoutUV on UV-only compatible update;
            //     (d) `F196` + `F199`: Revision-scoped cache never attaches stale HMAC onto a new private key!
            val r7Base = controllerB.saveLoginItem(
                itemKind = VaultItemKind.LOGIN, title = "R7 Base",
                domains = listOf("a-r7.example"), username = "f191@r7.example",
                password = "StrictScopePw!1",
                sections = listOf(
                    FieldSection(name = "Production", fields = listOf(
                        ExtraField(type = ExtraFieldType.PASSWORD, label = "Token", value = "prod-secret")
                    )),
                    FieldSection(name = "Test", fields = listOf(
                        ExtraField(type = ExtraFieldType.PASSWORD, label = "Token", value = "old-test"),
                        ExtraField(type = ExtraFieldType.PASSWORD, label = "SpacePIN", value = "   ")
                    ))
                )
            )
            val r7Attached = controllerB.registerPasskey(
                rpId = "b-r7.example", originHost = "b-r7.example",
                userName = "f191@r7.example", userHandle = "r7u".toByteArray(Charsets.UTF_8),
                attachToItemId = r7Base.id
            )
            assertEquals(listOf("a-r7.example"), r7Attached.item.resolvedDomains)

            val r7SecPreview = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1),
                items = listOf(MigratedVaultItemDTO(
                    itemKind = "login", title = "R7 Base", domains = listOf("a-r7.example"),
                    username = "f191@r7.example", password = "StrictScopePw!2",
                    sections = listOf(MigratedFieldSectionDTO(name = "Test", fields = listOf(
                        MigratedExtraFieldDTO(type = "password", label = "Token", value = "new-test")
                    )))
                ))
            )
            controllerB.commitMigrationPreview(r7SecPreview, dedupPolicy = "skip", preserveSourceVaults = false)
            val r7AfterSec = controllerB.uiState.value.items.single { it.id == r7Base.id }
            assertTrue(r7AfterSec.sections.any { it.name == "Production" && it.fields.any { f -> f.value == "prod-secret" } })
            assertTrue(r7AfterSec.sections.any { it.name == "Test" && it.fields.any { f -> f.label == "SpacePIN" && f.value == "   " } })

            // A UV-only extension stays on its own record.
            val r7UvPreview = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1, passkeyCount = 1),
                items = listOf(MigratedVaultItemDTO(
                    itemKind = "login", title = "R6 HMAC Keep", domains = listOf("r6-hmac.example"),
                    username = "hmac@r6.example",
                    passkeys = listOf(otherSitePasskey.copy(
                        rpId = "r6-hmac.example", userName = "hmac@r6.example",
                        credentialId = "cred-r6-hmac", hmacSecret = "AQIDBA"
                    ))
                ))
            )
            controllerB.commitMigrationPreview(r7UvPreview, dedupPolicy = "skip", preserveSourceVaults = false)
            val exportedAfterUv = controllerB.exportVaultAsCxfJson()
            assertTrue(exportedAfterUv.contains("AQIDBA") && exportedAfterUv.contains("BQYHCA"))

            // The same passkey with another private key does not replace the stored one, not even
            // under "skip": the stored key and its HMAC secrets stay, and the item is reported
            // as failed.
            val freshKeyPk = RustCryptoCore.passkeyCreate("r6-hmac.example", userVerified = true)
            val freshKeyB64 = freshKeyPk.privateKeyPkcs8.toBase64UrlNoPad()
            val r7NewKeyPreview = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1, passkeyCount = 1),
                items = listOf(MigratedVaultItemDTO(
                    itemKind = "login", title = "R6 HMAC Keep", domains = listOf("r6-hmac.example"),
                    username = "hmac@r6.example",
                    passkeys = listOf(otherSitePasskey.copy(
                        rpId = "r6-hmac.example", userName = "hmac@r6.example",
                        credentialId = "cred-r6-hmac", privateKeyPkcs8 = freshKeyB64, hmacSecret = ""
                    ))
                ))
            )
            fun importedHmacRecords() = controllerB.rehydratedActiveItemsForExport()
                .filter { it.title == "R6 HMAC Keep" }.map { it.resolvedPasskeys.single() }
            val beforeConflict = importedHmacRecords()
            assertEquals(3, beforeConflict.size)
            assertEquals(setOf("", "AQIDBA", "AQIDBA:BQYHCA"), beforeConflict.map { it.hmacSecret }.toSet())
            val r7NewKeyReport = controllerB.commitMigrationPreview(r7NewKeyPreview, dedupPolicy = "skip", preserveSourceVaults = false)
            assertEquals(1, r7NewKeyReport.failedCount)
            val afterConflict = importedHmacRecords()
            assertTrue(beforeConflict == afterConflict)
            assertTrue(afterConflict.none { it.privateKeyPkcs8 == freshKeyB64 })

            // 16. Round 8 regressions (`F214`, `F216`, `F218`, `F219`):
            //     (a) `F218`: A passkey-only item whose passkey a password login already holds (same key) is
            //         not that login: it is stored as its own item, and neither sibling login is touched.
            val r8A = controllerB.saveLoginItem(
                itemKind = VaultItemKind.LOGIN, title = "R8 Sibling A",
                domains = listOf("a.r8-prio.example"), username = "shared_r8", password = "PwA"
            )
            val r8B = controllerB.saveLoginItem(
                vaultId = r8A.vaultId, itemKind = VaultItemKind.LOGIN, title = "R8 Sibling B",
                domains = listOf("b.r8-prio.example"), username = "shared_r8", password = "PwB"
            )
            val r8RegB = controllerB.registerPasskey(
                rpId = "r8-prio.example", originHost = "r8-prio.example",
                userName = "shared_r8", userHandle = "shared_r8".toByteArray(Charsets.UTF_8),
                attachToItemId = r8B.id
            )
            val r8BRehydratedPk = controllerB.rehydratedActiveItemsForExport()
                .single { it.id == r8B.id }.resolvedPasskeys.single { it.credentialId == r8RegB.passkey.credentialId }
            val r8PrioPrev = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1, passkeyCount = 1),
                items = listOf(MigratedVaultItemDTO(
                    itemKind = "login", title = "R8 Reimport", domains = listOf("r8-prio.example"),
                    username = "shared_r8", passkeys = listOf(r8BRehydratedPk)
                ))
            )
            val r8PrioRep = controllerB.commitMigrationPreview(
                r8PrioPrev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = r8A.vaultId
            )
            assertEquals(1, r8PrioRep.importedCount)
            assertEquals(0, r8PrioRep.failedCount)
            assertTrue(controllerB.uiState.value.items.single { it.id == r8A.id }.resolvedPasskeys.isEmpty())
            assertEquals(
                listOf(r8RegB.passkey.credentialId),
                controllerB.uiState.value.items.single { it.id == r8B.id }.resolvedPasskeys.map { it.credentialId }
            )
            val r8Reimported = controllerB.uiState.value.items.single { it.title == "R8 Reimport" }
            assertTrue(r8Reimported.isPasskeyOnly)
            assertEquals(r8RegB.passkey.credentialId, r8Reimported.resolvedPasskeys.single().credentialId)
            // The same item again is that passkey-only item, and "skip" leaves it alone.
            val r8PrioAgain = controllerB.commitMigrationPreview(
                r8PrioPrev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = r8A.vaultId
            )
            assertEquals(1, r8PrioAgain.skippedCount)
            assertEquals(0, r8PrioAgain.importedCount)

            //     (b) `F216`: An item is never taken apart: Alice's login keeps the passkey it came with even
            //         though the passkey names Bob, and the existing Bob login gains nothing!
            val r8Bob = controllerB.saveLoginItem(
                vaultId = r8A.vaultId, itemKind = VaultItemKind.LOGIN, title = "Bob Existing R8",
                domains = listOf("r8-mix.example"), username = "bob", password = "BobPw!1"
            )
            val r8BobRaw = RustCryptoCore.passkeyCreate("r8-mix.example", userVerified = true)
            val r8HybRaw = RustCryptoCore.passkeyCreate("r8-hyb.example", userVerified = true)
            val r8BobPk = PasskeyRecord(
                credentialId = r8BobRaw.credentialId.toBase64UrlNoPad(),
                rpId = "r8-mix.example", userHandle = "Ym9i", userName = "bob",
                privateKeyPkcs8 = r8BobRaw.privateKeyPkcs8.toBase64UrlNoPad()
            )
            val r8HybPk = PasskeyRecord(
                credentialId = r8HybRaw.credentialId.toBase64UrlNoPad(),
                rpId = "r8-hyb.example", userHandle = "YWxpY2U", userName = "alice_handle",
                privateKeyPkcs8 = r8HybRaw.privateKeyPkcs8.toBase64UrlNoPad()
            )
            val r8MixPrev = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 2, loginCount = 2, passkeyCount = 2),
                items = listOf(
                    MigratedVaultItemDTO(
                        itemKind = "login", title = "Alice Mix R8", domains = listOf("r8-mix.example"),
                        username = "alice", password = "AlicePw!1", passkeys = listOf(r8BobPk)
                    ),
                    MigratedVaultItemDTO(
                        itemKind = "login", title = "Alice Hybrid R8", domains = listOf("r8-hyb.example"),
                        username = "alice@r8-hyb.example", password = "HybPw!1", passkeys = listOf(r8HybPk)
                    )
                )
            )
            val r8MixRep = controllerB.commitMigrationPreview(
                r8MixPrev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = r8A.vaultId
            )
            assertEquals(2, r8MixRep.importedCount)
            assertEquals(0, r8MixRep.failedCount)
            val r8BobAfter = controllerB.uiState.value.items.single { it.id == r8Bob.id }
            assertTrue(r8BobAfter.resolvedPasskeys.isEmpty())
            assertEquals("BobPw!1", r8BobAfter.password)
            val r8AliceMix = controllerB.uiState.value.items.single { it.title == "Alice Mix R8" }
            assertEquals("AlicePw!1", r8AliceMix.password)
            assertEquals(r8BobPk.credentialId, r8AliceMix.resolvedPasskeys.single().credentialId)
            assertEquals(1, controllerB.uiState.value.items.single { it.title == "Alice Hybrid R8" }.resolvedPasskeys.size)

            //     (c) `F214` + `F219`: Offline conflict archive/unarchive preserves BOTH branches' passkeys
            //         and `resolveConflict` merges complementary UV/non-UV HMAC extensions!
            runBlocking {
                val syncDirA = newTempDir("kf_android_r8_sync_a")
                val syncDirB = newTempDir("kf_android_r8_sync_b")
                try {
                    val devA = VaultController(InMemorySecretStore(), EncryptedVaultStorage(syncDirA), deviceDisplayNameOverride = "PixelA")
                    val devB = VaultController(InMemorySecretStore(), EncryptedVaultStorage(syncDirB), deviceDisplayNameOverride = "PixelB")
                    val syncPw = "android-r8-sync-pw-2026!"
                    devA.createIdentity("R8Sync", IdentityGlyph.USER, syncPw)
                    val (portB, _, _) = devB.startReceivingPairing(port = 0, advertiseNsd = false)
                    try {
                        val (offer, _) = devA.fetchPeerPairingOffer("127.0.0.1", portB)
                        devA.completeXWingPairingAsSender(offer, "127.0.0.1", portB, devB.uiState.value.pairingCode!!)
                        assertTrue(devB.unlockSelectedIdentity(syncPw))
                        val portA = devA.startLANServer(port = 0, advertiseNsd = false)
                        try {
                            val baseArch = devA.saveLoginItem(title = "R8 Conflict Arch", domain = "arch-r8.example", username = "a", password = "p1")
                            val baseHmac = devA.saveLoginItem(title = "R8 Conflict HMAC", domain = "hmac-r8.example", username = "h", password = "p2")
                            devB.syncWithLANPeer("127.0.0.1", portA)

                            val regA = devA.registerPasskey(rpId = "arch-r8.example", originHost = "arch-r8.example", userName = "a", userHandle = "a1".toByteArray(), attachToItemId = baseArch.id)
                            val regB = devB.registerPasskey(rpId = "arch-r8.example", originHost = "arch-r8.example", userName = "a", userHandle = "a2".toByteArray(), attachToItemId = baseArch.id)

                            val sharedRaw = RustCryptoCore.passkeyCreate("hmac-r8.example", userVerified = true)
                            val pkUv = PasskeyRecord(
                                credentialId = sharedRaw.credentialId.toBase64UrlNoPad(),
                                rpId = "hmac-r8.example", userHandle = "aA", userName = "h",
                                privateKeyPkcs8 = sharedRaw.privateKeyPkcs8.toBase64UrlNoPad(),
                                createdAtMs = 1_600_000_000_000L, hmacSecret = "AQIDBA"
                            )
                            val pkNoUv = pkUv.copy(createdAtMs = 1_700_000_000_000L, hmacSecret = ":BQYHCA")
                            devA.saveLoginItem(existingId = baseHmac.id, title = "R8 Conflict HMAC", domains = listOf("hmac-r8.example"), username = "h", password = "p2", passkeys = listOf(pkUv))
                            devB.saveLoginItem(existingId = baseHmac.id, title = "R8 Conflict HMAC", domains = listOf("hmac-r8.example"), username = "h", password = "p2", passkeys = listOf(pkNoUv))

                            devB.syncWithLANPeer("127.0.0.1", portA)
                            assertEquals(2, devB.uiState.value.conflicts.size)

                            // `F214`: Archive conflicted item directly -> unarchive -> BOTH passkeys survive!
                            devB.archiveItem(baseArch.id)
                            val restored = devB.unarchiveItem(baseArch.id)
                            assertEquals(2, restored.resolvedPasskeys.size)
                            assertTrue(restored.resolvedPasskeys.any { it.credentialId == regA.passkey.credentialId })
                            assertTrue(restored.resolvedPasskeys.any { it.credentialId == regB.passkey.credentialId })

                            // `F219`: resolveConflict merges complementary UV/noUV HMAC into `AQIDBA:BQYHCA`!
                            val chosen = devB.uiState.value.conflicts.single { it.id == baseHmac.id }.branches.last()
                            devB.resolveConflict(
                                itemId = baseHmac.id, title = "R8 Conflict HMAC", domain = "hmac-r8.example",
                                username = "h", password = "p2", notes = "", sections = emptyList(),
                                selectedRevisionIDBase64 = chosen.revisionIDBase64
                            )
                            val resolvedExport = devB.rehydratedActiveItemsForExport().single { it.id == baseHmac.id }
                            assertEquals("AQIDBA:BQYHCA", resolvedExport.resolvedPasskeys.single().hmacSecret)
                            assertEquals(chosen.resolvedPasskeys.single().createdAtMs, resolvedExport.resolvedPasskeys.single().createdAtMs)
                        } finally {
                            devA.stopLANServer()
                        }
                    } finally {
                        devB.stopLANServer()
                    }
                } finally {
                    syncDirA.deleteRecursively()
                    syncDirB.deleteRecursively()
                }
            }

            // 17. Round 9 regressions (`F233`, `F235`, `F239`, `F241`):
            //     (a) `F239` + `F241`: Android registration rejects cross-platform, largeBlob:required, and non-public-key -7!
            assertNotNull(
                app.keyfold.android.core.PasskeyCredentialHelpers.unsupportedCreateRequirementReason(
                    """{"pubKeyCredParams":[{"type":"public-key","alg":-257},{"type":"other","alg":-7}]}"""
                )
            )
            assertNotNull(
                app.keyfold.android.core.PasskeyCredentialHelpers.unsupportedCreateRequirementReason(
                    """{"pubKeyCredParams":[{"type":"public-key","alg":-7}],"authenticatorSelection":{"authenticatorAttachment":"cross-platform"}}"""
                )
            )
            assertNotNull(
                app.keyfold.android.core.PasskeyCredentialHelpers.unsupportedCreateRequirementReason(
                    """{"pubKeyCredParams":[{"type":"public-key","alg":-7}],"extensions":{"largeBlob":{"support":"required"}}}"""
                )
            )
            assertNull(
                app.keyfold.android.core.PasskeyCredentialHelpers.unsupportedCreateRequirementReason(
                    """{"pubKeyCredParams":[{"type":"public-key","alg":-7}],"authenticatorSelection":{"authenticatorAttachment":"platform"},"extensions":{"largeBlob":{"support":"preferred"}}}"""
                )
            )

            //     (b) `F233`: Bob ALREADY owns passkey X; importing Alice's basic-auth + the same passkey X
            //         (same key) leaves Bob unchanged, and Alice is stored whole, as she came!
            val r9Bob = controllerB.saveLoginItem(
                vaultId = r8A.vaultId, itemKind = VaultItemKind.LOGIN, title = "R9 Bob Owns X",
                domains = listOf("r9-f233.example"), username = "bob", password = "BobOriginalPw!9"
            )
            val r9BobReg = controllerB.registerPasskey(
                rpId = "r9-f233.example", originHost = "r9-f233.example",
                userName = "bob", userHandle = "bob9".toByteArray(Charsets.UTF_8), attachToItemId = r9Bob.id
            )
            val r9BobPk = controllerB.rehydratedActiveItemsForExport()
                .single { it.id == r9Bob.id }.resolvedPasskeys.single { it.credentialId == r9BobReg.passkey.credentialId }
            val r9MixedPrev = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1, passkeyCount = 1),
                items = listOf(MigratedVaultItemDTO(
                    itemKind = "login", title = "Alice Mixed R9", domains = listOf("r9-f233.example"),
                    username = "alice", password = "AliceNewPw!9", passkeys = listOf(r9BobPk)
                ))
            )
            val r9MixedRep = controllerB.commitMigrationPreview(
                r9MixedPrev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = r8A.vaultId
            )
            assertEquals(1, r9MixedRep.importedCount)
            assertEquals(0, r9MixedRep.failedCount)
            val r9BobAfter = controllerB.uiState.value.items.single { it.id == r9Bob.id }
            assertEquals("bob", r9BobAfter.username)
            assertEquals("BobOriginalPw!9", r9BobAfter.password)
            assertEquals(1, r9BobAfter.resolvedPasskeys.size)
            val r9Alice = controllerB.uiState.value.items.single { it.title == "Alice Mixed R9" }
            assertEquals("alice", r9Alice.username)
            assertEquals("AliceNewPw!9", r9Alice.password)
            assertEquals(r9BobPk.credentialId, r9Alice.resolvedPasskeys.single().credentialId)

            //         The same passkey X under ANOTHER private key is refused under every policy: Bob keeps
            //         his key, and nothing of the refused item is stored.
            val r9OtherKey = RustCryptoCore.passkeyCreate("r9-f233.example", userVerified = true)
                .privateKeyPkcs8.toBase64UrlNoPad()
            for (policy in listOf("skip", "keep_both")) {
                val conflictPrev = MigrationPreviewDTO(
                    providerId = "cxf", detectedFormat = "fido_cxf_v1",
                    summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1, passkeyCount = 1),
                    items = listOf(MigratedVaultItemDTO(
                        itemKind = "login", title = "Carol Conflict R9 $policy", domains = listOf("r9-f233.example"),
                        username = "carol", password = "CarolPw!9",
                        passkeys = listOf(r9BobPk.copy(privateKeyPkcs8 = r9OtherKey))
                    ))
                )
                val conflictRep = controllerB.commitMigrationPreview(
                    conflictPrev, dedupPolicy = policy, preserveSourceVaults = false, targetVaultId = r8A.vaultId
                )
                assertEquals(policy, 1, conflictRep.failedCount)
                assertEquals(policy, 0, conflictRep.importedCount)
                // The refusal is shown through the shared text `migrate.errPasskeyConflict`. This
                // controller has no Android Context, so the lookup yields the key itself; the app
                // passes one and shows the sentence in the user's language.
                assertEquals(policy, listOf("Carol Conflict R9 $policy: migrate.errPasskeyConflict"), conflictRep.errors)
                assertTrue(controllerB.uiState.value.items.none { it.title.startsWith("Carol Conflict R9") })
            }
            assertEquals(
                r9BobPk.privateKeyPkcs8,
                controllerB.rehydratedActiveItemsForExport().single { it.id == r9Bob.id }.resolvedPasskeys.single().privateKeyPkcs8
            )

            //     (c) `F235`: A passkey-only item titled like password login A, carrying the passkey Y that
            //         B already owns -> stored as its own item; passkey Y never lands on A!
            val r9ExactA = controllerB.saveLoginItem(
                vaultId = r8A.vaultId, itemKind = VaultItemKind.LOGIN, title = "R9 Exact Hit A",
                domains = listOf("a.r9-f235.example"), username = "shared_f235", password = "PwA"
            )
            val r9ExactB = controllerB.saveLoginItem(
                vaultId = r8A.vaultId, itemKind = VaultItemKind.LOGIN, title = "R9 Owner B",
                domains = listOf("b.r9-f235.example"), username = "shared_f235", password = "PwB"
            )
            val r9RegY = controllerB.registerPasskey(
                rpId = "r9-f235.example", originHost = "r9-f235.example",
                userName = "shared_f235", userHandle = "f235".toByteArray(Charsets.UTF_8), attachToItemId = r9ExactB.id
            )
            val r9PkY = controllerB.rehydratedActiveItemsForExport()
                .single { it.id == r9ExactB.id }.resolvedPasskeys.single { it.credentialId == r9RegY.passkey.credentialId }
            val r9F235Prev = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1, passkeyCount = 1),
                items = listOf(MigratedVaultItemDTO(
                    itemKind = "login", title = "R9 Exact Hit A", domains = listOf("a.r9-f235.example"),
                    username = "shared_f235", passkeys = listOf(r9PkY)
                ))
            )
            val r9F235Rep = controllerB.commitMigrationPreview(
                r9F235Prev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = r8A.vaultId
            )
            assertEquals(1, r9F235Rep.importedCount)
            assertTrue(controllerB.uiState.value.items.single { it.id == r9ExactA.id }.resolvedPasskeys.isEmpty())
            assertEquals(1, controllerB.uiState.value.items.single { it.id == r9ExactB.id }.resolvedPasskeys.size)

            verifyPasskeyMigrationRound10To16(
                controllerA = controllerA,
                controllerB = controllerB,
                storeA = storeA,
                storeB = storeB,
                dirA = dirA,
                dirB = dirB,
                pw = pw,
                vaultIdB = r8A.vaultId
            )
            verifyPasskeyMigrationRound17To19(
                controllerA = controllerA,
                controllerB = controllerB,
                storeA = storeA,
                storeB = storeB,
                dirA = dirA,
                dirB = dirB,
                pw = pw,
                vaultIdB = r8A.vaultId
            )
            verifyPasskeyMigrationRound20And21(controllerA)
        } finally {
            dirA.deleteRecursively()
            dirB.deleteRecursively()
        }
    }

    private suspend fun verifyPasskeyMigrationRound10To16(
        controllerA: VaultController,
        controllerB: VaultController,
        storeA: InMemorySecretStore,
        storeB: InMemorySecretStore,
        dirA: File,
        dirB: File,
        pw: String,
        vaultIdB: String
    ) {
            // 18. Round 10 regressions (`F253`, `F257`, `F258`, `F267`):
            //     (a) `F253`: An item bringing `[pk1, pk2]` that two separate Logins B & C already own
            //         (same keys) is stored whole; B and C keep exactly their own passkey!
            val r10B = controllerB.saveLoginItem(
                vaultId = vaultIdB, itemKind = VaultItemKind.LOGIN, title = "R10 Owner B",
                domains = listOf("b.r10-f253.example"), username = "shared_f253", password = "PwB"
            )
            val r10C = controllerB.saveLoginItem(
                vaultId = vaultIdB, itemKind = VaultItemKind.LOGIN, title = "R10 Owner C",
                domains = listOf("c.r10-f253.example"), username = "shared_f253", password = "PwC"
            )
            val r10Reg1 = controllerB.registerPasskey(
                rpId = "r10-f253.example", originHost = "r10-f253.example",
                userName = "shared_f253", userHandle = "f253_1".toByteArray(Charsets.UTF_8), attachToItemId = r10B.id
            )
            val r10Reg2 = controllerB.registerPasskey(
                rpId = "r10-f253.example", originHost = "r10-f253.example",
                userName = "shared_f253", userHandle = "f253_2".toByteArray(Charsets.UTF_8), attachToItemId = r10C.id
            )
            val r10Export = controllerB.rehydratedActiveItemsForExport()
            val r10Pk1 = r10Export.single { it.id == r10B.id }.resolvedPasskeys.single { it.credentialId == r10Reg1.passkey.credentialId }
            val r10Pk2 = r10Export.single { it.id == r10C.id }.resolvedPasskeys.single { it.credentialId == r10Reg2.passkey.credentialId }
            val r10F253Prev = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1, passkeyCount = 2),
                items = listOf(MigratedVaultItemDTO(
                    itemKind = "login", title = "R10 Alice F253", domains = listOf("r10-f253.example"),
                    username = "alice_f253", password = "AlicePw10", passkeys = listOf(r10Pk1, r10Pk2)
                ))
            )
            val r10F253Rep = controllerB.commitMigrationPreview(
                r10F253Prev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = vaultIdB
            )
            assertEquals(1, r10F253Rep.importedCount)
            assertEquals(1, controllerB.uiState.value.items.single { it.id == r10B.id }.resolvedPasskeys.size)
            assertEquals(1, controllerB.uiState.value.items.single { it.id == r10C.id }.resolvedPasskeys.size)
            assertEquals(2, controllerB.uiState.value.items.single { it.title == "R10 Alice F253" }.resolvedPasskeys.size)

            // The new record keeps both declared sites and its passkey. The original stays intact.
            val r10F257Alice = controllerB.saveLoginItem(
                vaultId = vaultIdB, itemKind = VaultItemKind.LOGIN, title = "R10 F257 Alice",
                domains = listOf("a.r10-f257.example"), username = "alice_f257", password = "OldPw"
            )
            val r10BobPkRaw = RustCryptoCore.passkeyCreate("b.r10-f257.example", userVerified = true)
            val r10BobPk = PasskeyRecord(
                credentialId = r10BobPkRaw.credentialId.toBase64UrlNoPad(),
                rpId = "b.r10-f257.example",
                userHandle = "Ym9iMjU3",
                userName = "bob_f257",
                privateKeyPkcs8 = r10BobPkRaw.privateKeyPkcs8.toBase64UrlNoPad()
            )
            val r10F257Prev = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1, passkeyCount = 1),
                items = listOf(MigratedVaultItemDTO(
                    itemKind = "login", title = "R10 F257 Alice",
                    domains = listOf("a.r10-f257.example", "b.r10-f257.example"),
                    username = "alice_f257", password = "NewPw257", passkeys = listOf(r10BobPk)
                ))
            )
            controllerB.commitMigrationPreview(
                r10F257Prev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = vaultIdB
            )
            assertEquals(r10F257Alice.password, controllerB.uiState.value.items.single { it.id == r10F257Alice.id }.password)
            val r10F257After = controllerB.uiState.value.items.single { it.id != r10F257Alice.id && it.password == "NewPw257" }
            assertTrue(r10F257After.resolvedDomains.containsAll(listOf("a.r10-f257.example", "b.r10-f257.example")))
            assertEquals("NewPw257", r10F257After.password)
            assertEquals(r10BobPk.credentialId, r10F257After.resolvedPasskeys.single().credentialId)

            //     (c) `F258`: Pure-passkey Login whose username was renamed -> re-importing the original
            //         pure-passkey CXF is another item (other title, other user name): it is stored whole,
            //         never as an empty ghost Login, and the renamed one is left as it is!
            val r10F258Owner = controllerB.saveLoginItem(
                vaultId = vaultIdB, itemKind = VaultItemKind.LOGIN, title = "R10 F258 Renamed",
                domains = listOf("r10-f258.example"), username = "alice_f258_renamed", password = ""
            )
            val r10F258Reg = controllerB.registerPasskey(
                rpId = "r10-f258.example", originHost = "r10-f258.example",
                userName = "alice_f258", userHandle = "alice258".toByteArray(Charsets.UTF_8), attachToItemId = r10F258Owner.id
            )
            val r10F258Pk = controllerB.rehydratedActiveItemsForExport()
                .single { it.id == r10F258Owner.id }.resolvedPasskeys.single { it.credentialId == r10F258Reg.passkey.credentialId }
            val r10F258Prev = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1, passkeyCount = 1),
                items = listOf(MigratedVaultItemDTO(
                    itemKind = "login", title = "R10 F258 Original", domains = listOf("r10-f258.example"),
                    username = "alice_f258", passkeys = listOf(r10F258Pk)
                ))
            )
            val r10F258Rep = controllerB.commitMigrationPreview(
                r10F258Prev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = vaultIdB
            )
            assertEquals(1, r10F258Rep.importedCount)
            val r10F258Items = controllerB.uiState.value.items.filter { it.resolvedDomains.contains("r10-f258.example") }
            assertEquals(setOf("R10 F258 Renamed", "R10 F258 Original"), r10F258Items.map { it.title }.toSet())
            assertEquals(2, r10F258Items.size)
            assertTrue(r10F258Items.all { it.resolvedPasskeys.size == 1 && it.isPasskeyOnly })
            assertEquals(
                "alice_f258_renamed",
                controllerB.uiState.value.items.single { it.id == r10F258Owner.id }.username
            )

            //     (d) `F267`: Whitespace-only password with passkey MUST NOT be classified as passkey-only.
            val wsItem = r10F258Owner.copy(password = "   ", passkeys = listOf(r10F258Pk))
            assertFalse(wsItem.isPasskeyOnly)

            // 19. Round 11 regression (`F275`): Privileged browser omitting optional `rpId` resolves
            //     origin host as default RP ID in selection phases; native / untrusted callers stay rejected!
            val chromeCerts = app.keyfold.android.core.PasskeyCredentialHelpers.PRIVILEGED_BROWSER_CERTS
                .getValue("com.android.chrome")
            assertEquals(
                "login.example.com",
                app.keyfold.android.core.PasskeyCredentialHelpers.resolveSelectionRpId(
                    packageName = "com.android.chrome",
                    certFingerprintsUpper = chromeCerts,
                    rawOrigin = "https://login.example.com",
                    requestRpId = ""
                )
            )
            assertEquals(
                "",
                app.keyfold.android.core.PasskeyCredentialHelpers.resolveSelectionRpId(
                    packageName = "com.evil.spoofed",
                    certFingerprintsUpper = setOf("AA:BB:CC"),
                    rawOrigin = "https://login.example.com",
                    requestRpId = ""
                )
            )
            assertEquals(
                "",
                app.keyfold.android.core.PasskeyCredentialHelpers.resolveSelectionRpId(
                    packageName = "com.native.app",
                    certFingerprintsUpper = setOf("AA:BB:CC"),
                    rawOrigin = null,
                    requestRpId = ""
                )
            )
            assertEquals(
                "example.com",
                app.keyfold.android.core.PasskeyCredentialHelpers.resolveSelectionRpId(
                    packageName = "com.native.app",
                    certFingerprintsUpper = setOf("AA:BB:CC"),
                    rawOrigin = null,
                    requestRpId = "Example.COM"
                )
            )

            // 20. Round 12 regressions (`F286`, `F287`, `F288`, `F289`):
            //     (a) `F286`: A domainless Login bringing a new `f286.example` passkey is the stored domainless
            //         Login: "skip" writes nothing, "skip" puts the passkey on that very Login, and the
            //         existing `f286.example` Login never gains it!
            val r12Domainless = controllerB.saveLoginItem(
                vaultId = vaultIdB, itemKind = VaultItemKind.LOGIN, title = "R12 Domainless",
                domains = emptyList(), username = "alice_f286", password = "DomainlessPw"
            )
            val r12Scoped = controllerB.saveLoginItem(
                vaultId = vaultIdB, itemKind = VaultItemKind.LOGIN, title = "R12 Scoped Site",
                domains = listOf("f286.example"), username = "alice_f286", password = "ScopedPw"
            )
            val f286Raw = RustCryptoCore.passkeyCreate("f286.example", userVerified = true)
            val f286Pk = PasskeyRecord(
                credentialId = f286Raw.credentialId.toBase64UrlNoPad(),
                rpId = "f286.example", userHandle = "YQ", userName = "alice_f286",
                privateKeyPkcs8 = f286Raw.privateKeyPkcs8.toBase64UrlNoPad()
            )
            val r12F286Prev = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1, passkeyCount = 1),
                items = listOf(MigratedVaultItemDTO(
                    itemKind = "login", title = "R12 Domainless", domains = emptyList(),
                    username = "alice_f286", password = "DomainlessPw", passkeys = listOf(f286Pk)
                ))
            )
            val r12F286Skip = controllerB.commitMigrationPreview(
                r12F286Prev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = vaultIdB
            )
            assertEquals(0, r12F286Skip.skippedCount)
            assertEquals(1, r12F286Skip.importedCount)
            assertTrue(controllerB.uiState.value.items.single { it.id == r12Domainless.id }.resolvedPasskeys.isEmpty())
            assertTrue(controllerB.uiState.value.items.single { it.id == r12Scoped.id }.resolvedPasskeys.isEmpty())
            assertTrue(controllerB.uiState.value.items.any { it.id != r12Domainless.id && it.resolvedPasskeys.any { pk -> pk.credentialId == f286Pk.credentialId } })

            //     (b) `F287`: A passkey-only item for `alice` joins neither `Alice` nor `alice`: it is its own item!
            val r12Upper = controllerB.saveLoginItem(
                vaultId = vaultIdB, itemKind = VaultItemKind.LOGIN, title = "R12 Case Upper",
                domains = listOf("case-r12.example"), username = "Alice", password = "PwU"
            )
            val r12Lower = controllerB.saveLoginItem(
                vaultId = vaultIdB, itemKind = VaultItemKind.LOGIN, title = "R12 Case Lower",
                domains = listOf("case-r12.example"), username = "alice", password = "PwL"
            )
            val f287Raw = RustCryptoCore.passkeyCreate("case-r12.example", userVerified = true)
            val f287Pk = PasskeyRecord(
                credentialId = f287Raw.credentialId.toBase64UrlNoPad(),
                rpId = "case-r12.example", userHandle = "YQ", userName = "alice",
                privateKeyPkcs8 = f287Raw.privateKeyPkcs8.toBase64UrlNoPad()
            )
            val r12F287Prev = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1, passkeyCount = 1),
                items = listOf(MigratedVaultItemDTO(
                    itemKind = "login", title = "Third Title Case", domains = listOf("case-r12.example"),
                    username = "alice", passkeys = listOf(f287Pk)
                ))
            )
            val r12F287Rep = controllerB.commitMigrationPreview(
                r12F287Prev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = vaultIdB
            )
            assertEquals(1, r12F287Rep.importedCount)
            assertTrue(controllerB.uiState.value.items.single { it.id == r12Upper.id }.resolvedPasskeys.isEmpty())
            assertTrue(controllerB.uiState.value.items.single { it.id == r12Lower.id }.resolvedPasskeys.isEmpty())
            val r12Third = controllerB.uiState.value.items.single { it.title == "Third Title Case" }
            assertTrue(r12Third.isPasskeyOnly)
            assertEquals(f287Pk.credentialId, r12Third.resolvedPasskeys.single().credentialId)

            //     (c) `F288`: Per-component HMAC merge (`AQIDBA:CQoLDA` + `BQYHCA` -> `BQYHCA:CQoLDA`)!
            assertEquals("BQYHCA:CQoLDA", app.keyfold.android.core.mergeCompatibleHmac("AQIDBA:CQoLDA", "BQYHCA"))

            //     (d) `F289`: Ordinary title+URL Login persists cleanly!
            val r12F289Prev = MigrationPreviewDTO(
                providerId = "apple_passwords", detectedFormat = "apple_passwords_csv",
                summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1),
                items = listOf(MigratedVaultItemDTO(
                    itemKind = "login", title = "BookmarkOnly", domains = listOf("f289-only.example")
                ))
            )
            val rep289 = controllerB.commitMigrationPreview(
                r12F289Prev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = vaultIdB
            )
            assertEquals(1, rep289.importedCount)
            assertTrue(controllerB.uiState.value.items.any { it.resolvedDomains.contains("f289-only.example") })

            // 21. Round 13 regressions (`F299`, `F300`, `F301`, `F306`):
            //     (a) `F299` + `F301`: Same title & domain with `Alice` before `alice`:
            //         - `registerPasskey` auto-match picks exact-case `alice` over earlier `Alice`.
            //         - An imported passkey-only item for `alice` is its own item: `alice` keeps only the
            //           passkey registered onto it, and `Alice` has none.
            val r13Upper = controllerB.saveLoginItem(
                vaultId = vaultIdB, itemKind = VaultItemKind.LOGIN, title = "R13 Shared Title",
                domains = listOf("r13-case.example"), username = "Alice", password = "PwUpper13"
            )
            val r13Lower = controllerB.saveLoginItem(
                vaultId = vaultIdB, itemKind = VaultItemKind.LOGIN, title = "R13 Shared Title",
                domains = listOf("r13-case.example"), username = "alice", password = "PwLower13"
            )
            val r13Reg = controllerB.registerPasskey(
                rpId = "r13-case.example",
                originHost = "r13-case.example",
                rpName = "R13 Case",
                userName = "alice",
                userDisplayName = "alice",
                userHandle = "alice".toByteArray(Charsets.UTF_8),
                vaultId = vaultIdB
            )
            assertEquals(r13Lower.id, r13Reg.item.id)
            val f299Raw = RustCryptoCore.passkeyCreate("r13-case.example", userVerified = true)
            val f299Pk = PasskeyRecord(
                credentialId = f299Raw.credentialId.toBase64UrlNoPad(),
                rpId = "r13-case.example", userHandle = "YQ", userName = "alice",
                privateKeyPkcs8 = f299Raw.privateKeyPkcs8.toBase64UrlNoPad()
            )
            val r13F299Prev = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1, passkeyCount = 1),
                items = listOf(MigratedVaultItemDTO(
                    itemKind = "login", title = "R13 Shared Title", domains = listOf("r13-case.example"),
                    username = "alice", passkeys = listOf(f299Pk)
                ))
            )
            val r13F299Rep = controllerB.commitMigrationPreview(
                r13F299Prev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = vaultIdB
            )
            assertEquals(1, r13F299Rep.importedCount)
            assertTrue(controllerB.uiState.value.items.single { it.id == r13Upper.id }.resolvedPasskeys.isEmpty())
            assertEquals(
                listOf(r13Reg.passkey.credentialId),
                controllerB.uiState.value.items.single { it.id == r13Lower.id }.resolvedPasskeys.map { it.credentialId }
            )
            val r13Imported = controllerB.uiState.value.items.single {
                it.title == "R13 Shared Title" && it.id != r13Upper.id && it.id != r13Lower.id
            }
            assertTrue(r13Imported.isPasskeyOnly)
            assertEquals(f299Pk.credentialId, r13Imported.resolvedPasskeys.single().credentialId)

            //     (b) `F306`: Strict WebAuthn challenge validation rejects missing/corrupt challenges.
            assertTrue(app.keyfold.android.core.PasskeyCredentialHelpers.isValidWebAuthnChallenge("Y2hhbGxlbmdl"))
            assertTrue(app.keyfold.android.core.PasskeyCredentialHelpers.isValidWebAuthnChallenge("AQIDBA=="))
            assertFalse(app.keyfold.android.core.PasskeyCredentialHelpers.isValidWebAuthnChallenge(""))
            assertFalse(app.keyfold.android.core.PasskeyCredentialHelpers.isValidWebAuthnChallenge("   "))
            assertFalse(app.keyfold.android.core.PasskeyCredentialHelpers.isValidWebAuthnChallenge("not valid!"))
            assertFalse(app.keyfold.android.core.PasskeyCredentialHelpers.isValidWebAuthnChallenge("abc+def/"))

            // 22. Round 14 regressions (`F311`, `F312`, `F313`, `F318`):
            //     (a) `F311`: Legacy Safari/Apple Passwords CSV WITHOUT `OTPAuth` column detects as `apple_passwords`!
            val legacyAppleCsv = "Title,URL,Username,Password,Notes\nSite,https://a.com/path;b.net,alice,  spaced  ,memo\n".toByteArray()
            assertEquals("apple_passwords", detectAndroidImportProvider("SafariPasswords.csv", legacyAppleCsv))

            //     (b) `F312`: Same-batch split `Alice` & `alice` passkeys MUST stay two distinct Logins!
            val f312Pk1Raw = RustCryptoCore.passkeyCreate("batch-case-r14.example", userVerified = true)
            val f312Pk2Raw = RustCryptoCore.passkeyCreate("batch-case-r14.example", userVerified = true)
            val f312Prev = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 2, loginCount = 2, passkeyCount = 2),
                items = listOf(
                    MigratedVaultItemDTO(
                        itemKind = "login", title = "Batch R14", domains = listOf("batch-case-r14.example"),
                        username = "Alice", passkeys = listOf(PasskeyRecord(
                            credentialId = f312Pk1Raw.credentialId.toBase64UrlNoPad(),
                            rpId = "batch-case-r14.example", userHandle = "QQ", userName = "Alice",
                            privateKeyPkcs8 = f312Pk1Raw.privateKeyPkcs8.toBase64UrlNoPad()
                        ))
                    ),
                    MigratedVaultItemDTO(
                        itemKind = "login", title = "Batch R14", domains = listOf("batch-case-r14.example"),
                        username = "alice", passkeys = listOf(PasskeyRecord(
                            credentialId = f312Pk2Raw.credentialId.toBase64UrlNoPad(),
                            rpId = "batch-case-r14.example", userHandle = "YQ", userName = "alice",
                            privateKeyPkcs8 = f312Pk2Raw.privateKeyPkcs8.toBase64UrlNoPad()
                        ))
                    )
                )
            )
            val rep312 = controllerB.commitMigrationPreview(
                f312Prev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = vaultIdB
            )
            assertEquals(2, rep312.importedCount)
            assertEquals(
                2,
                controllerB.uiState.value.items.count { it.resolvedDomains.contains("batch-case-r14.example") }
            )

            //     (c) `F313`: Mixed DTO (`basic-auth: Alice` + single passkey `alice`) is the stored `Alice`
            //         Login: "skip" writes nothing, "skip" puts the passkey on `Alice`, never on `alice`!
            val f313Upper = controllerB.saveLoginItem(
                vaultId = vaultIdB, itemKind = VaultItemKind.LOGIN, title = "F313 Mixed",
                domains = listOf("f313.example"), username = "Alice", password = "PwUpper313"
            )
            val f313Lower = controllerB.saveLoginItem(
                vaultId = vaultIdB, itemKind = VaultItemKind.LOGIN, title = "F313 Lower",
                domains = listOf("f313.example"), username = "alice", password = "PwLower313"
            )
            val f313Raw = RustCryptoCore.passkeyCreate("f313.example", userVerified = true)
            val f313Pk = PasskeyRecord(
                credentialId = f313Raw.credentialId.toBase64UrlNoPad(),
                rpId = "f313.example", userHandle = "YQ", userName = "alice",
                privateKeyPkcs8 = f313Raw.privateKeyPkcs8.toBase64UrlNoPad()
            )
            val f313Prev = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1, passkeyCount = 1),
                items = listOf(MigratedVaultItemDTO(
                    itemKind = "login", title = "F313 Mixed", domains = listOf("f313.example"),
                    username = "Alice", password = "PwUpper313", passkeys = listOf(f313Pk)
                ))
            )
            val f313Skip = controllerB.commitMigrationPreview(
                f313Prev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = vaultIdB
            )
            assertEquals(1, f313Skip.importedCount)
            assertTrue(controllerB.uiState.value.items.single { it.id == f313Upper.id }.resolvedPasskeys.isEmpty())
            assertTrue(controllerB.uiState.value.items.single { it.id == f313Lower.id }.resolvedPasskeys.isEmpty())
            assertTrue(controllerB.uiState.value.items.any { it.resolvedPasskeys.any { pk -> pk.credentialId == f313Pk.credentialId } })
            assertEquals("PwUpper313", controllerB.uiState.value.items.single { it.id == f313Upper.id }.password)
            assertTrue(controllerB.uiState.value.items.single { it.id == f313Lower.id }.resolvedPasskeys.isEmpty())

            //     (d) `F318`: Full Android CREATE request validator enforces all required WebAuthn fields!
            val validCreateJson = """{"rp":{"id":"example.com","name":"Example"},"user":{"id":"AQIDBA","name":"alice","displayName":"Alice"},"challenge":"Y2hhbGxlbmdl","pubKeyCredParams":[{"type":"public-key","alg":-7}]}"""
            assertNull(app.keyfold.android.core.PasskeyCredentialHelpers.validateFullCreateRequestJson(validCreateJson))
            val missingParamsJson = """{"rp":{"id":"example.com","name":"Example"},"user":{"id":"AQIDBA","name":"alice","displayName":"Alice"},"challenge":"Y2hhbGxlbmdl"}"""
            assertNotNull(app.keyfold.android.core.PasskeyCredentialHelpers.validateFullCreateRequestJson(missingParamsJson))
            val missingRpNameJson = """{"rp":{"id":"example.com"},"user":{"id":"AQIDBA","name":"alice","displayName":"Alice"},"challenge":"Y2hhbGxlbmdl","pubKeyCredParams":[{"type":"public-key","alg":-7}]}"""
            assertNotNull(app.keyfold.android.core.PasskeyCredentialHelpers.validateFullCreateRequestJson(missingRpNameJson))
            val missingDisplayJson = """{"rp":{"id":"example.com","name":"Example"},"user":{"id":"AQIDBA","name":"alice"},"challenge":"Y2hhbGxlbmdl","pubKeyCredParams":[{"type":"public-key","alg":-7}]}"""
            assertNotNull(app.keyfold.android.core.PasskeyCredentialHelpers.validateFullCreateRequestJson(missingDisplayJson))

            // 23. Round 15 regressions (`F327`, `F330`, `F331`, `F335`):
            //     (a) `F327`: Batch isolation — existing `Alice` + batch `[Mixed(Alice, pk1(alice)), Mixed(alice, pk2(alice))]`
            //         under "skip": the first is the stored `Alice` and writes nothing (pk1 goes nowhere else),
            //         the second is stored whole with its own pk2 only!
            val f327Alice = controllerB.saveLoginItem(
                vaultId = vaultIdB, itemKind = VaultItemKind.LOGIN, title = "F327 Alice",
                domains = listOf("f327.example"), username = "Alice", password = "PwAlice327"
            )
            val f327Raw1 = RustCryptoCore.passkeyCreate("f327.example", userVerified = true)
            val f327Raw2 = RustCryptoCore.passkeyCreate("f327.example", userVerified = true)
            val f327Pk1 = PasskeyRecord(
                credentialId = f327Raw1.credentialId.toBase64UrlNoPad(),
                rpId = "f327.example", userHandle = "YQ", userName = "alice",
                privateKeyPkcs8 = f327Raw1.privateKeyPkcs8.toBase64UrlNoPad()
            )
            val f327Pk2 = PasskeyRecord(
                credentialId = f327Raw2.credentialId.toBase64UrlNoPad(),
                rpId = "f327.example", userHandle = "YQ", userName = "alice",
                privateKeyPkcs8 = f327Raw2.privateKeyPkcs8.toBase64UrlNoPad()
            )
            val f327Prev = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 2, loginCount = 2, passkeyCount = 2),
                items = listOf(
                    MigratedVaultItemDTO(
                        itemKind = "login", title = "F327 Alice", domains = listOf("f327.example"),
                        username = "Alice", password = "PwAlice327", passkeys = listOf(f327Pk1)
                    ),
                    MigratedVaultItemDTO(
                        itemKind = "login", title = "F327 Lower", domains = listOf("f327.example"),
                        username = "alice", password = "PwLower327", passkeys = listOf(f327Pk2)
                    )
                )
            )
            val f327Rep = controllerB.commitMigrationPreview(
                f327Prev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = vaultIdB
            )
            assertEquals(0, f327Rep.skippedCount)
            assertEquals(2, f327Rep.importedCount)
            assertTrue(controllerB.uiState.value.items.single { it.id == f327Alice.id }.resolvedPasskeys.isEmpty())
            val f327LowerItem = controllerB.uiState.value.items.single {
                it.resolvedDomains.contains("f327.example") && it.username == "alice"
            }
            assertEquals("PwLower327", f327LowerItem.password)
            assertEquals(listOf(f327Pk2.credentialId), f327LowerItem.resolvedPasskeys.map { it.credentialId })
            assertTrue(
                controllerB.uiState.value.items.flatMap { it.resolvedPasskeys }.any { it.credentialId == f327Pk1.credentialId }
            )

            //     (b) `F330`: Strict descriptor list validation rejects wrong `type`, non-string `id`,
            //         invalid `transports`, and mixed valid+invalid arrays while preserving omitted/`[]`/padded IDs!
            val f330WrongType = PasskeyCredentialHelpers.extractCredentialIdFilter(
                """{"allowCredentials":[{"type":"other","id":"AQIDBA"}]}""",
                "allowCredentials"
            )
            assertTrue(f330WrongType.malformed)
            val f330Mixed = PasskeyCredentialHelpers.extractCredentialIdFilter(
                """{"excludeCredentials":[{"type":"public-key","id":"AQIDBA"},{"type":"public-key","id":""}]}""",
                "excludeCredentials"
            )
            assertTrue(f330Mixed.malformed)
            val f330NumericId = PasskeyCredentialHelpers.extractCredentialIdFilter(
                """{"allowCredentials":[{"type":"public-key","id":12345}]}""",
                "allowCredentials"
            )
            assertTrue(f330NumericId.malformed)
            val f330BadTransports = PasskeyCredentialHelpers.extractCredentialIdFilter(
                """{"allowCredentials":[{"type":"public-key","id":"AQIDBA","transports":[123]}]}""",
                "allowCredentials"
            )
            assertTrue(f330BadTransports.malformed)
            val f330EmptyArr = PasskeyCredentialHelpers.extractCredentialIdFilter(
                """{"allowCredentials":[]}""",
                "allowCredentials"
            )
            assertFalse(f330EmptyArr.restricted)
            assertFalse(f330EmptyArr.malformed)

            //     (c) `F331`: WebAuthn `challenge` canonicalizes padded Base64URL (`AQIDBA==` -> `AQIDBA`)
            //         and writes unpadded Base64URL into `clientDataJSON`!
            assertEquals("AQIDBA", PasskeyCredentialHelpers.canonicalWebAuthnChallenge("AQIDBA=="))
            assertNull(PasskeyCredentialHelpers.canonicalWebAuthnChallenge("AQID="))
            assertNull(PasskeyCredentialHelpers.canonicalWebAuthnChallenge(" AQIDBA "))
            val cdj = PasskeyCredentialHelpers.buildClientDataJson(
                type = "webauthn.create",
                canonicalChallenge = PasskeyCredentialHelpers.canonicalWebAuthnChallenge("AQIDBA==")!!,
                origin = "https://example.com"
            )
            assertTrue(cdj.contains(""""challenge":"AQIDBA""""))
            assertFalse(cdj.contains("AQIDBA=="))

            //     (d) `F335`: Same-host Postgres databases with distinct `databaseName` or `port` MUST NOT collide!
            val f335Prev = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 2, databaseCount = 2),
                items = listOf(
                    MigratedVaultItemDTO(
                        itemKind = "database", title = "Postgres", username = "postgres", password = "DevPw",
                        devMeta = DevCredentialMeta(host = "db.r15.internal", port = "5432", databaseName = "dev")
                    ),
                    MigratedVaultItemDTO(
                        itemKind = "database", title = "Postgres", username = "postgres", password = "ProdPw",
                        devMeta = DevCredentialMeta(host = "db.r15.internal", port = "5432", databaseName = "prod")
                    )
                )
            )
            val rep335 = controllerB.commitMigrationPreview(
                f335Prev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = vaultIdB
            )
            assertEquals(2, rep335.importedCount)
            val f335Dbs = controllerB.uiState.value.items.filter {
                it.resolvedItemKind == VaultItemKind.DATABASE && it.resolvedDevMeta.host == "db.r15.internal"
            }
            assertEquals(2, f335Dbs.size)
            assertEquals(setOf("dev", "prod"), f335Dbs.map { it.resolvedDevMeta.databaseName }.toSet())

            // 24. Round 16 regressions (`F339`, `F340`, `F346`, `F352`, `F353`, `F354`):
            //     (a) `F340`: `[PurePasskey, PasswordOnly]` on the same `(domain, username)` stay TWO items:
            //         the passkey-only Login beside the password Login, each exactly as it came!
            val f340Raw = RustCryptoCore.passkeyCreate("f340-order.example", userVerified = true)
            val f340Pk = PasskeyRecord(
                credentialId = f340Raw.credentialId.toBase64UrlNoPad(),
                rpId = "f340-order.example", userHandle = "YQ", userName = "alice_f340",
                privateKeyPkcs8 = f340Raw.privateKeyPkcs8.toBase64UrlNoPad()
            )
            val f340Prev = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 2, loginCount = 2, passkeyCount = 1),
                items = listOf(
                    MigratedVaultItemDTO(
                        itemKind = "login", title = "GitHub Passkey", domains = listOf("f340-order.example"),
                        username = "alice_f340", password = "", passkeys = listOf(f340Pk)
                    ),
                    MigratedVaultItemDTO(
                        itemKind = "login", title = "GitHub Account", domains = listOf("f340-order.example"),
                        username = "alice_f340", password = "SecretPw340!", passkeys = emptyList()
                    )
                )
            )
            val rep340 = controllerB.commitMigrationPreview(
                f340Prev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = vaultIdB
            )
            assertEquals(0, rep340.failedCount)
            assertEquals(2, rep340.importedCount)
            val f340Items = controllerB.uiState.value.items.filter { it.resolvedDomains.contains("f340-order.example") }
            assertEquals(2, f340Items.size)
            val f340PasskeyItem = f340Items.single { it.title == "GitHub Passkey" }
            assertTrue(f340PasskeyItem.isPasskeyOnly)
            assertEquals(f340Pk.credentialId, f340PasskeyItem.resolvedPasskeys.single().credentialId)
            val f340PasswordItem = f340Items.single { it.title == "GitHub Account" }
            assertEquals("SecretPw340!", f340PasswordItem.password)
            assertFalse(f340PasswordItem.hasPasskeys)

            //     (b) `F352`: Same-host Databases differing ONLY by `databaseName` case (`Orders` vs `orders`) stay separate!
            val f352Prev = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 2, databaseCount = 2),
                items = listOf(
                    MigratedVaultItemDTO(
                        itemKind = "database", title = "Postgres", username = "postgres", password = "UpperPw",
                        devMeta = DevCredentialMeta(host = "db.r16.internal", port = "5432", databaseName = "Orders")
                    ),
                    MigratedVaultItemDTO(
                        itemKind = "database", title = "Postgres", username = "postgres", password = "LowerPw",
                        devMeta = DevCredentialMeta(host = "db.r16.internal", port = "5432", databaseName = "orders")
                    )
                )
            )
            val rep352 = controllerB.commitMigrationPreview(
                f352Prev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = vaultIdB
            )
            assertEquals(2, rep352.importedCount)

            //     (c) `F353` + `F354`: Strict Base64URL `user.id` rejects `"A=Q"`, and non-string JSON
            //         boolean `challenge: true` is rejected instead of coerced to `"true"`!
            assertNull(PasskeyCredentialHelpers.decodeStrictWebAuthnUserHandle("A=Q"))
            assertNotNull(PasskeyCredentialHelpers.decodeStrictWebAuthnUserHandle("AQIDBA=="))
            val badUserIdCreateJson = """{"rp":{"id":"example.com","name":"Example"},"user":{"id":"A=Q","name":"alice","displayName":"Alice"},"challenge":"Y2hhbGxlbmdl","pubKeyCredParams":[{"type":"public-key","alg":-7}]}"""
            assertNotNull(PasskeyCredentialHelpers.validateFullCreateRequestJson(badUserIdCreateJson))
            assertEquals("", PasskeyCredentialHelpers.extractJsonString("""{"challenge":true}""", "challenge"))
            assertEquals("", PasskeyCredentialHelpers.extractJsonString("""{"challenge":12345}""", "challenge"))
            assertEquals("AQIDBA", PasskeyCredentialHelpers.extractJsonString("""{"challenge":"AQIDBA"}""", "challenge"))

            //     (d) `F346`: Independent split-screen `KeyfoldPasskeyActivity` controller MUST refresh
            //         shared storage before signing and refuse to sign a passkey deleted by MainActivity!
            val f346Reg = controllerB.registerPasskey(
                rpId = "f346-split.example",
                originHost = "f346-split.example",
                rpName = "F346",
                userName = "split_user",
                userDisplayName = "Split User",
                userHandle = "u346".toByteArray(),
                vaultId = vaultIdB
            )
            val passkeyActController = VaultController(
                secretStore = storeB,
                storage = EncryptedVaultStorage(dirB),
                deviceDisplayNameOverride = "Android-PasskeyActivity"
            )
            assertTrue(passkeyActController.unlockSelectedIdentity(pw))
            assertEquals(1, passkeyActController.matchingPasskeys("f346-split.example").size)
            // MainActivity (`controllerB`) deletes the passkey while `passkeyActController` stays unlocked!
            controllerB.removePasskey(f346Reg.item.id, "f346-split.example", f346Reg.passkey.credentialId)
            var refusedDeletedSign = false
            try {
                passkeyActController.signPasskeyAssertion(
                    itemId = f346Reg.item.id,
                    credentialId = f346Reg.passkey.credentialId,
                    rpId = "f346-split.example",
                    originHost = "f346-split.example",
                    clientDataHash = ByteArray(32) { 0x42 }
                )
            } catch (_: KeyfoldCryptoException) {
                refusedDeletedSign = true
            }
            assertTrue("Independent controller MUST refuse to sign a passkey deleted in MainActivity (`F346`)", refusedDeletedSign)
            passkeyActController.lockCurrentSession()

            //     (e) `F339`: Restoring a concurrently-deleted Login unions passkeys from BOTH deleted parent heads!
            val f339Base = controllerA.saveLoginItem(
                vaultId = controllerA.uiState.value.vaults.first().id,
                itemKind = VaultItemKind.LOGIN,
                title = "F339 Del Restore",
                domains = listOf("f339.example"),
                username = "del339",
                password = "Pw339"
            )
            val spaceId339 = controllerA.activeProfile!!.spaceIDString
            val dirDelB = Files.createTempDirectory("kf-and-f339-b").toFile()
            try {
                dirA.copyRecursively(dirDelB, overwrite = true)
                val controllerDelB = VaultController(storeA, EncryptedVaultStorage(dirDelB), deviceDisplayNameOverride = "Pixel A2")
                assertTrue(controllerDelB.unlockSelectedIdentity(pw))
                val objsDirA = File(dirA, "spaces/$spaceId339/objects")
                val objsDirDelB = File(dirDelB, "spaces/$spaceId339/objects")
                val pk339A = controllerA.registerPasskey(
                    rpId = "f339.example", originHost = "f339.example", rpName = "F339",
                    userName = "del339", userDisplayName = "Del", userHandle = "u339a".toByteArray(),
                    attachToItemId = f339Base.id
                )
                controllerA.deleteItem(f339Base.id)
                val pk339B = controllerDelB.registerPasskey(
                    rpId = "f339.example", originHost = "f339.example", rpName = "F339",
                    userName = "del339", userDisplayName = "Del", userHandle = "u339b".toByteArray(),
                    attachToItemId = f339Base.id
                )
                controllerDelB.deleteItem(f339Base.id)
                objsDirDelB.listFiles { f -> f.extension == "kfobj" }?.forEach { f ->
                    val dst = File(objsDirA, f.name)
                    if (!dst.exists()) f.copyTo(dst)
                }
                val restored339 = controllerA.restoreDeletedItem(f339Base.id)
                assertEquals(2, restored339.resolvedPasskeys.size)
                assertTrue(restored339.resolvedPasskeys.any { it.credentialId == pk339A.passkey.credentialId })
                assertTrue(restored339.resolvedPasskeys.any { it.credentialId == pk339B.passkey.credentialId })
                controllerDelB.lockCurrentSession()
            } finally {
                dirDelB.deleteRecursively()
            }
    }

    private suspend fun verifyPasskeyMigrationRound17To19(
        controllerA: VaultController,
        controllerB: VaultController,
        storeA: InMemorySecretStore,
        storeB: InMemorySecretStore,
        dirA: File,
        dirB: File,
        pw: String,
        vaultIdB: String
    ) {
            val spaceId339 = controllerA.activeProfile!!.spaceIDString
            // 25. Round 17 regressions (`F357`, `F358`, `F359`, `F360`, `F366`, `F373`):
            //     (a) `F373`: Strict 32-bit integer COSE `alg` rejects `-7.5` & `4294967289`!
            assertFalse(
                PasskeyCredentialHelpers.isEs256Supported("""{"pubKeyCredParams":[{"type":"public-key","alg":-7.5}]}""")
            )
            assertFalse(
                PasskeyCredentialHelpers.isEs256Supported("""{"pubKeyCredParams":[{"type":"public-key","alg":4294967289}]}""")
            )
            assertTrue(
                PasskeyCredentialHelpers.isEs256Supported("""{"pubKeyCredParams":[{"type":"public-key","alg":-7}]}""")
            )
            val fracAlgCreateJson = """{"rp":{"id":"example.com","name":"Example"},"user":{"id":"AQID","name":"alice","displayName":"Alice"},"challenge":"Y2hhbGxlbmdl","pubKeyCredParams":[{"type":"public-key","alg":-7.5}]}"""
            assertNotNull(PasskeyCredentialHelpers.validateFullCreateRequestJson(fracAlgCreateJson))
            val overflowAlgCreateJson = """{"rp":{"id":"example.com","name":"Example"},"user":{"id":"AQID","name":"alice","displayName":"Alice"},"challenge":"Y2hhbGxlbmdl","pubKeyCredParams":[{"type":"public-key","alg":4294967289}]}"""
            assertNotNull(PasskeyCredentialHelpers.validateFullCreateRequestJson(overflowAlgCreateJson))

            //     (b) `F366`: Passwordless passkey Login WITH notes + custom fields appearing BEFORE the
            //         password Login in a `skip` batch: two items, and the notes & custom fields stay on the
            //         passkey Login they came with!
            val f366Raw = RustCryptoCore.passkeyCreate("f366-notes.example", userVerified = true)
            val f366Pk = PasskeyRecord(
                credentialId = f366Raw.credentialId.toBase64UrlNoPad(),
                rpId = "f366-notes.example", userHandle = "YQ", userName = "alice_f366",
                privateKeyPkcs8 = f366Raw.privateKeyPkcs8.toBase64UrlNoPad()
            )
            val f366Prev = MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 2, loginCount = 2, passkeyCount = 1),
                items = listOf(
                    MigratedVaultItemDTO(
                        itemKind = "login", title = "GitHub Passkey", domains = listOf("f366-notes.example"),
                        username = "alice_f366", password = "", notes = "Created on Pixel",
                        sections = listOf(MigratedFieldSectionDTO(name = "Meta", fields = listOf(
                            MigratedExtraFieldDTO(type = "text", label = "Dept", value = "Security")
                        ))),
                        passkeys = listOf(f366Pk)
                    ),
                    MigratedVaultItemDTO(
                        itemKind = "login", title = "GitHub Account", domains = listOf("f366-notes.example"),
                        username = "alice_f366", password = "SecretPw366!", passkeys = emptyList()
                    )
                )
            )
            val rep366 = controllerB.commitMigrationPreview(
                f366Prev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = vaultIdB
            )
            assertEquals(0, rep366.failedCount)
            assertEquals(2, rep366.importedCount)
            val f366Items = controllerB.uiState.value.items.filter { it.resolvedDomains.contains("f366-notes.example") }
            assertEquals(2, f366Items.size)
            val f366PasskeyItem = f366Items.single { it.title == "GitHub Passkey" }
            assertTrue(f366PasskeyItem.isPasskeyOnly)
            assertEquals(f366Pk.credentialId, f366PasskeyItem.resolvedPasskeys.single().credentialId)
            assertEquals("Created on Pixel", f366PasskeyItem.notes)
            assertTrue(f366PasskeyItem.sections.single { it.name == "Meta" }.fields.any { it.label == "Dept" && it.value == "Security" })
            val f366PasswordItem = f366Items.single { it.title == "GitHub Account" }
            assertEquals("SecretPw366!", f366PasswordItem.password)
            assertFalse(f366PasswordItem.hasPasskeys)
            assertEquals("", f366PasswordItem.notes)
            assertTrue(f366PasswordItem.sections.flatMap { it.fields }.none { it.value == "Security" })

            //     (c) `F360`: `deleteVault(DeleteItems)` refreshes shared storage and tombstones passkey
            //         Logins created by another controller in that vault!
            val f360Vault = controllerB.createVault(name = "TempF360", icon = VaultIcon.FOLDER, color = VaultColor.INDIGO)
            val otherActF360 = VaultController(storeB, EncryptedVaultStorage(dirB), deviceDisplayNameOverride = "PasskeyAct-F360")
            assertTrue(otherActF360.unlockSelectedIdentity(pw))
            val f360Reg = otherActF360.registerPasskey(
                rpId = "f360-delvault.example", originHost = "f360-delvault.example", rpName = "F360",
                userName = "u360", userDisplayName = "U", userHandle = "u360".toByteArray(),
                vaultId = f360Vault.id
            )
            otherActF360.lockCurrentSession()
            controllerB.deleteVault(f360Vault.id, VaultDeleteStrategy.DeleteItems)
            assertTrue(controllerB.matchingPasskeys("f360-delvault.example").isEmpty())
            assertTrue(controllerB.uiState.value.deletedItems.any { it.id == f360Reg.item.id })

            //     (d) `F357`: Atomic `registerPasskey` absorbs concurrent password edit from another controller!
            val f357Base = controllerB.saveLoginItem(
                vaultId = vaultIdB, itemKind = VaultItemKind.LOGIN, title = "F357 Atomic",
                domains = listOf("f357-atomic.example"), username = "u357", password = "OldPw357"
            )
            val otherActF357 = VaultController(storeB, EncryptedVaultStorage(dirB), deviceDisplayNameOverride = "MainAct-F357")
            assertTrue(otherActF357.unlockSelectedIdentity(pw))
            otherActF357.saveLoginItem(
                existingId = f357Base.id, vaultId = vaultIdB, itemKind = VaultItemKind.LOGIN,
                title = "F357 Atomic", domains = listOf("f357-atomic.example"),
                username = "u357", password = "NewPw357FromMain"
            )
            val reg357 = controllerB.registerPasskey(
                rpId = "f357-atomic.example", originHost = "f357-atomic.example", rpName = "F357",
                userName = "u357", userDisplayName = "U", userHandle = "u357".toByteArray(),
                attachToItemId = f357Base.id
            )
            assertEquals("NewPw357FromMain", reg357.item.password)
            assertEquals(1, reg357.item.resolvedPasskeys.size)
            otherActF357.lockCurrentSession()

            //     (e) `F358`: 3-way concurrent delete restores newest primary branch's private key cleanly!
            val f358Base = controllerA.saveLoginItem(
                vaultId = controllerA.uiState.value.vaults.first().id, itemKind = VaultItemKind.LOGIN,
                title = "F358 ThreeHead", domains = listOf("f358-3h.example"), username = "u358", password = "Pw358"
            )
            val dir358B = Files.createTempDirectory("kf-and-f358-b").toFile()
            val dir358C = Files.createTempDirectory("kf-and-f358-c").toFile()
            try {
                dirA.copyRecursively(dir358B, overwrite = true)
                dirA.copyRecursively(dir358C, overwrite = true)
                val c358B = VaultController(storeA, EncryptedVaultStorage(dir358B), deviceDisplayNameOverride = "PixelB358")
                val c358C = VaultController(storeA, EncryptedVaultStorage(dir358C), deviceDisplayNameOverride = "PixelC358")
                assertTrue(c358B.unlockSelectedIdentity(pw))
                assertTrue(c358C.unlockSelectedIdentity(pw))
                val f358NowMs = System.currentTimeMillis()
                controllerA.registerPasskey(rpId = "f358-3h.example", originHost = "f358-3h.example", userName = "u358", userHandle = "358a".toByteArray(), attachToItemId = f358Base.id)
                controllerA.deleteItem(f358Base.id, nowMs = f358NowMs - 30_000L)
                c358B.registerPasskey(rpId = "f358-3h.example", originHost = "f358-3h.example", userName = "u358", userHandle = "358b".toByteArray(), attachToItemId = f358Base.id)
                c358B.deleteItem(f358Base.id, nowMs = f358NowMs - 20_000L)
                val pk358C = c358C.registerPasskey(rpId = "f358-3h.example", originHost = "f358-3h.example", userName = "u358", userHandle = "358c".toByteArray(), attachToItemId = f358Base.id)
                c358C.deleteItem(f358Base.id, nowMs = f358NowMs - 10_000L)
                val objsA358 = File(dirA, "spaces/$spaceId339/objects")
                for (d in listOf(dir358B, dir358C)) {
                    File(d, "spaces/$spaceId339/objects").listFiles { f -> f.extension == "kfobj" }?.forEach { f ->
                        val dst = File(objsA358, f.name)
                        if (!dst.exists()) f.copyTo(dst)
                    }
                }
                val restored358 = controllerA.restoreDeletedItem(f358Base.id)
                assertTrue(restored358.resolvedPasskeys.any { it.credentialId == pk358C.passkey.credentialId })
                val signed358C = controllerA.signPasskeyAssertion(
                    itemId = f358Base.id, credentialId = pk358C.passkey.credentialId,
                    rpId = "f358-3h.example", originHost = "f358-3h.example", clientDataHash = ByteArray(32) { 0x33 }
                )
                assertTrue(signed358C.assertion.signatureDer.size >= 64)
                c358B.lockCurrentSession()
                c358C.lockCurrentSession()
            } finally {
                dir358B.deleteRecursively()
                dir358C.deleteRecursively()
            }

            //     (f) `F359`: Incomplete shared storage (`missingParentHex != null`) MUST fail closed
            //         on `matchingPasskeys`, `signPasskeyAssertion`, and `exportVaultAsCxfJson`!
            val dirF359 = Files.createTempDirectory("kf-and-f359").toFile()
            try {
                dirA.copyRecursively(dirF359, overwrite = true)
                val c359Main = VaultController(storeA, EncryptedVaultStorage(dirF359), deviceDisplayNameOverride = "Main359")
                val c359Ext = VaultController(storeA, EncryptedVaultStorage(dirF359), deviceDisplayNameOverride = "Ext359")
                assertTrue(c359Main.unlockSelectedIdentity(pw))
                assertTrue(c359Ext.unlockSelectedIdentity(pw))
                val f359Reg = c359Main.registerPasskey(
                    rpId = "f359-orphan.example", originHost = "f359-orphan.example",
                    userName = "u359", userHandle = "u359".toByteArray()
                )
                assertEquals(1, c359Ext.matchingPasskeys("f359-orphan.example").size)
                val parentObj = File(dirF359, "spaces/$spaceId339/objects/${f359Reg.item.objectIDHex}.kfobj")
                c359Main.deleteItem(f359Reg.item.id)
                assertTrue(parentObj.delete())
                assertTrue("Incomplete shared storage MUST fail closed on matchingPasskeys (`F359`)", c359Ext.matchingPasskeys("f359-orphan.example").isEmpty())
                val incomplete = requireNotNull(c359Ext.loadPasskeyCandidates("f359-orphan.example").exceptionOrNull())
                assertEquals("passkey.errVaultStorage", PasskeyCredentialHelpers.failureReasonLocaleKey(incomplete, false))
                val creationError = runCatching {
                    c359Ext.registerPasskeyAtomically(
                        f359Reg.passkey, "f359-orphan.example", "", "u359", null, null,
                        listOf(f359Reg.passkey.credentialId), c359Ext.currentSessionEpoch()
                    )
                }.exceptionOrNull()
                assertEquals("passkey.errVaultStorage", PasskeyCredentialHelpers.failureReasonLocaleKey(requireNotNull(creationError), true))
                var signBlocked = false
                try {
                    c359Ext.signPasskeyAssertion(
                        itemId = f359Reg.item.id, credentialId = f359Reg.passkey.credentialId,
                        rpId = "f359-orphan.example", originHost = "f359-orphan.example",
                        clientDataHash = ByteArray(32) { 0x44 }
                    )
                } catch (e: VaultActionException) {
                    signBlocked = e.kind == VaultActionException.Kind.SHARED_STORAGE_INCOMPLETE
                }
                assertTrue("Incomplete shared storage MUST abort signing (`F359`)", signBlocked)
                var exportBlocked = false
                try {
                    c359Ext.exportVaultAsCxfJson()
                } catch (e: VaultActionException) {
                    exportBlocked = e.kind == VaultActionException.Kind.SHARED_STORAGE_INCOMPLETE
                }
                assertTrue("Incomplete shared storage MUST abort export (`F359`)", exportBlocked)

                //     (g) `F380`: Migration commit MUST fail closed when shared storage is incomplete!
                val f380Preview = MigrationPreviewDTO(
                    providerId = "cxf",
                    detectedFormat = "FIDO CXF",
                    summary = MigrationSummaryDTO(
                        totalItems = 1, loginCount = 1, apiCredentialCount = 0, serverCount = 0,
                        databaseCount = 0, secureNoteCount = 0, totpCount = 0, passkeyCount = 0,
                        skippedCount = 0, vaultNames = listOf("Personal"), warnings = emptyList()
                    ),
                    items = listOf(
                        MigratedVaultItemDTO(
                            sourceId = "f380-1", sourceVault = "Personal", sourceCategory = "Login",
                            itemKind = "login", title = "F380", domains = listOf("f380.example"),
                            username = "u380", password = "pw", totpSecret = "", notes = "",
                            isFavorite = false, devMeta = DevCredentialMeta(), sections = emptyList(), passkeys = emptyList()
                        )
                    )
                )
                val f380Rep = c359Ext.commitMigrationPreview(f380Preview, dedupPolicy = "skip")
                assertEquals(1, f380Rep.failedCount)
                assertTrue(f380Rep.errors.isNotEmpty())
                c359Main.lockCurrentSession()
                c359Ext.lockCurrentSession()
            } finally {
                dirF359.deleteRecursively()
            }

            //     (h) `F386`: Unreadable objects directory (`listFiles() == null`) MUST fail closed
            //         with IOException instead of installing an empty vault and exporting 0 items!
            val dirF386 = Files.createTempDirectory("kf-and-f386").toFile()
            val objDir386 = File(dirF386, "spaces/$spaceId339/objects")
            try {
                dirA.copyRecursively(dirF386, overwrite = true)
                val c386 = VaultController(storeA, EncryptedVaultStorage(dirF386), deviceDisplayNameOverride = "Dev386")
                assertTrue(c386.unlockSelectedIdentity(pw))
                assertTrue(objDir386.setReadable(false, false))
                var ioFailed = false
                try {
                    val result = c386.loadPasskeyCandidates("absent.example")
                    assertTrue(result.exceptionOrNull() is java.io.IOException)
                    c386.exportVaultAsCxfJson()
                } catch (_: java.io.IOException) {
                    ioFailed = true
                } finally {
                    objDir386.setReadable(true, true)
                }
                assertTrue("Unreadable objects directory MUST fail closed (`F386`)", ioFailed)
                assertTrue(c386.loadPasskeyCandidates("absent.example").getOrThrow().isEmpty())
                c386.lockCurrentSession()
            } finally {
                objDir386.setReadable(true, true)
                dirF386.deleteRecursively()
            }

            //     (i) `F381` + `F382` + `F391`: Multi-RP passwordless Login carrying whitespace-only
            //         `"   "` password custom field + pure favorited passkey Login (no notes/fields)
            //         are stored whole beside the subsequent password Logins of the same accounts!
            val b64Url: (ByteArray) -> String = { java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(it) }
            val r18Pk1 = RustCryptoCore.passkeyCreate("login.r18-and.example", true)
            val r18Pk2 = RustCryptoCore.passkeyCreate("r18-and.example", true)
            val r18FavPk = RustCryptoCore.passkeyCreate("r18-fav.example", true)
            val r18Preview = MigrationPreviewDTO(
                providerId = "cxf",
                detectedFormat = "FIDO CXF",
                summary = MigrationSummaryDTO(
                    totalItems = 4, loginCount = 4, apiCredentialCount = 0, serverCount = 0,
                    databaseCount = 0, secureNoteCount = 0, totpCount = 0, passkeyCount = 3,
                    skippedCount = 0, vaultNames = listOf("Personal"), warnings = emptyList()
                ),
                items = listOf(
                    MigratedVaultItemDTO(
                        sourceId = "r18-m1", sourceVault = "Personal", sourceCategory = "Login",
                        itemKind = "login", title = "R18 MultiRP", domains = listOf("login.r18-and.example"),
                        username = "alice18", password = "", totpSecret = "", notes = "Multi note",
                        isFavorite = false, devMeta = DevCredentialMeta(),
                        sections = listOf(
                            MigratedFieldSectionDTO(
                                name = "Secrets",
                                fields = listOf(MigratedExtraFieldDTO(type = "password", label = "SpacesOnly", value = "   "))
                            )
                        ),
                        passkeys = listOf(
                            PasskeyRecord(
                                credentialId = b64Url(r18Pk1.credentialId),
                                rpId = "login.r18-and.example",
                                userHandle = "YQ",
                                userName = "alice18",
                                privateKeyPkcs8 = b64Url(r18Pk1.privateKeyPkcs8)
                            ),
                            PasskeyRecord(
                                credentialId = b64Url(r18Pk2.credentialId),
                                rpId = "r18-and.example",
                                userHandle = "YQ",
                                userName = "alice18",
                                privateKeyPkcs8 = b64Url(r18Pk2.privateKeyPkcs8)
                            )
                        )
                    ),
                    MigratedVaultItemDTO(
                        sourceId = "r18-m2", sourceVault = "Personal", sourceCategory = "Login",
                        itemKind = "login", title = "R18 MultiRP", domains = listOf("login.r18-and.example"),
                        username = "alice18", password = "MultiSecret!18", totpSecret = "", notes = "",
                        isFavorite = false, devMeta = DevCredentialMeta(), sections = emptyList(), passkeys = emptyList()
                    ),
                    MigratedVaultItemDTO(
                        sourceId = "r18-f1", sourceVault = "Personal", sourceCategory = "Passkey",
                        itemKind = "login", title = "R18 FavOnly", domains = listOf("r18-fav.example"),
                        username = "fav18", password = "", totpSecret = "", notes = "",
                        isFavorite = true, devMeta = DevCredentialMeta(), sections = emptyList(),
                        passkeys = listOf(
                            PasskeyRecord(
                                credentialId = b64Url(r18FavPk.credentialId),
                                rpId = "r18-fav.example",
                                userHandle = "Zg",
                                userName = "fav18",
                                privateKeyPkcs8 = b64Url(r18FavPk.privateKeyPkcs8)
                            )
                        )
                    ),
                    MigratedVaultItemDTO(
                        sourceId = "r18-f2", sourceVault = "Personal", sourceCategory = "Login",
                        itemKind = "login", title = "R18 FavOnly", domains = listOf("r18-fav.example"),
                        username = "fav18", password = "FavSecret!18", totpSecret = "", notes = "",
                        isFavorite = false, devMeta = DevCredentialMeta(), sections = emptyList(), passkeys = emptyList()
                    )
                )
            )
            val r18Rep = controllerA.commitMigrationPreview(r18Preview, dedupPolicy = "skip")
            assertEquals(0, r18Rep.failedCount)
            assertEquals(4, r18Rep.importedCount)
            val r18Multi = controllerA.uiState.value.items.filter { it.username == "alice18" }
            assertEquals(2, r18Multi.size)
            val r18MultiPasskeys = r18Multi.single { it.isPasskeyOnly }
            assertEquals(2, r18MultiPasskeys.resolvedPasskeys.size)
            assertEquals("Multi note", r18MultiPasskeys.notes)
            assertTrue(r18MultiPasskeys.resolvedDomains.containsAll(listOf("login.r18-and.example", "r18-and.example")))
            assertTrue(
                "Whitespace-only secret field MUST survive the import (`F381`)",
                r18MultiPasskeys.sections.flatMap { it.fields }.any { it.label == "SpacesOnly" && it.value == "   " }
            )
            val r18MultiPassword = r18Multi.single { !it.isPasskeyOnly }
            assertEquals("MultiSecret!18", r18MultiPassword.password)
            assertFalse(r18MultiPassword.hasPasskeys)
            assertEquals(listOf("login.r18-and.example"), r18MultiPassword.resolvedDomains)
            assertTrue(r18MultiPassword.sections.flatMap { it.fields }.none { it.label == "SpacesOnly" })
            val r18Fav = controllerA.uiState.value.items.filter { it.username == "fav18" }
            assertEquals(2, r18Fav.size)
            val r18FavPasskeys = r18Fav.single { it.isPasskeyOnly }
            assertEquals(1, r18FavPasskeys.resolvedPasskeys.size)
            assertTrue("Favorite star on pure passkey MUST survive the import (`F391`)", r18FavPasskeys.isFavorite)
            val r18FavPassword = r18Fav.single { !it.isPasskeyOnly }
            assertEquals("FavSecret!18", r18FavPassword.password)
            assertFalse(r18FavPassword.hasPasskeys)
            // Stars are kept per site by the vault itself: any Login saved on a site that is already
            // starred starts starred (`saveLoginItem`, the same as adding an account by hand). The
            // import does not move the star; the password Login is stored after the starred one.
            assertFalse(r18FavPassword.isFavorite)

            //     (j) `F400` + `F402`: Untraversable parent `spaces/<id>` directory MUST propagate
            //         IOException (NOT return empty list via `File.exists() == false`), and
            //         `unsupportedCreateRequirementReason` MUST reject `enforceCredentialProtectionPolicy: true`!
            val dirF400 = Files.createTempDirectory("kf-and-f400").toFile()
            val spaceDir400 = File(dirF400, "spaces/$spaceId339")
            try {
                dirA.copyRecursively(dirF400, overwrite = true)
                val c400 = VaultController(storeA, EncryptedVaultStorage(dirF400), deviceDisplayNameOverride = "Dev400")
                assertTrue(c400.unlockSelectedIdentity(pw))
                assertTrue(spaceDir400.setExecutable(false, false))
                var parentIoFailed = false
                try {
                    c400.exportVaultAsCxfJson()
                } catch (_: java.io.IOException) {
                    parentIoFailed = true
                } finally {
                    spaceDir400.setExecutable(true, true)
                }
                assertTrue("Untraversable parent space directory MUST throw IOException (`F400`)", parentIoFailed)
                c400.lockCurrentSession()
            } finally {
                spaceDir400.setExecutable(true, true)
                dirF400.deleteRecursively()
            }

            val f402Json = """
                {
                  "rp": {"id": "f402.example", "name": "F402"},
                  "user": {"id": "dTE", "name": "u1", "displayName": "U1"},
                  "challenge": "AQIDBA",
                  "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
                  "extensions": {
                    "credentialProtectionPolicy": "userVerificationRequired",
                    "enforceCredentialProtectionPolicy": true
                  }
                }
            """.trimIndent()
            assertNotNull(
                "enforceCredentialProtectionPolicy: true MUST be rejected by Android software authenticator (`F402`)",
                PasskeyCredentialHelpers.unsupportedCreateRequirementReason(f402Json)
            )
    }

    private suspend fun verifyPasskeyMigrationRound20And21(controllerA: VaultController) {
        val b64Url: (ByteArray) -> String = { java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(it) }
        //     (k) Round 20 regressions (`F412`/`F413`/`F414`/`F415`):
            //         1) `F412`: Multi-RP passwordless Login with notes & favorite + two distinct site
            //            password Logins -> three items: the passkey Login keeps both passkeys, its notes
            //            and its star; both password Logins are stored as they came!
            val f412PkZ = RustCryptoCore.passkeyCreate("zeta-f412.example", true)
            val f412PkA = RustCryptoCore.passkeyCreate("alpha-f412.example", true)
            val f412Prev = MigrationPreviewDTO(
                providerId = "cxf",
                detectedFormat = "FIDO CXF",
                summary = MigrationSummaryDTO(
                    totalItems = 3, loginCount = 3, apiCredentialCount = 0, serverCount = 0,
                    databaseCount = 0, secureNoteCount = 0, totpCount = 0, passkeyCount = 2,
                    skippedCount = 0, vaultNames = listOf("Personal"), warnings = emptyList()
                ),
                items = listOf(
                    MigratedVaultItemDTO(
                        sourceId = "f412-0", sourceVault = "Personal", sourceCategory = "Login",
                        itemKind = "login", title = "Zeta Portal F412",
                        domains = listOf("zeta-f412.example", "alpha-f412.example"),
                        username = "alice412", password = "", totpSecret = "",
                        notes = "Primary site recovery note", isFavorite = true,
                        devMeta = DevCredentialMeta(), sections = emptyList(),
                        passkeys = listOf(
                            PasskeyRecord(
                                credentialId = b64Url(f412PkZ.credentialId),
                                rpId = "zeta-f412.example", userHandle = "eXo", userName = "alice412",
                                privateKeyPkcs8 = b64Url(f412PkZ.privateKeyPkcs8)
                            ),
                            PasskeyRecord(
                                credentialId = b64Url(f412PkA.credentialId),
                                rpId = "alpha-f412.example", userHandle = "eGE", userName = "alice412",
                                privateKeyPkcs8 = b64Url(f412PkA.privateKeyPkcs8)
                            )
                        )
                    ),
                    MigratedVaultItemDTO(
                        sourceId = "f412-1", sourceVault = "Personal", sourceCategory = "Login",
                        itemKind = "login", title = "Zeta Portal F412",
                        domains = listOf("zeta-f412.example"),
                        username = "alice412", password = "ZetaPassword!412", totpSecret = "",
                        notes = "", isFavorite = false, devMeta = DevCredentialMeta(),
                        sections = emptyList(), passkeys = emptyList()
                    ),
                    MigratedVaultItemDTO(
                        sourceId = "f412-2", sourceVault = "Personal", sourceCategory = "Login",
                        itemKind = "login", title = "Alpha Portal F412",
                        domains = listOf("alpha-f412.example"),
                        username = "alice412", password = "AlphaPassword!412", totpSecret = "",
                        notes = "", isFavorite = false, devMeta = DevCredentialMeta(),
                        sections = emptyList(), passkeys = emptyList()
                    )
                )
            )
            val f412Rep = controllerA.commitMigrationPreview(f412Prev, dedupPolicy = "skip")
            assertEquals(0, f412Rep.failedCount)
            assertEquals(3, f412Rep.importedCount)
            val f412Items = controllerA.uiState.value.items.filter { it.username == "alice412" }
            assertEquals(3, f412Items.size)
            val f412Passkeys = f412Items.single { it.isPasskeyOnly }
            assertEquals(
                setOf(b64Url(f412PkZ.credentialId), b64Url(f412PkA.credentialId)),
                f412Passkeys.resolvedPasskeys.map { it.credentialId }.toSet()
            )
            assertEquals(listOf("zeta-f412.example", "alpha-f412.example"), f412Passkeys.resolvedDomains)
            assertEquals("Primary site recovery note", f412Passkeys.notes)
            assertTrue(f412Passkeys.isFavorite)
            val f412Zeta = f412Items.single { it.password == "ZetaPassword!412" }
            assertEquals(listOf("zeta-f412.example"), f412Zeta.resolvedDomains)
            assertFalse(f412Zeta.hasPasskeys)
            assertEquals("", f412Zeta.notes)
            val f412Alpha = f412Items.single { it.password == "AlphaPassword!412" }
            assertEquals(listOf("alpha-f412.example"), f412Alpha.resolvedDomains)
            assertFalse(f412Alpha.hasPasskeys)

            //         2) `F413` + `F414` + `F415`: Target Vault A `[Passkey, Password]` lands as two items
            //            in Vault A and never touches the same account's Login in Vault B; `keep_both` saves
            //            a duplicate-username passkey Login; hostless Server & Database save cleanly!
            val f413VaultB = controllerA.createVault("F413VaultB", VaultIcon.FOLDER, VaultColor.INDIGO)
            val f413VaultA = controllerA.createVault("F413VaultA", VaultIcon.WORK, VaultColor.EMERALD)
            val f413ExistingB = controllerA.saveLoginItem(
                vaultId = f413VaultB.id, itemKind = VaultItemKind.LOGIN, title = "F413 Site",
                domains = listOf("f413-vault.example"), username = "alice413", password = "VaultBPassword!"
            )
            val f413Pk = RustCryptoCore.passkeyCreate("f413-vault.example", true)
            val f413Prev = MigrationPreviewDTO(
                providerId = "cxf",
                detectedFormat = "FIDO CXF",
                summary = MigrationSummaryDTO(
                    totalItems = 2, loginCount = 2, apiCredentialCount = 0, serverCount = 0,
                    databaseCount = 0, secureNoteCount = 0, totpCount = 0, passkeyCount = 1,
                    skippedCount = 0, vaultNames = listOf("F413VaultA"), warnings = emptyList()
                ),
                items = listOf(
                    MigratedVaultItemDTO(
                        sourceId = "f413-1", sourceVault = "F413VaultA", sourceCategory = "Passkey",
                        itemKind = "login", title = "F413 Site", domains = listOf("f413-vault.example"),
                        username = "alice413", password = "", totpSecret = "", notes = "",
                        isFavorite = false, devMeta = DevCredentialMeta(), sections = emptyList(),
                        passkeys = listOf(PasskeyRecord(
                            credentialId = b64Url(f413Pk.credentialId),
                            rpId = "f413-vault.example", userHandle = "YTQxMw", userName = "alice413",
                            privateKeyPkcs8 = b64Url(f413Pk.privateKeyPkcs8)
                        ))
                    ),
                    MigratedVaultItemDTO(
                        sourceId = "f413-2", sourceVault = "F413VaultA", sourceCategory = "Login",
                        itemKind = "login", title = "F413 Site", domains = listOf("f413-vault.example"),
                        username = "alice413", password = "VaultAPassword!", totpSecret = "", notes = "",
                        isFavorite = false, devMeta = DevCredentialMeta(), sections = emptyList(), passkeys = emptyList()
                    )
                )
            )
            val f413Rep = controllerA.commitMigrationPreview(
                f413Prev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = f413VaultA.id
            )
            assertEquals(0, f413Rep.failedCount)
            assertTrue(controllerA.uiState.value.items.single { it.id == f413ExistingB.id }.resolvedPasskeys.isEmpty())
            assertEquals(2, f413Rep.importedCount)
            assertEquals("VaultBPassword!", controllerA.uiState.value.items.single { it.id == f413ExistingB.id }.password)
            val f413LiveA = controllerA.uiState.value.items.filter {
                it.vaultId == f413VaultA.id && it.resolvedDomains.contains("f413-vault.example")
            }
            assertEquals(2, f413LiveA.size)
            val f413PasskeyA = f413LiveA.single { it.isPasskeyOnly }
            assertEquals(b64Url(f413Pk.credentialId), f413PasskeyA.resolvedPasskeys.single().credentialId)
            val f413PasswordA = f413LiveA.single { !it.isPasskeyOnly }
            assertEquals("VaultAPassword!", f413PasswordA.password)
            assertFalse(f413PasswordA.hasPasskeys)

            val f414Pk = RustCryptoCore.passkeyCreate("f413-vault.example", true)
            val f414And415Prev = MigrationPreviewDTO(
                providerId = "cxf",
                detectedFormat = "FIDO CXF",
                summary = MigrationSummaryDTO(
                    totalItems = 3, loginCount = 1, apiCredentialCount = 0, serverCount = 1,
                    databaseCount = 1, secureNoteCount = 0, totpCount = 0, passkeyCount = 1,
                    skippedCount = 0, vaultNames = listOf("F413VaultA"), warnings = emptyList()
                ),
                items = listOf(
                    MigratedVaultItemDTO(
                        sourceId = "f414-kb", sourceVault = "F413VaultA", sourceCategory = "Passkey",
                        itemKind = "login", title = "F413 Site", domains = listOf("f413-vault.example"),
                        username = "alice413", password = "", totpSecret = "", notes = "",
                        isFavorite = false, devMeta = DevCredentialMeta(), sections = emptyList(),
                        passkeys = listOf(PasskeyRecord(
                            credentialId = b64Url(f414Pk.credentialId),
                            rpId = "f413-vault.example", userHandle = "dWgtNDE0", userName = "alice413",
                            privateKeyPkcs8 = b64Url(f414Pk.privateKeyPkcs8)
                        ))
                    ),
                    MigratedVaultItemDTO(
                        sourceId = "f415-srv", sourceVault = "F413VaultA", sourceCategory = "Server",
                        itemKind = "server", title = "F415 Hostless Server", domains = emptyList(),
                        username = "deploy", password = "", totpSecret = "", notes = "",
                        isFavorite = false,
                        devMeta = DevCredentialMeta(sshPrivateKey = "-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----"),
                        sections = emptyList(), passkeys = emptyList()
                    ),
                    MigratedVaultItemDTO(
                        sourceId = "f415-db", sourceVault = "F413VaultA", sourceCategory = "Database",
                        itemKind = "database", title = "F415 Hostless DB", domains = emptyList(),
                        username = "dbadmin", password = "DbSecret!415", totpSecret = "", notes = "",
                        isFavorite = false,
                        devMeta = DevCredentialMeta(databaseName = "analytics"),
                        sections = emptyList(), passkeys = emptyList()
                    )
                )
            )
            val f414Rep = controllerA.commitMigrationPreview(
                f414And415Prev, dedupPolicy = "keep_both", preserveSourceVaults = false, targetVaultId = f413VaultA.id
            )
            assertEquals("keep_both passkey + hostless Server/DB MUST succeed (`F414`/`F415`): ${f414Rep.errors}", 0, f414Rep.failedCount)
            assertEquals(3, f414Rep.importedCount)
            val kbVaultAItems = controllerA.uiState.value.items.filter {
                it.vaultId == f413VaultA.id && it.resolvedDomains.contains("f413-vault.example")
            }
            // The two of `F413`, and the passkey Login that `keep_both` stored beside its twin.
            assertEquals(3, kbVaultAItems.size)
            assertEquals(2, kbVaultAItems.count { it.isPasskeyOnly })
            assertTrue(kbVaultAItems.all { it.username == "alice413" })
            val srv415 = controllerA.uiState.value.items.single { it.title == "F415 Hostless Server" }
            assertEquals(VaultItemKind.SERVER, srv415.resolvedItemKind)
            assertTrue(srv415.resolvedDomains.isEmpty())
            assertTrue(srv415.resolvedDevMeta.host.isEmpty())
            val db415 = controllerA.uiState.value.items.single { it.title == "F415 Hostless DB" }
            assertEquals(VaultItemKind.DATABASE, db415.resolvedItemKind)
            assertTrue(db415.resolvedDomains.isEmpty())

            //     (l) Round 21 regressions (`F424`/`F425`/`F426`/`F436`):
            //         1) `F424`: Removing a passkey on an ALREADY-existing `keep_both` duplicate-username
            //            Login MUST NOT throw `DUPLICATE_USERNAME`!
            val f424DupItem = kbVaultAItems.single { item ->
                item.resolvedPasskeys.any { it.credentialId == b64Url(f414Pk.credentialId) }
            }
            val f424AfterRemove = controllerA.removePasskey(
                itemId = f424DupItem.id, rpId = "f413-vault.example", credentialId = b64Url(f414Pk.credentialId)
            )
            assertTrue(f424AfterRemove.resolvedPasskeys.isEmpty())

            //         2) `F425`: Multi-RP passwordless Login with notes (`[a, b]`, `[pkA, pkB]`) + password
            //            Login ONLY for `a` -> the passkey Login keeps `pkA`, `pkB` and its notes; the
            //            password Login for `a` gains none of them!
            val f425PkA = RustCryptoCore.passkeyCreate("part-a.f425.example", true)
            val f425PkB = RustCryptoCore.passkeyCreate("part-b.f425.example", true)
            val f425Prev = MigrationPreviewDTO(
                providerId = "cxf",
                detectedFormat = "FIDO CXF",
                summary = MigrationSummaryDTO(
                    totalItems = 2, loginCount = 2, apiCredentialCount = 0, serverCount = 0,
                    databaseCount = 0, secureNoteCount = 0, totpCount = 0, passkeyCount = 2,
                    skippedCount = 0, vaultNames = listOf("Personal"), warnings = emptyList()
                ),
                items = listOf(
                    MigratedVaultItemDTO(
                        sourceId = "f425-0", sourceVault = "Personal", sourceCategory = "Login",
                        itemKind = "login", title = "Partial Split F425",
                        domains = listOf("part-a.f425.example", "part-b.f425.example"),
                        username = "alice425", password = "", totpSecret = "",
                        notes = "Keep on unmatched B", isFavorite = true,
                        devMeta = DevCredentialMeta(), sections = emptyList(),
                        passkeys = listOf(
                            PasskeyRecord(
                                credentialId = b64Url(f425PkA.credentialId),
                                rpId = "part-a.f425.example", userHandle = "YUE", userName = "alice425",
                                privateKeyPkcs8 = b64Url(f425PkA.privateKeyPkcs8)
                            ),
                            PasskeyRecord(
                                credentialId = b64Url(f425PkB.credentialId),
                                rpId = "part-b.f425.example", userHandle = "YUI", userName = "alice425",
                                privateKeyPkcs8 = b64Url(f425PkB.privateKeyPkcs8)
                            )
                        )
                    ),
                    MigratedVaultItemDTO(
                        sourceId = "f425-1", sourceVault = "Personal", sourceCategory = "Login",
                        itemKind = "login", title = "Partial Split F425",
                        domains = listOf("part-a.f425.example"),
                        username = "alice425", password = "PartAPassword!425", totpSecret = "",
                        notes = "", isFavorite = false, devMeta = DevCredentialMeta(),
                        sections = emptyList(), passkeys = emptyList()
                    )
                )
            )
            val f425Rep = controllerA.commitMigrationPreview(f425Prev, dedupPolicy = "skip")
            assertEquals(0, f425Rep.failedCount)
            assertEquals(2, f425Rep.importedCount)
            val f425Passkeys = controllerA.uiState.value.items.single { it.resolvedDomains.contains("part-b.f425.example") }
            assertTrue(f425Passkeys.isPasskeyOnly)
            assertEquals(
                setOf(b64Url(f425PkA.credentialId), b64Url(f425PkB.credentialId)),
                f425Passkeys.resolvedPasskeys.map { it.credentialId }.toSet()
            )
            assertEquals("Keep on unmatched B", f425Passkeys.notes)
            assertTrue(f425Passkeys.isFavorite)
            val f425ItemA = controllerA.uiState.value.items.single {
                it.resolvedDomains.contains("part-a.f425.example") && it.id != f425Passkeys.id
            }
            assertEquals("PartAPassword!425", f425ItemA.password)
            assertFalse(f425ItemA.hasPasskeys)
            assertEquals("", f425ItemA.notes)

            //         3) `F426`: Vault B already owns passkey X (same key); importing `[Item 0 ([X, Y], Vault A),
            //            Item 1 (Password, Vault A)]` stores both whole in Vault A and leaves Vault B alone!
            val f426Vb = controllerA.createVault("F426VaultB", VaultIcon.FOLDER, VaultColor.INDIGO)
            val f426Va = controllerA.createVault("F426VaultA", VaultIcon.WORK, VaultColor.EMERALD)
            val f426PkXRaw = RustCryptoCore.passkeyCreate("f426-split.example", true)
            val f426PkYRaw = RustCryptoCore.passkeyCreate("f426-split.example", true)
            val f426PkX = PasskeyRecord(
                credentialId = b64Url(f426PkXRaw.credentialId),
                rpId = "f426-split.example", userHandle = "dXg", userName = "alice426",
                privateKeyPkcs8 = b64Url(f426PkXRaw.privateKeyPkcs8)
            )
            val f426PkY = PasskeyRecord(
                credentialId = b64Url(f426PkYRaw.credentialId),
                rpId = "f426-split.example", userHandle = "dXk", userName = "alice426",
                privateKeyPkcs8 = b64Url(f426PkYRaw.privateKeyPkcs8)
            )
            val f426OwnerB = controllerA.saveLoginItem(
                vaultId = f426Vb.id, itemKind = VaultItemKind.LOGIN, title = "F426 Existing B",
                domains = listOf("f426-split.example"), username = "alice426", password = "OldBPassword!",
                passkeys = listOf(f426PkX)
            )
            val f426Prev = MigrationPreviewDTO(
                providerId = "cxf",
                detectedFormat = "FIDO CXF",
                summary = MigrationSummaryDTO(
                    totalItems = 2, loginCount = 2, apiCredentialCount = 0, serverCount = 0,
                    databaseCount = 0, secureNoteCount = 0, totpCount = 0, passkeyCount = 2,
                    skippedCount = 0, vaultNames = listOf("F426VaultA"), warnings = emptyList()
                ),
                items = listOf(
                    MigratedVaultItemDTO(
                        sourceId = "f426-0", sourceVault = "F426VaultA", sourceCategory = "Passkey",
                        itemKind = "login", title = "F426 Mixed XY", domains = listOf("f426-split.example"),
                        username = "alice426", password = "", totpSecret = "", notes = "",
                        isFavorite = false, devMeta = DevCredentialMeta(), sections = emptyList(),
                        passkeys = listOf(f426PkX, f426PkY)
                    ),
                    MigratedVaultItemDTO(
                        sourceId = "f426-1", sourceVault = "F426VaultA", sourceCategory = "Login",
                        itemKind = "login", title = "F426 Vault A Password", domains = listOf("f426-split.example"),
                        username = "alice426", password = "VaultAPassword!426", totpSecret = "", notes = "",
                        isFavorite = false, devMeta = DevCredentialMeta(), sections = emptyList(), passkeys = emptyList()
                    )
                )
            )
            val f426Rep = controllerA.commitMigrationPreview(
                f426Prev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = f426Va.id
            )
            assertEquals(0, f426Rep.failedCount)
            val f426LiveB = controllerA.uiState.value.items.single { it.id == f426OwnerB.id }
            val f426LiveA = controllerA.uiState.value.items.filter {
                it.vaultId == f426Va.id && it.resolvedDomains.contains("f426-split.example")
            }
            assertEquals(2, f426Rep.importedCount)
            assertEquals(1, f426LiveB.resolvedPasskeys.size)
            assertEquals(f426PkX.credentialId, f426LiveB.resolvedPasskeys.single().credentialId)
            assertEquals("OldBPassword!", f426LiveB.password)
            assertEquals(2, f426LiveA.size)
            val f426MixedA = f426LiveA.single { it.title == "F426 Mixed XY" }
            assertTrue(f426MixedA.isPasskeyOnly)
            assertEquals(
                setOf(f426PkX.credentialId, f426PkY.credentialId),
                f426MixedA.resolvedPasskeys.map { it.credentialId }.toSet()
            )
            val f426PasswordA = f426LiveA.single { it.title == "F426 Vault A Password" }
            assertEquals("VaultAPassword!426", f426PasswordA.password)
            assertFalse(f426PasswordA.hasPasskeys)

            //         4) `F436`: Secure Payment Confirmation (`extensions.payment.isPayment: true`) MUST be rejected!
            val f436Json = """
                {
                  "rp": {"id": "f436.example", "name": "F436"},
                  "user": {"id": "dTE", "name": "u1", "displayName": "U1"},
                  "challenge": "AQIDBA",
                  "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
                  "extensions": {"payment": {"isPayment": true}}
                }
            """.trimIndent()
            assertNotNull(
                "extensions.payment.isPayment MUST be rejected by Android software authenticator (`F436`)",
                PasskeyCredentialHelpers.unsupportedCreateRequirementReason(f436Json)
            )
            verifyPasskeyMigrationRound22(controllerA)
            verifyPasskeyMigrationRound23(controllerA)
            verifyPasskeyMigrationRound25(controllerA)
            verifyPasskeyMigrationRound26(controllerA)
            verifyPasskeyMigrationRound27(controllerA)
            verifyPasskeyMigrationRound28(controllerA)
            verifyPasskeyMigrationRound29(controllerA)
            verifyPasskeyMigrationRound30()
    }

    private suspend fun verifyPasskeyMigrationRound22(controllerA: VaultController) {
        val b64Url: (ByteArray) -> String = { java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(it) }
        val defaultVaultId = controllerA.uiState.value.vaults.first().id

        // 1) `F440`: Passwordless Login (`notes`, `Alice`, `[A, B]`, `[X(A), Y(B)]`) where `Y(B)` is
        //    ALREADY owned by Bob (same key), followed by `(A, Alice, password)` -> the passwordless
        //    Login is stored whole with X, Y and its note, `(A, Alice, password)` imports cleanly beside
        //    it without a passkey, and Bob keeps Y!
        val f440PkXRaw = RustCryptoCore.passkeyCreate("a.f440.example", true)
        val f440PkYRaw = RustCryptoCore.passkeyCreate("b.f440.example", true)
        val f440PkX = PasskeyRecord(
            credentialId = b64Url(f440PkXRaw.credentialId),
            rpId = "a.f440.example", userHandle = "YVg", userName = "alice440",
            privateKeyPkcs8 = b64Url(f440PkXRaw.privateKeyPkcs8)
        )
        val f440PkYBob = PasskeyRecord(
            credentialId = b64Url(f440PkYRaw.credentialId),
            rpId = "b.f440.example", userHandle = "Ym9i", userName = "bob440",
            privateKeyPkcs8 = b64Url(f440PkYRaw.privateKeyPkcs8)
        )
        controllerA.saveLoginItem(
            vaultId = defaultVaultId, itemKind = VaultItemKind.LOGIN, title = "Bob Owns Y440",
            domains = listOf("b.f440.example"), username = "bob440", password = "BobPw440!",
            passkeys = listOf(f440PkYBob)
        )
        val f440Prev = MigrationPreviewDTO(
            providerId = "cxf", detectedFormat = "FIDO CXF",
            summary = MigrationSummaryDTO(
                totalItems = 2, loginCount = 2, apiCredentialCount = 0, serverCount = 0,
                databaseCount = 0, secureNoteCount = 0, totpCount = 0, passkeyCount = 2,
                skippedCount = 0, vaultNames = listOf("Personal"), warnings = emptyList()
            ),
            items = listOf(
                MigratedVaultItemDTO(
                    sourceId = "f440-0", sourceVault = "Personal", sourceCategory = "Login",
                    itemKind = "login", title = "F440 Shared Portal",
                    domains = listOf("a.f440.example", "b.f440.example"),
                    username = "alice440", password = "", totpSecret = "",
                    notes = "Alice note on B", isFavorite = false,
                    devMeta = DevCredentialMeta(), sections = emptyList(),
                    passkeys = listOf(f440PkX, f440PkYBob.copy(userName = "alice440"))
                ),
                MigratedVaultItemDTO(
                    sourceId = "f440-1", sourceVault = "Personal", sourceCategory = "Login",
                    itemKind = "login", title = "F440 Shared Portal",
                    domains = listOf("a.f440.example"),
                    username = "alice440", password = "AliceSecret!440", totpSecret = "",
                    notes = "", isFavorite = false,
                    devMeta = DevCredentialMeta(), sections = emptyList(), passkeys = emptyList()
                )
            )
        )
        val f440Rep = controllerA.commitMigrationPreview(
            f440Prev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = defaultVaultId
        )
        assertEquals(0, f440Rep.failedCount)
        assertEquals(2, f440Rep.importedCount)
        val f440Items = controllerA.uiState.value.items.filter {
            it.resolvedDomains.contains("a.f440.example") && it.username == "alice440"
        }
        assertEquals(2, f440Items.size)
        val f440ItemA = f440Items.single { !it.isPasskeyOnly }
        assertEquals("AliceSecret!440", f440ItemA.password)
        assertFalse(f440ItemA.hasPasskeys)
        assertEquals(listOf("a.f440.example"), f440ItemA.resolvedDomains)
        val f440Passkeys = f440Items.single { it.isPasskeyOnly }
        assertEquals(
            setOf(f440PkX.credentialId, f440PkYBob.credentialId),
            f440Passkeys.resolvedPasskeys.map { it.credentialId }.toSet()
        )
        assertEquals("Alice note on B", f440Passkeys.notes)
        val f440Bob = controllerA.uiState.value.items.single { it.title == "Bob Owns Y440" }
        assertEquals(f440PkYBob.credentialId, f440Bob.resolvedPasskeys.single().credentialId)
        assertEquals("bob440", f440Bob.resolvedPasskeys.single().userName)
        assertEquals("", f440Bob.notes)

        // 2) `F443`: Two `ApiCredential` items with identical title/user/key but DIFFERENT `domains`
        //    MUST NOT collide under `skip`!
        controllerA.saveLoginItem(
            vaultId = defaultVaultId, itemKind = VaultItemKind.API_CREDENTIAL, title = "F443 API",
            domains = listOf("api-a.f443.example"), username = "AKIA443", password = "SECRET443"
        )
        val f443Prev = MigrationPreviewDTO(
            providerId = "cxf", detectedFormat = "FIDO CXF",
            summary = MigrationSummaryDTO(
                totalItems = 1, loginCount = 0, apiCredentialCount = 1, serverCount = 0,
                databaseCount = 0, secureNoteCount = 0, totpCount = 0, passkeyCount = 0,
                skippedCount = 0, vaultNames = listOf("Personal"), warnings = emptyList()
            ),
            items = listOf(
                MigratedVaultItemDTO(
                    sourceId = "f443-1", sourceVault = "Personal", sourceCategory = "API Key",
                    itemKind = "apiCredential", title = "F443 API", domains = listOf("api-b.f443.example"),
                    username = "AKIA443", password = "SECRET443", totpSecret = "", notes = "",
                    isFavorite = false, devMeta = DevCredentialMeta(), sections = emptyList(), passkeys = emptyList()
                )
            )
        )
        val f443Rep = controllerA.commitMigrationPreview(
            f443Prev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = defaultVaultId
        )
        assertEquals(1, f443Rep.importedCount)
        assertTrue(controllerA.uiState.value.items.any {
            it.resolvedItemKind == VaultItemKind.API_CREDENTIAL && it.resolvedDomains.contains("api-b.f443.example")
        })

        // 3) `F445` + `F446`: Pure-passkey Login carrying notes, favorite, AND two Address sections
        //    both with `Country: US`, followed by a password Login bringing the same passkey X -> two
        //    items; the pure-passkey Login preserves notes, favorite, AND BOTH Address `Country: US`!
        val f446PkRaw = RustCryptoCore.passkeyCreate("f446-meta.example", true)
        val f446Pk = PasskeyRecord(
            credentialId = b64Url(f446PkRaw.credentialId),
            rpId = "f446-meta.example", userHandle = "YTQ0Ng", userName = "alice446",
            privateKeyPkcs8 = b64Url(f446PkRaw.privateKeyPkcs8)
        )
        val f446Prev = MigrationPreviewDTO(
            providerId = "cxf", detectedFormat = "FIDO CXF",
            summary = MigrationSummaryDTO(
                totalItems = 2, loginCount = 2, apiCredentialCount = 0, serverCount = 0,
                databaseCount = 0, secureNoteCount = 0, totpCount = 0, passkeyCount = 2,
                skippedCount = 0, vaultNames = listOf("Personal"), warnings = emptyList()
            ),
            items = listOf(
                MigratedVaultItemDTO(
                    sourceId = "f446-0", sourceVault = "Personal", sourceCategory = "Passkey",
                    itemKind = "login", title = "F446 Deferred Meta", domains = listOf("f446-meta.example"),
                    username = "alice446", password = "", totpSecret = "",
                    notes = "Recovery hint 446", isFavorite = true,
                    devMeta = DevCredentialMeta(),
                    sections = listOf(
                        MigratedFieldSectionDTO(name = "Address", fields = listOf(
                            MigratedExtraFieldDTO(type = "text", label = "Country", value = "US")
                        )),
                        MigratedFieldSectionDTO(name = "Address 2", fields = listOf(
                            MigratedExtraFieldDTO(type = "text", label = "Country", value = "US")
                        ))
                    ),
                    passkeys = listOf(f446Pk)
                ),
                MigratedVaultItemDTO(
                    sourceId = "f446-1", sourceVault = "Personal", sourceCategory = "Login",
                    itemKind = "login", title = "F446 Password Also Has X", domains = listOf("f446-meta.example"),
                    username = "alice446", password = "Pw446Secret!", totpSecret = "",
                    notes = "", isFavorite = false,
                    devMeta = DevCredentialMeta(), sections = emptyList(), passkeys = listOf(f446Pk)
                )
            )
        )
        val f446Rep = controllerA.commitMigrationPreview(
            f446Prev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = defaultVaultId
        )
        assertEquals(0, f446Rep.failedCount)
        assertEquals(2, f446Rep.importedCount)
        val items446 = controllerA.uiState.value.items.filter { it.resolvedDomains.contains("f446-meta.example") }
        assertEquals(2, items446.size)
        val password446 = items446.single { it.title == "F446 Password Also Has X" }
        assertEquals("Pw446Secret!", password446.password)
        assertEquals(f446Pk.credentialId, password446.resolvedPasskeys.single().credentialId)
        assertEquals("", password446.notes)
        assertTrue(password446.sections.none { it.name.startsWith("Address") })
        val live446 = items446.single { it.title == "F446 Deferred Meta" }
        assertTrue(live446.isPasskeyOnly)
        assertEquals(f446Pk.credentialId, live446.resolvedPasskeys.single().credentialId)
        assertTrue(live446.isFavorite)
        assertEquals("Recovery hint 446", live446.notes)
        val addr1 = live446.sections.single { it.name == "Address" }
        val addr2 = live446.sections.single { it.name == "Address 2" }
        assertTrue(addr1.fields.any { it.label == "Country" && it.value == "US" })
        assertTrue(addr2.fields.any { it.label == "Country" && it.value == "US" })
    }

    private suspend fun verifyPasskeyMigrationRound23(controllerA: VaultController) {
        val b64Url: (ByteArray) -> String = { java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(it) }
        val defaultVaultId = controllerA.uiState.value.vaults.first().id

        // 1) `F455`: Existing Bob Login owns passkey X; `skip` batch imports (1) Alice+X (same key) with
        //    notes and (2) Alice password Login with same title/site -> Bob retains X without
        //    receiving Alice's notes, Alice's passkey Login is stored whole with X and its notes,
        //    AND Alice's password Login is NOT skipped!
        val pk455Raw = RustCryptoCore.passkeyCreate("f455-owned.example", true)
        val pk455 = PasskeyRecord(
            credentialId = b64Url(pk455Raw.credentialId),
            rpId = "f455-owned.example", userHandle = "YTQ1NQ", userName = "alice455",
            privateKeyPkcs8 = b64Url(pk455Raw.privateKeyPkcs8)
        )
        val bob455 = controllerA.saveLoginItem(
            vaultId = defaultVaultId, itemKind = VaultItemKind.LOGIN, title = "Bob F455",
            domains = listOf("f455-owned.example"), username = "bob455", password = "BobPw455!",
            notes = "Bob own note", passkeys = listOf(pk455)
        )
        val f455Prev = MigrationPreviewDTO(
            providerId = "cxf", detectedFormat = "FIDO CXF",
            summary = MigrationSummaryDTO(
                totalItems = 2, loginCount = 2, apiCredentialCount = 0, serverCount = 0,
                databaseCount = 0, secureNoteCount = 0, totpCount = 0, passkeyCount = 1,
                skippedCount = 0, vaultNames = listOf("Personal"), warnings = emptyList()
            ),
            items = listOf(
                MigratedVaultItemDTO(
                    sourceId = "f455-0", sourceVault = "Personal", sourceCategory = "Passkey",
                    itemKind = "login", title = "Shared F455 Title", domains = listOf("f455-owned.example"),
                    username = "alice455", password = "", totpSecret = "",
                    notes = "Alice recovery 455", isFavorite = false,
                    devMeta = DevCredentialMeta(), sections = emptyList(), passkeys = listOf(pk455)
                ),
                MigratedVaultItemDTO(
                    sourceId = "f455-1", sourceVault = "Personal", sourceCategory = "Login",
                    itemKind = "login", title = "Shared F455 Title", domains = listOf("f455-owned.example"),
                    username = "alice455", password = "AliceSecret455!", totpSecret = "",
                    notes = "", isFavorite = false,
                    devMeta = DevCredentialMeta(), sections = emptyList(), passkeys = emptyList()
                )
            )
        )
        val rep455 = controllerA.commitMigrationPreview(
            f455Prev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = defaultVaultId
        )
        assertEquals(0, rep455.failedCount)
        val liveBob455 = controllerA.uiState.value.items.single { it.id == bob455.id }
        assertEquals(1, liveBob455.resolvedPasskeys.size)
        assertFalse(liveBob455.notes.contains("Alice recovery 455"))
        assertTrue(controllerA.uiState.value.items.any {
            it.username == "alice455" && it.password == "AliceSecret455!" && it.resolvedDomains.contains("f455-owned.example")
        })
        assertEquals(2, rep455.importedCount)
        assertEquals("Bob own note", liveBob455.notes)
        val alicePasskey455 = controllerA.uiState.value.items.single {
            it.username == "alice455" && it.notes.contains("Alice recovery 455")
        }
        assertTrue(alicePasskey455.isPasskeyOnly)
        assertEquals(pk455.credentialId, alicePasskey455.resolvedPasskeys.single().credentialId)

        // 2) `F461`: Android CSV provider auto-detection MUST route `Title,URL,Username,Password,Notes,TOTP`
        //    (and other Apple-supported OTP column aliases) to `apple_passwords`, preserving raw
        //    password whitespace and SHA256/8-digit OTP URIs, while keeping 1Password CSV on `onepassword`!
        val appleTotpCsv = "Title,URL,Username,Password,Notes,TOTP\nBank,https://bank461.example,alice,\"  paddedPw  \",note,\"otpauth://totp/Bank:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60\"\n"
        assertEquals("apple_passwords", detectAndroidImportProvider("passwords.csv", appleTotpCsv.toByteArray()))
        val apple2faCsv = "Title,URL,Username,Password,Notes,One-Time Password\n"
        assertEquals("apple_passwords", detectAndroidImportProvider("export.csv", apple2faCsv.toByteArray()))
        val opCsv = "Title,Website,Username,Password,OTPAuth,Notes,Type,Vault\n"
        assertEquals("onepassword", detectAndroidImportProvider("1p.csv", opCsv.toByteArray()))

        // 3) `F462`: The note `"Recovery code: 123"` of the passkey Login and the note
        //    `"Recovery code: 1234"` of the later password Login each stay on their own item!
        val pk462Raw = RustCryptoCore.passkeyCreate("f462-notes.example", true)
        val pk462 = PasskeyRecord(
            credentialId = b64Url(pk462Raw.credentialId),
            rpId = "f462-notes.example", userHandle = "YTQ2Mg", userName = "alice462",
            privateKeyPkcs8 = b64Url(pk462Raw.privateKeyPkcs8)
        )
        val f462Prev = MigrationPreviewDTO(
            providerId = "cxf", detectedFormat = "FIDO CXF",
            summary = MigrationSummaryDTO(
                totalItems = 2, loginCount = 2, apiCredentialCount = 0, serverCount = 0,
                databaseCount = 0, secureNoteCount = 0, totpCount = 0, passkeyCount = 1,
                skippedCount = 0, vaultNames = listOf("Personal"), warnings = emptyList()
            ),
            items = listOf(
                MigratedVaultItemDTO(
                    sourceId = "f462-0", sourceVault = "Personal", sourceCategory = "Passkey",
                    itemKind = "login", title = "F462 Passkey", domains = listOf("f462-notes.example"),
                    username = "alice462", password = "", totpSecret = "",
                    notes = "Recovery code: 123", isFavorite = false,
                    devMeta = DevCredentialMeta(), sections = emptyList(), passkeys = listOf(pk462)
                ),
                MigratedVaultItemDTO(
                    sourceId = "f462-1", sourceVault = "Personal", sourceCategory = "Login",
                    itemKind = "login", title = "F462 Password", domains = listOf("f462-notes.example"),
                    username = "alice462", password = "Pw462!", totpSecret = "",
                    notes = "Recovery code: 1234", isFavorite = false,
                    devMeta = DevCredentialMeta(), sections = emptyList(), passkeys = emptyList()
                )
            )
        )
        val rep462 = controllerA.commitMigrationPreview(
            f462Prev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = defaultVaultId
        )
        assertEquals(0, rep462.failedCount)
        assertEquals(2, rep462.importedCount)
        val items462 = controllerA.uiState.value.items.filter { it.resolvedDomains.contains("f462-notes.example") }
        assertEquals(2, items462.size)
        assertEquals("Recovery code: 123", items462.single { it.title == "F462 Passkey" }.notes)
        assertEquals("Recovery code: 1234", items462.single { it.title == "F462 Password" }.notes)
        assertFalse(items462.single { it.title == "F462 Password" }.hasPasskeys)
    }

    private suspend fun verifyPasskeyMigrationRound25(controllerA: VaultController) {
        val b64Url: (ByteArray) -> String = { java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(it) }
        val defaultVaultId = controllerA.uiState.value.vaults.first().id

        // `F470`: Domainless mixed DTO (`username="alice470"`, `passkeys=[pk_bob(rp="f470-rp.example", userName="bob470")]`)
        // during import MUST NOT match/clobber existing `(f470-rp.example, alice470)` Login via Bob's RP!
        val aliceOrig470 = controllerA.saveLoginItem(
            vaultId = defaultVaultId, itemKind = VaultItemKind.LOGIN, title = "Alice F470 Orig",
            domains = listOf("f470-rp.example"), username = "alice470", password = "AliceOrigPw470!"
        )
        val pk470Raw = RustCryptoCore.passkeyCreate("f470-rp.example", true)
        val pk470Bob = PasskeyRecord(
            credentialId = b64Url(pk470Raw.credentialId),
            rpId = "f470-rp.example", userHandle = "YjQ3MA", userName = "bob470",
            privateKeyPkcs8 = b64Url(pk470Raw.privateKeyPkcs8)
        )
        val f470Prev = MigrationPreviewDTO(
            providerId = "cxf", detectedFormat = "FIDO CXF",
            summary = MigrationSummaryDTO(
                totalItems = 1, loginCount = 1, apiCredentialCount = 0, serverCount = 0,
                databaseCount = 0, secureNoteCount = 0, totpCount = 0, passkeyCount = 1,
                skippedCount = 0, vaultNames = listOf("Personal"), warnings = emptyList()
            ),
            items = listOf(
                MigratedVaultItemDTO(
                    sourceId = "f470-0", sourceVault = "Personal", sourceCategory = "Login",
                    itemKind = "login", title = "Domainless Mixed F470", domains = emptyList(),
                    username = "alice470", password = "AliceNew470!", totpSecret = "",
                    notes = "", isFavorite = false, devMeta = DevCredentialMeta(),
                    sections = emptyList(), passkeys = listOf(pk470Bob)
                )
            )
        )
        val rep470 = controllerA.commitMigrationPreview(
            f470Prev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = defaultVaultId
        )
        assertEquals(0, rep470.failedCount)
        val liveAlice470 = controllerA.uiState.value.items.single { it.id == aliceOrig470.id }
        assertEquals("AliceOrigPw470!", liveAlice470.password)
        assertEquals(listOf("f470-rp.example"), liveAlice470.resolvedDomains)
        assertTrue(controllerA.uiState.value.items.any { it.username == "alice470" && it.password == "AliceNew470!" })
        assertTrue(controllerA.uiState.value.items.any {
            it.resolvedPasskeys.any { p -> p.credentialId == pk470Bob.credentialId && p.userName == "bob470" }
        })
    }

    private suspend fun verifyPasskeyMigrationRound26(controllerA: VaultController) {
        val b64Url: (ByteArray) -> String = { java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(it) }
        val defaultVaultId = controllerA.uiState.value.vaults.first().id

        // 1) `F483`: Existing domainless Login carrying Alice's password + Bob's `f483.example`
        //    passkey MUST NOT be matched/overwritten by Alice's new `(f483.example, alice483)` Login!
        val bob483Raw = RustCryptoCore.passkeyCreate("f483.example", true)
        val bob483Pk = PasskeyRecord(
            credentialId = b64Url(bob483Raw.credentialId),
            rpId = "f483.example", userHandle = "YjQ4Mw", userName = "bob483",
            privateKeyPkcs8 = b64Url(bob483Raw.privateKeyPkcs8)
        )
        val aliceOrig483 = controllerA.saveLoginItem(
            vaultId = defaultVaultId, itemKind = VaultItemKind.LOGIN, title = "Alice Domainless F483",
            domains = emptyList(), username = "alice483", password = "AliceUnrelatedPw483!",
            passkeys = listOf(bob483Pk)
        )
        val aliceNew483Raw = RustCryptoCore.passkeyCreate("f483.example", true)
        val aliceNew483Pk = PasskeyRecord(
            credentialId = b64Url(aliceNew483Raw.credentialId),
            rpId = "f483.example", userHandle = "YTQ4Mw", userName = "alice483",
            privateKeyPkcs8 = b64Url(aliceNew483Raw.privateKeyPkcs8)
        )
        val f483Prev = MigrationPreviewDTO(
            providerId = "cxf", detectedFormat = "FIDO CXF",
            summary = MigrationSummaryDTO(
                totalItems = 1, loginCount = 1, passkeyCount = 1, vaultNames = listOf("Personal")
            ),
            items = listOf(
                MigratedVaultItemDTO(
                    sourceId = "f483-0", sourceVault = "Personal", sourceCategory = "Login",
                    itemKind = "login", title = "Alice Site B F483", domains = listOf("f483.example"),
                    username = "alice483", password = "AliceSiteBPw483!", passkeys = listOf(aliceNew483Pk)
                )
            )
        )
        val rep483 = controllerA.commitMigrationPreview(
            f483Prev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = defaultVaultId
        )
        assertEquals(0, rep483.failedCount)
        val liveOrig483 = controllerA.uiState.value.items.single { it.id == aliceOrig483.id }
        assertEquals("AliceUnrelatedPw483!", liveOrig483.password)
        assertTrue(controllerA.uiState.value.items.any { it.id != aliceOrig483.id && it.password == "AliceSiteBPw483!" })

        // 2) `F490`: `summary.vaultNotes` MUST populate newly created `VaultRecord.notes` in
        //    `preserveSourceVaults = true` mode (and `redactedForUI()` MUST strip `vaultNotes`)!
        val f490Prev = MigrationPreviewDTO(
            providerId = "cxf", detectedFormat = "FIDO CXF",
            summary = MigrationSummaryDTO(
                totalItems = 1, loginCount = 1,
                vaultNames = listOf("VaultNote490And"),
                vaultNotes = mapOf("VaultNote490And" to "Android vault subtitle 490")
            ),
            items = listOf(
                MigratedVaultItemDTO(
                    sourceId = "f490-0", sourceVault = "VaultNote490And", sourceCategory = "Login",
                    itemKind = "login", title = "F490 Android", domains = listOf("f490-and.example"),
                    username = "and490", password = "Pw490!"
                )
            )
        )
        assertTrue(f490Prev.redactedForUI().summary.safeVaultNotes.isEmpty())
        val rep490 = controllerA.commitMigrationPreview(
            f490Prev, dedupPolicy = "skip", preserveSourceVaults = true
        )
        assertEquals(0, rep490.failedCount)
        val v490 = controllerA.uiState.value.vaults.single { it.name == "VaultNote490And" }
        assertEquals("Android vault subtitle 490", v490.notes)

        // 3) `F492`: Apple Passwords CSV with UTF-8 BOM + leading CRLF blank lines MUST still
        //    route to `apple_passwords` instead of falling back to `onepassword`!
        val bomBlankAppleCsv = "\uFEFF\r\n\r\nTitle,URL,Username,Password,Notes,OTPAuth\r\nBank,https://bank492.example,alice,\"  pw  \",note,otpauth://totp/Bank:alice?secret=JBSWY3DPEHPK3PXP\r\n"
        assertEquals("apple_passwords", detectAndroidImportProvider("apple-blank.csv", bomBlankAppleCsv.toByteArray()))
        val leadingCrlfAppleCsv = "\r\n\nTitle,URL,Username,Password\r\nSite,https://site492.example,bob,pw\r\n"
        assertEquals("apple_passwords", detectAndroidImportProvider("apple-crlf.csv", leadingCrlfAppleCsv.toByteArray()))
    }

    private suspend fun verifyPasskeyMigrationRound27(controllerA: VaultController) {
        val b64Url: (ByteArray) -> String = { java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(it) }
        val defaultVaultId = controllerA.uiState.value.vaults.first().id

        // 1) Multi-controller `profiles.json` atomic merge (`R27 P1`): independent controller
        //    (simulating `KeyfoldPasskeyActivity`) holds an older profile list while `mainCtrl`
        //    adds a second identity; unlocking on the stale controller MUST NOT erase the new identity!
        val dirProf = Files.createTempDirectory("kf-and-r27-profiles").toFile()
        try {
            val sharedStore = InMemorySecretStore()
            val mainCtrl = VaultController(sharedStore, EncryptedVaultStorage(dirProf), deviceDisplayNameOverride = "MainActivity-R27")
            val pw1 = "r27-main-master-2026!"
            val p1 = mainCtrl.createIdentity("PersonalR27", IdentityGlyph.USER, pw1).profile
            val staleCredCtrl = VaultController(sharedStore, EncryptedVaultStorage(dirProf), deviceDisplayNameOverride = "PasskeyActivity-R27")
            assertEquals(1, staleCredCtrl.uiState.value.profiles.size)
            val p2 = mainCtrl.createIdentity("WorkR27", IdentityGlyph.WORK, "r27-work-master-2026!").profile
            assertEquals(2, mainCtrl.uiState.value.profiles.size)
            // Unlock p1 on `staleCredCtrl` (which still held only `[p1]` in memory):
            assertTrue(staleCredCtrl.unlockSelectedIdentity(pw1))
            val onDiskAfter = EncryptedVaultStorage(dirProf).loadProfiles(sharedStore)
            assertEquals(2, onDiskAfter.size)
            assertTrue(onDiskAfter.any { it.id == p1.id })
            assertTrue(
                "Unlocking stale independent controller MUST NOT drop newly created sibling identity (`R27`)",
                onDiskAfter.any { it.id == p2.id }
            )
            staleCredCtrl.lockCurrentSession()
            mainCtrl.lockCurrentSession()
        } finally {
            dirProf.deleteRecursively()
        }

        // 2) A split source leaves the existing password intact, and the split-off
        //    passkey DTO is its own item: its passkey does not land on the password Login!
        val splitOrig = controllerA.saveLoginItem(
            vaultId = defaultVaultId, itemKind = VaultItemKind.LOGIN, title = "Split R27",
            domains = listOf("a-r27.example", "b-r27.example"),
            username = "alice_split27", password = "KeepSplitPw27!"
        )
        val pk27Raw = RustCryptoCore.passkeyCreate("b-r27.example", true)
        val pk27 = PasskeyRecord(
            credentialId = b64Url(pk27Raw.credentialId),
            rpId = "b-r27.example", userHandle = "YXM", userName = "alice_split27",
            privateKeyPkcs8 = b64Url(pk27Raw.privateKeyPkcs8)
        )
        val splitPrev = MigrationPreviewDTO(
            providerId = "cxf", detectedFormat = "FIDO CXF",
            summary = MigrationSummaryDTO(totalItems = 2, loginCount = 2, passkeyCount = 1),
            items = listOf(
                MigratedVaultItemDTO(
                    sourceId = "s27-0", itemKind = "login", title = "Split R27",
                    domains = listOf("a-r27.example"), username = "alice_split27",
                    password = "", passkeys = emptyList(), sourceHadPasskeys = true
                ),
                MigratedVaultItemDTO(
                    sourceId = "s27-1", itemKind = "login", title = "B27",
                    domains = listOf("b-r27.example"), username = "alice_split27",
                    password = "", passkeys = listOf(pk27), sourceHadPasskeys = true
                )
            )
        )
        val repSplit = controllerA.commitMigrationPreview(
            splitPrev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = defaultVaultId
        )
        assertEquals(0, repSplit.failedCount)
        val liveSplit = controllerA.uiState.value.items.single { it.id == splitOrig.id }
        assertEquals(2, repSplit.importedCount)
        assertEquals("KeepSplitPw27!", liveSplit.password)
        assertEquals(listOf("a-r27.example", "b-r27.example"), liveSplit.resolvedDomains)
        assertFalse(liveSplit.hasPasskeys)
        val splitB27 = controllerA.uiState.value.items.single { it.title == "B27" }
        assertTrue(splitB27.isPasskeyOnly)
        assertEquals(pk27.credentialId, splitB27.resolvedPasskeys.single().credentialId)

        // 3) Auto-match registration MUST NOT infer RP from Bob's passkey on Alice's domainless Login!
        val bobRegRaw = RustCryptoCore.passkeyCreate("reg27-and.example", true)
        val bobRegPk = PasskeyRecord(
            credentialId = b64Url(bobRegRaw.credentialId),
            rpId = "reg27-and.example", userHandle = "Ym9i", userName = "bob_reg27",
            privateKeyPkcs8 = b64Url(bobRegRaw.privateKeyPkcs8)
        )
        val aliceDomless = controllerA.saveLoginItem(
            vaultId = defaultVaultId, itemKind = VaultItemKind.LOGIN, title = "Alice Domless Reg27",
            domains = emptyList(), username = "alice_reg27", password = "Pw27!", passkeys = listOf(bobRegPk)
        )
        val regRes = controllerA.registerPasskey(
            rpId = "reg27-and.example", originHost = "reg27-and.example", rpName = "Reg27",
            userName = "alice_reg27", userDisplayName = "Alice", userHandle = "ar27".toByteArray(),
            vaultId = defaultVaultId
        )
        assertTrue(aliceDomless.id != regRes.item.id)

        // 4) Standard `.cxf` export roundtrips `VaultRecord.notes` into `collection.subtitle`!
        val notedVault = controllerA.createVault(name = "CxfNote27And", notes = "Android CXF export note 27")
        controllerA.saveLoginItem(
            vaultId = notedVault.id, itemKind = VaultItemKind.LOGIN, title = "Note27 Item",
            domains = listOf("cxfnote27-and.example"), username = "n27", password = "pw!"
        )
        val exportedJson = controllerA.exportVaultAsCxfJson()
        val parsedBack = controllerA.parseMigrationBytes("cxf", "exp27.cxf", exportedJson.toByteArray())
        assertEquals("Android CXF export note 27", parsedBack.summary.safeVaultNotes["CxfNote27And"])
    }

    private suspend fun verifyPasskeyMigrationRound28(controllerA: VaultController) {
        // 1) `F517`: Multi-controller `profiles.json` field-level merge across `registerPasskey`:
        //    While `passkeyCtrl` stays unlocked on `p1`, `mainCtrl` edits `p1.defaultAccountIDs`
        //    AND adds sibling identity `p2`. Registering a passkey on `passkeyCtrl` MUST preserve
        //    BOTH `p1.defaultAccountIDs` AND `p2`!
        val dir28 = Files.createTempDirectory("kf-and-r28-profiles").toFile()
        try {
            val sharedStore = InMemorySecretStore()
            val mainCtrl = VaultController(sharedStore, EncryptedVaultStorage(dir28), deviceDisplayNameOverride = "MainActivity-R28")
            val pw1 = "r28-main-master-2026!"
            val p1 = mainCtrl.createIdentity("PersonalR28", IdentityGlyph.USER, pw1).profile
            val defItem = mainCtrl.saveLoginItem(
                vaultId = mainCtrl.uiState.value.vaults.first().id,
                itemKind = VaultItemKind.LOGIN,
                title = "MainDef28",
                domains = listOf("maindef28-and.example"),
                username = "alice",
                password = "pw!"
            )
            val passkeyCtrl = VaultController(sharedStore, EncryptedVaultStorage(dir28), deviceDisplayNameOverride = "PasskeyActivity-R28")
            assertTrue(passkeyCtrl.unlockSelectedIdentity(pw1))
            // MainActivity concurrently edits p1's `defaultAccountIDs` AND creates sibling identity p2:
            mainCtrl.setDefaultAccount(defItem.id, "maindef28-and.example")
            val p2 = mainCtrl.createIdentity("WorkR28", IdentityGlyph.WORK, "r28-work-master-2026!").profile
            assertEquals(2, mainCtrl.uiState.value.profiles.size)
            // PasskeyActivity registers a passkey (triggers `persistSealedUpdate -> refreshReconstructedStateIfUnlocked`):
            passkeyCtrl.registerPasskey(
                rpId = "passkey28-and.example",
                originHost = "passkey28-and.example",
                rpName = "Passkey28",
                userName = "pk_user28",
                userDisplayName = "PK User",
                userHandle = "pk28".toByteArray(),
                vaultId = passkeyCtrl.uiState.value.vaults.first().id
            )
            val onDisk = EncryptedVaultStorage(dir28).loadProfiles(sharedStore)
            assertEquals(2, onDisk.size)
            assertTrue(onDisk.any { it.id == p2.id })
            val persistedP1 = onDisk.single { it.id == p1.id }
            assertEquals(
                "registerPasskey MUST NOT clobber concurrent MainActivity defaultAccountIDs (`F517`)",
                defItem.id,
                persistedP1.defaultAccountIDs["maindef28-and.example"]
            )
            passkeyCtrl.lockCurrentSession()
            mainCtrl.lockCurrentSession()
        } finally {
            dir28.deleteRecursively()
        }

        // 2) `F519`: Content-first Apple CSV detection even when Android SAF omits DISPLAY_NAME
        //    (falling back to `"import.cxf"`) or strips `.csv` extension!
        val appleCsv28 = "Title,URL,Username,Password,Notes,OTPAuth\nSite,https://a.example/path;b.example,alice,  pw  ,,\n".toByteArray()
        val opCsv28 = "Title,Website,Username,Password,Vault\nSite,https://op.example,alice,pw,Private\n".toByteArray()
        val cxfJson28 = """{"version":{"major":1,"minor":0},"accounts":[]}""".toByteArray()
        assertEquals("apple_passwords", detectAndroidImportProvider("import.cxf", appleCsv28))
        assertEquals("apple_passwords", detectAndroidImportProvider("passwords", appleCsv28))
        assertEquals("onepassword", detectAndroidImportProvider("import.cxf", opCsv28))
        assertEquals("cxf", detectAndroidImportProvider("import.cxf", cxfJson28))

        // 3) `F523`: Standard `.cxf` export emits stable `SHA-256("keyfold-collection-id:<vaultId>")[0..<16]` collections!
        val exported28 = controllerA.exportVaultAsCxfJson()
        val root28 = com.google.gson.JsonParser.parseString(exported28).asJsonObject
        val cols28 = root28.getAsJsonArray("accounts")[0].asJsonObject.getAsJsonArray("collections")
        val targetVaultId28 = controllerA.uiState.value.vaults.first { it.name == "CxfNote27And" }.id
        val expectedDigest28 = java.security.MessageDigest.getInstance("SHA-256")
            .digest("keyfold-collection-id:$targetVaultId28".toByteArray(Charsets.UTF_8))
            .copyOf(16)
        val expectedColId28 = Base64.getUrlEncoder().withoutPadding().encodeToString(expectedDigest28)
        assertTrue(
            "Android `.cxf` export must group collections by stable vault ID (`F523`)",
            cols28.any { el -> el.asJsonObject.get("id")?.asString == expectedColId28 }
        )
    }

    private suspend fun verifyPasskeyMigrationRound29(controllerA: VaultController) {
        val defaultVaultId = controllerA.uiState.value.vaults.first().id

        // 1) `F547`: Apple CSV preceded by >2048 bytes of leading blank lines MUST still detect `apple_passwords`!
        val paddedAppleCsv = ("\n".repeat(2500) + "Title,URL,Username,Password,Notes,OTPAuth\nSite,https://pad29.example,alice,  pw  ,,\n").toByteArray()
        assertEquals("apple_passwords", detectAndroidImportProvider("import.cxf", paddedAppleCsv))

        // 2) `F535`: An uppercase `Alice_r29` DTO whose passkey names lowercase `alice_r29` is stored
        //    whole as `Alice_r29`; the passkey does not move to the existing `alice_r29` Login!
        controllerA.saveLoginItem(
            vaultId = defaultVaultId,
            itemKind = VaultItemKind.LOGIN,
            title = "Existing Lower Alice 29",
            domains = listOf("case29-and.example"),
            username = "alice_r29",
            password = "LowerPw29!"
        )
        val b64Url29: (ByteArray) -> String = { Base64.getUrlEncoder().withoutPadding().encodeToString(it) }
        val pk29Raw = RustCryptoCore.passkeyCreate("case29-and.example", true)
        val pk29 = PasskeyRecord(
            credentialId = b64Url29(pk29Raw.credentialId),
            rpId = "case29-and.example",
            userHandle = "YWxpY2U",
            userName = "alice_r29",
            privateKeyPkcs8 = b64Url29(pk29Raw.privateKeyPkcs8)
        )
        val case29Prev = MigrationPreviewDTO(
            providerId = "cxf",
            detectedFormat = "FIDO CXF",
            summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1, passkeyCount = 1),
            items = listOf(
                MigratedVaultItemDTO(
                    sourceId = "c29-and-0",
                    itemKind = "login",
                    title = "Upper Alice 29",
                    domains = listOf("case29-and.example"),
                    username = "Alice_r29",
                    password = "",
                    passkeys = listOf(pk29),
                    sourceHadPasskeys = true
                )
            )
        )
        val rep29 = controllerA.commitMigrationPreview(
            case29Prev, dedupPolicy = "skip", preserveSourceVaults = false, targetVaultId = defaultVaultId
        )
        assertEquals(0, rep29.failedCount)
        assertEquals(1, rep29.importedCount)
        val upper29 = controllerA.uiState.value.items.single { it.username == "Alice_r29" }
        assertEquals("Upper Alice 29", upper29.title)
        assertEquals(pk29.credentialId, upper29.resolvedPasskeys.single().credentialId)
        val lower29 = controllerA.uiState.value.items.single { it.title == "Existing Lower Alice 29" }
        assertEquals("LowerPw29!", lower29.password)
        assertFalse(lower29.hasPasskeys)

        // 3) `F632`: Returning to foreground after transient capture timeout MUST lock the session
        //    AND clear `isPrivacyShieldActive` so the unlock screen is usable (not trapped behind overlay)!
        controllerA.setPrivacyShield(true)
        val deadlineField = VaultController::class.java.getDeclaredField("transientAutoLockSkipDeadlineNs")
        deadlineField.isAccessible = true
        deadlineField.set(controllerA, 1L)
        controllerA.onForegroundResumeFromTransientCapture()
        assertFalse(
            "Expired transient capture MUST lock session on foreground resume (`F632`)",
            controllerA.uiState.value.isUnlocked
        )
        assertFalse(
            "Foreground resume MUST clear privacy shield after locking (`F632`)",
            controllerA.uiState.value.isPrivacyShieldActive
        )
    }

    private fun verifyPasskeyMigrationRound30() {
        // `F555`: Android Apple CSV auto-detector accepts Rust `apple_passwords` column aliases
        // (`name`, `login`, `2fa`) while keeping 1Password CSV (`website` / `vault`) routed to `onepassword`!
        val appleLogin2faCsv = "Title,URL,Login,Password,2FA\nSite,https://a30.example,alice,  pw  ,JBSWY3DPEHPK3PXP\n".toByteArray()
        val appleNameLoginCsv = "Name,URL,Login,Password,Notes,2FA\nSite,https://b30.example,bob, pw ,note,JBSWY3DPEHPK3PXP\n".toByteArray()
        val opWebsiteLoginCsv = "Name,Website,Login,Password\nSite,https://op30.example,alice,pw\n".toByteArray()
        val opVaultCsv = "Title,URL,Login,Password,Vault\nSite,https://op30v.example,alice,pw,Private\n".toByteArray()
        assertEquals("apple_passwords", detectAndroidImportProvider("import.cxf", appleLogin2faCsv))
        assertEquals("apple_passwords", detectAndroidImportProvider("passwords.csv", appleNameLoginCsv))
        assertEquals("onepassword", detectAndroidImportProvider("import.cxf", opWebsiteLoginCsv))
        assertEquals("onepassword", detectAndroidImportProvider("import.cxf", opVaultCsv))

        // `F573`: Huge scientific-notation COSE alg exponents (`1e10000000`, `-1e10000000`, `0e-10000000`)
        // MUST reject in O(1) without expanding oversized BigIntegers!
        val t0 = System.nanoTime()
        assertFalse(
            PasskeyCredentialHelpers.isEs256Supported(
                """{"pubKeyCredParams":[{"type":"public-key","alg":1e10000000},{"type":"public-key","alg":-1e10000000},{"type":"public-key","alg":0e-10000000}]}"""
            )
        )
        val elapsedMs = (System.nanoTime() - t0) / 1_000_000
        assertTrue("Huge exponent COSE alg check must stay bounded O(1), took ${elapsedMs}ms (`F573`)", elapsedMs < 500)
        assertTrue(
            PasskeyCredentialHelpers.isEs256Supported(
                """{"pubKeyCredParams":[{"type":"public-key","alg":-7.0}]}"""
            )
        )

        // `F588`: Explicit JSON `null` for `allowCredentials` / `excludeCredentials` MUST be
        // rejected as malformed (NEVER treated as omitted / unrestricted)!
        val nullAllow = PasskeyCredentialHelpers.extractCredentialIdFilter("""{"allowCredentials":null}""", "allowCredentials")
        assertTrue("allowCredentials: null must be malformed (`F588`)", nullAllow.malformed)
        val nullExclude = PasskeyCredentialHelpers.extractCredentialIdFilter("""{"excludeCredentials":null}""", "excludeCredentials")
        assertTrue("excludeCredentials: null must be malformed (`F588`)", nullExclude.malformed)
        val omittedAllow = PasskeyCredentialHelpers.extractCredentialIdFilter("""{}""", "allowCredentials")
        assertFalse("Omitted allowCredentials must stay valid", omittedAllow.malformed)
        val emptyAllow = PasskeyCredentialHelpers.extractCredentialIdFilter("""{"allowCredentials":[]}""", "allowCredentials")
        assertFalse("Empty allowCredentials array must stay valid", emptyAllow.malformed)

        // `F602`: Explicit JSON `null` for descriptor `transports` MUST be rejected as malformed!
        val nullTransports = PasskeyCredentialHelpers.extractCredentialIdFilter(
            """{"allowCredentials":[{"type":"public-key","id":"AQIDBA","transports":null}]}""",
            "allowCredentials"
        )
        assertTrue("Descriptor transports: null must be malformed (`F602`)", nullTransports.malformed)
    }

    @Test
    fun migrationCommitIsDecidedByTheCoreAndCarriedOutByTheVaultStore() = runBlocking {
        val dir = newTempDir("kf_android_core_merge")
        val controller = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dir), deviceDisplayNameOverride = "Pixel 9")
        controller.createIdentity("Core merge", IdentityGlyph.USER, "core-merge-pw-123")
        val b64Url: (ByteArray) -> String = { Base64.getUrlEncoder().withoutPadding().encodeToString(it) }
        val rawKey = RustCryptoCore.passkeyCreate("bank.merge.example", true)
        val privateKey = b64Url(rawKey.privateKeyPkcs8)

        // 1) A whole commit through the public entry point. Titles, notes and passwords hold
        //    4-byte UTF-8 (emoji, a musical clef): they must cross JNI and come back unchanged.
        val title = "\uD83D\uDD10 Bank \u94F6\u884C"
        val notes = "PIN is in the safe \uD83D\uDE00 \uD834\uDD1E"
        val password = "Pw \uD83D\uDD11 1!"
        val sourceVault = "Work \uD83D\uDCBC"
        val preview = MigrationPreviewDTO(
            providerId = "cxf", detectedFormat = "FIDO CXF",
            summary = MigrationSummaryDTO(
                totalItems = 1, loginCount = 1, totpCount = 1, passkeyCount = 1,
                vaultNames = listOf(sourceVault), vaultNotes = mapOf(sourceVault to "Team \uD83D\uDC65")
            ),
            items = listOf(
                MigratedVaultItemDTO(
                    sourceId = "core-1", sourceVault = sourceVault, sourceCategory = "Login",
                    itemKind = "login", title = title, domains = listOf("bank.merge.example"),
                    username = "alice", password = password, totpSecret = "JBSWY3DPEHPK3PXP", notes = notes,
                    isFavorite = true,
                    passkeys = listOf(
                        PasskeyRecord(
                            credentialId = b64Url(rawKey.credentialId), rpId = "bank.merge.example",
                            userHandle = "YWxpY2U", userName = "alice", privateKeyPkcs8 = privateKey
                        )
                    )
                )
            )
        )
        val report = controller.commitMigrationPreview(preview, dedupPolicy = "skip", preserveSourceVaults = true)
        assertEquals(report.errors.toString(), 0, report.failedCount)
        assertEquals(1, report.importedCount)
        assertEquals(1, report.createdVaultsCount)
        assertTrue(report.errors.isEmpty())

        val vault = controller.uiState.value.vaults.single { it.name == sourceVault }
        assertEquals("The core infers the icon from the source vault name", VaultIcon.WORK, vault.icon)
        assertEquals("Team \uD83D\uDC65", vault.notes)
        val stored = controller.uiState.value.items.single { it.username == "alice" }
        assertEquals(vault.id, stored.vaultId)
        assertEquals(title, stored.title)
        assertEquals(notes, stored.notes)
        assertEquals(password, stored.password)
        assertTrue("The favorite star must arrive with the item", stored.isFavorite)
        assertEquals("OTP", stored.primaryOTPField?.label)
        assertEquals("JBSWY3DPEHPK3PXP", stored.primaryOTPField?.value)
        // The private key is sealed with the item and never shown to the UI state.
        assertEquals("", stored.resolvedPasskeys.single().privateKeyPkcs8)
        assertEquals(privateKey, controller.rehydratePasskeys(stored).resolvedPasskeys.single().privateKeyPkcs8)

        val again = controller.commitMigrationPreview(preview, dedupPolicy = "skip", preserveSourceVaults = true)
        assertEquals(0, again.importedCount)
        assertEquals(0, again.failedCount)
        assertEquals(1, again.skippedCount)
        assertEquals(0, again.createdVaultsCount)

        // 2) The store the engine talks to, one operation at a time.
        val store = app.keyfold.android.core.VaultMergeStore(controller, controller.currentSessionEpoch())
        fun perform(op: com.google.gson.JsonObject) = store.perform(op)
        fun perform(json: String) = store.perform(com.google.gson.JsonParser.parseString(json).asJsonObject)
        val checkpoint = """{"op":"checkpoint","done":0,"total":3}"""

        val loaded = perform("""{"op":"load"}""")
        assertTrue(loaded.get("ok").asBoolean)
        val loadedItem = loaded.getAsJsonObject("state").getAsJsonArray("items")
            .map { it.asJsonObject }.single { it.get("id").asString == stored.id }
        assertEquals(stored.revisionIDBase64, loadedItem.get("revision").asString)
        assertEquals(
            "The engine compares and re-saves passkeys, so it must be given their private keys",
            privateKey,
            loadedItem.getAsJsonArray("passkeys").single().asJsonObject.get("privateKeyPkcs8").asString
        )
        assertFalse(perform(checkpoint).get("changed").asBoolean)

        // An adapter must reject an update request even if the revision is current.
        val staleWrite = com.google.gson.JsonObject().apply {
            addProperty("op", "saveItem")
            addProperty("purpose", "overwrite")
            addProperty("existingId", stored.id)
            addProperty("expectedRevision", "c3RhbGUtcmV2aXNpb24=")
            addProperty("allowDuplicateUsername", false)
            add("item", loadedItem.deepCopy().apply { addProperty("password", "must-not-be-stored") })
        }
        val staleReply = perform(staleWrite)
        assertFalse(staleReply.get("ok").asBoolean)
        assertTrue(staleReply.get("fatal").asBoolean)
        staleWrite.addProperty("expectedRevision", stored.revisionIDBase64)
        assertFalse(perform(staleWrite).get("ok").asBoolean)
        staleWrite.addProperty("purpose", "create")
        assertFalse(perform(staleWrite).get("ok").asBoolean)
        val unchanged = controller.currentActiveItemByIdForImport(stored.id)!!
        assertEquals(password, unchanged.password)
        assertEquals(stored.revisionIDBase64, unchanged.revisionIDBase64)
        assertEquals(privateKey, controller.rehydratePasskeys(unchanged).resolvedPasskeys.single().privateKeyPkcs8)
        assertFalse(perform(checkpoint).get("changed").asBoolean)

        // Anything else changing the vault is reported, once, and a fresh load settles it.
        controller.saveLoginItem(title = "Elsewhere", domain = "elsewhere.example", username = "bob", password = "pw")
        assertTrue(perform(checkpoint).get("changed").asBoolean)
        assertTrue(perform("""{"op":"load"}""").get("ok").asBoolean)
        assertFalse(perform(checkpoint).get("changed").asBoolean)
        assertEquals(password, controller.uiState.value.items.single { it.id == stored.id }.password)

        // 3) Locking ends the commit: every further operation is refused as fatal, nothing is written.
        controller.lockCurrentSession()
        val filesAfterLock = dir.walkTopDown().count { it.isFile }
        val createAfterLock = com.google.gson.JsonObject().apply {
            addProperty("op", "saveItem")
            addProperty("purpose", "create")
            addProperty("allowDuplicateUsername", false)
            add(
                "item",
                com.google.gson.JsonParser.parseString(
                    """{"vaultId":"${vault.id}","itemKind":"login","title":"Too late","domains":["late.example"],"username":"late","password":"pw","notes":"","devMeta":{},"isFavorite":false,"sections":[],"passkeys":[]}"""
                )
            )
        }
        for (refused in listOf(
            perform(checkpoint),
            perform("""{"op":"load"}"""),
            perform(createAfterLock),
            perform("""{"op":"setFavorite","itemId":"${stored.id}"}"""),
            perform("""{"op":"createVault","name":"Late","notes":"","iconKey":"folder","paletteIndex":1,"markAsDefault":false}""")
        )) {
            assertFalse(refused.get("ok").asBoolean)
            assertTrue("A lost session must stop the engine: $refused", refused.get("fatal").asBoolean)
        }
        assertEquals(filesAfterLock, dir.walkTopDown().count { it.isFile })
        val lockedReport = controller.commitMigrationPreview(preview, dedupPolicy = "skip", preserveSourceVaults = true)
        assertEquals(1, lockedReport.failedCount)
        assertEquals(0, lockedReport.importedCount)
        Unit
    }

    @Test fun userNameFoldingForJoiningANewPasskeyIsAsciiOnly() {
        // Used when a newly registered passkey looks for the login it joins: only A-Z fold.
        assertEquals("alice", app.keyfold.android.core.foldUserAscii("ALICE"))
        assertTrue(app.keyfold.android.core.sameUserIgnoringAsciiCase("Alice", "aLICE"))
        // Characters on which Unicode-aware folding and lowercasing disagree stay distinct, so
        // a passkey never joins the login of another account.
        for ((a, b) in listOf("i" to "\u0131", "I" to "\u0131", "s" to "\u017F", "k" to "\u212A", "i" to "\u0130")) {
            assertFalse("$a vs $b", app.keyfold.android.core.sameUserIgnoringAsciiCase(a, b))
            assertTrue(app.keyfold.android.core.foldUserAscii(a) != app.keyfold.android.core.foldUserAscii(b))
        }
        // Non-ASCII letters are left exactly as they are.
        assertEquals("\u00C9lodie", app.keyfold.android.core.foldUserAscii("\u00C9LODIE"))
    }

    @Test fun importWritesTheTextReturnedByCoreWithoutTrimmingItAgain() = runBlocking {
        val dir = newTempDir("kf_import_literal_text")
        val controller = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dir), deviceDisplayNameOverride = "Pixel")
        controller.createIdentity("Import", IdentityGlyph.USER, "merge-literal-text-pw")
        val input = listOf("memo\u0085", "memo", "memo\u001e")
        val preview = MigrationPreviewDTO(
            providerId = "onepassword", detectedFormat = "1pux",
            summary = MigrationSummaryDTO(totalItems = input.size),
            items = input.mapIndexed { i, text ->
                MigratedVaultItemDTO(sourceId = i.toString(), title = "Site", username = "u", password = "pw", notes = text)
            }
        )
        fun commit() = controller.commitMigrationPreview(preview, dedupPolicy = "skip", preserveSourceVaults = false)
        assertEquals(2, commit().importedCount)
        assertEquals(listOf("memo", "memo\u001e"), controller.uiState.value.items.map { it.notes }.sorted())
        assertEquals(3, commit().skippedCount)
        Unit
    }

    @Test fun untitledItemsGetANameAndUnsortedItemsGoToThePickedVault() = runBlocking {
        val dir = newTempDir("kf_android_core_merge_defaults")
        val controller = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dir), deviceDisplayNameOverride = "Pixel 9")
        controller.createIdentity("Merge defaults", IdentityGlyph.USER, "merge-defaults-pw-123")
        val picked = controller.createVault(name = "Imports")
        val preview = MigrationPreviewDTO(
            providerId = "cxf", detectedFormat = "FIDO CXF",
            summary = MigrationSummaryDTO(totalItems = 3, loginCount = 2),
            items = listOf(
                MigratedVaultItemDTO(sourceId = "a", sourceVault = "Work", title = "Sorted", domains = listOf("a.example"), username = "alice", password = "pw"),
                MigratedVaultItemDTO(sourceId = "b", title = "", domains = listOf("b.example"), username = "bob", password = "pw"),
                MigratedVaultItemDTO(sourceId = "c", itemKind = "secureNote", title = " ", notes = "remember this")
            )
        )
        val report = controller.commitMigrationPreview(
            preview, dedupPolicy = "skip", preserveSourceVaults = true, targetVaultId = picked.id
        )
        assertEquals(report.errors.toString(), 0, report.failedCount)
        assertEquals(3, report.importedCount)
        val items = controller.uiState.value.items
        val bob = items.single { it.username == "bob" }
        assertEquals("b.example", bob.title)
        assertEquals(picked.id, bob.vaultId)
        val note = items.single { it.notes == "remember this" }
        assertEquals(controller.localizedText("migrate.untitledItem"), note.title)
        assertEquals(picked.id, note.vaultId)
        assertTrue(items.single { it.username == "alice" }.vaultId != picked.id)
        Unit
    }

    @Test fun textFromTheCoreKeepsCharactersOutsideTheBasicPlane() {
        // A title with an emoji and a musical clef (4-byte UTF-8) must survive the parse call.
        val title = "\uD83D\uDD10 Bank \uD834\uDD1E"
        val csv = "Title,URL,Username,Password\n$title,https://bank.example,alice,pw\n"
        val json = RustCryptoCore.migrationParse("apple_passwords", "Passwords.csv", csv.toByteArray(Charsets.UTF_8))
        assertTrue(json, json.contains(title))
    }

    @Test fun aNewPasskeyJoinsALoginOnlyWhenTheUserNameMatchesUnderTheAsciiRule() = runBlocking {
        val dir = newTempDir("kf_android_register_fold")
        val controller = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dir), deviceDisplayNameOverride = "Pixel 9")
        controller.createIdentity("Register fold", IdentityGlyph.USER, "register-fold-pw-123")
        controller.saveLoginItem(title = "Shop", domain = "shop.example", username = "i", password = "pw-i")
        controller.saveLoginItem(title = "Shop", domain = "shop.example", username = "Bob", password = "pw-bob")
        val before = controller.uiState.value.items.size

        // Dotless `ı` is a different account from `i`: the passkey gets an item of its own.
        val other = controller.registerPasskey(
            rpId = "shop.example", userName = "\u0131", userHandle = "dotless".toByteArray(Charsets.UTF_8)
        )
        assertEquals("\u0131", other.item.username)
        assertEquals("", other.item.password)
        assertEquals(before + 1, controller.uiState.value.items.size)

        // `bob` and `Bob` differ only in ASCII case: the passkey joins the existing login.
        val same = controller.registerPasskey(
            rpId = "shop.example", userName = "bob", userHandle = "bob".toByteArray(Charsets.UTF_8)
        )
        assertEquals("Bob", same.item.username)
        assertEquals(before + 1, controller.uiState.value.items.size)
        Unit
    }

    // MARK: - An import is exclusive

    /** A preview of plain logins, one per user name. */
    private fun importPreview(vararg users: String, sourceVault: String = "") = MigrationPreviewDTO(
        providerId = "cxf", detectedFormat = "FIDO CXF",
        summary = MigrationSummaryDTO(totalItems = users.size, loginCount = users.size),
        items = users.map { user ->
            MigratedVaultItemDTO(
                sourceId = user, sourceVault = sourceVault, title = "Imported $user",
                domains = listOf("$user.example"), username = user, password = "pw-$user"
            )
        }
    )

    private fun sealedObjectCount(dir: File, controller: VaultController): Int =
        File(dir, "spaces/${controller.activeProfile!!.spaceIDString}/objects")
            .listFiles { f -> f.extension == "kfobj" }!!.size

    @Test fun whileAnImportRunsEveryOtherWriteIsRefusedAndReadsStillWork() = runBlocking {
        val dir = newTempDir("kf_android_import_exclusive")
        val secrets = InMemorySecretStore()
        val pw = "import-exclusive-pw-123"
        val controller = VaultController(secrets, EncryptedVaultStorage(dir), deviceDisplayNameOverride = "Pixel 9")
        controller.createIdentity("Exclusive", IdentityGlyph.USER, pw)
        val kept = controller.saveLoginItem(title = "Kept", domain = "kept.example", username = "kate", password = "kept-pw")
        val keptPasskey = controller.registerPasskey(
            rpId = "kept.example", userName = "kate", userHandle = "kate".toByteArray(Charsets.UTF_8)
        ).passkey
        val shelved = controller.saveLoginItem(title = "Shelved", domain = "shelved.example", username = "sam", password = "pw")
        controller.archiveItem(shelved.id)
        val binned = controller.saveLoginItem(title = "Binned", domain = "binned.example", username = "ben", password = "pw")
        controller.deleteItem(binned.id)
        val spare = controller.createVault(name = "Spare")
        // The passkey activity has a controller of its own over the same files.
        val passkeyActivity = VaultController(secrets, EncryptedVaultStorage(dir), deviceDisplayNameOverride = "Pixel 9")
        assertTrue(passkeyActivity.unlockSelectedIdentity(pw))

        fun revisions(items: List<LoginItem>) = items.map { it.id to it.revisionIDBase64 }.toSet()
        val itemsBefore = revisions(controller.uiState.value.items)
        val archivedBefore = revisions(controller.uiState.value.archivedItems)
        val deletedBefore = revisions(controller.uiState.value.deletedItems)
        val vaultsBefore = controller.uiState.value.vaults.map { Triple(it.id, it.name, it.isDefault) }.toSet()

        val preview = importPreview("alice", "bob", "carol", sourceVault = "Work")
        val problems = mutableListOf<String>()
        fun mustBeRefused(what: String, write: () -> Unit) {
            try {
                write()
                problems += "$what went through"
            } catch (e: VaultActionException) {
                if (e.kind != VaultActionException.Kind.IMPORT_IN_PROGRESS || e.message != "migrate.busy") {
                    problems += "$what: ${e.kind} ${e.message}"
                }
            } catch (e: Throwable) {
                problems += "$what: $e"
            }
        }
        fun mustWork(what: String, read: () -> Boolean) {
            if (runCatching(read).getOrDefault(false) != true) problems += "$what failed"
        }
        var attempted = false
        val handle = "h".toByteArray(Charsets.UTF_8)

        val report = controller.commitMigrationThroughCore(preview, "skip", true, null, null) { op ->
            if (op != "saveItem" || attempted) return@commitMigrationThroughCore
            attempted = true
            val objectsBefore = sealedObjectCount(dir, controller)

            mustBeRefused("new item") {
                controller.saveLoginItem(title = "Intruder", domain = "intruder.example", username = "eve", password = "pw")
            }
            mustBeRefused("edit") {
                controller.saveLoginItem(existingId = kept.id, title = "Kept", domain = "kept.example", username = "kate", password = "changed")
            }
            mustBeRefused("favorite") { controller.togglePlatformFavorite(kept.groupKey) }
            mustBeRefused("move") { controller.moveItem(kept.id, spare.id) }
            mustBeRefused("archive") { controller.archiveItem(kept.id) }
            mustBeRefused("unarchive") { controller.unarchiveItem(shelved.id) }
            mustBeRefused("delete") { controller.deleteItem(kept.id) }
            mustBeRefused("restore") { controller.restoreDeletedItem(binned.id) }
            mustBeRefused("delete for good") { controller.permanentlyDeleteItem(binned.id) }
            mustBeRefused("empty recently deleted") { controller.emptyRecentlyDeleted() }
            mustBeRefused("purge expired") {
                controller.purgeExpiredDeletedItems(nowMs = System.currentTimeMillis() + 400L * 86_400_000L)
            }
            mustBeRefused("emergency kit") { controller.saveEmergencyKitToDefaultVault() }
            mustBeRefused("create vault") { controller.createVault(name = "Intruder vault") }
            mustBeRefused("rename vault") {
                controller.updateVault(spare.id, name = "Renamed", icon = spare.icon, color = spare.color, notes = "")
            }
            mustBeRefused("set default vault") {
                controller.updateVault(spare.id, name = spare.name, icon = spare.icon, color = spare.color, notes = "", isDefault = true)
            }
            mustBeRefused("delete vault") { controller.deleteVault(spare.id, VaultDeleteStrategy.DeleteItems) }
            mustBeRefused("register passkey") {
                controller.registerPasskey(rpId = "kept.example", userName = "kira", userHandle = handle)
            }
            mustBeRefused("remove passkey") { controller.removePasskey(kept.id, "kept.example", keptPasskey.credentialId) }
            mustBeRefused("passkey activity registers") {
                passkeyActivity.registerPasskey(rpId = "elsewhere.example", userName = "zed", userHandle = handle)
            }
            controller.clearError()
            controller.triggerConcurrentConflictDemo()
            if (controller.uiState.value.lastErrorMessage?.contains("migrate.busy") != true) problems += "conflict demo went through"

            // A second import is refused with the same message and writes nothing.
            val second = controller.commitMigrationPreview(importPreview("dave"))
            if (second.importedCount != 0 || second.failedCount != 1 || second.errors != listOf("migrate.busy")) {
                problems += "second import: $second"
            }

            if (sealedObjectCount(dir, controller) != objectsBefore) problems += "a refused write reached the disk"

            // Reads are not affected.
            mustWork("lookup by domain") { controller.accounts("kept.example").single().password == "kept-pw" }
            mustWork("search") { controller.platformGroups(query = "kept").size == 1 }
            mustWork("listing") { controller.uiState.value.items.any { it.username == "alice" } }
            mustWork("passkey lookup") { controller.matchingPasskeys("kept.example").size == 1 }
            mustWork("passkey lookup from the passkey activity") { passkeyActivity.matchingPasskeys("kept.example").size == 1 }
            mustWork("passkey sign") {
                controller.signPasskeyAssertion(kept.id, keptPasskey.credentialId, "kept.example", clientDataHash = ByteArray(32))
                    .assertion.signatureDer.isNotEmpty()
            }
            mustWork("export") { controller.exportVaultAsCxfJson().contains("kept.example") }
        }

        assertTrue("The callback must have run inside the import", attempted)
        assertEquals(emptyList<String>(), problems)
        assertEquals(report.errors.toString(), 0, report.failedCount)
        assertEquals(3, report.importedCount)
        assertEquals(1, report.createdVaultsCount)

        // The vault holds what it held before plus exactly what the import wrote.
        val state = controller.uiState.value
        val imported = state.items.filter { (it.id to it.revisionIDBase64) !in itemsBefore }
        assertEquals(setOf("alice", "bob", "carol"), imported.map { it.username }.toSet())
        assertEquals(itemsBefore.size + 3, state.items.size)
        assertEquals(archivedBefore, revisions(state.archivedItems))
        assertEquals(deletedBefore, revisions(state.deletedItems))
        val vaultsAfter = state.vaults.map { Triple(it.id, it.name, it.isDefault) }.toSet()
        assertEquals(listOf("Work"), (vaultsAfter - vaultsBefore).map { it.second })
        assertEquals(vaultsBefore, vaultsAfter.filter { it.second != "Work" }.toSet())
        val keptNow = state.items.single { it.id == kept.id }
        assertEquals("kept-pw", keptNow.password)
        assertFalse(keptNow.isFavorite)

        // Once the import is over the same writes go through again, from both controllers.
        controller.saveLoginItem(existingId = kept.id, title = "Kept", domain = "kept.example", username = "kate", password = "changed")
        assertEquals("changed", controller.uiState.value.items.single { it.id == kept.id }.password)
        passkeyActivity.registerPasskey(rpId = "elsewhere.example", userName = "zed", userHandle = handle)
        assertEquals(0, controller.commitMigrationPreview(importPreview("dave")).failedCount)
        Unit
    }

    @Test fun syncWaitsForARunningImportAndCatchesUpWhenItEnds() = runBlocking {
        val dirA = newTempDir("kf_android_import_sync_a")
        val dirB = newTempDir("kf_android_import_sync_b")
        val a = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dirA), deviceDisplayNameOverride = "Importer")
        val b = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dirB), deviceDisplayNameOverride = "Peer")
        val pw = "import-and-sync-pw-123"
        val host = "127.0.0.1"
        suspend fun waitFor(what: String, check: () -> Boolean) {
            try {
                withTimeout(10_000) { while (!check()) delay(40) }
            } catch (_: kotlinx.coroutines.TimeoutCancellationException) {
                fail("Timed out waiting for: $what")
            }
        }
        fun has(device: VaultController, user: String) = device.uiState.value.items.any { it.username == user }
        try {
            a.createIdentity("Shared", IdentityGlyph.USER, pw)
            a.saveLoginItem(title = "Base", domain = "base.example", username = "base", password = "pw")
            val (portB, offer) = b.startReceivingPairing(port = 0, advertiseNsd = false)
            a.completeXWingPairingAsSender(offer, host, portB, b.uiState.value.pairingCode!!)
            assertTrue(b.unlockSelectedIdentity(pw))
            val portA = a.startLANServer(port = 0, advertiseNsd = false)
            assertTrue(b.syncWithLANPeer(host, portA).checkpointVerified)

            // 1) The peer has a change the importer has not seen when its import starts.
            b.saveLoginItem(title = "From peer", domain = "from-peer.example", username = "bea", password = "pw-b")
            val objectsA = File(dirA, "spaces/${a.activeProfile!!.spaceIDString}/objects")
            val objectsB = File(dirB, "spaces/${b.activeProfile!!.spaceIDString}/objects")
            val onlyOnPeer = objectsB.list()!!.toSet() - objectsA.list()!!.toSet()
            assertEquals(1, onlyOnPeer.size)

            val problems = mutableListOf<String>()
            val pullOutcome = java.util.concurrent.atomic.AtomicReference<Result<Boolean>?>(null)
            var pull: Thread? = null
            val report = a.commitMigrationThroughCore(importPreview("alice", "bob"), "skip", true, null, null) { op ->
                if (op != "saveItem") return@commitMigrationThroughCore
                if (pull == null) {
                    // The peer offers its record over the LAN: turned away, not stored.
                    val push = runCatching { runBlocking { b.syncWithLANPeer(host, portA) } }
                    if (push.isSuccess) problems += "the peer's sync was accepted during the import"
                    // The importer's own sync, whatever the transport, has to wait.
                    pull = thread {
                        pullOutcome.set(runCatching { runBlocking { a.syncWithLANPeer(host, portB).checkpointVerified } })
                    }
                    Thread.sleep(300)
                }
                if (pullOutcome.get() != null) problems += "the importer's sync ran during the import"
                if (objectsA.list()!!.any { it in onlyOnPeer }) problems += "a remote record was stored during the import"
                if (has(a, "bea")) problems += "a remote change was applied during the import"
            }
            assertNotNull("The callback must have run inside the import", pull)
            assertEquals(emptyList<String>(), problems)
            assertEquals(report.errors.toString(), 0, report.failedCount)
            assertEquals(2, report.importedCount)

            // The postponed sync runs by itself once the import is over; nothing is lost either way.
            pull!!.join(15_000)
            assertEquals("The waiting sync must finish after the import", true, pullOutcome.get()?.getOrThrow())
            assertTrue(has(a, "bea"))
            assertTrue(has(a, "alice") && has(a, "bob"))
            assertTrue(has(b, "alice") && has(b, "bob") && has(b, "bea"))

            // 2) With automatic LAN sync, the end of an import starts a sync even when the import
            //    itself wrote nothing. Only the importer syncs by itself here, so nothing else
            //    could bring the peer's change over.
            val verifiedBefore = a.activeProfile!!.lastPeerVerifiedAtMs
            delay(5)
            a.prepareForLANSync(MutableStateFlow(listOf(DiscoveredLanPeer(a.pairedServiceNames().single(), "Peer", host, portB))))
            waitFor("the first automatic sync") {
                a.activeProfile!!.lastPeerVerifiedAtMs.let { it != null && it != verifiedBefore }
            }
            var peerEdited = false
            val again = a.commitMigrationThroughCore(importPreview("alice", "bob"), "skip", true, null, null) { _ ->
                if (!peerEdited) {
                    peerEdited = true
                    b.saveLoginItem(title = "Late from peer", domain = "late-peer.example", username = "lea", password = "pw-l")
                }
            }
            assertTrue(peerEdited)
            assertEquals(0, again.importedCount)
            assertEquals(2, again.skippedCount)
            waitFor("the sync started by the end of the import") { has(a, "lea") }

            // 3) A sync that is already running when an import starts is let finish first; the
            //    import does not begin its operations in the middle of it.
            val reachedHub = java.util.concurrent.CountDownLatch(1)
            val hubMayAnswer = java.util.concurrent.CountDownLatch(1)
            val slowHub = object : CiphertextTransport {
                override suspend fun list(afterCursor: String?): ObjectPage {
                    reachedHub.countDown()
                    hubMayAnswer.await(10, java.util.concurrent.TimeUnit.SECONDS)
                    return ObjectPage(emptyList(), null)
                }
                override suspend fun put(obj: SealedObject) = Unit
                override suspend fun fetch(objectIdHex: String, limit: Int): ByteArray = throw TransportException("missing")
            }
            val runningSync = thread { runCatching { runBlocking { a.syncWithTransport(slowHub, SyncChannelKind.SYNOLOGY_HUB) } } }
            assertTrue(reachedHub.await(10, java.util.concurrent.TimeUnit.SECONDS))
            val operations = java.util.concurrent.atomic.AtomicInteger(0)
            val importer = thread {
                a.commitMigrationThroughCore(importPreview("erin"), "skip", true, null, null) { operations.incrementAndGet() }
            }
            Thread.sleep(250)
            assertEquals("The import must wait for the sync that is already running", 0, operations.get())
            hubMayAnswer.countDown()
            runningSync.join(15_000)
            importer.join(15_000)
            assertTrue(operations.get() > 0)
            assertTrue(has(a, "erin"))
        } finally {
            a.stopLANServer()
            b.stopLANServer()
        }
    }

    @Test fun anImportThatFailsOrIsCutShortLeavesTheVaultWritableAndLockStillEndsIt() = runBlocking {
        val dir = newTempDir("kf_android_import_release")
        val controller = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dir), deviceDisplayNameOverride = "Pixel 9")
        val pw = "import-release-pw-123"
        val otherPw = "import-release-other-pw-123"
        val first = controller.createIdentity("First", IdentityGlyph.USER, pw).profile
        val other = controller.createIdentity("Other", IdentityGlyph.USER, otherPw).profile
        controller.switchIdentity(first.id)
        assertTrue(controller.unlockSelectedIdentity(pw))
        controller.saveLoginItem(title = "Base", domain = "base.example", username = "base", password = "pw")
        fun users() = controller.uiState.value.items.map { it.username }.toSet()
        fun editWorks(tag: String) {
            controller.saveLoginItem(title = "Edit $tag", domain = "$tag.example", username = tag, password = "pw")
            assertTrue(tag in users())
        }

        // 1) The import dies on an exception: nothing stays "busy".
        val crashed = controller.commitMigrationThroughCore(importPreview("alice", "bob", "carol"), "skip", true, null, null) {
            throw IllegalStateException("boom")
        }
        assertEquals(3, crashed.failedCount)
        assertEquals(0, crashed.importedCount)
        assertEquals(1, crashed.errors.size)
        assertEquals(setOf("base"), users())
        editWorks("after-crash")

        // 2) Locking from another thread, while the import is between two writes, returns at
        //    once and ends the import. What was already written stays; the rest is not written.
        val lockReturned = java.util.concurrent.atomic.AtomicBoolean(false)
        val cutByLock = controller.commitMigrationThroughCore(importPreview("alice", "bob", "carol"), "skip", true, null, null) { op ->
            if (op == "saveItem" && !lockReturned.get()) {
                val locker = thread { controller.lockCurrentSession() }
                locker.join(5_000)
                lockReturned.set(!locker.isAlive && !controller.uiState.value.isUnlocked)
            }
        }
        assertTrue("Lock must not wait for the import", lockReturned.get())
        assertEquals(1, cutByLock.importedCount)
        assertEquals(2, cutByLock.failedCount)
        assertTrue(cutByLock.errors.isNotEmpty())
        // Locked is reported as locked, not as an import in progress.
        try {
            controller.saveLoginItem(title = "Locked", domain = "locked.example", username = "locked", password = "pw")
            fail("A locked vault must refuse the write")
        } catch (e: VaultActionException) {
            assertEquals(VaultActionException.Kind.LOCKED, e.kind)
        }
        assertTrue(controller.unlockSelectedIdentity(pw))
        assertEquals(setOf("base", "after-crash", "alice"), users())
        editWorks("after-lock")

        // 3) Switching identity ends it the same way, and neither identity is left busy.
        var switched = false
        val cutBySwitch = controller.commitMigrationThroughCore(importPreview("bob", "carol", "dave"), "skip", true, null, null) { op ->
            if (op == "saveItem" && !switched) {
                switched = true
                controller.switchIdentity(other.id)
            }
        }
        assertTrue(switched)
        assertEquals(1, cutBySwitch.importedCount)
        assertEquals(2, cutBySwitch.failedCount)
        assertEquals(other.id, controller.uiState.value.selectedProfileId)
        assertTrue(controller.unlockSelectedIdentity(otherPw))
        assertTrue(users().isEmpty())
        editWorks("on-other")
        controller.switchIdentity(first.id)
        assertTrue(controller.unlockSelectedIdentity(pw))
        assertEquals(setOf("base", "after-crash", "alice", "after-lock", "bob"), users())
        editWorks("after-switch")

        // A new import finishes what the cut ones left.
        val rest = controller.commitMigrationPreview(importPreview("alice", "bob", "carol", "dave"))
        assertEquals(rest.errors.toString(), 0, rest.failedCount)
        assertEquals(2, rest.importedCount)
        assertEquals(2, rest.skippedCount)
        Unit
    }

    @Test fun theCheckpointSeesForeignChangesAroundTheCommitsOwnWritesAndInTheVaultList() = runBlocking {
        val dir = newTempDir("kf_android_merge_checkpoint")
        val controller = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dir), deviceDisplayNameOverride = "Pixel 9")
        controller.createIdentity("Checkpoint", IdentityGlyph.USER, "synthetic-orchard-phrase")
        val vault = controller.uiState.value.vaults.single()
        // The store on its own, without an import holding the vault, so that foreign writes can land.
        val store = app.keyfold.android.core.VaultMergeStore(controller, controller.currentSessionEpoch())
        fun perform(json: String) = store.perform(com.google.gson.JsonParser.parseString(json).asJsonObject)
        fun changed() = perform("""{"op":"checkpoint","done":0,"total":3}""").get("changed").asBoolean
        fun create(user: String) = perform(
            """{"op":"saveItem","purpose":"create","allowDuplicateUsername":false,"item":{"vaultId":"${vault.id}","itemKind":"login","title":"Own $user","domains":["$user.example"],"username":"$user","password":"pw","notes":"","devMeta":{},"isFavorite":false,"sections":[],"passkeys":[]}}"""
        )

        assertTrue(perform("""{"op":"load"}""").get("ok").asBoolean)
        assertFalse(changed())

        // A foreign record lands, then the commit writes one of its own, before the next
        // checkpoint. The commit's write must not hide the foreign one.
        controller.saveLoginItem(title = "Foreign", domain = "foreign.example", username = "foreign", password = "pw")
        assertTrue(create("own1").get("ok").asBoolean)
        assertTrue("A foreign record must not hide behind the commit's own write", changed())
        assertFalse("Reported once", changed())

        // The commit's own writes alone are still not a foreign change.
        assertTrue(create("own2").get("ok").asBoolean)
        assertFalse(changed())

        // The vault list counts too: a rename, a new vault, another default.
        controller.updateVault(vault.id, name = "Renamed", icon = vault.icon, color = vault.color, notes = vault.notes)
        assertTrue("A vault rename is a foreign change", changed())
        assertFalse(changed())
        val added = controller.createVault(name = "Added")
        assertTrue("A new vault is a foreign change", changed())
        controller.updateVault(added.id, name = added.name, icon = added.icon, color = added.color, notes = added.notes, isDefault = true)
        assertTrue("Another default vault is a foreign change", changed())
        assertFalse(changed())

        // A vault the commit creates itself is not.
        assertTrue(
            perform("""{"op":"createVault","name":"Mine","notes":"","iconKey":"folder","paletteIndex":1,"markAsDefault":false}""")
                .get("ok").asBoolean
        )
        assertFalse(changed())
        // ...unless the list had already moved on underneath it.
        controller.updateVault(vault.id, name = "Renamed again", icon = vault.icon, color = vault.color, notes = vault.notes)
        assertTrue(
            perform("""{"op":"createVault","name":"Mine too","notes":"","iconKey":"folder","paletteIndex":2,"markAsDefault":false}""")
                .get("ok").asBoolean
        )
        assertTrue(changed())
        Unit
    }

    @Test fun mergeReloadRefreshesConflictMembership() = runBlocking {
        val dir = newTempDir("kf_android_merge_conflict_index")
        try {
            val controller = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dir))
            controller.createIdentity("Import", IdentityGlyph.USER, "merge-conflict-index-2026")
            for (user in listOf("first", "second")) {
                controller.saveLoginItem(title = user, domain = "$user.example", username = user, password = "example")
            }
            val store = app.keyfold.android.core.VaultMergeStore(controller, controller.currentSessionEpoch())
            fun conflictIds(): Set<String> {
                val op = com.google.gson.JsonObject().apply { addProperty("op", "load") }
                val state = store.perform(op).getAsJsonObject("state")
                return state.getAsJsonArray("items").map { it.asJsonObject }
                    .filter { it.get("inConflict").asBoolean }.map { it.get("id").asString }.toSet()
            }
            assertTrue(conflictIds().isEmpty())
            controller.triggerConcurrentConflictDemo()
            val branch = controller.uiState.value.conflicts.single()
            assertEquals(setOf(branch.id), conflictIds())
            val item = branch.branches.first()
            controller.resolveConflict(
                itemId = branch.id, title = item.title, domains = item.domains,
                username = item.username, password = item.password, notes = item.notes, sections = item.sections
            )
            assertTrue(conflictIds().isEmpty())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test fun anImportDoesNotStoreAPasskeyTheArchiveOrTheTrashHoldsUnderAnotherKey() = runBlocking {
        val dir = newTempDir("kf_android_import_set_aside")
        val controller = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dir), deviceDisplayNameOverride = "Pixel 9")
        controller.createIdentity("Set Aside", IdentityGlyph.USER, "import-set-aside-pw-123")
        val holder = controller.saveLoginItem(title = "Holder", domain = "aside.example", username = "holder", password = "holder-pw")
        val held = controller.registerPasskey(
            rpId = "aside.example", userName = "holder", userHandle = "holder".toByteArray(Charsets.UTF_8)
        ).passkey
        // A second, valid private key: the one a source file brings for the same credential id.
        controller.saveLoginItem(title = "Donor", domain = "donor.example", username = "donor", password = "donor-pw")
        controller.registerPasskey(
            rpId = "donor.example", userName = "donor", userHandle = "donor".toByteArray(Charsets.UTF_8)
        )
        val exported = controller.parseMigrationBytes(
            "cxf", "keys.cxf", controller.exportVaultAsCxfJson().toByteArray(Charsets.UTF_8)
        ).items.flatMap { it.passkeys }
        val heldKey = exported.single { it.rpId == "aside.example" }.privateKeyPkcs8
        val otherKey = exported.single { it.rpId == "donor.example" }.privateKeyPkcs8
        assertTrue(heldKey.isNotEmpty() && otherKey.isNotEmpty() && heldKey != otherKey)

        fun importIt() = controller.commitMigrationThroughCore(
            MigrationPreviewDTO(
                providerId = "cxf", detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 1, loginCount = 1, passkeyCount = 1),
                items = listOf(
                    MigratedVaultItemDTO(
                        sourceId = "incoming", title = "Incoming", domains = listOf("aside.example"), username = "holder",
                        passkeys = listOf(
                            PasskeyRecord(
                                credentialId = held.credentialId, rpId = "aside.example",
                                userHandle = held.userHandle, userName = "holder", privateKeyPkcs8 = otherKey
                            )
                        )
                    )
                )
            ),
            "keep_both", true, null, null
        )
        fun holders() = controller.uiState.value.items.count { item ->
            item.resolvedPasskeys.any { it.credentialId == held.credentialId }
        }
        fun setAside() = controller.setAsidePasskeysForMerge()

        // Archived: the passkey is no longer among the active items, and is still held.
        controller.archiveItem(holder.id)
        assertEquals(listOf(held.credentialId), setAside().map { it.credentialId })
        assertEquals("The private key is handed over, not its redacted copy", heldKey, setAside().single().privateKeyPkcs8)
        var report = importIt()
        assertEquals(report.errors.toString(), 0 to 1, report.importedCount to report.failedCount)
        assertTrue(report.errors.toString(), report.errors.any { "migrate.errPasskeyConflict" in it })
        assertEquals(0, holders())

        // In the trash, from where it can be restored: the same.
        controller.unarchiveItem(holder.id)
        assertTrue(setAside().isEmpty())
        controller.deleteItem(holder.id)
        assertEquals(listOf(held.credentialId), setAside().map { it.credentialId })
        report = importIt()
        assertEquals(report.errors.toString(), 0 to 1, report.importedCount to report.failedCount)
        assertEquals(0, holders())

        // Deleted for good: nothing holds it any more, and the incoming one is stored.
        controller.permanentlyDeleteItem(holder.id)
        assertTrue(setAside().isEmpty())
        report = importIt()
        assertEquals(report.errors.toString(), 1 to 0, report.importedCount to report.failedCount)
        assertEquals(1, holders())
        Unit
    }

    @Test
    fun partialSourceIsStoredSeparatelyOnAndroid() = kotlinx.coroutines.runBlocking {
        val dir = java.nio.file.Files.createTempDirectory("kf-android-a3-damaged").toFile()
        try {
            val controller = VaultController(
                InMemorySecretStore(),
                EncryptedVaultStorage(dir),
                deviceDisplayNameOverride = "Android Test"
            )
            controller.createIdentity("DamagedGuard", IdentityGlyph.SHIELD, "a3-android-master-2026!")
            val existing = controller.saveLoginItem(
                title = "Healthy Login",
                domain = "a3.example",
                username = "alice",
                password = "HealthyPw!1"
            )
            val cxf = """{"version":{"major":1,"minor":0},"accounts":[{"id":"a3","items":[{"id":"i3","title":"Healthy Login","scope":{"urls":["https://a3.example"]},"credentials":[{"type":"basic-auth","username":"alice","password":"PartialPw!2"},{"type":"api-key","username":"bad-api-user","key":{"fieldType":"concealed-string","value":["corrupt"]}}]}]}]}"""
            val preview = controller.parseMigrationBytes("cxf", "damaged.cxf", cxf.toByteArray())
            assertTrue(preview.items.single().hasDamagedCredentials)
            val rep = controller.commitMigrationPreview(preview, "skip", false, existing.vaultId, null)
            assertEquals(0, rep.failedCount)
            assertEquals(1, rep.importedCount)
            val kept = controller.uiState.value.items.single { it.id == existing.id }
            assertEquals("HealthyPw!1", kept.password)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun matchingPasskeysNormalizesTrailingDotRpIdOnAndroid() = kotlinx.coroutines.runBlocking {
        // `F881`: Android passkey candidate lookup & selection RP resolution MUST normalize
        // through core `passkeyValidateRpId` so trailing-dot FQDNs match registered passkeys!
        val dir = java.nio.file.Files.createTempDirectory("kf-android-r52-rpid").toFile()
        try {
            val controller = VaultController(
                InMemorySecretStore(),
                EncryptedVaultStorage(dir),
                deviceDisplayNameOverride = "Android R52 Test"
            )
            controller.createIdentity("R52Rp", IdentityGlyph.SHIELD, "r52-android-master-2026!")
            val reg = controller.registerPasskey(
                rpId = "login.r52.example.",
                originHost = "login.r52.example.",
                rpName = "R52",
                userName = "alice",
                userDisplayName = "Alice",
                userHandle = "alice".toByteArray(),
                origin = "https://login.r52.example."
            )
            assertEquals("login.r52.example", reg.passkey.rpId)
            assertEquals(
                "login.r52.example",
                app.keyfold.android.core.PasskeyCredentialHelpers.resolveSelectionRpId(
                    packageName = "com.native.app",
                    certFingerprintsUpper = emptySet(),
                    rawOrigin = null,
                    requestRpId = "Login.R52.Example."
                )
            )
            assertEquals(1, controller.matchingPasskeys("login.r52.example").size)
            assertEquals(1, controller.matchingPasskeys("login.r52.example.").size)
            assertEquals(1, controller.matchingPasskeys("LOGIN.R52.EXAMPLE.").size)
            assertTrue(controller.matchingPasskeys("https://evil.example").isEmpty())
            // `F902`: Non-ASCII Kelvin sign (`K`, U+212A) MUST be rejected by core before any Unicode `.lowercase()`!
            assertEquals(
                "",
                app.keyfold.android.core.PasskeyCredentialHelpers.resolveSelectionRpId(
                    packageName = "com.native.app",
                    certFingerprintsUpper = emptySet(),
                    rawOrigin = null,
                    requestRpId = "\u212A.example"
                )
            )
            assertTrue(controller.matchingPasskeys("\u212A.example").isEmpty())
            assertTrue(runCatching { RustCryptoCore.passkeyValidateRpId("\u212A.example", "\u212A.example") }.isFailure)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun midImportLockAndSwitchRetainPendingSyncCountsAndBatchIndexScales() = kotlinx.coroutines.runBlocking {
        // `F926` + `F927`: Mid-import lock/switch retains pending Hub version counts on the
        // original profile. Each account keeps its own favorite state.
        val dir = java.nio.file.Files.createTempDirectory("kf-android-r56-sync-batch").toFile()
        try {
            val controller = VaultController(
                InMemorySecretStore(),
                EncryptedVaultStorage(dir),
                deviceDisplayNameOverride = "Android R56"
            )
            val pw1 = "synthetic-r56-phrase-1!"
            val pw2 = "synthetic-r56-phrase-2!"
            val p1 = controller.createIdentity("Primary56", IdentityGlyph.SHIELD, pw1).profile
            controller.initiateSynologyBinding("https://nas.home.arpa:8443")
            controller.approveSynologyBinding()
            val p2 = controller.createIdentity("Other56", IdentityGlyph.USER, pw2).profile
            controller.initiateSynologyBinding("https://nas2.home.arpa:8443")
            controller.approveSynologyBinding()
            controller.switchIdentity(p1.id)
            assertTrue(controller.unlockSelectedIdentity(pw1))

            fun makePreview(count: Int, prefix: String, favoriteFirst: Boolean = false): MigrationPreviewDTO {
                val items = (0 until count).map { idx ->
                    MigratedVaultItemDTO(
                        sourceId = "$prefix-$idx",
                        sourceVault = "",
                        sourceCategory = "Login",
                        itemKind = "login",
                        title = "$prefix $idx",
                        domains = listOf("$prefix-$idx.example"),
                        username = "user$idx",
                        password = "pw-$idx",
                        totpSecret = "",
                        notes = "",
                        isFavorite = favoriteFirst && idx == 0,
                        devMeta = DevCredentialMeta(),
                        sections = emptyList(),
                        passkeys = emptyList()
                    )
                }
                return MigrationPreviewDTO(
                    providerId = "cxf",
                    detectedFormat = "fido_cxf_v1",
                    summary = MigrationSummaryDTO(
                        totalItems = count,
                        loginCount = count,
                        apiCredentialCount = 0,
                        serverCount = 0,
                        databaseCount = 0,
                        secureNoteCount = 0,
                        totpCount = 0,
                        passkeyCount = 0,
                        skippedCount = 0,
                        vaultNames = emptyList(),
                        warnings = emptyList()
                    ),
                    items = items
                )
            }

            // Interrupt just the final inventory read, after both encrypted saves.
            val initial = controller.activeProfile!!.pendingHubCount
            val objects = java.io.File(dir, "spaces/${p1.spaceIDString}/objects")
            val held = java.io.File(dir, "held-objects")
            var savedItems = 0
            val failedRefresh = controller.commitMigrationThroughCore(makePreview(2, "written"), "skip", false, null, null) { op ->
                if (op == "saveItem" && ++savedItems == 2) {
                    check(objects.renameTo(held))
                    check(objects.createNewFile())
                }
            }
            check(objects.delete() && held.renameTo(objects))
            assertEquals(2, failedRefresh.importedCount)
            assertTrue(failedRefresh.refreshFailed && failedRefresh.errors.isNotEmpty())
            assertEquals(0, failedRefresh.failedCount)
            assertFalse(controller.uiState.value.isImportInProgress)
            assertEquals(initial + 2, controller.activeProfile!!.pendingHubCount)
            controller.lockCurrentSession()
            assertTrue(controller.unlockSelectedIdentity(pw1))
            assertEquals(2, controller.uiState.value.items.count { it.title.startsWith("written ") })
            assertEquals(initial + 2, controller.activeProfile!!.pendingHubCount)
            val healthy = controller.commitMigrationThroughCore(makePreview(1, "fresh"), "skip", false, null, null)
            assertEquals(1, healthy.importedCount)
            assertTrue(healthy.errors.isEmpty() && !healthy.refreshFailed)
            assertEquals(initial + 3, controller.activeProfile!!.pendingHubCount)

            // Missing parent of an existing revision during an insert must report refreshFailed.
            val targetItem = controller.saveLoginItem(
                title = "TargetParent",
                domain = "target-parent.example",
                username = "alice",
                password = "old-password"
            )
            controller.saveLoginItem(
                existingId = targetItem.id, title = "TargetParent", domain = "target-parent.example",
                username = "alice", password = "edited-password"
            )
            val beforeMissingParentHub = controller.activeProfile!!.pendingHubCount
            val parentFile = java.io.File(objects, "${targetItem.objectIDHex}.kfobj")
            val heldParentFile = java.io.File(dir, "held-parent.kfobj")
            assertTrue(parentFile.exists())
            val independentPreview = MigrationPreviewDTO(
                providerId = "cxf",
                detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(
                    totalItems = 1, loginCount = 1, apiCredentialCount = 0, serverCount = 0,
                    databaseCount = 0, secureNoteCount = 0, totpCount = 0, passkeyCount = 0,
                    skippedCount = 0, vaultNames = emptyList(), warnings = emptyList()
                ),
                items = listOf(
                    MigratedVaultItemDTO(
                        sourceId = "target-insert",
                        sourceVault = "",
                        sourceCategory = "Login",
                        itemKind = "login",
                        title = "TargetParent",
                        domains = listOf("target-parent.example"),
                        username = "alice",
                        password = "new-password",
                        totpSecret = "",
                        notes = "",
                        isFavorite = false,
                        devMeta = DevCredentialMeta(),
                        sections = emptyList(),
                        passkeys = emptyList()
                    )
                )
            )
            val missingParentReport = controller.commitMigrationThroughCore(independentPreview, "skip", false, null, null) { op ->
                if (op == "saveItem" && parentFile.exists()) {
                    check(parentFile.renameTo(heldParentFile))
                }
            }
            assertEquals(1, missingParentReport.importedCount)
            assertEquals(0, missingParentReport.failedCount)
            assertTrue("missing parent during final rebuild must report refreshFailed (F1153)", missingParentReport.refreshFailed)
            assertTrue(missingParentReport.errors.isNotEmpty())
            assertEquals(beforeMissingParentHub + 1, controller.activeProfile!!.pendingHubCount)
            assertNotNull(controller.activeProfile!!.missingParentHex)
            check(heldParentFile.renameTo(parentFile))
            controller.lockCurrentSession()
            assertTrue(controller.unlockSelectedIdentity(pw1))
            assertNull(controller.activeProfile!!.missingParentHex)
            assertEquals("edited-password", controller.uiState.value.items.single { it.id == targetItem.id }.password)
            assertTrue(controller.uiState.value.items.any { it.id != targetItem.id && it.password == "new-password" })

            // Another unreadable inventory member must not hide the new vault's version.
            val beforeCreate = controller.activeProfile!!.pendingHubCount
            val broken = java.io.File(objects, "unreadable.kfobj").toPath()
            val epoch = controller.currentSessionEpoch()
            val token = controller.beginImport(epoch)
            try {
                java.nio.file.Files.createSymbolicLink(broken, objects.toPath().resolve("missing"))
                val creation = runCatching {
                    controller.createVault(name = "Written", expectedSessionEpoch = epoch, importToken = token)
                }
                assertTrue(creation.isFailure)
            } finally {
                java.nio.file.Files.deleteIfExists(broken)
                controller.endImport(token)
            }
            controller.lockCurrentSession()
            assertTrue(controller.unlockSelectedIdentity(pw1))
            assertTrue(controller.uiState.value.vaults.any { it.name == "Written" })
            assertEquals(beforeCreate + 1, controller.activeProfile!!.pendingHubCount)
            controller.createVault(name = "Healthy")
            assertEquals(beforeCreate + 2, controller.activeProfile!!.pendingHubCount)

            // 1) Mid-import lock after 1 write preserves pendingHubCount on p1 (`F926`).
            val beforeLockPending = controller.activeProfile!!.pendingHubCount
            var lockedOnce = false
            val lockReport = controller.commitMigrationThroughCore(makePreview(3, "lock56"), "skip", false, null, null) { op ->
                if (op == "saveItem" && !lockedOnce) {
                    lockedOnce = true
                    controller.lockCurrentSession()
                }
            }
            assertEquals(1, lockReport.importedCount)
            assertEquals(
                beforeLockPending + 1,
                controller.uiState.value.profiles.first { it.id == p1.id }.pendingHubCount
            )

            // 2) Mid-import identity switch after 1 write credits p1 only, not p2 (`F926`).
            assertTrue(controller.unlockSelectedIdentity(pw1))
            val beforeSwitchP1 = controller.uiState.value.profiles.first { it.id == p1.id }.pendingHubCount
            val beforeSwitchP2 = controller.uiState.value.profiles.first { it.id == p2.id }.pendingHubCount
            var switchedOnce = false
            val switchReport = controller.commitMigrationThroughCore(makePreview(3, "sw56"), "skip", false, null, null) { op ->
                if (op == "saveItem" && !switchedOnce) {
                    switchedOnce = true
                    controller.switchIdentity(p2.id)
                }
            }
            assertEquals(1, switchReport.importedCount)
            assertEquals(
                beforeSwitchP1 + 1,
                controller.uiState.value.profiles.first { it.id == p1.id }.pendingHubCount
            )
            assertEquals(
                beforeSwitchP2,
                controller.uiState.value.profiles.first { it.id == p2.id }.pendingHubCount
            )

            // 3) A large batch preserves per-item favorites.
            controller.switchIdentity(p1.id)
            assertTrue(controller.unlockSelectedIdentity(pw1))
            controller.saveLoginItem(
                title = "Starred Site",
                domain = "starred56.example",
                username = "owner",
                password = "pw",
                isFavoriteOverride = true
            )
            val batchItems = mutableListOf(
                MigratedVaultItemDTO(
                    sourceId = "inherit-fav",
                    sourceVault = "",
                    sourceCategory = "Login",
                    itemKind = "login",
                    title = "Starred Site 2",
                    domains = listOf("starred56.example"),
                    username = "second",
                    password = "pw2",
                    totpSecret = "",
                    notes = "",
                    isFavorite = false,
                    devMeta = DevCredentialMeta(),
                    sections = emptyList(),
                    passkeys = emptyList()
                )
            )
            for (idx in 0 until 120) {
                batchItems.add(
                    MigratedVaultItemDTO(
                        sourceId = "scale-$idx",
                        sourceVault = "",
                        sourceCategory = "Login",
                        itemKind = "login",
                        title = "Scale $idx",
                        domains = listOf("scale-$idx.example"),
                        username = "u$idx",
                        password = "pw-$idx",
                        totpSecret = "",
                        notes = "",
                        isFavorite = false,
                        devMeta = DevCredentialMeta(),
                        sections = emptyList(),
                        passkeys = emptyList()
                    )
                )
            }
            val batchPreview = MigrationPreviewDTO(
                providerId = "cxf",
                detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(
                    totalItems = batchItems.size,
                    loginCount = batchItems.size,
                    apiCredentialCount = 0,
                    serverCount = 0,
                    databaseCount = 0,
                    secureNoteCount = 0,
                    totpCount = 0,
                    passkeyCount = 0,
                    skippedCount = 0,
                    vaultNames = emptyList(),
                    warnings = emptyList()
                ),
                items = batchItems
            )
            val batchRep = controller.commitMigrationPreview(batchPreview, "skip", false, null, null)
            assertEquals(batchRep.errors.toString(), 0, batchRep.failedCount)
            assertEquals(batchItems.size, batchRep.importedCount)
            val secondAccount = controller.uiState.value.items.single { it.username == "second" && it.domain == "starred56.example" }
            assertFalse(secondAccount.isFavorite)

            // 4) A more recently used account must not supply a star either.
            controller.saveLoginItem(
                title = "Old Unstarred Site",
                domain = "fav935.example",
                username = "old_unstarred",
                password = "pw1",
                isFavoriteOverride = false
            )
            Thread.sleep(5)
            val f935Preview = MigrationPreviewDTO(
                providerId = "cxf",
                detectedFormat = "fido_cxf_v1",
                summary = MigrationSummaryDTO(totalItems = 2, loginCount = 2),
                items = listOf(
                    MigratedVaultItemDTO(
                        sourceId = "f935-starred",
                        sourceVault = "",
                        sourceCategory = "Login",
                        itemKind = "login",
                        title = "Newer Starred",
                        domains = listOf("fav935.example"),
                        username = "newer_starred",
                        password = "pw2",
                        totpSecret = "",
                        notes = "",
                        isFavorite = true,
                        devMeta = DevCredentialMeta(),
                        sections = emptyList(),
                        passkeys = emptyList()
                    ),
                    MigratedVaultItemDTO(
                        sourceId = "f935-third",
                        sourceVault = "",
                        sourceCategory = "Login",
                        itemKind = "login",
                        title = "Third Inherit",
                        domains = listOf("fav935.example"),
                        username = "third_inherit",
                        password = "pw3",
                        totpSecret = "",
                        notes = "",
                        isFavorite = false,
                        devMeta = DevCredentialMeta(),
                        sections = emptyList(),
                        passkeys = emptyList()
                    )
                )
            )
            val f935Rep = controller.commitMigrationPreview(f935Preview, "skip", false, null, null)
            assertEquals(f935Rep.errors.toString(), 0, f935Rep.failedCount)
            assertEquals(2, f935Rep.importedCount)
            val thirdItem = controller.uiState.value.items.single { it.username == "third_inherit" && it.domain == "fav935.example" }
            assertFalse(thirdItem.isFavorite)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun passkeyCreationDeliveryAndStopHaveOneCommitOrder() = runBlocking {
        val dir = newTempDir("kf-passkey-creation-stop")
        try {
            val vault = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dir))
            val password = "passkey-android-test-2026!"
            vault.createIdentity("Vault", IdentityGlyph.USER, password)
            val delivery = PasskeyCreationDelivery(vault)
            val epoch = vault.currentSessionEpoch()
            val committed = java.util.concurrent.CountDownLatch(1)
            val stopping = java.util.concurrent.CountDownLatch(1)
            val worker = thread {
                delivery.commit(epoch) {
                    val result = vault.registerPasskey(
                        "site.example", userName = "alice", userHandle = "alice".toByteArray(), expectedSessionEpoch = epoch
                    )
                    committed.countDown()
                    check(stopping.await(10, java.util.concurrent.TimeUnit.SECONDS))
                    result.passkey.credentialId
                }
            }
            assertTrue(committed.await(10, java.util.concurrent.TimeUnit.SECONDS))
            val delivered = mutableListOf<String>()
            stopping.countDown()
            assertTrue(delivery.finish(stopping = true) {
                assertTrue(vault.uiState.value.isUnlocked)
                delivered.add(it)
            })
            worker.join()
            assertFalse(vault.uiState.value.isUnlocked)
            assertFalse(delivery.finish(stopping = false) { error("duplicate response") })
            assertTrue(vault.unlockSelectedIdentity(password))
            assertEquals(vault.matchingPasskeys("site.example").single().second.credentialId, delivered.single())

            // If stopping wins, no write can start, even after unlocking again.
            val nextEpoch = vault.currentSessionEpoch()
            assertFalse(delivery.finish(stopping = true) { error("nothing was saved") })
            assertTrue(vault.unlockSelectedIdentity(password))
            val stale = runCatching { delivery.commit(nextEpoch) { error("stale write started") } }
            assertTrue(stale.exceptionOrNull() is kotlinx.coroutines.CancellationException)

            val (item, key) = vault.matchingPasskeys("site.example").single()
            val staleAssertion = runCatching {
                vault.signPasskeyAssertion(
                    item.id, key.credentialId, "site.example", clientDataHash = ByteArray(32),
                    expectedSessionEpoch = nextEpoch
                )
            }
            assertTrue(staleAssertion.exceptionOrNull() is kotlinx.coroutines.CancellationException)
            val current = vault.signPasskeyAssertion(
                item.id, key.credentialId, "site.example", clientDataHash = ByteArray(32),
                expectedSessionEpoch = vault.currentSessionEpoch()
            )
            assertEquals(key.credentialId, current.passkey.credentialId)
            delivery.commit(vault.currentSessionEpoch()) { "pending" }
            vault.lockCurrentSession()
            assertFalse(delivery.finish(stopping = false) { error("result from locked session") })
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun passkeyWorkUsesIoAndDropsResultsWhenTheSessionCloses() = runBlocking {
        val dir = newTempDir("kf-passkey-io")
        try {
            val vault = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dir))
            vault.createIdentity("Vault", IdentityGlyph.USER, "passkey-android-test-2026!")
            val epoch = vault.currentSessionEpoch()
            val caller = Thread.currentThread()
            val worker = vault.withPasskeySessionIO(epoch) {
                matchingPasskeys("site.example")
                Thread.currentThread()
            }
            assertTrue(worker !== caller)
            val late = runCatching {
                vault.withPasskeySessionIO(epoch) {
                    lockCurrentSession()
                    "stale"
                }
            }
            assertTrue(late.exceptionOrNull() is kotlinx.coroutines.CancellationException)
            val stale = runCatching { vault.withPasskeySessionIO(epoch) { error("stale operation started") } }
            assertTrue(stale.exceptionOrNull() is kotlinx.coroutines.CancellationException)
            assertTrue(vault.unlockSelectedIdentity("passkey-android-test-2026!"))
            val failedLate = runCatching {
                vault.withPasskeySessionIO<Unit>(vault.currentSessionEpoch()) {
                    lockCurrentSession()
                    throw java.io.IOException()
                }
            }
            assertTrue(failedLate.exceptionOrNull() is kotlinx.coroutines.CancellationException)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun passkeyFinalRefreshReportsUnreadableRecordsAndAllowsRetry() = runBlocking {
        val dir = newTempDir("kf-passkey-final-refresh")
        try {
            val store = InMemorySecretStore()
            val vault = VaultController(store, EncryptedVaultStorage(dir))
            vault.createIdentity("Vault", IdentityGlyph.USER, "passkey-android-test-2026!")
            val rp = "login.example"
            val selected = vault.registerPasskey(rp, userName = "user", userHandle = "user".toByteArray())
            val epoch = vault.currentSessionEpoch()
            val objects = File(dir, "spaces/" + vault.activeProfile!!.spaceIDString + "/objects")
            val unreadable = File(objects, "a".repeat(64) + ".kfobj")
            val valid = File(objects, selected.item.objectIDHex + ".kfobj").readBytes()
            for (data in listOf(byteArrayOf(1, 2, 3), valid)) {
                assertEquals(1, vault.loadPasskeyCandidates(rp).getOrThrow().size)
                unreadable.writeBytes(data)
                val error = runCatching {
                    vault.withPasskeySessionIO(epoch) {
                        signPasskeyAssertion(selected.item.id, selected.passkey.credentialId, rp, clientDataHash = ByteArray(32))
                    }
                }.exceptionOrNull()
                assertEquals("passkey.errVaultStorage", PasskeyCredentialHelpers.failureReasonLocaleKey(requireNotNull(error), false))
                assertTrue(vault.loadPasskeyCandidates(rp).isFailure)
                assertTrue(unreadable.delete())
                assertEquals(1, vault.loadPasskeyCandidates(rp).getOrThrow().size)
            }
            assertEquals("passkey.errAssertionFailed", PasskeyCredentialHelpers.failureReasonLocaleKey(
                KeyfoldCryptoException(app.keyfold.android.core.KF_ERR_MALFORMED_ENCODING), false
            ))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun passkeyPickerReplacesADeletedPreselectionWithinTheAllowedAccounts() = runBlocking {
        val dir = newTempDir("kf-passkey-preselection")
        try {
            val store = InMemorySecretStore()
            val main = VaultController(store, EncryptedVaultStorage(dir))
            val password = "passkey-android-test-2026!"
            main.createIdentity("Vault", IdentityGlyph.USER, password)
            val rp = "login.example"
            fun register(name: String) = main.registerPasskey(
                rp, userName = name, userHandle = name.toByteArray(), vaultId = main.uiState.value.vaults.first().id
            )
            val first = register("alice")
            val second = register("bob")
            register("outside-filter")
            val picker = VaultController(store, EncryptedVaultStorage(dir))
            assertTrue(picker.unlockSelectedIdentity(password))
            val epoch = picker.currentSessionEpoch()
            val selected = first.passkey.credentialId
            val allowed = listOf(selected, second.passkey.credentialId)
            suspend fun choices(ids: List<String>) = picker.withPasskeySessionIO(epoch) {
                loadPasskeyCandidates(rp, ids, true, first.item.id, selected).getOrThrow().map { it.second.credentialId }
            }
            val before = picker.uiState.value.items
            assertEquals(listOf(selected), choices(allowed))
            main.removePasskey(first.item.id, rp, selected)
            val error = runCatching {
                picker.withPasskeySessionIO(epoch) {
                    signPasskeyAssertion(first.item.id, selected, rp, clientDataHash = ByteArray(32))
                }
            }.exceptionOrNull()
            assertEquals(KF_ERR_SCOPE_MISMATCH, (error as? KeyfoldCryptoException)?.code)
            assertTrue(before != picker.uiState.value.items)
            assertEquals(listOf(second.passkey.credentialId), choices(allowed))
            assertTrue(choices(listOf(selected)).isEmpty())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun pickedFileDistinguishesSizeReadAndParseFailures() {
        val bytes = "content".toByteArray()
        assertTrue(bytes.contentEquals(readPickedMigrationFile(bytes.inputStream())))
        fun readFailure(stream: java.io.InputStream?) = pickedFileFailureKey(
            requireNotNull(runCatching { readPickedMigrationFile(stream) }.exceptionOrNull())
        )
        assertEquals("migrate.errFileRead", readFailure(null))
        assertEquals("migrate.errFileRead", readFailure(object : java.io.InputStream() {
            override fun read(): Int = throw java.io.IOException()
        }))
        assertEquals("migrate.errFileRead", pickedFileFailureKey(SecurityException()))
        val large = ByteArray(PICKED_FILE_MAX_MIB * 1024 * 1024 + 1)
        assertEquals("migrate.errFileTooLarge", readFailure(large.inputStream()))
        assertEquals("migrate.errFileImport", pickedFileFailureKey(KeyfoldCryptoException(
            app.keyfold.android.core.KF_ERR_MALFORMED_ENCODING
        )))
    }

    @Test
    fun databaseImportStoresUnresolvedAddressesWithoutCreatingAConnection() = runBlocking {
        val dir = newTempDir("kf-database-unresolved")
        try {
            val vault = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dir))
            vault.createIdentity("Vault", IdentityGlyph.USER, "passkey-android-test-2026!")
            assertTrue(runCatching {
                vault.saveLoginItem(itemKind = VaultItemKind.DATABASE, title = "DB", username = "dba", password = "pw")
            }.isFailure)
            val source = """[{"id":"db","category":"DATABASE","title":"DB","urls":[{"href":"postgresql://prod.example/orders"}],
                "fields":[{"id":"database","type":"STRING","value":"Orders"},{"id":"port","type":"STRING","value":"6432"},{"id":"database_type","type":"STRING","value":"PostgreSQL"}]}]"""
            val preview = vault.parseMigrationBytes("onepassword", "db.json", source.toByteArray())
            val report = vault.commitMigrationPreview(preview, preserveSourceVaults = false)
            assertEquals(report.errors.toString(), 1, report.importedCount)
            val item = vault.uiState.value.items.single { it.title == "DB" }
            assertTrue(item.resolvedDevMeta.host.isEmpty())
            assertNull(item.quickCopySnippet)
            val edited = vault.saveLoginItem(
                existingId = item.id, itemKind = VaultItemKind.DATABASE, title = item.title,
                username = item.username, password = "new-password", notes = "edited",
                devMeta = item.resolvedDevMeta, sections = item.sections
            )
            assertEquals("edited", edited.notes)
            assertTrue(edited.resolvedDevMeta.host.isEmpty())
            assertTrue(edited.sections.orEmpty().flatMap { it.fields }.any { it.value == "postgresql://prod.example/orders" })
            val restored = vault.parseMigrationBytes("cxf", "db.cxf", vault.exportVaultAsCxfJson().toByteArray())
            assertTrue(restored.items.flatMap { it.sections }.flatMap { it.fields }.any {
                it.value == "postgresql://prod.example/orders" && it.retainedRole == "database"
            })
            for (address in listOf("/invalid", "db.example:70000")) {
                val error = runCatching {
                    edited.resolvedDevMeta.applyingDatabaseAddress(address, currentUsername = "", currentPassword = "")
                }.exceptionOrNull() as VaultActionException
                assertEquals(VaultActionException.Kind.INVALID_DATABASE_ADDRESS, error.kind)
                assertEquals("editor.invalidDatabaseAddress", error.message)
            }
            val relative = edited.resolvedDevMeta.applyingDatabaseAddress(
                "//db.example:6432/Sales%20Europe", currentUsername = "", currentPassword = ""
            ).first
            assertEquals("Sales Europe", relative.databaseName)
            assertEquals("db.example:6432/Sales%20Europe", relative.formattedDatabaseAddress)
            val old = vault.saveLoginItem(
                itemKind = VaultItemKind.DATABASE, title = "Legacy", username = "", password = "",
                devMeta = DevCredentialMeta(host = "mysql://db.example:3307/Orders", dbEngine = "PostgreSQL", databaseName = "Billing")
            )
            val saved = vault.saveLoginItem(
                existingId = old.id, itemKind = VaultItemKind.DATABASE, title = old.title, username = "", password = "", devMeta = relative
            )
            assertTrue(saved.sections.orEmpty().flatMap { it.fields }.any { it.type == ExtraFieldType.URL && it.value == old.resolvedDevMeta.host })
            val afterEdit = vault.parseMigrationBytes("cxf", "edited.cxf", vault.exportVaultAsCxfJson().toByteArray())
            assertTrue(afterEdit.items.flatMap { it.sections }.flatMap { it.fields }.any {
                it.value == old.resolvedDevMeta.host && it.retainedRole == "database"
            })
            assertEquals("db.example:6432/Sales%20Europe", saved.resolvedDevMeta.formattedDatabaseAddress)
            assertNull(saved.quickCopySnippet)
            val supplied = edited.resolvedDevMeta.applyingDatabaseAddress(
                "db.example", currentUsername = "", currentPassword = ""
            ).first
            assertEquals("db.example:6432/Orders", supplied.formattedDatabaseAddress)
            val replaced = edited.resolvedDevMeta.applyingDatabaseAddress(
                "postgresql://other.example", currentUsername = "", currentPassword = ""
            ).first
            assertEquals("other.example:5432", replaced.formattedDatabaseAddress)
            val web = DevCredentialMeta(host = "https://db.example:8443/admin", dbEngine = "PostgreSQL")
            assertEquals("db.example", web.formattedDatabaseAddress)
            assertEquals("8443", web.resolvedDevEndpoint.serverPort)
            val legacy = DevCredentialMeta(host = "mongodb+srv://db.example/Orders", port = "27018", dbEngine = "MongoDB Atlas")
            val renamed = legacy.applyingDatabaseAddress(
                "mongodb+srv://db.example/Reports", currentUsername = "", currentPassword = ""
            ).first
            assertEquals("MongoDB Atlas", renamed.dbEngine)
            assertEquals("27018", renamed.port)
            assertEquals("mongodb+srv://db.example/Reports", renamed.formattedDatabaseAddress)
            val detail = renamed.resolvedDevEndpoint
            assertEquals("db.example", detail.host)
            assertEquals("", detail.port)
            assertEquals("Reports", detail.databaseName)
            val redis = DevCredentialMeta(host = "rediss://cache.example/1", dbEngine = "Redis Enterprise")
            assertEquals("cache.example", redis.resolvedDevEndpoint.host)
            assertEquals("Redis Enterprise", redis.applyingDatabaseAddress(
                "rediss://cache.example/2", currentUsername = "", currentPassword = ""
            ).first.dbEngine)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun pickedFileDistinguishesExpandedDataLimitFromFileSize() {
        val dir = newTempDir("kf-expanded-limit")
        try {
            val vault = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dir))
            val items = (1..80).joinToString(",") { index ->
                """{"id":"i$index","title":"T$index","credentials":[{"type":"basic-auth","username":"u","password":"p"}]}"""
            }
            val name = "V".repeat(512 * 1024)
            val file = """{"version":{"major":1,"minor":0},"accounts":[{"id":"a","fullName":"$name","items":[$items]}]}""".toByteArray()
            assertTrue(file.size < 1024 * 1024)
            val failure = runCatching {
                vault.previewPickedFile("export.cxf", file, vault.currentSessionEpoch())
            }.exceptionOrNull()
            assertEquals("migrate.errInputTooLarge", pickedFileFailureKey(requireNotNull(failure)))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun pickedFileKeepsOnePasswordItemLimitFailure() {
        val dir = newTempDir("kf-import-limit")
        try {
            val vault = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dir))
            val file = buildString {
                append("""{"accounts":[{"vaults":[{"items":[""")
                repeat(50_001) { index ->
                    if (index != 0) append(',')
                    append("""{"uuid":"i$index","categoryUuid":"001","overview":{"title":"Login $index","url":"https://site.example"},"details":{}}""")
                }
                append("]}]}]}")
            }.toByteArray()
            val failure = runCatching {
                vault.previewPickedFile("export.data", file, vault.currentSessionEpoch())
            }.exceptionOrNull()
            assertEquals(KF_ERR_MIGRATION_TOO_MANY_ITEMS, (failure as? KeyfoldCryptoException)?.code)
            assertEquals("migrate.errTooManyItems", pickedFileFailureKey(requireNotNull(failure)))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun csvWithTagsRoutesOtpAliasesToTheCoreImporter() {
        val dir = newTempDir("kf-csv-otp")
        try {
            val vault = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dir))
            val csv = "Title,URL,Username,Password,OTP Secret,Tags\nSite,https://site.example,alice,pw,JBSWY3DPEHPK3PXP,work\n".toByteArray()
            val source = detectAndroidImportProvider("Passwords.csv", csv)
            assertEquals("onepassword", source)
            val item = vault.parseMigrationBytes(source, "Passwords.csv", csv).items.single()
            assertTrue(item.totpSecret.isNotEmpty())
            assertTrue(item.sections.flatMap { it.fields }.none { it.type == "text" && it.value.contains("JBSWY3DPEHPK3PXP") })
            val apple = "Title,URL,Username,Password,OTPAuth,OTP Secret\nSite,https://site.example,alice,pw,,JBSWY3DPEHPK3PXP\n".toByteArray()
            val appleSource = detectAndroidImportProvider("Passwords.csv", apple)
            assertEquals("apple_passwords", appleSource)
            val appleItem = vault.parseMigrationBytes(appleSource, "Passwords.csv", apple).items.single()
            assertTrue(appleItem.totpSecret.contains("JBSWY3DPEHPK3PXP"))
            val mixed = "Title,URL,Website,Username,Password,Password\nSite,https://a.example/path;b.example,https://c.example,alice,p,q\n".toByteArray()
            val mixedSource = detectAndroidImportProvider("import.cxf", mixed)
            assertEquals("apple_passwords", mixedSource)
            val mixedItem = vault.parseMigrationBytes(mixedSource, "import.cxf", mixed).items.single()
            assertEquals(listOf("a.example", "c.example"), mixedItem.domains)
            assertTrue(mixedItem.hasDamagedCredentials)
            // Raw 1Password `export.data` JSON must route to `onepassword` via JNI `detectPasswordFile` (`F1205`).
            val raw1puxJson = """{"accounts":[{"attrs":{"name":"Personal"},"vaults":[{"attrs":{"name":"Private"},"items":[{"uuid":"i1","categoryUuid":"001","overview":{"title":"Vaulted","url":"https://vaulted.example"},"details":{"loginFields":[{"designation":"username","value":"alice"},{"designation":"password","value":"pw-1205"}]}}]}]}]}""".toByteArray()
            val raw1puxSource = detectAndroidImportProvider("export.data.json", raw1puxJson)
            assertEquals("onepassword", raw1puxSource)
            val raw1puxItem = vault.parseMigrationBytes(raw1puxSource, "export.data.json", raw1puxJson).items.single()
            assertEquals("pw-1205", raw1puxItem.password)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun registerSubdomainOnAnExistingPasskeyBesideAPassword() = runBlocking {
        val dir = newTempDir("kf-subdomain")
        try {
            val vault = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dir))
            vault.createIdentity("Registration", IdentityGlyph.USER, "import-android-test-2026!")
            val first = vault.registerPasskey("example.com", userName = "alice", userHandle = "alice".toByteArray())
            val password = vault.saveLoginItem(
                title = "Site", domain = "example.com", username = "alice", password = "original", allowDuplicateUsername = true
            )
            // Attaching another key on the same RP makes the passkey-only account the latest candidate.
            delay(10)
            vault.registerPasskey("example.com", userName = "alice", userHandle = "again".toByteArray(), attachToItemId = first.item.id)
            val sub = vault.registerPasskey("login.example.com", userName = "alice", userHandle = "sub".toByteArray())
            assertEquals(first.item.id, sub.item.id)
            assertEquals(3, sub.item.resolvedPasskeys.size)
            assertTrue("login.example.com" in sub.item.resolvedDomains)
            val original = vault.uiState.value.items.single { it.id == password.id }
            assertEquals(listOf("example.com"), original.resolvedDomains)
            assertTrue(original.password == "original" && original.resolvedPasskeys.isEmpty())
            val error = runCatching {
                vault.saveLoginItem(title = "Manual", domain = "example.com", username = "alice", password = "manual")
            }.exceptionOrNull()
            assertEquals(VaultActionException.Kind.DUPLICATE_USERNAME, (error as? VaultActionException)?.kind)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun expiredPreviewReportsUnwrittenItems() = runBlocking {
        val dir = newTempDir("kf-expired-preview")
        try {
            val controller = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dir))
            controller.createIdentity("Preview", IdentityGlyph.USER, "import-android-test-2026!")
            val data = "Title,URL,Username,Password\nA,https://a.example,alice,p\nB,https://b.example,bob,q\n".toByteArray()
            val (id, visible) = controller.parseAndStoreMigrationPreview("apple_passwords", "items.csv", data)
            val before = controller.uiState.value.items.size
            controller.discardStoredMigrationPreview(id)
            val report = controller.commitStoredMigrationPreview(id, expectedItemCount = visible.items.size)
            assertEquals(2, visible.items.size)
            assertEquals(report, controller.commitStoredMigrationPreview(null, expectedItemCount = visible.items.size))
            assertTrue(controller.commitStoredMigrationPreview(id).failedCount > 0)
            assertEquals(visible.items.size, report.failedCount)
            assertEquals(0, report.importedCount + report.skippedCount)
            assertTrue(report.errors.isNotEmpty())
            assertEquals(before, controller.uiState.value.items.size)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun cancellationAtPreviewHandoffReleasesOnlyTheUnclaimedToken() = runBlocking {
        val dir = java.nio.file.Files.createTempDirectory("kf-preview-handoff").toFile()
        try {
            val controller = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dir))
            controller.createIdentity("Preview", IdentityGlyph.USER, "import-android-test-2026!")
            val epoch = controller.currentSessionEpoch()
            val csv = "Title,URL,Username,Password\nSite,https://site.example,alice,example\n".toByteArray()
            fun load() = controller.parseAndStoreMigrationPreview("apple_passwords", "Passwords.csv", csv, epoch)
            val (other, _) = controller.awaitStoredMigrationPreview { load() }
            var abandoned: String? = null
            val request = launch {
                val job = checkNotNull(coroutineContext[Job])
                controller.awaitStoredMigrationPreview {
                    load().also {
                        abandoned = it.first
                        job.cancel() // The IO call finished but its result has not reached the screen.
                    }
                }
                error("A cancelled screen must not receive a preview")
            }
            request.join()
            assertTrue(request.isCancelled)
            assertTrue(controller.takeStoredMigrationPreview(checkNotNull(abandoned)) == null)
            assertNotNull(controller.takeStoredMigrationPreview(other))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun migrationBridgeKeepsConflictFlagWithoutAnEmittedPasskey() {
        val gson = com.google.gson.Gson()
        val wire = """{"items":[{"hasPasskeyConflict":true,"rejectedPasskeyChecks":[{"rpId":"site.example","credentialId":"YQ","keyDigest":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]},{}]}"""
        val preview = gson.fromJson(wire, MigrationPreviewDTO::class.java)
        assertEquals(listOf(true, false), preview.redactedForUI().items.map { it.hasPasskeyConflict })
        val items = gson.toJsonTree(preview.items).asJsonArray
        assertTrue(items[0].asJsonObject.get("hasPasskeyConflict").asBoolean)
        val checks = items[0].asJsonObject.getAsJsonArray("rejectedPasskeyChecks")
        assertEquals("YQ", checks[0].asJsonObject.get("credentialId").asString)
        assertTrue(preview.redactedForUI().items.all { it.rejectedPasskeyChecks.isEmpty() })
    }

    @Test
    fun deferredSiteFavoriteRechecksTheLatestAccountAfterClockRollback() {
        val a = LoginItem(
            title = "A", vaultId = "one", domains = listOf("clock.example"),
            username = "a", password = "", revisionIDBase64 = "",
            lastUsedAtMs = 300L, isFavorite = true
        )
        val b = a.copy(id = "other", username = "b", lastUsedAtMs = 200L, isFavorite = false)
        val others = listOf(
            a.copy(id = "otherVault", vaultId = "two", lastUsedAtMs = 400L),
            a.copy(id = "archived", isArchived = true, lastUsedAtMs = 500L)
        )
        for (explicitDefault in listOf(false, true)) {
            val defaults = if (explicitDefault) mapOf(a.groupKey to a.id) else emptyMap()
            val index = VaultController.DeferredBatchIndex(1L, 0L, listOf(a, b) + others, defaults)
            assertTrue(index.isSiteFavorite(a.vaultId, a.groupKey))
            index.recordWrite(a.copy(lastUsedAtMs = 100L))
            assertEquals(explicitDefault, index.isSiteFavorite(a.vaultId, a.groupKey))
            assertTrue(index.isSiteFavorite("two", a.groupKey))
            index.recordWrite(a.copy(lastUsedAtMs = 350L))
            assertTrue(index.isSiteFavorite(a.vaultId, a.groupKey))
        }
    }

    @Test
    fun attachingPasskeyPreservesProtectedPrimaryUsername() = runBlocking {
        val dir = java.nio.file.Files.createTempDirectory("kf-and-f1131-protuser").toFile()
        try {
            val controller = VaultController(InMemorySecretStore(), EncryptedVaultStorage(dir))
            controller.createIdentity("F1131", IdentityGlyph.SHIELD, "synthetic-fixture-f1131!")
            val epoch = controller.currentSessionEpoch()
            val cxf = """
                {"version":{"major":1,"minor":0},"accounts":[{"id":"a","fullName":"Personal","items":[
                  {"id":"p1","title":"Portal","scope":{"urls":["https://portal.example"]},"credentials":[
                    {"type":"basic-auth","username":{"fieldType":"concealed-string","value":"alice-hidden"},"password":"pw-alice"}
                  ]}
                ]}]}
            """.trimIndent().toByteArray()
            val (previewId, _) = controller.parseAndStoreMigrationPreview("cxf", "hidden.cxf", cxf, epoch)
            val rep = controller.commitStoredMigrationPreview(previewId, dedupPolicy = "skip", preserveSourceVaults = false)
            assertEquals(1, rep.importedCount)
            assertEquals(0, rep.failedCount)

            val target = controller.uiState.value.items.single()
            assertEquals("", target.username)
            val sentinelId = RustCryptoCore.primaryProtectedUsernameFieldId()
            assertTrue(
                target.sections.flatMap { it.fields }.any {
                    it.type == ExtraFieldType.PASSWORD && it.id.equals(sentinelId, ignoreCase = true) && it.value == "alice-hidden"
                }
            )

            // Attaching a passkey with a site alias onto this hidden-username Login must keep `username` empty (`F1131`).
            val reg = controller.registerPasskey(
                rpId = "portal.example",
                originHost = "portal.example",
                rpName = "Portal",
                userName = "site-alias",
                userDisplayName = "Site Alias",
                userHandle = "alias-handle".toByteArray(),
                attachToItemId = target.id
            )
            assertEquals(target.id, reg.item.id)
            assertEquals("", reg.item.username)
            assertEquals(1, reg.item.resolvedPasskeys.size)
            assertTrue(
                reg.item.sections.flatMap { it.fields }.any {
                    it.type == ExtraFieldType.PASSWORD && it.id.equals(sentinelId, ignoreCase = true) && it.value == "alice-hidden"
                }
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun removeMissingPasskeyThrowsWithoutWritingNoOpRevision() = runBlocking {
        val dir = java.nio.file.Files.createTempDirectory("kf-and-f1200-rm-pk").toFile()
        try {
            val storage = EncryptedVaultStorage(dir)
            val controller = VaultController(InMemorySecretStore(), storage)
            controller.createIdentity("F1200", IdentityGlyph.SHIELD, "synthetic-fixture-f1200!")
            val reg = controller.registerPasskey(
                rpId = "missing-pk.example",
                originHost = "missing-pk.example",
                rpName = "Missing PK",
                userName = "alice",
                userDisplayName = "Alice",
                userHandle = "alice-handle".toByteArray()
            )
            val beforeItem = controller.uiState.value.items.single { it.id == reg.item.id }
            val beforeRevision = beforeItem.revisionIDBase64
            val beforeLastUsed = beforeItem.lastUsedAtMs

            var threwScopeMismatch = false
            try {
                controller.removePasskey(beforeItem.id, "missing-pk.example", "non-existent-cred-id")
            } catch (e: KeyfoldCryptoException) {
                threwScopeMismatch = (e.code == KF_ERR_SCOPE_MISMATCH)
            }
            assertTrue("Removing a non-existent passkey must fail with KF_ERR_SCOPE_MISMATCH (`F1200`)", threwScopeMismatch)

            var threwWrongRp = false
            try {
                controller.removePasskey(beforeItem.id, "other-rp.example", reg.passkey.credentialId)
            } catch (e: KeyfoldCryptoException) {
                threwWrongRp = (e.code == KF_ERR_SCOPE_MISMATCH)
            }
            assertTrue("Removing a passkey with a mismatched rpId must also fail with KF_ERR_SCOPE_MISMATCH (`F1200`)", threwWrongRp)

            val afterItem = controller.uiState.value.items.single { it.id == reg.item.id }
            assertEquals("Failed removePasskey must not write a new revision (`F1200`)", beforeRevision, afterItem.revisionIDBase64)
            assertEquals("Failed removePasskey must not bump lastUsedAtMs (`F1200`)", beforeLastUsed, afterItem.lastUsedAtMs)
            assertEquals(1, afterItem.resolvedPasskeys.size)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun quickCopyUsesResolvedSSHAndOmitsDatabases() {
        val db = LoginItem(
            id = "db-1256",
            itemKind = VaultItemKind.DATABASE,
            title = "Inline DB",
            username = "dba",
            password = "secret",
            devMeta = DevCredentialMeta(
                host = "db.example:6432",
                port = "",
                dbEngine = "PostgreSQL",
                databaseName = "orders"
            ),
            revisionIDBase64 = ""
        )
        assertEquals("db.example:6432", db.resolvedDevMeta.host)
        assertNull(db.quickCopySnippet)

        val srv = LoginItem(
            id = "srv-1256",
            itemKind = VaultItemKind.SERVER,
            title = "Inline Server",
            username = "ops",
            password = "",
            devMeta = DevCredentialMeta(host = "srv.example:2222", port = ""),
            revisionIDBase64 = ""
        )
        assertEquals("srv.example:2222", srv.resolvedDevMeta.host)
        assertEquals("ssh ops@srv.example -p 2222", srv.quickCopySnippet?.value)
        assertEquals("ops@srv.example:2222", srv.subtitleText)
        val concealed = srv.copy(
            devMeta = DevCredentialMeta(host = "srv.example"),
            sections = listOf(FieldSection(fields = listOf(ExtraField(
                id = "6b667572-6c12-4000-8000-000000000001", type = ExtraFieldType.PASSWORD, label = "Port", value = "2222"
            ))))
        )
        assertEquals("ssh ops@srv.example -p 2222", concealed.quickCopySnippet?.value)
        assertEquals("ssh ops@srv.example -p ••••", concealed.quickCopySnippet?.hint)
        assertEquals("", concealed.sshConnection?.displayPort)
        assertEquals("2222", srv.sshConnection?.displayPort)
        assertEquals("ops@srv.example", concealed.subtitleText)

        val v6Db = LoginItem(
            id = "db-v6-1256",
            itemKind = VaultItemKind.DATABASE,
            title = "IPv6 DB",
            username = "dba",
            password = "pw",
            devMeta = DevCredentialMeta(
                host = "[2001:db8::1]:6432",
                port = "",
                dbEngine = "PostgreSQL",
                databaseName = "orders"
            ),
            revisionIDBase64 = ""
        )
        assertNull(v6Db.quickCopySnippet)

        // Editor formatting uses core-resolved endpoint so explicit port 22 is not overwritten with inline 2222 (`F1261`).
        val srvPort22 = DevCredentialMeta(host = "srv.example:2222", port = "22")
        assertEquals("srv.example", srvPort22.formattedServerAddress)
        val (reapplied, _) = srvPort22.applyingServerAddress(srvPort22.formattedServerAddress, "ops")
        assertEquals("22", reapplied.port)
        val dbInline = DevCredentialMeta(host = "db.example:6432", port = "", dbEngine = "PostgreSQL", databaseName = "orders")
        assertEquals("db.example:6432/orders", dbInline.formattedDatabaseAddress)
        val dbOverride = DevCredentialMeta(host = "db.example:6432", port = "5432", dbEngine = "PostgreSQL", databaseName = "orders")
        assertEquals("db.example:5432/orders", dbOverride.formattedDatabaseAddress)
        val dbMulti = DevCredentialMeta(host = "db.example:6432\nbackup.example:6433", port = "", dbEngine = "PostgreSQL", databaseName = "orders")
        assertEquals("db.example:6432/orders", dbMulti.formattedDatabaseAddress)

        // Multi-line jumpHost resolves to clean single-line `-J` hop without mutating raw jumpHost (`F1271`).
        val srvJump = LoginItem(
            id = "srv-jump-1271",
            itemKind = VaultItemKind.SERVER,
            title = "Jump Server",
            username = "ops",
            password = "",
            devMeta = DevCredentialMeta(host = "srv.example:2222", port = "22", jumpHost = "jump1.example\njump2.example"),
            revisionIDBase64 = ""
        )
        assertEquals("jump1.example\njump2.example", srvJump.resolvedDevMeta.jumpHost)
        assertEquals("ssh -J jump1.example ops@srv.example", srvJump.quickCopySnippet?.value)

        // F1291: DSN-only host with empty dbEngine/databaseName uses core-resolved engine & DB name.
        val dsnDb = LoginItem(
            id = "db-dsn-1291",
            itemKind = VaultItemKind.DATABASE,
            title = "MySQL Orders",
            username = "dba",
            password = "secret",
            devMeta = DevCredentialMeta(
                host = "mysql://db.example/orders",
                port = "",
                dbEngine = "",
                databaseName = ""
            ),
            revisionIDBase64 = ""
        )
        assertNull(dsnDb.quickCopySnippet)
        assertEquals("db.example/orders", dsnDb.resolvedDevMeta.formattedDatabaseAddress)
        assertEquals("MySQL · db.example/orders", dsnDb.subtitleText)
        assertEquals("MySQL", dsnDb.resolvedDevMeta.resolvedDevEndpoint.dbEngine)
        assertEquals("orders", dsnDb.resolvedDevMeta.resolvedDevEndpoint.databaseName)
        assertEquals("3306", dsnDb.resolvedDevMeta.resolvedDevEndpoint.defaultDbPort)
        val cluster = dsnDb.copy(
            devMeta = DevCredentialMeta(host = "mongodb+srv://cluster.example/Orders"),
            sections = listOf(FieldSection(fields = listOf(ExtraField(
                id = "6b667572-6c14-4000-8000-000000000001", type = ExtraFieldType.PASSWORD, label = "Engine", value = "MongoDB"
            ))))
        )
        assertEquals("", cluster.resolvedDevEndpoint.dbEngine)
        assertEquals("mongodb+srv://", cluster.resolvedDevEndpoint.dbHostPrefix)
        assertEquals("cluster.example/Orders", cluster.subtitleText)
        assertNull(dsnDb.copy(devMeta = DevCredentialMeta(host = "saaa")).quickCopySnippet)
        for (address in listOf(
            "mysqlx://db.example/Orders", "mysqlx+srv://db.example/Orders",
            "mongodb+srv://cluster.example/Analytics", "rediss://cache.example/2"
        )) {
            val special = dsnDb.copy(devMeta = DevCredentialMeta(host = address))
            assertEquals(address, special.resolvedDevMeta.formattedDatabaseAddress)
            assertNull(special.quickCopySnippet)
            val edited = special.resolvedDevMeta.applyingDatabaseAddress(
                address, currentUsername = "dba", currentPassword = "secret"
            ).first
            assertNull(special.copy(devMeta = edited).quickCopySnippet)
            assertEquals(address.substringBefore(':'), edited.resolvedDevEndpoint.dbScheme)
        }
    }

    @Test
    fun passkeyFailureReasonMapsToLocalizedKeysWithoutExposingRawExceptionText() {
        // F1293: Typed verification / DAL / vault errors map to 5-language locale keys, never raw English messages.
        assertEquals(
            "passkey.errAssetLinksFailed",
            PasskeyCredentialHelpers.failureReasonLocaleKey(
                PasskeyVerificationException(PasskeyFailureReason.ASSET_LINKS_FAILED, "App 'com.evil' not authorized"),
                isCreate = true
            )
        )
        assertEquals(
            "passkey.errBrowserNotAuthorized",
            PasskeyCredentialHelpers.failureReasonLocaleKey(
                PasskeyVerificationException(PasskeyFailureReason.BROWSER_NOT_AUTHORIZED, "Untrusted browser"),
                isCreate = false
            )
        )
        assertEquals(
            "passkey.errInvalidOrigin",
            PasskeyCredentialHelpers.failureReasonLocaleKey(
                PasskeyVerificationException(PasskeyFailureReason.INVALID_ORIGIN, "Invalid browser origin"),
                isCreate = true
            )
        )
        assertEquals(
            "passkey.errVaultLocked",
            PasskeyCredentialHelpers.failureReasonLocaleKey(
                VaultActionException(VaultActionException.Kind.LOCKED, "Vault is locked"),
                isCreate = false
            )
        )
        assertEquals(
            "migrate.busy",
            PasskeyCredentialHelpers.failureReasonLocaleKey(
                VaultActionException(VaultActionException.Kind.IMPORT_IN_PROGRESS, "Import busy"),
                isCreate = true
            )
        )
        assertEquals(
            "passkey.errScopeMismatch",
            PasskeyCredentialHelpers.failureReasonLocaleKey(
                KeyfoldCryptoException(KF_ERR_SCOPE_MISMATCH),
                isCreate = false
            )
        )
        assertEquals(
            "passkey.errVaultStorage",
            PasskeyCredentialHelpers.failureReasonLocaleKey(
                java.io.IOException("disk full"),
                isCreate = true
            )
        )
        assertEquals(
            "passkey.errCreateFailed",
            PasskeyCredentialHelpers.failureReasonLocaleKey(
                IllegalStateException("internal raw detail"),
                isCreate = true
            )
        )
        assertEquals(
            "passkey.errAssertionFailed",
            PasskeyCredentialHelpers.failureReasonLocaleKey(
                IllegalStateException("internal raw detail"),
                isCreate = false
            )
        )
    }
}
