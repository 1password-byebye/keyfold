package app.keyfold.android

import android.text.InputType
import android.view.View
import app.keyfold.android.core.AutofillFieldClassifier
import app.keyfold.android.core.AutofillFieldKind
import app.keyfold.android.core.AutofillNodeSnapshot
import app.keyfold.android.core.AutofillSaveResolution
import app.keyfold.android.core.AutofillWebOriginCheck
import app.keyfold.android.core.ExtraField
import app.keyfold.android.core.ExtraFieldType
import app.keyfold.android.core.FieldSection
import app.keyfold.android.core.LoginItem
import app.keyfold.android.core.PasskeyRecord
import app.keyfold.android.core.PasswordCredentialHelpers
import app.keyfold.android.core.PendingAutofillSaveStore
import app.keyfold.android.core.VaultItemKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class KeyfoldAutofillAndPasswordCredentialTest {
    @Before
    fun resetStore() {
        PendingAutofillSaveStore.clearAll()
    }

    private fun sampleLogin(
        id: String = "id-1",
        title: String = "GitHub",
        domains: List<String> = listOf("github.com"),
        username: String = "alice@example.com",
        password: String = "synth-pass-1",
        kind: VaultItemKind = VaultItemKind.LOGIN,
        isArchived: Boolean = false,
        isDeleted: Boolean = false,
        otpSecret: String? = null,
        passkeys: List<PasskeyRecord> = emptyList(),
        isFavorite: Boolean = false,
        lastUsedAtMs: Long = 1_000L
    ): LoginItem {
        val sections = if (otpSecret != null) {
            listOf(
                FieldSection(
                    name = "",
                    fields = listOf(ExtraField(label = "2FA", type = ExtraFieldType.OTP, value = otpSecret))
                )
            )
        } else {
            emptyList()
        }
        return LoginItem(
            id = id,
            vaultId = "vault-default",
            itemKind = kind,
            title = title,
            domains = domains,
            username = username,
            password = password,
            sections = sections,
            passkeys = passkeys,
            isFavorite = isFavorite,
            isArchived = isArchived,
            isDeleted = isDeleted,
            lastUsedAtMs = lastUsedAtMs,
            revisionIDBase64 = "c3ludGg="
        )
    }

    @Test
    fun classifyRecognizesUsernamePasswordOtpAndIgnoresNonCredentials() {
        assertEquals(
            AutofillFieldKind.PASSWORD,
            AutofillFieldClassifier.classify(AutofillNodeSnapshot(hints = listOf(View.AUTOFILL_HINT_PASSWORD)))
        )
        assertEquals(
            AutofillFieldKind.PASSWORD,
            AutofillFieldClassifier.classify(
                AutofillNodeSnapshot(inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD)
            )
        )
        assertEquals(
            AutofillFieldKind.PASSWORD,
            AutofillFieldClassifier.classify(AutofillNodeSnapshot(htmlTag = "input", htmlAutocomplete = "current-password"))
        )
        assertEquals(
            AutofillFieldKind.USERNAME,
            AutofillFieldClassifier.classify(AutofillNodeSnapshot(hints = listOf(View.AUTOFILL_HINT_EMAIL_ADDRESS)))
        )
        assertEquals(
            AutofillFieldKind.USERNAME,
            AutofillFieldClassifier.classify(AutofillNodeSnapshot(htmlTag = "input", htmlType = "email"))
        )
        assertEquals(
            AutofillFieldKind.OTP,
            AutofillFieldClassifier.classify(AutofillNodeSnapshot(htmlAutocomplete = "one-time-code"))
        )
        assertEquals(
            AutofillFieldKind.OTP,
            AutofillFieldClassifier.classify(AutofillNodeSnapshot(hints = listOf("2faAppOTPCode")))
        )
        assertNull(
            AutofillFieldClassifier.classify(AutofillNodeSnapshot(hints = listOf(View.AUTOFILL_HINT_CREDIT_CARD_NUMBER)))
        )
        assertNull(
            AutofillFieldClassifier.classify(AutofillNodeSnapshot(idEntry = "search_input", hintText = "Search"))
        )
    }

    @Test
    fun validateWebOriginBlocksUnsafeSchemesAndLookalikes() {
        assertEquals(AutofillWebOriginCheck.None, AutofillFieldClassifier.validateWebOrigin(null, null))
        assertEquals(
            AutofillWebOriginCheck.Valid("github.com", isHttps = true),
            AutofillFieldClassifier.validateWebOrigin("github.com", "https")
        )
        assertEquals(
            AutofillWebOriginCheck.Valid("localhost", isHttps = false),
            AutofillFieldClassifier.validateWebOrigin("localhost", "http")
        )
        // Cleartext non-loopback HTTP and missing scheme (on API 28+) must be blocked.
        assertTrue(AutofillFieldClassifier.validateWebOrigin("github.com", "http") is AutofillWebOriginCheck.BlockedScheme)
        assertTrue(AutofillFieldClassifier.validateWebOrigin("github.com", "") is AutofillWebOriginCheck.BlockedScheme)
        assertEquals(
            AutofillWebOriginCheck.Valid("github.com", isHttps = true),
            AutofillFieldClassifier.validateWebOrigin("github.com", "", requireExplicitScheme = false)
        )
        assertTrue(AutofillFieldClassifier.validateWebOrigin("github.com", "javascript") is AutofillWebOriginCheck.BlockedScheme)
        assertTrue(AutofillFieldClassifier.validateWebOrigin("github.com", "file") is AutofillWebOriginCheck.BlockedScheme)
        // Cyrillic homograph 'Ь' in githuЬ.com must be blocked.
        assertTrue(AutofillFieldClassifier.validateWebOrigin("githu\u042c.com", "https") is AutofillWebOriginCheck.BlockedLookalike)
        assertTrue(AutofillFieldClassifier.validateWebOrigin("xn--github-abc.com", "https") is AutofillWebOriginCheck.BlockedLookalike)
        assertTrue(AutofillFieldClassifier.validateWebOrigin("co.uk", "https") is AutofillWebOriginCheck.BlockedLookalike)

        // Cross-origin iframe disagreement must fail closed.
        val crossOrigin = AutofillFieldClassifier.resolveConsistentWebOrigin(
            listOf("github.com" to "https", "evil.example.com" to "https")
        )
        assertTrue(crossOrigin is AutofillWebOriginCheck.BlockedLookalike)
        assertEquals(
            AutofillWebOriginCheck.Valid("github.com", isHttps = true),
            AutofillFieldClassifier.resolveConsistentWebOrigin(
                listOf("github.com" to "https", "github.com" to "https")
            )
        )
    }

    @Test
    fun selfPackageIsNeverAutofilled() {
        assertTrue(AutofillFieldClassifier.isSelfPackage("app.keyfold", "app.keyfold"))
        assertFalse(AutofillFieldClassifier.isSelfPackage("com.android.chrome", "app.keyfold"))
        assertFalse(AutofillFieldClassifier.isSelfPackage(null, "app.keyfold"))
    }

    @Test
    fun filterAutofillCandidatesIsolatesNonLoginsArchivedAndPasswordlessPasskeys() {
        val login = sampleLogin(id = "login-1", password = "p1")
        val passkeyOnly = sampleLogin(
            id = "pk-only",
            password = "",
            passkeys = listOf(
                PasskeyRecord(
                    credentialId = "cred-1",
                    rpId = "github.com",
                    userHandle = "u1",
                    privateKeyPkcs8 = "c3ludGgtcGtjczg="
                )
            )
        )
        val archived = sampleLogin(id = "archived", isArchived = true)
        val deleted = sampleLogin(id = "deleted", isDeleted = true)
        val apiCred = sampleLogin(id = "api", kind = VaultItemKind.API_CREDENTIAL)
        val otpOnly = sampleLogin(id = "otp-only", password = "", otpSecret = "JBSWY3DPEHPK3PXP")

        val all = listOf(login, passkeyOnly, archived, deleted, apiCred, otpOnly)

        val pwdEligible = AutofillFieldClassifier.filterAutofillCandidates(
            items = all,
            hasPasswordField = true,
            hasOtpField = false,
            hasUsernameField = true
        )
        assertEquals(listOf("login-1"), pwdEligible.map { it.id })

        val otpEligible = AutofillFieldClassifier.filterAutofillCandidates(
            items = all,
            hasPasswordField = false,
            hasOtpField = true,
            hasUsernameField = false
        )
        assertEquals(listOf("otp-only"), otpEligible.map { it.id })

        // Username-only form must exclude items with blank username to prevent empty Dataset crash.
        val blankUser = sampleLogin(id = "blank-user", username = "   ", password = "p2")
        val usernameOnlyEligible = AutofillFieldClassifier.filterAutofillCandidates(
            items = listOf(login, blankUser),
            hasPasswordField = false,
            hasOtpField = false,
            hasUsernameField = true
        )
        assertEquals(listOf("login-1"), usernameOnlyEligible.map { it.id })
    }

    @Test
    fun resolveSaveActionSkipsExactDuplicateAndPrefersUpdatingPasswordLogin() {
        val passkeyOnly = sampleLogin(id = "pk-1", username = "alice", password = "")
        val existing = sampleLogin(id = "pw-1", username = "alice", password = "old-password")
        val archived = sampleLogin(id = "arch-1", username = "bob", password = "secret", isArchived = true)
        val items = listOf(passkeyOnly, existing, archived)

        val dup = AutofillFieldClassifier.resolveSaveAction(items, "github.com", "alice", "old-password")
        assertTrue(dup is AutofillSaveResolution.ExactDuplicate)
        assertEquals("pw-1", (dup as AutofillSaveResolution.ExactDuplicate).existing.id)

        val update = AutofillFieldClassifier.resolveSaveAction(items, "github.com", "alice", "new-password")
        assertTrue(update is AutofillSaveResolution.UpdateExisting)
        assertEquals("pw-1", (update as AutofillSaveResolution.UpdateExisting).existing.id)

        // Archived entry must not block creating a new active login.
        val createForArchivedUser = AutofillFieldClassifier.resolveSaveAction(items, "github.com", "bob", "secret")
        assertEquals(AutofillSaveResolution.CreateNew, createForArchivedUser)

        // Unrelated domain creates new entry.
        val createNewSite = AutofillFieldClassifier.resolveSaveAction(items, "gitlab.com", "alice", "old-password")
        assertEquals(AutofillSaveResolution.CreateNew, createNewSite)
    }

    @Test
    fun pendingSaveStoreIsSingleUseAndRespectsTtl() {
        val t0 = 1_000_000L
        val token = PendingAutofillSaveStore.put(
            username = "alice",
            password = "synth-secret",
            webDomain = "example.com",
            packageName = "com.android.chrome",
            nowMs = t0
        )
        val consumed = PendingAutofillSaveStore.consume(token, nowMs = t0 + 5_000L)
        assertNotNull(consumed)
        assertEquals("alice", consumed!!.username)
        assertEquals("synth-secret", consumed.password)
        // Second consume must return null (single-use).
        assertNull(PendingAutofillSaveStore.consume(token, nowMs = t0 + 6_000L))

        val expiredToken = PendingAutofillSaveStore.put(
            username = "bob",
            password = "synth-secret-2",
            webDomain = "example.com",
            packageName = "com.android.chrome",
            nowMs = t0
        )
        assertNull(PendingAutofillSaveStore.consume(expiredToken, nowMs = t0 + PendingAutofillSaveStore.TTL_MS + 1L))
    }

    @Test
    fun passwordCredentialHelpersValidateBrowserOriginsAndFilterCandidates() {
        assertEquals("github.com", PasswordCredentialHelpers.verifyDelegatedBrowserOriginHost("https://github.com"))
        assertEquals("localhost", PasswordCredentialHelpers.verifyDelegatedBrowserOriginHost("http://localhost:8080"))
        assertNull(PasswordCredentialHelpers.verifyDelegatedBrowserOriginHost("http://github.com"))
        assertNull(PasswordCredentialHelpers.verifyDelegatedBrowserOriginHost("javascript://github.com"))
        assertNull(PasswordCredentialHelpers.verifyDelegatedBrowserOriginHost("https://githu\u042c.com"))

        val exact = sampleLogin(id = "exact", domains = listOf("login.github.com"), username = "alice", password = "p1")
        val parent = sampleLogin(id = "parent", domains = listOf("github.com"), username = "bob", password = "p2")
        val other = sampleLogin(id = "other", domains = listOf("evil-github.com"), username = "alice", password = "p3")
        val noPass = sampleLogin(id = "nopass", domains = listOf("github.com"), username = "carol", password = "")
        val api = sampleLogin(id = "api", domains = listOf("github.com"), username = "alice", password = "p4", kind = VaultItemKind.API_CREDENTIAL)

        val matched = PasswordCredentialHelpers.filterPasswordCandidates(
            items = listOf(parent, other, noPass, api, exact),
            originHost = "login.github.com"
        )
        assertEquals(listOf("exact", "parent"), matched.map { it.id })

        val filteredByAllowed = PasswordCredentialHelpers.filterPasswordCandidates(
            items = listOf(parent, exact),
            originHost = "login.github.com",
            allowedUserIds = setOf("bob")
        )
        assertEquals(listOf("parent"), filteredByAllowed.map { it.id })
    }

    @Test
    fun pickingLoginFromAnotherSiteNeedsConfirmation() {
        val saved = sampleLogin(id = "gh", domains = listOf("github.com"), username = "alice", password = "p1")
        val noDomain = sampleLogin(id = "none", domains = emptyList(), username = "bob", password = "p2")

        assertFalse(AutofillFieldClassifier.needsOtherSiteConfirmation(saved, "github.com"))
        assertFalse(AutofillFieldClassifier.needsOtherSiteConfirmation(saved, "login.github.com"))
        assertTrue(AutofillFieldClassifier.needsOtherSiteConfirmation(saved, "evil-github.com"))
        assertTrue(AutofillFieldClassifier.needsOtherSiteConfirmation(saved, "github.com.evil.com"))
        assertTrue(AutofillFieldClassifier.needsOtherSiteConfirmation(noDomain, "github.com"))
        // Native apps have no verified site to compare against.
        assertFalse(AutofillFieldClassifier.needsOtherSiteConfirmation(saved, null))
    }
}
