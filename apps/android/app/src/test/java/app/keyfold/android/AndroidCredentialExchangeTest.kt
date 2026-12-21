package app.keyfold.android

import androidx.credentials.providerevents.exception.ImportCredentialsCancellationException
import androidx.credentials.providerevents.exception.ImportCredentialsInvalidJsonException
import androidx.credentials.providerevents.exception.ImportCredentialsNoExportOptionException
import androidx.credentials.providerevents.exception.ImportCredentialsProviderConfigurationException
import androidx.credentials.providerevents.exception.ImportCredentialsSystemErrorException
import androidx.credentials.providerevents.exception.ImportCredentialsUnknownErrorException
import androidx.credentials.providerevents.transfer.CredentialTypes
import app.keyfold.android.core.AndroidCredentialExchange
import app.keyfold.android.core.CxpAvailability
import app.keyfold.android.core.PICKED_FILE_MAX_MIB
import app.keyfold.android.core.PickedFileTooLarge
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidCredentialExchangeTest {

    @Test
    fun supportedCredentialTypesMatchAllTenCoreCxfTypes() {
        val expected = setOf(
            CredentialTypes.CREDENTIAL_TYPE_BASIC_AUTH,
            CredentialTypes.CREDENTIAL_TYPE_PUBLIC_KEY,
            CredentialTypes.CREDENTIAL_TYPE_TOTP,
            CredentialTypes.CREDENTIAL_TYPE_SSH_KEY,
            CredentialTypes.CREDENTIAL_TYPE_API_KEY,
            CredentialTypes.CREDENTIAL_TYPE_NOTE,
            CredentialTypes.CREDENTIAL_TYPE_CUSTOM_FIELDS,
            CredentialTypes.CREDENTIAL_TYPE_ADDRESS,
            CredentialTypes.CREDENTIAL_TYPE_WIFI,
            CredentialTypes.CREDENTIAL_TYPE_GENERATED_PASSWORD
        )
        assertEquals(10, AndroidCredentialExchange.SUPPORTED_CREDENTIAL_TYPES.size)
        assertEquals(expected, AndroidCredentialExchange.SUPPORTED_CREDENTIAL_TYPES)
    }

    @Test
    fun supportedKnownExtensionsAreEmptyUntilCoreImplementsExtensions() {
        assertTrue(AndroidCredentialExchange.SUPPORTED_KNOWN_EXTENSIONS.isEmpty())
    }

    @Test
    fun trustedBrokerCheckOnlyAcceptsGooglePlayServices() {
        assertTrue(AndroidCredentialExchange.isTrustedBrokerPackage("com.google.android.gms"))
        assertFalse(AndroidCredentialExchange.isTrustedBrokerPackage(null))
        assertFalse(AndroidCredentialExchange.isTrustedBrokerPackage(""))
        assertFalse(AndroidCredentialExchange.isTrustedBrokerPackage("com.evil.spoof"))
        assertFalse(AndroidCredentialExchange.isTrustedBrokerPackage("com.google.android.gms.fake"))
    }

    @Test
    fun transferUriSchemeOnlyAllowsContentUris() {
        assertTrue(AndroidCredentialExchange.isAllowedTransferUriScheme("content"))
        assertTrue(AndroidCredentialExchange.isAllowedTransferUriScheme("CONTENT"))
        assertFalse(AndroidCredentialExchange.isAllowedTransferUriScheme("file"))
        assertFalse(AndroidCredentialExchange.isAllowedTransferUriScheme("https"))
        assertFalse(AndroidCredentialExchange.isAllowedTransferUriScheme(null))
    }

    @Test
    fun validatePayloadBytesEnforcesNonEmptyAndSizeLimit() {
        val valid = """{"version":{"major":1,"minor":0},"accounts":[]}"""
        val bytes = AndroidCredentialExchange.validatePayloadBytes(valid)
        assertEquals(valid, String(bytes, Charsets.UTF_8))

        val emptyFailed = runCatching { AndroidCredentialExchange.validatePayloadBytes("") }.exceptionOrNull()
        assertTrue(emptyFailed is ImportCredentialsInvalidJsonException)

        val oversized = "a".repeat(PICKED_FILE_MAX_MIB * 1024 * 1024 + 1)
        val tooLarge = runCatching { AndroidCredentialExchange.validatePayloadBytes(oversized) }.exceptionOrNull()
        assertTrue(tooLarge is PickedFileTooLarge)
    }

    @Test
    fun failureLocaleKeyMapsEachTransferExceptionCleanly() {
        assertNull(AndroidCredentialExchange.failureLocaleKey(ImportCredentialsCancellationException("cancelled")))
        assertEquals(
            "migrate.errCxpNoSource",
            AndroidCredentialExchange.failureLocaleKey(ImportCredentialsNoExportOptionException("none"))
        )
        assertEquals(
            "migrate.errCxpUnavailable",
            AndroidCredentialExchange.failureLocaleKey(ImportCredentialsProviderConfigurationException("no gms"))
        )
        assertEquals(
            "migrate.errFileImport",
            AndroidCredentialExchange.failureLocaleKey(ImportCredentialsInvalidJsonException("bad json"))
        )
        assertEquals(
            "migrate.errFileTooLarge",
            AndroidCredentialExchange.failureLocaleKey(PickedFileTooLarge())
        )
        assertEquals(
            "migrate.errCxpFailed",
            AndroidCredentialExchange.failureLocaleKey(ImportCredentialsUnknownErrorException("boom"))
        )
    }

    @Test
    fun classifyGmsAvailabilityDistinguishesMissingOutdatedAndSupported() {
        assertEquals(
            CxpAvailability.NO_GOOGLE_PLAY_SERVICES,
            AndroidCredentialExchange.classifyGmsAvailability(gmsInstalled = false, gmsEnabled = false, gmsVersionCode = 0L)
        )
        assertEquals(
            CxpAvailability.NO_GOOGLE_PLAY_SERVICES,
            AndroidCredentialExchange.classifyGmsAvailability(gmsInstalled = true, gmsEnabled = false, gmsVersionCode = 263_237_035L)
        )
        assertEquals(
            CxpAvailability.GMS_OUTDATED,
            AndroidCredentialExchange.classifyGmsAvailability(gmsInstalled = true, gmsEnabled = true, gmsVersionCode = 252_635_000L)
        )
        assertEquals(
            CxpAvailability.SUPPORTED,
            AndroidCredentialExchange.classifyGmsAvailability(gmsInstalled = true, gmsEnabled = true, gmsVersionCode = 253_800_000L)
        )
        assertEquals(
            CxpAvailability.SUPPORTED,
            AndroidCredentialExchange.classifyGmsAvailability(gmsInstalled = true, gmsEnabled = true, gmsVersionCode = 263_237_035L)
        )
    }

    @Test
    fun classifyFailureRoutesUnsupportedGmsAndMicroGErrorsToFallbackDialog() {
        val microgApiError = ImportCredentialsUnknownErrorException("17: API: IdentityCredential.API is not available on this device.")
        val microgGuidance = AndroidCredentialExchange.classifyFailure(microgApiError)!!
        assertTrue(microgGuidance.showFallbackDialog)
        assertEquals("migrate.cxpDialogUnavailableTitle", microgGuidance.titleKey)
        assertEquals("migrate.errCxpUnavailable", microgGuidance.bodyKey)

        val outdatedFallback = AndroidCredentialExchange.classifyFailure(
            ImportCredentialsSystemErrorException("internal error"),
            availability = CxpAvailability.GMS_OUTDATED
        )!!
        assertTrue(outdatedFallback.showFallbackDialog)
        assertEquals("migrate.cxpDialogUnavailableTitle", outdatedFallback.titleKey)
        assertEquals("migrate.errCxpUnavailable", outdatedFallback.bodyKey)

        val noSourceGuidance = AndroidCredentialExchange.classifyFailure(
            ImportCredentialsNoExportOptionException("no exporters")
        )!!
        assertTrue(noSourceGuidance.showFallbackDialog)
        assertEquals("migrate.cxpDialogNoSourceTitle", noSourceGuidance.titleKey)
        assertEquals("migrate.errCxpNoSource", noSourceGuidance.bodyKey)

        val oversized = AndroidCredentialExchange.classifyFailure(PickedFileTooLarge())!!
        assertFalse(oversized.showFallbackDialog)
        assertEquals("migrate.errFileTooLarge", oversized.bodyKey)
    }
}
