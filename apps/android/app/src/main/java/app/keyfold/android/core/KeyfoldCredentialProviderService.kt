package app.keyfold.android.core

import android.app.PendingIntent
import android.app.slice.Slice
import android.app.slice.SliceSpec
import android.content.Context
import android.content.Intent
import android.credentials.CreateCredentialException
import android.credentials.CreateCredentialResponse
import android.credentials.Credential
import android.credentials.GetCredentialException
import android.credentials.GetCredentialResponse
import android.graphics.drawable.Icon
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import android.service.credentials.Action
import android.service.credentials.BeginCreateCredentialRequest
import android.service.credentials.BeginCreateCredentialResponse
import android.service.credentials.BeginGetCredentialRequest
import android.service.credentials.BeginGetCredentialResponse
import android.service.credentials.CallingAppInfo
import android.service.credentials.ClearCredentialStateRequest
import android.service.credentials.CreateEntry
import android.service.credentials.CredentialEntry
import android.service.credentials.CredentialProviderService
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.annotation.RequiresApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.keyfold.android.R
import app.keyfold.android.ui.GroupedCard
import app.keyfold.android.ui.IndigoPrimaryButton
import app.keyfold.android.ui.KeyfoldTheme
import app.keyfold.android.ui.LocalIndigo
import app.keyfold.android.ui.kfTr
import com.google.gson.Gson
import com.google.gson.JsonParser
import java.io.File
import java.net.URI
import java.security.MessageDigest
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request

internal const val TYPE_PUBLIC_KEY_CREDENTIAL = "androidx.credentials.TYPE_PUBLIC_KEY_CREDENTIAL"
internal const val TYPE_PASSWORD_CREDENTIAL = "android.credentials.TYPE_PASSWORD_CREDENTIAL"
internal const val BUNDLE_KEY_PASSWORD_ID = "androidx.credentials.BUNDLE_KEY_ID"
internal const val BUNDLE_KEY_PASSWORD_VALUE = "androidx.credentials.BUNDLE_KEY_PASSWORD"
internal const val BUNDLE_KEY_ALLOWED_USER_IDS = "androidx.credentials.BUNDLE_KEY_ALLOWED_USER_IDS"
internal const val BUNDLE_KEY_REQUEST_JSON = "androidx.credentials.BUNDLE_KEY_REQUEST_JSON"
internal const val BUNDLE_KEY_CLIENT_DATA_HASH = "androidx.credentials.BUNDLE_KEY_CLIENT_DATA_HASH"
internal const val BUNDLE_KEY_REGISTRATION_RESPONSE_JSON = "androidx.credentials.BUNDLE_KEY_REGISTRATION_RESPONSE_JSON"
internal const val BUNDLE_KEY_AUTHENTICATION_RESPONSE_JSON = "androidx.credentials.BUNDLE_KEY_AUTHENTICATION_RESPONSE_JSON"

internal const val CREATE_DOM_INVALID_STATE_ERROR =
    "androidx.credentials.TYPE_CREATE_PUBLIC_KEY_CREDENTIAL_DOM_EXCEPTION/androidx.credentials.TYPE_INVALID_STATE_ERROR"
internal const val CREATE_DOM_NOT_SUPPORTED_ERROR =
    "androidx.credentials.TYPE_CREATE_PUBLIC_KEY_CREDENTIAL_DOM_EXCEPTION/androidx.credentials.TYPE_NOT_SUPPORTED_ERROR"
internal const val CREATE_DOM_DATA_ERROR =
    "androidx.credentials.TYPE_CREATE_PUBLIC_KEY_CREDENTIAL_DOM_EXCEPTION/androidx.credentials.TYPE_DATA_ERROR"
internal const val GET_DOM_DATA_ERROR =
    "androidx.credentials.TYPE_GET_PUBLIC_KEY_CREDENTIAL_DOM_EXCEPTION/androidx.credentials.TYPE_DATA_ERROR"

// Exact AndroidX Credential Manager Slice hints (placed on sub-Slice hints, never subType)
internal const val AUTH_ACTION_HINT_TITLE =
    "androidx.credentials.provider.authenticationAction.SLICE_HINT_TITLE"
internal const val AUTH_ACTION_HINT_PENDING_INTENT =
    "androidx.credentials.provider.authenticationAction.SLICE_HINT_PENDING_INTENT"

internal const val CREATE_ENTRY_HINT_ACCOUNT_NAME =
    "androidx.credentials.provider.createEntry.SLICE_HINT_USER_PROVIDER_ACCOUNT_NAME"
internal const val CREATE_ENTRY_HINT_NOTE =
    "androidx.credentials.provider.createEntry.SLICE_HINT_NOTE"
internal const val CREATE_ENTRY_HINT_PROFILE_ICON =
    "androidx.credentials.provider.createEntry.SLICE_HINT_PROFILE_ICON"
internal const val CREATE_ENTRY_HINT_PENDING_INTENT =
    "androidx.credentials.provider.createEntry.SLICE_HINT_PENDING_INTENT"

internal const val CRED_ENTRY_HINT_TITLE =
    "androidx.credentials.provider.credentialEntry.SLICE_HINT_USER_NAME"
internal const val CRED_ENTRY_HINT_SUBTITLE =
    "androidx.credentials.provider.credentialEntry.SLICE_HINT_CREDENTIAL_TYPE_DISPLAY_NAME"
internal const val CRED_ENTRY_HINT_TYPE_DISPLAY_NAME =
    "androidx.credentials.provider.credentialEntry.SLICE_HINT_TYPE_DISPLAY_NAME"
internal const val CRED_ENTRY_HINT_PROFILE_ICON =
    "androidx.credentials.provider.credentialEntry.SLICE_HINT_PROFILE_ICON"
internal const val CRED_ENTRY_HINT_PENDING_INTENT =
    "androidx.credentials.provider.credentialEntry.SLICE_HINT_PENDING_INTENT"
internal const val CRED_ENTRY_HINT_AUTO_ALLOWED =
    "androidx.credentials.provider.credentialEntry.SLICE_HINT_AUTO_ALLOWED"
internal const val CRED_ENTRY_HINT_OPTION_ID =
    "androidx.credentials.provider.credentialEntry.SLICE_HINT_OPTION_ID"
internal const val CRED_ENTRY_HINT_LAST_USED_TIME_MILLIS =
    "androidx.credentials.provider.credentialEntry.SLICE_HINT_LAST_USED_TIME_MILLIS"

private const val MAX_ASSET_LINKS_BYTES = 256 * 1024

internal enum class PasskeyFailureReason(val localeKey: String) {
    CALLER_UNVERIFIED("passkey.errCallerUnverified"),
    BROWSER_NOT_AUTHORIZED("passkey.errBrowserNotAuthorized"),
    INVALID_ORIGIN("passkey.errInvalidOrigin"),
    ASSET_LINKS_FAILED("passkey.errAssetLinksFailed"),
    VAULT_LOCKED("passkey.errVaultLocked"),
    VAULT_STORAGE("passkey.errVaultStorage"),
    IMPORT_BUSY("migrate.busy"),
    SCOPE_MISMATCH("passkey.errScopeMismatch"),
    CREATE_FAILED("passkey.errCreateFailed"),
    ASSERTION_FAILED("passkey.errAssertionFailed")
}

internal class PasskeyVerificationException(
    val reason: PasskeyFailureReason,
    message: String,
    cause: Throwable? = null
) : SecurityException(message, cause)

internal data class VerifiedPasskeyCaller(
    val validatedRpId: String,
    val originHost: String,
    val clientDataOrigin: String,
    val callerDisplay: String,
    val isPrivilegedBrowser: Boolean
)

internal data class CredentialIdFilter(
    val restricted: Boolean,
    val normalizedIds: List<String>,
    val malformed: Boolean = false
)

/**
 * Pure, JVM-testable WebAuthn / Android Digital Asset Links / Privileged Browser / Slice helpers
 * for [KeyfoldCredentialProviderService] and [KeyfoldPasskeyActivity].
 */
internal object PasskeyCredentialHelpers {
    /**
     * Release-only SHA-256 signing certificate fingerprints for trusted privileged browsers
     * (sourced from Google's official GPM passkeys privileged-apps list; debug/userdebug keys
     * are strictly excluded so arbitrary apps with `CREDENTIAL_MANAGER_SET_ORIGIN` can never
     * impersonate a browser and bypass Digital Asset Links).
     */
    internal val PRIVILEGED_BROWSER_CERTS: Map<String, Set<String>> = mapOf(
        "app.vanadium.browser" to setOf("C6:AD:B8:B8:3C:6D:4C:17:D2:92:AF:DE:56:FD:48:8A:51:D3:16:FF:8F:2C:11:C5:41:02:23:BF:F8:A7:DB:B3"),
        "com.android.chrome" to setOf("F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83"),
        "com.brave.browser" to setOf("9C:2D:B7:05:13:51:5F:DB:FB:BC:58:5B:3E:DF:3D:71:23:D4:DC:67:C9:4F:FD:30:63:61:C1:D7:9B:BF:18:AC"),
        "com.brave.browser_beta" to setOf("9C:2D:B7:05:13:51:5F:DB:FB:BC:58:5B:3E:DF:3D:71:23:D4:DC:67:C9:4F:FD:30:63:61:C1:D7:9B:BF:18:AC"),
        "com.brave.browser_nightly" to setOf("9C:2D:B7:05:13:51:5F:DB:FB:BC:58:5B:3E:DF:3D:71:23:D4:DC:67:C9:4F:FD:30:63:61:C1:D7:9B:BF:18:AC"),
        "com.chrome.beta" to setOf(
            "3D:7A:12:23:01:9A:A3:9D:9E:A0:E3:43:6A:B7:C0:89:6B:FB:4F:B6:79:F4:DE:5F:E7:C2:3F:32:6C:8F:99:4A",
            "DA:63:3D:34:B6:9E:63:AE:21:03:B4:9D:53:CE:05:2F:C5:F7:F3:C5:3A:AB:94:FD:C2:A2:08:BD:FD:14:24:9C"
        ),
        "com.chrome.canary" to setOf("20:19:DF:A1:FB:23:EF:BF:70:C5:BC:D1:44:3C:5B:EA:B0:4F:3F:2F:F4:36:6E:9A:C1:E3:45:76:39:A2:4C:FC"),
        "com.chrome.dev" to setOf(
            "3D:7A:12:23:01:9A:A3:9D:9E:A0:E3:43:6A:B7:C0:89:6B:FB:4F:B6:79:F4:DE:5F:E7:C2:3F:32:6C:8F:99:4A",
            "90:44:EE:5F:EE:4B:BC:5E:21:DD:44:66:54:31:C4:EB:1F:1F:71:A3:27:16:A0:BC:92:7B:CB:B3:92:33:CA:BF"
        ),
        "com.duckduckgo.mobile.android" to setOf("BB:7B:B3:1C:57:3C:46:A1:DA:7F:C5:C5:28:A6:AC:F4:32:10:84:56:FE:EC:50:81:0C:7F:33:69:4E:B3:D2:D4"),
        "com.google.android.gms" to setOf(
            "7C:E8:3C:1B:71:F3:D5:72:FE:D0:4C:8D:40:C5:CB:10:FF:75:E6:D8:7D:9D:F6:FB:D5:3F:04:68:C2:90:50:53",
            "D2:2C:C5:00:29:9F:B2:28:73:A0:1A:01:0D:E1:C8:2F:BE:4D:06:11:19:B9:48:14:DD:30:1D:AB:50:CB:76:78",
            "F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83"
        ),
        "com.microsoft.emmx" to setOf("01:E1:99:97:10:A8:2C:27:49:B4:D5:0C:44:5D:C8:5D:67:0B:61:36:08:9D:0A:76:6A:73:82:7C:82:A1:EA:C9"),
        "com.microsoft.emmx.beta" to setOf("01:E1:99:97:10:A8:2C:27:49:B4:D5:0C:44:5D:C8:5D:67:0B:61:36:08:9D:0A:76:6A:73:82:7C:82:A1:EA:C9"),
        "com.microsoft.emmx.canary" to setOf("01:E1:99:97:10:A8:2C:27:49:B4:D5:0C:44:5D:C8:5D:67:0B:61:36:08:9D:0A:76:6A:73:82:7C:82:A1:EA:C9"),
        "com.microsoft.emmx.dev" to setOf("01:E1:99:97:10:A8:2C:27:49:B4:D5:0C:44:5D:C8:5D:67:0B:61:36:08:9D:0A:76:6A:73:82:7C:82:A1:EA:C9"),
        "com.opera.browser" to setOf("5D:6A:FB:F8:7F:65:2A:F0:46:47:AD:A0:DF:63:4C:F2:23:70:90:0B:16:4B:09:D5:0B:D2:3A:A2:CB:52:85:B8"),
        "com.opera.browser.beta" to setOf("5D:6A:FB:F8:7F:65:2A:F0:46:47:AD:A0:DF:63:4C:F2:23:70:90:0B:16:4B:09:D5:0B:D2:3A:A2:CB:52:85:B8"),
        "com.opera.mini.native" to setOf("57:AC:BC:52:5F:1B:2E:BD:19:19:6C:D6:F0:14:39:7C:C9:10:FD:18:84:1E:0A:E8:50:FE:BC:3E:1E:59:3F:F2"),
        "com.sec.android.app.sbrowser" to setOf("34:DF:0E:7A:9F:1C:F1:89:2E:45:C0:56:B4:97:3C:D8:1C:CF:14:8A:40:50:D1:1A:EA:4A:C5:A6:5F:90:0A:42"),
        "com.sec.android.app.sbrowser.beta" to setOf("34:DF:0E:7A:9F:1C:F1:89:2E:45:C0:56:B4:97:3C:D8:1C:CF:14:8A:40:50:D1:1A:EA:4A:C5:A6:5F:90:0A:42"),
        "com.vivaldi.browser" to setOf("E8:A7:85:44:65:5B:A8:C0:98:17:F7:32:76:8F:56:89:B1:66:2E:C4:B2:BC:5A:0B:C0:EC:13:8D:33:CA:3D:1E"),
        "com.vivaldi.browser.snapshot" to setOf("E8:A7:85:44:65:5B:A8:C0:98:17:F7:32:76:8F:56:89:B1:66:2E:C4:B2:BC:5A:0B:C0:EC:13:8D:33:CA:3D:1E"),
        "com.yandex.browser" to setOf("AC:A4:05:DE:D8:B2:5C:B2:E8:C6:DA:69:42:5D:2B:43:07:D0:87:C1:27:6F:C0:6A:D5:94:27:31:CC:C5:1D:BA"),
        "org.chromium.chrome" to setOf("C6:AD:B8:B8:3C:6D:4C:17:D2:92:AF:DE:56:FD:48:8A:51:D3:16:FF:8F:2C:11:C5:41:02:23:BF:F8:A7:DB:B3"),
        "org.mozilla.fenix" to setOf("50:04:77:90:88:E7:F9:88:D5:BC:5C:C5:F8:79:8F:EB:F4:F8:CD:08:4A:1B:2A:46:EF:D4:C8:EE:4A:EA:F2:11"),
        "org.mozilla.firefox" to setOf("A7:8B:62:A5:16:5B:44:94:B2:FE:AD:9E:76:A2:80:D2:2D:93:7F:EE:62:51:AE:CE:59:94:46:B2:EA:31:9B:04"),
        "org.mozilla.firefox_beta" to setOf("A7:8B:62:A5:16:5B:44:94:B2:FE:AD:9E:76:A2:80:D2:2D:93:7F:EE:62:51:AE:CE:59:94:46:B2:EA:31:9B:04"),
        "org.mozilla.focus" to setOf("62:03:A4:73:BE:36:D6:4E:E3:7F:87:FA:50:0E:DB:C7:9E:AB:93:06:10:AB:9B:9F:A4:CA:7D:5C:1F:1B:4F:FC"),
        "org.mozilla.klar" to setOf("62:03:A4:73:BE:36:D6:4E:E3:7F:87:FA:50:0E:DB:C7:9E:AB:93:06:10:AB:9B:9F:A4:CA:7D:5C:1F:1B:4F:FC")
    )

    fun isPrivilegedBrowser(packageName: String, certFingerprintsUpper: Set<String>): Boolean {
        val allowed = PRIVILEGED_BROWSER_CERTS[packageName] ?: return false
        return certFingerprintsUpper.any { it.trim().uppercase() in allowed }
    }

    @Suppress("DEPRECATION")
    fun isVerifiedPrivilegedPackage(context: Context, packageName: String?): Boolean {
        val pkg = packageName?.trim().orEmpty()
        if (pkg.isEmpty() || pkg !in PRIVILEGED_BROWSER_CERTS) return false
        val pm = context.applicationContext.packageManager
        val signatures = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val info = pm.getPackageInfo(pkg, android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES)
                val signingInfo = info.signingInfo ?: return@runCatching null
                if (signingInfo.hasMultipleSigners()) {
                    signingInfo.apkContentsSigners
                } else {
                    signingInfo.signingCertificateHistory ?: signingInfo.apkContentsSigners
                }
            } else {
                pm.getPackageInfo(pkg, android.content.pm.PackageManager.GET_SIGNATURES).signatures
            }
        }.getOrNull()
        if (signatures.isNullOrEmpty()) return false
        val certFps = signatures.map { computeCertHashes(it.toByteArray()).first }.toSet()
        return isPrivilegedBrowser(pkg, certFps)
    }
    private val dalHttpClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(5, TimeUnit.SECONDS)
            .readTimeout(5, TimeUnit.SECONDS)
            .callTimeout(8, TimeUnit.SECONDS)
            .followRedirects(false)
            .followSslRedirects(false)
            .build()
    }

    /**
     * Strictly extracts a JSON string property (`isJsonPrimitive && isString`), returning `""`
     * for missing keys or non-string primitives (booleans/numbers/objects/arrays) so e.g.
     * `{"challenge": true}` is NEVER coerced to `"true"` (`F354`).
     */
    fun extractJsonStrictString(rawJson: String, vararg keys: String): String {
        if (rawJson.isBlank()) return ""
        return runCatching {
            var cur = JsonParser.parseString(rawJson)
            for (k in keys) {
                if (!cur.isJsonObject) return@runCatching ""
                cur = cur.asJsonObject.get(k) ?: return@runCatching ""
            }
            if (cur.isJsonPrimitive && cur.asJsonPrimitive.isString) cur.asString else ""
        }.getOrDefault("")
    }

    fun extractJsonString(rawJson: String, vararg keys: String): String =
        extractJsonStrictString(rawJson, *keys)

    private val MIN_INT_BD = java.math.BigDecimal(Int.MIN_VALUE)
    private val MAX_INT_BD = java.math.BigDecimal(Int.MAX_VALUE)

    /**
     * Parses a strict 32-bit signed integer COSE algorithm ID (`F373`/`F573`), rejecting non-numbers,
     * fractional values (e.g. `-7.5`), huge-exponent DoS inputs (e.g. `1e10000000`), and out-of-range
     * integers (e.g. `4294967289`) WITHOUT expanding oversized BigIntegers in memory.
     */
    private fun parseStrictCoseAlgInt(el: com.google.gson.JsonElement?): Int? {
        if (el == null || !el.isJsonPrimitive || !el.asJsonPrimitive.isNumber) return null
        val raw = el.asString.trim()
        if (raw.isEmpty() || raw.length > 64) return null
        val bd = runCatching { java.math.BigDecimal(raw) }.getOrNull() ?: return null
        if (bd.signum() == 0) return 0
        // O(1) magnitude check BEFORE `stripTrailingZeros()` or integer conversion (`F573`).
        if (bd.compareTo(MIN_INT_BD) < 0 || bd.compareTo(MAX_INT_BD) > 0) return null
        val normalized = bd.stripTrailingZeros()
        if (normalized.scale() > 0) return null
        return runCatching { normalized.intValueExact() }.getOrNull()
    }

    fun isEs256Supported(requestJson: String): Boolean {
        if (requestJson.isBlank()) return true
        return runCatching {
            val root = JsonParser.parseString(requestJson).asJsonObject
            val arr = root.getAsJsonArray("pubKeyCredParams") ?: return@runCatching true
            if (arr.size() == 0) return@runCatching true
            arr.any { el ->
                if (!el.isJsonObject) return@any false
                val obj = el.asJsonObject
                val type = obj.get("type")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString
                val alg = parseStrictCoseAlgInt(obj.get("alg"))
                type == "public-key" && alg == -7
            }
        }.getOrDefault(false)
    }

    /**
     * Enforces hard WebAuthn registration requirements that Keyfold's platform software
     * authenticator cannot satisfy (`F239`/`F241`): ES256 (`type == "public-key"`, `alg == -7`),
     * `authenticatorAttachment != "cross-platform"`, and `extensions.largeBlob.support != "required"`.
     */
    fun unsupportedCreateRequirementReason(requestJson: String): String? {
        if (requestJson.isBlank()) return null
        return runCatching {
            val rootEl = JsonParser.parseString(requestJson)
            if (!rootEl.isJsonObject) return@runCatching "Malformed WebAuthn creation options"
            val root = rootEl.asJsonObject
            if (!isEs256Supported(requestJson)) {
                return@runCatching "Only ES256 (-7) passkeys are supported by Keyfold"
            }
            val authSel = root.get("authenticatorSelection")?.takeIf { it.isJsonObject }?.asJsonObject
            val attachment = authSel?.get("authenticatorAttachment")?.takeIf { it.isJsonPrimitive }?.asString
            if (attachment.equals("cross-platform", ignoreCase = true)) {
                return@runCatching "Cross-platform security keys are not supported by Keyfold"
            }
            val exts = root.get("extensions")?.takeIf { it.isJsonObject }?.asJsonObject
            val largeBlob = exts?.get("largeBlob")?.takeIf { it.isJsonObject }?.asJsonObject
            val lbSupport = largeBlob?.get("support")?.takeIf { it.isJsonPrimitive }?.asString
            if (lbSupport.equals("required", ignoreCase = true)) {
                return@runCatching "Required largeBlob extension is not supported by Keyfold"
            }
            if (exts?.get("enforceCredentialProtectionPolicy")
                    ?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isBoolean }
                    ?.asBoolean == true
            ) {
                return@runCatching "Enforced credentialProtectionPolicy extension is not supported by Keyfold"
            }
            if (exts?.get("minPinLength")
                    ?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isBoolean }
                    ?.asBoolean == true
            ) {
                return@runCatching "minPinLength extension is not supported by Keyfold"
            }
            val payment = exts?.get("payment")?.takeIf { it.isJsonObject }?.asJsonObject
            if (payment?.get("isPayment")
                    ?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isBoolean }
                    ?.asBoolean == true
            ) {
                return@runCatching "Secure Payment Confirmation credentials are handled by the browser"
            }
            null
        }.getOrElse { "Malformed WebAuthn creation options" }
    }

    /**
     * Validates ALL required WebAuthn `PublicKeyCredentialCreationOptions` fields for a full
     * registration (`CREATE`) request (`F318`), kept separate from `BeginCreateCredential`
     * candidate queries where Android may omit complete creation fields. Returns `null` when
     * valid, or a descriptive error reason to fail with `CREATE_DOM_DATA_ERROR`.
     */
    fun validateFullCreateRequestJson(requestJson: String): String? {
        if (requestJson.isBlank()) return "Missing WebAuthn creation options"
        return runCatching {
            val rootEl = JsonParser.parseString(requestJson)
            if (!rootEl.isJsonObject) return@runCatching "Malformed WebAuthn creation options"
            val root = rootEl.asJsonObject

            val rpEl = root.get("rp")
            if (rpEl == null || !rpEl.isJsonObject) return@runCatching "Missing WebAuthn rp entity"
            val rpObj = rpEl.asJsonObject
            val rpNameEl = rpObj.get("name")
            if (rpNameEl == null || !rpNameEl.isJsonPrimitive || !rpNameEl.asJsonPrimitive.isString) {
                return@runCatching "Missing WebAuthn rp.name"
            }
            val rpIdEl = rpObj.get("id")
            if (rpIdEl != null && !rpIdEl.isJsonNull) {
                if (!rpIdEl.isJsonPrimitive || !rpIdEl.asJsonPrimitive.isString || rpIdEl.asString.isBlank()) {
                    return@runCatching "Invalid WebAuthn rp.id"
                }
            }

            val userEl = root.get("user")
            if (userEl == null || !userEl.isJsonObject) return@runCatching "Missing WebAuthn user entity"
            val userObj = userEl.asJsonObject
            val userNameEl = userObj.get("name")
            if (userNameEl == null || !userNameEl.isJsonPrimitive || !userNameEl.asJsonPrimitive.isString) {
                return@runCatching "Missing WebAuthn user.name"
            }
            val userDisplayEl = userObj.get("displayName")
            if (userDisplayEl == null || !userDisplayEl.isJsonPrimitive || !userDisplayEl.asJsonPrimitive.isString) {
                return@runCatching "Missing WebAuthn user.displayName"
            }
            val userIdEl = userObj.get("id")
            val rawUserId = userIdEl
                ?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }
                ?.asString
                .orEmpty()
            val userIdBytes = decodeStrictWebAuthnUserHandle(rawUserId)
            if (userIdBytes == null) {
                return@runCatching "WebAuthn user.id must be valid Base64URL between 1 and 64 bytes"
            }

            val challengeEl = root.get("challenge")
            val rawChallenge = challengeEl
                ?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }
                ?.asString
                .orEmpty()
            if (!isValidWebAuthnChallenge(rawChallenge)) {
                return@runCatching "WebAuthn challenge is missing or invalid Base64URL"
            }

            val paramsEl = root.get("pubKeyCredParams")
            if (paramsEl == null || !paramsEl.isJsonArray) {
                return@runCatching "Missing WebAuthn pubKeyCredParams"
            }
            for (el in paramsEl.asJsonArray) {
                if (!el.isJsonObject) return@runCatching "Malformed WebAuthn pubKeyCredParams entry"
                val obj = el.asJsonObject
                val typeEl = obj.get("type")
                val alg = parseStrictCoseAlgInt(obj.get("alg"))
                if (typeEl == null || !typeEl.isJsonPrimitive || !typeEl.asJsonPrimitive.isString ||
                    alg == null
                ) {
                    return@runCatching "Malformed WebAuthn pubKeyCredParams entry"
                }
            }
            null
        }.getOrElse { "Malformed WebAuthn creation options" }
    }

    /**
     * Validates a strict WebAuthn Base64URL string (`[A-Za-z0-9_-]` with optional valid `=`
     * padding and zero whitespace) and returns its canonical UNPADDED Base64URL encoding
     * (`F306`/`F330`/`F331`), or `null` if invalid or empty.
     */
    fun canonicalWebAuthnBase64Url(raw: String): String? {
        if (raw.isEmpty() || raw.any { it.isWhitespace() }) return null
        val body = raw.trimEnd('=')
        val padLen = raw.length - body.length
        if (padLen > 2 || body.isEmpty()) return null
        if (!body.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' }) {
            return null
        }
        if (padLen > 0 && raw.length % 4 != 0) return null
        val decoded = raw.fromBase64UrlFlexible() ?: return null
        if (decoded.isEmpty()) return null
        return decoded.toBase64UrlNoPad()
    }

    fun extractCredentialIdFilter(requestJson: String, arrayKey: String): CredentialIdFilter {
        if (requestJson.isBlank()) {
            return CredentialIdFilter(restricted = false, normalizedIds = emptyList(), malformed = false)
        }
        return try {
            val rootEl = JsonParser.parseString(requestJson)
            if (!rootEl.isJsonObject) {
                return CredentialIdFilter(restricted = true, normalizedIds = emptyList(), malformed = true)
            }
            val rawEl = rootEl.asJsonObject.get(arrayKey)
                ?: return CredentialIdFilter(restricted = false, normalizedIds = emptyList(), malformed = false)
            if (rawEl.isJsonNull || !rawEl.isJsonArray) {
                // Explicit JSON `null` for non-nullable WebAuthn `allowCredentials`/`excludeCredentials`
                // sequences is malformed (`F588`), NEVER equivalent to an omitted filter!
                return CredentialIdFilter(restricted = true, normalizedIds = emptyList(), malformed = true)
            }
            val arr = rawEl.asJsonArray
            if (arr.size() == 0) {
                return CredentialIdFilter(restricted = false, normalizedIds = emptyList(), malformed = false)
            }
            val normalized = LinkedHashSet<String>()
            // Strictly validate EVERY `PublicKeyCredentialDescriptor` entry (`F330`):
            // require JSON object, string `type == "public-key"`, strict Base64URL string `id`,
            // and optional string-array `transports`. Any invalid entry fails the whole filter.
            for (el in arr) {
                if (!el.isJsonObject) {
                    return CredentialIdFilter(restricted = true, normalizedIds = emptyList(), malformed = true)
                }
                val obj = el.asJsonObject
                val typeEl = obj.get("type")
                if (typeEl == null || !typeEl.isJsonPrimitive || !typeEl.asJsonPrimitive.isString ||
                    typeEl.asString != "public-key"
                ) {
                    return CredentialIdFilter(restricted = true, normalizedIds = emptyList(), malformed = true)
                }
                val idEl = obj.get("id")
                if (idEl == null || !idEl.isJsonPrimitive || !idEl.asJsonPrimitive.isString) {
                    return CredentialIdFilter(restricted = true, normalizedIds = emptyList(), malformed = true)
                }
                val canonicalId = canonicalWebAuthnBase64Url(idEl.asString)
                    ?: return CredentialIdFilter(restricted = true, normalizedIds = emptyList(), malformed = true)
                val transportsEl = obj.get("transports")
                if (transportsEl != null) {
                    // Reject explicit JSON `null` or non-array `transports` (`F602`), matching
                    // non-nullable WebIDL `sequence<DOMString>`.
                    if (transportsEl.isJsonNull || !transportsEl.isJsonArray) {
                        return CredentialIdFilter(restricted = true, normalizedIds = emptyList(), malformed = true)
                    }
                    for (t in transportsEl.asJsonArray) {
                        if (!t.isJsonPrimitive || !t.asJsonPrimitive.isString) {
                            return CredentialIdFilter(restricted = true, normalizedIds = emptyList(), malformed = true)
                        }
                    }
                }
                normalized.add(canonicalId)
            }
            CredentialIdFilter(
                restricted = true,
                normalizedIds = normalized.toList(),
                malformed = false
            )
        } catch (_: Throwable) {
            CredentialIdFilter(restricted = true, normalizedIds = emptyList(), malformed = true)
        }
    }

    fun extractCredentialIds(requestJson: String, arrayKey: String): List<String> =
        extractCredentialIdFilter(requestJson, arrayKey).normalizedIds

    /**
     * Strictly validates & decodes a WebAuthn `user.id` Base64URL string (1..64 bytes, rejecting
     * embedded `=`, whitespace, or standard Base64 `+`/`/`, `F353`).
     */
    fun decodeStrictWebAuthnUserHandle(raw: String): ByteArray? {
        val canonical = canonicalWebAuthnBase64Url(raw) ?: return null
        val bytes = canonical.fromBase64UrlFlexible() ?: return null
        return if (bytes.isEmpty() || bytes.size > 64) null else bytes
    }

    /**
     * Validates a WebAuthn `challenge` string and returns its canonical unpadded Base64URL form
     * per WebAuthn `CollectedClientData.challenge` (`F306`/`F331`), or `null` if invalid.
     */
    fun canonicalWebAuthnChallenge(raw: String): String? = canonicalWebAuthnBase64Url(raw)

    fun isValidWebAuthnChallenge(raw: String): Boolean = canonicalWebAuthnChallenge(raw) != null

    /**
     * Builds WebAuthn `CollectedClientData` JSON with a canonically re-encoded unpadded Base64URL
     * challenge (`F331`).
     */
    fun buildClientDataJson(type: String, canonicalChallenge: String, origin: String): String =
        Gson().toJson(
            mapOf(
                "type" to type,
                "challenge" to canonicalChallenge,
                "origin" to origin,
                "crossOrigin" to false
            )
        )

    fun computeCertHashes(certBytes: ByteArray): Pair<String, String> {
        val digest = MessageDigest.getInstance("SHA-256").digest(certBytes)
        val colonUpperHex = digest.joinToString(":") { b -> "%02X".format(b.toInt() and 0xFF) }
        val base64Url = digest.toBase64UrlNoPad()
        return colonUpperHex to base64Url
    }

    /**
     * Resolves the effective RP ID for credential selection (`F275`):
     * - Returns explicit normalized [requestRpId] when provided.
     * - When [requestRpId] is omitted AND the caller is an authorized privileged browser with
     *   a valid [rawOrigin], resolves the origin's host via [validateBrowserOrigin].
     * - Otherwise (native Android caller missing `rpId`, or unauthorized caller supplying `origin`),
     *   returns `""` (fail-closed) so native callers without an explicit `rpId` stay rejected.
     */
    fun resolveSelectionRpId(
        packageName: String?,
        certFingerprintsUpper: Set<String>,
        rawOrigin: String?,
        requestRpId: String
    ): String {
        val explicit = requestRpId.trim()
        if (explicit.isNotEmpty()) {
            return runCatching { RustCryptoCore.passkeyValidateRpId(explicit, explicit) }.getOrDefault("")
        }
        val origin = rawOrigin?.trim().orEmpty()
        if (origin.isEmpty() || packageName.isNullOrBlank() || certFingerprintsUpper.isEmpty()) {
            return ""
        }
        if (!isPrivilegedBrowser(packageName, certFingerprintsUpper)) {
            return ""
        }
        return runCatching { validateBrowserOrigin(origin, "").validatedRpId }.getOrDefault("")
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    fun resolveSelectionRpId(callingAppInfo: CallingAppInfo?, requestRpId: String): String {
        val explicit = requestRpId.trim()
        if (explicit.isNotEmpty()) {
            return runCatching { RustCryptoCore.passkeyValidateRpId(explicit, explicit) }.getOrDefault("")
        }
        val info = callingAppInfo ?: return ""
        val rawOrigin = info.origin?.trim().orEmpty()
        if (rawOrigin.isEmpty()) return ""
        val signingInfo = info.signingInfo
        val signatures = if (signingInfo.hasMultipleSigners()) {
            signingInfo.apkContentsSigners
        } else {
            signingInfo.signingCertificateHistory ?: signingInfo.apkContentsSigners
        } ?: return ""
        val fps = signatures.map { computeCertHashes(it.toByteArray()).first }.toSet()
        return resolveSelectionRpId(info.packageName, fps, rawOrigin, "")
    }

    fun failureReasonLocaleKey(error: Throwable, isCreate: Boolean): String = when (error) {
        is PasskeyVerificationException -> error.reason.localeKey
        is VaultActionException -> when (error.kind) {
            VaultActionException.Kind.LOCKED -> PasskeyFailureReason.VAULT_LOCKED.localeKey
            VaultActionException.Kind.SHARED_STORAGE_INCOMPLETE -> PasskeyFailureReason.VAULT_STORAGE.localeKey
            VaultActionException.Kind.IMPORT_IN_PROGRESS -> PasskeyFailureReason.IMPORT_BUSY.localeKey
            VaultActionException.Kind.MISSING_PASSKEY_PRIVATE_KEY -> PasskeyFailureReason.SCOPE_MISMATCH.localeKey
            else -> if (isCreate) PasskeyFailureReason.CREATE_FAILED.localeKey else PasskeyFailureReason.ASSERTION_FAILED.localeKey
        }
        is KeyfoldCryptoException -> when (error.code) {
            KF_ERR_SCOPE_MISMATCH -> PasskeyFailureReason.SCOPE_MISMATCH.localeKey
            else -> if (isCreate) PasskeyFailureReason.CREATE_FAILED.localeKey else PasskeyFailureReason.ASSERTION_FAILED.localeKey
        }
        is java.io.IOException -> PasskeyFailureReason.VAULT_STORAGE.localeKey
        is SecurityException -> PasskeyFailureReason.CALLER_UNVERIFIED.localeKey
        else -> if (isCreate) PasskeyFailureReason.CREATE_FAILED.localeKey else PasskeyFailureReason.ASSERTION_FAILED.localeKey
    }

    fun localizedFailureMessage(context: Context, error: Throwable, isCreate: Boolean): String =
        KeyfoldI18n.tr(context, failureReasonLocaleKey(error, isCreate))

    /**
     * Validates a browser-provided WebAuthn origin strictly against [rpId] via the shared Rust core.
     * Preserves a single trailing DNS root dot in [clientDataOrigin] while normalizing [validatedRpId] (`F1116`).
     * Never falls back to [rpId] when [rawOrigin] is malformed or missing.
     */
    fun validateBrowserOrigin(rawOrigin: String, rpId: String): VerifiedPasskeyCaller {
        val trimmed = rawOrigin.trim()
        if (trimmed.isEmpty()) {
            throw PasskeyVerificationException(PasskeyFailureReason.INVALID_ORIGIN, "Missing browser origin")
        }
        val (validatedRp, canonicalOrigin) = try {
            RustCryptoCore.passkeyValidateWebOrigin(trimmed, "", rpId.trim())
        } catch (e: Exception) {
            throw PasskeyVerificationException(PasskeyFailureReason.INVALID_ORIGIN, "Invalid browser origin: ${e.message}", e)
        }
        val authority = canonicalOrigin.substringAfter("://")
        val host = authority.substringBefore(':').trimEnd('.')
        return VerifiedPasskeyCaller(
            validatedRpId = validatedRp,
            originHost = host,
            clientDataOrigin = canonicalOrigin,
            callerDisplay = canonicalOrigin,
            isPrivilegedBrowser = true
        )
    }

    /**
     * Parses a Digital Asset Links `assetlinks.json` payload and returns the matched
     * colon-separated uppercase SHA-256 certificate fingerprint if [packageName] is
     * explicitly authorized for `delegate_permission/common.get_login_creds`.
     */
    fun verifyAssetLinksJson(
        json: String,
        packageName: String,
        certFingerprintsUpper: Set<String>
    ): String? {
        if (json.isBlank() || packageName.isBlank() || certFingerprintsUpper.isEmpty()) return null
        val normalizedWanted = certFingerprintsUpper.map { it.trim().uppercase() }.toSet()
        return runCatching {
            val root = JsonParser.parseString(json)
            if (!root.isJsonArray) return@runCatching null
            for (el in root.asJsonArray) {
                if (!el.isJsonObject) continue
                val stmt = el.asJsonObject
                val relations = stmt.getAsJsonArray("relation") ?: continue
                val hasLoginRelation = relations.any { r ->
                    r.isJsonPrimitive && r.asString == "delegate_permission/common.get_login_creds"
                }
                if (!hasLoginRelation) continue
                val target = stmt.getAsJsonObject("target") ?: continue
                if (target.get("namespace")?.asString != "android_app") continue
                if (target.get("package_name")?.asString != packageName) continue
                val fps = target.getAsJsonArray("sha256_cert_fingerprints") ?: continue
                for (fpEl in fps) {
                    if (!fpEl.isJsonPrimitive) continue
                    val fp = fpEl.asString.trim().uppercase()
                    if (fp in normalizedWanted) return@runCatching fp
                }
            }
            null
        }.getOrNull()
    }

    private fun fetchAssetLinksJson(validatedRpId: String): String {
        val url = "https://$validatedRpId/.well-known/assetlinks.json"
        val req = Request.Builder()
            .url(url)
            .header("Accept", "application/json")
            .get()
            .build()
        dalHttpClient.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) {
                throw PasskeyVerificationException(
                    PasskeyFailureReason.ASSET_LINKS_FAILED,
                    "Digital Asset Links check failed (HTTP ${resp.code}) for $validatedRpId"
                )
            }
            val body = resp.body ?: throw PasskeyVerificationException(
                PasskeyFailureReason.ASSET_LINKS_FAILED,
                "Empty Digital Asset Links response for $validatedRpId"
            )
            val source = body.source()
            source.request(MAX_ASSET_LINKS_BYTES.toLong() + 1L)
            if (source.buffer.size > MAX_ASSET_LINKS_BYTES) {
                throw PasskeyVerificationException(
                    PasskeyFailureReason.ASSET_LINKS_FAILED,
                    "Digital Asset Links response too large"
                )
            }
            return source.buffer.readUtf8()
        }
    }

    /**
     * Verifies the calling browser origin OR native Android app signing certificate against
     * `https://<rpId>/.well-known/assetlinks.json`. Always fails closed if unverified.
     */
    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    suspend fun verifyCallerAndBuildOrigin(
        callingAppInfo: CallingAppInfo?,
        parsedRpId: String
    ): VerifiedPasskeyCaller = withContext(Dispatchers.IO) {
        val info = callingAppInfo
            ?: throw PasskeyVerificationException(
                PasskeyFailureReason.CALLER_UNVERIFIED,
                "Missing calling application identity"
            )
        val signingInfo = info.signingInfo
        val signatures = if (signingInfo.hasMultipleSigners()) {
            signingInfo.apkContentsSigners
        } else {
            signingInfo.signingCertificateHistory ?: signingInfo.apkContentsSigners
        }
        if (signatures.isNullOrEmpty()) {
            throw PasskeyVerificationException(
                PasskeyFailureReason.CALLER_UNVERIFIED,
                "Unable to read caller APK signing certificates"
            )
        }
        val fpToOrigin = LinkedHashMap<String, String>()
        for (sig in signatures) {
            val (fpUpper, b64Url) = computeCertHashes(sig.toByteArray())
            fpToOrigin[fpUpper] = "android:apk-key-hash:$b64Url"
        }

        val rawOrigin = info.origin?.trim().orEmpty()
        if (rawOrigin.isNotEmpty()) {
            // `CREDENTIAL_MANAGER_SET_ORIGIN` is PROTECTION_NORMAL on Android, so a non-empty
            // `origin` MUST ONLY be trusted after verifying the caller's package & release cert
            // against our privileged browser allowlist.
            if (!isPrivilegedBrowser(info.packageName, fpToOrigin.keys)) {
                throw PasskeyVerificationException(
                    PasskeyFailureReason.BROWSER_NOT_AUTHORIZED,
                    "Caller '${info.packageName}' is not an authorized privileged browser for delegated WebAuthn origins"
                )
            }
            return@withContext validateBrowserOrigin(rawOrigin, parsedRpId)
        }

        // Native Android app caller: MUST verify package + signing cert via HTTPS Digital Asset Links.
        // Pass raw trimmed RP ID to core BEFORE any Unicode case-folding (`F902`).
        val cleanRp = parsedRpId.trim()
        if (cleanRp.isEmpty()) {
            throw PasskeyVerificationException(
                PasskeyFailureReason.INVALID_ORIGIN,
                "Missing Relying Party ID"
            )
        }
        val validatedRp = try {
            RustCryptoCore.passkeyValidateRpId(cleanRp, cleanRp)
        } catch (e: Exception) {
            throw PasskeyVerificationException(
                PasskeyFailureReason.INVALID_ORIGIN,
                "Invalid Relying Party ID: ${e.message}",
                e
            )
        }

        val dalJson = try {
            fetchAssetLinksJson(validatedRp)
        } catch (e: PasskeyVerificationException) {
            throw e
        } catch (e: Exception) {
            throw PasskeyVerificationException(
                PasskeyFailureReason.ASSET_LINKS_FAILED,
                "Failed to fetch Digital Asset Links for $validatedRp: ${e.message}",
                e
            )
        }
        val matchedFp = verifyAssetLinksJson(dalJson, info.packageName, fpToOrigin.keys)
            ?: throw PasskeyVerificationException(
                PasskeyFailureReason.ASSET_LINKS_FAILED,
                "App '${info.packageName}' is not authorized by https://$validatedRp/.well-known/assetlinks.json"
            )
        VerifiedPasskeyCaller(
            validatedRpId = validatedRp,
            originHost = validatedRp,
            clientDataOrigin = fpToOrigin.getValue(matchedFp),
            callerDisplay = info.packageName,
            isPrivilegedBrowser = false
        )
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    @Suppress("DEPRECATION")
    fun buildAuthActionSlice(title: String, pendingIntent: PendingIntent): Slice {
        val spec = SliceSpec("AuthenticationAction", 1)
        val actionSubSlice = Slice.Builder(Uri.parse("content://app.keyfold/passkey/auth/pi"), spec)
            .addHints(listOf(AUTH_ACTION_HINT_PENDING_INTENT))
            .build()
        return Slice.Builder(Uri.parse("content://app.keyfold/passkey/auth"), spec)
            .addText(title, null, listOf(AUTH_ACTION_HINT_TITLE))
            .addAction(pendingIntent, actionSubSlice, null)
            .build()
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    @Suppress("DEPRECATION")
    fun buildCreateEntrySlice(
        context: Context,
        accountName: String,
        description: String,
        pendingIntent: PendingIntent
    ): Slice {
        val spec = SliceSpec("CreateEntry", 1)
        val actionSubSlice = Slice.Builder(Uri.parse("content://app.keyfold/passkey/create/pi"), spec)
            .addHints(listOf(CREATE_ENTRY_HINT_PENDING_INTENT))
            .build()
        return Slice.Builder(Uri.parse("content://app.keyfold/passkey/create"), spec)
            .addText(accountName, null, listOf(CREATE_ENTRY_HINT_ACCOUNT_NAME))
            .addText(description, null, listOf(CREATE_ENTRY_HINT_NOTE))
            .addIcon(
                Icon.createWithResource(context, R.drawable.keyfold_icon),
                null,
                listOf(CREATE_ENTRY_HINT_PROFILE_ICON)
            )
            .addAction(pendingIntent, actionSubSlice, null)
            .build()
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    @Suppress("DEPRECATION")
    fun buildPublicKeyCredentialEntrySlice(
        context: Context,
        username: String,
        displayName: String,
        optionId: String,
        lastUsedAtMs: Long,
        pendingIntent: PendingIntent
    ): Slice {
        val spec = SliceSpec(TYPE_PUBLIC_KEY_CREDENTIAL, 1)
        val passkeyBadge = KeyfoldI18n.tr(context, "passkey.badge")
        val safeTitle = username.ifBlank { displayName.ifBlank { passkeyBadge } }
        val actionSubSlice = Slice.Builder(Uri.parse("content://app.keyfold/passkey/get/pi"), spec)
            .addHints(listOf(CRED_ENTRY_HINT_PENDING_INTENT))
            .build()
        val builder = Slice.Builder(Uri.parse("content://app.keyfold/passkey/get"), spec)
            .addText(safeTitle, null, listOf(CRED_ENTRY_HINT_TITLE))
            .addText(passkeyBadge, null, listOf(CRED_ENTRY_HINT_TYPE_DISPLAY_NAME))
            .addText(optionId, null, listOf(CRED_ENTRY_HINT_OPTION_ID))
            .addText("false", null, listOf(CRED_ENTRY_HINT_AUTO_ALLOWED))
            .addIcon(
                Icon.createWithResource(context, R.drawable.keyfold_icon),
                null,
                listOf(CRED_ENTRY_HINT_PROFILE_ICON)
            )
            .addAction(pendingIntent, actionSubSlice, null)
        if (displayName.isNotBlank() && displayName != safeTitle) {
            builder.addText(displayName, null, listOf(CRED_ENTRY_HINT_SUBTITLE))
        }
        if (lastUsedAtMs > 0L) {
            builder.addLong(lastUsedAtMs, null, listOf(CRED_ENTRY_HINT_LAST_USED_TIME_MILLIS))
        }
        return builder.build()
    }
}

/**
 * Pure, JVM-testable helpers for Android 14+ Credential Manager [TYPE_PASSWORD_CREDENTIAL] flows.
 */
internal object PasswordCredentialHelpers {
    fun verifyDelegatedBrowserOriginHost(rawOrigin: String?): String? {
        val trimmed = rawOrigin?.trim().orEmpty()
        if (trimmed.isEmpty()) return null
        val uri = runCatching { URI(trimmed) }.getOrNull() ?: return null
        val scheme = uri.scheme?.lowercase() ?: return null
        val rawHost = uri.host?.trim().orEmpty()
        if (rawHost.isEmpty() || rawHost.any { it.code > 127 }) return null
        val normalized = DomainDirectory.normalizeDomainInput(rawHost) ?: return null
        if (DomainDirectory.isBarePublicSuffix(normalized)) return null
        val schemeAllowed = when (scheme) {
            "https" -> true
            "http" -> normalized == "localhost" || normalized == "127.0.0.1"
            else -> false
        }
        return if (schemeAllowed) normalized else null
    }

    fun filterPasswordCandidates(
        items: List<LoginItem>,
        originHost: String?,
        allowedUserIds: Set<String> = emptySet(),
        preselectedItemId: String? = null
    ): List<LoginItem> {
        val cleanAllowed = allowedUserIds.map { it.trim() }.filter { it.isNotEmpty() }.toSet()
        val scored = items.mapNotNull { item ->
            if (item.resolvedItemKind != VaultItemKind.LOGIN) return@mapNotNull null
            if (item.isDeleted || item.isArchived) return@mapNotNull null
            if (item.password.isEmpty() || item.username.isBlank()) return@mapNotNull null
            if (cleanAllowed.isNotEmpty() && item.username !in cleanAllowed) return@mapNotNull null
            val rank = if (originHost != null) {
                item.matchRank(originHost) ?: return@mapNotNull null
            } else {
                0
            }
            rank to item
        }
        if (!preselectedItemId.isNullOrBlank()) {
            scored.firstOrNull { it.second.id == preselectedItemId }?.let { return listOf(it.second) }
        }
        return scored.sortedWith(
            compareByDescending<Pair<Int, LoginItem>> { it.first }
                .thenByDescending { it.second.isFavorite }
                .thenByDescending { it.second.lastUsedAtMs }
        ).map { it.second }
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    fun verifyCallingAppForPassword(callingAppInfo: CallingAppInfo?): Pair<String, String?> {
        val info = callingAppInfo
            ?: throw PasskeyVerificationException(
                PasskeyFailureReason.CALLER_UNVERIFIED,
                "Missing calling application identity"
            )
        val rawOrigin = info.origin?.trim().orEmpty()
        if (rawOrigin.isEmpty()) {
            return info.packageName to null
        }
        val signingInfo = info.signingInfo
        val signatures = if (signingInfo.hasMultipleSigners()) {
            signingInfo.apkContentsSigners
        } else {
            signingInfo.signingCertificateHistory ?: signingInfo.apkContentsSigners
        }
        if (signatures.isNullOrEmpty()) {
            throw PasskeyVerificationException(
                PasskeyFailureReason.CALLER_UNVERIFIED,
                "Unable to read caller APK signing certificates"
            )
        }
        val certFps = signatures.map { PasskeyCredentialHelpers.computeCertHashes(it.toByteArray()).first }.toSet()
        if (!PasskeyCredentialHelpers.isPrivilegedBrowser(info.packageName, certFps)) {
            throw PasskeyVerificationException(
                PasskeyFailureReason.BROWSER_NOT_AUTHORIZED,
                "Caller '${info.packageName}' is not an authorized privileged browser for delegated password origins"
            )
        }
        val originHost = verifyDelegatedBrowserOriginHost(rawOrigin)
            ?: throw PasskeyVerificationException(
                PasskeyFailureReason.INVALID_ORIGIN,
                "Invalid delegated browser origin"
            )
        return info.packageName to originHost
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    @Suppress("DEPRECATION")
    fun buildPasswordCredentialEntrySlice(
        context: Context,
        username: String,
        displayName: String,
        optionId: String,
        lastUsedAtMs: Long,
        pendingIntent: PendingIntent
    ): Slice {
        val spec = SliceSpec(TYPE_PASSWORD_CREDENTIAL, 1)
        val typeLabel = KeyfoldI18n.tr(context, "field.password")
        val safeTitle = username.ifBlank { displayName.ifBlank { typeLabel } }
        val actionSubSlice = Slice.Builder(Uri.parse("content://app.keyfold/password/get/pi"), spec)
            .addHints(listOf(CRED_ENTRY_HINT_PENDING_INTENT))
            .build()
        val builder = Slice.Builder(Uri.parse("content://app.keyfold/password/get"), spec)
            .addText(safeTitle, null, listOf(CRED_ENTRY_HINT_TITLE))
            .addText(typeLabel, null, listOf(CRED_ENTRY_HINT_TYPE_DISPLAY_NAME))
            .addText(optionId, null, listOf(CRED_ENTRY_HINT_OPTION_ID))
            .addText("false", null, listOf(CRED_ENTRY_HINT_AUTO_ALLOWED))
            .addIcon(
                Icon.createWithResource(context, R.drawable.keyfold_icon),
                null,
                listOf(CRED_ENTRY_HINT_PROFILE_ICON)
            )
            .addAction(pendingIntent, actionSubSlice, null)
        if (displayName.isNotBlank() && displayName != safeTitle) {
            builder.addText(displayName, null, listOf(CRED_ENTRY_HINT_SUBTITLE))
        }
        if (lastUsedAtMs > 0L) {
            builder.addLong(lastUsedAtMs, null, listOf(CRED_ENTRY_HINT_LAST_USED_TIME_MILLIS))
        }
        return builder.build()
    }
}

/**
 * Android 14+ (API 34+) System Credential Provider Service for Keyfold Passkeys & Passwords.
 *
 * Security invariants:
 * - Handles [TYPE_PUBLIC_KEY_CREDENTIAL] and [TYPE_PASSWORD_CREDENTIAL] requests.
 * - Zero plaintext vault metadata, usernames, or passwords are exposed while Keyfold is locked.
 * - Uses Android's two-phase Get protocol:
 *   1. `onBeginGetCredential` returns a locked [Action] (`AuthenticationAction`) launching
 *      [KeyfoldPasskeyActivity.ACTION_UNLOCK_AND_LIST_PASSKEYS] to return `CredentialEntry` slices
 *      via `EXTRA_BEGIN_GET_CREDENTIAL_RESPONSE`.
 *   2. Selecting a credential entry launches [KeyfoldPasskeyActivity] with `EXTRA_GET_CREDENTIAL_REQUEST`,
 *      verifies caller/origin binding, requires user confirmation, and returns `EXTRA_GET_CREDENTIAL_RESPONSE`.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class KeyfoldCredentialProviderService : CredentialProviderService() {
    override fun onCreate() {
        super.onCreate()
        KeyfoldI18n.init(applicationContext)
    }

    override fun onBeginGetCredential(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>
    ) {
        KeyfoldI18n.init(applicationContext)
        val hasSupportedOption = request.beginGetCredentialOptions.any {
            it.type == TYPE_PUBLIC_KEY_CREDENTIAL || it.type == TYPE_PASSWORD_CREDENTIAL
        }
        if (!hasSupportedOption) {
            callback.onResult(BeginGetCredentialResponse.Builder().build())
            return
        }
        val hasPasskey = request.beginGetCredentialOptions.any { it.type == TYPE_PUBLIC_KEY_CREDENTIAL }
        val reqCode = KeyfoldPasskeyActivity.nextPendingIntentRequestCode()
        val intent = Intent(this, KeyfoldPasskeyActivity::class.java).apply {
            action = KeyfoldPasskeyActivity.ACTION_UNLOCK_AND_LIST_PASSKEYS
            data = Uri.parse("keyfold://passkey/begin-get/$reqCode")
        }
        val pi = PendingIntent.getActivity(
            this,
            reqCode,
            intent,
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val authTitle = if (hasPasskey) {
            "Keyfold · ${KeyfoldI18n.tr(this, "passkey.signInTitle")}"
        } else {
            "Keyfold · ${KeyfoldI18n.tr(this, "autofill.extTitle")}"
        }
        val slice = PasskeyCredentialHelpers.buildAuthActionSlice(
            title = authTitle,
            pendingIntent = pi
        )
        val response = BeginGetCredentialResponse.Builder()
            .addAuthenticationAction(Action(slice))
            .build()
        callback.onResult(response)
    }

    override fun onBeginCreateCredential(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>
    ) {
        KeyfoldI18n.init(applicationContext)
        when (request.type) {
            TYPE_PUBLIC_KEY_CREDENTIAL -> {
                val reqJson = request.data.getString(BUNDLE_KEY_REQUEST_JSON).orEmpty()
                if (reqJson.isNotBlank() && PasskeyCredentialHelpers.unsupportedCreateRequirementReason(reqJson) != null) {
                    callback.onResult(BeginCreateCredentialResponse.Builder().build())
                    return
                }
                val reqCode = KeyfoldPasskeyActivity.nextPendingIntentRequestCode()
                val intent = Intent(this, KeyfoldPasskeyActivity::class.java).apply {
                    action = KeyfoldPasskeyActivity.ACTION_CREATE_PASSKEY
                    data = Uri.parse("keyfold://passkey/create/$reqCode")
                }
                val pi = PendingIntent.getActivity(
                    this,
                    reqCode,
                    intent,
                    PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                )
                val slice = PasskeyCredentialHelpers.buildCreateEntrySlice(
                    context = this,
                    accountName = "Keyfold",
                    description = KeyfoldI18n.tr(this, "passkey.registerSub"),
                    pendingIntent = pi
                )
                callback.onResult(
                    BeginCreateCredentialResponse.Builder()
                        .addCreateEntry(CreateEntry(slice))
                        .build()
                )
            }
            TYPE_PASSWORD_CREDENTIAL -> {
                val reqCode = KeyfoldPasskeyActivity.nextPendingIntentRequestCode()
                val intent = Intent(this, KeyfoldPasskeyActivity::class.java).apply {
                    action = KeyfoldPasskeyActivity.ACTION_CREATE_PASSWORD
                    data = Uri.parse("keyfold://password/create/$reqCode")
                }
                val pi = PendingIntent.getActivity(
                    this,
                    reqCode,
                    intent,
                    PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                )
                val slice = PasskeyCredentialHelpers.buildCreateEntrySlice(
                    context = this,
                    accountName = "Keyfold",
                    description = KeyfoldI18n.tr(this, "autofill.saveTitle"),
                    pendingIntent = pi
                )
                callback.onResult(
                    BeginCreateCredentialResponse.Builder()
                        .addCreateEntry(CreateEntry(slice))
                        .build()
                )
            }
            else -> {
                callback.onResult(BeginCreateCredentialResponse.Builder().build())
            }
        }
    }

    override fun onClearCredentialState(
        request: ClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, android.credentials.ClearCredentialStateException>
    ) {
        callback.onResult(null)
    }
}

private enum class PasskeyFlowMode {
    CREATE,
    CREATE_PASSWORD,
    UNLOCK_AND_LIST,
    COMPLETE_GET,
    COMPLETE_GET_PASSWORD
}

/**
 * Interactive unlock & confirmation Activity invoked by Android's Credential Manager
 * to list passkey entries (Phase 1), sign a WebAuthn assertion (Phase 2), or create
 * a synced Passkey using Keyfold's Rust core.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class KeyfoldPasskeyActivity : ComponentActivity() {
    companion object {
        const val ACTION_CREATE_PASSKEY = "app.keyfold.action.CREATE_PASSKEY"
        const val ACTION_CREATE_PASSWORD = "app.keyfold.action.CREATE_PASSWORD"
        const val ACTION_UNLOCK_AND_LIST_PASSKEYS = "app.keyfold.action.UNLOCK_AND_LIST_PASSKEYS"
        const val ACTION_COMPLETE_GET_PASSKEY = "app.keyfold.action.COMPLETE_GET_PASSKEY"
        const val ACTION_COMPLETE_GET_PASSWORD = "app.keyfold.action.COMPLETE_GET_PASSWORD"

        const val EXTRA_ITEM_ID = "app.keyfold.extra.PASSKEY_ITEM_ID"
        const val EXTRA_CREDENTIAL_ID = "app.keyfold.extra.PASSKEY_CREDENTIAL_ID"
        const val EXTRA_PROFILE_ID = "app.keyfold.extra.PASSKEY_PROFILE_ID"

        private val pendingIntentCounter = java.util.concurrent.atomic.AtomicInteger(2000)

        internal fun nextPendingIntentRequestCode(): Int =
            pendingIntentCounter.getAndIncrement() and 0x7FFF_FFFF
    }

    private lateinit var controller: VaultController
    private val backgroundLockTick = mutableStateOf(0)
    private val creation by lazy { PasskeyCreationDelivery(controller) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        KeyfoldI18n.init(applicationContext)
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        val vaultRoot = File(filesDir, "Keyfold")
        controller = VaultController(
            secretStore = AndroidKeystoreSecretStore(applicationContext),
            storage = EncryptedVaultStorage(vaultRoot),
            appContext = applicationContext
        )

        val preselectedProfileId = intent?.getStringExtra(EXTRA_PROFILE_ID)
        if (!preselectedProfileId.isNullOrBlank()) {
            controller.switchIdentity(preselectedProfileId)
        }

        val createReq = intent?.getParcelableExtra(
            CredentialProviderService.EXTRA_CREATE_CREDENTIAL_REQUEST,
            android.service.credentials.CreateCredentialRequest::class.java
        )
        val beginGetReq = intent?.getParcelableExtra(
            CredentialProviderService.EXTRA_BEGIN_GET_CREDENTIAL_REQUEST,
            BeginGetCredentialRequest::class.java
        )
        val getReq = intent?.getParcelableExtra(
            CredentialProviderService.EXTRA_GET_CREDENTIAL_REQUEST,
            android.service.credentials.GetCredentialRequest::class.java
        )

        val mode = when {
            intent?.action == ACTION_CREATE_PASSWORD || createReq?.type == TYPE_PASSWORD_CREDENTIAL ->
                PasskeyFlowMode.CREATE_PASSWORD
            intent?.action == ACTION_CREATE_PASSKEY || createReq != null -> PasskeyFlowMode.CREATE
            intent?.action == ACTION_UNLOCK_AND_LIST_PASSKEYS || (beginGetReq != null && getReq == null) ->
                PasskeyFlowMode.UNLOCK_AND_LIST
            intent?.action == ACTION_COMPLETE_GET_PASSWORD ||
                (getReq != null && getReq.credentialOptions.any { it.type == TYPE_PASSWORD_CREDENTIAL } &&
                    getReq.credentialOptions.none { it.type == TYPE_PUBLIC_KEY_CREDENTIAL }) ->
                PasskeyFlowMode.COMPLETE_GET_PASSWORD
            else -> PasskeyFlowMode.COMPLETE_GET
        }

        if (mode == PasskeyFlowMode.CREATE) {
            val createJson = createReq?.data?.getString(BUNDLE_KEY_REQUEST_JSON).orEmpty()
            val unsupportedReason = PasskeyCredentialHelpers.unsupportedCreateRequirementReason(createJson)
            if (createJson.isNotBlank() && unsupportedReason != null) {
                finishWithCreateException(
                    CREATE_DOM_NOT_SUPPORTED_ERROR,
                    unsupportedReason
                )
                return
            }
        }

        val preselectedItemId = intent?.getStringExtra(EXTRA_ITEM_ID)
        val preselectedCredentialId = intent?.getStringExtra(EXTRA_CREDENTIAL_ID)

        setContent {
            KeyfoldTheme {
                PasskeyActivityScreen(
                    controller = controller,
                    mode = mode,
                    createReq = createReq,
                    beginGetReq = beginGetReq,
                    getReq = getReq,
                    preselectedItemId = preselectedItemId,
                    preselectedCredentialId = preselectedCredentialId,
                    backgroundLockTick = backgroundLockTick.value,
                    creation = creation,
                    onCompleteCreate = { finishCreation(stopping = false) },
                    onCompleteCreatePassword = {
                        val resultIntent = Intent().apply {
                            putExtra(
                                CredentialProviderService.EXTRA_CREATE_CREDENTIAL_RESPONSE,
                                CreateCredentialResponse(Bundle())
                            )
                        }
                        controller.lockCurrentSession()
                        setResult(RESULT_OK, resultIntent)
                        finish()
                    },
                    onFailCreate = { type, message ->
                        finishWithCreateException(type, message)
                    },
                    onCompleteBeginGet = { beginResponse ->
                        val resultIntent = Intent().apply {
                            putExtra(
                                CredentialProviderService.EXTRA_BEGIN_GET_CREDENTIAL_RESPONSE,
                                beginResponse
                            )
                        }
                        controller.lockCurrentSession()
                        setResult(RESULT_OK, resultIntent)
                        finish()
                    },
                    onCompleteGet = { responseJson ->
                        val bundle = Bundle().apply {
                            putString(BUNDLE_KEY_AUTHENTICATION_RESPONSE_JSON, responseJson)
                        }
                        val resultIntent = Intent().apply {
                            putExtra(
                                CredentialProviderService.EXTRA_GET_CREDENTIAL_RESPONSE,
                                GetCredentialResponse(Credential(TYPE_PUBLIC_KEY_CREDENTIAL, bundle))
                            )
                        }
                        controller.lockCurrentSession()
                        setResult(RESULT_OK, resultIntent)
                        finish()
                    },
                    onCompleteGetPassword = { username, password ->
                        val bundle = Bundle().apply {
                            putString(BUNDLE_KEY_PASSWORD_ID, username)
                            putString(BUNDLE_KEY_PASSWORD_VALUE, password)
                        }
                        val resultIntent = Intent().apply {
                            putExtra(
                                CredentialProviderService.EXTRA_GET_CREDENTIAL_RESPONSE,
                                GetCredentialResponse(Credential(TYPE_PASSWORD_CREDENTIAL, bundle))
                            )
                        }
                        controller.lockCurrentSession()
                        setResult(RESULT_OK, resultIntent)
                        finish()
                    },
                    onFailGet = { type, message ->
                        finishWithGetException(type, message)
                    },
                    onCancel = {
                        controller.lockCurrentSession()
                        setResult(RESULT_CANCELED)
                        finish()
                    }
                )
            }
        }
    }

    private fun finishCreation(stopping: Boolean) {
        val delivered = creation.finish(stopping) { responseJson ->
            val bundle = Bundle().apply { putString(BUNDLE_KEY_REGISTRATION_RESPONSE_JSON, responseJson) }
            val result = Intent().apply {
                putExtra(CredentialProviderService.EXTRA_CREATE_CREDENTIAL_RESPONSE, CreateCredentialResponse(bundle))
            }
            setResult(RESULT_OK, result)
        }
        if (delivered) finish()
    }

    private fun finishWithCreateException(type: String, message: String) {
        if (::controller.isInitialized) {
            controller.lockCurrentSession()
        }
        val resultIntent = Intent().apply {
            putExtra(
                CredentialProviderService.EXTRA_CREATE_CREDENTIAL_EXCEPTION,
                CreateCredentialException(type, message)
            )
        }
        setResult(RESULT_OK, resultIntent)
        finish()
    }

    private fun finishWithGetException(type: String, message: String) {
        if (::controller.isInitialized) {
            controller.lockCurrentSession()
        }
        val resultIntent = Intent().apply {
            putExtra(
                CredentialProviderService.EXTRA_GET_CREDENTIAL_EXCEPTION,
                GetCredentialException(type, message)
            )
        }
        setResult(RESULT_OK, resultIntent)
        finish()
    }

    override fun onResume() {
        super.onResume()
        if (::controller.isInitialized) {
            controller.reloadProfilesFromStorage()
        }
    }

    override fun onStop() {
        backgroundLockTick.value += 1
        if (::controller.isInitialized) {
            finishCreation(stopping = true)
        }
        super.onStop()
    }

    override fun onDestroy() {
        if (::controller.isInitialized) {
            controller.lockCurrentSession()
        }
        super.onDestroy()
    }
}

@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
@Composable
private fun PasskeyActivityScreen(
    controller: VaultController,
    mode: PasskeyFlowMode,
    createReq: android.service.credentials.CreateCredentialRequest?,
    beginGetReq: BeginGetCredentialRequest?,
    getReq: android.service.credentials.GetCredentialRequest?,
    preselectedItemId: String?,
    preselectedCredentialId: String?,
    backgroundLockTick: Int,
    creation: PasskeyCreationDelivery,
    onCompleteCreate: () -> Unit,
    onCompleteCreatePassword: () -> Unit,
    onFailCreate: (String, String) -> Unit,
    onCompleteBeginGet: (BeginGetCredentialResponse) -> Unit,
    onCompleteGet: (String) -> Unit,
    onCompleteGetPassword: (String, String) -> Unit,
    onFailGet: (String, String) -> Unit,
    onCancel: () -> Unit
) {
    val palette = LocalIndigo.current
    val context = androidx.compose.ui.platform.LocalContext.current
    val scope = rememberCoroutineScope()
    val uiState by controller.uiState.collectAsState()
    var masterPassword by remember(uiState.selectedProfileId) { mutableStateOf("") }
    val epoch = controller.currentSessionEpoch()
    var errorMsg by remember(epoch, uiState.selectedProfileId) { mutableStateOf<String?>(null) }
    var busy by remember(epoch, uiState.selectedProfileId, backgroundLockTick) { mutableStateOf(false) }
    var attempt by remember(mode, epoch, beginGetReq, getReq) { mutableIntStateOf(0) }
    var candidateLoadFailed by remember(mode, epoch, beginGetReq, getReq, attempt) { mutableStateOf(false) }
    var listing by remember(mode, epoch, beginGetReq, attempt) { mutableStateOf(true) }

    LaunchedEffect(uiState.isUnlocked, uiState.selectedProfileId, backgroundLockTick) {
        if (!uiState.isUnlocked || backgroundLockTick > 0) {
            masterPassword = ""
        }
    }

    val requestJson: String = remember(mode, createReq, beginGetReq, getReq) {
        when (mode) {
            PasskeyFlowMode.CREATE -> createReq?.data?.getString(BUNDLE_KEY_REQUEST_JSON).orEmpty()
            PasskeyFlowMode.UNLOCK_AND_LIST -> beginGetReq?.beginGetCredentialOptions
                ?.firstOrNull { it.type == TYPE_PUBLIC_KEY_CREDENTIAL }
                ?.candidateQueryData?.getString(BUNDLE_KEY_REQUEST_JSON).orEmpty()
            PasskeyFlowMode.COMPLETE_GET -> getReq?.credentialOptions
                ?.firstOrNull { it.type == TYPE_PUBLIC_KEY_CREDENTIAL }
                ?.credentialRetrievalData?.getString(BUNDLE_KEY_REQUEST_JSON).orEmpty()
            PasskeyFlowMode.CREATE_PASSWORD,
            PasskeyFlowMode.COMPLETE_GET_PASSWORD -> ""
        }
    }
    val clientDataHashExtra: ByteArray? = remember(mode, createReq, getReq) {
        when (mode) {
            PasskeyFlowMode.CREATE -> createReq?.data?.getByteArray(BUNDLE_KEY_CLIENT_DATA_HASH)
            PasskeyFlowMode.COMPLETE_GET -> getReq?.credentialOptions
                ?.firstOrNull { it.type == TYPE_PUBLIC_KEY_CREDENTIAL }
                ?.credentialRetrievalData?.getByteArray(BUNDLE_KEY_CLIENT_DATA_HASH)
            PasskeyFlowMode.UNLOCK_AND_LIST,
            PasskeyFlowMode.CREATE_PASSWORD,
            PasskeyFlowMode.COMPLETE_GET_PASSWORD -> null
        }
    }
    val callingAppInfo: CallingAppInfo? = remember(mode, createReq, beginGetReq, getReq) {
        when (mode) {
            PasskeyFlowMode.CREATE,
            PasskeyFlowMode.CREATE_PASSWORD -> createReq?.callingAppInfo
            PasskeyFlowMode.UNLOCK_AND_LIST -> beginGetReq?.callingAppInfo
            PasskeyFlowMode.COMPLETE_GET,
            PasskeyFlowMode.COMPLETE_GET_PASSWORD -> getReq?.callingAppInfo
        }
    }

    val parsedRpId = remember(mode, requestJson) {
        if (mode == PasskeyFlowMode.CREATE) {
            PasskeyCredentialHelpers.extractJsonString(requestJson, "rp", "id")
        } else {
            PasskeyCredentialHelpers.extractJsonString(requestJson, "rpId")
        }
    }
    val effectiveRpId = remember(callingAppInfo, parsedRpId) {
        PasskeyCredentialHelpers.resolveSelectionRpId(callingAppInfo, parsedRpId)
    }
    val parsedRpName = remember(requestJson) { PasskeyCredentialHelpers.extractJsonString(requestJson, "rp", "name") }
    val parsedUserName = remember(requestJson) { PasskeyCredentialHelpers.extractJsonString(requestJson, "user", "name") }
    val parsedUserDisplay = remember(requestJson) { PasskeyCredentialHelpers.extractJsonString(requestJson, "user", "displayName") }
    val parsedUserHandle = remember(requestJson) { PasskeyCredentialHelpers.extractJsonString(requestJson, "user", "id") }
    val parsedChallenge = remember(requestJson) { PasskeyCredentialHelpers.extractJsonString(requestJson, "challenge") }
    val excludedFilter = remember(requestJson) {
        PasskeyCredentialHelpers.extractCredentialIdFilter(requestJson, "excludeCredentials")
    }
    val allowedFilter = remember(requestJson) {
        PasskeyCredentialHelpers.extractCredentialIdFilter(requestJson, "allowCredentials")
    }

    // Once creation has been confirmed, let the save and result delivery
    // finish together. Backgrounding still locks the vault and ends the session.
    var committingCreate by remember(epoch, backgroundLockTick) { mutableStateOf(false) }
    BackHandler(enabled = mode == PasskeyFlowMode.CREATE || mode == PasskeyFlowMode.CREATE_PASSWORD) {
        if (!committingCreate) onCancel()
    }

    // Phase 1 auto-return: once unlocked in UNLOCK_AND_LIST mode, build CredentialEntries & return immediately if any match.
    var nativePasswordPickerOption by remember(mode, epoch, beginGetReq) {
        mutableStateOf<android.service.credentials.BeginGetCredentialOption?>(null)
    }
    var nativePasswordSearch by remember(mode, epoch) { mutableStateOf("") }
    LaunchedEffect(mode, epoch, uiState.isUnlocked, uiState.selectedProfileId, beginGetReq, attempt) {
        if (mode == PasskeyFlowMode.UNLOCK_AND_LIST && uiState.isUnlocked && beginGetReq != null) {
            val builder = BeginGetCredentialResponse.Builder()
            var entryCount = 0
            var deferredNativePasswordOpt: android.service.credentials.BeginGetCredentialOption? = null
            for (opt in beginGetReq.beginGetCredentialOptions) {
                when (opt.type) {
                    TYPE_PUBLIC_KEY_CREDENTIAL -> {
                        val optJson = opt.candidateQueryData.getString(BUNDLE_KEY_REQUEST_JSON).orEmpty()
                        val optRp = PasskeyCredentialHelpers.resolveSelectionRpId(
                            beginGetReq.callingAppInfo,
                            PasskeyCredentialHelpers.extractJsonString(optJson, "rpId")
                        )
                        val optAllowed = PasskeyCredentialHelpers.extractCredentialIdFilter(optJson, "allowCredentials")
                        val matches = if (optAllowed.malformed) {
                            emptyList()
                        } else {
                            controller.withPasskeySessionIO(epoch) {
                                loadPasskeyCandidates(
                                    rpId = optRp,
                                    allowedCredentialIds = optAllowed.normalizedIds,
                                    restricted = optAllowed.restricted
                                )
                            }.getOrElse {
                                candidateLoadFailed = true
                                return@LaunchedEffect
                            }
                        }
                        for ((item, pk) in matches) {
                            val reqCode = KeyfoldPasskeyActivity.nextPendingIntentRequestCode()
                            val completeIntent = Intent(context, KeyfoldPasskeyActivity::class.java).apply {
                                action = KeyfoldPasskeyActivity.ACTION_COMPLETE_GET_PASSKEY
                                data = Uri.parse("keyfold://passkey/get/$reqCode")
                                putExtra(KeyfoldPasskeyActivity.EXTRA_ITEM_ID, item.id)
                                putExtra(KeyfoldPasskeyActivity.EXTRA_CREDENTIAL_ID, pk.credentialId)
                                uiState.selectedProfileId?.let { putExtra(KeyfoldPasskeyActivity.EXTRA_PROFILE_ID, it) }
                            }
                            val pi = PendingIntent.getActivity(
                                context,
                                reqCode,
                                completeIntent,
                                PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                            )
                            val slice = PasskeyCredentialHelpers.buildPublicKeyCredentialEntrySlice(
                                context = context,
                                username = pk.displayAccountLabel,
                                displayName = item.title,
                                optionId = opt.id,
                                lastUsedAtMs = pk.lastUsedAtMs,
                                pendingIntent = pi
                            )
                            builder.addCredentialEntry(CredentialEntry(opt, slice))
                            entryCount++
                        }
                    }
                    TYPE_PASSWORD_CREDENTIAL -> {
                        val verifiedCaller = runCatching {
                            PasswordCredentialHelpers.verifyCallingAppForPassword(beginGetReq.callingAppInfo)
                        }.getOrNull()
                        if (verifiedCaller == null) continue
                        val (_, originHost) = verifiedCaller
                        if (originHost == null) {
                            // Native app caller: let the user explicitly pick a login item in-UI instead of guessing by package name.
                            deferredNativePasswordOpt = opt
                        } else {
                            val allowedIds = opt.candidateQueryData
                                .getStringArrayList(BUNDLE_KEY_ALLOWED_USER_IDS)
                                .orEmpty()
                                .toSet()
                            val pwdMatches = runCatching {
                                controller.withPasskeySessionIO(epoch) {
                                    refreshPasskeyStorage()
                                    PasswordCredentialHelpers.filterPasswordCandidates(
                                        items = this.uiState.value.items,
                                        originHost = originHost,
                                        allowedUserIds = allowedIds
                                    )
                                }
                            }.getOrElse { err ->
                                if (err is CancellationException) throw err
                                candidateLoadFailed = true
                                return@LaunchedEffect
                            }
                            for (item in pwdMatches) {
                                val reqCode = KeyfoldPasskeyActivity.nextPendingIntentRequestCode()
                                val completeIntent = Intent(context, KeyfoldPasskeyActivity::class.java).apply {
                                    action = KeyfoldPasskeyActivity.ACTION_COMPLETE_GET_PASSWORD
                                    data = Uri.parse("keyfold://password/get/$reqCode")
                                    putExtra(KeyfoldPasskeyActivity.EXTRA_ITEM_ID, item.id)
                                    uiState.selectedProfileId?.let { putExtra(KeyfoldPasskeyActivity.EXTRA_PROFILE_ID, it) }
                                }
                                val pi = PendingIntent.getActivity(
                                    context,
                                    reqCode,
                                    completeIntent,
                                    PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                                )
                                val slice = PasswordCredentialHelpers.buildPasswordCredentialEntrySlice(
                                    context = context,
                                    username = item.username,
                                    displayName = item.title,
                                    optionId = opt.id,
                                    lastUsedAtMs = item.lastUsedAtMs,
                                    pendingIntent = pi
                                )
                                builder.addCredentialEntry(CredentialEntry(opt, slice))
                                entryCount++
                            }
                        }
                    }
                }
            }
            if (entryCount > 0) {
                onCompleteBeginGet(builder.build())
            } else {
                nativePasswordPickerOption = deferredNativePasswordOpt
                listing = false
            }
        }
    }

    // Note: `excludeCredentials` is intentionally NOT checked before caller authorization;
    // it is verified strictly AFTER `verifyCallerAndBuildOrigin` succeeds in the CREATE flow.

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(palette.bg)
            .statusBarsPadding()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = when (mode) {
                    PasskeyFlowMode.CREATE -> kfTr("passkey.registerTitle")
                    PasskeyFlowMode.CREATE_PASSWORD -> kfTr("autofill.saveTitle")
                    PasskeyFlowMode.COMPLETE_GET_PASSWORD -> kfTr("autofill.extTitle")
                    else -> kfTr("passkey.signInTitle")
                },
                color = palette.ink,
                fontSize = 20.sp,
                fontWeight = FontWeight.Bold
            )
            TextButton(
                enabled = !committingCreate,
                onClick = { if (!committingCreate) onCancel() }
            ) {
                Text(kfTr("app.cancel"), color = palette.sub)
            }
        }

        val callerLabel = callingAppInfo?.origin?.takeIf { it.isNotBlank() }
            ?: callingAppInfo?.packageName?.takeIf { it.isNotBlank() }
        val primaryTargetLabel = effectiveRpId.ifBlank { callerLabel.orEmpty() }
        if (primaryTargetLabel.isNotEmpty()) {
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = primaryTargetLabel,
                    color = palette.brand,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold
                )
                if (!callerLabel.isNullOrBlank() && callerLabel != primaryTargetLabel) {
                    Text(
                        text = callerLabel,
                        color = palette.muted,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.5.sp
                    )
                }
            }
        }

        // Multi-identity selector (F028)
        if (uiState.profiles.size > 1) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                uiState.profiles.forEach { profile ->
                    val selected = profile.id == uiState.selectedProfileId
                    Surface(
                        onClick = {
                            if (!busy) {
                                masterPassword = ""
                                errorMsg = null
                                controller.switchIdentity(profile.id)
                            }
                        },
                        shape = RoundedCornerShape(12.dp),
                        color = if (selected) palette.tint else palette.wash
                    ) {
                        Text(
                            text = profile.displayName,
                            color = if (selected) palette.brand else palette.sub,
                            fontSize = 12.5.sp,
                            fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp)
                        )
                    }
                }
            }
        }

        if (!uiState.isUnlocked) {
            val context = androidx.compose.ui.platform.LocalContext.current
            GroupedCard {
                Text(kfTr("auth.masterPasswordPlaceholder"), color = palette.sub, fontSize = 13.sp)
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedTextField(
                    value = masterPassword,
                    onValueChange = { masterPassword = it },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        autoCorrectEnabled = false
                    ),
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(12.dp))
                IndigoPrimaryButton(text = kfTr("auth.unlockBtn"), enabled = !busy) {
                    scope.launch {
                        busy = true
                        val ok = controller.unlockSelectedIdentity(masterPassword)
                        busy = false
                        if (ok) {
                            masterPassword = ""
                            errorMsg = null
                        } else {
                            errorMsg = controller.uiState.value.lastErrorMessage
                                ?: KeyfoldI18n.tr(context, "auth.errWrongPw")
                        }
                    }
                }
                if (!busy) app.keyfold.android.ui.DeviceUnlockButton(
                    controller = controller,
                    state = uiState,
                    autoPrompt = true,
                    hasTypedPassword = masterPassword.isNotEmpty()
                ) { ok ->
                    if (ok) masterPassword = ""
                    errorMsg = controller.uiState.value.lastErrorMessage
                }
            }
        } else if (mode == PasskeyFlowMode.CREATE) {
            val context = androidx.compose.ui.platform.LocalContext.current
            GroupedCard {
                Text(parsedUserName.ifBlank { parsedRpId }, color = palette.ink, fontSize = 16.sp, fontWeight = FontWeight.Bold)
                Spacer(modifier = Modifier.height(6.dp))
                Text(kfTr("passkey.registerSub"), color = palette.sub, fontSize = 13.sp)
                Spacer(modifier = Modifier.height(14.dp))
                IndigoPrimaryButton(text = kfTr("passkey.registerConfirm"), enabled = !busy) {
                    if (busy) return@IndigoPrimaryButton
                    committingCreate = true
                    busy = true
                    errorMsg = null
                    scope.launch {
                        runCatching {
                            val verified = PasskeyCredentialHelpers.verifyCallerAndBuildOrigin(callingAppInfo, parsedRpId)
                            PasskeyCredentialHelpers.unsupportedCreateRequirementReason(requestJson)?.let { reason ->
                                onFailCreate(CREATE_DOM_NOT_SUPPORTED_ERROR, reason)
                                return@launch
                            }
                            PasskeyCredentialHelpers.validateFullCreateRequestJson(requestJson)?.let { reason ->
                                onFailCreate(CREATE_DOM_DATA_ERROR, reason)
                                return@launch
                            }
                            if (excludedFilter.malformed) {
                                onFailCreate(
                                    CREATE_DOM_DATA_ERROR,
                                    "Malformed WebAuthn excludeCredentials"
                                )
                                return@launch
                            }
                            if (excludedFilter.restricted &&
                                excludedFilter.normalizedIds.isNotEmpty() &&
                                controller.withPasskeySessionIO(epoch) {
                                    loadPasskeyCandidates(
                                        rpId = verified.validatedRpId,
                                        allowedCredentialIds = excludedFilter.normalizedIds,
                                        restricted = true
                                    ).getOrThrow().isNotEmpty()
                                }
                            ) {
                                onFailCreate(
                                    CREATE_DOM_INVALID_STATE_ERROR,
                                    "A passkey for ${verified.validatedRpId} already exists in Keyfold"
                                )
                                return@launch
                            }
                            val userHandleBytes = PasskeyCredentialHelpers.decodeStrictWebAuthnUserHandle(parsedUserHandle)
                            if (userHandleBytes == null) {
                                onFailCreate(
                                    CREATE_DOM_DATA_ERROR,
                                    "WebAuthn user.id must be valid Base64URL between 1 and 64 bytes"
                                )
                                return@launch
                            }
                            val canonicalChallenge = PasskeyCredentialHelpers.canonicalWebAuthnChallenge(parsedChallenge)
                            if (canonicalChallenge == null) {
                                onFailCreate(
                                    CREATE_DOM_DATA_ERROR,
                                    "WebAuthn challenge is missing or invalid Base64URL"
                                )
                                return@launch
                            }
                            val clientDataJson = PasskeyCredentialHelpers.buildClientDataJson(
                                type = "webauthn.create",
                                canonicalChallenge = canonicalChallenge,
                                origin = verified.clientDataOrigin
                            )
                            controller.withPasskeySessionIO(epoch) {
                                creation.commit(epoch) {
                                    val result = registerPasskey(
                                        rpId = verified.validatedRpId,
                                        originHost = verified.originHost,
                                        rpName = parsedRpName,
                                        userName = parsedUserName,
                                        userDisplayName = parsedUserDisplay,
                                        userHandle = userHandleBytes,
                                        origin = verified.clientDataOrigin,
                                        excludedCredentialIds = excludedFilter.normalizedIds,
                                        expectedSessionEpoch = epoch
                                    )
                                    Gson().toJson(
                                        mapOf(
                                            "id" to result.passkey.credentialId,
                                            "rawId" to result.passkey.credentialId,
                                            "type" to "public-key",
                                            "authenticatorAttachment" to "platform",
                                            "clientExtensionResults" to emptyMap<String, Any>(),
                                            "response" to mapOf(
                                                "clientDataJSON" to clientDataJson.toByteArray(Charsets.UTF_8).toBase64UrlNoPad(),
                                                "attestationObject" to result.created.attestationObject.toBase64UrlNoPad(),
                                                "authenticatorData" to result.created.authenticatorData.toBase64UrlNoPad(),
                                                "publicKey" to result.created.publicKeySpkiDer.toBase64UrlNoPad(),
                                                "publicKeyAlgorithm" to -7,
                                                "transports" to listOf("internal", "hybrid")
                                            )
                                        )
                                    )
                                }
                            }
                            onCompleteCreate()
                        }.onFailure { e ->
                            if (e is CancellationException) throw e
                            committingCreate = false
                            busy = false
                            errorMsg = PasskeyCredentialHelpers.localizedFailureMessage(
                                context = context,
                                error = e,
                                isCreate = true
                            )
                        }
                    }
                }
            }
        } else if (mode == PasskeyFlowMode.CREATE_PASSWORD) {
            val saveUsername = remember(createReq) { createReq?.data?.getString(BUNDLE_KEY_PASSWORD_ID).orEmpty().trim() }
            val savePassword = remember(createReq) { createReq?.data?.getString(BUNDLE_KEY_PASSWORD_VALUE).orEmpty() }
            val verifiedCallerResult = remember(callingAppInfo) {
                runCatching { PasswordCredentialHelpers.verifyCallingAppForPassword(callingAppInfo) }
            }
            val verifiedPair = verifiedCallerResult.getOrNull()
            val verifiedOriginHost = verifiedPair?.second
            val resolution = remember(uiState.items, verifiedOriginHost, saveUsername, savePassword) {
                AutofillFieldClassifier.resolveSaveAction(
                    items = uiState.items,
                    domain = verifiedOriginHost,
                    username = saveUsername,
                    password = savePassword
                )
            }
            if (verifiedPair == null || savePassword.isEmpty()) {
                GroupedCard {
                    Text(
                        text = verifiedCallerResult.exceptionOrNull()?.let {
                            PasskeyCredentialHelpers.localizedFailureMessage(context, it, isCreate = true)
                        } ?: kfTr("autofill.saveUnavailable"),
                        color = palette.danger,
                        fontSize = 14.sp
                    )
                }
            } else if (resolution is AutofillSaveResolution.ExactDuplicate) {
                GroupedCard {
                    Text(
                        text = kfTr(
                            "autofill.saveDuplicateBody",
                            "title" to resolution.existing.title.ifBlank { resolution.existing.domain }
                        ),
                        color = palette.sub,
                        fontSize = 14.sp
                    )
                    Spacer(modifier = Modifier.height(12.dp))
                    IndigoPrimaryButton(text = kfTr("app.close"), onClick = onCompleteCreatePassword)
                }
            } else {
                val updateTarget = (resolution as? AutofillSaveResolution.UpdateExisting)?.existing
                val suggestedTitle = verifiedOriginHost?.let { DomainDirectory.suggestPlatformName(it) }
                    ?: verifiedPair.first.ifBlank { "Keyfold" }
                GroupedCard {
                    Text(
                        text = saveUsername.ifBlank { suggestedTitle },
                        color = palette.ink,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = if (updateTarget != null) {
                            kfTr("autofill.saveUpdateHint", "title" to updateTarget.title.ifBlank { updateTarget.domain })
                        } else {
                            verifiedOriginHost ?: verifiedPair.first
                        },
                        color = palette.sub,
                        fontSize = 13.sp
                    )
                    Spacer(modifier = Modifier.height(14.dp))
                    IndigoPrimaryButton(
                        text = if (updateTarget != null) kfTr("autofill.saveUpdateBtn") else kfTr("autofill.saveNewBtn"),
                        enabled = !busy
                    ) {
                        busy = true
                        committingCreate = true
                        errorMsg = null
                        scope.launch {
                            runCatching {
                                controller.withPasskeySessionIO(epoch) {
                                    if (updateTarget != null) {
                                        saveLoginItem(
                                            existingId = updateTarget.id,
                                            vaultId = updateTarget.vaultId,
                                            itemKind = VaultItemKind.LOGIN,
                                            title = updateTarget.title,
                                            domains = updateTarget.resolvedDomains,
                                            username = updateTarget.username,
                                            password = savePassword,
                                            notes = updateTarget.notes,
                                            sections = updateTarget.sections,
                                            passkeys = updateTarget.resolvedPasskeys,
                                            mergeExistingPasskeys = true,
                                            expectedBaseRevisionBase64 = updateTarget.revisionIDBase64,
                                            expectedSessionEpoch = epoch
                                        )
                                    } else {
                                        saveLoginItem(
                                            itemKind = VaultItemKind.LOGIN,
                                            title = suggestedTitle,
                                            domain = verifiedOriginHost.orEmpty(),
                                            username = saveUsername,
                                            password = savePassword,
                                            expectedSessionEpoch = epoch
                                        )
                                    }
                                }
                            }.onSuccess {
                                onCompleteCreatePassword()
                            }.onFailure { e ->
                                if (e is CancellationException) throw e
                                busy = false
                                committingCreate = false
                                errorMsg = e.message ?: KeyfoldI18n.tr(context, "autofill.saveUnavailable")
                            }
                        }
                    }
                }
            }
        } else if (candidateLoadFailed) {
            GroupedCard {
                Text(kfTr("passkey.errVaultStorage"), color = palette.danger, fontSize = 14.sp)
                Spacer(modifier = Modifier.height(12.dp))
                IndigoPrimaryButton(text = kfTr("app.retry")) {
                    errorMsg = null
                    attempt++
                }
            }
        } else if (mode == PasskeyFlowMode.UNLOCK_AND_LIST) {
            val nativeOpt = nativePasswordPickerOption
            if (listing) {
                CircularProgressIndicator()
            } else if (nativeOpt != null) {
                val allowedIds = remember(nativeOpt) {
                    nativeOpt.candidateQueryData.getStringArrayList(BUNDLE_KEY_ALLOWED_USER_IDS).orEmpty().toSet()
                }
                val candidates = remember(uiState.items, nativePasswordSearch, allowedIds) {
                    val q = nativePasswordSearch.trim().lowercase()
                    PasswordCredentialHelpers.filterPasswordCandidates(
                        items = uiState.items,
                        originHost = null,
                        allowedUserIds = allowedIds
                    ).filter { item ->
                        q.isEmpty() ||
                            item.title.lowercase().contains(q) ||
                            item.username.lowercase().contains(q) ||
                            item.resolvedDomains.any { it.contains(q) }
                    }
                }
                OutlinedTextField(
                    value = nativePasswordSearch,
                    onValueChange = { nativePasswordSearch = it },
                    label = { Text(kfTr("autofill.searchLogins")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                if (candidates.isEmpty()) {
                    GroupedCard {
                        Text(kfTr("autofill.noMatchingLogins"), color = palette.sub, fontSize = 14.sp)
                    }
                } else {
                    GroupedCard {
                        candidates.forEach { item ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable {
                                        val reqCode = KeyfoldPasskeyActivity.nextPendingIntentRequestCode()
                                        val completeIntent = Intent(context, KeyfoldPasskeyActivity::class.java).apply {
                                            action = KeyfoldPasskeyActivity.ACTION_COMPLETE_GET_PASSWORD
                                            data = Uri.parse("keyfold://password/get/$reqCode")
                                            putExtra(KeyfoldPasskeyActivity.EXTRA_ITEM_ID, item.id)
                                            uiState.selectedProfileId?.let {
                                                putExtra(KeyfoldPasskeyActivity.EXTRA_PROFILE_ID, it)
                                            }
                                        }
                                        val pi = PendingIntent.getActivity(
                                            context,
                                            reqCode,
                                            completeIntent,
                                            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                                        )
                                        val slice = PasswordCredentialHelpers.buildPasswordCredentialEntrySlice(
                                            context = context,
                                            username = item.username,
                                            displayName = item.title,
                                            optionId = nativeOpt.id,
                                            lastUsedAtMs = item.lastUsedAtMs,
                                            pendingIntent = pi
                                        )
                                        onCompleteBeginGet(
                                            BeginGetCredentialResponse.Builder()
                                                .addCredentialEntry(CredentialEntry(nativeOpt, slice))
                                                .build()
                                        )
                                    }
                                    .padding(vertical = 10.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(item.title, color = palette.ink, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                                    Text(item.username, color = palette.sub, fontSize = 12.5.sp)
                                }
                                Text(kfTr("autofill.fillPassword"), color = palette.brand, fontSize = 12.5.sp, fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                }
            } else GroupedCard {
                Text(kfTr("passkey.noMatching", "rpId" to primaryTargetLabel), color = palette.sub, fontSize = 14.sp)
                Spacer(modifier = Modifier.height(12.dp))
                IndigoPrimaryButton(text = kfTr("app.cancel")) {
                    onCompleteBeginGet(BeginGetCredentialResponse.Builder().build())
                }
            }
        } else if (mode == PasskeyFlowMode.COMPLETE_GET_PASSWORD) {
            val verifiedCallerResult = remember(callingAppInfo) {
                runCatching { PasswordCredentialHelpers.verifyCallingAppForPassword(callingAppInfo) }
            }
            val verifiedPair = verifiedCallerResult.getOrNull()
            val allowedIds = remember(getReq) {
                getReq?.credentialOptions
                    ?.firstOrNull { it.type == TYPE_PASSWORD_CREDENTIAL }
                    ?.credentialRetrievalData
                    ?.getStringArrayList(BUNDLE_KEY_ALLOWED_USER_IDS)
                    .orEmpty()
                    .toSet()
            }
            val refreshedPwdCandidates = remember(epoch, verifiedPair, allowedIds, preselectedItemId, uiState.items, attempt) {
                mutableStateOf<List<LoginItem>?>(null)
            }
            LaunchedEffect(refreshedPwdCandidates) {
                if (verifiedPair == null) {
                    refreshedPwdCandidates.value = emptyList()
                    return@LaunchedEffect
                }
                val loaded = runCatching {
                    controller.withPasskeySessionIO(epoch) {
                        refreshPasskeyStorage()
                        PasswordCredentialHelpers.filterPasswordCandidates(
                            items = this.uiState.value.items,
                            originHost = verifiedPair.second,
                            allowedUserIds = allowedIds,
                            preselectedItemId = preselectedItemId
                        )
                    }
                }.getOrElse { err ->
                    if (err is CancellationException) throw err
                    candidateLoadFailed = true
                    return@LaunchedEffect
                }
                refreshedPwdCandidates.value = loaded
            }
            val pwdCandidates = refreshedPwdCandidates.value
            if (verifiedPair == null) {
                GroupedCard {
                    Text(
                        text = verifiedCallerResult.exceptionOrNull()?.let {
                            PasskeyCredentialHelpers.localizedFailureMessage(context, it, isCreate = false)
                        } ?: kfTr("passkey.errCallerUnverified"),
                        color = palette.danger,
                        fontSize = 14.sp
                    )
                }
            } else if (pwdCandidates == null) {
                CircularProgressIndicator()
            } else if (pwdCandidates.isEmpty()) {
                GroupedCard {
                    Text(kfTr("autofill.noMatchingLogins"), color = palette.sub, fontSize = 14.sp)
                }
            } else {
                GroupedCard {
                    pwdCandidates.forEach { item ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable(enabled = !busy) {
                                    busy = true
                                    errorMsg = null
                                    scope.launch {
                                        val verifiedItem = runCatching {
                                            controller.withPasskeySessionIO(epoch) {
                                                refreshPasskeyStorage()
                                                PasswordCredentialHelpers.filterPasswordCandidates(
                                                    items = this.uiState.value.items,
                                                    originHost = verifiedPair.second,
                                                    allowedUserIds = allowedIds,
                                                    preselectedItemId = item.id
                                                ).firstOrNull { it.id == item.id }
                                            }
                                        }.getOrElse { err ->
                                            if (err is CancellationException) throw err
                                            busy = false
                                            errorMsg = KeyfoldI18n.tr(context, "passkey.errVaultStorage")
                                            return@launch
                                        }
                                        if (verifiedItem == null) {
                                            busy = false
                                            errorMsg = KeyfoldI18n.tr(context, "autofill.noMatchingLogins")
                                            attempt++
                                        } else {
                                            onCompleteGetPassword(verifiedItem.username, verifiedItem.password)
                                        }
                                    }
                                }
                                .padding(vertical = 10.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(item.title, color = palette.ink, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                                Text(item.username, color = palette.sub, fontSize = 12.5.sp)
                            }
                            Text(kfTr("autofill.fillPassword"), color = palette.brand, fontSize = 12.5.sp, fontWeight = FontWeight.Bold)
                        }
                    }
                }
            }
        } else {
            // Phase 2 (COMPLETE_GET): fail closed on malformed `allowCredentials` (`F330`),
            // then verify caller/RP and sign assertion for selected passkey.
            // A final signing refresh can remove the preselection. Reload on a new
            // item snapshot, without scanning storage on progress or error updates.
            val matches = remember(
                epoch, requestJson, effectiveRpId, preselectedItemId, preselectedCredentialId, uiState.items, attempt
            ) {
                mutableStateOf<List<Pair<LoginItem, PasskeyRecord>>?>(null)
            }
            LaunchedEffect(matches) {
                if (allowedFilter.malformed) {
                    onFailGet(GET_DOM_DATA_ERROR, "Malformed WebAuthn allowCredentials")
                    return@LaunchedEffect
                }
                matches.value = controller.withPasskeySessionIO(epoch) {
                    loadPasskeyCandidates(
                        effectiveRpId, allowedFilter.normalizedIds, allowedFilter.restricted,
                        preselectedItemId, preselectedCredentialId
                    )
                }.getOrElse {
                    candidateLoadFailed = true
                    return@LaunchedEffect
                }
            }
            val focusedMatches = matches.value
            if (focusedMatches == null) {
                CircularProgressIndicator()
            } else if (focusedMatches.isEmpty()) {
                GroupedCard {
                    Text(kfTr("passkey.noMatching", "rpId" to effectiveRpId), color = palette.sub, fontSize = 14.sp)
                }
            } else {
                val context = androidx.compose.ui.platform.LocalContext.current
                GroupedCard {
                    focusedMatches.forEach { (item, pk) ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable(enabled = !busy) {
                                    scope.launch {
                                        busy = true
                                        errorMsg = null
                                        runCatching {
                                            val verified = PasskeyCredentialHelpers.verifyCallerAndBuildOrigin(
                                                callingAppInfo,
                                                effectiveRpId
                                            )
                                            val useDelegatedHash = verified.isPrivilegedBrowser &&
                                                clientDataHashExtra != null &&
                                                clientDataHashExtra.size == 32
                                            val canonicalChallenge = PasskeyCredentialHelpers.canonicalWebAuthnChallenge(parsedChallenge)
                                            if (!useDelegatedHash && canonicalChallenge == null) {
                                                onFailGet(
                                                    GET_DOM_DATA_ERROR,
                                                    "WebAuthn challenge is missing or invalid Base64URL"
                                                )
                                                return@launch
                                            }
                                            val clientDataJson = PasskeyCredentialHelpers.buildClientDataJson(
                                                type = "webauthn.get",
                                                canonicalChallenge = canonicalChallenge ?: parsedChallenge.trim(),
                                                origin = verified.clientDataOrigin
                                            )
                                            val clientDataBytes = clientDataJson.toByteArray(Charsets.UTF_8)
                                            // Only verified privileged browsers may supply delegated clientDataHash;
                                            // native apps ALWAYS sign SHA-256 of Keyfold's locally verified clientDataJSON.
                                            val cdh = if (useDelegatedHash) {
                                                clientDataHashExtra!!
                                            } else {
                                                MessageDigest.getInstance("SHA-256").digest(clientDataBytes)
                                            }
                                            val signed = controller.withPasskeySessionIO(epoch) {
                                                signPasskeyAssertion(
                                                    itemId = item.id,
                                                    credentialId = pk.credentialId,
                                                    rpId = verified.validatedRpId,
                                                    originHost = verified.originHost,
                                                    clientDataHash = cdh,
                                                    expectedSessionEpoch = epoch
                                                )
                                            }
                                            val respJson = Gson().toJson(
                                                mapOf(
                                                    "id" to signed.passkey.credentialId,
                                                    "rawId" to signed.passkey.credentialId,
                                                    "type" to "public-key",
                                                    "authenticatorAttachment" to "platform",
                                                    "clientExtensionResults" to emptyMap<String, Any>(),
                                                    "response" to mapOf(
                                                        "clientDataJSON" to clientDataBytes.toBase64UrlNoPad(),
                                                        "authenticatorData" to signed.assertion.authenticatorData.toBase64UrlNoPad(),
                                                        "signature" to signed.assertion.signatureDer.toBase64UrlNoPad(),
                                                        "userHandle" to signed.passkey.userHandle
                                                    )
                                                )
                                            )
                                            onCompleteGet(respJson)
                                        }.onFailure { e ->
                                            if (e is CancellationException) throw e
                                            busy = false
                                            val key = PasskeyCredentialHelpers.failureReasonLocaleKey(e, isCreate = false)
                                            if (key == PasskeyFailureReason.VAULT_STORAGE.localeKey) {
                                                matches.value = null
                                                candidateLoadFailed = true
                                            } else {
                                                errorMsg = KeyfoldI18n.tr(context, key)
                                            }
                                        }
                                    }
                                }
                                .padding(vertical = 10.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(item.title, color = palette.ink, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                                Text("${pk.displayAccountLabel} · ${pk.rpId}", color = palette.sub, fontSize = 12.5.sp)
                            }
                            Text(kfTr("passkey.signInConfirm"), color = palette.brand, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                        }
                    }
                }
            }
        }

        if (!errorMsg.isNullOrBlank()) {
            Text(errorMsg!!, color = palette.danger, fontSize = 13.sp)
        }
    }
}
