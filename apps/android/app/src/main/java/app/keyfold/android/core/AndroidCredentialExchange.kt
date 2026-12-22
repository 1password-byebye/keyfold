package app.keyfold.android.core

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.os.Bundle
import android.util.Log
import android.view.WindowManager
import androidx.core.content.pm.PackageInfoCompat
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.lifecycle.lifecycleScope
import androidx.compose.foundation.background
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
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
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
import androidx.credentials.providerevents.IntentHandler
import androidx.credentials.providerevents.ProviderEventsManager
import androidx.credentials.providerevents.exception.ImportCredentialsCancellationException
import androidx.credentials.providerevents.exception.ImportCredentialsInvalidJsonException
import androidx.credentials.providerevents.exception.ImportCredentialsNoExportOptionException
import androidx.credentials.providerevents.exception.ImportCredentialsProviderConfigurationException
import androidx.credentials.providerevents.exception.ImportCredentialsSystemErrorException
import androidx.credentials.providerevents.exception.ImportCredentialsUnknownCallerException
import androidx.credentials.providerevents.exception.ImportCredentialsUnknownErrorException
import androidx.credentials.providerevents.transfer.ClearExportRequest
import androidx.credentials.providerevents.transfer.CredentialTypes
import androidx.credentials.providerevents.transfer.ExportEntry
import androidx.credentials.providerevents.transfer.ImportCredentialsRequest
import androidx.credentials.providerevents.transfer.ImportCredentialsResponse
import androidx.credentials.providerevents.transfer.ProviderImportCredentialsRequest
import androidx.credentials.providerevents.transfer.RegisterExportRequest
import app.keyfold.android.R
import app.keyfold.android.ui.GroupedCard
import app.keyfold.android.ui.IndigoPrimaryButton
import app.keyfold.android.ui.KeyfoldTheme
import app.keyfold.android.ui.LocalIndigo
import app.keyfold.android.ui.kfTr
import java.io.File
import java.security.SecureRandom
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class CxpAvailability {
    SUPPORTED,
    NO_GOOGLE_PLAY_SERVICES,
    GMS_OUTDATED
}

data class CxpFailureGuidance(
    val titleKey: String?,
    val bodyKey: String,
    val showFallbackDialog: Boolean
)

/**
 * Android Credential Exchange Protocol (FIDO CXP / CXF v1) bridge powered by
 * `androidx.credentials.providerevents`.
 *
 * Security invariants:
 * - Declares only the 10 FIDO CXF credential types implemented by Keyfold's Rust `core/migration`.
 * - Enforces `PICKED_FILE_MAX_MIB` payload cap before handing bytes to Rust FFI.
 * - Export activity strictly verifies GMS broker caller (`com.google.android.gms`), registered
 *   opaque entry ID, `content://` URI scheme, `FLAG_SECURE`, explicit unlock, and user confirmation.
 * - Never writes plaintext secrets to app storage or logs.
 */
object AndroidCredentialExchange {
    internal const val GMS_BROKER_PACKAGE = "com.google.android.gms"
    internal const val MIN_GMS_CXP_VERSION_CODE = 253_800_000L
    private const val PREFS_NAME = "keyfold_cxp_registry"
    private const val KEY_ENTRY_TO_PROFILE_PREFIX = "entry_"
    private const val KEY_PROFILE_TO_ENTRY_PREFIX = "profile_"

    /**
     * Exact 10 FIDO CXF v1 credential types handled by `core/migration/src/providers/cxf/credentials.rs`.
     */
    val SUPPORTED_CREDENTIAL_TYPES: Set<String> = linkedSetOf(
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

    val SUPPORTED_KNOWN_EXTENSIONS: Set<String> = emptySet()

    fun buildImportRequest(): ImportCredentialsRequest =
        ImportCredentialsRequest(
            credentialTypes = SUPPORTED_CREDENTIAL_TYPES,
            knownExtensions = SUPPORTED_KNOWN_EXTENSIONS
        )

    fun isTrustedBrokerPackage(callingPackage: String?): Boolean =
        callingPackage == GMS_BROKER_PACKAGE

    fun verifyTrustedBroker(context: Context, callingPackage: String?): Boolean =
        isTrustedBrokerPackage(callingPackage) &&
            PasskeyCredentialHelpers.isVerifiedPrivilegedPackage(context, callingPackage)

    fun isAllowedTransferUriScheme(scheme: String?): Boolean =
        scheme.equals("content", ignoreCase = true)

    fun validatePayloadBytes(rawJson: String): ByteArray {
        val bytes = rawJson.toByteArray(Charsets.UTF_8)
        if (bytes.isEmpty()) {
            throw ImportCredentialsInvalidJsonException("Empty credential exchange payload")
        }
        val maxBytes = PICKED_FILE_MAX_MIB * 1024 * 1024
        if (bytes.size > maxBytes) {
            throw PickedFileTooLarge()
        }
        return bytes
    }

    fun classifyGmsAvailability(
        gmsInstalled: Boolean,
        gmsEnabled: Boolean,
        gmsVersionCode: Long
    ): CxpAvailability {
        if (!gmsInstalled || !gmsEnabled) return CxpAvailability.NO_GOOGLE_PLAY_SERVICES
        if (gmsVersionCode < MIN_GMS_CXP_VERSION_CODE) return CxpAvailability.GMS_OUTDATED
        return CxpAvailability.SUPPORTED
    }

    fun checkDeviceAvailability(context: Context): CxpAvailability {
        val pm = context.applicationContext.packageManager
        val pkgInfo = try {
            pm.getPackageInfo(GMS_BROKER_PACKAGE, 0)
        } catch (_: PackageManager.NameNotFoundException) {
            return CxpAvailability.NO_GOOGLE_PLAY_SERVICES
        } catch (_: Throwable) {
            return CxpAvailability.NO_GOOGLE_PLAY_SERVICES
        }
        val enabled = pkgInfo.applicationInfo?.enabled == true
        val versionCode = PackageInfoCompat.getLongVersionCode(pkgInfo)
        return classifyGmsAvailability(
            gmsInstalled = true,
            gmsEnabled = enabled,
            gmsVersionCode = versionCode
        )
    }

    internal fun looksLikeUnsupportedEnvironmentError(error: Throwable): Boolean {
        var current: Throwable? = error
        var depth = 0
        while (current != null && depth < 5) {
            val msg = current.message?.lowercase().orEmpty()
            if (msg.contains("not available on this device") ||
                msg.contains("service_missing") ||
                msg.contains("service_disabled") ||
                msg.contains("service_invalid") ||
                msg.contains("api_unavailable") ||
                msg.contains("unsupported_api") ||
                msg.contains("update google play") ||
                msg.contains("identitycredential.api") ||
                msg.contains("no provider dependencies found") ||
                msg.contains("unable to bind")
            ) {
                return true
            }
            current = current.cause
            depth++
        }
        return false
    }

    /**
     * Classifies a CXP import failure into graceful UI guidance:
     * - Returns `null` when the user cancelled the picker.
     * - Returns a dialog guidance with 1-tap file-import fallback when CXP is unavailable,
     *   no signed-in source manager is registered, or transfer fails unexpectedly.
     * - Returns a lightweight toast guidance for file-size / CXF payload errors.
     */
    fun classifyFailure(
        error: Throwable,
        availability: CxpAvailability = CxpAvailability.SUPPORTED
    ): CxpFailureGuidance? = when (error) {
        is ImportCredentialsCancellationException -> null
        is PickedFileTooLarge -> CxpFailureGuidance(
            titleKey = null,
            bodyKey = "migrate.errFileTooLarge",
            showFallbackDialog = false
        )
        is ImportCredentialsNoExportOptionException -> CxpFailureGuidance(
            titleKey = "migrate.cxpDialogNoSourceTitle",
            bodyKey = "migrate.errCxpNoSource",
            showFallbackDialog = true
        )
        is ImportCredentialsProviderConfigurationException -> CxpFailureGuidance(
            titleKey = "migrate.cxpDialogUnavailableTitle",
            bodyKey = "migrate.errCxpUnavailable",
            showFallbackDialog = true
        )
        is ImportCredentialsInvalidJsonException -> CxpFailureGuidance(
            titleKey = null,
            bodyKey = "migrate.errFileImport",
            showFallbackDialog = false
        )
        is KeyfoldCryptoException -> CxpFailureGuidance(
            titleKey = null,
            bodyKey = pickedFileFailureKey(error),
            showFallbackDialog = false
        )
        else -> if (availability != CxpAvailability.SUPPORTED || looksLikeUnsupportedEnvironmentError(error)) {
            CxpFailureGuidance(
                titleKey = "migrate.cxpDialogUnavailableTitle",
                bodyKey = "migrate.errCxpUnavailable",
                showFallbackDialog = true
            )
        } else {
            CxpFailureGuidance(
                titleKey = "migrate.cxpDialogFailedTitle",
                bodyKey = "migrate.errCxpFailed",
                showFallbackDialog = true
            )
        }
    }

    /**
     * Returns `null` when the user simply cancelled the system picker, or a localized error key.
     */
    fun failureLocaleKey(error: Throwable): String? = classifyFailure(error)?.bodyKey

    /**
     * Launches the Android system Credential Exchange selector to pull FIDO CXF v1 credentials
     * (passwords, TOTP, passkeys, SSH/API keys, notes) from another installed password manager
     * such as 1Password.
     */
    suspend fun importFromSystemProvider(activityContext: Context): Pair<String, ByteArray> {
        val manager = ProviderEventsManager.create(activityContext)
        val response = manager.importCredentials(
            context = activityContext,
            request = buildImportRequest()
        )
        val sourcePkg = response.callingAppInfo.packageName.ifBlank { "cxp" }
        val payloadBytes = validatePayloadBytes(response.response.responseJson)
        return "$sourcePkg.cxf" to payloadBytes
    }

    /**
     * Synchronizes Keyfold's local identity profiles with Android's Credential Exchange registry
     * so other password managers can import from Keyfold via system CXP. Best-effort: silently
     * no-ops on devices lacking GMS `providerevents` support.
     */
    suspend fun syncExportRegistration(context: Context, profiles: List<IdentityProfile>) {
        val appContext = context.applicationContext
        withContext(Dispatchers.IO) {
            runCatching {
                val manager = ProviderEventsManager.create(appContext)
                if (profiles.isEmpty()) {
                    clearExportRegistryPrefs(appContext)
                    manager.clearExport(ClearExportRequest())
                    Log.d("KeyfoldCxp", "clearExport succeeded")
                    return@runCatching
                }
                val icon = loadAppIconBitmap(appContext)
                val entries = buildExportEntries(appContext, profiles, icon)
                val request = RegisterExportRequest.create(appContext, entries)
                manager.registerExport(request)
                Log.d("KeyfoldCxp", "registerExport succeeded (entries=${entries.size})")
            }.onFailure { err ->
                Log.w("KeyfoldCxp", "syncExportRegistration failed: ${err.javaClass.simpleName}")
            }
        }
    }

    internal fun resolveRegisteredProfileId(context: Context, entryId: String?): String? {
        val clean = entryId?.trim().orEmpty()
        if (clean.isEmpty()) return null
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return prefs.getString("$KEY_ENTRY_TO_PROFILE_PREFIX$clean", null)
    }

    private fun buildExportEntries(
        context: Context,
        profiles: List<IdentityProfile>,
        icon: Bitmap
    ): List<ExportEntry> {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val activeProfileIds = profiles.map { it.id }.toSet()
        val editor = prefs.edit()

        // Prune stale entry mappings for deleted profiles.
        for ((key, value) in prefs.all) {
            if (key.startsWith(KEY_PROFILE_TO_ENTRY_PREFIX)) {
                val pid = key.removePrefix(KEY_PROFILE_TO_ENTRY_PREFIX)
                if (pid !in activeProfileIds) {
                    editor.remove(key)
                    (value as? String)?.let { editor.remove("$KEY_ENTRY_TO_PROFILE_PREFIX$it") }
                }
            }
        }

        val rng = SecureRandom()
        val entries = profiles.map { profile ->
            val profileKey = "$KEY_PROFILE_TO_ENTRY_PREFIX${profile.id}"
            val entryId = prefs.getString(profileKey, null)?.takeIf { it.isNotBlank() } ?: run {
                val raw = ByteArray(16)
                rng.nextBytes(raw)
                val generated = "kfcxp_" + raw.joinToString("") { "%02x".format(it) }
                editor.putString(profileKey, generated)
                editor.putString("$KEY_ENTRY_TO_PROFILE_PREFIX$generated", profile.id)
                generated
            }
            // Keep reverse mapping consistent even if preferences were partially migrated.
            editor.putString("$KEY_ENTRY_TO_PROFILE_PREFIX$entryId", profile.id)
            ExportEntry(
                id = entryId,
                accountDisplayName = profile.displayName.ifBlank { "Keyfold" },
                userDisplayName = "Keyfold",
                icon = icon,
                supportedCredentialTypes = SUPPORTED_CREDENTIAL_TYPES
            )
        }
        editor.apply()
        return entries
    }

    private fun clearExportRegistryPrefs(context: Context) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit().clear().apply()
    }

    private fun loadAppIconBitmap(context: Context): Bitmap {
        val drawable = runCatching {
            context.packageManager.getApplicationIcon(context.packageName)
        }.getOrNull() ?: context.getDrawable(R.mipmap.ic_launcher)
        if (drawable is BitmapDrawable && drawable.bitmap != null) {
            return drawable.bitmap
        }
        val size = 96
        val bmp = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bmp)
        drawable?.setBounds(0, 0, size, size)
        drawable?.draw(canvas)
        return bmp
    }
}

/**
 * Handles inbound Android Credential Exchange (`IMPORT_CREDENTIALS`) requests when another
 * password manager asks to import credentials from Keyfold.
 */
class KeyfoldCredentialExportActivity : ComponentActivity() {
    private lateinit var controller: VaultController
    private var completed: Boolean = false
    private var exportInFlight: Boolean = false
    @Volatile
    private var deviceAuthInFlight: Boolean = false
    private var exportJob: Job? = null
    private var backgroundLockTick by mutableIntStateOf(0)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        KeyfoldI18n.init(applicationContext)
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )

        if (!AndroidCredentialExchange.verifyTrustedBroker(this, callingPackage)) {
            failExport(ImportCredentialsUnknownCallerException("Untrusted credential transfer broker"))
            return
        }

        val providerReq: ProviderImportCredentialsRequest =
            IntentHandler.retrieveProviderImportCredentialsRequest(intent) ?: run {
                failExport(ImportCredentialsUnknownErrorException("Missing credential import request"))
                return
            }

        if (!AndroidCredentialExchange.isAllowedTransferUriScheme(providerReq.uri.scheme)) {
            failExport(ImportCredentialsSystemErrorException("Unsupported transfer URI scheme"))
            return
        }

        val vaultRoot = File(filesDir, "Keyfold")
        controller = VaultController(
            secretStore = AndroidKeystoreSecretStore(applicationContext),
            storage = EncryptedVaultStorage(vaultRoot),
            appContext = applicationContext
        )

        val profileId = AndroidCredentialExchange.resolveRegisteredProfileId(this, providerReq.credId)
        val matchedProfile = profileId?.let { id -> controller.uiState.value.profiles.firstOrNull { it.id == id } }
        if (matchedProfile == null) {
            failExport(ImportCredentialsUnknownErrorException("Registered identity no longer exists"))
            return
        }
        controller.switchIdentity(matchedProfile.id)

        val importerLabel = resolveImporterLabel(providerReq.callingAppInfo.packageName)

        setContent {
            KeyfoldTheme {
                CredentialExportConsentScreen(
                    controller = controller,
                    profileName = matchedProfile.displayName,
                    importerLabel = importerLabel,
                    backgroundLockTick = backgroundLockTick,
                    onAuthInFlightChange = { deviceAuthInFlight = it },
                    onConfirmExport = { expectedEpoch, onError ->
                        performExport(providerReq, expectedEpoch, onError)
                    },
                    onCancel = { cancelExport() }
                )
            }
        }
    }

    private fun resolveImporterLabel(packageName: String): String {
        if (packageName.isBlank()) return "Unknown App"
        return runCatching {
            val info = packageManager.getApplicationInfo(packageName, 0)
            packageManager.getApplicationLabel(info).toString().ifBlank { packageName }
        }.getOrDefault(packageName)
    }

    private fun performExport(
        providerReq: ProviderImportCredentialsRequest,
        expectedEpoch: Long,
        onError: (String) -> Unit
    ) {
        if (exportInFlight || completed) return
        exportInFlight = true
        exportJob?.cancel()
        exportJob = lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    currentCoroutineContext().ensureActive()
                    if (!controller.uiState.value.isUnlocked || controller.currentSessionEpoch() != expectedEpoch) {
                        error("Vault session changed or locked")
                    }
                    val cxfJson = controller.exportVaultAsCxfJson(expectedEpoch)
                    currentCoroutineContext().ensureActive()
                    if (!controller.uiState.value.isUnlocked || controller.currentSessionEpoch() != expectedEpoch) {
                        error("Vault session changed or locked before writing transfer payload")
                    }
                    val responseIntent = Intent()
                    IntentHandler.setImportCredentialsResponse(
                        this@KeyfoldCredentialExportActivity,
                        providerReq.uri,
                        responseIntent,
                        ImportCredentialsResponse(cxfJson)
                    )
                    responseIntent
                }
            }
            exportInFlight = false
            exportJob = null
            result.onSuccess { responseIntent ->
                if (!controller.uiState.value.isUnlocked || controller.currentSessionEpoch() != expectedEpoch) {
                    onError(KeyfoldI18n.tr(this@KeyfoldCredentialExportActivity, "auth.lockedToast"))
                    return@onSuccess
                }
                completed = true
                controller.lockCurrentSession()
                setResult(RESULT_OK, responseIntent)
                finish()
            }.onFailure { err ->
                if (err is CancellationException) return@onFailure
                onError(KeyfoldI18n.tr(this@KeyfoldCredentialExportActivity, "migrate.errCxpFailed"))
            }
        }
    }

    private fun cancelExport() {
        if (completed) return
        completed = true
        exportJob?.cancel()
        exportJob = null
        exportInFlight = false
        if (::controller.isInitialized) {
            controller.lockCurrentSession()
        }
        val cancelIntent = Intent()
        IntentHandler.setImportCredentialsException(
            cancelIntent,
            ImportCredentialsCancellationException("User cancelled credential export")
        )
        setResult(RESULT_CANCELED, cancelIntent)
        finish()
    }

    private fun failExport(exception: androidx.credentials.providerevents.exception.ImportCredentialsException) {
        if (completed) return
        completed = true
        exportJob?.cancel()
        exportJob = null
        exportInFlight = false
        if (::controller.isInitialized) {
            controller.lockCurrentSession()
        }
        val errIntent = Intent()
        IntentHandler.setImportCredentialsException(errIntent, exception)
        setResult(RESULT_CANCELED, errIntent)
        finish()
    }

    override fun onStop() {
        super.onStop()
        if (::controller.isInitialized && !completed) {
            if (deviceAuthInFlight && !controller.uiState.value.isUnlocked) {
                return
            }
            exportJob?.cancel()
            exportJob = null
            exportInFlight = false
            backgroundLockTick++
            controller.lockCurrentSession()
        }
    }

    override fun onDestroy() {
        exportJob?.cancel()
        exportJob = null
        if (::controller.isInitialized) {
            controller.lockCurrentSession()
        }
        super.onDestroy()
    }
}

@Composable
private fun CredentialExportConsentScreen(
    controller: VaultController,
    profileName: String,
    importerLabel: String,
    backgroundLockTick: Int,
    onAuthInFlightChange: (Boolean) -> Unit,
    onConfirmExport: (Long, (String) -> Unit) -> Unit,
    onCancel: () -> Unit
) {
    val palette = LocalIndigo.current
    val uiState by controller.uiState.collectAsState()
    val scope = rememberCoroutineScope()
    var masterPassword by remember(backgroundLockTick) { mutableStateOf("") }
    var busy by remember(backgroundLockTick) { mutableStateOf(false) }
    var errorMsg by remember(backgroundLockTick) { mutableStateOf<String?>(null) }

    BackHandler {
        if (!busy) onCancel()
    }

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
                text = kfTr("migrate.cxpExportConfirmTitle"),
                color = palette.ink,
                fontSize = 19.sp,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.weight(1f)
            )
            TextButton(enabled = !busy, onClick = onCancel) {
                Text(kfTr("app.cancel"), color = palette.sub)
            }
        }

        GroupedCard {
            Text(
                text = profileName,
                color = palette.brand,
                fontFamily = FontFamily.Monospace,
                fontSize = 13.5.sp,
                fontWeight = FontWeight.SemiBold
            )
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = kfTr("migrate.cxpExportConfirmBody", "app" to importerLabel),
                color = palette.sub,
                fontSize = 13.5.sp
            )
        }

        if (!uiState.isUnlocked) {
            val context = androidx.compose.ui.platform.LocalContext.current
            GroupedCard {
                Text(kfTr("auth.masterPasswordPlaceholder"), color = palette.sub, fontSize = 13.sp)
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedTextField(
                    value = masterPassword,
                    onValueChange = { masterPassword = it; errorMsg = null },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        autoCorrectEnabled = false
                    ),
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(12.dp))
                IndigoPrimaryButton(
                    text = kfTr("auth.unlockBtn"),
                    enabled = !busy && masterPassword.isNotEmpty()
                ) {
                    scope.launch {
                        busy = true
                        errorMsg = null
                        val ok = controller.unlockSelectedIdentity(masterPassword)
                        busy = false
                        if (ok) {
                            masterPassword = ""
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
                    hasTypedPassword = masterPassword.isNotEmpty(),
                    onAuthInFlightChange = onAuthInFlightChange
                ) { ok ->
                    if (ok) masterPassword = ""
                    errorMsg = controller.uiState.value.lastErrorMessage
                }
            }
        } else {
            GroupedCard {
                Text(
                    text = kfTr("migrate.exportCxfWarnBody"),
                    color = palette.sub,
                    fontSize = 13.sp
                )
                Spacer(modifier = Modifier.height(14.dp))
                IndigoPrimaryButton(
                    text = kfTr("migrate.cxpExportConfirmAction"),
                    enabled = !busy
                ) {
                    busy = true
                    errorMsg = null
                    val epoch = controller.currentSessionEpoch()
                    onConfirmExport(epoch) { msg ->
                        busy = false
                        errorMsg = msg
                    }
                }
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedButton(
                    onClick = onCancel,
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(kfTr("app.cancel"))
                }
            }
        }

        if (!errorMsg.isNullOrBlank()) {
            Text(
                text = errorMsg.orEmpty(),
                color = palette.danger,
                fontSize = 13.sp
            )
        }
    }
}
