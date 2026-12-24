package app.keyfold.android.core

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.text.InputType
import android.view.View
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.annotation.RequiresApi
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi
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
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedButton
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
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.keyfold.android.R
import app.keyfold.android.ui.CalloutTone
import app.keyfold.android.ui.DesignCallout
import app.keyfold.android.ui.GroupedCard
import app.keyfold.android.ui.IndigoPrimaryButton
import app.keyfold.android.ui.KeyfoldTheme
import app.keyfold.android.ui.LocalIndigo
import app.keyfold.android.ui.SecureClipboardHelper
import app.keyfold.android.ui.kfTr
import java.io.File
import java.security.SecureRandom
import java.util.Locale
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal enum class AutofillFieldKind {
    USERNAME,
    PASSWORD,
    OTP
}

internal data class AutofillNodeSnapshot(
    val hints: List<String> = emptyList(),
    val htmlTag: String? = null,
    val htmlType: String? = null,
    val htmlAutocomplete: String? = null,
    val inputType: Int = 0,
    val idEntry: String? = null,
    val hintText: String? = null
)

internal sealed class AutofillWebOriginCheck {
    data object None : AutofillWebOriginCheck()
    data class Valid(val domain: String, val isHttps: Boolean) : AutofillWebOriginCheck()
    data class BlockedScheme(val scheme: String) : AutofillWebOriginCheck()
    data class BlockedLookalike(val rawDomain: String) : AutofillWebOriginCheck()
}

internal sealed class AutofillSaveResolution {
    data class ExactDuplicate(val existing: LoginItem) : AutofillSaveResolution()
    data class UpdateExisting(val existing: LoginItem) : AutofillSaveResolution()
    data object CreateNew : AutofillSaveResolution()
}

/**
 * Pure, JVM-testable autofill field classification, domain/scheme verification,
 * candidate filtering, and save/update conflict resolution.
 */
internal object AutofillFieldClassifier {
    private val passwordHints = setOf(
        View.AUTOFILL_HINT_PASSWORD,
        "password",
        "newpassword",
        "current-password",
        "new-password",
        "passcode"
    )
    private val usernameHints = setOf(
        View.AUTOFILL_HINT_USERNAME,
        View.AUTOFILL_HINT_EMAIL_ADDRESS,
        "username",
        "email",
        "emailaddress",
        "login",
        "account"
    )
    private val otpHints = setOf(
        "2faappotpcode",
        "smsotpcode",
        "one-time-code",
        "onetimecode",
        "otp",
        "totp",
        "mfa",
        "2fa",
        "verificationcode",
        "verification_code",
        "authcode"
    )
    private val nonCredentialHints = setOf(
        View.AUTOFILL_HINT_CREDIT_CARD_NUMBER,
        View.AUTOFILL_HINT_CREDIT_CARD_SECURITY_CODE,
        View.AUTOFILL_HINT_CREDIT_CARD_EXPIRATION_DATE,
        View.AUTOFILL_HINT_CREDIT_CARD_EXPIRATION_MONTH,
        View.AUTOFILL_HINT_CREDIT_CARD_EXPIRATION_YEAR,
        View.AUTOFILL_HINT_POSTAL_ADDRESS,
        View.AUTOFILL_HINT_POSTAL_CODE,
        "search",
        "off"
    )

    fun isSelfPackage(callingPackage: String?, selfPackage: String): Boolean {
        val caller = callingPackage?.trim().orEmpty()
        return caller.isNotEmpty() && caller.equals(selfPackage.trim(), ignoreCase = true)
    }

    fun validateWebOrigin(
        webDomain: String?,
        webScheme: String?,
        requireExplicitScheme: Boolean = true
    ): AutofillWebOriginCheck {
        val rawDomain = webDomain?.trim().orEmpty()
        if (rawDomain.isEmpty()) return AutofillWebOriginCheck.None

        if (rawDomain.any { it.code > 127 }) {
            return AutofillWebOriginCheck.BlockedLookalike(rawDomain)
        }
        val normalized = DomainDirectory.normalizeDomainInput(rawDomain)
            ?: return AutofillWebOriginCheck.BlockedLookalike(rawDomain)
        if (DomainDirectory.isBarePublicSuffix(normalized)) {
            return AutofillWebOriginCheck.BlockedLookalike(rawDomain)
        }

        val cleanScheme = webScheme?.trim()?.lowercase(Locale.ROOT).orEmpty()
        val isLoopback = normalized == "localhost" || normalized == "127.0.0.1"
        val isHttps = when {
            cleanScheme == "https" -> true
            cleanScheme == "http" && isLoopback -> false
            cleanScheme == "http" -> return AutofillWebOriginCheck.BlockedScheme("http")
            cleanScheme.isEmpty() && !requireExplicitScheme -> true
            cleanScheme.isEmpty() -> return AutofillWebOriginCheck.BlockedScheme("")
            else -> return AutofillWebOriginCheck.BlockedScheme(cleanScheme)
        }

        return AutofillWebOriginCheck.Valid(domain = normalized, isHttps = isHttps)
    }

    /**
     * Resolves a single consistent web origin across all detected credential fields in an
     * `AssistStructure`. Fails closed if any credential field has an unsafe/blocked origin or
     * if credential fields disagree on origin (e.g., cross-origin `<iframe>` mixed with outer page).
     */
    fun resolveConsistentWebOrigin(
        fieldOrigins: List<Pair<String?, String?>>,
        requireExplicitScheme: Boolean = true
    ): AutofillWebOriginCheck {
        if (fieldOrigins.isEmpty()) return AutofillWebOriginCheck.None
        var resolved: AutofillWebOriginCheck? = null
        for ((dom, sch) in fieldOrigins) {
            val check = validateWebOrigin(dom, sch, requireExplicitScheme)
            if (check is AutofillWebOriginCheck.BlockedLookalike ||
                check is AutofillWebOriginCheck.BlockedScheme
            ) {
                return check
            }
            if (resolved == null) {
                resolved = check
            } else if (resolved != check) {
                return AutofillWebOriginCheck.BlockedLookalike("cross-origin")
            }
        }
        return resolved ?: AutofillWebOriginCheck.None
    }

    fun classify(node: AutofillNodeSnapshot): AutofillFieldKind? {
        val normalizedHints = node.hints
            .map { it.trim().lowercase(Locale.ROOT) }
            .filter { it.isNotEmpty() }

        if (normalizedHints.any { it in nonCredentialHints }) {
            return null
        }

        val autocompleteTokens = node.htmlAutocomplete
            ?.trim()
            ?.lowercase(Locale.ROOT)
            ?.split(Regex("\\s+"))
            ?.filter { it.isNotEmpty() }
            .orEmpty()

        val htmlType = node.htmlType?.trim()?.lowercase(Locale.ROOT).orEmpty()

        // 1. Explicit OTP / TOTP hints take priority over generic text/number inputs.
        if (normalizedHints.any { it in otpHints } ||
            autocompleteTokens.any { it == "one-time-code" || it == "otp" }
        ) {
            return AutofillFieldKind.OTP
        }

        // 2. Explicit password hints, HTML type=password, or Android password InputType variations.
        if (normalizedHints.any { it in passwordHints } ||
            autocompleteTokens.any { it == "current-password" || it == "new-password" } ||
            htmlType == "password" ||
            isPasswordInputType(node.inputType)
        ) {
            return AutofillFieldKind.PASSWORD
        }

        // 3. Explicit username / email hints or HTML attributes.
        if (normalizedHints.any { it in usernameHints } ||
            autocompleteTokens.any { it == "username" || it == "email" } ||
            htmlType == "email"
        ) {
            return AutofillFieldKind.USERNAME
        }

        // 4. Conservative heuristic fallback on resource ID / hint text for editable inputs.
        val idLower = node.idEntry?.trim()?.lowercase(Locale.ROOT).orEmpty()
        val hintLower = node.hintText?.trim()?.lowercase(Locale.ROOT).orEmpty()
        val combined = "$idLower $hintLower"
        if (combined.contains("search") || combined.contains("query") || combined.contains("captcha")) {
            return null
        }
        if (idLower.contains("otp") || idLower.contains("totp") || idLower.contains("2fa") ||
            idLower.contains("verify_code") || idLower.contains("verification_code") ||
            hintLower.contains("one-time") || hintLower.contains("验证码") || hintLower.contains("动态码")
        ) {
            return AutofillFieldKind.OTP
        }
        if (idLower.contains("password") || idLower.contains("passwd") || idLower.endsWith("_pwd") ||
            hintLower.contains("password") || hintLower.contains("密码")
        ) {
            return AutofillFieldKind.PASSWORD
        }
        if (idLower.contains("username") || idLower.contains("user_name") || idLower.contains("login_id") ||
            idLower.contains("account") || idLower.contains("email") ||
            hintLower.contains("username") || hintLower.contains("email") ||
            hintLower.contains("用户名") || hintLower.contains("账号") || hintLower.contains("邮箱")
        ) {
            return AutofillFieldKind.USERNAME
        }
        return null
    }

    fun isPasswordInputType(inputType: Int): Boolean {
        val cls = inputType and InputType.TYPE_MASK_CLASS
        val variation = inputType and InputType.TYPE_MASK_VARIATION
        return when (cls) {
            InputType.TYPE_CLASS_TEXT -> variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
            InputType.TYPE_CLASS_NUMBER -> variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD
            else -> false
        }
    }

    /**
     * Filters active login items eligible for filling the requested fields.
     * Enforces Keyfold's security & product rules:
     * - Strictly `VaultItemKind.LOGIN` (never API/Server/Database/SecureNote).
     * - Excludes deleted and archived entries.
     * - Passwordless passkey-only entries do not appear when only password filling is requested.
     */
    fun filterAutofillCandidates(
        items: List<LoginItem>,
        hasPasswordField: Boolean,
        hasOtpField: Boolean,
        hasUsernameField: Boolean
    ): List<LoginItem> {
        return items.filter { item ->
            if (item.resolvedItemKind != VaultItemKind.LOGIN) return@filter false
            if (item.isDeleted || item.isArchived) return@filter false
            val hasPassword = item.password.isNotEmpty()
            val hasOtp = primaryOtpSecret(item) != null
            val hasUsername = item.username.isNotBlank()
            when {
                hasPasswordField -> hasPassword
                hasOtpField -> hasOtp
                hasUsernameField -> hasUsername
                else -> false
            }
        }
    }

    /**
     * A login picked by hand on a verified website needs a second confirmation when none of its
     * saved domains match that site. Native apps carry no verified domain to compare against.
     */
    fun needsOtherSiteConfirmation(item: LoginItem, verifiedDomain: String?): Boolean =
        verifiedDomain != null && !item.matchesDomain(verifiedDomain)

    fun primaryOtpSecret(item: LoginItem): String? =
        item.sections
            .asSequence()
            .flatMap { it.fields.asSequence() }
            .firstOrNull { it.type == ExtraFieldType.OTP && it.value.isNotBlank() }
            ?.value
            ?.trim()

    /**
     * Resolves whether an Autofill save request should be skipped (exact duplicate),
     * update an existing login item (same domain + verbatim username, preferring items that
     * already hold a password), or create a new login item.
     */
    fun resolveSaveAction(
        items: List<LoginItem>,
        domain: String?,
        username: String,
        password: String
    ): AutofillSaveResolution {
        val cleanDomain = domain?.let { DomainDirectory.normalizeDomainInput(it) }
        val cleanUser = username.trim()
        if (cleanDomain == null || cleanUser.isEmpty()) {
            return AutofillSaveResolution.CreateNew
        }

        val matching = items.filter { item ->
            item.resolvedItemKind == VaultItemKind.LOGIN &&
                !item.isDeleted &&
                !item.isArchived &&
                item.username == cleanUser &&
                item.matchRank(cleanDomain) != null
        }
        if (matching.isEmpty()) return AutofillSaveResolution.CreateNew

        matching.firstOrNull { it.password == password }?.let {
            return AutofillSaveResolution.ExactDuplicate(it)
        }

        val preferred = matching.firstOrNull { it.password.isNotEmpty() } ?: matching.first()
        return AutofillSaveResolution.UpdateExisting(preferred)
    }
}

internal data class PendingAutofillSavePayload(
    val username: String,
    val password: String,
    val webDomain: String?,
    val packageName: String,
    val createdAtMs: Long
)

/**
 * In-memory, single-use, short-TTL handoff store for Android Autofill save requests so
 * submitted passwords are NEVER placed into IPC Intent extras or written to disk unencrypted.
 */
internal object PendingAutofillSaveStore {
    internal const val TTL_MS = 120_000L
    private const val MAX_ENTRIES = 8
    private val rng = SecureRandom()
    private val entries = LinkedHashMap<String, PendingAutofillSavePayload>()

    @Synchronized
    fun put(
        username: String,
        password: String,
        webDomain: String?,
        packageName: String,
        nowMs: Long = System.currentTimeMillis()
    ): String {
        purgeExpiredLocked(nowMs)
        while (entries.size >= MAX_ENTRIES) {
            val oldest = entries.keys.firstOrNull() ?: break
            entries.remove(oldest)
        }
        val raw = ByteArray(16)
        rng.nextBytes(raw)
        val token = "kfas_" + raw.joinToString("") { "%02x".format(it) }
        entries[token] = PendingAutofillSavePayload(
            username = username,
            password = password,
            webDomain = webDomain,
            packageName = packageName,
            createdAtMs = nowMs
        )
        return token
    }

    @Synchronized
    fun consume(token: String?, nowMs: Long = System.currentTimeMillis()): PendingAutofillSavePayload? {
        purgeExpiredLocked(nowMs)
        if (token.isNullOrBlank()) return null
        val payload = entries.remove(token) ?: return null
        return if (nowMs - payload.createdAtMs <= TTL_MS) payload else null
    }

    @Synchronized
    fun clearAll() {
        entries.clear()
    }

    private fun purgeExpiredLocked(nowMs: Long) {
        val it = entries.entries.iterator()
        while (it.hasNext()) {
            val e = it.next()
            if (nowMs - e.value.createdAtMs > TTL_MS) {
                it.remove()
            }
        }
    }
}

private data class ParsedAutofillStructure(
    val packageName: String,
    val fieldOrigins: List<Pair<String?, String?>>,
    val usernameIds: List<AutofillId>,
    val passwordIds: List<AutofillId>,
    val otpIds: List<AutofillId>,
    val usernameValue: String,
    val passwordValue: String
) {
    val allFieldIds: List<AutofillId>
        get() = (usernameIds + passwordIds + otpIds).distinct()
}

private object AssistStructureParser {
    fun parse(structure: AssistStructure): ParsedAutofillStructure {
        val packageName = structure.activityComponent?.packageName.orEmpty()
        val usernameIds = mutableListOf<AutofillId>()
        val passwordIds = mutableListOf<AutofillId>()
        val otpIds = mutableListOf<AutofillId>()
        val fieldOrigins = mutableListOf<Pair<String?, String?>>()
        var usernameValue = ""
        var passwordValue = ""

        fun walk(
            node: AssistStructure.ViewNode,
            inheritedDomain: String?,
            inheritedScheme: String?
        ) {
            val ownDomain = node.webDomain?.takeIf { it.isNotBlank() }
            val ownScheme = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                node.webScheme?.takeIf { it.isNotBlank() }
            } else {
                null
            }
            // When a subtree declares its own `webDomain` (e.g. a cross-origin iframe), start a
            // fresh origin scope instead of inheriting the outer frame's scheme.
            val currentDomain = ownDomain ?: inheritedDomain
            val currentScheme = if (ownDomain != null) ownScheme else (ownScheme ?: inheritedScheme)

            val id = node.autofillId
            if (id != null && node.visibility == View.VISIBLE) {
                val htmlInfo = node.htmlInfo
                var htmlType: String? = null
                var htmlAutocomplete: String? = null
                htmlInfo?.attributes?.forEach { pair ->
                    val k = pair.first?.lowercase(Locale.ROOT)
                    if (k == "type") htmlType = pair.second
                    if (k == "autocomplete") htmlAutocomplete = pair.second
                }
                val isEditable = node.autofillType == View.AUTOFILL_TYPE_TEXT ||
                    node.inputType != 0 ||
                    htmlInfo?.tag.equals("input", ignoreCase = true)

                if (isEditable) {
                    val kind = AutofillFieldClassifier.classify(
                        AutofillNodeSnapshot(
                            hints = node.autofillHints?.toList().orEmpty(),
                            htmlTag = htmlInfo?.tag,
                            htmlType = htmlType,
                            htmlAutocomplete = htmlAutocomplete,
                            inputType = node.inputType,
                            idEntry = node.idEntry,
                            hintText = node.hint
                        )
                    )
                    val currentText = node.autofillValue
                        ?.takeIf { it.isText }
                        ?.textValue
                        ?.toString()
                        ?: node.text?.toString().orEmpty()

                    when (kind) {
                        AutofillFieldKind.USERNAME -> {
                            usernameIds.add(id)
                            fieldOrigins.add(currentDomain to currentScheme)
                            if (usernameValue.isEmpty() && currentText.isNotBlank()) {
                                usernameValue = currentText.trim()
                            }
                        }
                        AutofillFieldKind.PASSWORD -> {
                            passwordIds.add(id)
                            fieldOrigins.add(currentDomain to currentScheme)
                            if (passwordValue.isEmpty() && currentText.isNotEmpty()) {
                                passwordValue = currentText
                            }
                        }
                        AutofillFieldKind.OTP -> {
                            otpIds.add(id)
                            fieldOrigins.add(currentDomain to currentScheme)
                        }
                        null -> Unit
                    }
                }
            }

            for (i in 0 until node.childCount) {
                walk(node.getChildAt(i), currentDomain, currentScheme)
            }
        }

        for (i in 0 until structure.windowNodeCount) {
            val root = structure.getWindowNodeAt(i).rootViewNode
            if (root != null) walk(root, inheritedDomain = null, inheritedScheme = null)
        }

        return ParsedAutofillStructure(
            packageName = packageName,
            fieldOrigins = fieldOrigins,
            usernameIds = usernameIds.distinct(),
            passwordIds = passwordIds.distinct(),
            otpIds = otpIds.distinct(),
            usernameValue = usernameValue,
            passwordValue = passwordValue
        )
    }
}

/**
 * Android System Autofill Service for Keyfold.
 *
 * Security invariants:
 * - Zero plaintext vault records or unlocked keys are held in the background service.
 * - Never offers autofill inside Keyfold itself.
 * - Validates web scheme and rejects non-ASCII lookalike domains before matching.
 * - `onSaveRequest` hands off credentials exclusively through [PendingAutofillSaveStore]
 *   (in-memory single-use token), never via IPC Intent extras or disk files.
 */
class KeyfoldAutofillService : AutofillService() {
    companion object {
        private val requestCodeCounter = AtomicInteger(4000)

        internal fun nextRequestCode(): Int =
            requestCodeCounter.getAndIncrement() and 0x7FFF_FFFF

        internal const val CLIENT_STATE_WEB_DOMAIN = "kf_web_domain"
        internal const val CLIENT_STATE_WEB_SCHEME = "kf_web_scheme"
        internal const val CLIENT_STATE_PACKAGE = "kf_package"
    }

    override fun onCreate() {
        super.onCreate()
        KeyfoldI18n.init(applicationContext)
    }

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback
    ) {
        KeyfoldI18n.init(applicationContext)
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess(null)
            return
        }

        val parsed = AssistStructureParser.parse(structure)
        if (AutofillFieldClassifier.isSelfPackage(parsed.packageName, packageName) ||
            parsed.allFieldIds.isEmpty()
        ) {
            callback.onSuccess(null)
            return
        }

        val requireExplicitScheme = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
        val isTrustedBrowser = PasskeyCredentialHelpers.isVerifiedPrivilegedPackage(this, parsed.packageName)
        val originCheck = if (isTrustedBrowser) {
            AutofillFieldClassifier.resolveConsistentWebOrigin(parsed.fieldOrigins, requireExplicitScheme)
        } else {
            // Untrusted native apps must never be allowed to spoof a website `webDomain`.
            AutofillWebOriginCheck.None
        }
        val validWebOrigin = originCheck as? AutofillWebOriginCheck.Valid
        val isOriginBlocked = originCheck is AutofillWebOriginCheck.BlockedLookalike ||
            originCheck is AutofillWebOriginCheck.BlockedScheme
        val reqCode = nextRequestCode()
        val authIntent = Intent(this, KeyfoldAutofillActivity::class.java).apply {
            action = KeyfoldAutofillActivity.ACTION_AUTOFILL_UNLOCK
            data = Uri.parse("keyfold://autofill/fill/$reqCode")
            putParcelableArrayListExtra(KeyfoldAutofillActivity.EXTRA_USERNAME_IDS, ArrayList(parsed.usernameIds))
            putParcelableArrayListExtra(KeyfoldAutofillActivity.EXTRA_PASSWORD_IDS, ArrayList(parsed.passwordIds))
            putParcelableArrayListExtra(KeyfoldAutofillActivity.EXTRA_OTP_IDS, ArrayList(parsed.otpIds))
            putExtra(KeyfoldAutofillActivity.EXTRA_PACKAGE_NAME, parsed.packageName)
            putExtra(KeyfoldAutofillActivity.EXTRA_WEB_DOMAIN, validWebOrigin?.domain.orEmpty())
            putExtra(
                KeyfoldAutofillActivity.EXTRA_WEB_SCHEME,
                validWebOrigin?.let { if (it.isHttps) "https" else "http" }.orEmpty()
            )
            putExtra(KeyfoldAutofillActivity.EXTRA_ORIGIN_BLOCKED, isOriginBlocked)
        }
        val piFlags = PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_MUTABLE
        val authSender = PendingIntent.getActivity(this, reqCode, authIntent, piFlags).intentSender

        val title = KeyfoldI18n.tr(this, "autofill.extTitle")
        val subtitle = when (originCheck) {
            is AutofillWebOriginCheck.Valid -> KeyfoldI18n.tr(
                this,
                "autofill.unlockForDomain",
                "domain" to originCheck.domain
            )
            is AutofillWebOriginCheck.BlockedLookalike,
            is AutofillWebOriginCheck.BlockedScheme -> KeyfoldI18n.tr(this, "autofill.blockedTitle")
            AutofillWebOriginCheck.None -> KeyfoldI18n.tr(this, "autofill.unlockToFill")
        }

        val presentation = buildDropdownPresentation(title, subtitle)
        val responseBuilder = FillResponse.Builder()

        val inlinePresentation = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            buildInlinePresentation(request, title, subtitle, reqCode)
        } else {
            null
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inlinePresentation != null) {
            @Suppress("DEPRECATION")
            responseBuilder.setAuthentication(
                parsed.allFieldIds.toTypedArray(),
                authSender,
                presentation,
                inlinePresentation
            )
        } else {
            @Suppress("DEPRECATION")
            responseBuilder.setAuthentication(
                parsed.allFieldIds.toTypedArray(),
                authSender,
                presentation
            )
        }

        // Register SaveInfo whenever a password field is present and origin is not blocked.
        if (parsed.passwordIds.isNotEmpty() && !isOriginBlocked) {
            val saveTypes = SaveInfo.SAVE_DATA_TYPE_PASSWORD or
                if (parsed.usernameIds.isNotEmpty()) SaveInfo.SAVE_DATA_TYPE_USERNAME else 0
            val saveBuilder = SaveInfo.Builder(saveTypes, parsed.passwordIds.toTypedArray())
            if (parsed.usernameIds.isNotEmpty()) {
                saveBuilder.setOptionalIds(parsed.usernameIds.toTypedArray())
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                saveBuilder.setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE)
            }
            responseBuilder.setSaveInfo(saveBuilder.build())
            responseBuilder.setClientState(
                Bundle().apply {
                    putString(CLIENT_STATE_WEB_DOMAIN, validWebOrigin?.domain.orEmpty())
                    putString(
                        CLIENT_STATE_WEB_SCHEME,
                        validWebOrigin?.let { if (it.isHttps) "https" else "http" }.orEmpty()
                    )
                    putString(CLIENT_STATE_PACKAGE, parsed.packageName)
                }
            )
        }

        callback.onSuccess(responseBuilder.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        KeyfoldI18n.init(applicationContext)
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onFailure(KeyfoldI18n.tr(this, "autofill.saveUnavailable"))
            return
        }
        val parsed = AssistStructureParser.parse(structure)
        val clientState = request.clientState
        val resolvedPkg = parsed.packageName.ifBlank {
            clientState?.getString(CLIENT_STATE_PACKAGE).orEmpty()
        }
        if (AutofillFieldClassifier.isSelfPackage(resolvedPkg, packageName) ||
            parsed.passwordValue.isEmpty()
        ) {
            callback.onSuccess()
            return
        }

        val requireExplicitScheme = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
        val isTrustedBrowser = PasskeyCredentialHelpers.isVerifiedPrivilegedPackage(this, resolvedPkg)
        val originCheck = if (!isTrustedBrowser) {
            AutofillWebOriginCheck.None
        } else if (parsed.fieldOrigins.any { !it.first.isNullOrBlank() }) {
            AutofillFieldClassifier.resolveConsistentWebOrigin(parsed.fieldOrigins, requireExplicitScheme)
        } else {
            val savedDomain = clientState?.getString(CLIENT_STATE_WEB_DOMAIN)?.takeIf { it.isNotBlank() }
            val savedScheme = clientState?.getString(CLIENT_STATE_WEB_SCHEME)?.takeIf { it.isNotBlank() }
            AutofillFieldClassifier.validateWebOrigin(savedDomain, savedScheme, requireExplicitScheme)
        }
        if (originCheck is AutofillWebOriginCheck.BlockedLookalike ||
            originCheck is AutofillWebOriginCheck.BlockedScheme
        ) {
            callback.onFailure(KeyfoldI18n.tr(this, "autofill.blockedTitle"))
            return
        }

        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            callback.onFailure(KeyfoldI18n.tr(this, "autofill.saveUnavailable"))
            return
        }

        val normalizedDomain = (originCheck as? AutofillWebOriginCheck.Valid)?.domain
        val token = PendingAutofillSaveStore.put(
            username = parsed.usernameValue,
            password = parsed.passwordValue,
            webDomain = normalizedDomain,
            packageName = resolvedPkg
        )
        val reqCode = nextRequestCode()
        val saveIntent = Intent(this, KeyfoldAutofillSaveActivity::class.java).apply {
            action = KeyfoldAutofillSaveActivity.ACTION_AUTOFILL_SAVE
            data = Uri.parse("keyfold://autofill/save/$reqCode")
            putExtra(KeyfoldAutofillSaveActivity.EXTRA_SAVE_TOKEN, token)
        }
        val pi = PendingIntent.getActivity(
            this,
            reqCode,
            saveIntent,
            PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        callback.onSuccess(pi.intentSender)
    }

    private fun buildDropdownPresentation(title: String, subtitle: String): RemoteViews =
        RemoteViews(packageName, R.layout.item_autofill_suggestion).apply {
            setTextViewText(R.id.autofill_title, title)
            setTextViewText(R.id.autofill_subtitle, subtitle)
            setImageViewResource(R.id.autofill_icon, R.drawable.keyfold_icon_small)
        }

    @RequiresApi(Build.VERSION_CODES.R)
    @SuppressLint("RestrictedApi")
    private fun buildInlinePresentation(
        request: FillRequest,
        title: String,
        subtitle: String,
        reqCode: Int
    ): InlinePresentation? {
        val inlineReq = request.inlineSuggestionsRequest ?: return null
        val spec = inlineReq.inlinePresentationSpecs.firstOrNull() ?: return null
        val supportedVersions = runCatching { UiVersions.getVersions(spec.style) }.getOrNull().orEmpty()
        if (UiVersions.INLINE_UI_VERSION_1 !in supportedVersions) return null

        val attribution = PendingIntent.getActivity(
            this,
            reqCode + 1,
            Intent(this, app.keyfold.android.MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val slice = runCatching {
            InlineSuggestionUi.newContentBuilder(attribution)
                .setTitle(title)
                .setSubtitle(subtitle)
                .setStartIcon(Icon.createWithResource(this, R.drawable.keyfold_icon_small))
                .build()
                .slice
        }.getOrNull() ?: return null
        return InlinePresentation(slice, spec, false)
    }
}

/**
 * Interactive unlock & login selection Activity launched by [KeyfoldAutofillService].
 */
class KeyfoldAutofillActivity : ComponentActivity() {
    companion object {
        const val ACTION_AUTOFILL_UNLOCK = "app.keyfold.action.AUTOFILL_UNLOCK"
        const val EXTRA_USERNAME_IDS = "app.keyfold.extra.AF_USERNAME_IDS"
        const val EXTRA_PASSWORD_IDS = "app.keyfold.extra.AF_PASSWORD_IDS"
        const val EXTRA_OTP_IDS = "app.keyfold.extra.AF_OTP_IDS"
        const val EXTRA_PACKAGE_NAME = "app.keyfold.extra.AF_PACKAGE_NAME"
        const val EXTRA_WEB_DOMAIN = "app.keyfold.extra.AF_WEB_DOMAIN"
        const val EXTRA_WEB_SCHEME = "app.keyfold.extra.AF_WEB_SCHEME"
        const val EXTRA_ORIGIN_BLOCKED = "app.keyfold.extra.AF_ORIGIN_BLOCKED"
    }

    private lateinit var controller: VaultController
    private var backgroundLockTick by mutableIntStateOf(0)
    @Volatile
    private var deviceAuthInFlight: Boolean = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        KeyfoldI18n.init(applicationContext)
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )

        val usernameIds = getParcelableListCompat<AutofillId>(intent, EXTRA_USERNAME_IDS)
        val passwordIds = getParcelableListCompat<AutofillId>(intent, EXTRA_PASSWORD_IDS)
        val otpIds = getParcelableListCompat<AutofillId>(intent, EXTRA_OTP_IDS)
        val callerPackage = intent?.getStringExtra(EXTRA_PACKAGE_NAME).orEmpty()
        val rawWebDomain = intent?.getStringExtra(EXTRA_WEB_DOMAIN).orEmpty()
        val rawWebScheme = intent?.getStringExtra(EXTRA_WEB_SCHEME).orEmpty()
        val originBlocked = intent?.getBooleanExtra(EXTRA_ORIGIN_BLOCKED, false) == true

        if (usernameIds.isEmpty() && passwordIds.isEmpty() && otpIds.isEmpty()) {
            setResult(RESULT_CANCELED)
            finish()
            return
        }

        val vaultRoot = File(filesDir, "Keyfold")
        controller = VaultController(
            secretStore = AndroidKeystoreSecretStore(applicationContext),
            storage = EncryptedVaultStorage(vaultRoot),
            appContext = applicationContext
        )

        val requireExplicitScheme = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
        val originCheck = when {
            originBlocked -> AutofillWebOriginCheck.BlockedLookalike(rawWebDomain.ifBlank { "blocked" })
            rawWebDomain.isBlank() -> AutofillWebOriginCheck.None
            !PasskeyCredentialHelpers.isVerifiedPrivilegedPackage(this, callerPackage) -> AutofillWebOriginCheck.None
            else -> AutofillFieldClassifier.validateWebOrigin(rawWebDomain, rawWebScheme, requireExplicitScheme)
        }
        val callerLabel = resolveAppLabel(this, callerPackage)

        setContent {
            KeyfoldTheme {
                AutofillUnlockAndPickScreen(
                    controller = controller,
                    originCheck = originCheck,
                    callerLabel = callerLabel,
                    callerPackage = callerPackage,
                    hasUsernameField = usernameIds.isNotEmpty(),
                    hasPasswordField = passwordIds.isNotEmpty(),
                    hasOtpField = otpIds.isNotEmpty(),
                    backgroundLockTick = backgroundLockTick,
                    onAuthInFlightChange = { deviceAuthInFlight = it },
                    onPickItem = { item, onFillError ->
                        val dataset = buildDataset(item, usernameIds, passwordIds, otpIds)
                        if (dataset == null) {
                            onFillError(KeyfoldI18n.tr(this, "autofill.noMatchingLogins"))
                            return@AutofillUnlockAndPickScreen
                        }
                        val resultIntent = Intent().apply {
                            putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset)
                        }
                        controller.lockCurrentSession()
                        setResult(RESULT_OK, resultIntent)
                        finish()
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

    @Suppress("DEPRECATION")
    private fun buildDataset(
        item: LoginItem,
        usernameIds: List<AutofillId>,
        passwordIds: List<AutofillId>,
        otpIds: List<AutofillId>
    ): Dataset? {
        val presentation = RemoteViews(packageName, R.layout.item_autofill_suggestion).apply {
            setTextViewText(R.id.autofill_title, item.title.ifBlank { item.domain.ifBlank { "Keyfold" } })
            setTextViewText(R.id.autofill_subtitle, item.username.ifBlank { item.displayDomainsSummary })
            setImageViewResource(R.id.autofill_icon, R.drawable.keyfold_icon_small)
        }
        val builder = Dataset.Builder(presentation)
        var populatedCount = 0
        if (item.username.isNotBlank()) {
            usernameIds.forEach { id ->
                builder.setValue(id, AutofillValue.forText(item.username))
                populatedCount++
            }
        }
        if (item.password.isNotEmpty()) {
            passwordIds.forEach { id ->
                builder.setValue(id, AutofillValue.forText(item.password))
                populatedCount++
            }
        }
        val otpSecret = AutofillFieldClassifier.primaryOtpSecret(item)
        if (otpSecret != null) {
            val totp = runCatching { RustCryptoCore.computeTotp(otpSecret) }.getOrNull()
            if (totp != null) {
                if (otpIds.isNotEmpty()) {
                    otpIds.forEach { id ->
                        builder.setValue(id, AutofillValue.forText(totp.digits))
                        populatedCount++
                    }
                } else if (passwordIds.isNotEmpty()) {
                    // 2-step login convenience: copy live TOTP with sensitive flag & 45s auto-clear.
                    SecureClipboardHelper.copySensitive(applicationContext, "Keyfold OTP", totp.digits)
                }
            }
        }
        if (populatedCount == 0) return null
        return builder.build()
    }

    override fun onStop() {
        super.onStop()
        if (::controller.isInitialized) {
            if (deviceAuthInFlight && !controller.uiState.value.isUnlocked) {
                return
            }
            backgroundLockTick++
            controller.lockCurrentSession()
        }
    }

    override fun onDestroy() {
        if (::controller.isInitialized) {
            controller.lockCurrentSession()
        }
        super.onDestroy()
    }
}

@Composable
private fun AutofillUnlockAndPickScreen(
    controller: VaultController,
    originCheck: AutofillWebOriginCheck,
    callerLabel: String,
    callerPackage: String,
    hasUsernameField: Boolean,
    hasPasswordField: Boolean,
    hasOtpField: Boolean,
    backgroundLockTick: Int,
    onAuthInFlightChange: (Boolean) -> Unit,
    onPickItem: (LoginItem, (String) -> Unit) -> Unit,
    onCancel: () -> Unit
) {
    val palette = LocalIndigo.current
    val context = androidx.compose.ui.platform.LocalContext.current
    val scope = rememberCoroutineScope()
    val uiState by controller.uiState.collectAsState()
    var masterPassword by remember(uiState.selectedProfileId, backgroundLockTick) { mutableStateOf("") }
    var searchQuery by remember(backgroundLockTick) { mutableStateOf("") }
    var busy by remember(backgroundLockTick) { mutableStateOf(false) }
    var errorMsg by remember(uiState.selectedProfileId, backgroundLockTick) { mutableStateOf<String?>(null) }
    var otherSitePick by remember(uiState.selectedProfileId, uiState.isUnlocked, backgroundLockTick) {
        mutableStateOf<LoginItem?>(null)
    }

    BackHandler { onCancel() }

    LaunchedEffect(uiState.isUnlocked, uiState.selectedProfileId) {
        if (!uiState.isUnlocked) masterPassword = ""
    }

    val isBlockedOrigin = originCheck is AutofillWebOriginCheck.BlockedLookalike ||
        originCheck is AutofillWebOriginCheck.BlockedScheme
    val verifiedDomain = (originCheck as? AutofillWebOriginCheck.Valid)?.domain

    val eligibleMatched = remember(uiState.items, uiState.isUnlocked, verifiedDomain) {
        if (!uiState.isUnlocked || verifiedDomain == null) {
            emptyList()
        } else {
            AutofillFieldClassifier.filterAutofillCandidates(
                items = controller.accounts(verifiedDomain),
                hasPasswordField = hasPasswordField,
                hasOtpField = hasOtpField,
                hasUsernameField = hasUsernameField
            )
        }
    }

    val eligibleAll = remember(uiState.items, uiState.isUnlocked, searchQuery, eligibleMatched) {
        if (!uiState.isUnlocked || isBlockedOrigin) {
            emptyList()
        } else {
            val matchedIds = eligibleMatched.map { it.id }.toSet()
            val q = searchQuery.trim().lowercase(Locale.ROOT)
            AutofillFieldClassifier.filterAutofillCandidates(
                items = uiState.items,
                hasPasswordField = hasPasswordField,
                hasOtpField = hasOtpField,
                hasUsernameField = hasUsernameField
            ).filter { item ->
                if (item.id in matchedIds) return@filter false
                if (q.isEmpty()) {
                    verifiedDomain == null
                } else {
                    item.title.lowercase(Locale.ROOT).contains(q) ||
                        item.username.lowercase(Locale.ROOT).contains(q) ||
                        item.resolvedDomains.any { it.contains(q) }
                }
            }
        }
    }

    val pickItem: (LoginItem) -> Unit = { item ->
        if (AutofillFieldClassifier.needsOtherSiteConfirmation(item, verifiedDomain)) {
            otherSitePick = item
        } else {
            onPickItem(item) { msg -> errorMsg = msg }
        }
    }

    val confirmItem = otherSitePick
    if (confirmItem != null && verifiedDomain != null) {
        AlertDialog(
            onDismissRequest = { otherSitePick = null },
            title = { Text(kfTr("autofill.otherSiteTitle"), fontWeight = FontWeight.Bold) },
            text = {
                Text(
                    kfTr(
                        "autofill.otherSiteBody",
                        "title" to confirmItem.title.ifBlank { confirmItem.domain.ifBlank { confirmItem.username } },
                        "domain" to verifiedDomain
                    ),
                    color = palette.sub,
                    fontSize = 13.5.sp
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        otherSitePick = null
                        onPickItem(confirmItem) { msg -> errorMsg = msg }
                    }
                ) {
                    Text(kfTr("autofill.otherSiteConfirm"), color = palette.danger, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { otherSitePick = null }) {
                    Text(kfTr("app.cancel"), color = palette.sub)
                }
            }
        )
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
                text = kfTr("autofill.extTitle"),
                color = palette.ink,
                fontSize = 22.sp,
                fontWeight = FontWeight.Bold
            )
            TextButton(onClick = onCancel) {
                Text(kfTr("app.cancel"), color = palette.sub)
            }
        }

        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                text = verifiedDomain ?: callerLabel.ifBlank { callerPackage },
                color = palette.brand,
                fontFamily = FontFamily.Monospace,
                fontSize = 13.5.sp,
                fontWeight = FontWeight.SemiBold
            )
            if (verifiedDomain != null && callerPackage.isNotBlank()) {
                Text(
                    text = callerLabel.ifBlank { callerPackage },
                    color = palette.muted,
                    fontSize = 12.sp
                )
            } else if (callerLabel.isNotBlank() && callerLabel != callerPackage) {
                Text(
                    text = callerPackage,
                    color = palette.muted,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.5.sp
                )
            }
        }

        if (isBlockedOrigin) {
            DesignCallout(
                title = kfTr("autofill.blockedTitle"),
                body = kfTr("autofill.blockedBody"),
                tone = CalloutTone.DANGER
            )
            OutlinedButton(onClick = onCancel, modifier = Modifier.fillMaxWidth()) {
                Text(kfTr("app.close"))
            }
            return
        }

        if (uiState.profiles.isEmpty()) {
            DesignCallout(
                title = kfTr("autofill.extTitle"),
                body = kfTr("autofill.noProfiles"),
                tone = CalloutTone.NEUTRAL
            )
            return
        }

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
                if (!errorMsg.isNullOrBlank()) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(errorMsg!!, color = palette.danger, fontSize = 12.5.sp)
                }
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
                    hasTypedPassword = masterPassword.isNotEmpty(),
                    onAuthInFlightChange = onAuthInFlightChange
                ) { ok ->
                    if (ok) masterPassword = ""
                    errorMsg = controller.uiState.value.lastErrorMessage
                }
            }
        } else {
            if (!errorMsg.isNullOrBlank()) {
                Text(errorMsg!!, color = palette.danger, fontSize = 12.5.sp)
            }
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                label = { Text(kfTr("autofill.searchLogins")) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            if (verifiedDomain != null && eligibleMatched.isNotEmpty()) {
                Text(
                    text = kfTr("autofill.matchedSection", "domain" to verifiedDomain),
                    color = palette.sub,
                    fontSize = 12.5.sp,
                    fontWeight = FontWeight.SemiBold
                )
                GroupedCard(contentPadding = 0.dp) {
                    eligibleMatched.forEachIndexed { idx, item ->
                        AutofillCandidateRow(
                            item = item,
                            actionText = if (hasOtpField && !hasPasswordField) {
                                kfTr("autofill.fillOtp")
                            } else {
                                kfTr("autofill.fillPassword")
                            },
                            onClick = { pickItem(item) }
                        )
                        if (idx < eligibleMatched.lastIndex) {
                            HorizontalDivider(color = palette.line, thickness = 0.5.dp)
                        }
                    }
                }
            } else if (verifiedDomain != null && searchQuery.isBlank()) {
                DesignCallout(
                    title = kfTr("autofill.matchedSection", "domain" to verifiedDomain),
                    body = kfTr("autofill.noMatchingLogins"),
                    tone = CalloutTone.NEUTRAL
                )
            }

            if (eligibleAll.isNotEmpty()) {
                Text(
                    text = kfTr("autofill.allLoginsSection"),
                    color = palette.sub,
                    fontSize = 12.5.sp,
                    fontWeight = FontWeight.SemiBold
                )
                GroupedCard(contentPadding = 0.dp) {
                    eligibleAll.forEachIndexed { idx, item ->
                        AutofillCandidateRow(
                            item = item,
                            actionText = if (hasOtpField && !hasPasswordField) {
                                kfTr("autofill.fillOtp")
                            } else {
                                kfTr("autofill.fillPassword")
                            },
                            onClick = { pickItem(item) }
                        )
                        if (idx < eligibleAll.lastIndex) {
                            HorizontalDivider(color = palette.line, thickness = 0.5.dp)
                        }
                    }
                }
            } else if (eligibleMatched.isEmpty() && searchQuery.isNotBlank()) {
                Text(
                    text = kfTr("autofill.noMatchingLogins"),
                    color = palette.muted,
                    fontSize = 13.sp
                )
            }
        }
    }
}

@Composable
private fun AutofillCandidateRow(
    item: LoginItem,
    actionText: String,
    onClick: () -> Unit
) {
    val palette = LocalIndigo.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 13.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                text = item.title.ifBlank { item.domain.ifBlank { item.username.ifBlank { "Keyfold" } } },
                color = palette.ink,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold
            )
            val sub = listOf(item.username, item.displayDomainsSummary)
                .filter { it.isNotBlank() }
                .joinToString(" · ")
            if (sub.isNotBlank()) {
                Text(text = sub, color = palette.muted, fontSize = 12.sp)
            }
        }
        Text(
            text = actionText,
            color = palette.brand,
            fontSize = 13.sp,
            fontWeight = FontWeight.Bold
        )
    }
}

internal class AutofillSaveSessionViewModel : ViewModel() {
    var payload: PendingAutofillSavePayload? = null

    override fun onCleared() {
        payload = null
        super.onCleared()
    }
}

/**
 * Interactive unlock & save/update confirmation Activity launched after Android Autofill's
 * `onSaveRequest`. Credentials arrive via [PendingAutofillSaveStore] and are never serialized.
 */
class KeyfoldAutofillSaveActivity : ComponentActivity() {
    companion object {
        const val ACTION_AUTOFILL_SAVE = "app.keyfold.action.AUTOFILL_SAVE"
        const val EXTRA_SAVE_TOKEN = "app.keyfold.extra.AF_SAVE_TOKEN"
    }

    private lateinit var controller: VaultController
    private var backgroundLockTick by mutableIntStateOf(0)
    @Volatile
    private var deviceAuthInFlight: Boolean = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        KeyfoldI18n.init(applicationContext)
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )

        val sessionVm = ViewModelProvider(this)[AutofillSaveSessionViewModel::class.java]
        val payload = sessionVm.payload ?: run {
            val token = intent?.getStringExtra(EXTRA_SAVE_TOKEN)
            PendingAutofillSaveStore.consume(token)?.also { sessionVm.payload = it }
        }
        if (payload == null) {
            setResult(RESULT_CANCELED)
            finish()
            return
        }

        val vaultRoot = File(filesDir, "Keyfold")
        controller = VaultController(
            secretStore = AndroidKeystoreSecretStore(applicationContext),
            storage = EncryptedVaultStorage(vaultRoot),
            appContext = applicationContext
        )

        val defaultTitle = payload.webDomain?.let { DomainDirectory.suggestPlatformName(it) }
            ?: resolveAppLabel(this, payload.packageName).ifBlank { payload.packageName }

        setContent {
            KeyfoldTheme {
                AutofillSaveConfirmScreen(
                    controller = controller,
                    payload = payload,
                    defaultTitle = defaultTitle,
                    backgroundLockTick = backgroundLockTick,
                    onAuthInFlightChange = { deviceAuthInFlight = it },
                    onDone = {
                        sessionVm.payload = null
                        controller.lockCurrentSession()
                        setResult(RESULT_OK)
                        finish()
                    },
                    onCancel = {
                        sessionVm.payload = null
                        controller.lockCurrentSession()
                        setResult(RESULT_CANCELED)
                        finish()
                    }
                )
            }
        }
    }

    override fun onStop() {
        super.onStop()
        if (::controller.isInitialized) {
            if (deviceAuthInFlight && !controller.uiState.value.isUnlocked) {
                return
            }
            backgroundLockTick++
            controller.lockCurrentSession()
        }
    }

    override fun onDestroy() {
        if (::controller.isInitialized) {
            controller.lockCurrentSession()
        }
        super.onDestroy()
    }
}

@Composable
private fun AutofillSaveConfirmScreen(
    controller: VaultController,
    payload: PendingAutofillSavePayload,
    defaultTitle: String,
    backgroundLockTick: Int,
    onAuthInFlightChange: (Boolean) -> Unit,
    onDone: () -> Unit,
    onCancel: () -> Unit
) {
    val palette = LocalIndigo.current
    val context = androidx.compose.ui.platform.LocalContext.current
    val scope = rememberCoroutineScope()
    val uiState by controller.uiState.collectAsState()

    var masterPassword by remember(uiState.selectedProfileId, backgroundLockTick) { mutableStateOf("") }
    var title by remember { mutableStateOf(defaultTitle) }
    var domain by remember { mutableStateOf(payload.webDomain.orEmpty()) }
    var username by remember { mutableStateOf(payload.username) }
    var forceCreateNew by remember { mutableStateOf(false) }
    var busy by remember(backgroundLockTick) { mutableStateOf(false) }
    var errorMsg by remember(uiState.selectedProfileId, backgroundLockTick) { mutableStateOf<String?>(null) }

    BackHandler {
        if (!busy) onCancel()
    }

    val resolution = remember(uiState.items, uiState.isUnlocked, domain, username) {
        if (!uiState.isUnlocked) {
            AutofillSaveResolution.CreateNew
        } else {
            AutofillFieldClassifier.resolveSaveAction(
                items = uiState.items,
                domain = domain.trim().ifBlank { null },
                username = username,
                password = payload.password
            )
        }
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
                text = kfTr("autofill.saveTitle"),
                color = palette.ink,
                fontSize = 22.sp,
                fontWeight = FontWeight.Bold
            )
            TextButton(enabled = !busy, onClick = { if (!busy) onCancel() }) {
                Text(kfTr("app.cancel"), color = palette.sub)
            }
        }

        if (uiState.profiles.isEmpty()) {
            DesignCallout(
                title = kfTr("autofill.saveTitle"),
                body = kfTr("autofill.noProfiles"),
                tone = CalloutTone.NEUTRAL
            )
            return
        }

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
                if (!errorMsg.isNullOrBlank()) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(errorMsg!!, color = palette.danger, fontSize = 12.5.sp)
                }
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
                    hasTypedPassword = masterPassword.isNotEmpty(),
                    onAuthInFlightChange = onAuthInFlightChange
                ) { ok ->
                    if (ok) masterPassword = ""
                    errorMsg = controller.uiState.value.lastErrorMessage
                }
            }
        } else if (resolution is AutofillSaveResolution.ExactDuplicate && !forceCreateNew) {
            DesignCallout(
                title = kfTr("autofill.saveDuplicateTitle"),
                body = kfTr(
                    "autofill.saveDuplicateBody",
                    "title" to resolution.existing.title.ifBlank { resolution.existing.domain }
                ),
                tone = CalloutTone.NEUTRAL
            )
            IndigoPrimaryButton(text = kfTr("app.close"), onClick = onDone)
        } else {
            val updateTarget = (resolution as? AutofillSaveResolution.UpdateExisting)
                ?.takeIf { !forceCreateNew }
                ?.existing

            GroupedCard {
                if (updateTarget != null) {
                    Text(
                        text = kfTr(
                            "autofill.saveUpdateHint",
                            "title" to updateTarget.title.ifBlank { updateTarget.domain }
                        ),
                        color = palette.brand,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                }
                OutlinedTextField(
                    value = title,
                    onValueChange = { title = it },
                    label = { Text(kfTr("editor.itemName")) },
                    singleLine = true,
                    enabled = updateTarget == null,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(10.dp))
                OutlinedTextField(
                    value = domain,
                    onValueChange = { domain = it },
                    label = { Text(kfTr("editor.domains")) },
                    singleLine = true,
                    enabled = updateTarget == null,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(10.dp))
                OutlinedTextField(
                    value = username,
                    onValueChange = { username = it },
                    label = { Text(kfTr("autofill.usernameLabel")) },
                    singleLine = true,
                    enabled = updateTarget == null,
                    modifier = Modifier.fillMaxWidth()
                )
                if (!errorMsg.isNullOrBlank()) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(errorMsg!!, color = palette.danger, fontSize = 12.5.sp)
                }
                Spacer(modifier = Modifier.height(14.dp))
                IndigoPrimaryButton(
                    text = if (updateTarget != null) {
                        kfTr("autofill.saveUpdateBtn")
                    } else {
                        kfTr("autofill.saveNewBtn")
                    },
                    enabled = !busy
                ) {
                    val expectedEpoch = controller.currentSessionEpoch()
                    val cleanTitle = title.trim().ifBlank { domain.trim().ifBlank { "Keyfold" } }
                    val cleanDomain = domain.trim()
                    val cleanUsername = username.trim()
                    busy = true
                    errorMsg = null
                    scope.launch {
                        val saveResult = withContext(Dispatchers.IO) {
                            runCatching {
                                if (updateTarget != null) {
                                    controller.saveLoginItem(
                                        existingId = updateTarget.id,
                                        vaultId = updateTarget.vaultId,
                                        itemKind = VaultItemKind.LOGIN,
                                        title = updateTarget.title,
                                        domains = updateTarget.resolvedDomains,
                                        username = updateTarget.username,
                                        password = payload.password,
                                        notes = updateTarget.notes,
                                        sections = updateTarget.sections,
                                        passkeys = updateTarget.resolvedPasskeys,
                                        mergeExistingPasskeys = true,
                                        expectedBaseRevisionBase64 = updateTarget.revisionIDBase64,
                                        expectedSessionEpoch = expectedEpoch
                                    )
                                } else {
                                    controller.saveLoginItem(
                                        itemKind = VaultItemKind.LOGIN,
                                        title = cleanTitle,
                                        domain = cleanDomain,
                                        username = cleanUsername,
                                        password = payload.password,
                                        expectedSessionEpoch = expectedEpoch
                                    )
                                }
                            }
                        }
                        saveResult.onSuccess {
                            busy = false
                            onDone()
                        }.onFailure { err ->
                            if (err is CancellationException) throw err
                            busy = false
                            errorMsg = err.message ?: KeyfoldI18n.tr(context, "autofill.saveUnavailable")
                        }
                    }
                }
                if (updateTarget != null) {
                    Spacer(modifier = Modifier.height(8.dp))
                    TextButton(
                        onClick = { forceCreateNew = true },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(kfTr("autofill.saveAsNewInstead"), color = palette.sub)
                    }
                }
            }
        }
    }
}

private fun resolveAppLabel(context: Context, pkg: String): String {
    if (pkg.isBlank()) return ""
    return runCatching {
        val pm = context.packageManager
        val info = pm.getApplicationInfo(pkg, 0)
        pm.getApplicationLabel(info)?.toString().orEmpty()
    }.getOrDefault("")
}

@Suppress("DEPRECATION")
private inline fun <reified T : android.os.Parcelable> getParcelableListCompat(
    intent: Intent?,
    key: String
): List<T> {
    if (intent == null) return emptyList()
    return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        intent.getParcelableArrayListExtra(key, T::class.java).orEmpty()
    } else {
        intent.getParcelableArrayListExtra<T>(key).orEmpty()
    }
}
