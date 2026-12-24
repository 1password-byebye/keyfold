package app.keyfold.android.core

import com.google.gson.Gson
import com.google.gson.JsonParser
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.util.Base64
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

fun ByteArray.toBase64UrlNoPad(): String =
    Base64.getUrlEncoder().withoutPadding().encodeToString(this)

fun String.fromBase64UrlFlexible(): ByteArray? {
    val clean = trim().replace('-', '+').replace('_', '/').filterNot { it.isWhitespace() || it == '=' }
    if (clean.isEmpty() || clean.length % 4 == 1) return null
    val padded = when (clean.length % 4) {
        2 -> "$clean=="
        3 -> "$clean="
        else -> clean
    }
    return runCatching { Base64.getDecoder().decode(padded) }.getOrNull()
}

data class PasskeyRegistrationResult(
    val item: LoginItem,
    val passkey: PasskeyRecord,
    val created: PasskeyCreatedOutput
) {
    override fun toString(): String =
        "PasskeyRegistrationResult(itemId=${item.id}, passkey=$passkey, created=$created)"
}

data class PasskeyAssertionResult(
    val item: LoginItem,
    val passkey: PasskeyRecord,
    val assertion: PasskeyAssertionOutput
)

data class MigratedExtraFieldDTO(
    val type: String = "text",
    val label: String = "",
    val value: String = "",
    val region: String = "",
    val postal: String = "",
    val isPrimaryUsername: Boolean? = null,
    val retainedRole: String? = null
)

data class MigratedFieldSectionDTO(
    val name: String = "",
    val fields: List<MigratedExtraFieldDTO> = emptyList()
)

data class RejectedPasskeyCheckDTO(val rpId: String, val credentialId: String, val keyDigest: String) {
    override fun toString(): String = "RejectedPasskeyCheckDTO([REDACTED])"
}

data class MigratedVaultItemDTO(
    val sourceId: String = "",
    val sourceVault: String = "",
    val sourceCategory: String = "",
    val itemKind: String = "login",
    val title: String = "",
    val domains: List<String> = emptyList(),
    val username: String = "",
    val password: String = "",
    val totpSecret: String = "",
    val notes: String = "",
    val isFavorite: Boolean = false,
    val devMeta: DevCredentialMeta? = DevCredentialMeta(),
    val sections: List<MigratedFieldSectionDTO> = emptyList(),
    val passkeys: List<PasskeyRecord> = emptyList(),
    val sourceHadPasskeys: Boolean = false,
    val hasDamagedCredentials: Boolean = false,
    val hasPasskeyConflict: Boolean = false,
    val rejectedPasskeyChecks: List<RejectedPasskeyCheckDTO> = emptyList()
)

data class MigrationSummaryDTO(
    val totalItems: Int = 0,
    val loginCount: Int = 0,
    val apiCredentialCount: Int = 0,
    val serverCount: Int = 0,
    val databaseCount: Int = 0,
    val secureNoteCount: Int = 0,
    val totpCount: Int = 0,
    val passkeyCount: Int = 0,
    val skippedCount: Int = 0,
    val vaultNames: List<String> = emptyList(),
    val vaultNotes: Map<String, String> = emptyMap(),
    val warnings: List<String> = emptyList()
) {
    /** Null-safe accessor for Gson-deserialized legacy JSON lacking `vaultNotes` (`F490`). */
    val safeVaultNotes: Map<String, String>
        get() = @Suppress("USELESS_ELVIS") (vaultNotes ?: emptyMap())
}

data class MigrationPreviewDTO(
    val providerId: String = "cxf",
    val detectedFormat: String = "",
    val summary: MigrationSummaryDTO = MigrationSummaryDTO(),
    val items: List<MigratedVaultItemDTO> = emptyList()
) {
    /**
     * Returns a UI-safe preview projection with all plaintext secrets (Passkey private keys,
     * passwords, TOTP raw secrets, SSH private keys, notes, and custom fields) stripped.
     */
    fun redactedForUI(): MigrationPreviewDTO = copy(
        summary = summary.copy(vaultNotes = emptyMap()),
        items = items.map { it ->
            it.copy(
                password = "",
                totpSecret = if (it.totpSecret.isBlank()) "" else "•",
                notes = "",
                devMeta = (it.devMeta ?: DevCredentialMeta()).safe().copy(sshPrivateKey = ""),
                sections = emptyList(),
                rejectedPasskeyChecks = emptyList(),
                passkeys = it.passkeys.map { pk ->
                    pk.safe().copy(privateKeyPkcs8 = "", hmacSecret = "")
                }
            )
        }
    )
}

data class MigrationCommitReport(
    val importedCount: Int,
    val skippedCount: Int,
    val failedCount: Int,
    val createdVaultsCount: Int,
    val errors: List<String>,
    val refreshFailed: Boolean = false
)

internal fun detectAndroidImportProvider(fileName: String, rawBytes: ByteArray): String =
    RustCryptoCore.detectPasswordFile(fileName, rawBytes)

/**
 * Folds ASCII letters only, as the Rust core does wherever it ignores the case of a user name.
 *
 * Migration merges are decided in the core, which compares user names exactly. This is for the one account match Android still
 * makes itself: choosing the login a newly registered passkey joins. Unicode-aware folding must
 * not be used there: `equals(ignoreCase = true)` treats `ı` and `i` as one name, which would
 * attach the passkey to another account.
 */
internal fun foldUserAscii(s: String): String {
    if (s.none { it in 'A'..'Z' }) return s
    return buildString(s.length) { for (c in s) append(if (c in 'A'..'Z') c + 32 else c) }
}

internal fun sameUserIgnoringAsciiCase(a: String, b: String): Boolean =
    foldUserAscii(a) == foldUserAscii(b)

internal fun domainMatchesPasskeyRp(domain: String, rpId: String): Boolean {
    val d = domain.trim()
    val rp = rpId.trim()
    if (d.isEmpty() || rp.isEmpty()) return false
    if (d.equals(rp, ignoreCase = true)) return true
    return runCatching { RustCryptoCore.passkeyValidateRpId(rp, d) }.isSuccess ||
        runCatching { RustCryptoCore.passkeyValidateRpId(d, rp) }.isSuccess
}

internal fun normalizeNfcLowercase(raw: String): String =
    java.text.Normalizer.normalize(
        java.text.Normalizer.normalize(raw.trim(), java.text.Normalizer.Form.NFC).lowercase(),
        java.text.Normalizer.Form.NFC
    )

/**
 * Merges `credWithUV` and `credWithoutUV` independently when two passkey records share the same
 * `(rpId, credentialId, privateKeyPkcs8)` (`F200`/`F219`/`F288`). Each half resolves independently
 * so a conflict on one half never drops a non-conflicting complementary half.
 */
internal fun mergeCompatibleHmac(fallback: String, preferred: String): String {
    fun splitPair(raw: String): Pair<String, String> {
        val t = raw.trim()
        if (t.isEmpty()) return "" to ""
        val idx = t.indexOf(':')
        return if (idx >= 0) {
            t.substring(0, idx).trim() to t.substring(idx + 1).trim()
        } else {
            t to ""
        }
    }
    val (fbUv, fbNoUv) = splitPair(fallback)
    val (prefUv, prefNoUv) = splitPair(preferred)
    val uv = prefUv.ifEmpty { fbUv }
    val noUv = prefNoUv.ifEmpty { fbNoUv }
    return when {
        uv.isEmpty() && noUv.isEmpty() -> ""
        uv.isNotEmpty() && noUv.isEmpty() -> uv
        uv.isEmpty() && noUv.isNotEmpty() -> ":$noUv"
        else -> "$uv:$noUv"
    }
}

private val passkeyGson = Gson()

/**
 * The activity can stop between an IO write and resumption on the main thread.
 * Publish the public registration response under the same monitor as the write.
 * Both the normal callback and onStop consume it at most once, before locking.
 */
internal class PasskeyCreationDelivery(private val vault: VaultController) {
    private var pending: Pair<Long, String>? = null

    private fun active(epoch: Long) =
        vault.uiState.value.isUnlocked && vault.currentSessionEpoch() == epoch

    fun commit(epoch: Long, saveAndBuildResponse: () -> String) = synchronized(vault) {
        if (!active(epoch)) throw CancellationException("Passkey session ended")
        check(pending == null)
        pending = epoch to saveAndBuildResponse()
    }

    fun finish(stopping: Boolean, deliver: (String) -> Unit): Boolean = synchronized(vault) {
        val ready = pending
        pending = null
        if (ready != null && active(ready.first)) {
            try {
                deliver(ready.second)
            } finally {
                vault.lockCurrentSession()
            }
            true
        } else {
            if (stopping) vault.lockCurrentSession()
            false
        }
    }
}

/** Never publish an IO result after the credential activity locked or switched identities. */
internal suspend fun <T> VaultController.withPasskeySessionIO(
    epoch: Long,
    operation: VaultController.() -> T
): T {
    fun checkSession() {
        if (currentSessionEpoch() != epoch || !uiState.value.isUnlocked) {
            throw CancellationException("Passkey session ended")
        }
    }
    try {
        return withContext(Dispatchers.IO) {
            checkSession()
            operation()
        }
    } finally {
        // Errors belong to the session that issued the request, too.
        checkSession()
    }
}

// Non-interactive callers never receive stale candidates on a read failure.
fun VaultController.matchingPasskeys(
    rpId: String,
    allowedCredentialIds: List<String> = emptyList(),
    restricted: Boolean = allowedCredentialIds.isNotEmpty()
): List<Pair<LoginItem, PasskeyRecord>> =
    loadPasskeyCandidates(rpId, allowedCredentialIds, restricted).getOrDefault(emptyList())

/** Storage reconstruction can fail while decoding, authenticating or reading
 * a record. Keep this classification local to refresh, before any signing. */
internal fun VaultController.refreshPasskeyStorage() {
    try {
        syncFromSharedStorageIfChangedStrict()
    } catch (e: CancellationException) {
        throw e
    } catch (e: VaultActionException) {
        throw e
    } catch (e: IOException) {
        throw e
    } catch (e: Exception) {
        throw IOException("Unable to refresh shared vault records", e)
    }
}

/** A successful query can be empty. A storage failure needs an explicit retry. */
internal fun VaultController.loadPasskeyCandidates(
    rpId: String,
    allowedCredentialIds: List<String> = emptyList(),
    restricted: Boolean = allowedCredentialIds.isNotEmpty(),
    preselectedItemId: String? = null,
    preselectedCredentialId: String? = null
): Result<List<Pair<LoginItem, PasskeyRecord>>> {
    try {
        refreshPasskeyStorage()
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        return Result.failure(e)
    }
    // Normalize `rpId` through core `passkeyValidateRpId` (matching registration & signing, `F881`)
    // so trailing-dot FQDNs (`login.example.com.`) match stored passkeys identically.
    val normRp = try {
        RustCryptoCore.passkeyValidateRpId(rpId, rpId)
    } catch (_: Throwable) {
        return Result.success(emptyList())
    }
    if (normRp.isEmpty()) return Result.success(emptyList())
    return Result.success(passkeyCandidatesInSnapshot(
        uiState.value.items, normRp, allowedCredentialIds, restricted, preselectedItemId, preselectedCredentialId
    ))
}

// The caller has already refreshed storage and validated the RP. Registration
// must check exclusions against the very same items it will use for attachment.
internal fun passkeyCandidatesInSnapshot(
    items: List<LoginItem>,
    normRp: String,
    allowedCredentialIds: List<String>,
    restricted: Boolean = allowedCredentialIds.isNotEmpty(),
    preselectedItemId: String? = null,
    preselectedCredentialId: String? = null
): List<Pair<LoginItem, PasskeyRecord>> {
    val allowedSet = allowedCredentialIds.mapNotNull { raw ->
        raw.fromBase64UrlFlexible()?.takeIf { it.isNotEmpty() }?.toBase64UrlNoPad()
            ?: raw.trim().takeIf { it.isNotEmpty() }
    }.toSet()
    if (restricted && allowedSet.isEmpty()) return emptyList()
    val results = mutableListOf<Pair<LoginItem, PasskeyRecord>>()
    for (item in items) {
        if (item.resolvedItemKind != VaultItemKind.LOGIN || item.isDeleted || item.isArchived) continue
        for (pk in item.resolvedPasskeys) {
            if (!pk.rpId.equals(normRp, ignoreCase = true)) continue
            val normCredId = pk.credentialId.fromBase64UrlFlexible()
                ?.takeIf { it.isNotEmpty() }?.toBase64UrlNoPad() ?: pk.credentialId
            if (restricted && normCredId !in allowedSet && pk.credentialId !in allowedSet) continue
            results.add(item to pk)
        }
    }
    // Preselection is a preference within the current RP and allow list. If the
    // selected credential disappeared, offer the remaining eligible accounts.
    if (!preselectedItemId.isNullOrBlank() && !preselectedCredentialId.isNullOrBlank()) {
        results.firstOrNull { (item, pk) ->
            item.id == preselectedItemId && pk.credentialId == preselectedCredentialId
        }?.let { return listOf(it) }
    }
    return results.sortedWith(
        compareByDescending<Pair<LoginItem, PasskeyRecord>> { it.first.isFavorite }
            .thenByDescending { it.second.lastUsedAtMs }
    )
}

fun VaultController.registerPasskey(
    rpId: String,
    originHost: String = rpId,
    rpName: String = "",
    userName: String,
    userDisplayName: String = "",
    userHandle: ByteArray,
    attachToItemId: String? = null,
    vaultId: String? = null,
    origin: String = "",
    excludedCredentialIds: List<String> = emptyList(),
    expectedSessionEpoch: Long = currentSessionEpoch()
): PasskeyRegistrationResult {
    if (!uiState.value.isUnlocked || currentSessionEpoch() != expectedSessionEpoch) {
        throw VaultActionException(VaultActionException.Kind.LOCKED, "Vault is locked")
    }
    refreshPasskeyStorage()
    if (userHandle.isEmpty() || userHandle.size > 64) {
        throw KeyfoldCryptoException(KF_ERR_INVALID_LENGTH)
    }
    val validatedRp = RustCryptoCore.passkeyValidateRpId(rpId, originHost)
    if (excludedCredentialIds.isNotEmpty() &&
        passkeyCandidatesInSnapshot(uiState.value.items, validatedRp, excludedCredentialIds).isNotEmpty()
    ) {
        throw KeyfoldCryptoException(KF_ERR_SCOPE_MISMATCH)
    }
    val created = RustCryptoCore.passkeyCreate(validatedRp, userVerified = true)
    val nowMs = System.currentTimeMillis()
    val cleanUser = userName.trim()
    val cleanDisplay = userDisplayName.trim().ifEmpty { cleanUser }
    val cleanRpName = rpName.trim()
    val effectiveOrigin = origin.trim().ifEmpty { "https://$validatedRp" }

    val record = PasskeyRecord(
        credentialId = created.credentialId.toBase64UrlNoPad(),
        rpId = validatedRp,
        rpName = cleanRpName,
        userHandle = userHandle.toBase64UrlNoPad(),
        userName = cleanUser,
        userDisplayName = cleanDisplay,
        privateKeyPkcs8 = created.privateKeyPkcs8.toBase64UrlNoPad(),
        coseAlgorithm = -7,
        createdAtMs = nowMs,
        lastUsedAtMs = nowMs,
        origin = effectiveOrigin
    )

    val saved = registerPasskeyAtomically(
        record = record,
        validatedRp = validatedRp,
        cleanRpName = cleanRpName,
        cleanUser = cleanUser,
        attachToItemId = attachToItemId,
        vaultId = vaultId,
        excludedCredentialIds = excludedCredentialIds,
        expectedSessionEpoch = expectedSessionEpoch
    )
    val publicRecord = record.copy(privateKeyPkcs8 = "", hmacSecret = "")
    val publicCreated = created.copy(privateKeyPkcs8 = ByteArray(0))
    return PasskeyRegistrationResult(saved, publicRecord, publicCreated)
}

fun VaultController.signPasskeyAssertion(
    itemId: String,
    credentialId: String,
    rpId: String,
    originHost: String = rpId,
    clientDataHash: ByteArray,
    expectedSessionEpoch: Long = currentSessionEpoch()
): PasskeyAssertionResult {
    if (!uiState.value.isUnlocked) {
        throw VaultActionException(VaultActionException.Kind.LOCKED, "Vault is locked")
    }
    // Strict shared-storage refresh before final assertion signing so a passkey deleted in
    // MainActivity OR incomplete sync state NEVER signs from a stale controller snapshot (`F346`/`F359`).
    refreshPasskeyStorage()
    val validatedRp = RustCryptoCore.passkeyValidateRpId(rpId, originHost)
    // Serialize the final session check, key lookup, signing and use marker
    // with lockCurrentSession. The shared-storage refresh stays on the IO worker.
    return synchronized(this) {
        if (currentSessionEpoch() != expectedSessionEpoch || !uiState.value.isUnlocked) {
            throw CancellationException("Passkey session ended")
        }
        val rawItem = uiState.value.items.firstOrNull { it.id == itemId && it.resolvedItemKind == VaultItemKind.LOGIN }
            ?: throw KeyfoldCryptoException(KF_ERR_SCOPE_MISMATCH)
        val hydratedItem = rehydratePasskeys(rawItem)
        val pk = hydratedItem.resolvedPasskeys.firstOrNull {
            it.credentialId == credentialId && it.rpId.equals(validatedRp, ignoreCase = true)
        } ?: throw KeyfoldCryptoException(KF_ERR_SCOPE_MISMATCH)
        val pkcs8Der = pk.privateKeyPkcs8.fromBase64UrlFlexible()
            ?: throw KeyfoldCryptoException(KF_ERR_MALFORMED_ENCODING)
        val assertion = RustCryptoCore.passkeySignAssertion(
            privateKeyPkcs8Der = pkcs8Der,
            rpId = validatedRp,
            clientDataHash = clientDataHash,
            userVerified = true
        )
        markPasskeyUsed(rawItem.id, validatedRp, credentialId)
        val publicPk = pk.copy(privateKeyPkcs8 = "", hmacSecret = "")
        PasskeyAssertionResult(rawItem, publicPk, assertion)
    }
}

fun VaultController.removePasskey(itemId: String, rpId: String? = null, credentialId: String): LoginItem {
    return removePasskeyAtomically(itemId = itemId, rpId = rpId, credentialId = credentialId)
}

fun VaultController.parseMigrationBytes(
    providerId: String,
    filename: String,
    bytes: ByteArray
): MigrationPreviewDTO {
    val json = RustCryptoCore.migrationParse(providerId, filename, bytes)
    return passkeyGson.fromJson(json, MigrationPreviewDTO::class.java)
}

internal const val PICKED_FILE_MAX_MIB = 25
internal class PickedFileTooLarge : IOException()

internal fun readPickedMigrationFile(input: InputStream?): ByteArray {
    val stream = input ?: throw IOException()
    return stream.use {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(16 * 1024)
        while (true) {
            val n = it.read(buf)
            if (n < 0) break
            if (n == 0) throw IOException()
            if (out.size() + n > PICKED_FILE_MAX_MIB * 1024 * 1024) throw PickedFileTooLarge()
            out.write(buf, 0, n)
        }
        out.toByteArray()
    }
}

internal fun pickedFileFailureKey(error: Throwable): String = when {
    error is PickedFileTooLarge -> "migrate.errFileTooLarge"
    error is IOException || error is SecurityException -> "migrate.errFileRead"
    error is KeyfoldCryptoException && error.code == KF_ERR_MIGRATION_TOO_MANY_ITEMS -> "migrate.errTooManyItems"
    error is KeyfoldCryptoException && error.code == KF_ERR_MIGRATION_INPUT_TOO_LARGE -> "migrate.errInputTooLarge"
    else -> "migrate.errFileImport"
}

/** File pickers have no explicit source. The core decides once and its errors are final. */
internal fun VaultController.previewPickedFile(
    filename: String,
    bytes: ByteArray,
    expectedSessionEpoch: Long
): Pair<String, MigrationPreviewDTO> = parseAndStoreMigrationPreview(
    detectAndroidImportProvider(filename, bytes), filename, bytes, expectedSessionEpoch
)

/**
 * Parses a migration file and stores the full secret-bearing preview strictly inside the active
 * unlocked session atomically under `VaultController`'s monitor (`F184`), returning an opaque
 * token plus a redacted UI-safe projection.
 */
fun VaultController.parseAndStoreMigrationPreview(
    providerId: String,
    filename: String,
    bytes: ByteArray,
    expectedSessionEpoch: Long? = null
): Pair<String, MigrationPreviewDTO> {
    val capturedEpoch = expectedSessionEpoch ?: currentSessionEpoch()
    val parsed = parseMigrationBytes(providerId, filename, bytes)
    return storeMigrationPreview(parsed, expectedSessionEpoch = capturedEpoch)
}

/** The IO task owns a stored preview until the caller actually receives its token.
 * withContext may drop a completed result when the screen is cancelled during dispatch. */
internal suspend fun VaultController.awaitStoredMigrationPreview(
    load: () -> Pair<String, MigrationPreviewDTO>
): Pair<String, MigrationPreviewDTO> {
    var unclaimed: String? = null
    try {
        val result = withContext(Dispatchers.IO) {
            load().also { unclaimed = it.first }
        }
        unclaimed = null
        return result
    } finally {
        unclaimed?.let(::discardStoredMigrationPreview)
    }
}

fun VaultController.commitStoredMigrationPreview(
    previewId: String?,
    dedupPolicy: String = "skip",
    preserveSourceVaults: Boolean = true,
    targetVaultId: String? = null,
    expectedItemCount: Int = 1
): MigrationCommitReport {
    val (storedEpoch, preview) = previewId?.let(::takeStoredMigrationPreview)
        ?: return MigrationCommitReport(
            importedCount = 0,
            skippedCount = 0,
            failedCount = expectedItemCount.coerceAtLeast(1),
            createdVaultsCount = 0,
            errors = listOf(localizedText("migrate.errSessionClosed"))
        )
    return commitMigrationPreview(
        preview = preview,
        dedupPolicy = dedupPolicy,
        preserveSourceVaults = preserveSourceVaults,
        targetVaultId = targetVaultId,
        expectedSessionEpoch = storedEpoch
    )
}

/**
 * Merges a preview into the vault. Every decision (duplicates, which login a passkey belongs to,
 * what an overwrite keeps) is made by the Rust core; see `MigrationMergeStore.kt` for the part
 * Android contributes.
 */
fun VaultController.commitMigrationPreview(
    preview: MigrationPreviewDTO,
    dedupPolicy: String = "skip",
    preserveSourceVaults: Boolean = true,
    targetVaultId: String? = null,
    expectedSessionEpoch: Long? = null
): MigrationCommitReport =
    commitMigrationThroughCore(
        preview = preview,
        dedupPolicy = dedupPolicy,
        preserveSourceVaults = preserveSourceVaults,
        targetVaultId = targetVaultId,
        expectedSessionEpoch = expectedSessionEpoch
    )

fun VaultController.exportVaultAsCxfJson(expectedSessionEpoch: Long? = null): String {
    val activeItems = rehydratedActiveItemsForExport(expectedSessionEpoch)
    val accountName = activeProfile?.displayName ?: "Keyfold"
    val vaultNames = uiState.value.vaults.associate { it.id to it.name }
    val itemsPayload = activeItems
        .map { item ->
            mapOf(
                "sourceId" to item.id,
                "sourceVaultId" to item.vaultId,
                "sourceVault" to (vaultNames[item.vaultId] ?: "Personal"),
                "sourceCategory" to item.resolvedItemKind.raw,
                "itemKind" to item.resolvedItemKind.raw,
                "title" to item.title,
                "domains" to item.resolvedDomains,
                "username" to item.username,
                "password" to item.password,
                "totpSecret" to (item.primaryOTPField?.value ?: ""),
                "notes" to item.notes,
                "isFavorite" to item.isFavorite,
                "devMeta" to item.resolvedDevMeta,
                "sections" to item.sections.map { sec ->
                    mapOf(
                        "name" to sec.name,
                        "fields" to sec.fields.map { f ->
                            mapOf(
                                "id" to f.id,
                                "type" to f.type.name.lowercase(),
                                "label" to f.label,
                                "value" to f.value,
                                "region" to f.region,
                                "postal" to f.postal
                            )
                        }
                    )
                },
                "passkeys" to item.resolvedPasskeys
            )
        }
    // Emit stable vault identity (`F523`) so same-named synced vaults export as distinct CXF collections.
    val vaultsPayload = uiState.value.vaults.map { v ->
        mapOf(
            "id" to v.id,
            "name" to v.name,
            "notes" to v.notes
        )
    }
    val req = mapOf(
        "accountName" to accountName,
        "timestampSecs" to (System.currentTimeMillis() / 1000L),
        "vaults" to vaultsPayload,
        "items" to itemsPayload
    )
    return RustCryptoCore.migrationExportCxf(passkeyGson.toJson(req))
}

internal fun extractJsonString(json: String, vararg keys: String): String {
    return runCatching {
        var cur = JsonParser.parseString(json)
        for (k in keys) {
            cur = cur.asJsonObject.get(k) ?: return ""
        }
        if (cur.isJsonPrimitive) cur.asString else ""
    }.getOrDefault("")
}
