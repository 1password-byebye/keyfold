package app.keyfold.android.core

import java.io.Closeable
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.Arrays

const val KF_OK = 0
const val KF_ERR_NULL_POINTER = -1
const val KF_ERR_RANDOM_SOURCE = -2
const val KF_ERR_INVALID_PASSWORD = -3
const val KF_ERR_INVALID_SECRET_KEY = -4
const val KF_ERR_INVALID_KDF_PARAMS = -5
const val KF_ERR_INVALID_GENERATION = -6
const val KF_ERR_INVALID_LENGTH = -7
const val KF_ERR_MALFORMED_ENCODING = -8
const val KF_ERR_AUTH_FAILED = -9
const val KF_ERR_SCOPE_MISMATCH = -10
const val KF_ERR_PAIRING_EXPIRED = -11
const val KF_ERR_PAIRING_CONSUMED = -12
const val KF_ERR_INVALID_TOTP = -13
const val KF_ERR_PRIMITIVE = -14
const val KF_ERR_MIGRATION_TOO_MANY_ITEMS = -15
const val KF_ERR_MIGRATION_INPUT_TOO_LARGE = -16
const val KF_ERR_PANIC = -99

const val KF_HIST_ALREADY_SEEN = 1
const val KF_HIST_SINGLE_HEAD = 2
const val KF_HIST_PRESERVE_BRANCHES = 3
const val KF_HIST_WRONG_SCOPE = -20
const val KF_HIST_INCONSISTENT = -21
const val KF_HIST_MISSING_PARENT = -22

class KeyfoldCryptoException(val code: Int) : Exception(errorMessage(code)) {
    companion object {
        private fun errorMessage(code: Int): String = when (code) {
            KF_ERR_INVALID_PASSWORD -> "主密码格式或长度无效"
            KF_ERR_INVALID_SECRET_KEY -> "应急卡内容有误，请核对全部 14 组字符。"
            KF_ERR_INVALID_KDF_PARAMS -> "当前加密设置不符合安全要求。"
            KF_ERR_INVALID_GENERATION -> "密钥代次无效"
            KF_ERR_MALFORMED_ENCODING -> "无法读取这份加密数据。"
            KF_ERR_AUTH_FAILED -> "验证失败，请检查主密码、应急卡和备份是否匹配。"
            KF_ERR_SCOPE_MISMATCH -> "这条记录与当前身份或密钥不匹配。"
            KF_ERR_PAIRING_EXPIRED -> "配对会话已过期，请重新发起"
            KF_ERR_PAIRING_CONSUMED -> "配对会话已使用，请重新生成"
            KF_ERR_INVALID_TOTP -> "动态验证码密钥格式无效（需为 Base32）"
            else -> "无法完成加密操作（错误码 $code）。"
        }
    }
}

/**
 * [level] is the number of filled bars: 0 empty, 1 not allowed, 2 fair, 3 good, 4 strong.
 * Level 1 with nothing [missing] means easy to guess.
 */
data class MasterPasswordStrength(val level: Int, val missing: Int) {
    val isAccepted: Boolean get() = level >= 2
}

enum class HistoryObserveResult {
    ALREADY_SEEN,
    SINGLE_HEAD,
    PRESERVE_BRANCHES
}

sealed class HistoryObserveException(message: String) : Exception(message) {
    class WrongScope : HistoryObserveException("历史作用域不匹配")
    class InconsistentHistory : HistoryObserveException("历史版本关系冲突或重复")
    class MissingParent(val missingParentId: ByteArray) :
        HistoryObserveException("缺少前序父版本 rev_${missingParentId.take(4).toByteArray().toHexLower()}")
}

internal object KeyfoldNative {
    init {
        System.loadLibrary("keyfold_jni")
    }

    @JvmStatic external fun generateSecretKey(): ByteArray
    @JvmStatic external fun formatSecretKey(key: ByteArray): String
    @JvmStatic external fun parseSecretKey(utf8: ByteArray): ByteArray
    @JvmStatic external fun quickInfo(ticket: ByteArray, now: Long, field: Int): Int
    @JvmStatic external fun quickAction(
        action: Int, mode: Int, hours: Int, verified: Long, now: Long,
        ticket: ByteArray, secret: ByteArray, envelope: ByteArray
    ): ByteArray
    @JvmStatic external fun generateRootKey(): ByteArray
    @JvmStatic external fun generateVaultID(): ByteArray

    @JvmStatic external fun deriveUnlockKey(
        pwUtf8: ByteArray,
        secretKey: ByteArray,
        salt: ByteArray,
        memKiB: Int,
        iterations: Int,
        lanes: Int
    ): ByteArray

    @JvmStatic external fun wrapRootKey(
        rootKey: ByteArray,
        pwUtf8: ByteArray,
        secretKey: ByteArray,
        vaultId: ByteArray,
        generation: Int,
        memKiB: Int,
        iterations: Int,
        lanes: Int
    ): ByteArray

    @JvmStatic external fun unwrapRootKey(
        envelope: ByteArray,
        pwUtf8: ByteArray,
        secretKey: ByteArray,
        expectedVaultId: ByteArray
    ): ByteArray

    @JvmStatic external fun sealItemRecord(
        rootKey: ByteArray,
        vaultId: ByteArray,
        generation: Int,
        revisionId: ByteArray,
        parent1: ByteArray?,
        parent2: ByteArray?,
        authorDeviceId: ByteArray,
        plaintext: ByteArray
    ): Array<ByteArray>

    @JvmStatic external fun openItemRecord(
        rootKey: ByteArray,
        expectedVaultId: ByteArray,
        expectedGeneration: Int,
        sealedBytes: ByteArray
    ): Array<ByteArray>

    @JvmStatic external fun generateMlDsa65KeyPair(): Array<ByteArray>
    @JvmStatic external fun signMlDsa65(seed: ByteArray, context: ByteArray, message: ByteArray): ByteArray
    @JvmStatic external fun verifyMlDsa65(pk: ByteArray, context: ByteArray, message: ByteArray, sig: ByteArray): Boolean

    @JvmStatic external fun generateXWingKeyPair(): Array<ByteArray>
    @JvmStatic external fun sealXWingHPKE(pk: ByteArray, info: ByteArray, aad: ByteArray, plaintext: ByteArray): Array<ByteArray>
    @JvmStatic external fun openXWingHPKE(seed: ByteArray, enc: ByteArray, info: ByteArray, aad: ByteArray, ciphertext: ByteArray): ByteArray
    @JvmStatic external fun sessionFingerprint(
        senderPk: ByteArray,
        receiverPk: ByteArray,
        challenge: ByteArray,
        vaultId: ByteArray,
        generation: Int,
        expiresAt: Long
    ): String

    @JvmStatic external fun generatePassword(length: Int, includeSymbols: Boolean): String
    @JvmStatic external fun generatePassphrase(wordCount: Int): String
    @JvmStatic external fun assessMasterPassword(password: ByteArray, identityName: ByteArray): Int
    @JvmStatic external fun suggestMasterPassword(): String
    @JvmStatic external fun computeTotpRaw(secretUtf8: ByteArray, unixTs: Long, period: Long, useSha256: Boolean): String

    @JvmStatic external fun historyNew(scope: ByteArray, checkpoint: ByteArray): Long
    @JvmStatic external fun historyFree(handle: Long)
    @JvmStatic external fun historyObserve(
        handle: Long,
        scope: ByteArray,
        revisionId: ByteArray,
        parent1: ByteArray,
        parent2: ByteArray?,
        outMissingParent: ByteArray
    ): Int
    @JvmStatic external fun headFirst(a: Long, left: ByteArray, b: Long, right: ByteArray): Boolean
    @JvmStatic external fun inventoryPages(): Int
    @JvmStatic external fun inventoryIds(): Int
    @JvmStatic external fun recordVersion(): Long
    @JvmStatic external fun wrapMatchesSpace(data: ByteArray, space: ByteArray): Boolean
    @JvmStatic external fun batchManifest(data: ByteArray, reading: Boolean): ByteArray
    @JvmStatic external fun graphHeads(data: ByteArray): ByteArray
    @JvmStatic external fun conflictChoices(versions: ByteArray): ByteArray
    @JvmStatic external fun recordSupported(bytes: ByteArray): Boolean
    @JvmStatic external fun wrapHistory(history: ByteArray, current: ByteArray, next: ByteArray): ByteArray
    @JvmStatic external fun historyHeads(handle: Long): ByteArray

    @JvmStatic external fun wireEncodeFrame(headerJson: ByteArray, payload: ByteArray): ByteArray
    @JvmStatic external fun wireDecodeFrame(body: ByteArray): Array<ByteArray>
    @JvmStatic external fun pairingBuildAad(sessionNonce: ByteArray): ByteArray
    @JvmStatic external fun syncComputeScope(vaultId: ByteArray, generation: Int): ByteArray

    @JvmStatic external fun passkeyCreate(rpIdUtf8: ByteArray, userVerified: Boolean): Array<ByteArray>
    @JvmStatic external fun passkeySignAssertion(
        pkcs8Der: ByteArray,
        rpIdUtf8: ByteArray,
        clientDataHash: ByteArray,
        userVerified: Boolean
    ): Array<ByteArray>
    @JvmStatic external fun completePasskeyTimes(created: Long, lastUsed: Long, otherCreated: Long, otherUsed: Long): LongArray
    @JvmStatic external fun passkeyIsAutofillDomain(rpIdUtf8: ByteArray): Boolean
    @JvmStatic external fun passkeyValidateRpId(rpIdUtf8: ByteArray, originHostUtf8: ByteArray): String
    @JvmStatic external fun passkeyValidateWebOrigin(
        originUtf8: ByteArray,
        originHostUtf8: ByteArray,
        rpIdUtf8: ByteArray
    ): Array<String>
    @JvmStatic external fun passkeyValidatePkcs8(der: ByteArray): ByteArray

    @JvmStatic external fun detectPasswordFile(filenameUtf8: ByteArray, input: ByteArray): String
    @JvmStatic external fun migrationProvidersJson(): String
    @JvmStatic external fun migrationParse(providerUtf8: ByteArray, filenameUtf8: ByteArray, input: ByteArray): String
    @JvmStatic external fun migrationExportCxf(requestJsonUtf8: ByteArray): String

    // Merge engine payloads cross as UTF-8 bytes, never as `jstring`: see `keyfold_jni.c`.
    @JvmStatic external fun mergeBegin(requestJsonUtf8: ByteArray, outHandle: LongArray): ByteArray
    @JvmStatic external fun mergeStep(handle: Long, replyJsonUtf8: ByteArray): ByteArray
    @JvmStatic external fun mergeFree(handle: Long)
    @JvmStatic external fun mergeDuplicateFlags(requestJsonUtf8: ByteArray): ByteArray
    @JvmStatic external fun primaryProtectedUsernameFieldId(): String
    @JvmStatic external fun canSaveUnboundEndpoint(importWrite: Boolean, sameKind: Boolean, hadHost: Boolean): Boolean
    @JvmStatic external fun fieldPreservesWhitespace(fieldId: ByteArray, secret: Boolean): Boolean
    @JvmStatic external fun resolveEndpointEdit(request: ByteArray): ByteArray
    @JvmStatic external fun resolveSshConnection(request: ByteArray): ByteArray
    @JvmStatic external fun displayDevEndpoint(request: ByteArray): ByteArray

    @JvmStatic external fun backupBuild(
        root: ByteArray, wrap: ByteArray, createdMs: Long, name: ByteArray, glyph: ByteArray, records: ByteArray
    ): ByteArray
    @JvmStatic external fun backupWrap(file: ByteArray): ByteArray
    @JvmStatic external fun backupOpen(file: ByteArray, root: ByteArray, createdMs: LongArray): Array<ByteArray>
    @JvmStatic external fun backupReminder(
        hasRecords: Boolean, otherCopy: Boolean, lastMs: Long, changed: Boolean, nowMs: Long
    ): Boolean
    @JvmStatic external fun backupFileName(identity: ByteArray, date: ByteArray): String

    @JvmStatic external fun hubJoinRequest(deviceName: ByteArray, space: ByteArray): ByteArray
    @JvmStatic external fun hubJoinRequested(httpStatus: Int, body: ByteArray): String
    @JvmStatic external fun hubJoinAnswer(httpStatus: Int, body: ByteArray): Int

    /** These three return a result first, or the locale key of an error second. */
    @JvmStatic external fun updateManifestUrl(current: ByteArray): Array<String?>
    @JvmStatic external fun updateCheck(current: ByteArray, target: ByteArray, manifest: ByteArray): Array<String?>
    @JvmStatic external fun updateVerify(path: ByteArray, sha256: ByteArray, size: Long): Array<String?>
    @JvmStatic external fun updateCheckDue(lastChecked: Long, now: Long): Boolean
}

data class PasskeyCreatedOutput(
    val credentialId: ByteArray,
    val privateKeyPkcs8: ByteArray,
    val authenticatorData: ByteArray,
    val attestationObject: ByteArray,
    val publicKeySpkiDer: ByteArray
) {
    override fun toString(): String =
        "PasskeyCreatedOutput(credIdBytes=${credentialId.size}, privateKey=[REDACTED], authDataBytes=${authenticatorData.size})"
}

data class PasskeyAssertionOutput(
    val authenticatorData: ByteArray,
    val signatureDer: ByteArray
)

data class UnwrappedRootKey(val rootKey: ByteArray, val generation: Int)
data class SealedRecordOutput(val sealedBytes: ByteArray, val objectId: ByteArray) {
    val objectIdHex: String get() = objectId.toHexLower()
}
data class OpenedRecordOutput(
    val plaintext: ByteArray,
    val revisionId: ByteArray,
    val authorDeviceId: ByteArray,
    val parents: List<ByteArray>
)
data class KeyPairBytes(val seed: ByteArray, val publicKey: ByteArray)
data class SealedXWingOutput(val encapsulatedKey: ByteArray, val ciphertext: ByteArray)
data class TotpOutput(val digits: String, val remainingSeconds: Int) {
    val formatted: String
        get() = if (digits.length == 6) "${digits.substring(0, 3)} ${digits.substring(3)}" else digits
}
data class DecodedWireFrame(val headerJson: ByteArray, val payload: ByteArray)
data class RootWrapHeader(val vaultId: ByteArray, val generation: Int)
data class ResolvedDevEndpoint(
    val host: String,
    val uriHost: String,
    val port: String,
    val jumpHost: String = "",
    val dbEngine: String = "",
    val databaseName: String = "",
    val defaultDbPort: String = "",
    val dbScheme: String = "",
    val dbAuthority: String = "",
    val dbUriPath: String = "",
    val dbHostPrefix: String = "",
    val dbDisplayPort: String = port,
    val serverPort: String = port
)

/**
 * Safe Kotlin facade over the audited Rust `keyfold-crypto` + `keyfold-sync` core via JNI.
 */
object RustCryptoCore {
    private val endpointGson = com.google.gson.Gson()

    fun sshConnection(meta: DevCredentialMeta, username: String, sections: List<FieldSection>): SshConnection {
        val request = mapOf(
            "host" to meta.host, "port" to meta.port, "jumpHost" to meta.jumpHost, "username" to username,
            "fields" to sections.flatMap { it.fields }.map { mapOf("id" to it.id, "value" to it.value) }
        )
        val raw = KeyfoldNative.resolveSshConnection(endpointGson.toJson(request).toByteArray(Charsets.UTF_8))
        val result = endpointGson.fromJson(String(raw, Charsets.UTF_8), com.google.gson.JsonObject::class.java)
        val snippet = result["command"].asString.takeIf { it.isNotEmpty() }?.let {
            QuickCopySnippet("dev.quickCopySsh", it, result["hint"].asString)
        }
        return SshConnection(result["displayPort"].asString, snippet)
    }

    fun canSaveUnboundEndpoint(importWrite: Boolean, kind: VaultItemKind, previous: LoginItem?): Boolean =
        KeyfoldNative.canSaveUnboundEndpoint(
            importWrite, previous?.resolvedItemKind == kind,
            !previous?.resolvedDevMeta?.host.isNullOrBlank()
        )

    fun preservesWhitespace(field: ExtraField): Boolean =
        KeyfoldNative.fieldPreservesWhitespace(field.id.toByteArray(Charsets.UTF_8), field.type.isSecret)

    private fun endpointEdit(
        previous: DevCredentialMeta, input: Map<String, String>, sections: List<FieldSection> = emptyList()
    ): com.google.gson.JsonObject {
        val fields = mapOf(
            "host" to previous.host, "port" to previous.port,
            "dbEngine" to previous.dbEngine, "databaseName" to previous.databaseName
        )
        val request = input + mapOf("previous" to fields, "fieldIds" to sections.flatMap { it.fields }.map { it.id })
        val raw = KeyfoldNative.resolveEndpointEdit(endpointGson.toJson(request).toByteArray(Charsets.UTF_8))
        return endpointGson.fromJson(String(raw, Charsets.UTF_8), com.google.gson.JsonObject::class.java)
    }

    fun resolveServerEdit(
        previous: DevCredentialMeta, address: String, username: String, sections: List<FieldSection>
    ): Pair<DevCredentialMeta, String> {
        val result = endpointEdit(previous, mapOf("serverAddress" to address), sections)
        if (!result.has("host")) {
            throw VaultActionException(VaultActionException.Kind.INVALID_SERVER_ADDRESS, "editor.invalidServerAddress")
        }
        val meta = previous.copy(host = result["host"].asString, port = result["port"].asString)
        return meta to username.trim().ifEmpty { result["username"].asString }
    }

    fun resolveDatabaseEdit(
        previous: DevCredentialMeta, address: String, engine: String, username: String, password: String,
        sections: List<FieldSection>
    ): Triple<DevCredentialMeta, String, String> {
        val result = endpointEdit(previous, mapOf(
            "address" to address, "dbEngine" to engine, "sslMode" to previous.sslMode
        ), sections)
        if (!result.has("host")) {
            throw VaultActionException(VaultActionException.Kind.INVALID_DATABASE_ADDRESS, "editor.invalidDatabaseAddress")
        }
        val meta = previous.copy(
            host = result["host"].asString, port = result["port"].asString,
            dbEngine = result["dbEngine"].asString, databaseName = result["databaseName"].asString,
            sslMode = result["sslMode"].asString
        )
        return Triple(meta, username.trim().ifEmpty { result["username"].asString }, password.ifEmpty { result["password"].asString })
    }

    fun displacedDatabaseAddress(previous: DevCredentialMeta, savedHost: String): ExtraField? {
        val field = endpointEdit(previous, mapOf("savedHost" to savedHost))
        if (field.size() == 0) return null
        return ExtraField(
            id = field["id"].asString,
            type = endpointGson.fromJson(field["fieldType"], ExtraFieldType::class.java),
            label = field["label"].asString, value = field["value"].asString
        )
    }

    fun resolveDevEndpoint(
        host: String,
        port: String,
        jumpHost: String = "",
        dbEngine: String = "",
        databaseName: String = "",
        sections: List<FieldSection> = emptyList()
    ): ResolvedDevEndpoint {
        val request = mapOf(
            "host" to host, "port" to port, "jumpHost" to jumpHost, "dbEngine" to dbEngine,
            "databaseName" to databaseName, "fieldIds" to sections.flatMap { it.fields }.map { it.id }
        )
        val raw = KeyfoldNative.displayDevEndpoint(endpointGson.toJson(request).toByteArray(Charsets.UTF_8))
        return endpointGson.fromJson(String(raw, Charsets.UTF_8), ResolvedDevEndpoint::class.java)
    }
    const val RECOMMENDED_MEMORY_KIB = 65_536 // 64 MiB (RFC 9106 §4)
    const val RECOMMENDED_ITERATIONS = 3
    const val RECOMMENDED_LANES = 4

    fun generateSecretKey(): ByteArray = KeyfoldNative.generateSecretKey()
    fun formatSecretKey(secretKey: ByteArray): String = KeyfoldNative.formatSecretKey(secretKey)
    fun parseSecretKey(formatted: String): ByteArray = KeyfoldNative.parseSecretKey(formatted.toByteArray(Charsets.UTF_8))
    fun generateRootKey(): ByteArray = KeyfoldNative.generateRootKey()
    fun generateVaultID(): ByteArray = KeyfoldNative.generateVaultID()

    fun deriveUnlockKey(
        masterPassword: String,
        secretKey: ByteArray,
        salt: ByteArray,
        memoryKiB: Int = RECOMMENDED_MEMORY_KIB,
        iterations: Int = RECOMMENDED_ITERATIONS,
        lanes: Int = RECOMMENDED_LANES
    ): ByteArray {
        val pw = masterPassword.toByteArray(Charsets.UTF_8)
        return try {
            KeyfoldNative.deriveUnlockKey(pw, secretKey, salt, memoryKiB, iterations, lanes)
        } finally {
            Arrays.fill(pw, 0)
        }
    }

    fun wrapRootKey(
        rootKey: ByteArray,
        masterPassword: String,
        secretKey: ByteArray,
        vaultId: ByteArray,
        generation: Int,
        memoryKiB: Int = RECOMMENDED_MEMORY_KIB,
        iterations: Int = RECOMMENDED_ITERATIONS,
        lanes: Int = RECOMMENDED_LANES
    ): ByteArray {
        val pw = masterPassword.toByteArray(Charsets.UTF_8)
        return try {
            KeyfoldNative.wrapRootKey(rootKey, pw, secretKey, vaultId, generation, memoryKiB, iterations, lanes)
        } finally {
            Arrays.fill(pw, 0)
        }
    }

    fun unwrapRootKey(
        envelope: ByteArray,
        masterPassword: String,
        secretKey: ByteArray,
        expectedVaultId: ByteArray
    ): UnwrappedRootKey {
        val pw = masterPassword.toByteArray(Charsets.UTF_8)
        val combined = try {
            KeyfoldNative.unwrapRootKey(envelope, pw, secretKey, expectedVaultId)
        } finally {
            Arrays.fill(pw, 0)
        }
        val rk = combined.copyOfRange(0, 32)
        val gen = ByteBuffer.wrap(combined, 32, 4).order(ByteOrder.BIG_ENDIAN).int
        Arrays.fill(combined, 0)
        return UnwrappedRootKey(rk, gen)
    }

    fun sealItemRecord(
        rootKey: ByteArray,
        vaultId: ByteArray,
        generation: Int,
        revisionId: ByteArray,
        parents: List<ByteArray> = emptyList(),
        authorDeviceId: ByteArray,
        plaintext: ByteArray
    ): SealedRecordOutput {
        if (parents.size > 2) throw KeyfoldCryptoException(KF_ERR_INVALID_LENGTH)
        val res = KeyfoldNative.sealItemRecord(
            rootKey,
            vaultId,
            generation,
            revisionId,
            parents.getOrNull(0),
            parents.getOrNull(1),
            authorDeviceId,
            plaintext
        )
        return SealedRecordOutput(res[0], res[1])
    }

    fun openItemRecord(
        rootKey: ByteArray,
        expectedVaultId: ByteArray,
        expectedGeneration: Int,
        sealedBytes: ByteArray
    ): OpenedRecordOutput {
        val res = KeyfoldNative.openItemRecord(rootKey, expectedVaultId, expectedGeneration, sealedBytes)
        val parents = extractAuthenticatedParents(sealedBytes)
        return OpenedRecordOutput(res[0], res[1], res[2], parents)
    }

    /**
     * Parses parent revision IDs from `KFR1` AFTER `openItemRecord` has verified
     * the entire header via AES-256-GCM AAD.
     */
    private fun extractAuthenticatedParents(sealedBytes: ByteArray): List<ByteArray> {
        // KFR1(4) + ver(1) + kind(1) + vault_id(16) + key_gen(4) + revision_id(32) = 58
        if (sealedBytes.size <= 58) throw KeyfoldCryptoException(KF_ERR_MALFORMED_ENCODING)
        return when (sealedBytes[58].toInt() and 0xFF) {
            0 -> emptyList()
            1 -> {
                if (sealedBytes.size < 59 + 32) throw KeyfoldCryptoException(KF_ERR_MALFORMED_ENCODING)
                listOf(sealedBytes.copyOfRange(59, 91))
            }
            2 -> {
                if (sealedBytes.size < 59 + 64) throw KeyfoldCryptoException(KF_ERR_MALFORMED_ENCODING)
                listOf(sealedBytes.copyOfRange(59, 91), sealedBytes.copyOfRange(91, 123))
            }
            else -> throw KeyfoldCryptoException(KF_ERR_MALFORMED_ENCODING)
        }
    }

    fun parseRootWrapHeader(envelope: ByteArray): RootWrapHeader {
        if (envelope.size < 25) throw KeyfoldCryptoException(KF_ERR_MALFORMED_ENCODING)
        val magic = String(envelope.copyOfRange(0, 4), Charsets.US_ASCII)
        if (magic != "KFW1" || envelope[4].toInt() != 1) {
            throw KeyfoldCryptoException(KF_ERR_MALFORMED_ENCODING)
        }
        val vid = envelope.copyOfRange(5, 21)
        val gen = ByteBuffer.wrap(envelope, 21, 4).order(ByteOrder.BIG_ENDIAN).int
        if (gen < 1) throw KeyfoldCryptoException(KF_ERR_INVALID_GENERATION)
        return RootWrapHeader(vid, gen)
    }

    fun generateMlDsa65KeyPair(): KeyPairBytes {
        val pair = KeyfoldNative.generateMlDsa65KeyPair()
        return KeyPairBytes(pair[0], pair[1])
    }

    fun signMlDsa65(seed: ByteArray, context: ByteArray, message: ByteArray): ByteArray =
        KeyfoldNative.signMlDsa65(seed, context, message)

    fun verifyMlDsa65(publicKey: ByteArray, context: ByteArray, message: ByteArray, signature: ByteArray): Boolean =
        KeyfoldNative.verifyMlDsa65(publicKey, context, message, signature)

    fun generateXWingKeyPair(): KeyPairBytes {
        val pair = KeyfoldNative.generateXWingKeyPair()
        return KeyPairBytes(pair[0], pair[1])
    }

    fun sealXWingHPKE(
        recipientPublicKey: ByteArray,
        info: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray
    ): SealedXWingOutput {
        val res = KeyfoldNative.sealXWingHPKE(recipientPublicKey, info, aad, plaintext)
        return SealedXWingOutput(res[0], res[1])
    }

    fun openXWingHPKE(
        recipientSeed: ByteArray,
        encapsulatedKey: ByteArray,
        info: ByteArray,
        aad: ByteArray,
        ciphertext: ByteArray
    ): ByteArray = KeyfoldNative.openXWingHPKE(recipientSeed, encapsulatedKey, info, aad, ciphertext)

    fun sessionFingerprint(
        senderPublicKey: ByteArray,
        receiverPublicKey: ByteArray,
        challenge: ByteArray,
        vaultId: ByteArray,
        generation: Int,
        expiresAt: Long
    ): String = KeyfoldNative.sessionFingerprint(
        senderPublicKey, receiverPublicKey, challenge, vaultId, generation, expiresAt
    )

    fun generatePassword(length: Int = 22, includeSymbols: Boolean = true): String =
        KeyfoldNative.generatePassword(length, includeSymbols)

    fun generatePassphrase(wordCount: Int = 4): String =
        KeyfoldNative.generatePassphrase(wordCount)

    fun suggestMasterPassword(): String = KeyfoldNative.suggestMasterPassword()

    /** The shared rule for a new master password. Unlocking and restoring never ask for it. */
    fun assessMasterPassword(password: String, identityName: String): MasterPasswordStrength {
        val pw = password.toByteArray(Charsets.UTF_8)
        return try {
            val found = KeyfoldNative.assessMasterPassword(pw, identityName.toByteArray(Charsets.UTF_8))
            MasterPasswordStrength(level = found and 0xff, missing = found ushr 8)
        } finally {
            Arrays.fill(pw, 0)
        }
    }

    fun computeTotp(
        base32Secret: String,
        timestampSeconds: Long = System.currentTimeMillis() / 1000L,
        period: Long = 30L,
        useSha256: Boolean = false
    ): TotpOutput {
        val raw = KeyfoldNative.computeTotpRaw(
            base32Secret.toByteArray(Charsets.UTF_8),
            timestampSeconds,
            period,
            useSha256
        )
        val parts = raw.split("|")
        if (parts.size != 2) throw KeyfoldCryptoException(KF_ERR_INVALID_TOTP)
        return TotpOutput(parts[0], parts[1].toIntOrNull() ?: 30)
    }

    fun encodeWireFrame(headerJson: ByteArray, payload: ByteArray = ByteArray(0)): ByteArray =
        KeyfoldNative.wireEncodeFrame(headerJson, payload)

    fun decodeWireFrame(body: ByteArray): DecodedWireFrame {
        val res = KeyfoldNative.wireDecodeFrame(body)
        return DecodedWireFrame(res[0], res[1])
    }

    fun buildPairingAad(sessionNonce: ByteArray): ByteArray =
        KeyfoldNative.pairingBuildAad(sessionNonce)

    fun computeSyncScope(vaultId: ByteArray, generation: Int): ByteArray =
        KeyfoldNative.syncComputeScope(vaultId, generation)

    fun passkeyCreate(rpId: String, userVerified: Boolean = true): PasskeyCreatedOutput {
        val parts = KeyfoldNative.passkeyCreate(rpId.toByteArray(Charsets.UTF_8), userVerified)
        return PasskeyCreatedOutput(
            credentialId = parts[0],
            privateKeyPkcs8 = parts[1],
            authenticatorData = parts[2],
            attestationObject = parts[3],
            publicKeySpkiDer = parts[4]
        )
    }

    fun passkeySignAssertion(
        privateKeyPkcs8Der: ByteArray,
        rpId: String,
        clientDataHash: ByteArray,
        userVerified: Boolean = true
    ): PasskeyAssertionOutput {
        val parts = KeyfoldNative.passkeySignAssertion(
            privateKeyPkcs8Der,
            rpId.toByteArray(Charsets.UTF_8),
            clientDataHash,
            userVerified
        )
        return PasskeyAssertionOutput(authenticatorData = parts[0], signatureDer = parts[1])
    }

    fun completedPasskeyTimes(preferred: PasskeyRecord, other: PasskeyRecord): LongArray =
        KeyfoldNative.completePasskeyTimes(
            preferred.createdAtMs, preferred.lastUsedAtMs, other.createdAtMs, other.lastUsedAtMs
        )

    fun passkeyIsAutofillDomain(normalizedRp: String): Boolean =
        KeyfoldNative.passkeyIsAutofillDomain(normalizedRp.toByteArray(Charsets.UTF_8))

    fun passkeyValidateRpId(rpId: String, originHost: String): String =
        KeyfoldNative.passkeyValidateRpId(
            rpId.toByteArray(Charsets.UTF_8),
            originHost.toByteArray(Charsets.UTF_8)
        )

    fun passkeyValidateWebOrigin(origin: String, originHost: String = "", rpId: String): Pair<String, String> {
        val parts = KeyfoldNative.passkeyValidateWebOrigin(
            origin.toByteArray(Charsets.UTF_8),
            originHost.toByteArray(Charsets.UTF_8),
            rpId.toByteArray(Charsets.UTF_8)
        )
        return parts[0] to parts[1]
    }

    fun passkeyValidatePkcs8(der: ByteArray): ByteArray =
        KeyfoldNative.passkeyValidatePkcs8(der)

    fun detectPasswordFile(filename: String, input: ByteArray): String =
        KeyfoldNative.detectPasswordFile(filename.toByteArray(Charsets.UTF_8), input)

    fun migrationProvidersJson(): String = KeyfoldNative.migrationProvidersJson()

    fun migrationParse(providerId: String, filename: String, input: ByteArray): String =
        KeyfoldNative.migrationParse(
            providerId.toByteArray(Charsets.UTF_8),
            filename.toByteArray(Charsets.UTF_8),
            input
        )

    fun migrationExportCxf(requestJson: String): String =
        KeyfoldNative.migrationExportCxf(requestJson.toByteArray(Charsets.UTF_8))

    /**
     * Starts a migration commit in the core merge engine and returns its first operation.
     * The session handle is written to `outHandle[0]` as soon as it exists, so the caller can
     * release it with [mergeFree] in a `finally` block whatever happens afterwards.
     */
    fun mergeBegin(requestJson: String, outHandle: LongArray): String =
        withSecretUtf8(requestJson) { KeyfoldNative.mergeBegin(it, outHandle) }

    /** Hands the engine the reply to its previous operation and returns the next one. */
    fun mergeStep(handle: Long, replyJson: String): String =
        withSecretUtf8(replyJson) { KeyfoldNative.mergeStep(handle, it) }

    /** Ends a merge session. An unfinished commit stops at its next vault access. */
    fun mergeFree(handle: Long) {
        if (handle != 0L) KeyfoldNative.mergeFree(handle)
    }

    /**
     * `{"existing":[stored items],"incoming":[preview items]}` -> JSON array with one boolean per
     * incoming item: whether the vault already holds it.
     */
    fun mergeDuplicateFlags(requestJson: String): String =
        withSecretUtf8(requestJson) { KeyfoldNative.mergeDuplicateFlags(it) }

    /**
     * Runs one native call that takes and returns secret-bearing UTF-8 JSON, and wipes both
     * byte copies afterwards.
     */
    private inline fun withSecretUtf8(text: String, call: (ByteArray) -> ByteArray): String {
        val input = text.toByteArray(Charsets.UTF_8)
        try {
            val output = call(input)
            try {
                return String(output, Charsets.UTF_8)
            } finally {
                output.fill(0)
            }
        } finally {
            input.fill(0)
        }
    }

    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    fun primaryProtectedUsernameFieldId(): String = KeyfoldNative.primaryProtectedUsernameFieldId()
}

/**
 * Safe Kotlin wrapper over Rust `keyfold_sync::History` DAG state machine.
 */
class RustSyncHistory(scope: ByteArray, checkpoint: ByteArray) : Closeable {
    private var handle: Long = KeyfoldNative.historyNew(scope, checkpoint)

    init {
        if (handle == 0L) throw KeyfoldCryptoException(KF_ERR_PRIMITIVE)
    }

    @Synchronized
    fun observeAuthenticated(scope: ByteArray, revisionId: ByteArray, parents: List<ByteArray>): HistoryObserveResult {
        if (handle == 0L) throw KeyfoldCryptoException(KF_ERR_NULL_POINTER)
        if (parents.isEmpty() || parents.size > 2) throw KeyfoldCryptoException(KF_ERR_INVALID_LENGTH)
        val missing = ByteArray(32)
        val rc = KeyfoldNative.historyObserve(
            handle, scope, revisionId, parents[0], parents.getOrNull(1), missing
        )
        return when (rc) {
            KF_HIST_ALREADY_SEEN -> HistoryObserveResult.ALREADY_SEEN
            KF_HIST_SINGLE_HEAD -> HistoryObserveResult.SINGLE_HEAD
            KF_HIST_PRESERVE_BRANCHES -> HistoryObserveResult.PRESERVE_BRANCHES
            KF_HIST_WRONG_SCOPE -> throw HistoryObserveException.WrongScope()
            KF_HIST_INCONSISTENT -> throw HistoryObserveException.InconsistentHistory()
            KF_HIST_MISSING_PARENT -> throw HistoryObserveException.MissingParent(missing)
            else -> throw KeyfoldCryptoException(rc)
        }
    }

    @Synchronized
    fun heads(): List<ByteArray> {
        if (handle == 0L) throw KeyfoldCryptoException(KF_ERR_NULL_POINTER)
        val raw = KeyfoldNative.historyHeads(handle)
        val out = mutableListOf<ByteArray>()
        var offset = 0
        while (offset + 32 <= raw.size) {
            out.add(raw.copyOfRange(offset, offset + 32))
            offset += 32
        }
        return out
    }

    @Synchronized
    override fun close() {
        if (handle != 0L) {
            KeyfoldNative.historyFree(handle)
            handle = 0L
        }
    }
}

fun ByteArray.toHexLower(): String {
    val hex = CharArray(size * 2)
    val digits = "0123456789abcdef"
    for (i in indices) {
        val v = this[i].toInt() and 0xFF
        hex[i * 2] = digits[v ushr 4]
        hex[i * 2 + 1] = digits[v and 0x0F]
    }
    return String(hex)
}

fun String.hexToBytesOrNull(): ByteArray? {
    if (length % 2 != 0) return null
    val out = ByteArray(length / 2)
    for (i in out.indices) {
        val hi = Character.digit(this[i * 2], 16)
        val lo = Character.digit(this[i * 2 + 1], 16)
        if (hi == -1 || lo == -1) return null
        out[i] = ((hi shl 4) or lo).toByte()
    }
    return out
}
