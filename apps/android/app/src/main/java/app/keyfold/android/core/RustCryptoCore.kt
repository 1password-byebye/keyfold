package app.keyfold.android.core

import java.io.Closeable
import java.io.File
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
            KF_ERR_INVALID_SECRET_KEY -> "应急卡 Secret Key 格式或 24 位校验码错误"
            KF_ERR_INVALID_KDF_PARAMS -> "Argon2id 参数不符合安全下限要求"
            KF_ERR_INVALID_GENERATION -> "密钥代次无效"
            KF_ERR_MALFORMED_ENCODING -> "密文包编码格式错误"
            KF_ERR_AUTH_FAILED -> "认证失败：主密码、Secret Key 或密文校验未通过"
            KF_ERR_SCOPE_MISMATCH -> "密文作用域与当前身份或密钥代次不匹配"
            KF_ERR_PAIRING_EXPIRED -> "配对会话已过期，请重新发起"
            KF_ERR_PAIRING_CONSUMED -> "配对会话已使用，请重新生成"
            KF_ERR_INVALID_TOTP -> "动态验证码密钥格式无效（需为 Base32）"
            else -> "底层加密核心返回错误 ($code)"
        }
    }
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
        val hostDir = System.getProperty("keyfold.host.jni.dir")
        if (!hostDir.isNullOrBlank()) {
            val dylib = File(hostDir, "libkeyfold_jni.dylib")
            val so = File(hostDir, "libkeyfold_jni.so")
            when {
                dylib.exists() -> System.load(dylib.absolutePath)
                so.exists() -> System.load(so.absolutePath)
                else -> System.loadLibrary("keyfold_jni")
            }
        } else {
            System.loadLibrary("keyfold_jni")
        }
    }

    @JvmStatic external fun generateSecretKey(): ByteArray
    @JvmStatic external fun formatSecretKey(key: ByteArray): String
    @JvmStatic external fun parseSecretKey(utf8: ByteArray): ByteArray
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
    @JvmStatic external fun historyHeads(handle: Long): ByteArray

    @JvmStatic external fun wireEncodeFrame(headerJson: ByteArray, payload: ByteArray): ByteArray
    @JvmStatic external fun wireDecodeFrame(body: ByteArray): Array<ByteArray>
    @JvmStatic external fun pairingBuildAad(sessionNonce: ByteArray): ByteArray
    @JvmStatic external fun syncComputeScope(vaultId: ByteArray, generation: Int): ByteArray
}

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

/**
 * Safe Kotlin facade over the audited Rust `keyfold-crypto` + `keyfold-sync` core via JNI.
 */
object RustCryptoCore {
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

    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)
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
