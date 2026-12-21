package app.keyfold.android.core

import android.app.Activity
import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.util.AtomicFile
import androidx.annotation.RequiresApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.io.File
import java.nio.ByteBuffer
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

internal object QuickPolicy {
    fun now() = System.currentTimeMillis() / 1000L
    fun info(ticket: ByteArray, field: Int) = KeyfoldNative.quickInfo(ticket, now(), field)
    val size get() = info(byteArrayOf(), 4)
    val defaultHours get() = info(byteArrayOf(), 3)
    val periods get() = generateSequence(10) { it + 1 }.map { info(byteArrayOf(), it) }.takeWhile { it > 0 }.toList()
}

/** Only nonsecret metadata and authenticated ciphertext persist outside Android Keystore.
 * All controller instances in this process (including Credential Manager) share the lock. */
internal class DeviceUnlock(context: Context, private val space: String) {
    private val file = AtomicFile(File(context.noBackupFilesDir, "quick-$space.bin"))
    private val keyStore get() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private fun alias(id: UUID) = "app.keyfold.quick.v1.$space.$id"
    private val monitor get() = DeviceUnlock::class.java

    class Record(val id: UUID, val ticket: ByteArray, val iv: ByteArray, val ciphertext: ByteArray) {
        val mode get() = QuickPolicy.info(ticket, 0)
        val hours get() = QuickPolicy.info(ticket, 1)
        val remaining get() = QuickPolicy.info(ticket, 2)
    }

    fun read(): Record? = synchronized(monitor) {
        runCatching {
            if (file.baseFile.length() !in 1..4096) return null
            val bytes = ByteBuffer.wrap(file.readFully())
            val id = UUID(bytes.long, bytes.long)
            val ticket = ByteArray(QuickPolicy.size).also { bytes.get(it) }
            val iv = ByteArray(12).also { bytes.get(it) }
            val ciphertext = ByteArray(bytes.remaining()).also { bytes.get(it) }
            Record(id, ticket, iv, ciphertext).takeIf { it.mode > 0 && ciphertext.size > 16 }
        }.getOrNull()
    }

    fun current(record: Record): Boolean {
        val latest = read() ?: return false
        return latest.id == record.id && latest.ticket.contentEquals(record.ticket) && latest.remaining > 0
    }

    private fun write(record: Record) {
        val out = file.startWrite()
        try {
            out.write(ByteBuffer.allocate(16).putLong(record.id.mostSignificantBits).putLong(record.id.leastSignificantBits).array())
            out.write(record.ticket)
            out.write(record.iv)
            out.write(record.ciphertext)
            file.finishWrite(out)
        } catch (e: Exception) {
            file.failWrite(out)
            throw e
        }
    }

    fun remove() = synchronized(monitor) {
        val prior = read()
        if (prior != null) keyStore.deleteEntry(alias(prior.id))
        file.delete()
        check(!file.baseFile.exists())
    }

    fun renew(root: ByteArray, envelope: ByteArray) = synchronized(monitor) {
        val r = read() ?: return@synchronized
        val ticket = KeyfoldNative.quickAction(3, 0, 0, 0, QuickPolicy.now(), r.ticket, root, envelope)
        write(Record(r.id, ticket, r.iv, r.ciphertext))
    }

    @RequiresApi(28)
    suspend fun enroll(activity: Activity, mode: Int, commit: ((ByteArray) -> Unit) -> Unit) {
        val id = UUID.randomUUID()
        val prior = read()
        var saved = false
        try {
            val cipher = withContext(Dispatchers.IO) {
                val spec = KeyGenParameterSpec.Builder(alias(id), KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setUserAuthenticationRequired(true)
                if (Build.VERSION.SDK_INT >= 30) {
                    val flags = when (mode) {
                        1 -> KeyProperties.AUTH_BIOMETRIC_STRONG
                        2 -> KeyProperties.AUTH_DEVICE_CREDENTIAL
                        3 -> KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
                        else -> error("mode")
                    }
                    spec.setUserAuthenticationParameters(0, flags)
                } else {
                    check(mode == 1)
                    @Suppress("DEPRECATION")
                    spec.setUserAuthenticationValidityDurationSeconds(-1)
                }
                val generator = KeyGenerator.getInstance("AES", "AndroidKeyStore")
                generator.init(spec.build())
                Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, generator.generateKey()) }
            }
            authenticate(activity, mode, cipher)
            commit { pair ->
                synchronized(monitor) {
                    check(read()?.id == prior?.id)
                    val n = QuickPolicy.size
                    val ticket = pair.copyOfRange(0, n)
                    check(QuickPolicy.info(ticket, 0) == mode && cipher.iv.size == 12)
                    write(Record(id, ticket, cipher.iv, cipher.doFinal(pair, n, pair.size - n)))
                    saved = true
                    if (prior != null) runCatching { keyStore.deleteEntry(alias(prior.id)) }
                }
            }
        } finally {
            if (!saved) runCatching { keyStore.deleteEntry(alias(id)) }
        }
    }

    @RequiresApi(28)
    suspend fun open(activity: Activity, record: Record, envelope: ByteArray): ByteArray {
        check(current(record))
        val cipher = withContext(Dispatchers.IO) {
            try {
                val key = keyStore.getKey(alias(record.id), null) as SecretKey
                Cipher.getInstance("AES/GCM/NoPadding").apply {
                    init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, record.iv))
                }
            } catch (e: KeyPermanentlyInvalidatedException) {
                // Example: the enrolled fingerprint set changed during biometric-only use.
                synchronized(monitor) { if (read()?.id == record.id) remove() }
                throw e
            }
        }
        authenticate(activity, record.mode, cipher)
        check(current(record))
        val secret = cipher.doFinal(record.ciphertext)
        return try {
            KeyfoldNative.quickAction(2, 0, 0, 0, QuickPolicy.now(), record.ticket, secret, envelope)
        } finally {
            secret.fill(0)
        }
    }

    @RequiresApi(28)
    private suspend fun authenticate(activity: Activity, mode: Int, cipher: Cipher) {
        suspendCancellableCoroutine { continuation ->
            val signal = CancellationSignal()
            continuation.invokeOnCancellation { signal.cancel() }
            fun fail() {
                if (continuation.isActive) continuation.resumeWithException(KeyfoldCryptoException(KF_ERR_AUTH_FAILED))
            }
            val builder = BiometricPrompt.Builder(activity).setTitle(KeyfoldI18n.tr(activity, "quick.reason"))
            if (Build.VERSION.SDK_INT >= 30) {
                val methods = when (mode) {
                    1 -> BiometricManager.Authenticators.BIOMETRIC_STRONG
                    2 -> BiometricManager.Authenticators.DEVICE_CREDENTIAL
                    3 -> BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL
                    else -> error("mode")
                }
                builder.setAllowedAuthenticators(methods)
            } else check(mode == 1)
            if (mode == 1) {
                builder.setNegativeButton(KeyfoldI18n.tr(activity, "app.cancel"), activity.mainExecutor) { _, _ -> fail() }
            }
            builder.build().authenticate(BiometricPrompt.CryptoObject(cipher), signal, activity.mainExecutor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) = fail()
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        if (result.cryptoObject?.cipher !== cipher || activity.isFinishing || activity.isDestroyed) {
                            fail()
                        } else if (continuation.isActive) continuation.resume(Unit)
                    }
                })
        }
    }
}
