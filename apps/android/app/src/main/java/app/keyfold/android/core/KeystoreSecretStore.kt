package app.keyfold.android.core

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyStore
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class KeystoreNotFoundException(message: String) : Exception(message)

interface SecretKeyStore {
    fun saveSecretKey(secretKey: ByteArray, vaultId: ByteArray)
    fun loadSecretKey(vaultId: ByteArray): ByteArray
    fun deleteSecretKey(vaultId: ByteArray)
    fun hasSecretKey(vaultId: ByteArray): Boolean
}

/**
 * Production Android Keystore store.
 *
 * Wraps each identity's 256-bit Secret Key (K) using a hardware-backed AES-256-GCM
 * key living strictly inside AndroidKeyStore (StrongBox preferred when available,
 * falling back to TEE). Wrapped blobs are saved inside private internal storage
 * excluded from Android Backup (`allowBackup=false`).
 */
class AndroidKeystoreSecretStore(context: Context) : SecretKeyStore {
    private val storageDir = File(context.filesDir, "Keyfold/keystore").apply { mkdirs() }

    private fun aliasFor(vaultId: ByteArray): String = "keyfold_sk_wrap_" + vaultId.toHexLower()
    private fun blobFileFor(vaultId: ByteArray): File = File(storageDir, vaultId.toHexLower() + ".ksk")

    private fun getOrCreateWrappingKey(alias: String): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }

        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        fun buildSpec(useStrongBox: Boolean): KeyGenParameterSpec {
            val builder = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
            if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                builder.setIsStrongBoxBacked(true)
            }
            return builder.build()
        }

        return try {
            kg.init(buildSpec(useStrongBox = true))
            kg.generateKey()
        } catch (_: Exception) {
            kg.init(buildSpec(useStrongBox = false))
            kg.generateKey()
        }
    }

    override fun saveSecretKey(secretKey: ByteArray, vaultId: ByteArray) {
        val key = getOrCreateWrappingKey(aliasFor(vaultId))
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv // 12 bytes
        val encrypted = cipher.doFinal(secretKey)
        val blob = ByteArray(1 + iv.size + encrypted.size)
        blob[0] = iv.size.toByte()
        System.arraycopy(iv, 0, blob, 1, iv.size)
        System.arraycopy(encrypted, 0, blob, 1 + iv.size, encrypted.size)

        val target = blobFileFor(vaultId)
        val tmp = File(storageDir, "${target.name}.tmp")
        tmp.writeBytes(blob)
        if (!tmp.renameTo(target)) {
            target.writeBytes(blob)
            tmp.delete()
        }
    }

    override fun loadSecretKey(vaultId: ByteArray): ByteArray {
        val target = blobFileFor(vaultId)
        if (!target.exists()) {
            throw KeystoreNotFoundException("本机 Android Keystore 缺少此身份的 Secret Key，请使用离线应急卡恢复")
        }
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val key = (ks.getKey(aliasFor(vaultId), null) as? SecretKey)
            ?: throw KeystoreNotFoundException("本机 Keystore 密钥句柄已失效，请使用离线应急卡恢复")
        val blob = target.readBytes()
        if (blob.size < 14) throw KeystoreNotFoundException("Keystore 封装文件已损坏")
        val ivLen = blob[0].toInt() and 0xFF
        val iv = blob.copyOfRange(1, 1 + ivLen)
        val ct = blob.copyOfRange(1 + ivLen, blob.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        return cipher.doFinal(ct)
    }

    override fun deleteSecretKey(vaultId: ByteArray) {
        blobFileFor(vaultId).delete()
        try {
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            val alias = aliasFor(vaultId)
            if (ks.containsAlias(alias)) ks.deleteEntry(alias)
        } catch (_: Exception) {
        }
    }

    override fun hasSecretKey(vaultId: ByteArray): Boolean = blobFileFor(vaultId).exists()
}

/**
 * Deterministic in-memory Keystore for JVM unit tests.
 */
class InMemorySecretStore : SecretKeyStore {
    private val map = mutableMapOf<String, ByteArray>()

    @Synchronized
    override fun saveSecretKey(secretKey: ByteArray, vaultId: ByteArray) {
        map[vaultId.toHexLower()] = secretKey.copyOf()
    }

    @Synchronized
    override fun loadSecretKey(vaultId: ByteArray): ByteArray =
        map[vaultId.toHexLower()]?.copyOf()
            ?: throw KeystoreNotFoundException("内存测试库缺少该身份的 Secret Key")

    @Synchronized
    override fun deleteSecretKey(vaultId: ByteArray) {
        map.remove(vaultId.toHexLower())?.let { Arrays.fill(it, 0) }
    }

    @Synchronized
    override fun hasSecretKey(vaultId: ByteArray): Boolean = map.containsKey(vaultId.toHexLower())
}
