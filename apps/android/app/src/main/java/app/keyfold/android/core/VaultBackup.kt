package app.keyfold.android.core

import android.content.ContentResolver
import android.net.Uri
import android.provider.DocumentsContract
import java.io.IOException
import java.io.InputStream
import java.nio.ByteBuffer

/** A `backup.*` locale key. The Rust core returns the same keys. */
class VaultBackupException(val key: String) : Exception(key)

/** Kept beside the encrypted records. Holds no names and no secrets. */
internal data class LastBackup(val atMs: Long, val fingerprint: String)

data class VaultBackupStatus(
    val lastAtMs: Long?,
    /** Records or the master password changed after the last backup. */
    val changed: Boolean,
    /** This device holds the only copy, and it has no recent backup. */
    val remind: Boolean
)

/** A verified, encrypted backup that only has to be written somewhere. Needs no key any more. */
internal class PreparedBackup(val file: ByteArray, val fileName: String, val spaceId: String, val last: LastBackup)

/** Kotlin side of `keyfold_crypto::backup`. All format rules and checks live there. */
internal object BackupBridge {
    class Opened(val createdMs: Long, val name: String, val glyph: String, val objects: List<Pair<String, ByteArray>>)

    fun build(
        rootKey: ByteArray, wrap: ByteArray, createdMs: Long, name: String, glyph: String, objects: List<ByteArray>
    ): ByteArray {
        val size = objects.sumOf { it.size + 4L }
        if (size > Int.MAX_VALUE) throw VaultBackupException("backup.tooLarge")
        val framed = ByteBuffer.allocate(size.toInt())
        for (bytes in objects) framed.putInt(bytes.size).put(bytes)
        return KeyfoldNative.backupBuild(rootKey, wrap, createdMs, name.toByteArray(), glyph.toByteArray(), framed.array())
    }

    /** Works on the start of a file too, see [readBackupHead]. */
    fun wrappedRoot(file: ByteArray): ByteArray = KeyfoldNative.backupWrap(file)

    fun open(file: ByteArray, rootKey: ByteArray): Opened {
        val created = LongArray(1)
        val (name, glyph, framed) = KeyfoldNative.backupOpen(file, rootKey, created)
        val rest = ByteBuffer.wrap(framed)
        val objects = buildList {
            while (rest.hasRemaining()) {
                val bytes = ByteArray(rest.getInt()).also { rest.get(it) }
                add(RustCryptoCore.sha256(bytes).toHexLower() to bytes)
            }
        }
        return Opened(created[0], name.toString(Charsets.UTF_8), glyph.toString(Charsets.UTF_8), objects)
    }

    /** A password change counts, because an older backup still needs the older password. */
    fun fingerprint(objectsDigest: String, wrap: ByteArray): String =
        RustCryptoCore.sha256(objectsDigest.toByteArray() + wrap).toHexLower()
}

/** Reads enough to tell whether this is a Keyfold backup, without loading a large unrelated file. */
internal fun readBackupHead(stream: InputStream): ByteArray {
    val head = ByteArray(128 * 1024)
    var size = 0
    while (size < head.size) {
        val read = stream.read(head, size, head.size - size)
        if (read < 0) break
        size += read
    }
    return head.copyOf(size)
}

/** Throws the locale key of the reason, whatever a document provider reports. */
internal fun <T> backupFileAccess(block: () -> T): T = try {
    block()
} catch (e: VaultBackupException) {
    throw e
} catch (_: OutOfMemoryError) {
    throw VaultBackupException("backup.tooLarge")
} catch (_: Exception) {
    throw VaultBackupException("backup.failed")
}

internal fun ContentResolver.readBackup(uri: Uri): ByteArray = backupFileAccess {
    (openInputStream(uri) ?: throw IOException()).use { it.readBytes() }
}

internal fun ContentResolver.checkBackup(uri: Uri) = backupFileAccess {
    BackupBridge.wrappedRoot((openInputStream(uri) ?: throw IOException()).use(::readBackupHead))
    Unit
}

/** Writes the file and reads it back: removable and network drives can accept a write and still lose it. */
internal fun ContentResolver.writeBackup(uri: Uri, file: ByteArray) = backupFileAccess {
    var started = false
    try {
        val out = openOutputStream(uri, "wt") ?: throw IOException()
        started = true
        out.use { it.write(file) }
        if (!readBackup(uri).contentEquals(file)) throw IOException()
    } catch (e: Throwable) {
        if (started) runCatching { DocumentsContract.deleteDocument(this, uri) } else discardEmptyBackup(uri)
        throw e
    }
}

/** Android creates the file before Keyfold writes to it. An empty one must not pass for a backup. */
internal fun ContentResolver.discardEmptyBackup(uri: Uri) {
    runCatching {
        if (openInputStream(uri)?.use { it.read() } == -1) DocumentsContract.deleteDocument(this, uri)
    }
}
