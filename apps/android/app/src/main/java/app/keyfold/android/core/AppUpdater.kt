package app.keyfold.android.core

import android.content.Context
import android.content.Intent
import android.system.ErrnoException
import android.system.OsConstants
import androidx.core.content.FileProvider
import app.keyfold.android.BuildConfig
import com.google.gson.Gson
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request

/** A newer release that may replace this one, as `core/update` returns it. */
data class UpdateOffer(val version: String, val notesUrl: String, val url: String, val sha256: String, val size: Long)

enum class UpdateJob { IDLE, CHECKING, DOWNLOADING }

data class UpdateState(
    val version: String,
    /** False for development builds and for builds that an app store updates. */
    val supported: Boolean,
    /** Null until the user has answered whether to check automatically. */
    val auto: Boolean? = null,
    /** Unix seconds, 0 for never. */
    val checkedAt: Long = 0,
    val offer: UpdateOffer? = null,
    /** The offered APK is complete and checked. */
    val ready: Boolean = false,
    val job: UpdateJob = UpdateJob.IDLE,
    val received: Long = 0,
    /** Locale key of the text to show. */
    val error: String? = null
)

/** [key] is the locale key of the text to show. */
internal class UpdateException(val key: String) : Exception(key)

/**
 * Looks for a newer release, downloads its APK and hands it to the system installer.
 *
 * `core/update` decides which release may be offered and whether it can be trusted. Nothing is
 * fetched until the user asks for it or turns on automatic checks. This class outlives the
 * activity and knows nothing about the vault, so a lock does not stop a download.
 */
class AppUpdater internal constructor(
    private val version: String,
    selfUpdate: Boolean,
    private val saved: File,
    private val downloads: File,
    private val scope: CoroutineScope,
    private val fetch: (url: String, limit: Long, out: OutputStream, progress: (Long) -> Unit) -> Unit = ::fetchHttps,
    private val check: (version: String, manifest: ByteArray) -> UpdateOffer? = ::checkManifest
) {
    private class Saved(
        val auto: Boolean? = null,
        val checkedAt: Long = 0,
        /** The last signed manifest, so that a known update is still offered after a restart. */
        val manifest: String = ""
    )

    /** Empty for development builds. */
    private val manifestUrl = answer(KeyfoldNative.updateManifestUrl(version.toByteArray()))
    private var manifest = ""
    /** A failed automatic check waits before it is tried again. */
    @Volatile
    private var retryAtNanos = System.nanoTime()

    private val _state = MutableStateFlow(load(selfUpdate && manifestUrl.isNotEmpty()))
    val state: StateFlow<UpdateState> = _state.asStateFlow()

    init {
        // The scope runs one job after the other, so a download never meets this clean-up.
        scope.launch {
            val offer = _state.value.offer
            if (offer != null && isDownloaded(offer)) _state.update { it.copy(ready = true) }
            else downloads.deleteRecursively()
        }
    }

    private fun load(supported: Boolean): UpdateState {
        val known = runCatching { gson.fromJson(saved.readText(), Saved::class.java) }.getOrNull() ?: Saved()
        manifest = known.manifest
        return UpdateState(
            version, supported, known.auto, known.checkedAt,
            offer = if (supported) runCatching { check(version, manifest.toByteArray()) }.getOrNull() else null
        )
    }

    private fun save() {
        val now = _state.value
        runCatching {
            val next = File(saved.path + ".new")
            next.writeText(gson.toJson(Saved(now.auto, now.checkedAt, manifest)))
            next.renameTo(saved)
        }
    }

    fun setAuto(on: Boolean) {
        _state.update { it.copy(auto = on) }
        scope.launch { save() }
        retryAtNanos = System.nanoTime()
        checkIfDue()
    }

    /** Fetches at most once a day, and only when the user agreed to it. */
    fun checkIfDue() {
        val now = _state.value
        if (now.auto == true && System.nanoTime() - retryAtNanos >= 0 &&
            KeyfoldNative.updateCheckDue(now.checkedAt, unixSeconds())
        ) startCheck(automatic = true)
    }

    fun checkNow() = startCheck(automatic = false)

    private fun startCheck(automatic: Boolean) {
        if (!_state.value.supported || !begin(UpdateJob.CHECKING)) return
        scope.launch {
            val body = ByteArrayOutputStream()
            var offer: UpdateOffer? = null
            val error = failure {
                fetch(manifestUrl, MAX_MANIFEST_BYTES, body) {}
                offer = check(version, body.toByteArray())
            }
            if (error == null) {
                manifest = body.toString("UTF-8")
                _state.update {
                    it.copy(
                        job = UpdateJob.IDLE, checkedAt = unixSeconds(), offer = offer,
                        ready = it.ready && it.offer == offer
                    )
                }
                save()
            } else {
                // Nobody asked for an automatic check, so its failure stays quiet.
                if (automatic) retryAtNanos = System.nanoTime() + TimeUnit.HOURS.toNanos(1)
                _state.update { it.copy(job = UpdateJob.IDLE, error = error.takeIf { !automatic }) }
            }
        }
    }

    fun download() {
        val offer = _state.value.offer ?: return
        if (_state.value.ready || !begin(UpdateJob.DOWNLOADING)) return
        scope.launch {
            val error = failure { fetchApk(offer) }
            _state.update { it.copy(job = UpdateJob.IDLE, ready = error == null, error = error) }
        }
    }

    private fun fetchApk(offer: UpdateOffer) {
        downloads.deleteRecursively()
        downloads.mkdirs()
        val file = apk(offer)
        try {
            file.outputStream().use { out ->
                fetch(offer.url, offer.size, out) { received -> _state.update { it.copy(received = received) } }
                out.fd.sync()
            }
            verify(file, offer)
        } catch (e: Exception) {
            file.delete()
            throw e
        }
    }

    /**
     * Opens the system installer. It asks the user, and it accepts only an APK that is signed with
     * the same key as this app.
     */
    fun install(context: Context) {
        val offer = _state.value.offer ?: return
        scope.launch {
            // The system may have emptied the cache since the download.
            val error = failure { verify(apk(offer), offer) }
            if (error != null) {
                _state.update { it.copy(ready = false, error = error) }
                return@launch
            }
            val uri = FileProvider.getUriForFile(context, "${context.packageName}.updates", apk(offer))
            // The installer gets a task of its own. This app ends when it is replaced, and the
            // installer then still offers to open the new version.
            val intent = Intent(Intent.ACTION_VIEW)
                .setDataAndType(uri, "application/vnd.android.package-archive")
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION)
            val started = withContext(Dispatchers.Main) { runCatching { context.startActivity(intent) }.isSuccess }
            _state.update { it.copy(error = if (started) null else "update.errorInstall") }
        }
    }

    private fun apk(offer: UpdateOffer) = File(downloads, "Keyfold-${offer.version}.apk")

    private fun isDownloaded(offer: UpdateOffer) = failure { verify(apk(offer), offer) } == null

    private fun verify(file: File, offer: UpdateOffer) {
        answer(KeyfoldNative.updateVerify(file.path.toByteArray(), offer.sha256.toByteArray(), offer.size))
    }

    /** Only one thing happens at a time. */
    private fun begin(job: UpdateJob): Boolean {
        while (true) {
            val now = _state.value
            if (now.job != UpdateJob.IDLE) return false
            if (_state.compareAndSet(now, now.copy(job = job, received = 0, error = null))) return true
        }
    }

    /** Runs [work] and returns the locale key of what went wrong. */
    private fun failure(work: () -> Unit): String? = try {
        work()
        null
    } catch (e: Exception) {
        when {
            e is UpdateException -> e.key
            (e.cause as? ErrnoException)?.errno == OsConstants.ENOSPC -> "update.errorStorage"
            else -> "update.errorNetwork"
        }
    }

    companion object {
        /** `MAX_MANIFEST_BYTES` in `core/update`. */
        private const val MAX_MANIFEST_BYTES = 64L * 1024
        private val gson = Gson()

        @Volatile
        private var shared: AppUpdater? = null

        fun get(context: Context): AppUpdater = shared ?: synchronized(this) {
            shared ?: AppUpdater(
                BuildConfig.VERSION_NAME, BuildConfig.SELF_UPDATE,
                saved = File(context.filesDir, "update.json"),
                downloads = File(context.cacheDir, "updates"),
                scope = CoroutineScope(SupervisorJob() + Dispatchers.IO.limitedParallelism(1))
            ).also { shared = it }
        }

        private fun unixSeconds() = System.currentTimeMillis() / 1000

        private fun answer(result: Array<String?>): String {
            result[1]?.let { throw UpdateException(it) }
            return result[0].orEmpty()
        }

        private fun checkManifest(version: String, manifest: ByteArray): UpdateOffer? {
            val offer = answer(KeyfoldNative.updateCheck(version.toByteArray(), "android".toByteArray(), manifest))
            return if (offer.isEmpty()) null else gson.fromJson(offer, UpdateOffer::class.java)
        }

        /** An answer that is longer than [limit] is not the expected file. */
        private fun fetchHttps(url: String, limit: Long, out: OutputStream, progress: (Long) -> Unit) {
            val client = OkHttpClient.Builder()
                .connectTimeout(10, TimeUnit.SECONDS)
                .readTimeout(30, TimeUnit.SECONDS)
                .followSslRedirects(false) // never from HTTPS to HTTP
                .build()
            val request = Request.Builder().url(url).header("User-Agent", "Keyfold").build()
            client.newCall(request).execute().use { response ->
                val input = response.body?.takeIf { response.isSuccessful }?.byteStream()
                    ?: throw IOException("HTTP ${response.code}")
                val chunk = ByteArray(64 * 1024)
                var received = 0L
                while (true) {
                    val read = input.read(chunk)
                    if (read < 0) return
                    received += read
                    if (received > limit) throw IOException("longer than expected")
                    out.write(chunk, 0, read)
                    progress(received)
                }
            }
        }
    }
}
