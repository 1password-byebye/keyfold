package app.keyfold.android.core

import com.google.gson.Gson
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.ByteArrayOutputStream
import java.net.URI
import java.net.URLEncoder
import java.util.concurrent.TimeUnit

enum class SynologyNetworkSafety {
    PRIVATE_OR_VPN,
    PUBLIC_EXPOSURE_WARNING,
    INVALID_URL
}

/** How the sync center answered a request for access. The order matches `keyfold_hub_join_answer`. */
enum class HubAccessAnswer { WAITING, APPROVED, REJECTED, UNKNOWN }

/** [key] is the locale key of the text to show. */
class HubAccessException(val key: String) : Exception(key)

/** A request that an administrator has not answered yet. The token works after approval. */
class HubAccessRequest(val token: String, val code: String)

class SynologyHubException(val statusCode: Int?, message: String) : Exception(message)

/**
 * Optional store-and-forward Synology DSM / self-hosted `keyfold-syncd` client
 * implementing `CiphertextTransport` (`protocol/README.md` v0).
 *
 * Security invariants:
 * - Never transmits master password, Secret Key, or plaintext vault data.
 * - Authenticates solely with per-device independent Bearer credentials.
 * - Enforces response size caps BEFORE full memory allocation and SHA-256 verification via `SealedObject`.
 */
class SynologyHubClient(
    baseUrl: String,
    private val spaceId: String,
    private val authTokenProvider: suspend () -> String,
    private val httpClient: OkHttpClient = defaultClient()
) : CiphertextTransport {

    private val normalizedBase = baseUrl.trimEnd('/')
    private val gson = Gson()
    private val octetStream = "application/octet-stream".toMediaType()

    companion object {
        fun defaultClient(): OkHttpClient = OkHttpClient.Builder()
            .connectTimeout(8, TimeUnit.SECONDS)
            .readTimeout(15, TimeUnit.SECONDS)
            .writeTimeout(15, TimeUnit.SECONDS)
            .build()

        /**
         * Evaluates whether an endpoint is a private LAN / VPN address per Synology security advice.
         * Remote non-loopback endpoints MUST use HTTPS; `http://127.0.0.1` / `http://localhost` /
         * Android emulator loopback `http://10.0.2.2` is permitted for local loopback dev testing.
         */
        fun evaluateNetworkSafety(urlString: String): SynologyNetworkSafety {
            val uri = try {
                URI(urlString.trim())
            } catch (_: Exception) {
                return SynologyNetworkSafety.INVALID_URL
            }
            val scheme = uri.scheme?.lowercase() ?: return SynologyNetworkSafety.INVALID_URL
            val host = uri.host?.lowercase() ?: return SynologyNetworkSafety.INVALID_URL
            if (host.isEmpty()) return SynologyNetworkSafety.INVALID_URL

            val isLoopback = host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "10.0.2.2"
            if (scheme == "http") {
                return if (isLoopback) SynologyNetworkSafety.PRIVATE_OR_VPN else SynologyNetworkSafety.INVALID_URL
            }
            if (scheme != "https") return SynologyNetworkSafety.INVALID_URL

            val isPrivate = isLoopback
                || host.endsWith(".local")
                || host.endsWith(".arpa")
                || host.endsWith(".internal")
                || host.endsWith(".ts.net")
                || host.startsWith("192.168.")
                || host.startsWith("10.")
                || host.startsWith("100.")
                || host.startsWith("172.16.")
                || host.startsWith("fc")
                || host.startsWith("fd")

            return if (isPrivate) {
                SynologyNetworkSafety.PRIVATE_OR_VPN
            } else {
                SynologyNetworkSafety.PUBLIC_EXPOSURE_WARNING
            }
        }
    }

    data class SpaceSummary(
        val space: String = "",
        val object_count: Int = 0,
        val object_digest: String = "",
        val has_root_wrap: Boolean = false
    )

    suspend fun fetchSummary(): SpaceSummary = withContext(Dispatchers.IO) {
        val token = authTokenProvider()
        val req = Request.Builder()
            .url("$normalizedBase/v0/spaces/$spaceId/summary")
            .header("Authorization", "Bearer $token")
            .get()
            .build()
        httpClient.newCall(req).execute().use { resp ->
            validateHttp(resp.code)
            val raw = readCapped(resp, 4096)
            gson.fromJson(String(raw, Charsets.UTF_8), SpaceSummary::class.java)
                ?: throw SynologyHubException(resp.code, "自建中心返回的摘要响应无效")
        }
    }

    suspend fun checkHealth(): Boolean = withContext(Dispatchers.IO) {
        val req = Request.Builder()
            .url("$normalizedBase/v0/health")
            .get()
            .build()
        httpClient.newCall(req).execute().use { resp ->
            resp.code == 200
        }
    }

    /** Asks an administrator for access to this space. */
    suspend fun requestAccess(deviceName: String): HubAccessRequest = withContext(Dispatchers.IO) {
        val body = KeyfoldNative.hubJoinRequest(deviceName.toByteArray(), spaceId.toByteArray())
        val req = Request.Builder()
            .url("$normalizedBase/v0/enroll")
            .post(body.toRequestBody("application/json".toMediaType()))
            .build()
        val reply = httpClient.newCall(req).execute().use { resp ->
            KeyfoldNative.hubJoinRequested(resp.code, readCapped(resp, 4096))
        }.split('\n')
        if (reply.size != 2) throw HubAccessException(reply.first())
        HubAccessRequest(token = reply[0], code = reply[1])
    }

    /** Asks whether the request was approved. Waiting does not count as a failed login. */
    suspend fun accessAnswer(): HubAccessAnswer = withContext(Dispatchers.IO) {
        val token = authTokenProvider()
        val req = Request.Builder()
            .url("$normalizedBase/v0/enroll")
            .header("Authorization", "Bearer $token")
            .get()
            .build()
        httpClient.newCall(req).execute().use { resp ->
            HubAccessAnswer.entries.getOrElse(KeyfoldNative.hubJoinAnswer(resp.code, readCapped(resp, 4096))) {
                HubAccessAnswer.UNKNOWN
            }
        }
    }

    suspend fun putRootWrap(envelope: ByteArray, predecessors: String = "") = withContext(Dispatchers.IO) {
        val token = authTokenProvider()
        val req = Request.Builder()
            .url("$normalizedBase/v0/spaces/$spaceId/root-wrap")
            .header("Authorization", "Bearer $token")
            .apply { if (predecessors.isNotEmpty()) header("If-Match", predecessors) }
            .put(envelope.toRequestBody(octetStream))
            .build()
        httpClient.newCall(req).execute().use { resp ->
            when (resp.code) {
                201, 204 -> Unit
                412 -> throw SynologyHubException(412, "sync.wrapConflict")
                401, 403 -> throw SynologyHubException(resp.code, "自建中心设备凭证未授权 (${resp.code})")
                else -> throw SynologyHubException(resp.code, "上传加密根密钥封装失败 (HTTP ${resp.code})")
            }
        }
    }

    suspend fun fetchRootWrap(): ByteArray = withContext(Dispatchers.IO) {
        val token = authTokenProvider()
        val req = Request.Builder()
            .url("$normalizedBase/v0/spaces/$spaceId/root-wrap")
            .header("Authorization", "Bearer $token")
            .get()
            .build()
        httpClient.newCall(req).execute().use { resp ->
            if (resp.code == 404) throw TransportException("自建中心尚无该身份的 root-wrap")
            validateHttp(resp.code)
            val body = readCapped(resp, 256)
            if (!KeyfoldNative.wrapMatchesSpace(body, spaceId.toByteArray())) throw TransportException("sync.invalidHistory")
            body
        }
    }

    private data class PageResponse(val ids: List<String> = emptyList(), val next: String? = null)

    override suspend fun list(afterCursor: String?): ObjectPage = withContext(Dispatchers.IO) {
        val token = authTokenProvider()
        val url = if (!afterCursor.isNullOrEmpty()) {
            "$normalizedBase/v0/spaces/$spaceId/objects?after=${URLEncoder.encode(afterCursor, "UTF-8")}"
        } else {
            "$normalizedBase/v0/spaces/$spaceId/objects"
        }
        val req = Request.Builder()
            .url(url)
            .header("Authorization", "Bearer $token")
            .get()
            .build()
        httpClient.newCall(req).execute().use { resp ->
            validateHttp(resp.code)
            val raw = readCapped(resp, 1024 * 1024)
            val page = gson.fromJson(String(raw, Charsets.UTF_8), PageResponse::class.java)
                ?: throw SynologyHubException(resp.code, "自建中心返回的分页响应无效")
            val validatedIds = page.ids.map { hex ->
                if (hex.length != 64 || hex.hexToBytesOrNull() == null) {
                    throw TransportException("自建中心返回了无效对象摘要")
                }
                hex.lowercase()
            }
            ObjectPage(ids = validatedIds, next = page.next)
        }
    }

    override suspend fun put(obj: SealedObject) = withContext(Dispatchers.IO) {
        val token = authTokenProvider()
        val req = Request.Builder()
            .url("$normalizedBase/v0/spaces/$spaceId/objects/${obj.idHex}")
            .header("Authorization", "Bearer $token")
            .put(obj.bytes.toRequestBody(octetStream))
            .build()
        httpClient.newCall(req).execute().use { resp ->
            when (resp.code) {
                201, 204 -> Unit
                401, 403 -> throw SynologyHubException(resp.code, "自建中心设备凭证未授权 (${resp.code})")
                409 -> throw SynologyHubException(resp.code, "不可变对象冲突 (409)")
                else -> throw SynologyHubException(resp.code, "上传密文对象失败 (HTTP ${resp.code})")
            }
        }
    }

    override suspend fun fetch(objectIdHex: String, limit: Int): ByteArray = withContext(Dispatchers.IO) {
        val token = authTokenProvider()
        val req = Request.Builder()
            .url("$normalizedBase/v0/spaces/$spaceId/objects/$objectIdHex")
            .header("Authorization", "Bearer $token")
            .get()
            .build()
        httpClient.newCall(req).execute().use { resp ->
            if (resp.code == 404) throw TransportException("自建中心缺少密文对象 $objectIdHex")
            validateHttp(resp.code)
            val contentLength = resp.body?.contentLength() ?: -1L
            if (contentLength > limit.toLong()) {
                throw TransportException("远端密文体积超过安全上限 ($contentLength bytes)")
            }
            readCapped(resp, limit)
        }
    }

    private fun readCapped(resp: okhttp3.Response, limit: Int): ByteArray {
        val stream = resp.body?.byteStream() ?: throw SynologyHubException(resp.code, "响应体为空")
        val out = ByteArrayOutputStream()
        val chunk = ByteArray(8192)
        var total = 0
        while (true) {
            val read = stream.read(chunk)
            if (read == -1) break
            total += read
            if (total > limit) {
                throw TransportException("响应流超过安全体积上限 ($limit bytes)")
            }
            out.write(chunk, 0, read)
        }
        return out.toByteArray()
    }

    private fun validateHttp(code: Int) {
        if (code == 401 || code == 403) {
            throw SynologyHubException(code, "自建中心设备凭证未授权 ($code)")
        }
        if (code !in 200..299) {
            throw SynologyHubException(code, "自建中心返回异常状态码 HTTP $code")
        }
    }
}
