package app.keyfold.android.core

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import com.google.gson.Gson
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Arrays
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean

data class DiscoveredLanPeer(
    val id: String,
    val displayName: String,
    val host: String,
    val port: Int,
    val serviceType: String = NsdPeerLocator.SERVICE_TYPE,
    val discoveredAtMs: Long = System.currentTimeMillis()
)

/**
 * Local-network NSD (mDNS / Bonjour `_keyfold._tcp`) peer locator.
 *
 * Security invariant (`docs/architecture.md`):
 * Discovery results are ONLY used for network location — never as a trust anchor.
 * Pairing uses ephemeral X-Wing HPKE + 6-group mutual fingerprint confirmation,
 * and sync exchanges authenticated immutable ciphertext objects over Rust `KFS1` frames.
 */
class NsdPeerLocator(private val context: Context?) {
    companion object {
        const val SERVICE_TYPE = "_keyfold._tcp."
    }

    private val _discoveredPeers = MutableStateFlow<List<DiscoveredLanPeer>>(emptyList())
    val discoveredPeers: StateFlow<List<DiscoveredLanPeer>> = _discoveredPeers.asStateFlow()

    private val _isBrowsing = MutableStateFlow(false)
    val isBrowsing: StateFlow<Boolean> = _isBrowsing.asStateFlow()

    private var nsdManager: NsdManager? = null
    private var discoveryListener: NsdManager.DiscoveryListener? = null
    private val peersById = linkedMapOf<String, DiscoveredLanPeer>()

    @Synchronized
    fun startBrowsing() {
        stopBrowsing()
        val ctx = context ?: return
        val manager = ctx.getSystemService(Context.NSD_SERVICE) as? NsdManager ?: return
        nsdManager = manager

        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) {
                _isBrowsing.value = true
            }

            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                if (!serviceInfo.serviceType.contains("_keyfold._tcp")) return
                resolvePeer(manager, serviceInfo)
            }

            override fun onServiceLost(serviceInfo: NsdServiceInfo) {
                synchronized(this@NsdPeerLocator) {
                    peersById.remove(serviceInfo.serviceName)
                    _discoveredPeers.value = peersById.values.toList()
                }
            }

            override fun onDiscoveryStopped(serviceType: String) {
                _isBrowsing.value = false
            }

            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                _isBrowsing.value = false
                try {
                    manager.stopServiceDiscovery(this)
                } catch (_: Exception) {
                }
            }

            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {
                _isBrowsing.value = false
            }
        }
        discoveryListener = listener
        try {
            manager.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, listener)
            _isBrowsing.value = true
        } catch (_: Exception) {
            _isBrowsing.value = false
        }
    }

    @Suppress("DEPRECATION")
    private fun resolvePeer(manager: NsdManager, serviceInfo: NsdServiceInfo) {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                manager.registerServiceInfoCallback(
                    serviceInfo,
                    { r -> Thread(r).start() },
                    object : NsdManager.ServiceInfoCallback {
                        override fun onServiceInfoCallbackRegistrationFailed(errorCode: Int) {}
                        override fun onServiceUpdated(updated: NsdServiceInfo) {
                            val addr = updated.hostAddresses.firstOrNull()?.hostAddress ?: return
                            if (updated.port <= 0) return
                            recordResolved(updated.serviceName, addr, updated.port, updated.serviceType)
                            try {
                                manager.unregisterServiceInfoCallback(this)
                            } catch (_: Exception) {
                            }
                        }

                        override fun onServiceLost() {}
                        override fun onServiceInfoCallbackUnregistered() {}
                    }
                )
            } else {
                manager.resolveService(serviceInfo, object : NsdManager.ResolveListener {
                    override fun onResolveFailed(info: NsdServiceInfo, errorCode: Int) {}
                    override fun onServiceResolved(resolved: NsdServiceInfo) {
                        val addr = resolved.host?.hostAddress ?: return
                        if (resolved.port <= 0) return
                        recordResolved(resolved.serviceName, addr, resolved.port, resolved.serviceType)
                    }
                })
            }
        } catch (_: Exception) {
        }
    }

    @Synchronized
    private fun recordResolved(name: String, host: String, port: Int, type: String) {
        peersById[name] = DiscoveredLanPeer(
            id = name,
            displayName = name,
            host = host,
            port = port,
            serviceType = type
        )
        _discoveredPeers.value = peersById.values.toList()
    }

    @Synchronized
    fun stopBrowsing() {
        val manager = nsdManager
        val listener = discoveryListener
        if (manager != null && listener != null) {
            try {
                manager.stopServiceDiscovery(listener)
            } catch (_: Exception) {
            }
        }
        discoveryListener = null
        _isBrowsing.value = false
    }
}

// MARK: - Cross-Platform X-Wing Pairing Payloads (Wire-compatible with iOS / macOS)

data class PairingOfferDTO(
    val receiverDeviceName: String,
    val receiverDeviceIDHex: String,
    val xwingPublicKeyBase64: String, // 1216 bytes
    val sessionNonceBase64: String,   // 16 bytes
    val expiresAtUnix: Long
) {
    val xwingPublicKey: ByteArray?
        get() = runCatching { Base64.getDecoder().decode(xwingPublicKeyBase64) }.getOrNull()
    val sessionNonce: ByteArray?
        get() = runCatching { Base64.getDecoder().decode(sessionNonceBase64) }.getOrNull()
}

/**
 * Encrypted payload transferred strictly inside X-Wing HPKE during face-to-face pairing.
 * Uses Base64 strings for byte fields to match Apple's `JSONEncoder` `Data` encoding byte-for-byte.
 */
data class PairingSecretPayload(
    val vaultID: String,          // Base64 of 16-byte VaultId
    val displayName: String,
    val glyphRaw: String,
    val keyGeneration: Int,
    val secretKey: String,        // Base64 of 32-byte SecretKey
    val wrappedRootKey: String,   // Base64 of 115-byte KFW1 envelope
    val senderDeviceName: String,
    val senderDeviceIDHex: String
) {
    val vaultIDBytes: ByteArray get() = Base64.getDecoder().decode(vaultID)
    val secretKeyBytes: ByteArray get() = Base64.getDecoder().decode(secretKey)
    val wrappedRootKeyBytes: ByteArray get() = Base64.getDecoder().decode(wrappedRootKey)

    companion object {
        fun fromBytes(
            vaultId: ByteArray,
            displayName: String,
            glyphRaw: String,
            keyGeneration: Int,
            secretKey: ByteArray,
            wrappedRootKey: ByteArray,
            senderDeviceName: String,
            senderDeviceIDHex: String
        ): PairingSecretPayload {
            val enc = Base64.getEncoder()
            return PairingSecretPayload(
                vaultID = enc.encodeToString(vaultId),
                displayName = displayName,
                glyphRaw = glyphRaw,
                keyGeneration = keyGeneration,
                secretKey = enc.encodeToString(secretKey),
                wrappedRootKey = enc.encodeToString(wrappedRootKey),
                senderDeviceName = senderDeviceName,
                senderDeviceIDHex = senderDeviceIDHex
            )
        }
    }
}

/**
 * Active receiver-side ephemeral X-Wing pairing session (single-use + TTL + immediate seed wipe).
 */
class EphemeralPairingSession(
    receiverDeviceName: String,
    receiverDeviceIDHex: String,
    ttlSeconds: Long = 180L
) {
    private val lock = Any()
    private var seed: ByteArray?
    private var consumed: Boolean = false
    val offer: PairingOfferDTO

    init {
        val kp = RustCryptoCore.generateXWingKeyPair()
        val nonce = RustCryptoCore.generateVaultID()
        val expires = (System.currentTimeMillis() / 1000L) + ttlSeconds
        seed = kp.seed.copyOf()
        Arrays.fill(kp.seed, 0)
        val enc = Base64.getEncoder()
        offer = PairingOfferDTO(
            receiverDeviceName = receiverDeviceName,
            receiverDeviceIDHex = receiverDeviceIDHex,
            xwingPublicKeyBase64 = enc.encodeToString(kp.publicKey),
            sessionNonceBase64 = enc.encodeToString(nonce),
            expiresAtUnix = expires
        )
    }

    fun openOnce(encapsulatedKey: ByteArray, aad: ByteArray, ciphertext: ByteArray): PairingSecretPayload {
        val seedCopy: ByteArray = synchronized(lock) {
            if (consumed) throw KeyfoldCryptoException(KF_ERR_PAIRING_CONSUMED)
            val nowSec = System.currentTimeMillis() / 1000L
            if (nowSec > offer.expiresAtUnix) {
                wipeLocked()
                throw KeyfoldCryptoException(KF_ERR_PAIRING_EXPIRED)
            }
            val current = seed ?: throw KeyfoldCryptoException(KF_ERR_PAIRING_CONSUMED)
            consumed = true
            val copy = current.copyOf()
            wipeLocked()
            copy
        }

        val plaintext = try {
            RustCryptoCore.openXWingHPKE(
                recipientSeed = seedCopy,
                encapsulatedKey = encapsulatedKey,
                info = "keyfold/v0/pair-lan".toByteArray(Charsets.UTF_8),
                aad = aad,
                ciphertext = ciphertext
            )
        } finally {
            Arrays.fill(seedCopy, 0)
        }
        return try {
            Gson().fromJson(String(plaintext, Charsets.UTF_8), PairingSecretPayload::class.java)
                ?: throw KeyfoldCryptoException(KF_ERR_MALFORMED_ENCODING)
        } finally {
            Arrays.fill(plaintext, 0)
        }
    }

    fun cancel() {
        synchronized(lock) {
            consumed = true
            wipeLocked()
        }
    }

    private fun wipeLocked() {
        seed?.let { Arrays.fill(it, 0) }
        seed = null
    }
}

class LanPeerException(message: String) : Exception(message)

// Wire-compatible frame envelope (matches Apple `BonjourPeerSync.swift` exact field names).
private data class FrameEnvelope(
    val op: String,
    val spaceID: String? = null,
    val objectID: String? = null,
    val cursor: String? = null,
    val ok: Boolean? = null,
    val error: String? = null,
    val ids: List<String>? = null,
    val next: String? = null,
    val deviceName: String? = null,
    val heads: List<String>? = null,
    val pairingOffer: PairingOfferDTO? = null,
    val encapsulatedKeyBase64: String? = null,
    val aadBase64: String? = null
)

/**
 * Delegates canonical `KFS1` framing to shared Rust `core/sync::wire` so Android, iOS,
 * macOS, and Windows emit byte-for-byte identical LAN wire frames.
 */
private object LanFrameCodec {
    private const val MAX_FRAME_BYTES = (4 * 1024 * 1024) + 32_768 + 9
    private val gson = Gson()

    fun encode(header: FrameEnvelope, payload: ByteArray = ByteArray(0)): ByteArray {
        val headerBytes = gson.toJson(header).toByteArray(Charsets.UTF_8)
        return try {
            RustCryptoCore.encodeWireFrame(headerBytes, payload)
        } catch (e: Exception) {
            throw LanPeerException("消息体积超过 4 MiB 安全上限或编码失败：${e.message}")
        }
    }

    fun decode(body: ByteArray): Pair<FrameEnvelope, ByteArray> {
        val decoded = try {
            RustCryptoCore.decodeWireFrame(body)
        } catch (_: Exception) {
            throw LanPeerException("对端返回了无法解析的 KFS1 协议帧")
        }
        val env = gson.fromJson(String(decoded.headerJson, Charsets.UTF_8), FrameEnvelope::class.java)
            ?: throw LanPeerException("对端协议头 JSON 无效")
        return env to decoded.payload
    }

    fun sendFrame(out: DataOutputStream, header: FrameEnvelope, payload: ByteArray = ByteArray(0)) {
        val framed = encode(header, payload)
        out.write(framed)
        out.flush()
    }

    fun receiveFrame(input: DataInputStream): Pair<FrameEnvelope, ByteArray> {
        val lenBytes = ByteArray(4)
        input.readFully(lenBytes)
        val totalLen = ByteBuffer.wrap(lenBytes).order(ByteOrder.BIG_ENDIAN).int
        if (totalLen < 4 || totalLen > MAX_FRAME_BYTES) {
            throw LanPeerException("协议帧长度超出 4 MiB 安全上限 ($totalLen)")
        }
        val body = ByteArray(totalLen)
        input.readFully(body)
        return decode(body)
    }
}

/**
 * Real LAN direct peer server implementing framed Rust `KFS1` ciphertext exchange
 * AND ephemeral X-Wing HPKE face-to-face pairing receiver over TCP + optional Android NSD.
 */
class LanPeerSyncServer(
    private val context: Context?,
    private val advertiseName: String?,
    private val requestedPort: Int = 0,
    private val delegate: Delegate
) {
    interface Delegate {
        fun deviceName(): String
        fun listObjects(spaceId: String, after: String?): ObjectPage
        fun fetchObject(spaceId: String, objectId: String): ByteArray?
        fun receiveObject(spaceId: String, objectId: String, bytes: ByteArray): Boolean
        fun currentHeads(spaceId: String): List<String>
        fun activePairingSession(): EphemeralPairingSession?
        suspend fun onPairingReceived(payload: PairingSecretPayload): Boolean
    }

    private val running = AtomicBoolean(false)
    private var serverSocket: ServerSocket? = null
    private var acceptScope: CoroutineScope? = null
    private var nsdManager: NsdManager? = null
    private var registrationListener: NsdManager.RegistrationListener? = null

    @Volatile
    var boundPort: Int = 0
        private set

    fun start(): Int {
        if (running.get() && boundPort > 0) return boundPort
        val ss = ServerSocket()
        ss.reuseAddress = true
        ss.bind(InetSocketAddress(InetAddress.getByName("0.0.0.0"), requestedPort))
        serverSocket = ss
        boundPort = ss.localPort
        running.set(true)

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        acceptScope = scope
        scope.launch {
            while (running.get() && !ss.isClosed) {
                try {
                    val client = ss.accept()
                    launch { handleClient(client) }
                } catch (_: Exception) {
                    if (!running.get()) break
                }
            }
        }

        if (context != null && !advertiseName.isNullOrBlank()) {
            registerNsd(context, advertiseName, boundPort)
        }
        return boundPort
    }

    private fun registerNsd(ctx: Context, name: String, port: Int) {
        try {
            val manager = ctx.getSystemService(Context.NSD_SERVICE) as? NsdManager ?: return
            nsdManager = manager
            val info = NsdServiceInfo().apply {
                serviceName = name
                serviceType = NsdPeerLocator.SERVICE_TYPE
                setPort(port)
            }
            val listener = object : NsdManager.RegistrationListener {
                override fun onServiceRegistered(serviceInfo: NsdServiceInfo) {}
                override fun onRegistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {}
                override fun onServiceUnregistered(serviceInfo: NsdServiceInfo) {}
                override fun onUnregistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {}
            }
            registrationListener = listener
            manager.registerService(info, NsdManager.PROTOCOL_DNS_SD, listener)
        } catch (_: Exception) {
        }
    }

    fun stop() {
        running.set(false)
        try {
            val mgr = nsdManager
            val reg = registrationListener
            if (mgr != null && reg != null) mgr.unregisterService(reg)
        } catch (_: Exception) {
        }
        registrationListener = null
        try {
            serverSocket?.close()
        } catch (_: Exception) {
        }
        serverSocket = null
        boundPort = 0
        acceptScope?.cancel()
        acceptScope = null
    }

    private fun handleClient(socket: Socket) {
        socket.use { s ->
            try {
                s.soTimeout = 15_000
                val input = DataInputStream(s.getInputStream())
                val output = DataOutputStream(s.getOutputStream())
                val (req, payload) = LanFrameCodec.receiveFrame(input)
                val (respEnv, respPayload) = runBlocking { process(req, payload) }
                LanFrameCodec.sendFrame(output, respEnv, respPayload)
            } catch (_: Exception) {
                // Fail closed cleanly on malformed frames or disconnects.
            }
        }
    }

    private suspend fun process(req: FrameEnvelope, payload: ByteArray): Pair<FrameEnvelope, ByteArray> {
        return when (req.op) {
            "LIST" -> {
                val spaceId = req.spaceID
                    ?: return FrameEnvelope(op = "ERR", ok = false, error = "missing_space") to ByteArray(0)
                val page = delegate.listObjects(spaceId, req.cursor)
                FrameEnvelope(op = "LIST_OK", ok = true, ids = page.ids, next = page.next) to ByteArray(0)
            }

            "FETCH" -> {
                val spaceId = req.spaceID
                val objId = req.objectID
                val data = if (spaceId != null && objId != null) delegate.fetchObject(spaceId, objId) else null
                if (data == null) {
                    FrameEnvelope(op = "ERR", ok = false, error = "not_found") to ByteArray(0)
                } else {
                    FrameEnvelope(op = "FETCH_OK", ok = true) to data
                }
            }

            "PUT" -> {
                val spaceId = req.spaceID
                val objId = req.objectID
                if (spaceId == null || objId == null || payload.isEmpty()) {
                    return FrameEnvelope(op = "ERR", ok = false, error = "invalid_put") to ByteArray(0)
                }
                val actualHex = RustCryptoCore.sha256(payload).toHexLower()
                if (actualHex != objId.lowercase()) {
                    return FrameEnvelope(op = "ERR", ok = false, error = "digest_mismatch") to ByteArray(0)
                }
                val accepted = delegate.receiveObject(spaceId, actualHex, payload)
                if (accepted) {
                    FrameEnvelope(op = "PUT_OK", ok = true) to ByteArray(0)
                } else {
                    FrameEnvelope(op = "ERR", ok = false, error = "rejected") to ByteArray(0)
                }
            }

            "CHECKPOINT" -> {
                val spaceId = req.spaceID
                    ?: return FrameEnvelope(op = "ERR", ok = false, error = "missing_space") to ByteArray(0)
                val heads = delegate.currentHeads(spaceId)
                FrameEnvelope(
                    op = "CHECKPOINT_OK",
                    ok = true,
                    deviceName = delegate.deviceName(),
                    heads = heads
                ) to ByteArray(0)
            }

            "PAIR_INFO" -> {
                val session = delegate.activePairingSession()
                    ?: return FrameEnvelope(op = "ERR", ok = false, error = "pairing_not_active") to ByteArray(0)
                FrameEnvelope(op = "PAIR_INFO_OK", ok = true, pairingOffer = session.offer) to ByteArray(0)
            }

            "PAIR_SUBMIT" -> {
                val session = delegate.activePairingSession()
                val encB64 = req.encapsulatedKeyBase64
                val aadB64 = req.aadBase64
                if (session == null || encB64 == null || aadB64 == null) {
                    return FrameEnvelope(op = "ERR", ok = false, error = "pairing_not_active") to ByteArray(0)
                }
                try {
                    val encKey = Base64.getDecoder().decode(encB64)
                    val aad = Base64.getDecoder().decode(aadB64)
                    val opened = session.openOnce(encKey, aad, payload)
                    val imported = delegate.onPairingReceived(opened)
                    if (imported) {
                        FrameEnvelope(op = "PAIR_OK", ok = true, deviceName = delegate.deviceName()) to ByteArray(0)
                    } else {
                        FrameEnvelope(op = "ERR", ok = false, error = "import_failed") to ByteArray(0)
                    }
                } catch (e: Exception) {
                    FrameEnvelope(op = "ERR", ok = false, error = e.message ?: "pair_failed") to ByteArray(0)
                }
            }

            else -> FrameEnvelope(op = "ERR", ok = false, error = "unknown_op") to ByteArray(0)
        }
    }
}

/**
 * Direct LAN client implementing `CiphertextTransport` AND X-Wing HPKE pairing
 * over TCP using shared Rust `KFS1` wire frames.
 */
class LanPeerTransport(
    val host: String,
    val port: Int,
    val spaceId: String
) : CiphertextTransport {

    private suspend fun request(
        env: FrameEnvelope,
        payload: ByteArray = ByteArray(0)
    ): Pair<FrameEnvelope, ByteArray> = withContext(Dispatchers.IO) {
        val socket = Socket()
        try {
            socket.connect(InetSocketAddress(host, port), 8_000)
            socket.soTimeout = 15_000
            val out = DataOutputStream(socket.getOutputStream())
            val input = DataInputStream(socket.getInputStream())
            LanFrameCodec.sendFrame(out, env, payload)
            val (resp, respPayload) = LanFrameCodec.receiveFrame(input)
            if (resp.ok != true) {
                throw LanPeerException("对端拒绝请求：${resp.error ?: "unknown"}")
            }
            resp to respPayload
        } catch (e: LanPeerException) {
            throw e
        } catch (e: Exception) {
            throw LanPeerException("局域网连接失败 (${host}:${port})：${e.message}")
        } finally {
            try {
                socket.close()
            } catch (_: Exception) {
            }
        }
    }

    override suspend fun list(afterCursor: String?): ObjectPage {
        val (resp, _) = request(FrameEnvelope(op = "LIST", spaceID = spaceId, cursor = afterCursor))
        val ids = (resp.ids ?: emptyList()).map { hex ->
            if (hex.length != 64 || hex.hexToBytesOrNull() == null) {
                throw TransportException("对端返回无效对象 ID")
            }
            hex.lowercase()
        }
        return ObjectPage(ids = ids, next = resp.next)
    }

    override suspend fun put(obj: SealedObject) {
        request(FrameEnvelope(op = "PUT", spaceID = spaceId, objectID = obj.idHex), obj.bytes)
    }

    override suspend fun fetch(objectIdHex: String, limit: Int): ByteArray {
        val (_, payload) = request(FrameEnvelope(op = "FETCH", spaceID = spaceId, objectID = objectIdHex))
        if (payload.isEmpty() || payload.size > limit) {
            throw TransportException("对端对象体积非法 (${payload.size} bytes)")
        }
        return payload
    }

    suspend fun exchangeCheckpoint(localHeads: List<String>): Pair<String, List<String>> {
        val (resp, _) = request(FrameEnvelope(op = "CHECKPOINT", spaceID = spaceId, heads = localHeads))
        return (resp.deviceName ?: "可信设备") to (resp.heads ?: emptyList())
    }

    suspend fun fetchPairingOffer(): PairingOfferDTO {
        val (resp, _) = request(FrameEnvelope(op = "PAIR_INFO"))
        return resp.pairingOffer ?: throw LanPeerException("对端尚未开启当面配对接收窗口")
    }

    suspend fun submitPairingPayload(
        encapsulatedKey: ByteArray,
        aad: ByteArray,
        ciphertext: ByteArray
    ): String {
        val enc = Base64.getEncoder()
        val (resp, _) = request(
            FrameEnvelope(
                op = "PAIR_SUBMIT",
                encapsulatedKeyBase64 = enc.encodeToString(encapsulatedKey),
                aadBase64 = enc.encodeToString(aad)
            ),
            payload = ciphertext
        )
        return resp.deviceName ?: "新设备"
    }
}
