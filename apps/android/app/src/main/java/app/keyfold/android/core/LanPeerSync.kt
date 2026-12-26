package app.keyfold.android.core

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import app.keyfold.android.BuildConfig
import com.google.gson.Gson
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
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
        const val SERVICE_TYPE = BuildConfig.LAN_SERVICE_TYPE
    }

    private val _discoveredPeers = MutableStateFlow<List<DiscoveredLanPeer>>(emptyList())
    val discoveredPeers: StateFlow<List<DiscoveredLanPeer>> = _discoveredPeers.asStateFlow()

    private val _isBrowsing = MutableStateFlow(false)
    val isBrowsing: StateFlow<Boolean> = _isBrowsing.asStateFlow()

    private var nsdManager: NsdManager? = null
    private var discoveryListener: NsdManager.DiscoveryListener? = null
    private val peersById = linkedMapOf<String, DiscoveredLanPeer>()

    private val watches = mutableMapOf<String, () -> Unit>()
    private var epoch = 0L

    @Synchronized
    fun startBrowsing(allowed: Set<String> = emptySet(), pairing: Boolean = false) {
        stopBrowsing()
        val ctx = context ?: return
        val manager = ctx.getSystemService(Context.NSD_SERVICE) as? NsdManager ?: return
        nsdManager = manager
        val run = epoch
        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) = Unit
            override fun onServiceFound(service: NsdServiceInfo) {
                synchronized(this@NsdPeerLocator) {
                    val id = service.serviceName
                    if (run != epoch || service.serviceType.trim('.') != SERVICE_TYPE.trim('.') || id in watches) return
                    // Discard unrelated broadcasts before allocating resolution requests.
                    if (pairing) {
                        if (!id.matches(Regex("kf-pair-[a-f0-9]{8}")) || watches.size >= 32) return
                    } else if (id !in allowed) return
                    watch(manager, service, run)
                }
            }
            override fun onServiceLost(service: NsdServiceInfo) {
                synchronized(this@NsdPeerLocator) {
                    if (run != epoch) return
                    watches.remove(service.serviceName)?.invoke()
                    forget(service.serviceName)
                }
            }
            override fun onDiscoveryStopped(serviceType: String) = ended()
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) = ended()
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) = ended()
            private fun ended() {
                synchronized(this@NsdPeerLocator) { if (run == epoch) stopBrowsing() }
            }
        }
        discoveryListener = listener
        runCatching {
            manager.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, listener)
            _isBrowsing.value = true
        }.onFailure { stopBrowsing() }
    }

    private fun forget(id: String) {
        peersById.remove(id)
        _discoveredPeers.value = peersById.values.toList()
    }

    @Suppress("DEPRECATION")
    private fun watch(manager: NsdManager, service: NsdServiceInfo, run: Long) {
        val id = service.serviceName
        val handler = android.os.Handler(android.os.Looper.getMainLooper())
        var live = true
        fun update(peer: NsdServiceInfo?) = synchronized(this) {
            if (run != epoch || !live) return@synchronized
            val addr = if (Build.VERSION.SDK_INT >= 34) {
                peer?.hostAddresses?.sortedBy { it.address.size }?.firstOrNull()?.hostAddress
            } else peer?.host?.hostAddress
            if (peer == null || addr == null || peer.port !in 1..65535 || peer.serviceName != id) {
                forget(id)
            } else {
                peersById[id] = DiscoveredLanPeer(id, id, addr, peer.port, peer.serviceType)
                _discoveredPeers.value = peersById.values.toList()
            }
        }
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                val callback = object : NsdManager.ServiceInfoCallback {
                    override fun onServiceInfoCallbackRegistrationFailed(errorCode: Int) = update(null)
                    override fun onServiceUpdated(info: NsdServiceInfo) = update(info)
                    override fun onServiceLost() = update(null)
                    override fun onServiceInfoCallbackUnregistered() = update(null)
                }
                watches[id] = {
                    live = false
                    runCatching { manager.unregisterServiceInfoCallback(callback) }
                }
                manager.registerServiceInfoCallback(service, { handler.post(it) }, callback)
            } else {
                // Older NSD returns a snapshot. Re-resolve while visible, including after DHCP changes.
                val poll = object : Runnable, NsdManager.ResolveListener {
                    override fun run() {
                        synchronized(this@NsdPeerLocator) {
                            if (!live || epoch != run) return
                            runCatching { manager.resolveService(service, this) }.onFailure { schedule(null) }
                        }
                    }
                    fun schedule(result: NsdServiceInfo?) {
                        update(result)
                        synchronized(this@NsdPeerLocator) {
                            if (live && epoch == run) handler.postDelayed(this, if (result == null) 2000L else 12000L)
                        }
                    }
                    override fun onResolveFailed(info: NsdServiceInfo, errorCode: Int) = schedule(null)
                    override fun onServiceResolved(info: NsdServiceInfo) = schedule(info)
                }
                watches[id] = { live = false; handler.removeCallbacks(poll) }
                handler.post(poll)
            }
        } catch (_: Exception) {
            watches.remove(id)?.invoke()
            forget(id)
        }
    }

    @Synchronized
    fun stopBrowsing() {
        epoch++
        watches.values.forEach { it() }
        watches.clear()
        peersById.clear()
        _discoveredPeers.value = emptyList()
        discoveryListener?.let { runCatching { nsdManager?.stopServiceDiscovery(it) } }
        discoveryListener = null
        _isBrowsing.value = false
    }
}

// MARK: - Cross-Platform X-Wing Pairing Payloads (Wire-compatible with iOS / macOS)

data class PairingOfferDTO(
    val protocolVersion: Int,
    val receiverDeviceName: String,
    val xwingPublicKeyBase64: String, // 1216 bytes
    val sessionNonceBase64: String,   // 16 bytes
    val expiresAtUnix: Long
) {
    val serviceName: String get() = "kf-pair-" + (sessionNonce ?: byteArrayOf()).take(4).toByteArray().toHexLower()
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
    val linkSecret: String,       // Base64 of 32-byte pairwise channel secret
    val lanDiscoveryKey: String,  // Base64 of 32-byte hourly-rotating discovery key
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
            linkSecret: ByteArray,
            lanDiscoveryKey: ByteArray,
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
                linkSecret = enc.encodeToString(linkSecret),
                lanDiscoveryKey = enc.encodeToString(lanDiscoveryKey),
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
    ttlSeconds: Long = 180L
) {
    private val lock = Any()
    private var seed: ByteArray?
    private var consumed: Boolean = false
    val offer: PairingOfferDTO
    val code = java.security.SecureRandom().nextInt(100_000_000).toString().padStart(8, '0')

    init {
        val kp = RustCryptoCore.generateXWingKeyPair()
        val nonce = RustCryptoCore.generateVaultID()
        val expires = (System.currentTimeMillis() / 1000L) + ttlSeconds
        seed = kp.seed.copyOf()
        Arrays.fill(kp.seed, 0)
        val enc = Base64.getEncoder()
        offer = PairingOfferDTO(
            protocolVersion = 2,
            receiverDeviceName = receiverDeviceName,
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
            require(aad.contentEquals(RustCryptoCore.buildPairingAad(offer.sessionNonce!!)))
            RustCryptoCore.openXWingHPKE(
                recipientSeed = seedCopy,
                encapsulatedKey = encapsulatedKey,
                info = ("keyfold/v2/pair-lan/" + code).toByteArray(Charsets.UTF_8),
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
    val tag: String? = null,
    val nonce: String? = null,
    val proof: String? = null,
    val spaceID: String? = null,
    val objectID: String? = null,
    val cursor: String? = null,
    val ok: Boolean? = null,
    val error: String? = null,
    val ids: List<String>? = null,
    val next: String? = null,
    val deviceName: String? = null,
    val heads: List<String>? = null,
    val locked: Boolean? = null,
    val objectDigest: String? = null,
    val objectCount: Int? = null,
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
            throw LanPeerException("无法读取另一台设备发来的数据，请确认两台设备的 Keyfold 都已更新。")
        }
        val env = gson.fromJson(String(decoded.headerJson, Charsets.UTF_8), FrameEnvelope::class.java)
            ?: throw LanPeerException("另一台设备发来的连接信息格式有误。")
        return env to decoded.payload
    }

    fun sendFrame(out: DataOutputStream, header: FrameEnvelope, payload: ByteArray = ByteArray(0)) {
        val framed = encode(header, payload)
        out.write(framed)
        out.flush()
    }

    fun receiveFrame(input: DataInputStream) = decode(receiveBody(input, 32_768))

    fun receiveSecure(input: DataInputStream, channel: LanChannel, reply: Boolean) =
        decode(channel.open(receiveBody(input, MAX_FRAME_BYTES + 28), reply))

    private fun receiveBody(input: DataInputStream, limit: Int): ByteArray {
        val lenBytes = ByteArray(4)
        input.readFully(lenBytes)
        val totalLen = ByteBuffer.wrap(lenBytes).order(ByteOrder.BIG_ENDIAN).int
        if (totalLen < 4 || totalLen > limit) {
            throw LanPeerException("收到的数据过大，已停止传输（$totalLen 字节）。")
        }
        val body = ByteArray(totalLen)
        input.readFully(body)
        return body
    }
}

internal data class PeerCheckpointReply(
    val heads: List<String>,
    val locked: Boolean,
    val objectDigest: String,
    val objectCount: Int
)

internal data class PeerCheckpointResult(
    val deviceName: String,
    val remoteHeads: List<String>,
    val remoteLocked: Boolean,
    val remoteObjectDigest: String?,
    val remoteObjectCount: Int?
)

/**
 * Real LAN direct peer server implementing authenticated LAN v3 ciphertext exchange
 * (both unlocked verified mode and locked blind-ciphertext mode) AND X-Wing HPKE pairing.
 */
internal class LanPeerSyncServer(
    private val context: Context?,
    private val advertiseName: String?,
    private val requestedPort: Int = 0,
    private val delegate: Delegate
) {
    interface Delegate {
        val sessionLock: Any
        fun identities(): List<LanIdentity>
        fun deviceName(): String
        fun listObjects(spaceId: String, after: String?): ObjectPage
        fun fetchObject(spaceId: String, objectId: String): ByteArray?
        fun receiveObject(spaceId: String, peerId: String, objectId: String, bytes: ByteArray): Boolean
        fun exchangeCheckpoint(
            spaceId: String,
            peerId: String,
            remote: List<String>,
            remoteLocked: Boolean,
            remoteDigest: String?
        ): PeerCheckpointReply
        fun activePairingSession(): EphemeralPairingSession?
        fun onPairingRejected(session: EphemeralPairingSession)
        fun onPairingReceived(payload: PairingSecretPayload, session: EphemeralPairingSession): String?
    }

    private val running = AtomicBoolean(false)
    private val slots = java.util.concurrent.Semaphore(16)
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
                    if (slots.tryAcquire()) {
                        launch { try { handleClient(client) } finally { slots.release() } }
                    } else client.close()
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

    private var advertised: String? = advertiseName

    @Synchronized fun advertise(name: String?) {
        val ctx = context ?: return
        if (!running.get() || advertised == name) return
        advertised = name
        registrationListener?.let { runCatching { nsdManager?.unregisterService(it) } }
        registrationListener = null
        if (name != null) registerNsd(ctx, name, boundPort)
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
                val (hello, data) = LanFrameCodec.receiveFrame(input)
                if (hello.op == "PAIR_INFO" || hello.op == "PAIR_SUBMIT") {
                    val (env, body) = process(hello, data)
                    LanFrameCodec.sendFrame(output, env, body)
                    return
                }
                if (hello.op != "HELLO3") return
                val tag = hello.tag ?: return
                val c = hello.nonce ?: return
                val allIdentities = delegate.identities()
                val identity = allIdentities.firstOrNull { it.contacts[tag] != null } ?: return
                val link = identity.contacts[tag] ?: return
                val nonce = Base64.getEncoder().encodeToString(RustCryptoCore.generateRootKey())
                val channel = LanChannel(link, tag, identity.tag, c, nonce)
                LanFrameCodec.sendFrame(output, FrameEnvelope("HELLO3_OK", tag = identity.tag, nonce = nonce, proof = channel.proof))
                val (req, body) = LanFrameCodec.receiveSecure(input, channel, false)
                val (env, result) = synchronized(delegate.sessionLock) {
                    val live = delegate.identities().firstOrNull {
                        it.space == identity.space && it.contacts[tag]?.key?.contentEquals(link.key) == true
                    } ?: return
                    if (req.spaceID != live.space) return
                    if (req.op !in setOf("LIST", "FETCH", "PUT", "CHECKPOINT")) return
                    if (req.objectID != null && (req.objectID.length != 64 || req.objectID.hexToBytesOrNull() == null)) return
                    process(req, body, link.deviceID)
                }
                output.write(channel.seal(LanFrameCodec.encode(env, result), true))
                output.flush()
            } catch (_: Exception) {
                // Fail closed cleanly on malformed frames or disconnects.
            }
        }
    }

    private fun process(req: FrameEnvelope, payload: ByteArray, peerId: String? = null): Pair<FrameEnvelope, ByteArray> {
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
                val accepted = delegate.receiveObject(spaceId, requireNotNull(peerId), actualHex, payload)
                if (accepted) {
                    FrameEnvelope(op = "PUT_OK", ok = true) to ByteArray(0)
                } else {
                    FrameEnvelope(op = "ERR", ok = false, error = "rejected") to ByteArray(0)
                }
            }

            "CHECKPOINT" -> {
                val spaceId = req.spaceID
                    ?: return FrameEnvelope(op = "ERR", ok = false, error = "missing_space") to ByteArray(0)
                val reply = delegate.exchangeCheckpoint(
                    spaceId,
                    requireNotNull(peerId),
                    req.heads ?: emptyList(),
                    req.locked ?: false,
                    req.objectDigest
                )
                FrameEnvelope(
                    op = "CHECKPOINT_OK",
                    ok = true,
                    deviceName = delegate.deviceName(),
                    heads = reply.heads,
                    locked = reply.locked,
                    objectDigest = reply.objectDigest,
                    objectCount = reply.objectCount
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
                    val id = delegate.onPairingReceived(opened, session) ?: throw LanPeerException("pair_failed")
                    val proof = LanIdentity.mac(Base64.getDecoder().decode(opened.linkSecret),
                        "paired/" + session.offer.sessionNonceBase64 + "/" + id)
                    FrameEnvelope(op = "PAIR_OK", tag = id, proof = Base64.getEncoder().encodeToString(proof),
                        ok = true) to ByteArray(0)
                } catch (e: Exception) {
                    delegate.onPairingRejected(session)
                    FrameEnvelope(op = "ERR", ok = false, error = "pair_failed") to ByteArray(0)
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
internal class LanPeerTransport(
    val host: String,
    val port: Int,
    val spaceId: String,
    expectedPeer: String? = null,
    private val current: (() -> LanIdentity?)? = null
) : CiphertextTransport {
    @Volatile var peerID: String? = expectedPeer
        private set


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
            val (resp, respPayload) = if (current != null) {
                val identity = current.invoke() ?: throw LanPeerException("请先解锁")
                require(identity.space == spaceId)
                val c = Base64.getEncoder().encodeToString(RustCryptoCore.generateRootKey())
                LanFrameCodec.sendFrame(out, FrameEnvelope("HELLO3", tag = identity.tag, nonce = c))
                val ack = LanFrameCodec.receiveFrame(input).first
                if (ack.op != "HELLO3_OK") throw LanPeerException("无法核验对端，请确认双方已完成配对")
                val tag = ack.tag ?: throw LanPeerException("设备未配对")
                val link = identity.contacts[tag] ?: throw LanPeerException("设备未配对")
                val channel = LanChannel(link, identity.tag, tag, c, requireNotNull(ack.nonce))
                if (!channel.verify(ack.proof) || (peerID != null && peerID != link.deviceID) ||
                    current.invoke()?.contacts?.get(tag)?.key?.contentEquals(link.key) != true) {
                    throw LanPeerException("设备身份校验失败，已停止同步")
                }
                peerID = link.deviceID
                out.write(channel.seal(LanFrameCodec.encode(env, payload), false))
                out.flush()
                LanFrameCodec.receiveSecure(input, channel, true).also {
                    require(it.first.op == env.op + "_OK")
                    if (current.invoke()?.contacts?.get(tag)?.key?.contentEquals(link.key) != true) {
                        throw LanPeerException("同步期间已锁定或切换身份")
                    }
                }
            } else {
                require(env.op == "PAIR_INFO" || env.op == "PAIR_SUBMIT")
                LanFrameCodec.sendFrame(out, env, payload)
                LanFrameCodec.receiveFrame(input)
            }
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

    suspend fun exchangeCheckpoint(
        localHeads: List<String>,
        localLocked: Boolean = false,
        localObjectDigest: String? = null
    ): PeerCheckpointResult {
        val (resp, _) = request(
            FrameEnvelope(
                op = "CHECKPOINT",
                spaceID = spaceId,
                heads = localHeads,
                locked = localLocked,
                objectDigest = localObjectDigest
            )
        )
        return PeerCheckpointResult(
            deviceName = resp.deviceName ?: "可信设备",
            remoteHeads = resp.heads ?: emptyList(),
            remoteLocked = resp.locked ?: false,
            remoteObjectDigest = resp.objectDigest,
            remoteObjectCount = resp.objectCount
        )
    }

    suspend fun fetchPairingOffer(): PairingOfferDTO {
        val (resp, _) = request(FrameEnvelope(op = "PAIR_INFO"))
        return resp.pairingOffer ?: throw LanPeerException("对端尚未开启当面配对接收窗口")
    }

    suspend fun submitPairingPayload(
        encapsulatedKey: ByteArray,
        aad: ByteArray,
        ciphertext: ByteArray, linkSecret: ByteArray, offer: PairingOfferDTO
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
        val id = resp.tag
        if (resp.op != "PAIR_OK" || id == null || !LanIdentity.validID(id) ||
            !LanIdentity.verify(resp.proof, linkSecret, "paired/" + offer.sessionNonceBase64 + "/" + id)) {
            throw LanPeerException("配对确认失败，请在另一台设备上重新开启接收")
        }
        return id
    }
}
