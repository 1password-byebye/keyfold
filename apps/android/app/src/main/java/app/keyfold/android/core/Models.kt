package app.keyfold.android.core

import com.google.gson.annotations.SerializedName
import java.net.URI
import java.util.Arrays
import java.util.Base64
import java.util.UUID

sealed class HonestSyncState {
    data object LocalOnly : HonestSyncState()
    data class Queued(val count: Int) : HonestSyncState()
    data class P2pVerified(val peerName: String, val verifiedAtMs: Long) : HonestSyncState()
    data class PeerDeliveredPendingUnlock(val peerName: String, val deliveredAtMs: Long) : HonestSyncState()
    data class HubUnverified(val endpointHost: String, val pendingUploads: Int, val lastSyncAtMs: Long?) : HonestSyncState()
    data class HubOffline(val endpointHost: String, val pendingUploads: Int) : HonestSyncState()
    data class ConcurrentConflict(val branchCount: Int, val itemTitle: String) : HonestSyncState()
    data class HistoryGapPaused(val missingParentShortHex: String) : HonestSyncState()
}

enum class IdentityGlyph(val label: String, val raw: String) {
    USER("个人", "user"),
    WORK("工作", "work"),
    HOUSE("家庭", "house"),
    SHIELD("盾牌", "shield"),
    STAR("星标", "star");

    companion object {
        fun fromRaw(raw: String): IdentityGlyph = entries.firstOrNull { it.raw == raw } ?: USER
    }
}

enum class VaultIcon(val raw: String) {
    @SerializedName("lock") LOCK("lock"),
    @SerializedName("user") USER("user"),
    @SerializedName("work") WORK("work"),
    @SerializedName("house") HOUSE("house"),
    @SerializedName("server") SERVER("server"),
    @SerializedName("creditCard") CREDIT_CARD("creditCard"),
    @SerializedName("shield") SHIELD("shield"),
    @SerializedName("star") STAR("star"),
    @SerializedName("folder") FOLDER("folder");

    companion object {
        fun fromRaw(raw: String?): VaultIcon = entries.firstOrNull { it.raw == raw } ?: LOCK
    }
}

enum class VaultColor(val raw: String, val hex: Long) {
    @SerializedName("indigo") INDIGO("indigo", 0xFF3157EB),
    @SerializedName("emerald") EMERALD("emerald", 0xFF10B981),
    @SerializedName("amber") AMBER("amber", 0xFFF59E0B),
    @SerializedName("rose") ROSE("rose", 0xFFF43F5E),
    @SerializedName("violet") VIOLET("violet", 0xFF8B5CF6),
    @SerializedName("teal") TEAL("teal", 0xFF14B8A6),
    @SerializedName("slate") SLATE("slate", 0xFF64748B);

    companion object {
        fun fromRaw(raw: String?): VaultColor = entries.firstOrNull { it.raw == raw } ?: INDIGO
    }
}

sealed class VaultDeleteStrategy {
    data class MoveItems(val targetVaultId: String) : VaultDeleteStrategy()
    data object DeleteItems : VaultDeleteStrategy()
}

/**
 * Encrypted, DAG-synced vault container belonging to an account (`IdentityProfile`).
 * Persisted as a standard `KFR1` sealed record (`"recordType": "vault"`).
 */
data class VaultRecord(
    val recordType: String = "vault",
    val id: String = UUID.randomUUID().toString().lowercase(),
    val name: String,
    val icon: VaultIcon = VaultIcon.LOCK,
    val color: VaultColor = VaultColor.INDIGO,
    val notes: String = "",
    val isDefault: Boolean = false,
    val isDeleted: Boolean = false,
    val createdAtMs: Long = System.currentTimeMillis(),
    val updatedAtMs: Long = System.currentTimeMillis(),
    val revisionIDBase64: String,
    val objectIDHex: String = "",
    val authorDeviceName: String = "Android",
    val keyGeneration: Int = 1,
    @Transient val headRevisionIDs: List<ByteArray> = emptyList()
) {
    val revisionID: ByteArray get() = Base64.getDecoder().decode(revisionIDBase64)

    @Suppress("USELESS_ELVIS")
    fun normalized(): VaultRecord = copy(
        recordType = "vault",
        id = (id ?: "").lowercase(),
        name = name ?: "",
        icon = icon ?: VaultIcon.LOCK,
        color = color ?: VaultColor.INDIGO,
        notes = notes ?: "",
        revisionIDBase64 = revisionIDBase64 ?: "",
        objectIDHex = objectIDHex ?: "",
        authorDeviceName = authorDeviceName ?: "Android",
        headRevisionIDs = headRevisionIDs ?: emptyList()
    )
}

data class TrustedPeer(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val deviceIDHex: String,
    val lastVerifiedAtMs: Long? = null,
    val lastCiphertextDeliveredAtMs: Long? = null,
    val pendingVersions: Int = 0
)

data class SynologyHubConfig(
    val endpointURL: String,
    val tlsFingerprint: String,
    val deviceAuthPublicKeyFingerprint: String,
    val authToken: String = "keyfold-dev-token",
    val isApprovedByDSM: Boolean = false,
    val isSimulatedOffline: Boolean = false,
    val lastSyncedAtMs: Long? = null
) {
    val hostDisplay: String
        get() = try {
            val u = URI(endpointURL)
            if (u.port > 0) "${u.host}:${u.port}" else (u.host ?: endpointURL)
        } catch (_: Exception) {
            endpointURL
        }
}

data class IdentityProfile(
    val id: String = UUID.randomUUID().toString(),
    val vaultIDBase64: String,
    val displayName: String,
    val glyph: IdentityGlyph = IdentityGlyph.USER,
    val keyGeneration: Int = 1,
    val localDeviceIDBase64: String,
    val createdAtMs: Long = System.currentTimeMillis(),
    val trustedPeers: List<TrustedPeer> = emptyList(),
    val synologyHub: SynologyHubConfig? = null,
    val lastPeerVerifiedAtMs: Long? = null,
    val lastPeerDeliveredAtMs: Long? = null,
    val pendingPeerCount: Int = 0,
    val pendingHubCount: Int = 0,
    val hasConflict: Boolean = false,
    val conflictItemTitle: String? = null,
    val missingParentHex: String? = null,
    @SerializedName("syncWhileLocked") val syncWhileLockedRaw: Boolean? = true,
    val unverifiedLockedObjectCount: Int = 0,
    val defaultAccountIDs: Map<String, String> = emptyMap(),
    @Transient internal val lanDiscoveryKey: String? = null,
    @Transient internal val lanLinks: Map<String, String>? = null,
    internal val sealedLocalSettings: String? = null
) {
    val syncWhileLocked: Boolean get() = syncWhileLockedRaw != false
    val vaultID: ByteArray get() = Base64.getDecoder().decode(vaultIDBase64)
    val localDeviceID: ByteArray get() = Base64.getDecoder().decode(localDeviceIDBase64)
    val spaceIDString: String get() = "sp_" + vaultID.toHexLower()
    val shortSpaceID: String
        get() {
            val full = spaceIDString
            return if (full.length > 14) "${full.take(9)}…${full.takeLast(4)}" else full
        }
    val totalQueueCount: Int get() = maxOf(pendingPeerCount, pendingHubCount)

    val honestSyncState: HonestSyncState
        get() {
            missingParentHex?.let { return HonestSyncState.HistoryGapPaused(it) }
            if (hasConflict) {
                return HonestSyncState.ConcurrentConflict(2, conflictItemTitle ?: "账号")
            }
            synologyHub?.let { hub ->
                if (hub.isApprovedByDSM && hub.isSimulatedOffline) {
                    return HonestSyncState.HubOffline(hub.hostDisplay, pendingHubCount)
                }
            }
            if (totalQueueCount > 0 && (trustedPeers.isNotEmpty() || synologyHub?.isApprovedByDSM == true)) {
                return HonestSyncState.Queued(totalQueueCount)
            }
            val verifiedPeer = lastPeerVerifiedAtMs?.let { ts ->
                trustedPeers.firstOrNull { it.lastVerifiedAtMs == ts }?.let { it to ts }
            }
            val deliveredPeer = lastPeerDeliveredAtMs?.let { ts ->
                trustedPeers.firstOrNull { it.lastCiphertextDeliveredAtMs == ts }?.let { it to ts }
            }
            if (verifiedPeer != null && (deliveredPeer == null || verifiedPeer.second >= deliveredPeer.second)) {
                val hub = synologyHub
                if (hub != null && hub.lastSyncedAtMs != null && hub.lastSyncedAtMs > verifiedPeer.second) {
                    return HonestSyncState.HubUnverified(hub.hostDisplay, pendingHubCount, hub.lastSyncedAtMs)
                }
                return HonestSyncState.P2pVerified(verifiedPeer.first.name, verifiedPeer.second)
            }
            if (deliveredPeer != null) {
                val hub = synologyHub
                if (hub != null && hub.lastSyncedAtMs != null && hub.lastSyncedAtMs > deliveredPeer.second) {
                    return HonestSyncState.HubUnverified(hub.hostDisplay, pendingHubCount, hub.lastSyncedAtMs)
                }
                return HonestSyncState.PeerDeliveredPendingUnlock(deliveredPeer.first.name, deliveredPeer.second)
            }
            synologyHub?.let { hub ->
                if (hub.isApprovedByDSM) {
                    return HonestSyncState.HubUnverified(hub.hostDisplay, pendingHubCount, hub.lastSyncedAtMs)
                }
            }
            return HonestSyncState.LocalOnly
        }
}

enum class ExtraFieldType(val title: String, val isSecret: Boolean) {
    @SerializedName(value = "question", alternate = ["QUESTION"])
    QUESTION("安全问题", true),
    @SerializedName(value = "password", alternate = ["PASSWORD"])
    PASSWORD("密码", true),
    @SerializedName(value = "otp", alternate = ["OTP"])
    OTP("一次性密码", false),
    @SerializedName(value = "text", alternate = ["TEXT"])
    TEXT("文本", false),
    @SerializedName(value = "url", alternate = ["URL"])
    URL("网址 (URL)", false),
    @SerializedName(value = "email", alternate = ["EMAIL"])
    EMAIL("电子邮件", false),
    @SerializedName(value = "tel", alternate = ["TEL"])
    TEL("电话", false),
    @SerializedName(value = "address", alternate = ["ADDRESS"])
    ADDRESS("地址", false);

    val defaultLabel: String
        get() = when (this) {
            QUESTION -> ""
            URL -> "网址"
            else -> title
        }

    val copyActionTitle: String
        get() = if (this == QUESTION) "答案" else title
}

data class ExtraField(
    val id: String = UUID.randomUUID().toString(),
    val type: ExtraFieldType,
    val label: String,
    val value: String = "",
    val region: String = "",
    val postal: String = ""
) {
    val displayPreview: String
        get() = when {
            type.isSecret -> "••••••••••"
            type == ExtraFieldType.OTP -> if (value.isBlank()) "未设置" else "已设置"
            type == ExtraFieldType.ADDRESS -> listOf(region, value, postal)
                .map { it.trim() }
                .filter { it.isNotEmpty() }
                .joinToString(" ")
            else -> value
        }
}

data class FieldSection(
    val id: String = UUID.randomUUID().toString(),
    val name: String = "",
    val fields: List<ExtraField> = emptyList()
) {
    val isUngrouped: Boolean get() = name.trim().isEmpty()
}

enum class VaultItemKind(
    val raw: String,
    val title: String,
    val shortTitle: String,
    val usernameLabel: String,
    val passwordLabel: String
) {
    @SerializedName("login")
    LOGIN("login", "网站登录", "登录", "用户名", "密码"),
    @SerializedName("apiCredential")
    API_CREDENTIAL("apiCredential", "API 密钥 / AK-SK", "API·AK", "Access Key ID (AK)", "Secret Key (SK) / Token"),
    @SerializedName("server")
    SERVER("server", "服务器 / SSH", "服务器", "SSH 用户名", "登录密码 / 私钥口令"),
    @SerializedName("database")
    DATABASE("database", "数据库", "数据库", "数据库用户名", "数据库密码"),
    @SerializedName("secureNote")
    SECURE_NOTE("secureNote", "安全笔记 / 密钥", "笔记", "标识 / 标签", "关联口令（可选）");

    companion object {
        fun fromRaw(raw: String?): VaultItemKind = entries.firstOrNull { it.raw == raw } ?: LOGIN
    }
}

data class DevCredentialMeta(
    val provider: String = "",
    val endpoint: String = "",
    val envPrefix: String = "",
    val expiresAt: String = "",
    val scope: String = "",
    val host: String = "",
    val port: String = "",
    val sshPrivateKey: String = "",
    val sshPublicKey: String = "",
    val jumpHost: String = "",
    val dbEngine: String = "",
    val databaseName: String = "",
    val sslMode: String = "",
    val noteFormat: String = ""
) {
    @Suppress("USELESS_ELVIS")
    fun safe(): DevCredentialMeta = DevCredentialMeta(
        provider = provider ?: "",
        endpoint = endpoint ?: "",
        envPrefix = envPrefix ?: "",
        expiresAt = expiresAt ?: "",
        scope = scope ?: "",
        host = host ?: "",
        port = port ?: "",
        sshPrivateKey = sshPrivateKey ?: "",
        sshPublicKey = sshPublicKey ?: "",
        jumpHost = jumpHost ?: "",
        dbEngine = dbEngine ?: "",
        databaseName = databaseName ?: "",
        sslMode = sslMode ?: "",
        noteFormat = noteFormat ?: ""
    )

    val formattedServerAddress: String
        get() {
            val ep = RustCryptoCore.resolveDevEndpoint(host, port)
            if (ep.host.isEmpty()) return ""
            if (ep.port.isEmpty() || ep.port == "22") return ep.host
            return "${ep.uriHost}:${ep.port}"
        }

    fun applyingServerAddress(raw: String, currentUsername: String): Pair<DevCredentialMeta, String> {
        var resolvedUser = currentUsername.trim()
        var s = raw.trim()
        if (s.lowercase().startsWith("ssh://")) s = s.substring(6)
        val slashIdx = s.indexOf('/')
        if (slashIdx >= 0) s = s.substring(0, slashIdx)
        val atIdx = s.lastIndexOf('@')
        if (atIdx >= 0) {
            val u = s.substring(0, atIdx).trim()
            if (resolvedUser.isEmpty() && u.isNotEmpty()) resolvedUser = u
            s = s.substring(atIdx + 1)
        }
        val (h, p) = splitHostPort(s)
        val updated = safe().copy(
            host = h,
            port = if (h.isEmpty()) "" else p.ifEmpty { "22" }
        )
        return updated to resolvedUser
    }

    val resolvedDevEndpoint: ResolvedDevEndpoint
        get() = RustCryptoCore.resolveDevEndpoint(host, port, jumpHost, dbEngine, databaseName)

    val formattedDatabaseAddress: String
        get() {
            val ep = resolvedDevEndpoint
            if (ep.uriHost.isEmpty()) return ""
            val db = ep.databaseName
            val hostPart = if (ep.port.isEmpty()) ep.uriHost else "${ep.uriHost}:${ep.port}"
            return if (db.isEmpty()) hostPart else "$hostPart/$db"
        }

    fun applyingDatabaseAddress(
        raw: String,
        selectedEngine: String = "",
        currentUsername: String,
        currentPassword: String
    ): Triple<DevCredentialMeta, String, String> {
        var copy = safe()
        var engine = selectedEngine.trim().ifEmpty { copy.dbEngine.trim() }
        var resolvedUser = currentUsername.trim()
        var resolvedPass = currentPassword
        var s = raw.trim()

        val schemeIdx = s.indexOf("://")
        if (schemeIdx >= 0) {
            val scheme = s.substring(0, schemeIdx).lowercase()
            when {
                scheme.startsWith("postgres") -> engine = "PostgreSQL"
                scheme.startsWith("mysql") || scheme.startsWith("maria") -> engine = "MySQL"
                scheme.startsWith("redis") -> {
                    engine = "Redis"
                    if (scheme == "rediss" && copy.sslMode.isEmpty()) {
                        copy = copy.copy(sslMode = "require")
                    }
                }
                scheme.startsWith("mongo") -> engine = "MongoDB"
            }
            s = s.substring(schemeIdx + 3)
        }

        val qIdx = s.indexOf('?')
        if (qIdx >= 0) {
            val query = s.substring(qIdx + 1)
            s = s.substring(0, qIdx)
            for (pair in query.split('&')) {
                val eqIdx = pair.indexOf('=')
                if (eqIdx <= 0) continue
                val k = pair.substring(0, eqIdx).lowercase()
                val v = percentDecode(pair.substring(eqIdx + 1))
                if (k == "sslmode" && v.isNotEmpty()) {
                    copy = copy.copy(sslMode = v)
                } else if ((k == "ssl" || k == "tls") && (v.equals("true", true) || v == "1") && copy.sslMode.isEmpty()) {
                    copy = copy.copy(sslMode = "require")
                }
            }
        }

        var dbName = ""
        val slashIdx = s.indexOf('/')
        if (slashIdx >= 0) {
            dbName = s.substring(slashIdx + 1).trim().trim('/')
            s = s.substring(0, slashIdx)
        }

        val atIdx = s.lastIndexOf('@')
        if (atIdx >= 0) {
            val userInfo = s.substring(0, atIdx)
            s = s.substring(atIdx + 1)
            val colonIdx = userInfo.indexOf(':')
            if (colonIdx >= 0) {
                val u = percentDecode(userInfo.substring(0, colonIdx))
                val pw = percentDecode(userInfo.substring(colonIdx + 1))
                if (resolvedUser.isEmpty() && u.isNotEmpty()) resolvedUser = u
                if (resolvedPass.isEmpty() && pw.isNotEmpty()) resolvedPass = pw
            } else {
                val u = percentDecode(userInfo)
                if (resolvedUser.isEmpty() && u.isNotEmpty()) resolvedUser = u
            }
        }

        val (h, p) = splitHostPort(s)
        if (engine.isEmpty()) {
            engine = when (p) {
                "3306" -> "MySQL"
                "6379" -> "Redis"
                "27017" -> "MongoDB"
                "5432" -> "PostgreSQL"
                else -> ""
            }
        }
        val finalPort = when {
            h.isEmpty() -> ""
            p.isNotEmpty() -> p
            engine.isNotEmpty() -> defaultPortForDbEngine(engine)
            else -> ""
        }
        copy = copy.copy(
            dbEngine = engine,
            host = h,
            port = finalPort,
            databaseName = dbName
        )
        return Triple(copy, resolvedUser, resolvedPass)
    }

    companion object {
        fun defaultPortForDbEngine(engine: String): String {
            val lower = engine.trim().lowercase()
            return when {
                lower.contains("mysql") || lower.contains("maria") -> "3306"
                lower.contains("redis") -> "6379"
                lower.contains("mongo") -> "27017"
                else -> "5432"
            }
        }

        private fun splitHostPort(raw: String): Pair<String, String> {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) return "" to ""
            if (trimmed.startsWith("[")) {
                val closeIdx = trimmed.indexOf(']')
                if (closeIdx > 0) {
                    val h = trimmed.substring(1, closeIdx)
                    val after = trimmed.substring(closeIdx + 1)
                    if (after.startsWith(":")) {
                        val p = after.substring(1)
                        if (p.isNotEmpty() && p.length <= 5 && p.all { it in '0'..'9' }) {
                            return h to p
                        }
                    }
                    return h to ""
                }
            }
            if (trimmed.count { it == ':' } == 1) {
                val colonIdx = trimmed.lastIndexOf(':')
                val h = trimmed.substring(0, colonIdx).trim()
                val p = trimmed.substring(colonIdx + 1).trim()
                if (p.isNotEmpty() && p.length <= 5 && p.all { it in '0'..'9' }) {
                    return h to p
                }
            }
            return trimmed to ""
        }

        private fun percentDecode(input: String): String {
            if (!input.contains('%')) return input
            val bytes = ArrayList<Byte>(input.length)
            var i = 0
            while (i < input.length) {
                if (input[i] == '%' && i + 2 < input.length) {
                    val hex = input.substring(i + 1, i + 3).toIntOrNull(16)
                    if (hex != null) {
                        bytes.add(hex.toByte())
                        i += 3
                        continue
                    }
                }
                for (b in input[i].toString().toByteArray(Charsets.UTF_8)) {
                    bytes.add(b)
                }
                i++
            }
            return String(bytes.toByteArray(), Charsets.UTF_8)
        }
    }
}

/**
 * Synced WebAuthn / FIDO2 Passkey stored inside a `LoginItem` (1Password-compatible model:
 * a login item may contain a passkey alone with no password, or passkey + password + TOTP).
 * Private key bytes are encrypted inside the KFR1 record and redacted in `toString()`.
 */
data class PasskeyRecord(
    val credentialId: String,
    val rpId: String,
    val rpName: String = "",
    val userHandle: String = "",
    val userName: String = "",
    val userDisplayName: String = "",
    val privateKeyPkcs8: String,
    val coseAlgorithm: Int = -7,
    val createdAtMs: Long = System.currentTimeMillis(),
    val lastUsedAtMs: Long = System.currentTimeMillis(),
    val origin: String = "",
    val hmacSecret: String = ""
) {
    @Suppress("USELESS_ELVIS")
    fun safe(): PasskeyRecord {
        val normRp = (rpId ?: "").trim().lowercase()
        val rawOrigin = (origin ?: "").trim()
        return copy(
            credentialId = (credentialId ?: "").trim(),
            rpId = normRp,
            rpName = rpName ?: "",
            userHandle = (userHandle ?: "").trim(),
            userName = userName ?: "",
            userDisplayName = userDisplayName ?: "",
            privateKeyPkcs8 = (privateKeyPkcs8 ?: "").trim(),
            coseAlgorithm = if (coseAlgorithm == 0) -7 else coseAlgorithm,
            origin = rawOrigin.ifEmpty { if (normRp.isNotEmpty()) "https://$normRp" else "" },
            hmacSecret = hmacSecret ?: ""
        )
    }

    val displayAccountLabel: String
        get() = userName.ifBlank { userDisplayName.ifBlank { rpId } }

    override fun toString(): String =
        "PasskeyRecord(rpId=$rpId, user=$userName, credId=${credentialId.take(8)}..., key=[REDACTED])"
}

data class LoginItem(
    val recordType: String = "item",
    val id: String = UUID.randomUUID().toString().lowercase(),
    val vaultId: String = "",
    val isDeleted: Boolean = false,
    val deletedAtMs: Long? = null,
    val isPermanentlyDeleted: Boolean = false,
    val isArchived: Boolean = false,
    val archivedAtMs: Long? = null,
    val itemKind: VaultItemKind? = VaultItemKind.LOGIN,
    val title: String,
    val domains: List<String> = emptyList(),
    val username: String,
    val password: String,
    val notes: String = "",
    val devMeta: DevCredentialMeta? = DevCredentialMeta(),
    val isFavorite: Boolean = false,
    val sections: List<FieldSection> = listOf(FieldSection(name = "", fields = emptyList())),
    val passkeys: List<PasskeyRecord>? = emptyList(),
    val updatedAtMs: Long = System.currentTimeMillis(),
    val lastUsedAtMs: Long = System.currentTimeMillis(),
    val revisionIDBase64: String,
    val objectIDHex: String = "",
    val authorDeviceName: String = "Android",
    val keyGeneration: Int = 1,
    val dualSignatureVerified: Boolean = true,
    @Transient val headRevisionIDsBase64: List<String> = emptyList()
) {
    companion object {
        const val RECENTLY_DELETED_RETENTION_DAYS = 30
        const val RECENTLY_DELETED_RETENTION_MS = RECENTLY_DELETED_RETENTION_DAYS * 24L * 60L * 60L * 1000L
    }

    val resolvedItemKind: VaultItemKind get() = itemKind ?: VaultItemKind.LOGIN
    val resolvedDevMeta: DevCredentialMeta get() = (devMeta ?: DevCredentialMeta()).safe()
    @Suppress("USELESS_ELVIS")
    val resolvedDomains: List<String> get() = (domains ?: emptyList()).map { it.trim().lowercase() }.filter { it.isNotEmpty() }.distinct()
    val domain: String get() = resolvedDomains.firstOrNull() ?: ""
    @Suppress("USELESS_ELVIS")
    val resolvedPasskeys: List<PasskeyRecord> get() = (passkeys ?: emptyList()).map { it.safe() }
    val hasPasskeys: Boolean get() = resolvedItemKind == VaultItemKind.LOGIN && resolvedPasskeys.isNotEmpty()
    val isPasskeyOnly: Boolean get() = hasPasskeys && password.isEmpty()

    fun isExpiredInRecentlyDeleted(nowMs: Long = System.currentTimeMillis()): Boolean {
        if (!isDeleted || isPermanentlyDeleted) return false
        val deletedAt = deletedAtMs ?: return false
        return (nowMs - deletedAt) >= RECENTLY_DELETED_RETENTION_MS
    }

    fun daysRemainingInRecentlyDeleted(nowMs: Long = System.currentTimeMillis()): Int {
        val deletedAt = deletedAtMs ?: return 0
        val remaining = RECENTLY_DELETED_RETENTION_MS - (nowMs - deletedAt)
        if (remaining <= 0L) return 0
        val dayMs = 24L * 60L * 60L * 1000L
        val days = ((remaining + dayMs - 1L) / dayMs).toInt()
        return days.coerceIn(1, RECENTLY_DELETED_RETENTION_DAYS)
    }

    @Suppress("USELESS_ELVIS")
    fun headRevisionBytes(): List<ByteArray> {
        val raw = headRevisionIDsBase64 ?: emptyList()
        if (raw.isEmpty()) return listOf(revisionID)
        val dec = Base64.getDecoder()
        return raw.mapNotNull { runCatching { dec.decode(it) }.getOrNull() }.ifEmpty { listOf(revisionID) }
    }

    @Suppress("USELESS_ELVIS")
    fun normalized(): LoginItem = copy(
        recordType = "item",
        id = id.lowercase(),
        vaultId = (vaultId ?: "").lowercase(),
        itemKind = resolvedItemKind,
        domains = resolvedDomains,
        username = username ?: "",
        password = password ?: "",
        notes = notes ?: "",
        devMeta = resolvedDevMeta,
        sections = sections ?: listOf(FieldSection(name = "", fields = emptyList())),
        passkeys = resolvedPasskeys,
        objectIDHex = objectIDHex ?: "",
        authorDeviceName = authorDeviceName ?: "Android",
        headRevisionIDsBase64 = headRevisionIDsBase64 ?: emptyList()
    )

    val groupKey: String
        get() = if (resolvedItemKind == VaultItemKind.LOGIN) {
            when {
                domain.isNotEmpty() -> DomainDirectory.registrableDomain(domain)
                resolvedPasskeys.isNotEmpty() && resolvedPasskeys.first().rpId.isNotEmpty() ->
                    DomainDirectory.registrableDomain(resolvedPasskeys.first().rpId)
                else -> "item:$id"
            }
        } else {
            "item:$id"
        }

    fun matchRank(targetHost: String): Int? {
        if (resolvedItemKind != VaultItemKind.LOGIN) return null
        return DomainDirectory.matchRank(resolvedDomains, targetHost)
    }

    fun matchesDomain(targetHost: String): Boolean = matchRank(targetHost) != null

    val displayDomainsSummary: String
        get() {
            val list = resolvedDomains
            if (list.isEmpty()) return ""
            return if (list.size > 1) "${list[0]} +${list.size - 1}" else list[0]
        }

    val subtitleText: String
        get() {
            val m = resolvedDevMeta
            return when (resolvedItemKind) {
                // Usernames are optional; fall back to the domains so the row is never blank.
                VaultItemKind.LOGIN -> username.ifBlank { displayDomainsSummary }
                VaultItemKind.API_CREDENTIAL -> {
                    val parts = listOf(m.provider, username, m.endpoint).map { it.trim() }.filter { it.isNotEmpty() }
                    if (parts.isEmpty()) "API / AK-SK" else parts.take(2).joinToString(" · ")
                }
                VaultItemKind.SERVER -> {
                    val rawHost = m.host.ifBlank { domain }
                    val ep = RustCryptoCore.resolveDevEndpoint(rawHost, m.port)
                    val addr = if (ep.port.isEmpty() || ep.port == "22") ep.host else "${ep.uriHost}:${ep.port}"
                    if (username.isBlank()) addr else "$username@$addr"
                }
                VaultItemKind.DATABASE -> {
                    val ep = m.resolvedDevEndpoint
                    val eng = ep.dbEngine
                    val host = ep.host.ifEmpty { m.host }
                    val target = if (ep.databaseName.isEmpty()) host else "$host/${ep.databaseName}"
                    if (eng.isEmpty()) target else "$eng · $target"
                }
                VaultItemKind.SECURE_NOTE -> {
                    val fmt = m.noteFormat.trim()
                    if (fmt.isNotEmpty() && !fmt.equals("text", ignoreCase = true)) {
                        "安全笔记 · ${fmt.uppercase()}"
                    } else {
                        "安全笔记"
                    }
                }
            }
        }

    val quickCopySnippet: Pair<String, String>?
        get() {
            val m = resolvedDevMeta
            return when (resolvedItemKind) {
                VaultItemKind.LOGIN -> null
                VaultItemKind.API_CREDENTIAL -> {
                    val p = m.envPrefix.trim().uppercase().ifEmpty { "API" }
                    when {
                        username.isNotBlank() -> {
                            val lines = mutableListOf(
                                "export ${p}_ACCESS_KEY_ID='$username'",
                                "export ${p}_SECRET_ACCESS_KEY='$password'"
                            )
                            if (m.endpoint.isNotBlank()) {
                                lines.add("export ${p}_REGION='${m.endpoint.trim()}'")
                            }
                            "复制 export 环境变量" to lines.joinToString("\n")
                        }
                        password.isNotBlank() -> "复制 export API_KEY" to "export ${p}_API_KEY='$password'"
                        else -> null
                    }
                }
                VaultItemKind.SERVER -> {
                    if (m.host.isBlank()) return null
                    val ep = RustCryptoCore.resolveDevEndpoint(m.host, m.port, m.jumpHost)
                    val host = ep.host
                    if (host.isEmpty()) return null
                    val user = username.trim().ifEmpty { "root" }
                    val port = ep.port
                    val portArg = if (port.isNotEmpty() && port != "22") " -p $port" else ""
                    val jumpArg = if (ep.jumpHost.isNotEmpty()) " -J ${ep.jumpHost}" else ""
                    "复制 SSH 连接命令" to "ssh$jumpArg $user@$host$portArg"
                }
                VaultItemKind.DATABASE -> {
                    if (m.host.isBlank()) return null
                    val ep = m.resolvedDevEndpoint
                    val host = ep.uriHost
                    if (host.isEmpty()) return null
                    val eng = ep.dbEngine.lowercase()
                    val port = ep.port
                    val db = ep.databaseName
                    when {
                        eng.contains("redis") -> {
                            val p = port.ifEmpty { "6379" }
                            val auth = if (password.isEmpty()) "" else ":$password@"
                            "复制 Redis DSN" to "redis://$auth$host:$p/${db.ifEmpty { "0" }}"
                        }
                        eng.contains("mongo") -> {
                            val p = port.ifEmpty { "27017" }
                            "复制 MongoDB URI" to "mongodb://$username:$password@$host:$p/$db"
                        }
                        eng.contains("mysql") || eng.contains("maria") -> {
                            val p = port.ifEmpty { "3306" }
                            "复制 MySQL DSN" to "mysql://$username:$password@$host:$p/$db"
                        }
                        else -> {
                            val p = port.ifEmpty { "5432" }
                            val ssl = if (m.sslMode.isBlank()) "" else "?sslmode=${m.sslMode.trim()}"
                            "复制 PostgreSQL DSN" to "postgresql://$username:$password@$host:$p/$db$ssl"
                        }
                    }
                }
                VaultItemKind.SECURE_NOTE -> if (notes.isBlank()) null else ("复制加密笔记正文" to notes)
            }
        }

    val revisionID: ByteArray get() = Base64.getDecoder().decode(revisionIDBase64)
    val shortRevisionHex: String get() = "rev_" + revisionID.take(4).toByteArray().toHexLower()

    val primaryOTPField: ExtraField?
        get() = sections.flatMap { it.fields }.firstOrNull { it.type == ExtraFieldType.OTP && it.value.isNotBlank() }

    val hasExtendedFields: Boolean
        get() = sections.any { sec -> !sec.isUngrouped || sec.fields.any { it.type != ExtraFieldType.OTP } }
}

data class PlatformGroup(
    val domain: String,
    val accounts: List<LoginItem>
) {
    val primaryAccount: LoginItem get() = accounts.first()
    val itemKind: VaultItemKind get() = primaryAccount.resolvedItemKind
    val title: String get() = primaryAccount.title
    val isFavorite: Boolean get() = accounts.any { it.isFavorite }
    val isMultiAccount: Boolean get() = itemKind == VaultItemKind.LOGIN && accounts.size > 1
    val mostRecentUseMs: Long get() = accounts.maxOfOrNull { it.lastUsedAtMs } ?: primaryAccount.updatedAtMs
    val allDomains: List<String> get() = accounts.flatMap { it.resolvedDomains }.distinct()
    val displayDomain: String
        get() {
            val all = allDomains
            return when {
                all.isEmpty() -> primaryAccount.domain
                all.size > 1 -> "${all[0]} +${all.size - 1}"
                else -> all[0]
            }
        }
}

data class ConflictBranch(
    val id: String,
    val itemTitle: String,
    val domain: String,
    val branches: List<LoginItem>
)

enum class SyncChannelKind { PEER_DIRECT, SYNOLOGY_HUB }

data class SyncRunSummary(
    val channel: SyncChannelKind,
    val uploadedCount: Int,
    val downloadedCount: Int,
    val skippedCount: Int,
    val conflictCount: Int,
    val missingParentHex: String?,
    val checkpointVerified: Boolean,
    val peerLockedDelivered: Boolean = false,
    val logLines: List<String>
)

data class SyncPersistenceState(
    val uploadedPeerObjectIDs: MutableSet<String> = mutableSetOf(),
    val uploadedHubObjectIDs: MutableSet<String> = mutableSetOf(),
    val lastVerifiedHeadHexes: List<String> = emptyList()
)

enum class VaultSortOrder(val label: String, val shortLabel: String) {
    RECENT("最近使用", "最近使用"),
    ALPHABETICAL("按名称排列", "名称")
}

class VaultActionException(val kind: Kind, override val message: String) : Exception(message) {
    enum class Kind {
        LOCKED,
        EMPTY_REQUIRED_FIELDS,
        INVALID_DOMAIN,
        DUPLICATE_USERNAME,
        DUPLICATE_IDENTITY_NAME,
        WRONG_CURRENT_PASSWORD,
        EMPTY_VAULT_NAME,
        DUPLICATE_VAULT_NAME,
        CANNOT_DELETE_LAST_VAULT,
        INVALID_TARGET_VAULT,
        VAULT_NOT_FOUND,
        SHARED_STORAGE_INCOMPLETE,
        MISSING_PASSKEY_PRIVATE_KEY,
        CONCURRENT_MODIFICATION,
        /** A migration import has the vault to itself; the write was refused (`migrate.busy`). */
        IMPORT_IN_PROGRESS
    }
}

data class CreatedIdentityReceipt(
    val profile: IdentityProfile,
    val emergencyKitString: String,
    val emergencyKitGroups: List<String>
)

/**
 * Holds sensitive key bytes strictly in memory and zeroes them explicitly on lock/wipe.
 */
class MutableSecretBox(initial: ByteArray) {
    private val lock = Any()
    private var bytes: ByteArray? = initial.copyOf()

    fun <T> withBytes(block: (ByteArray) -> T): T {
        val copy = synchronized(lock) {
            bytes?.copyOf() ?: throw VaultActionException(VaultActionException.Kind.LOCKED, "保险库已锁定")
        }
        return try {
            block(copy)
        } finally {
            Arrays.fill(copy, 0)
        }
    }

    fun wipe() {
        synchronized(lock) {
            bytes?.let { Arrays.fill(it, 0) }
            bytes = null
        }
    }
}
