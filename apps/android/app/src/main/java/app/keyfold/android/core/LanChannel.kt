package app.keyfold.android.core

import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * LAN v3 authenticated blind-ciphertext channel with strict key separation.
 * Byte-for-byte wire-compatible with Apple (`LANChannel.swift`) and Windows (`lan_peer.rs`).
 *
 * Security invariants:
 * - NEVER requires `VaultRootKey` (supports locked-state blind ciphertext sync).
 * - Discovery tags rotate every hour (`kf3-<16B HMAC>`) with +-1h clock-skew window.
 * - Pairwise link keys derive solely from the X-Wing paired `linkSecret`.
 * - Channel frames are AES-256-GCM encrypted with the full handshake transcript bound as AAD.
 */
internal class LanIdentity private constructor(
    val profileId: String,
    val space: String,
    val vaultId: ByteArray,
    val keyGeneration: Int,
    val isLocked: Boolean,
    val tag: String,
    val contacts: Map<String, Link>,
    val peerTags: Map<String, String>
) {
    class Link(val deviceID: String, val name: String, val key: ByteArray)

    companion object {
        fun mac(key: ByteArray, label: String): ByteArray = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key, "HmacSHA256"))
            doFinal(("keyfold/lan/3/" + label).toByteArray(Charsets.UTF_8))
        }

        fun verify(proof: String?, key: ByteArray, label: String): Boolean {
            val bytes = runCatching { Base64.getDecoder().decode(proof ?: return false) }.getOrNull() ?: return false
            return bytes.size == 32 && MessageDigest.isEqual(bytes, mac(key, label))
        }

        fun validID(id: String) = id.length == 32 && id.all { it in '0'..'9' || it in 'a'..'f' }

        fun hourBucket(nowMs: Long = System.currentTimeMillis()): Long = Math.floorDiv(nowMs, 3_600_000L)

        fun discoveryTag(discoveryKey: ByteArray, deviceID: String, hour: Long): String =
            "kf3-" + mac(discoveryKey, "discover/$deviceID/$hour").copyOf(16).toHexLower()

        fun linkKey(linkSecret: ByteArray, space: String, localID: String, remoteID: String): ByteArray {
            val binding = listOf(localID, remoteID).sorted().joinToString("/")
            return mac(linkSecret, "link/$space/$binding")
        }

        fun from(profile: IdentityProfile, isLocked: Boolean, nowMs: Long = System.currentTimeMillis()): LanIdentity? {
            val discB64 = profile.lanDiscoveryKey ?: return null
            val discoveryKey = runCatching { Base64.getDecoder().decode(discB64) }.getOrNull() ?: return null
            if (discoveryKey.size != 32) return null
            val local = profile.localDeviceID.toHexLower()
            if (!validID(local)) return null
            val hour = hourBucket(nowMs)
            val space = profile.spaceIDString
            val tag = discoveryTag(discoveryKey, local, hour)
            val contacts = linkedMapOf<String, Link>()
            val peerTags = linkedMapOf<String, String>()
            for (peer in profile.trustedPeers) {
                val id = peer.deviceIDHex
                val seedB64 = profile.lanLinks?.get(id) ?: continue
                val seed = runCatching { Base64.getDecoder().decode(seedB64) }.getOrNull() ?: continue
                if (!validID(id) || id == local || seed.size != 32) continue
                val link = Link(id, peer.name, linkKey(seed, space, local, id))
                for (h in (hour - 1)..(hour + 1)) {
                    contacts[discoveryTag(discoveryKey, id, h)] = link
                }
                peerTags[id] = discoveryTag(discoveryKey, id, hour)
            }
            return LanIdentity(
                profileId = profile.id,
                space = space,
                vaultId = profile.vaultID,
                keyGeneration = profile.keyGeneration,
                isLocked = isLocked,
                tag = tag,
                contacts = contacts,
                peerTags = peerTags
            )
        }
    }
}

internal class LanChannel(val link: LanIdentity.Link, client: String, server: String, challenge: String, response: String) {
    private val transcript: String
    private val aad: ByteArray

    init {
        require(client != server &&
            Base64.getDecoder().decode(challenge).size == 32 &&
            Base64.getDecoder().decode(response).size == 32)
        transcript = listOf(client, server, challenge, response).joinToString(":")
        aad = transcript.toByteArray(Charsets.UTF_8)
    }

    val proof: String get() = Base64.getEncoder().encodeToString(LanIdentity.mac(link.key, "server/$transcript"))
    fun verify(proof: String?) = LanIdentity.verify(proof, link.key, "server/$transcript")

    private fun key(reply: Boolean) = SecretKeySpec(
        LanIdentity.mac(link.key, (if (reply) "reply/" else "request/") + transcript), "AES"
    )

    // Length-prefixed nonce(12) || ciphertext || GCM tag(16), authenticating `transcript` as AAD.
    fun seal(frame: ByteArray, reply: Boolean): ByteArray {
        val nonce = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key(reply), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        val encrypted = cipher.doFinal(frame, 4, frame.size - 4)
        return ByteBuffer.allocate(4 + nonce.size + encrypted.size)
            .putInt(nonce.size + encrypted.size).put(nonce).put(encrypted).array()
    }

    fun open(data: ByteArray, reply: Boolean): ByteArray {
        require(data.size >= 28)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(reply), GCMParameterSpec(128, data, 0, 12))
        cipher.updateAAD(aad)
        return cipher.doFinal(data, 12, data.size - 12)
    }
}
