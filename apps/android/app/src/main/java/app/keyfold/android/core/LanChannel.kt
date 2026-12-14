package app.keyfold.android.core

import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

// Same transcript as LANChannel.swift. Discovery never grants access.
internal class LanIdentity(profile: IdentityProfile, root: ByteArray) {
    class Link(val deviceID: String, val name: String, val key: ByteArray)
    val space = profile.spaceIDString
    val tag: String
    val contacts: Map<String, Link>

    init {
        val local = profile.localDeviceID.toHexLower()
        fun tagFor(id: String) = "kf2-" + mac(root, "discover/" + id).copyOf(16).toHexLower()
        tag = tagFor(local)
        contacts = buildMap {
            for (peer in profile.trustedPeers) {
                val id = peer.deviceIDHex
                val seed = profile.lanLinks?.get(id) ?: continue
                if (!validID(id) || id == local || Base64.getDecoder().decode(seed).size != 32) continue
                val binding = listOf(local, id).sorted().joinToString("/")
                val key = mac(root, "link/" + space + "/" + binding + "/" + seed)
                put(tagFor(id), Link(id, peer.name, key))
            }
        }
    }

    companion object {
        fun validID(id: String) = id.length == 32 && id.all { it in '0'..'9' || it in 'a'..'f' }
        fun mac(key: ByteArray, label: String): ByteArray {
            val hmac = Mac.getInstance("HmacSHA256")
            hmac.init(SecretKeySpec(key, "HmacSHA256"))
            return hmac.doFinal(("keyfold/lan/2/" + label).toByteArray())
        }
        fun verify(proof: String?, key: ByteArray, label: String): Boolean =
            proof != null && MessageDigest.isEqual(mac(key, label), Base64.getDecoder().decode(proof))
    }
}

internal class LanChannel(val link: LanIdentity.Link, client: String, server: String, challenge: String, response: String) {
    private val transcript = listOf(client, server, challenge, response).joinToString(":")
    init {
        require(client != server && Base64.getDecoder().decode(challenge).size == 32 &&
            Base64.getDecoder().decode(response).size == 32)
    }
    val proof: String get() = Base64.getEncoder().encodeToString(LanIdentity.mac(link.key, "server/" + transcript))
    fun verify(proof: String?) = LanIdentity.verify(proof, link.key, "server/" + transcript)
    private fun key(reply: Boolean) = SecretKeySpec(
        LanIdentity.mac(link.key, (if (reply) "reply/" else "request/") + transcript), "AES"
    )

    fun seal(frame: ByteArray, reply: Boolean): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key(reply))
        val nonce = cipher.iv
        require(nonce.size == 12)
        val sealed = cipher.doFinal(frame, 4, frame.size - 4)
        return ByteBuffer.allocate(sealed.size + 16).putInt(sealed.size + 12).put(nonce).put(sealed).array()
    }
    fun open(bytes: ByteArray, reply: Boolean): ByteArray {
        require(bytes.size >= 28)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(reply), GCMParameterSpec(128, bytes, 0, 12))
        return cipher.doFinal(bytes, 12, bytes.size - 12)
    }
}
