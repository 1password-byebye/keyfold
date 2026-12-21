package app.keyfold.android

import app.keyfold.android.core.KeyfoldCryptoException
import app.keyfold.android.core.KeyfoldNative
import app.keyfold.android.core.QuickPolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class DeviceUnlockTest {
    @Test fun jniPreservesMethodsAndRequiresPasswordRenewal() {
        val root = ByteArray(32) { 0x31 }
        val env = byteArrayOf(2, 3, 4)
        val other = byteArrayOf(3, 4, 5)
        val at = 1_800_000_000L
        assertEquals(720, QuickPolicy.defaultHours)
        assertEquals(listOf(8, 24, 168, 336, 720), QuickPolicy.periods)
        for (mode in 1..3) {
            val pair = KeyfoldNative.quickAction(1, mode, 8, at, at, byteArrayOf(), root, env)
            val ticket = pair.copyOfRange(0, QuickPolicy.size)
            val secret = pair.copyOfRange(QuickPolicy.size, pair.size)
            pair.fill(0)
            assertEquals(mode, KeyfoldNative.quickInfo(ticket, at, 0))
            assertEquals(8, KeyfoldNative.quickInfo(ticket, at, 1))
            val end = at + 8 * 3600
            assertEquals(1, KeyfoldNative.quickInfo(ticket, end - 1, 2))
            assertEquals(0, KeyfoldNative.quickInfo(ticket, end, 2))
            fun open(t: ByteArray, e: ByteArray, whenAt: Long) =
                KeyfoldNative.quickAction(2, 0, 0, 0, whenAt, t, secret, e)
            assertTrue(root.contentEquals(open(ticket, env, end - 1)))
            for ((e, time) in listOf(env to end, other to at, env to at - 1)) {
                try {
                    open(ticket, e, time)
                    fail("Expired or mismatched grant accepted")
                } catch (_: KeyfoldCryptoException) { }
            }
            val renewed = KeyfoldNative.quickAction(3, 0, 0, 0, end, ticket, root, env)
            assertTrue(root.contentEquals(open(renewed, env, end)))
            secret.fill(0)
        }
    }
}
