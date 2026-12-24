package app.keyfold.android

import app.keyfold.android.ui.QuickUnlockAutoPromptGate
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class QuickUnlockAutoPromptGateTest {

    @Test
    fun coldLaunchPromptsOnceAndCancelDoesNotLoop() {
        val gate = QuickUnlockAutoPromptGate(initiallySuppressed = false)
        assertTrue(
            gate.shouldAutoPrompt(
                profileId = "p1",
                hasValidRecord = true,
                isUnlocked = false,
                isBusy = false,
                hasTypedPassword = false,
                blockedByModal = false
            )
        )

        gate.onPromptStarted("p1")
        assertFalse(
            gate.shouldAutoPrompt(
                profileId = "p1",
                hasValidRecord = true,
                isUnlocked = false,
                isBusy = false,
                hasTypedPassword = false,
                blockedByModal = false
            )
        )

        // System PIN screen may trigger ON_STOP while prompt is in flight; must NOT re-arm!
        gate.onBackgrounded()
        gate.onPromptFinished()

        assertFalse(
            gate.shouldAutoPrompt(
                profileId = "p1",
                hasValidRecord = true,
                isUnlocked = false,
                isBusy = false,
                hasTypedPassword = false,
                blockedByModal = false
            )
        )
    }

    @Test
    fun backgroundAndReturnRearmsAutoPrompt() {
        val gate = QuickUnlockAutoPromptGate(initiallySuppressed = false)
        gate.onPromptStarted("p1")
        gate.onPromptFinished()
        assertFalse(
            gate.shouldAutoPrompt(
                profileId = "p1",
                hasValidRecord = true,
                isUnlocked = false,
                isBusy = false,
                hasTypedPassword = false,
                blockedByModal = false
            )
        )

        gate.onBackgrounded()
        assertTrue(
            gate.shouldAutoPrompt(
                profileId = "p1",
                hasValidRecord = true,
                isUnlocked = false,
                isBusy = false,
                hasTypedPassword = false,
                blockedByModal = false
            )
        )
    }

    @Test
    fun manualLockSuppressesUntilBackgroundOrIdentitySwitch() {
        val gate = QuickUnlockAutoPromptGate(initiallySuppressed = true)
        assertFalse(
            gate.shouldAutoPrompt(
                profileId = "p1",
                hasValidRecord = true,
                isUnlocked = false,
                isBusy = false,
                hasTypedPassword = false,
                blockedByModal = false
            )
        )

        assertTrue(
            gate.shouldAutoPrompt(
                profileId = "p2",
                hasValidRecord = true,
                isUnlocked = false,
                isBusy = false,
                hasTypedPassword = false,
                blockedByModal = false
            )
        )

        gate.onManualLockSuppressed()
        assertFalse(
            gate.shouldAutoPrompt(
                profileId = "p2",
                hasValidRecord = true,
                isUnlocked = false,
                isBusy = false,
                hasTypedPassword = false,
                blockedByModal = false
            )
        )
        gate.onBackgrounded()
        assertTrue(
            gate.shouldAutoPrompt(
                profileId = "p2",
                hasValidRecord = true,
                isUnlocked = false,
                isBusy = false,
                hasTypedPassword = false,
                blockedByModal = false
            )
        )
    }

    @Test
    fun typedPasswordModalOrExpiredRecordBlocksAutoPrompt() {
        val gate = QuickUnlockAutoPromptGate(initiallySuppressed = false)
        assertFalse(
            gate.shouldAutoPrompt(
                profileId = "p1",
                hasValidRecord = true,
                isUnlocked = false,
                isBusy = false,
                hasTypedPassword = true,
                blockedByModal = false
            )
        )
        assertFalse(
            gate.shouldAutoPrompt(
                profileId = "p1",
                hasValidRecord = true,
                isUnlocked = false,
                isBusy = false,
                hasTypedPassword = false,
                blockedByModal = true
            )
        )
        assertFalse(
            gate.shouldAutoPrompt(
                profileId = "p1",
                hasValidRecord = false,
                isUnlocked = false,
                isBusy = false,
                hasTypedPassword = false,
                blockedByModal = false
            )
        )
        assertTrue(
            gate.shouldAutoPrompt(
                profileId = "p1",
                hasValidRecord = true,
                isUnlocked = false,
                isBusy = false,
                hasTypedPassword = false,
                blockedByModal = false
            )
        )
    }
}
