package app.vigil.security.ai.phone

import app.vigil.security.ai.phone.PendingConfirm.Reply
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PendingConfirmTest {
    private var time = 1_000L
    private val c = PendingConfirm { time }
    private val send = PhoneAction(ActionKind.SMS_SEND, "Send", target = "+15550100", text = "hi")

    @Test fun yesCountsOnce() {
        c.offer(send)
        assertEquals(Reply.Go(send), c.input("Yes, please."))
        assertEquals(Reply.Other, c.input("yes"))
        assertFalse(c.take(send))
    }

    @Test fun yesWithNothingWaitingDoesNothing() = assertEquals(Reply.Other, c.input("yes"))

    @Test fun expiresAfterThirtySeconds() {
        c.offer(send); time += 30_001
        assertEquals(Reply.Expired, c.input("yes"))
        c.offer(send); time += 30_001
        assertFalse(c.take(send))
    }

    @Test fun anyOtherInputForgetsIt() {
        for (other in listOf("what is phishing", "yes but change the text", "read my messages")) {
            c.offer(send)
            assertEquals(Reply.Other, c.input(other))
            assertEquals(Reply.Other, c.input("yes"))
        }
        c.offer(send); c.clear()
        assertEquals(Reply.Other, c.input("yes"))
    }

    @Test fun noCancels() {
        c.offer(send)
        assertEquals(Reply.Cancelled, c.input("no"))
        assertEquals(Reply.Other, c.input("yes"))
    }

    @Test fun aNewerActionReplacesTheOld() {
        val call = PhoneAction(ActionKind.CALL, "Call", target = "+15550101")
        c.offer(send); c.offer(call)
        assertFalse(c.take(send))
        assertTrue(c.take(call))
        assertFalse(c.take(call))
    }

    @Test fun yesNeverSwitchesProtectionOffOrChangesSettings() {
        for (kind in listOf(ActionKind.OWN_TAP, ActionKind.APP_SETTINGS)) {
            c.offer(PhoneAction(kind, "Open"))
            assertEquals(Reply.Other, c.input("yes"))
        }
    }
}
