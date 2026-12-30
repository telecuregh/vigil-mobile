package app.vigil.security.deepfake

import app.vigil.security.deepfake.CallEnd.State.IDLE
import app.vigil.security.deepfake.CallEnd.State.OFFHOOK
import app.vigil.security.deepfake.CallEnd.State.RINGING
import org.junit.Assert.assertEquals
import org.junit.Test

class CallEndTest {
    /** How many times "a call ended" is reported for these announcements. */
    private fun ended(vararg states: CallEnd.State): Int {
        var seen = CallEnd.Seen(); var n = 0
        for (s in states) { val r = CallEnd.step(seen, s, 4); seen = r.next; if (r.callEnded) n++ }
        return n
    }

    @Test fun aCallThatOnlyRangDidNotEnd() { assertEquals(0, ended(RINGING, IDLE)); assertEquals(0, ended(RINGING, RINGING, IDLE, IDLE)) }
    @Test fun answeredAndPlacedCallsEndOnce() {
        assertEquals(1, ended(RINGING, OFFHOOK, IDLE))
        assertEquals(1, ended(OFFHOOK, IDLE))
        assertEquals("Android can announce each state twice", 1, ended(OFFHOOK, OFFHOOK, IDLE, IDLE))
        assertEquals(1, ended(OFFHOOK, IDLE, RINGING, IDLE))
    }
    @Test fun aSecondCallerDuringACallDoesNotHideTheEnd() = assertEquals(1, ended(OFFHOOK, RINGING, IDLE))
    @Test fun aRestartDuringACallIsForgotten() {
        val seen = CallEnd.step(CallEnd.Seen(), OFFHOOK, 4).next
        val ring = CallEnd.step(seen, RINGING, 5)
        assertEquals(false, CallEnd.step(ring.next, IDLE, 5).callEnded)
    }
}
