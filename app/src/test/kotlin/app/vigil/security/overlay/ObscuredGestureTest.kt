package app.vigil.security.overlay

import android.view.MotionEvent.*
import app.vigil.security.overlay.ObscuredGesture.Decision.*
import org.junit.Assert.*
import org.junit.Test

class ObscuredGestureTest {
    @Test fun coverAtAnyPointCannotLeaveAUsableTap() {
        for (flag in listOf(FLAG_WINDOW_IS_OBSCURED, FLAG_WINDOW_IS_PARTIALLY_OBSCURED)) {
            val guard = ObscuredGesture()
            assertEquals(DROP, guard.handle(ACTION_DOWN, flag, true))
            assertEquals(DROP, guard.handle(ACTION_UP, 0, true))
            assertEquals(PASS, guard.handle(ACTION_DOWN, 0, true))
            assertEquals(CANCEL, guard.handle(ACTION_MOVE, flag, true))
            assertEquals(DROP, guard.handle(ACTION_UP, 0, false))
            assertEquals(PASS, guard.handle(ACTION_DOWN, 0, true))
            assertEquals(CANCEL, guard.handle(ACTION_UP, flag, true))
            assertEquals(PASS, guard.handle(ACTION_DOWN, 0, true))
            assertEquals(PASS, guard.handle(ACTION_UP, 0, true))
        }
    }

    @Test fun partialCoverOnNavigationDoesNotSwallowOrdinaryTaps() {
        val guard = ObscuredGesture()
        assertFalse(ObscuredGesture.sensitive("home"))
        for (route in listOf("payment", "license", "vault_manager", "family", "identity", "parental"))
            assertTrue(ObscuredGesture.sensitive(route))
        assertEquals(PASS, guard.handle(ACTION_DOWN, FLAG_WINDOW_IS_PARTIALLY_OBSCURED, false))
        assertEquals(PASS, guard.handle(ACTION_UP, FLAG_WINDOW_IS_PARTIALLY_OBSCURED, false))
        assertEquals(DROP, guard.handle(ACTION_DOWN, FLAG_WINDOW_IS_OBSCURED, false))
    }
}
