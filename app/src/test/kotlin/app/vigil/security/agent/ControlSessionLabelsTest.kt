package app.vigil.security.agent

import org.junit.Assert.*
import org.junit.Test

class ControlSessionLabelsTest {
    private var t = 0L
    private val s = ControlSession({ t }, limit = 3, idleMs = 1000)

    @Test fun noStepWithoutATask() { assertEquals(ControlSession.NONE, s.step(false)) }
    @Test fun stopHoldsUntilTheNextTask() {
        s.start(); assertNull(s.step(false)); s.end(ControlSession.STOPPED)
        assertEquals(ControlSession.STOPPED, s.step(false)); assertEquals(ControlSession.STOPPED, s.step(false))
        s.start(); assertNull(s.step(false))
    }
    @Test fun limitLockAndSilenceEndIt() {
        s.start(); repeat(3) { assertNull(s.step(false)) }; assertEquals(ControlSession.LIMIT, s.step(false)); assertFalse(s.running)
        s.start(); assertEquals(ControlSession.LOCKED, s.step(true)); assertEquals(ControlSession.LOCKED, s.step(false))
        s.start(); t = 5000; assertEquals(ControlSession.IDLE, s.step(false))
    }

    @Test fun tileAndRowNames() {
        assertTrue(ControlLabels.names("wifi", "Wi-Fi, HomeNet"))
        assertTrue(ControlLabels.names("wifi", "Wi‑Fi"))
        assertFalse(ControlLabels.names("wifi", "Wi-Fi hotspot"))
        assertFalse(ControlLabels.names("wifi", "Wi-Fi calling"))
        assertTrue(ControlLabels.names("flashlight", "Flashlight, Off, Button"))
        assertTrue(ControlLabels.names("flashlight", "Torch"))
        assertTrue(ControlLabels.names("battery_saver", "Power saving"))
        assertTrue(ControlLabels.names("auto_rotate", "Portrait"))
        assertFalse(ControlLabels.names("location", "Location sharing"))
        assertTrue(ControlLabels.viaTile("wifi", "Internet, HomeNet"))
        assertEquals(false, ControlLabels.spokenState(null, "Flashlight, Off, Button"))
        assertEquals(true, ControlLabels.spokenState("On", "Hotspot"))
        assertNull(ControlLabels.spokenState(null, "Hotspot"))
    }
    @Test fun theSwitchOfTheRightRow() {
        val rows = listOf(UiNode(0), UiNode(1, 0), UiNode(2, 1, "Wi-Fi"), UiNode(3, 1, checked = true), UiNode(4, 0), UiNode(5, 4, "Mobile data"), UiNode(6, 4, checked = false))
        assertEquals(3, ControlLabels.switchFor(rows, "wifi")?.id)
        assertEquals(6, ControlLabels.switchFor(rows, "mobile_data")?.id)
        // A name without its own switch must not borrow one of two neighbors.
        val loose = listOf(UiNode(0), UiNode(1, 0, "Airplane mode"), UiNode(2, 0, checked = true), UiNode(3, 0, checked = false))
        assertNull(ControlLabels.switchFor(loose, "airplane"))
    }
    @Test fun apps() {
        val apps = listOf("Gmail" to "g", "Maps" to "m", "Samsung Email" to "e", "Email" to "o", "YouTube" to "y", "YouTube Music" to "ym")
        assertEquals("g", ControlLabels.matchApp("gmail app", apps).single().second)
        assertEquals("y", ControlLabels.matchApp("you tube", apps).single().second)
        assertEquals("o", ControlLabels.matchApp("email", apps).single().second)
        assertEquals("e", ControlLabels.matchApp("samsung", apps).single().second)
        assertTrue(ControlLabels.matchApp("spotify", apps).isEmpty())
        assertEquals(50, ControlLabels.level(50, 0, 100)); assertEquals(15, ControlLabels.level(200, 0, 15))
    }
}
