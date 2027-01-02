package app.vigil.security.threatintel

import app.vigil.security.threatintel.IntelListText.State
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class IntelListTextTest {
    @Test fun anEmptyBuiltInListIsNoListAndNeverSigned() {
        assertEquals(State.NO_LIST, IntelListText.state(0, 0))
        assertEquals(State.NO_LIST, IntelListText.state(-1, 0))
        assertEquals("No threat list yet", IntelListText.tile(State.NO_LIST, 0))
        assertEquals("No threat list yet", IntelListText.healthLine(0, 0, 0, true))
        assertFalse(IntelListText.originNote(IntelListText.state(0, 3), "2").contains("Signed"))
        assertTrue(IntelListText.originNote(IntelListText.state(4, 3), "2").startsWith("Signed by ShieldLark's server"))
    }

    @Test fun aPlanWithoutUpdatesIsNotToldToWait() {
        assertTrue(IntelListText.noListNote(true).contains("Until it arrives"))
        assertFalse(IntelListText.noListNote(false).contains("Until it arrives"))
        assertTrue(IntelListText.noListNote(false).contains("paid plan"))
        assertTrue(IntelListText.healthLine(-1, 0, 0, false).contains("paid plan"))
    }
}
