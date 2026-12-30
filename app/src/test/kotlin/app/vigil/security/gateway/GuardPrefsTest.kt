package app.vigil.security.gateway

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** What one server said about itself holds for that server only. */
class GuardPrefsTest {
    private val vigil = "https://vigil.example"
    private val org = "https://console.acme.example"

    @Test fun aConfirmationOrPauseBelongsToTheServerItCameFrom() {
        assertTrue(GuardPrefs.holds(until = 1000, savedFor = vigil, server = vigil, now = 999))
        assertFalse("it ran out", GuardPrefs.holds(1000, vigil, vigil, 1000))
        assertFalse("the phone joined an organization in between", GuardPrefs.holds(1000, vigil, org, 1))
        assertFalse("saved by an older version, which kept no address", GuardPrefs.holds(1000, null, vigil, 1))
        assertFalse(GuardPrefs.holds(1000, "", "", 1))
    }
}
