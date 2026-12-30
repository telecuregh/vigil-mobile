package app.vigil.security.remote

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RemoteOwnScreenTest {
    @Test fun aHelperNeverPressesVigilItself() {
        for (event in listOf("tap", "swipe", "text")) {
            assertFalse(event, RemoteHelpRules.mayTouchHere(event, vigilOnScreen = true, approvalWaiting = false))
            assertFalse(event, RemoteHelpRules.mayTouchHere(event, vigilOnScreen = false, approvalWaiting = true))
            assertTrue(event, RemoteHelpRules.mayTouchHere(event, vigilOnScreen = false, approvalWaiting = false))
        }
        for (event in listOf("back", "home", "recents")) assertTrue(event, RemoteHelpRules.mayTouchHere(event, vigilOnScreen = true, approvalWaiting = true))
    }
}
