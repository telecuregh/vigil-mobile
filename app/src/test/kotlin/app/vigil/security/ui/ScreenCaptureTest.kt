package app.vigil.security.ui

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ScreenCaptureTest {
    @Test fun ordinaryHubsAreVisible() {
        for (route in listOf("home", "scan", "protect")) {
            assertTrue(ScreenCapture.ordinary(route, listOf(route)))
            assertTrue(ScreenCapture.ordinary(route, listOf("home", route)))
        }
    }

    @Test fun protectPrivateRoutesAndAliases() {
        for (route in listOf("cases", "assistant", "vault", "vault_hub", "hacked_sites", "settings",
            "more", "setup_email", "email", "setup_calls", "payment", "receipt", "proof/123", "log",
            "browser", "family", "live_traffic", "links", "identity", "remotehelp", "updates", "unknown")) {
            assertFalse(route, ScreenCapture.ordinary(route, listOf(route)))
            assertFalse(route, ScreenCapture.ordinary(route, listOf("home")))
            assertFalse(route, ScreenCapture.ordinary("home", listOf(route, "home")))
            assertFalse(route, ScreenCapture.ordinary("scan", listOf("scan", route)))
        }
    }

    @Test fun defaultToPrivateUntilNavigationSettles() {
        assertFalse(ScreenCapture.ordinary(null, listOf("home")))
        assertFalse(ScreenCapture.ordinary("home", emptyList()))
        assertFalse(ScreenCapture.ordinary("home", listOf(null, "home")))
        assertFalse(ScreenCapture.ordinary("home", listOf("scan")))
        assertFalse(ScreenCapture.ordinary("home?code=1", listOf("home?code=1")))
    }
}
