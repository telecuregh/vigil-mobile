package app.vigil.security.agent

import org.junit.Assert.*
import org.junit.Test
import app.vigil.security.agent.SensitiveRules.Why

class SensitiveRulesTest {
    private val me = "app.vigil.security"
    private fun screen(pkg: String, app: String = "App", vararg nodes: UiNode, title: String = "") =
        UiScreen(pkg, app, nodes.mapIndexed { i, n -> n.copy(id = i) }, title)
    private fun why(s: UiScreen, user: Set<String> = emptySet()) = SensitiveRules.why(s, me, user)
    private fun text(s: String, parent: Int = -1) = UiNode(0, parent, s)

    @Test fun moneyAndPasswordApps() {
        for (p in listOf("com.chase.sig.android", "com.google.android.apps.authenticator2", "com.x8bit.bitwarden", "com.samsung.android.spay", "org.example.mybank.app"))
            assertEquals(p, Why.MONEY_OR_SECRET_APP, why(screen(p)))
        assertEquals(Why.MONEY_OR_SECRET_APP, why(screen("com.x.y", "Lakeside Credit Union")))
        assertEquals(Why.MONEY_OR_SECRET_APP, why(screen("com.x.y", "Notes"), setOf("com.x.y")))
        assertNull(why(screen("com.google.android.gm", "Gmail", text("Inbox"))))
        assertNull(why(screen("com.android.chrome", "Chrome")))
        assertNull(why(screen("com.google.android.apps.maps", "Maps")))
    }
    @Test fun aMoneyAppInSplitScreenCounts() {
        assertEquals(Why.MONEY_OR_SECRET_APP, why(UiScreen("com.x", "X", emptyList(), otherPackages = listOf("com.venmo"))))
    }
    @Test fun secretFields() {
        assertEquals(Why.SECRET_FIELD, why(screen("com.x", "X", UiNode(0, password = true))))
        for (hint in listOf("Card number", "CVV", "Enter verification code", "PIN", "Contraseña", "Routing number"))
            assertEquals(hint, Why.SECRET_FIELD, why(screen("com.x", "X", UiNode(0, hint = hint, editable = true))))
        assertEquals(Why.SECRET_FIELD, why(screen("com.x", "X", UiNode(0, viewId = "com.x:id/otp", editable = true))))
        assertEquals(Why.SECRET_FIELD, why(screen("com.x", "X", text("Enter your PIN"))))
        // Reading mail about a password, or writing about one, is not a password screen.
        assertNull(why(screen("com.google.android.gm", "Gmail", text("Subject"), UiNode(0, label = "Hi Sam, I changed the wifi password yesterday, ask me for it.", editable = true))))
    }
    @Test fun bankSiteInTheBrowser() {
        val bar = UiNode(0, label = "https://secure.chase.com/web", viewId = "com.android.chrome:id/url_bar", editable = true)
        assertEquals(Why.MONEY_OR_SECRET_APP, why(screen("com.android.chrome", "Chrome", bar)))
        assertNull(why(screen("com.android.chrome", "Chrome", bar.copy(label = "en.wikipedia.org/wiki/Bank"))))
    }
    @Test fun securityPages() {
        for (t in listOf("Accessibility", "Device admin apps", "Screen lock", "Notification access", "Security and privacy", "Developer options"))
            assertEquals(t, Why.SECURITY_PAGE, why(screen("com.android.settings", "Settings", title = t)))
        assertEquals(Why.SECURITY_PAGE, why(screen("com.android.vending", "Play Store", text("Play Protect"))))
        assertEquals(Why.SECURITY_PAGE, why(screen("com.android.settings", "Settings", text("Allow X to have full control of your device?"))))
        assertEquals(Why.SECURITY_PAGE, why(screen("com.android.settings", "Settings", text("App info"), text("ShieldLark"))))
        // The front page of Settings merely lists these as rows.
        assertNull(why(screen("com.android.settings", "Settings", text("Settings"), UiNode(0, clickable = true), text("Accessibility", parent = 1))))
        assertNull(why(screen("com.android.settings", "Settings", title = "Display")))
    }
    @Test fun codesAndCardsAreBlanked() {
        assertFalse(SensitiveRules.redact("Your code is 483920").contains("483920"))
        assertFalse(SensitiveRules.redact("Card 4111 1111 1111 1111 on file").contains("4111"))
        assertEquals("Meet at 1530 on floor 12", SensitiveRules.redact("Meet at 1530 on floor 12"))
    }
}
