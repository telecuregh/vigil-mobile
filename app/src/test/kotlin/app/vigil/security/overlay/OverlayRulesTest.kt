package app.vigil.security.overlay

import app.vigil.security.overlay.SeenWindow.Kind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class OverlayRulesTest {
    private val sensitive = setOf("bank", "vigil")
    private val safe = setOf("vigil", "com.android.systemui", "keyboard", "trusted")
    private fun stranger(p: String) = p !in safe
    private fun win(pkg: String?, layer: Int, kind: Kind = Kind.APP, focus: Boolean = false, pip: Boolean = false, top: Int = 0, bottom: Int = 100, active: Boolean = focus) =
        SeenWindow(kind, layer, active || focus, focus, pip, 0, top, 100, bottom) { pkg }

    /** What the service does: null when no app is in front, else the packages it warns about. */
    private fun caught(vararg w: SeenWindow, since: Long = 60_000): List<String>? {
        val t = OverlayRules.target(w.toList(), sensitive, ::stranger) ?: return null
        return if (t.pkg !in sensitive) null else OverlayRules.suspects(w.toList(), t, since, ::stranger).map { it.pkg }
    }

    @Test fun aFakeLoginBoxThatTakesTheKeyboardIsCaughtAtAnyTime() {
        assertEquals(listOf("evil"), caught(win("bank", 1), win("evil", 5, Kind.OVER, focus = true, top = 30, bottom = 70)))
        assertEquals(listOf("evil"), caught(win("home", 0), win("bank", 1), win("keyboard", 6, Kind.OTHER, top = 60), win("evil", 5, Kind.OVER, focus = true)))
        assertTrue(OverlayRules.suspects(listOf(win("evil", 5, Kind.OVER, focus = true)), win("bank", 1), 0, ::stranger).single().typing)
    }

    @Test fun oneWithoutTheKeyboardIsJudgedAsBefore() {
        val bank = win("bank", 1, focus = true)
        assertEquals(listOf("evil"), caught(bank, win("evil", 5, Kind.OVER)))
        assertEquals("comes as the app opens", listOf("evil"), caught(bank, win("evil", 5, Kind.OVER, bottom = 40), since = 1_000))
        assertEquals("a bubble that was there", emptyList<String>(), caught(bank, win("chat", 5, Kind.OVER, bottom = 40)))
        assertEquals("touched, but no keyboard", emptyList<String>(), caught(bank, win("chat", 5, Kind.OVER, bottom = 40, active = true)))
        assertEquals("small", emptyList<String>(), caught(bank, win("chat", 5, Kind.OVER, bottom = 10), since = 1_000))
        assertEquals("below the app", emptyList<String>(), caught(bank, win("evil", 0, Kind.OVER)))
    }

    @Test fun splitScreenIsNotAnAttackAndABoxOverTheBankHalfIs() {
        val bank = win("bank", 1, bottom = 50)
        assertNull("the other app is in use", caught(bank, win("notes", 2, focus = true, top = 50)))
        assertEquals(emptyList<String>(), caught(win("bank", 1, focus = true, bottom = 50), win("notes", 2, top = 50)))
        assertEquals(listOf("evil"), caught(bank, win("notes", 2, top = 50), win("evil", 5, Kind.OVER, focus = true)))
        assertNull("over the other half only", caught(bank, win("notes", 2, top = 50), win("evil", 5, Kind.OVER, focus = true, top = 50)))
    }

    @Test fun keyboardsPanelsAndVigilItselfNeverRaiseAnAlarm() {
        val bank = win("bank", 1)
        assertNull("notification shade", caught(bank, win("com.android.systemui", 9, Kind.OVER, focus = true)))
        assertNull("ShieldLark's own card", caught(bank, win("vigil", 9, Kind.OVER, focus = true)))
        assertNull("an app the person trusts", caught(bank, win("trusted", 9, Kind.OVER, focus = true)))
        assertNull("a window without a name", caught(bank, win(null, 9, Kind.OVER, focus = true)))
        val used = win("bank", 1, focus = true)
        assertEquals(emptyList<String>(), caught(used, win("keyboard", 6, Kind.OTHER, top = 20), win("keyboard", 7, Kind.OVER), win("com.android.systemui", 9, Kind.OVER)))
        assertEquals("video in a corner", emptyList<String>(), caught(used, win("video", 4, pip = true), since = 0))
    }

    @Test fun nothingSensitiveUnderneathMeansNoAlarm() {
        assertNull(caught(win("bank", 1), win("notes", 2), win("evil", 5, Kind.OVER, focus = true)))
        assertNull(caught(win("notes", 2), win("evil", 5, Kind.OVER, focus = true)))
        assertNull(caught(win("evil", 5, Kind.OVER, focus = true)))
    }
}
