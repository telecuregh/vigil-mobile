package app.vigil.security.lock

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LockPromptTest {
    private val me = "app.vigil.security"; private val bank = "com.bank"; private val home = "com.android.launcher"
    private val p = LockPrompt()

    @Test fun oneOpeningGivesOneLock() {
        assertEquals(0, p.wait(bank, 5_000))
        for (t in listOf(5_000L, 5_100L, 5_900L)) { p.front(bank, me); assertEquals(6_000 - t, p.wait(bank, t)) }
    }
    @Test fun theLockItselfAndItsFingerprintWindowAreNotAnotherApp() {
        p.wait(bank, 5_000)
        for (w in listOf(me, "com.android.systemui", "com.samsung.android.biometrics.app.setting", "com.google.android.inputmethod.latin", "com.touchtype.keyboard")) p.front(w, me)
        assertTrue(p.wait(bank, 5_200) > 0)
    }
    @Test fun leftAndOpenedAgainWithinASecondIsLocked() {
        p.wait(bank, 5_000); p.front(home, me)
        assertEquals(0, p.wait(bank, 5_300))
    }
    @Test fun twoLockedAppsInTurn() { assertEquals(0, p.wait(bank, 5_000)); assertEquals(0, p.wait("com.mail", 5_100)); assertEquals(0, p.wait(bank, 5_200)) }
    /** When the home screen was never seen, the look a moment later finds the app still in front and locks it. */
    @Test fun theLookAMomentLaterLocks() { p.wait(bank, 5_000); val again = p.wait(bank, 5_400); assertEquals(600, again); assertEquals(0, p.wait(bank, 5_400 + again)) }
    @Test fun afterARestartOfThePhoneTheClockStartsLow() { p.wait(bank, 9_000_000); assertTrue(LockPrompt().wait(bank, 10) == 0L) }
}
