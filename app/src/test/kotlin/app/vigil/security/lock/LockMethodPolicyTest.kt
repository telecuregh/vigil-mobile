package app.vigil.security.lock

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LockMethodPolicyTest {
    @Test fun fallsBackToTheScreenLock() {
        assertEquals(LockMethod.STRONG_BIOMETRIC, LockMethodPolicy.choose(true, true))
        assertEquals(LockMethod.SCREEN_LOCK, LockMethodPolicy.choose(false, true))
        assertEquals(LockMethod.NONE, LockMethodPolicy.choose(false, false))
    }
    @Test fun aLockedSensorLeadsToTheScreenLockButACancelNeverDoes() {
        for (code in listOf(7, 9, 11)) assertEquals(LockMethod.SCREEN_LOCK, LockMethodPolicy.afterError(code, true))
        for (code in listOf(5, 10, 13, 3)) assertNull(LockMethodPolicy.afterError(code, true))
        assertNull(LockMethodPolicy.afterError(9, false))
    }
    @Test fun android10NeedsTheCombinedPrompt() { assertFalse(LockMethodPolicy.screenLockAlonePossible(29)); assertTrue(LockMethodPolicy.screenLockAlonePossible(30)) }
}
