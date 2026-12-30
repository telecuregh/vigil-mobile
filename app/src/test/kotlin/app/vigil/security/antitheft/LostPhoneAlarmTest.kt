package app.vigil.security.antitheft

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LostPhoneAlarmTest {
    @Test fun stopPutsTheVolumeBackEvenIfAndroidStillListsTheNotice() {
        assertTrue(LostPhoneAlarm.mayRestore(saved = true, stopped = true, ringing = true))
        assertFalse("still ringing, nobody stopped it", LostPhoneAlarm.mayRestore(saved = true, stopped = false, ringing = true))
        assertTrue("time ran out", LostPhoneAlarm.mayRestore(saved = true, stopped = false, ringing = false))
        assertFalse("nothing was changed", LostPhoneAlarm.mayRestore(saved = false, stopped = true, ringing = false))
    }
}
