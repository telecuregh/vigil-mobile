package app.vigil.security.driving

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DriveRulesTest {
    private val log = ArrayList<Long>()
    private val awake = DriveAwake({ log += it }, { log += 0L })

    @Test fun theProcessorIsKeptOnOnlyDuringADriveOrAQuestion() {
        awake.update(driving = false, asking = false)
        assertTrue("watching for a drive costs nothing", log.isEmpty())
        awake.update(true, false); awake.update(true, false)
        assertEquals("renewed by each position", 2, log.size)
        awake.update(true, true); awake.update(false, true)
        assertTrue("the question outlives the drive", log.none { it == 0L })
        awake.update(false, false); awake.update(false, false)
        assertEquals("let go once", 1, log.count { it == 0L })
    }

    @Test fun everyHoldEndsByItself() {
        awake.update(true, false); awake.update(true, true)
        assertTrue(log.all { it in 1..5 * 60_000L })
        assertTrue("longer than the 30 seconds and the sending", DriveAwake.ASKING_MS > 60_000L)
    }

    @Test fun aJoltAndASuddenStopAreACrash() {
        val speeds = listOf(10_000L to 20.0, 12_000L to 20.0, 14_000L to 0.5)
        assertTrue(probableStop(speeds, 12_500, 14_000, 0.5, 14_100))
        assertFalse("still moving", probableStop(speeds, 12_500, 14_000, 15.0, 14_100))
        assertFalse("a dropped phone in a parked car", probableStop(listOf(10_000L to 0.0), 12_500, 14_000, 0.0, 14_100))
        assertFalse("too long ago", probableStop(speeds, 12_500, 14_000, 0.5, 19_000))
    }
}
