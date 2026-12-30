package app.vigil.security.motion

import org.junit.Assert.*
import org.junit.Test
import java.util.Random
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.sin

/** Synthetic traces at 50 Hz. They check the rules, not real-world accuracy, which needs recordings from real phones. */
class MotionDetectorsTest {
    private class Trace {
        val rnd = Random(7)
        var t = 0L
        val samples = ArrayList<DoubleArray>()   // t, x, y, z, gyro

        /** [shape] gives acceleration magnitude along the direction [dir], and rotation, for each millisecond into the part. */
        fun part(ms: Int, dir: DoubleArray = UP, noise: Double = 0.05, gyro: (Int) -> Double = { 0.1 }, shape: (Int) -> Double = { G }): Trace {
            var i = 0
            while (i < ms) {
                val m = shape(i) + rnd.nextGaussian() * noise
                samples.add(doubleArrayOf(t.toDouble(), m * dir[0], m * dir[1], m * dir[2], gyro(i)))
                t += 20; i += 20
            }
            return this
        }
        fun steps(ms: Int, amp: Double, hz: Double, dir: DoubleArray = UP, gyro: Double = 0.8) =
            part(ms, dir, 0.3, { gyro }) { G + amp * sin(2 * PI * hz * it / 1000.0) }

        fun snatches(): Int {
            val d = SnatchDetector()
            return samples.count { s -> val t = s[0].toLong(); d.onGyro(t, s[4]); d.onAccel(t, kotlin.math.sqrt(s[1] * s[1] + s[2] * s[2] + s[3] * s[3])) }
        }
        fun falls(): Int { val d = FallDetector(); return samples.count { d.onAccel(it[0].toLong(), it[1], it[2], it[3]) } }
    }

    private fun held() = Trace().part(3000, noise = 0.4)
    private fun Trace.yank(dir: DoubleArray = UP) = part(200, dir, 0.5, { 7.0 }) { G + 22.0 }

    // ---- snatch ----
    @Test fun grabAndRunLocksOnce() = assertEquals(1, held().yank().steps(4000, 9.0, 2.8, gyro = 2.0).snatches())
    @Test fun grabWhileStrollingLocks() = assertEquals(1, Trace().steps(3000, 2.0, 1.8).yank().steps(4000, 9.0, 2.8).snatches())
    @Test fun walkingDoesNot() = assertEquals(0, Trace().steps(20_000, 3.5, 1.9).snatches())
    @Test fun runningDoesNot() = assertEquals(0, Trace().steps(20_000, 18.0, 2.8, gyro = 4.0).snatches())
    @Test fun breakingIntoARunForTheBusDoesNot() {
        val tr = held()
        for (amp in listOf(4.0, 7.0, 10.0, 13.0, 17.0)) tr.steps(700, amp, 2.8, gyro = 3.5)
        assertEquals(0, tr.steps(5000, 18.0, 2.8, gyro = 4.0).snatches())
    }
    @Test fun droppedPhoneDoesNot() = assertEquals(0, held().part(450, gyro = { 4.0 }) { 0.8 }.part(100, gyro = { 8.0 }) { 45.0 }
        .part(5000, noise = 0.02) { G }.snatches())
    @Test fun setDownHardDoesNot() = assertEquals(0, held().part(120, gyro = { 3.5 }) { G + 20 }.part(5000, noise = 0.02).snatches())
    @Test fun carBumpsDoNot() {
        val tr = Trace().part(3000, noise = 0.7)
        repeat(5) { tr.part(100, gyro = { 0.6 }) { G + 17 }.part(1500, noise = 0.7) }
        // A jolt that also twists the phone still fails: the hand does not keep moving hard afterwards.
        tr.part(100, gyro = { 5.0 }) { G + 17 }.part(5000, noise = 0.7)
        assertEquals(0, tr.snatches())
    }
    @Test fun aHardMoveWithoutTwistDoesNot() = assertEquals(0, held().part(200) { G + 22.0 }.steps(4000, 9.0, 2.8).snatches())
    @Test fun noHistoryMeansNoGuess() = assertEquals(0, Trace().yank().steps(4000, 9.0, 2.8).snatches())

    // ---- fall ----
    private fun standing() = Trace().part(3000, UP, 0.3)
    private fun Trace.tumble() = part(350, UP) { 1.5 }.part(100, FLAT) { 38.0 }.part(600, FLAT, 3.0)

    @Test fun fallThenStillRaisesOnce() = assertEquals(1, standing().tumble().part(14_000, FLAT, 0.15).falls())
    @Test fun gettingUpCancels() = assertEquals(0, standing().tumble().part(3000, FLAT, 0.1).steps(12_000, 3.0, 1.8).falls())
    @Test fun droppedAndPickedUpDoesNot() = assertEquals(0, standing().tumble().part(4000, FLAT, 0.02).part(200, UP) { 18.0 }.part(12_000, UP, 0.4).falls())
    // Documented limit: indistinguishable from a fall, so the countdown has to catch it.
    @Test fun droppedAndLeftDoesRaise() = assertEquals(1, standing().tumble().part(14_000, FLAT, 0.02).falls())
    @Test fun jumpingAndStandingStillDoesNot() = assertEquals(0, standing().part(350) { 1.5 }.part(100) { 32.0 }.part(14_000, UP, 0.2).falls())
    @Test fun runningDoesNotFall() = assertEquals(0, Trace().steps(30_000, 14.0, 2.8).falls())
    @Test fun sittingDownHardDoesNot() = assertEquals(0, standing().part(120) { 7.0 }.part(80, FLAT) { 22.0 }.part(14_000, FLAT, 0.1).falls())
    @Test fun setDownHardDoesNotFall() = assertEquals(0, standing().part(120) { G + 20 }.part(14_000, FLAT, 0.02).falls())
    @Test fun carBumpsDoNotFall() {
        val tr = Trace().part(3000, FLAT, 0.7)
        repeat(8) { tr.part(100, FLAT) { 3.0 }.part(100, FLAT) { 27.0 }.part(2000, FLAT, 0.7) }
        assertEquals(0, tr.falls())
    }
    // Documented limit.
    @Test fun slowSlumpIsMissed() = assertEquals(0, standing().part(1500) { 8.0 }.part(14_000, FLAT, 0.1).falls())

    // ---- countdown ----
    @Test fun countdownSendsOnceAndOnlyWhenTimeIsUp() {
        val c = FallCountdown()
        assertTrue(c.start(1000)); assertFalse(c.start(20_000))
        assertFalse(c.send(30_999)); assertEquals(1, c.secondsLeft(30_999))
        assertTrue(c.send(31_000)); assertFalse(c.send(32_000))
    }
    @Test fun imOkStopsIt() { val c = FallCountdown(); c.start(0); assertTrue(c.cancel()); assertFalse(c.send(60_000)); assertFalse(c.cancel()) }
    @Test fun needHelpSendsAtOnce() { val c = FallCountdown(); assertFalse(c.send(0, true)); c.start(0); assertTrue(c.send(1, true)) }

    @Test fun fallAlertSaysWhenItCannotHelp() {
        assertTrue("Nobody can be texted" in MotionWording.fallProblem(false, 1, true)!!)
        assertTrue("Nobody can be texted" in MotionWording.fallProblem(true, 0, true)!!)
        assertTrue("I'm OK" in MotionWording.fallProblem(true, 1, false)!!)
        assertNull(MotionWording.fallProblem(true, 1, true))
    }
    @Test fun noLocationMeansNoPromiseOfOne() {
        assertEquals("This is an emergency. I need help.", app.vigil.security.sos.SosText.withoutLocation("This is an emergency. I need help — see my location below."))
        assertEquals("Call me", app.vigil.security.sos.SosText.withoutLocation("Call me"))
    }
    @Test fun wordingAdmitsTheLimits() {
        val fall = MotionWording.FALL_LIMITS.joinToString(" ")
        assertTrue("miss some falls" in fall && "not a medical device" in fall)
        assertTrue(MotionWording.SNATCH_LIMITS.any { it.startsWith("It can miss") } && MotionWording.SNATCH_LIMITS.any { "Theft Detection Lock" in it })
    }

    private companion object {
        const val G = 9.81
        val UP = doubleArrayOf(0.0, 1.0, 0.0)
        val FLAT = doubleArrayOf(0.0, 0.0, 1.0)
    }
}
