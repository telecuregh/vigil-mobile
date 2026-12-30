package app.vigil.security.ai.live

import app.vigil.security.radar.CameraShot
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer

class LivePaceTest {
    private fun scene(vararg facts: String, risk: Boolean = false) = LiveScene(LiveKind.CAMERA_IR, facts.toList(), risk, true)
    private val view = LiveView("A dark room.", Concern.NONE, "Keep going.", false, 1)

    @Test fun looksOnceAndThenOnlyWhenSomethingChanged() {
        val p = LivePace()
        val s = scene("Spots: 0")
        assertTrue(p.wants(0, s, false))
        p.began(0, s); p.ended(1_000, true)
        assertFalse(p.wants(60_000, s, false))
        assertTrue(p.wants(60_000, scene("Spots: 1"), false))
        assertTrue(p.wants(60_000, scene("Spots: 0", risk = true), false))
    }

    @Test fun keepsFourSecondsBetweenLooksAndRestsLongerAfterASlowOne() {
        val p = LivePace()
        p.began(0, scene("Spots: 0")); p.ended(1_000, true)
        assertFalse(p.wants(4_900, scene("Spots: 1"), true))
        assertTrue(p.wants(5_000, scene("Spots: 1"), true))
        p.began(5_000, scene("Spots: 1")); p.ended(25_000, true)
        assertFalse(p.wants(34_900, scene("Spots: 2"), true))
        assertTrue(p.wants(35_000, scene("Spots: 2"), true))
    }

    @Test fun aMovingCameraPictureIsLookedAtEveryTwelveSeconds() {
        val p = LivePace(); val s = scene("Spots: 0")
        p.began(0, s); p.ended(1_000, true)
        assertFalse(p.wants(11_900, s, true))
        assertTrue(p.wants(12_000, s, true))
        assertFalse(p.wants(12_000, s, false))
        p.noFrame(12_000)
        assertFalse(p.wants(15_900, s, true))
        assertTrue(p.wants(16_000, s, true))
    }

    @Test fun nothingRunningIsNotLookedAt() = assertFalse(LivePace().wants(0, scene(), true))

    @Test fun waitsLongerAfterEveryFailureUpToAMinute() {
        val p = LivePace(); val s = scene("Spots: 0")
        var t = 0L
        val waits = List(6) { p.began(t, s); p.ended(t, false); val from = t; while (!p.wants(t, s, false)) t += 1_000; t - from }
        assertEquals(listOf(8_000L, 16_000L, 32_000L, 60_000L, 60_000L, 60_000L), waits)
        p.began(t, s); p.ended(t, true)
        assertTrue(p.wants(t + 4_000, scene("Spots: 1"), false))
    }

    @Test fun countersAndSmallSwingsAreNoChange() {
        fun changed(a: String, b: String) = LivePace.changed(scene(a), scene(b))
        assertFalse(changed("Frames analyzed: 10", "Frames analyzed: 900"))
        assertFalse(changed("Magnetic field: 40 microtesla", "Magnetic field: 90 microtesla"))
        assertFalse(changed("Its signal: -63 dBm", "Its signal: -66 dBm"))
        assertTrue(changed("Its signal: -63 dBm", "Its signal: -71 dBm"))
        assertTrue(changed("Tags: 0", "Tags: 1"))
        assertTrue(changed("Connection: 4G", "Connection: 2G"))
        assertTrue(changed("Its signal is steady", "Its signal is getting stronger"))
    }

    @Test fun onlyARisingConcernIsSaidAndNotOverAndOver() {
        val r = ConcernRise()
        assertFalse(r.rose(0, Concern.NONE))
        assertTrue(r.rose(1_000, Concern.LOOK))
        assertTrue(r.rose(2_000, Concern.WARN))
        assertFalse(r.rose(3_000, Concern.LOOK))
        assertFalse(r.rose(4_000, Concern.WARN))
        assertFalse(r.rose(5_000, Concern.NONE))
        assertTrue(r.rose(70_000, Concern.WARN))
    }

    @Test fun theCardIsNeverCalmerThanTheDetectors() {
        val calm = LiveUi(LivePhase.WATCHING, view)
        assertEquals(Concern.NONE, calm.concern(false))
        assertEquals(Concern.LOOK, calm.concern(true))
        assertEquals(Concern.WARN, LiveUi(LivePhase.WATCHING, view.copy(concern = Concern.WARN)).concern(true))
        assertEquals(Concern.LOOK, LiveUi().concern(true))
        assertNull(LiveUi().concern(false))
    }

    @Test fun heatAndBatterySaverStopTheAi() {
        assertEquals(LiveRest.HEAT, LiveRest.of(3, 3, true))
        assertEquals(LiveRest.SAVER, LiveRest.of(2, 3, true))
        assertEquals(LiveRest.NONE, LiveRest.of(2, 3, false))
    }

    /** Runs the real loop on a clock that jumps; every look takes [cost] ms. */
    private class Run(val until: Long, val cost: Long = 1_000) {
        var clock = 0L
        val looks = ArrayList<Pair<Long, String?>>()
        val shown = ArrayList<LiveUi>()
        fun go(scene: (Long) -> LiveScene, frame: (() -> String?)? = null, moving: Boolean = true, rest: (Long) -> LiveRest = { LiveRest.NONE },
               available: Boolean = true, installed: Boolean = true, sees: Boolean = true, answer: LiveView?) = runBlocking {
            try {
                LiveWatch<String>({ scene(clock) }, frame, moving, { rest(clock) }, { available }, { installed }, { sees },
                    { _, f -> looks += clock to f; clock += cost; answer }, { clock }, { clock += it; if (clock > until) throw CancellationException("end") }, { shown += it }).run()
            } catch (_: CancellationException) {}
        }
    }

    @Test fun theLoopLooksWithTheCameraAndShowsTheAnswer() {
        val r = Run(40_000).apply { go({ scene("Spots: 0") }, { "picture" }, answer = view) }
        assertEquals(listOf(0L, 12_000L, 24_000L, 36_000L), r.looks.map { it.first })
        assertTrue(r.looks.all { it.second == "picture" })
        assertEquals(LiveUi(LivePhase.LOOKING, null), r.shown.first())
        assertEquals(LiveUi(LivePhase.WATCHING, view), r.shown.last())
    }

    @Test fun oneStillPictureIsLookedAtOnce() = assertEquals(1, Run(60_000).apply { go({ scene("Pictures checked: 1") }, { "picture" }, moving = false, answer = view) }.looks.size)
    @Test fun aModelWithoutEyesIsNotAskedAgainAndAgain() = assertEquals(listOf<String?>(null), Run(60_000).apply { go({ scene("Spots: 0") }, { "picture" }, sees = false, answer = view) }.looks.map { it.second })

    @Test fun noLookWhileHotUnavailableOrIdle() {
        fun phase(run: Run) = run.also { assertTrue(it.looks.isEmpty()) }.shown.last().phase
        assertEquals(LivePhase.HEAT, phase(Run(20_000).apply { go({ scene("a") }, rest = { LiveRest.HEAT }, answer = view) }))
        assertEquals(LivePhase.SAVER, phase(Run(20_000).apply { go({ scene("a") }, rest = { LiveRest.SAVER }, answer = view) }))
        assertEquals(LivePhase.NEEDS_MODEL, phase(Run(20_000).apply { go({ scene("a") }, available = false, installed = false, answer = view) }))
        assertEquals(LivePhase.HELD, phase(Run(20_000).apply { go({ scene("a") }, available = false, answer = view) }))
        assertEquals(LivePhase.IDLE, phase(Run(20_000).apply { go({ scene() }, answer = view) }))
        // It starts by itself when the phone has cooled down.
        assertTrue(Run(20_000).apply { go({ scene("a") }, rest = { if (it < 8_000) LiveRest.HEAT else LiveRest.NONE }, answer = view) }.looks.single().first >= 8_000)
    }

    @Test fun noAnswerIsSaidPlainly() = assertEquals(LiveUi(LivePhase.NO_ANSWER, null), Run(5_000).apply { go({ scene("a") }, answer = null) }.shown.last())

    @Test fun aCameraFrameIsShrunkAndTurnedUpright() {
        // 4 x 2 sensor picture, brightness 0..7, no color.
        val y = ByteBuffer.wrap(ByteArray(8) { it.toByte() })
        val gray = ByteBuffer.wrap(ByteArray(4) { 128.toByte() })
        fun shot(turn: Int, side: Int = 640) = CameraShot.copy(y, gray, gray, 4, 2, 4, 2, 1, turn, side).let { s -> Triple(s.width, s.height, s.argb().map { it and 0xFF }) }
        assertEquals(Triple(4, 2, listOf(0, 1, 2, 3, 4, 5, 6, 7)), shot(0))
        assertEquals(Triple(2, 4, listOf(4, 0, 5, 1, 6, 2, 7, 3)), shot(90))
        assertEquals(Triple(4, 2, listOf(7, 6, 5, 4, 3, 2, 1, 0)), shot(180))
        assertEquals(Triple(2, 4, listOf(3, 7, 2, 6, 1, 5, 0, 4)), shot(270))
        assertEquals(Triple(2, 1, listOf(0, 2)), shot(0, 2))
    }
}
