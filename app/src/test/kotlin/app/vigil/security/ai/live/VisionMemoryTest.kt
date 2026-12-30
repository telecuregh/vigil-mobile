package app.vigil.security.ai.live

import app.vigil.security.ai.AiModels
import app.vigil.security.ai.BackendMemory
import app.vigil.security.ai.TurnQueue
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class VisionMemoryTest {
    private val store = HashMap<String, String>()
    /** Each call is a new start of the app. */
    private fun start() = VisionMemory({ store[it] }, { k, v -> if (v == null) store.remove(k) else store[k] = v })
    private val m = AiModels.SMART
    private val both = listOf(BackendMemory.GPU, BackendMemory.CPU)
    private val cpu = listOf(BackendMemory.CPU)

    @Test fun graphicsChipFirstThenTheProcessorThenNothing() {
        val v = start()
        assertEquals(both, v.order(m, "b", true))
        assertEquals(cpu, v.order(m, "b", false))
        v.trying(m, "b", BackendMemory.GPU); v.failed(m, "b", BackendMemory.GPU)
        assertEquals(cpu, start().order(m, "b", true))
        v.trying(m, "b", BackendMemory.CPU); v.failed(m, "b", BackendMemory.CPU)
        assertEquals(emptyList<String>(), start().order(m, "b", true))
        // A new version of the app or Android gets a new try.
        assertEquals(both, start().order(m, "c", true))
    }

    @Test fun aRunThatEndedWhileLoadingOrLookingSwitchesPicturesOff() {
        start().trying(m, "b", BackendMemory.GPU)
        assertEquals(emptyList<String>(), start().order(m, "b", true))
        start().notCrashed(m, "b")   // Android says the person closed the app
        assertEquals(both, start().order(m, "b", true))
        val v = start()
        v.trying(m, "b", BackendMemory.GPU); v.works(m, "b", BackendMemory.GPU)
        assertFalse(v.proven(m, "b", BackendMemory.GPU))
        v.tested(m, "b", BackendMemory.GPU)
        assertTrue(v.proven(m, "b", BackendMemory.GPU))
        v.looking(m, "b", true)
        assertEquals(both, v.order(m, "b", true))   // its own note is no crash
        assertEquals(emptyList<String>(), start().order(m, "b", true))
        v.looking(m, "b", false)
        assertEquals(both, start().order(m, "b", true))
        v.off(m, "b")
        assertEquals(emptyList<String>(), start().order(m, "b", true))
    }

    @Test fun theTestPictureNeedsTheRightColor() {
        assertTrue(VisionMemory.sensible("Red."))
        assertFalse(VisionMemory.sensible("I cannot see a picture"))
        assertFalse(VisionMemory.sensible("Bored"))
    }

    @Test fun aLookGivesWayToAPersonAndNeverWaits() {
        val hurried = CountDownLatch(1)
        val q = TurnQueue { hurried.countDown() }
        val started = CountDownLatch(1)
        var saw = false
        val look = Thread { q.run(TurnQueue.Who.LIVE, 0) { started.countDown(); hurried.await(5, TimeUnit.SECONDS); saw = q.wanted } }.apply { start() }
        started.await()
        assertNull(q.run(TurnQueue.Who.WARM, 0) { 1 })   // warming up is no reason to end a look
        assertEquals(1L, hurried.count)
        assertEquals("answer", q.run(TurnQueue.Who.CHAT, 5_000) { assertNull(null); "answer" })
        look.join(5_000)
        assertTrue(saw)
        assertFalse(q.wanted)
        q.run(TurnQueue.Who.CHAT, 0) { Thread { assertNull(q.run(TurnQueue.Who.LIVE, 0) { 1 }) }.apply { start(); join() } }
    }
}
