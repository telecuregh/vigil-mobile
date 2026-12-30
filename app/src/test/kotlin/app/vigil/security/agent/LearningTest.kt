package app.vigil.security.agent

import java.time.ZoneOffset
import java.time.ZonedDateTime
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LearningTest {
    private fun at(day: Int, hour: Int, minute: Int = 0) =
        ZonedDateTime.of(2026, 12, day, hour, minute, 0, 0, ZoneOffset.UTC).toInstant().toEpochMilli()
    private fun toggle(setting: String, on: Boolean) = listOf(Request.Act(AgentStep.Toggle(setting, on)))
    private val wifiOff = toggle("wifi", false)
    private val later = Learning.PROBATION + 1

    private fun did(s: Learned, r: List<Request>, now: Long) = Learning.success(Learning.asked(s, r, now), r, now)
    private fun habit(s: Learned, now: Long) = Learning.settle(s, now).habits.mapNotNull { Learning.suggestion(it, ZoneOffset.UTC) }

    @Test fun `a habit needs three days, and the usual time is offered`() {
        var s = Learned()
        for (hour in listOf(9, 13, 17)) s = did(s, wifiOff, at(1, hour))
        assertTrue(habit(s, at(1, 23)).isEmpty())
        s = Learned()
        s = did(s, wifiOff, at(1, 22)); s = did(s, wifiOff, at(2, 22, 10))
        assertTrue(habit(s, at(2, 23)).isEmpty())
        s = did(s, wifiOff, at(3, 21, 50))
        assertEquals("turn off wifi", habit(s, at(3, 23)).single().plan)
        assertNotNull(habit(s, at(3, 23)).single().minute)
        var scattered = Learned()
        for ((d, h) in listOf(1 to 3, 2 to 11, 3 to 19)) scattered = did(scattered, wifiOff, at(d, h))
        assertNull(habit(scattered, at(3, 23)).single().minute)
    }

    @Test fun `changed back or asked again shortly after does not count`() {
        var s = did(Learned(), wifiOff, at(1, 9))
        s = did(s, toggle("wifi", true), at(1, 9, 2))
        assertEquals(listOf("turn on wifi"), Learning.settle(s, at(1, 12)).habits.map { it.plan })
        s = did(did(Learned(), wifiOff, at(1, 9)), wifiOff, at(1, 9, 1))
        assertEquals(1, Learning.settle(s, at(1, 12)).habits.single().times.size)
        // A second try that fails takes the first with it.
        s = Learning.asked(did(Learned(), wifiOff, at(1, 9)), wifiOff, at(1, 9, 1))
        assertTrue(Learning.settle(s, at(1, 12)).habits.isEmpty())
        // Another level of the same thing is a fix.
        val v = { p: Int -> listOf(Request.Act(AgentStep.Level("media", p))) }
        s = did(did(Learned(), v(80), at(1, 9)), v(30), at(1, 9, 1))
        assertEquals(listOf("set volume to 30%"), Learning.settle(s, at(1, 12)).habits.map { it.plan })
    }

    @Test fun `a mistake asks first and takes the habit away, in any wording`() {
        var s = Learned()
        for (d in 1..3) s = did(s, wifiOff, at(d, 22))
        s = Learning.mistake(s, "please turn off wifi", wifiOff, at(3, 22, 1))
        assertTrue(habit(s, at(4, 1)).isEmpty())
        assertNotNull(Learning.avoided(s, "switch wifi off", wifiOff, at(4, 1)))
        assertNull(Learning.avoided(s, "turn on wifi", toggle("wifi", true), at(4, 1)))
        assertTrue(Learning.forPlanner(s, 500).contains("turn off wifi"))
        assertNull(Learning.avoided(s, "turn off wifi", wifiOff, at(3, 22) + Learning.MISTAKE_KEEP + later))
    }

    @Test fun `message words and secrets are never kept`() {
        for (words in listOf("send hi to Sam on whatsapp", "open chrome and type hunter2", "reply saying yes",
            "open the app and enter 48213377", "my password is abc", "envía un mensaje a Ana")) {
            assertEquals(words, "", Learning.keep(words))
            assertTrue(Learning.mistake(Learned(), words, listOf(Request.Goal(words)), at(1, 9)).mistakes.isEmpty())
        }
        val s = Learning.mistake(Learned(), "open youtube and play jazz", listOf(Request.Goal("open youtube and play jazz")), at(1, 9))
        assertEquals("open youtube and play jazz", s.mistakes.single().said)
    }

    @Test fun `only switches form habits, and never ones that hide a lost phone`() {
        assertFalse(Learning.habitForming(listOf(Request.Goal("order pizza"))))
        assertFalse(Learning.habitForming(wifiOff + Request.Search("loans", false)))
        assertFalse(Learning.habitForming(toggle("location", false)))
        assertFalse(Learning.habitForming(toggle("airplane", true)))
        assertTrue(Learning.habitForming(toggle("location", true)))
    }

    @Test fun `habits go stale`() {
        var s = Learned()
        for (d in 1..3) s = did(s, wifiOff, at(d, 22))
        assertTrue(Learning.settle(s, at(3, 22) + Learning.HABIT_KEEP + later).habits.isEmpty())
    }

    @Test fun `what is offered as a routine reads back as the same steps`() {
        val steps = listOf("wifi", "bluetooth", "mobile_data", "airplane", "location", "hotspot", "dnd", "auto_rotate", "dark_mode", "battery_saver")
            .flatMap { listOf(AgentStep.Toggle(it, true), AgentStep.Toggle(it, false)) } +
            listOf("media", "ring", "brightness").map { AgentStep.Level(it, 30) }
        for (step in steps) {
            val r = listOf(Request.Act(step))
            assertEquals(Learning.plan(r), r, Understand.parse(Learning.plan(r)))
        }
    }

    @Test fun `corrections in English and Spanish, and nothing wider`() {
        for (w in listOf("that was wrong", "Don't do that again", "no, that's not what I asked", "eso estuvo mal", "no vuelvas a hacer eso", "no lo hagas de nuevo"))
            assertTrue(w, Learning.isWrong(w))
        for (w in listOf("what was wrong with my phone", "is that wrong", "don't do that until 5", "turn off wifi"))
            assertFalse(w, Learning.isWrong(w))
        assertTrue(Learning.isAnyway("do it anyway"))
        assertTrue(Learning.isAnyway("hazlo de todos modos"))
    }
}
