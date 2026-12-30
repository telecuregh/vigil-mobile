package app.vigil.security.parental

import app.vigil.security.browser.BrowserRules
import app.vigil.security.browser.BrowserStep
import org.junit.Assert.*
import org.junit.Test
import java.util.Calendar
import java.util.TimeZone

class ParentalClockTest {
    private val ny = "America/New_York"; private val la = "America/Los_Angeles"
    private val min = 60_000L; private val hour = 60 * min
    private fun at(day: Int, h: Int, m: Int = 0, zone: String = ny) = Calendar.getInstance(TimeZone.getTimeZone(zone)).apply { clear(); set(2026, Calendar.DECEMBER, day, h, m) }.timeInMillis
    private val bed = ScreenTimeManager.Schedule(enabled = true)   // 21:00 to 07:00
    private fun asleep(s: ClockState, wall: Long) = ClockRules.inSchedule(bed, ClockRules.calendar(ClockRules.now(s, wall), s.zone))
    private val ten = at(10, 22)
    private val start = ClockRules.start(ClockReading(ten, 1_000, 1, ny))

    @Test fun settingTheClockBackDoesNotEndBedtime() {
        assertTrue(asleep(start, ten))
        val s = ClockRules.step(start, ClockReading(at(10, 15), 1_000 + min, 1, ny))
        assertTrue(asleep(s, at(10, 15))); assertTrue(ClockRules.changed(s))
        assertEquals(ten + min, ClockRules.now(s, at(10, 15)))
        // An hour later by the clock the child set.
        assertTrue(asleep(ClockRules.step(s, ClockReading(at(10, 16), 1_000 + min + hour, 1, ny)), at(10, 16)))
    }

    @Test fun aNewDayOnTheClockIsNotANewDay() {
        val s = ClockRules.step(start, ClockReading(at(11, 0, 5), 1_000 + min, 1, ny))
        assertEquals(10, ClockRules.calendar(ClockRules.now(s, at(11, 0, 5)), s.zone).get(Calendar.DAY_OF_MONTH))
    }

    @Test fun manySmallStepsAddUp() {
        var s = start; var wall = ten; var up = 1_000L
        repeat(120) { wall += 10_000 - min; up += 10_000; s = ClockRules.step(s, ClockReading(wall, up, 1, ny)) }
        assertEquals(ten + 120 * 10_000L, ClockRules.now(s, wall)); assertTrue(ClockRules.changed(s))
    }

    @Test fun anotherTimeZoneByHandDoesNotCountAndATripDoes() {
        val hand = ClockRules.step(start, ClockReading(ten + min, 1_000 + min, 1, la, autoZone = false))
        assertTrue(asleep(hand, ten + min)); assertEquals(ny, hand.zone); assertTrue(ClockRules.changed(hand))
        // "Automatic" switched on afterwards, and Android only keeps what was there.
        assertEquals(ny, ClockRules.step(hand, ClockReading(ten + 2 * min, 1_000 + 2 * min, 1, la, autoZone = true)).zone)
        assertEquals("", ClockRules.step(hand, ClockReading(ten + 2 * min, 1_000 + 2 * min, 1, ny, autoZone = true)).refusedZone)
        val trip = ClockRules.step(start, ClockReading(ten + min, 1_000 + min, 1, la, autoZone = true))
        assertEquals(la, trip.zone); assertFalse(ClockRules.changed(trip))
    }

    @Test fun aRestartDoesNotHelp() {
        val s = ClockRules.step(start, ClockReading(at(10, 15), 1_000 + min, 1, ny))
        val after = ClockRules.step(s, ClockReading(at(10, 15, 3), 40_000, 2, ny))
        assertTrue(asleep(after, at(10, 15, 3)))
        // Changed so shortly before the restart that nobody saw it: time still never runs back.
        val unseen = ClockRules.step(start, ClockReading(at(10, 15), 40_000, 2, ny))
        assertTrue(asleep(unseen, at(10, 15)))
    }

    @Test fun theInternetsTimeIsBelieved() {
        val s = ClockRules.step(start, ClockReading(at(10, 15), 1_000 + min, 1, ny))
        val back = ClockRules.step(s, ClockReading(ten + 2 * min, 1_000 + 2 * min, 1, ny, networkMs = ten + 2 * min + 40))
        assertEquals(0, back.offMs); assertFalse(ClockRules.changed(back))
        // A phone whose clock really was wrong is put right, also over bedtime's edge.
        val wrong = ClockRules.step(start, ClockReading(ten, 1_000, 1, ny, networkMs = at(10, 12)))
        assertFalse(asleep(wrong, ten))
        // Two readings that differ by milliseconds do not move the time.
        assertEquals(wrong.offMs, ClockRules.step(wrong, ClockReading(ten + min, 1_000 + min, 1, ny, networkMs = at(10, 12, 1) + 15)).offMs)
        val normal = ClockRules.step(start, ClockReading(ten + hour + 300, 1_000 + hour, 1, ny)); assertEquals(0, normal.offMs)
    }

    @Test fun schedulesAsBefore() {
        val school = ScreenTimeManager.Schedule(true, 8, 0, 15, 0, setOf(2, 3, 4, 5, 6))
        fun on(s: ScreenTimeManager.Schedule, ms: Long) = ClockRules.inSchedule(s, ClockRules.calendar(ms, ny))
        assertTrue(on(school, at(10, 8))); assertFalse(on(school, at(10, 15))); assertFalse("a Saturday", on(school, at(12, 10)))
        assertTrue(on(bed, at(10, 6, 59))); assertFalse(on(bed, at(10, 7))); assertFalse(on(bed.copy(enabled = false), at(10, 23)))
        val friday = bed.copy(daysOfWeek = setOf(Calendar.FRIDAY)); assertTrue(on(friday, at(12, 3))); assertFalse(on(friday, at(11, 3)))
    }

    @Test fun appsInstalledWhileVigilWasClosedAreFound() {
        assertEquals(setOf("com.new"), InstallRules.unseen(setOf("com.a"), setOf("com.a", "com.new"), emptySet()))
        assertEquals("the first look is the start", emptySet<String>(), InstallRules.unseen(null, setOf("com.a"), emptySet()))
        assertEquals("already decided", emptySet<String>(), InstallRules.unseen(setOf("com.a"), setOf("com.a", "com.no"), setOf("com.no")))
    }

    /** The order in the source: a refused app is closed before the question whether Screen Time is on, and taking it off keeps the refusal. */
    @Test fun aParentsNoStandsByItself() {
        val src = java.io.File("src/main/kotlin/app/vigil/security/parental")
        val rule = java.io.File(src, "ScreenTimeManager.kt").readText().substringAfter("private fun limitReason(").substringBefore("fun ownBrowserBlocked")
        val no = rule.indexOf("isAppApproved(pkg)")
        assertTrue(no > 0 && no < rule.indexOf("if (!config.enabled) return null")); assertTrue(no < rule.indexOf("activeExtensions[pkg]"))
        val removed = java.io.File(src, "AppCategoryManager.kt").readText().substringAfter("Intent.ACTION_PACKAGE_REMOVED -> {").substringBefore("private fun registerInstallReceiver")
        assertFalse("blockedApps.remove" in removed); assertFalse("overrides.remove" in removed)
    }

    @Test fun vigilsOwnBrowserKeepsTheRules() {
        fun step(url: String, time: String? = null, filtered: String? = null, safe: Boolean = false, yt: Boolean = false) = BrowserRules.step(url, time, filtered, safe, yt)
        assertEquals(BrowserStep.Open, step("https://example.com/a"))
        assertEquals(BrowserStep.Stop("All apps are paused"), step("https://example.com", time = "All apps are paused"))
        assertTrue(step("https://bad.example", filtered = "Adult Content") is BrowserStep.Stop)
        assertEquals(BrowserStep.Instead("https://www.google.com/search?q=cats&safe=active"), step("https://www.google.com/search?q=cats&safe=off", safe = true))
        assertEquals(BrowserStep.Open, step("https://www.google.com/search?q=cats&safe=active", safe = true))
        assertEquals(BrowserStep.Instead("https://www.bing.com/search?q=a&adlt=strict#x"), step("https://www.bing.com/search?q=a#x", safe = true))
        assertEquals(BrowserStep.Instead("https://duckduckgo.com/?q=a&kp=1"), step("https://duckduckgo.com/?q=a", safe = true))
        assertEquals(BrowserStep.Open, step("https://www.google.com/", safe = true)); assertEquals(BrowserStep.Open, step("https://google.com.evil.example/?q=a", safe = true))
        assertEquals(BrowserStep.Stop(BrowserRules.YOUTUBE), step("https://m.youtube.com/watch?v=1", yt = true)); assertEquals(BrowserStep.Open, step("https://notyoutube.com", yt = true))
    }
}
