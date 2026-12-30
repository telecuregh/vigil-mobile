package app.vigil.security.radar

import app.vigil.security.radar.SignalFollower.Trend
import app.vigil.security.radar.SkimmerRules.Grade
import org.junit.Assert.*
import org.junit.Test

class SkimmerRulesTest {
    private val none = SkimmerRules.UNCATEGORIZED
    private fun grade(name: String?, mac: String, kind: Int? = none, le: Boolean = false) = SkimmerRules.judge(name, mac, kind, le).grade

    /** Every address prefix in the study's table of 64 recovered skimmers, with and without a name. */
    @Test fun everyRecoveredKindIsCaught() {
        for (p in listOf("00:06:66", "98:D3:31", "98:D3:35", "20:13:04", "20:17:11", "20:18:01", "20:18:04", "20:18:07", "20:18:08", "20:18:09", "20:18:10", "20:18:11"))
            for (n in listOf(null, "", "RNBT-3F2A", "HC-05", "HC-06", "John's iPhone", "table", "4471")) assertEquals("$p $n", Grade.SUSPECT, grade(n, "$p:1a:2b:3c"))
        assertEquals(Grade.SUSPECT, grade("HC-05", "AB:CD:EF:01:02:03"))
    }

    @Test fun ordinaryDevicesAreNot() {
        assertEquals(Grade.NONE, grade("Galaxy Buds", "00:06:66:01:02:03", 0x0400))     // says it is audio
        assertEquals(Grade.NONE, grade("My phone", "20:18:09:01:02:03", 0x0200))        // says it is a phone
        assertEquals(Grade.NONE, grade(null, "20:18:09:01:02:03", le = true))            // a random low energy address
        assertEquals(Grade.NONE, grade(null, "20:18:09:01:02:03", null))                 // too little known yet
        assertEquals(Grade.NONE, grade("Some sensor", "AC:23:3F:01:02:03"))
        for (m in listOf("20:16:D8:01:02:03", "20:17:42:01:02:03", "20:18:0E:01:02:03", "20:47:01:01:02:03", "FC:58:FA:01:02:03")) assertEquals(m, Grade.NONE, grade(null, m))
    }

    @Test fun equipmentWithTheSameRadioIsToldApart() {
        for (n in listOf("Teletrac 88", "OBDII", "Speed Sign 4", "Truck Scale")) assertEquals(n, Grade.EQUIPMENT, grade(n, "00:06:66:01:02:03"))
    }

    @Test fun closerFartherAndLost() {
        val f = SignalFollower(); var t = 0L
        fun hear(vararg r: Int) = r.forEach { t += 5_000; f.add(it, t) }
        assertEquals(Trend.WAITING, f.trend(t))
        hear(-80, -79, -81); assertEquals(Trend.WAITING, f.trend(t))
        hear(-78, -80, -79); assertEquals(Trend.STEADY, f.trend(t))
        hear(-68, -66, -64); assertEquals(Trend.CLOSER, f.trend(t))
        assertEquals(-66, f.level(t))
        hear(-79, -80, -82); assertEquals(Trend.FARTHER, f.trend(t))
        assertEquals(-66, f.best)
        assertEquals(Trend.LOST, f.trend(t + 60_000)); assertNull(f.level(t + 60_000))
    }

    @Test fun oneWildReadingChangesNothing() {
        val f = SignalFollower(); var t = 0L
        for (r in listOf(-75, -76, -75, -75, -40, -76)) { t += 5_000; f.add(r, t) }
        assertEquals(Trend.STEADY, f.trend(t)); assertEquals(-75, f.level(t))
        f.add(-32768, t); f.add(0, t); assertEquals(-75, f.level(t))
        assertTrue(f.best!! < SignalFollower.NEAR)
    }
}
