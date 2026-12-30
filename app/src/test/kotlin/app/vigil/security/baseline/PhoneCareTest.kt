package app.vigil.security.baseline

import kotlinx.serialization.json.Json
import kotlinx.serialization.encodeToString
import org.junit.Assert.*
import org.junit.Test

class PhoneCareTest {
    private fun sample(day:Long)=CareReading(day,2,75,false,18000,250000,4300,false)
    private fun week()=(1L..7L).fold(CareHistory()) { h,i -> h.learn(sample(i),false) }

    @Test fun priorFormatsRemainOptedOut() {
        assertNull(Json.decodeFromString<BaselineState>("{}").care)
        val s=BaselineState(care=week())
        assertEquals(s,Json.decodeFromString<BaselineState>(Json.encodeToString(s)))
        assertNull(s.copy(care=null).care)
    }
    @Test fun oneWindowPerDayAndNoPendingInputs() {
        val a=week()
        assertEquals(a,a.learn(sample(8),true))
        assertEquals(a,a.learn(sample(7).copy(plugged=true),false))
        assertEquals(7,a.learn(sample(7),false).samples.size)
        assertEquals(1,a.learn(sample(50),false).samples.size)
        assertTrue(a.comparison(sample(8).copy(slot=0)).contains("0 of 7"))
        assertTrue(a.comparison(sample(7)).contains("6 of 7"))
    }
    @Test fun compareWithoutMistakingChargingForTypicalUsage() {
        val a=week()
        assertTrue(a.comparison(sample(8).copy(battery=10)).contains("unusually low"))
        assertFalse(a.comparison(sample(8).copy(battery=10,plugged=true)).contains("unusually low"))
        assertFalse(a.comparison(sample(8).copy(battery=null)).contains("unusually low"))
        assertTrue(a.comparison(sample(8).copy(freeMB=400)).contains("unusually low"))
        assertFalse(a.comparison(sample(8)).contains("unusually low"))
        assertTrue(a.comparison(sample(8).copy(availableMB=900)).contains("unusually low"))
    }
    @Test fun onlyDirectRequestsOpenReview() {
        assertTrue(PhoneCare.asked("Hey Vigil, optimize my phone"))
        assertTrue(PhoneCare.asked("Can you speed up my phone?"))
        assertFalse(PhoneCare.asked("That message says optimize my phone"))
        assertFalse(PhoneCare.asked("yes"))
        assertFalse(PhoneCare.asked("delete my files"))
    }
}
