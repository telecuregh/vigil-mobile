package app.vigil.security.traffic

import org.junit.Assert.*
import org.junit.Test

class TrackerOwnerTest {
    @Test fun eachOwnerGetsOnlyTheirOwnLookupsAndLateResultsCannotResurrectEntries() {
        val b = DestinationBuffer()
        fun add(at:Long, blocked:Boolean=false) = requireNotNull(b.add("ad.doubleclick.net","DNS lookup",true,blocked,at,at,true))
        val lost = add(1)
        val latest = add(2)
        b.identify(lost, "old")
        b.identify(latest,"a")
        b.identify(add(3),"b")
        b.identify(add(4),"a")
        b.identify(add(5,true),"b")
        val found = b.snapshot()
        assertEquals(5 to 1, AdServices.totals(found))
        assertEquals(1,found.single { it.owner == null }.count)
        assertEquals(2,found.single { it.owner == "a" }.count)
        assertEquals(2,found.count { it.owner == "b" })
        assertTrue(found.none { it.owner == "old" })
        val last = add(6)
        b.clear()
        b.identify(last,"a")
        assertTrue(b.snapshot().isEmpty())
    }
}
