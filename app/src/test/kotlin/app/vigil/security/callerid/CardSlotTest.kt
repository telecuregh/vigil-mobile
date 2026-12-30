package app.vigil.security.callerid

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CardSlotTest {
    private val log = ArrayList<String>()
    private val slot = CardSlot<String> { log += "-$it" }

    @Test fun aNewCardStaysAndTheOldOneGoesFirst() {
        slot.show("a") { log += "+$it" }
        assertEquals("a", slot.now)
        slot.show("b") { log += "+$it" }
        assertEquals(listOf("+a", "-a", "+b"), log)
        assertEquals("b", slot.now)
    }

    @Test fun theTimerOfAnEarlierCallLeavesTheNextCardAlone() {
        slot.show("a") {}; slot.show("b") {}
        assertFalse(slot.clear("a"))
        assertEquals("b", slot.now)
        assertTrue(slot.clear("b"))
        assertFalse("taken down once", slot.clear("b"))
    }

    @Test fun aCardThatCouldNotBeShownIsNotKept() {
        runCatching { slot.show("a") { error("no window") } }
        assertEquals(null, slot.now)
    }

    @Test fun theStateBeforeThePhoneRingsDoesNotEndTheCard() {
        val end = RingEnd()
        assertFalse("still being screened", end.over(ringing = false))
        assertFalse(end.over(ringing = true))
        assertTrue("answered or ended", end.over(ringing = false))
    }
}
