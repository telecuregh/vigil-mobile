package app.vigil.security.agent

import org.junit.Assert.*
import org.junit.Test

class OutboxRulesTest {
    private val t0 = 1_800_000_000_000L
    private fun s(state: SendState = SendState.QUEUED, to: String = "+1 413 555 0100", text: String = "Running late", at: Long = t0, parts: Int = 1) =
        Sending(at, to, "Sam", text, OutboxRules.key(to, text), at, state, at, parts)

    @Test fun theSameWordsToTheSamePersonAreNoticed() {
        val all = listOf(s(SendState.SENT))
        assertNotNull(OutboxRules.repeat(all, "(413) 555-0100", " running  LATE ", t0 + 1_000))
        assertNull(OutboxRules.repeat(all, "413 555 0101", "Running late", t0 + 1_000))
        assertNull(OutboxRules.repeat(all, "413 555 0100", "Running very late", t0 + 1_000))
        assertNull("a day later it is a new text", OutboxRules.repeat(all, "413 555 0100", "Running late", t0 + OutboxRules.SAME))
    }
    @Test fun whatDidNotGoMayGoAgain() { for (x in listOf(SendState.FAILED, SendState.EXPIRED, SendState.CHANGED, SendState.CANCELLED)) assertNull("$x", OutboxRules.repeat(listOf(s(x)), "4135550100", "Running late", t0 + 1)) }
    @Test fun whatMayHaveGoneCountsAsSent() { for (x in listOf(SendState.UNKNOWN, SendState.SENDING, SendState.QUEUED)) assertNotNull("$x", OutboxRules.repeat(listOf(s(x)), "4135550100", "Running late", t0 + 1)) }
    @Test fun anOldApprovalIsNotUsed() {
        assertEquals(SendState.SENDING, OutboxRules.next(s(), t0 + OutboxRules.GOOD_FOR, true, 0))
        assertEquals(SendState.EXPIRED, OutboxRules.next(s(), t0 + OutboxRules.GOOD_FOR + 1, true, 0))
        assertEquals("a clock set back", SendState.EXPIRED, OutboxRules.next(s(), t0 - 5, true, 0))
    }
    @Test fun aReplyInTheMeantimeStopsIt() = assertEquals(SendState.CHANGED, OutboxRules.next(s(), t0 + 60_000, true, t0 + 30_000))
    @Test fun withoutALineItWaits() = assertEquals(SendState.QUEUED, OutboxRules.next(s(), t0 + 60_000, false, 0))
    @Test fun sentOnlyWhenEveryPieceWas() {
        val one = OutboxRules.answered(s(SendState.SENDING, parts = 2), true, t0 + 1); assertEquals(SendState.SENDING, one.state)
        val two = OutboxRules.answered(one, true, t0 + 2); assertEquals(SendState.SENT, two.state); assertEquals("", two.text)
    }
    @Test fun oneLostPieceIsAFailure() {
        val one = OutboxRules.answered(s(SendState.SENDING, parts = 2), false, t0 + 1); assertEquals(SendState.FAILED, one.state)
        assertEquals(SendState.FAILED, OutboxRules.answered(one, true, t0 + 2).state)
    }
    @Test fun afterACrashItIsNotKnownAndNeverRepeated() {
        val after = OutboxRules.settle(listOf(s(SendState.SENDING)), t0 + OutboxRules.ANSWER + 1).single()
        assertEquals(SendState.UNKNOWN, after.state); assertEquals(SendState.UNKNOWN, OutboxRules.next(after, t0 + OutboxRules.ANSWER + 2, true, 0))
    }
    @Test fun aFinishedTextKeepsNoWords() { for (x in SendState.entries - SendState.QUEUED - SendState.SENDING) assertEquals("$x", "", OutboxRules.move(s(), x, t0).text) }
    @Test fun aCrowdedListNeverDropsAWaitingText() {
        val many = List(400) { s(SendState.SENT, at = t0 + it) } + s(at = t0 + 1)
        val kept = OutboxRules.settle(many, t0 + 1_000); assertEquals(200, kept.size); assertEquals(1, kept.count { it.state == SendState.QUEUED })
    }
}
