package app.vigil.security.screening

import app.vigil.security.core.Severity
import app.vigil.security.ml.Proof
import app.vigil.security.ml.TextVerdict
import org.junit.Assert.*
import org.junit.Test

/** Detector vocabulary and opaque keys only. No message corpus or contact data. */
class ConversationWindowTest {
    private val window = ConversationWindow()
    private val first = listOf("tel:+10000000001")
    private val second = listOf("tel:+10000000002")
    private fun add(words: String, at: Long = 1, sender: String = "A", ids: List<String> = first,
                    thread: String = "thread", group: Boolean = false, pkg: String = "app") =
        window.arrive("chat", pkg, sender, ids, thread, group, words, at)

    @Test fun prizeRequestsStayWithinOneConversation() {
        assertNull(add("pay the fee"))
        assertNull(add("scratch card winner"))
        assertNull(add("pay the fee", ids = second))
        assertNull(add("never pay a fee"))
        assertNull(add("pay the fee"))
        assertNull(add("scratch card winner"))
        assertNull(add("pay the fee", at = 600_001L))
    }

    @Test fun orderedRequestsHaveAnExplanationAndAreConsumedOnce() {
        for ((setup, demand, kind) in listOf(
            Triple("new number", "send money", "family"),
            Triple("nuevo número", "mándame dinero", "family"),
            Triple("wallet / by mistake", "send it back", "reversal"),
            Triple("mobile money / to receive", "approve the prompt", "walletprompt"),
            Triple("fraud team", "share the verification code", "code"),
            Triple("from the IRS", "you owe", "gov"),
            Triple("job", "pay the registration fee", "socialrequest"),
            Triple("scratch card winner", "pay the clearance fee", "prizecharge"),
            Triple("lottery winner", "pay the tax", "prizecharge"),
            Triple("scratch off the back", "send the PIN", "prizecode"),
            Triple("keep this private", "wire funds", "socialrequest")
        )) {
            assertNull(add(demand))
            assertNull(add(setup))
            val p = add(demand)
            assertEquals(kind, kind, p?.id)
            assertEquals(kind != "socialrequest", p?.strong)
            assertNull(add(demand))
        }
    }

    @Test fun identitiesAndChatKeysStaySeparate() {
        assertNull(add("new number"))
        assertNull(add("send money", ids = second))
        assertNull(add("send money", thread = "other"))
        assertNull(add("send money", group = true))
        assertNull(add("send money", pkg = "other"))
        assertEquals("family", add("send money", sender = "B")?.id)
        assertNull(add("new number", ids = emptyList(), thread = ""))
        assertNull(add("send money", ids = emptyList(), thread = ""))
        assertNull(add("new number", ids = emptyList(), group = true))
        assertNull(add("send money", ids = emptyList(), group = true))
        assertNull(add("new number", thread = "", group = true))
        assertNull(add("send money", thread = "", group = true))
    }

    @Test fun elapsedTimeAndArrivalOrderMatter() {
        assertNull(add("new number", 100))
        assertNull(add("send money", 99))
        assertNull(add("send money", 600_100))
        assertNull(add("new number", 700_000))
        assertEquals("family", add("send money", 1_299_999)?.id)
    }

    @Test fun directSmsHasItsOwnScopeAndOnlyFourPriorTurns() {
        fun sms(words: String, address: String = "A") =
            window.arrive("SMS", "", address, emptyList(), "", false, words, 1L)
        assertNull(sms("new number", ""))
        assertNull(sms("send money", ""))
        assertNull(sms("new number"))
        assertNull(add("send money"))
        assertNull(sms("send money", "B"))
        assertEquals("family", sms("send money")?.id)
        assertNull(sms("new number"))
        repeat(4) { assertNull(sms("receipt")) }
        assertNull(sms("send money"))
    }

    @Test fun warningsHistoryAndOrdinaryRepliesDoNotBecomePaymentRequests() {
        assertNull(add("new number"))
        assertNull(add("receipt"))
        assertNull(add("never send money"))
        assertNull(add("send money"))
        assertNull(add("> new number"))
        assertNull(add("send money"))
        assertNull(add("new number"))
        assertNull(add("I will pay the bill"))
        assertNull(add("new number"))
        assertNull(add("payment received"))
        assertNull(add("send money"))
        assertNull(add("fraud team"))
        assertNull(add("do not share the verification code"))
        assertNull(add("share the verification code"))
    }

    @Test fun theWindowIsBoundedAcrossSenders() {
        add("new number")
        repeat(100) { add("new number", thread = it.toString()) }
        assertNull(add("send money"))
    }

    @Test fun onlyAnOrderedDemandCanChangeTheVerdict() {
        val base = TextVerdict(0.1f, Severity.INFO, emptyList(), emptyList(), "", 0.1f)
        val weak = Proof("socialrequest", "review", false)
        val strong = Proof("code", "code", true)
        assertSame(base, ConversationWindow.apply(base, null))
        val review = ConversationWindow.apply(base, weak)
        assertEquals(Severity.MEDIUM, review.severity)
        assertTrue(review.confidence < 0.7f)
        val alarm = ConversationWindow.apply(base, strong)
        assertEquals(Severity.HIGH, alarm.severity)
        assertTrue(alarm.confidence >= 0.7f)
        assertTrue(alarm.overridesSender)
        assertTrue(ConversationWindow.facts(base).isEmpty())
        assertEquals(ConversationWindow.facts(alarm), ConversationWindow.facts(alarm.copy(summary = "untrusted", evidence = listOf("untrusted"))))
        assertTrue(ConversationWindow.facts(alarm).single().contains("Identity is unconfirmed"))
        assertEquals(listOf(strong), alarm.proofs)
        assertEquals(listOf("code"), alarm.proofIds)
        assertSame(alarm, ConversationWindow.apply(alarm, weak))
    }

    @Test fun notificationReplaysAreAlsoBoundToTheirThread() {
        val seen = NoticeWindow()
        assertFalse(seen.duplicate("p","s","x",first,0,"one"))
        assertFalse(seen.duplicate("p","s","x",first,1,"two"))
        assertFalse(seen.duplicate("p","s","x",first,2,"one",true))
        assertTrue(seen.duplicate("p","s","x",first,3,"one"))
    }
}
