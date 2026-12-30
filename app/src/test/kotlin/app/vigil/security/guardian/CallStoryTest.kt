package app.vigil.security.guardian

import org.junit.Assert.*
import org.junit.Test

/** Each published scam pattern as a timeline, and the ordinary days that look a little like one. */
class CallStoryTest {
    private val t0 = 1_800_000_000_000L
    private fun at(min: Int) = t0 + min * 60_000L
    private fun call(from: Int, to: Int?, incoming: Boolean = true, n: String = "+12025550101", flagged: Boolean = false) = StrangerCall(at(from), to?.let { at(it) } ?: 0, incoming, n, false, flagged)
    private fun f(s: Sign, m: Int) = Fact(s, at(m))
    private fun read(now: Int, calls: List<StrangerCall>, vararg facts: Fact) = CallStory.read(calls, facts.toList(), at(now))
    private fun ids(now: Int, calls: List<StrangerCall>, vararg facts: Fact) = read(now, calls, *facts).associate { it.id to it.risk }

    @Test fun coachedToTheStoreForGiftCards() {
        val c = listOf(call(0, null))
        assertTrue("a short call says nothing", ids(4, c).isEmpty())
        assertEquals(Risk.WARN, ids(14, c, f(Sign.MOVED, 12))["coached"])
        val r = read(35, c, f(Sign.MOVED, 12), f(Sign.GIFT_CARD, 34)).first()
        assertEquals("giftcard", r.id); assertEquals(Risk.STOP, r.risk)
        assertTrue(r.steps.joinToString(" "), "35 minutes" in r.steps[0] && "left the place" in r.steps[1])
        assertEquals("bought just after hanging up", Risk.STOP, ids(60, listOf(call(0, 40)), f(Sign.GIFT_CARD, 55))["giftcard"])
    }

    @Test fun moneyCashCryptoAndCodes() {
        assertEquals(Risk.STOP, ids(20, listOf(call(0, null)), f(Sign.MONEY_APP, 12), f(Sign.MONEY_SENT, 19))["moneysent"])
        assertEquals(Risk.STOP, ids(90, listOf(call(0, 45)), f(Sign.CASH_OUT, 80))["cash"])
        assertEquals(Risk.STOP, ids(20, listOf(call(0, null)), f(Sign.CRYPTO, 15))["crypto"])
        assertEquals(Risk.STOP, ids(3, listOf(call(0, null)), f(Sign.CODE, 2))["code"])
        assertEquals(Risk.STOP, ids(5, listOf(call(0, null)), f(Sign.PROTECTION_OFF, 4))["protection"])
        assertEquals(Risk.STOP, ids(15, listOf(call(0, null)), f(Sign.REMOTE_TOOL, 13))["remote"])
    }

    @Test fun moneyByMistakeAndFollowUpCalls() {
        assertEquals(Risk.WARN, ids(11, listOf(call(10, null)), f(Sign.MONEY_IN, 2))["mistake"])
        assertEquals(Risk.STOP, ids(14, listOf(call(10, null)), f(Sign.MONEY_IN, 2), f(Sign.MONEY_APP, 13))["mistake"])
        assertEquals(Risk.WARN, ids(61, listOf(call(60, null)), f(Sign.SCAM_MESSAGE, 5))["followup"])
    }

    @Test fun handedFromOneStrangerToTheNext() {
        val calls = listOf(call(0, 25, n = "+12025550101"), call(40, 62, n = "+12025550102"))
        assertEquals(Risk.WARN, ids(70, calls)["relay"])
        assertEquals(Risk.STOP, ids(70, calls, f(Sign.MONEY_APP, 65))["relay"])
        assertEquals(Risk.LOOK, ids(40, listOf(call(0, 5), call(8, 12), call(15, 19), call(22, 26)))["repeat"])
        assertEquals(Risk.LOOK, ids(26, listOf(call(0, null)))["long"])
    }

    @Test fun ordinaryDaysStayQuiet() {
        assertTrue("on hold with a company you rang, at a store", ids(50, listOf(call(0, null, incoming = false)), f(Sign.MOVED, 20)).isEmpty())
        assertTrue("a delivery driver, then a bill paid", ids(40, listOf(call(0, 2)), f(Sign.MONEY_SENT, 30)).isEmpty())
        assertTrue("a delivery driver, then a birthday gift card", ids(40, listOf(call(0, 2)), f(Sign.GIFT_CARD, 30)).isEmpty())
        assertTrue("money received, nobody calls", ids(40, emptyList(), f(Sign.MONEY_IN, 2)).isEmpty())
        assertTrue("a gift card with no call", ids(40, emptyList(), f(Sign.GIFT_CARD, 2)).isEmpty())
        assertTrue("yesterday is forgotten", ids(60 * 26, listOf(call(0, 40)), f(Sign.GIFT_CARD, 30)).isEmpty())
        assertTrue("a code with no call", ids(5, emptyList(), f(Sign.CODE, 2)).isEmpty())
    }

    @Test fun whatNotificationsReport() {
        mapOf(
            "Your $500.00 Apple Gift Card purchase at Target. Thank you for your order" to Sign.GIFT_CARD, "Google Play card activated: $100" to Sign.GIFT_CARD,
            "Your Chase verification code is 482913. We'll never call to ask for it" to Sign.CODE, "Use 123-456 as your one-time passcode" to Sign.CODE,
            "You sent $900.00 to John D with Zelle" to Sign.MONEY_SENT, "Cash withdrawal of $800.00 at ATM on Main St" to Sign.CASH_OUT,
            "New recipient added to your account" to Sign.NEW_PAYEE, "You bought $1,200.00 of BTC" to Sign.CRYPTO,
            "Payment received for GHS 500.00 from KOFI MENSAH. Current Balance: GHS 612.00" to Sign.MONEY_IN, "Confirmed. You have received Ksh2,000 from JOHN" to Sign.MONEY_IN,
        ).forEach { (t, s) -> assertEquals(t, s, MoneyWords.sign(t)) }
        listOf("Save 20% on gift cards this week", "Your Visa card was charged $12.40 at Shell", "Your bill of $84.12 is due Friday", "Your Apple Card statement is ready",
            "Lunch at 12:30? I'll bring $20", "Bitcoin rises to $98,000", "Your order has shipped").forEach { assertNull(it, MoneyWords.sign(it)) }
    }
}
