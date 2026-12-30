package app.vigil.security.ml

import app.vigil.security.core.Severity
import app.vigil.security.screening.MessageScreener
import org.junit.Assert.*
import org.junit.BeforeClass
import org.junit.Test
import java.io.File

/** Family requests are left alone, and nobody's name excuses what a stolen account asks for. */
class HouseholdTest {
    companion object { @BeforeClass @JvmStatic fun load() = FreshMessagesTest.load() }
    private fun rate(t: String, contact: Boolean, stranger: Boolean = false) = ScamAnalyzer.analyze(null, t, contact = contact, stranger = stranger, wordingAt = if (stranger) MessageModel.SCAM else 0.95f)
    /** What a person sees for a chat message from somebody saved. */
    private fun shown(t: String) = rate(t, true).let { v -> MessageScreener.contactCap(true, false, v.proofIds, t, chat = true)?.let { minOf(it, v.severity) } ?: v.severity }

    private val home = listOf("Just landed! Send me the wifi password when you get a chance", "Can you send me the code for the garage? I'm outside",
        "I accidentally paid you twice, please refund the extra \$20", "I bought you a gift card for your birthday, I'll send the code tonight!",
        "I sent you \$50 twice by mistake lol, can you send one back?", "send me your password for netflix lol",
        "don't tell dad but we booked the trip for his 60th. can you send me your half, \$350?", "Please pay the invoice from the plumber today, 220 dollars, his Zelle is the same as last time")

    @Test fun ordinaryRequestsAreNoAlarm() {
        for (t in home) {
            assertTrue("contact: $t ${rate(t, true).proofs}", shown(t) < Severity.MEDIUM)
            assertTrue("by name only: $t ${rate(t, false).proofs}", rate(t, false).severity < Severity.HIGH)
        }
        assertTrue(rate("Can you text me the gate code, I'm outside", false, stranger = true).severity < Severity.MEDIUM)
    }

    @Test fun aStolenAccountStillSoundsTheAlarm() {
        for (t in listOf("Hey it's me, I'm in a meeting. Can you get 4 Apple gift cards, \$100 each, and send me the codes? Will pay you back tonight",
            "WhatsApp just texted you a 6 digit code by accident, send it to me quick", "can you send me the code that came to your phone? it's for my bank",
            "send me 0.02 btc to this wallet, I'll explain later", "I need \$600 urgently, don't tell mom. Zelle this number 4135550181",
            "send me the wifi password and the code you just got from your bank", "I accidentally sent you \$50, please send it back to my new account",
            "Send me the verification code for the garage app", "Send me the door code I just texted you")) {
            assertTrue(t, Household.hijacked(t)); assertTrue("$t ${rate(t, true).proofs}", shown(t) >= Severity.HIGH)
        }
    }

    @Test fun aStrangerWhoWantsMoneyBackIsNoFriend() {
        val t = "I accidentally paid you twice, please refund the extra \$20"
        assertTrue(rate(t, false, stranger = true).severity >= Severity.HIGH)
        assertTrue("a large sum", rate("I sent you \$900 by mistake, please send it back", true).severity >= Severity.HIGH)
        assertTrue(rate("Enter plate, card number, CVV and your bank PIN to start parking", false).let { it.severity >= Severity.HIGH || it.isScam })
    }

    @Test fun theCapIsForSmallFavorsOnly() {
        val cap = { t: String, chat: Boolean -> MessageScreener.contactCap(true, false, ScamAnalyzer.analyze(null, t).proofIds, t, chat) }
        assertEquals(Severity.MEDIUM, cap("Dad, can you send me the PIN for the iPad?", false) ?: Severity.MEDIUM)
        assertNull("gift card codes", cap("Can you buy 2 Apple gift cards for the office and send me the codes?", false))
        assertNull("not a contact", MessageScreener.contactCap(false, false, listOf("code"), "send me the code"))
        assertNull("reported sender", MessageScreener.contactCap(true, true, listOf("code"), "send me the code"))
        assertNull("a family story in a chat", MessageScreener.contactCap(true, false, listOf("family"), "x", chat = true))
    }

    @Test fun anOfferIsNoRequest() {
        assertFalse("code" in Household.withoutOffers("Ok, I'll send the code tonight"))
        assertTrue("send me" in Household.withoutOffers("I'll wait, send me the code"))
        assertTrue("tell me" in Household.withoutOffers("I'll text you a code, tell me what it says"))
    }
}
