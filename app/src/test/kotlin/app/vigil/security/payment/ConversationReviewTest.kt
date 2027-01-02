package app.vigil.security.payment

import org.junit.Assert.*
import org.junit.Test

class ConversationReviewTest {
    private fun expect(label: String, s: String) {
        val found = PaymentReview.tactics(s)
        assertTrue("$label missing in $found",found.any { label in it })
    }
    @Test fun wallet() = expect("Wallet request","My MoMo payment went to the wrong number.\nPlease send the money back today.")
    @Test fun employment() = expect("Payment tied","Your interview was a success.\nPay the processing fee for onboarding.")
    @Test fun relatives() = expect("Family payment","Hello mama. I lost my phone.\nPlease transfer funds for a bill.")
    @Test fun relationship() = expect("intimate appeal","My love, we will finally meet.\nPlease send money for my visa.")
    @Test fun isolation() = expect("secrecy came","Keep this private.\nPlease transfer money to the account today.")
    @Test fun escalation() = expect("further payment","That was your last payment.\nNow pay an additional fee.")
    @Test fun brokenPhoneAlone() {
        assertTrue(PaymentReview.tactics("Hi mummy, my phone is damaged. I will call from the hotel.").isEmpty())
        expect("contact change","Hi mum, my phone was damaged. Please save this new number.")
    }
    @Test fun ordinary() {
        listOf("Hi dad. My phone broke. Call me at home.",
            "My love, I will pay the hospital bill.", "Hi dad, my phone broke. I can pay the bill.",
            "My love, I bought a ticket. See you soon.",
            "Your interview is tomorrow. Never pay a registration fee.",
            "Mobile money received. Your balance was updated.",
            "I love you. Do not send money for a flight.",
            "Keep this private.\nThe party is a surprise.",
            "Your final fee was paid. No further action is needed.").forEach {
            assertTrue(it, ConversationReview.review(it).isEmpty())
        }
    }
    @Test fun orderingAndBoundaries() {
        for (s in listOf("Please pay another fee.\nThat was the last payment.",
            "Final fee.\nA.\nB.\nC.\nD.\nE.\nPay another fee.",
            "Final fee.\n> quoted words\nPay another fee.")) {
            assertFalse(ConversationReview.review(s).any { "further payment" in it })
        }
    }
}
