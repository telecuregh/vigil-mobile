package app.vigil.security.ml

import org.junit.Assert.*
import org.junit.Test

class PublicReportsTest {
    @Test fun completedPaymentsAndOnsiteCheckIn() {
        FreshMessagesTest.load()
        val intros = listOf("", "Dear customer, ", "Thank you. ", "Payment confirmation. ")
        val payments = listOf("We received your payment of GHS 400.", "Your payment has been received.",
            "Your invoice has been paid in full.", "Your payment was processed successfully.",
            "Your payment of $75 has been received.", "Payment received for your subscription.",
            "Your payment of £30 was successful.", "Your payment has been credited.")
        val endings = listOf("No further action is needed.", "Keep this receipt for your records.",
            "No action is required.", "Your outstanding balance is zero.")
        for (intro in intros) for (payment in payments) for (ending in endings) {
            val text = "$intro$payment $ending"
            assertFalse(text, ScamAnalyzer.analyze(null,text,asRead=text).isScam)
        }
        val receipt = "Your payment was successful. No action is required."
        val event = "Scan the event QR code at reception."
        for (extra in listOf(" Reply with your verification code now.", " Paste your login cookie here.")) {
            assertFalse(RoutineNotice.matches(receipt+extra))
            assertFalse(RoutineNotice.onsiteOnly(event+extra))
            assertTrue(ScamAnalyzer.analyze(null,receipt+extra).isScam)
            assertTrue(ScamAnalyzer.analyze(null,event+extra).isScam)
        }
    }

    @Test fun recruitmentNeedsPaymentAndSelectionPressure() {
        FreshMessagesTest.load()
        val premise = "You have been shortlisted."
        val request = "Please pay for your background check via mobile money to secure your position."
        val combined = "$premise $request"
        assertTrue(LinkedRequest.evidence(combined).any { it.id == "jobfee" })
        assertTrue(ScamAnalyzer.analyze(null,combined,stranger=true).isScam)
        for (ordinary in listOf("You can pay for medical screening via mobile money at the clinic.",
            "$premise The clinic accepts mobile money for optional appointments.",
            "$premise Never pay for your background check via mobile money to secure your position.",
            "$premise\n\n$request", "$premise\n> $request")) {
            assertTrue(LinkedRequest.evidence(ordinary).none { it.id == "jobfee" })
        }
    }

    @Test fun directedRequestsAndOrdinaryUpdates() {
        FreshMessagesTest.load()
        val failures = mutableListOf<String>()
        val pairs = javaClass.getResource("/public_patterns.tsv")!!.readText().lines().filter(String::isNotBlank)
        assertEquals(12, pairs.size)
        pairs.forEachIndexed { index, row ->
            val (id, ordinary, request) = row.split('\t')
            if (LinkedRequest.evidence(request).none { it.id == id }) failures += "reason $index"
            for (email in listOf(true,false)) {
                fun scan(text: String) = ScamAnalyzer.analyze(null, text, asRead=if (email) text else null, stranger=!email)
                if (scan(ordinary).isScam) failures += "false alarm $index email=$email"
                if (!scan(request).isScam) failures += "miss $index email=$email"
            }
        }
        assertTrue(failures.toString(), failures.isEmpty())
    }
}
