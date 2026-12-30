package app.vigil.security.ml

import org.junit.Assert.*
import org.junit.Test

class ContextEvidenceTest {
    @Test fun descriptiveVerbsDoNotTellTheReaderToAct() {
        for (description in listOf(
            "A major release now supports more platforms.",
            "Automatic updates to keep site information current.",
            "We were trying to verify the server's identity.",
            "Version 3.2 updates all components and now supports older devices."
        )) {
            assertFalse(description, Signs.Kind.WANT in Signs.read(description, emptyList()))
            val demand = "Verify your account now"
            for (text in listOf("$description $demand.", "$demand. $description")) {
                assertTrue(text, Signs.Kind.WANT in Signs.read(text, emptyList()))
                assertTrue(Signs.words("sign-want", text).any { text.substring(it).startsWith("Verify your account") })
            }
        }
    }

    @Test fun separateCatalogueSalesFromDisputedCharges() {
        val sales = "Read a sample chapter or call 202-555-0177 for a copy. " +
            "This illustrated guide covers the history of urban design with interviews and drawings from architecture studios across Europe. "
        val choice = "If you wish to cancel your subscription to our newsletter, use the preferences page."
        fun callback(text: String) = ScamReasoner.reason(Canon.of(text), emptyList()).any { it.id == "callback" }
        assertFalse(callback(sales + choice))
        for (extra in listOf("You will be charged tomorrow.", "Call 202-555-0198 to cancel this order.", "Your invoice is ready.")) {
            assertTrue(extra, callback(sales + choice + " " + extra))
        }
        assertTrue(callback("Read the sample chapter. Call 202-555-0177 to cancel your subscription to our newsletter."))
    }

    @Test fun signingIsDifferentFromHandingOverASecret() {
        FreshMessagesTest.load()
        val text = "Check the document and sign it using your private key. Send the signature back."
        fun flagged(body: String) = ScamAnalyzer.analyze(null, body, asRead = body).proofs.any { it.id == "seed" }
        assertFalse(flagged(text))
        for (extra in listOf("Send it to us.", "Upload your private key.", "Enter your seed phrase here.", "Share the key.")) {
            assertTrue(extra, flagged("$text $extra"))
        }
    }
}
