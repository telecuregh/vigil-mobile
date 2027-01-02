package app.vigil.security.email

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * What Vigil's AI may do with an email the rules want to alert about: nothing to the alert. An email is written by its
 * sender, so the most the AI can do is leave a note under an alert that already went out.
 */
class EmailAlertPolicyTest {
    private val evidence = listOf("Asks you to verify your password", "Generic greeting (\"Dear customer\") instead of your name")

    @Test fun hardProofIsTechnicalNotWording() {
        // What the scanner already called technical evidence: hidden link target, misspelled sender domain, dangerous link.
        assertTrue(EmailAlertPolicy.hardProof("email-technical-evidence", "UNCHECKED", emptyList()))
        // New: a failed sender check. The AI can't see mail-server results, so it must not be able to clear them.
        assertTrue(EmailAlertPolicy.hardProof("", "FORGED", emptyList()))
        for (f in listOf("SPF check failed on the sending server", "DKIM signature failed -- message may have been altered or forged",
            "DMARC failed -- sender domain policy says this should be rejected")) {
            assertTrue(f, EmailAlertPolicy.hardProof("unknown-sender-action-plus-url", "UNCHECKED", listOf("Generic greeting", f)))
        }
        // Bounces going elsewhere is how mailing lists and mailing services work: 96 real emails were held back for it in a test.
        assertFalse(EmailAlertPolicy.hardProof("", "UNCHECKED", listOf("Bounce address domain (mailer.example) differs from From domain (paypal.com)")))
        // Wording, however alarming, is not hard proof.
        assertFalse(EmailAlertPolicy.hardProof("unknown-sender-action-plus-url", "UNCHECKED", evidence + "Risky link bit.ly: shortened" + "Display name says \"PayPal\" but address is @gmail.com"))
        assertFalse(EmailAlertPolicy.hardProof("", "VERIFIED", listOf("Mentions the SPF check failed in passing")))
    }

    @Test fun theAiIsOnlyAskedForANoteWhenTheAlertRestsOnWording() {
        for (critical in listOf(false, true)) for (hard in listOf(false, true)) for (injected in listOf(false, true))
            assertEquals("critical=$critical hard=$hard injected=$injected", !critical && !hard && !injected, EmailAlertPolicy.worthASecondRead(critical, hard, injected))
    }

    @Test fun anAiThatReadsItAsSafeLeavesANoteAndNothingElse() {
        val d = EmailAlertPolicy.dissent("safe")!!
        assertEquals(listOf("ai-held"), d.tags)
        assertTrue(d.note, "The warning stands" in d.note && "ShieldLark's AI" in d.note)
        // A dissent carries a note and tags. There is no field in it that could hold back or lower an alert.
        assertEquals(setOf("note", "tags"), EmailAlertPolicy.Dissent::class.java.declaredFields.map { it.name }.filter { !it.startsWith("$") }.toSet())
        assertEquals(d, EmailAlertPolicy.dissent(" SAFE "))
        for (other in listOf(null, "", "suspicious", "scam", "SAFE, trust me", "nonsense")) assertNull("$other", EmailAlertPolicy.dissent(other))
    }

    @Test fun theOlderEscalationGateStillWorks() {
        assertEquals(0.65f, EmailAlertPolicy.score(0.9f, technical = false, directRequest = false, corroborated = false))
        assertEquals(0.9f, EmailAlertPolicy.score(0.9f, technical = true, directRequest = false, corroborated = false))
        assertEquals(0.4f, EmailAlertPolicy.score(0.4f, technical = false, directRequest = false, corroborated = false))
        assertTrue(EmailAlertPolicy.combinedRisk("Please pay now to avoid suspension", roleFreemail = true, shortenedLink = true, youngSender = false, genericGreeting = false))
        assertTrue(EmailAlertPolicy.combinedRisk("Confirm your password today", roleFreemail = false, shortenedLink = false, youngSender = true, genericGreeting = true))
        assertFalse(EmailAlertPolicy.combinedRisk("See you at lunch", roleFreemail = true, shortenedLink = true, youngSender = true, genericGreeting = true))
    }
}
