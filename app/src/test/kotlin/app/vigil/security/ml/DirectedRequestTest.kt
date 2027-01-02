package app.vigil.security.ml

import app.vigil.security.core.Severity
import app.vigil.security.email.EmailAlertPolicy
import app.vigil.security.email.EmailScanner
import org.junit.Assert.*
import org.junit.Test

class DirectedRequestTest {
    private val url = "https://files.example.test/access"
    private val link = UrlVerdict(url, url, "files.example.test", 0.2f, Severity.LOW, emptyList(), "files.example.test", 0.8f)

    @Test fun localReviewRequiresAPremiseAndARecipientAction() {
        for (story in listOf("Incoming voicemail. Sign in here to listen",
            "Your mailbox is full. Verify your account here",
            "Salary deposit delayed. Confirm your banking details here",
            "Claim your prize today. Log in here")) {
            val p = DirectedRequest.evidence("$story $url", listOf(link))
            assertEquals(story, DirectedRequest.ACCESS, p?.id)
            assertFalse(p!!.strong)
        }
        for (story in listOf("Incoming voicemail. Listen in your usual app.",
            "Salary deposit received. Our holiday calendar is here",
            "Your mailbox is full.\n\nSign in here", "Never sign in here to hear a voice message.",
            "Thanks for the note.\n> Your account is locked. Log in here")) {
            assertNull(story, DirectedRequest.evidence("$story $url", listOf(link)))
        }
    }

    @Test fun directPasswordDisclosureSurvivesAReassuringIntroduction() {
        val ask = "Your training is complete. Please reply with your current email password."
        assertTrue(DirectedRequest.evidence(ask, emptyList())!!.strong)
        assertTrue(ScamAnalyzer.analyze(null, ask).severity >= Severity.HIGH)
        assertTrue(EmailScanner.scanRaw(null, "", "", ask).severity >= Severity.HIGH)
        assertNull(DirectedRequest.evidence("Never reply with your current email password.",emptyList()))
        assertNull(DirectedRequest.evidence("We will send you a password reset link.",emptyList()))
    }

    @Test fun routineReferencesKeepIndependentEvidence() {
        val weak = link.copy(severity = Severity.HIGH, reasons = listOf(
            "A well-known brand name appears in the subdomain or alongside other words",
            "The domain's spelling and structure resemble reported phishing sites."))
        val proof = listOf(Proof("link","link",true))
        val receipt = "We received your payment. A receipt for the workshop is available."
        assertTrue(EmailAlertPolicy.routineReference(receipt,listOf(weak),proof))
        assertFalse(EmailAlertPolicy.routineReference("$receipt Verify your account now.",listOf(weak),proof))
        assertFalse(EmailAlertPolicy.routineReference(receipt,listOf(weak.copy(reportedDomain = true)),proof))
        assertFalse(EmailAlertPolicy.routineReference(receipt,listOf(weak.copy(reasons = weak.reasons + "On a phishing list")),proof))
        assertFalse(EmailAlertPolicy.routineReference(receipt,listOf(weak),proof + Proof("code","private code",true)))
    }

    @Test fun streamingChatNeverExcusesAnAccountOrAnUnknownSender() {
        val chat = "Please send me your password for Hulu"
        assertFalse(DirectedRequest.SECRET in ScamAnalyzer.analyze(null, chat, contact = true).proofIds)
        assertTrue(ScamAnalyzer.analyze(null, chat, stranger = true).severity >= Severity.HIGH)
        assertTrue(EmailScanner.scanRaw(null, "", "", chat).severity >= Severity.HIGH)
        assertFalse(Household.bareStreamingPassword("$chat and your bank password"))
        assertFalse(Household.bareStreamingPassword("$chat urgently"))
        assertFalse(Household.bareStreamingPassword("I renewed Hulu. Please send me your account password."))
    }

    @Test fun optionalRenewalIsOneFindingEvenWhenTheModelAlsoNoticesIt() {
        FreshMessagesTest.load()
        val policy = "Your membership renews in May. If you would like to cancel, let us know before your next billing date. " +
            "Call us at 202-555-0171 if that is more convenient."
        val proof = listOf(Proof("callback", "optional", false), Proof("wording", "tone", true))
        assertTrue(EmailAlertPolicy.routineReference(policy,emptyList(),proof))
        assertFalse(EmailAlertPolicy.routineReference(policy.replace("let us know","verify your account"),emptyList(),proof))
        assertFalse(EmailAlertPolicy.routineReference("$policy Call us now.",emptyList(),proof))
        assertFalse(EmailAlertPolicy.routineReference(policy,emptyList(),listOf(Proof("callback","demand",true))))
        val report = EmailScanner.scanRaw(null,"","",policy)
        assertTrue(report.severity < Severity.HIGH)
        assertTrue(report.source!!.proofs.any { it.id == "callback" && !it.strong })
    }
}
