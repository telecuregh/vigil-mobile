package app.vigil.security.ml

import app.vigil.security.core.Severity
import org.junit.Assert.*
import org.junit.Test

class ReportedRequestsTest {
    private val job = "We would like to offer you a remote position."
    private val request = "Please email a photo of your passport and your bank details."
    private val voicemail = "You have a new voicemail. Sign in to your work account to play the recording."
    private val shared = "Alex shared a document with you. The link expires in two hours."
    private val renewal = "Your annual subscription is due for renewal. If you wish to cancel, do so before the renewal date."
    private val contact = "Call me on +1-202-555-0141 if that is easier."
    private fun proof(text: String) = LinkedRequest.evidence(text).map { it.id }

    @Test fun checkWhatIsRequested() {
        FreshMessagesTest.load()
        for ((id,text) in listOf(
            "jobidentity" to "$job $request",
            "jobidentity" to "For payroll, send your account number along with a copy of your ID.",
            "messageaccess" to "$voicemail Continue at https://audio.example.invalid/play",
            "messageaccess" to "Your fax is ready. View it by signing in with your email. Contact us immediately.",
            "filepressure" to "$shared Respond right away with your details."
        )) {
            assertTrue(text,id in proof(text))
            assertTrue(text,ScamAnalyzer.analyze(null,text,asRead=text).isScam)
        }
        for (text in listOf("$job Never send your ID and bank details.",
            "$job Please bring ID to reception.", "$job\n\n$request", "$job\n> $request",
            "Your account number is on file. $job Send a copy of your ID.",
            "$voicemail Open your usual app.", "A missed call from Lee. Listen in your phone app.",
            "$shared Ask the owner for more time if needed.")) {
            assertFalse(text,proof(text).any { it in setOf("jobidentity","messageaccess","filepressure") })
        }
    }

    @Test fun distinguishOrientationFromCollection() {
        FreshMessagesTest.load()
        val notice = "HR will show you how to update your banking information at orientation."
        val payroll = "The payroll team will explain how to enter your bank details on your first day."
        for (text in listOf(notice,payroll)) {
            assertFalse(ScamAnalyzer.analyze(null,text,asRead=text).isScam)
            assertFalse(ScamAnalyzer.analyze(null,text,stranger=true).isScam)
            assertTrue(ScamAnalyzer.analyze(null,"$text Reply with your account and routing numbers.").isScam)
        }
        val fax = "A fax is waiting. View it by logging in at https://inbox.example.invalid/fax"
        assertTrue("messageaccess" in proof(fax))
        assertFalse("messageaccess" in proof("Example: $fax"))
        assertFalse("messageaccess" in proof("Check https://example.invalid/fax/view/login"))
    }

    @Test fun preserveSeparateWarningsAndEvidencePositions() {
        fun signs(text:String) = Signs.read(text,emptyList())
        val welcome = "Congratulations on your new role."
        val paid = "Your invoice has been paid in full."
        assertFalse(Signs.Kind.PRIZE in signs(welcome))
        assertFalse(Signs.Kind.TROUBLE in signs(paid))
        val combined = "$welcome You won a prize."
        assertTrue(Signs.Kind.PRIZE in signs(combined))
        assertTrue(Signs.words("sign-story",combined).any { combined.substring(it) == "prize" })
        assertTrue(Signs.Kind.TROUBLE in signs("$paid Your account is suspended."))
    }

    @Test fun cancellationPolicyIsDifferentFromDisputingACharge() {
        FreshMessagesTest.load()
        val policy = "$renewal $contact"
        val report = ScamAnalyzer.analyze(null,policy,asRead=policy)
        assertEquals(Severity.MEDIUM,report.severity)
        assertTrue(report.proofs.any { it.id == "callback" && !it.strong })
        for (extra in listOf("You will be charged tomorrow.", "Call now to dispute the payment.", "Invoice for USD 490.")) {
            val text = "$policy $extra"
            assertTrue(text,ScamAnalyzer.analyze(null,text,asRead=text).proofs.any { it.id == "callback" && it.strong })
        }
    }
}
