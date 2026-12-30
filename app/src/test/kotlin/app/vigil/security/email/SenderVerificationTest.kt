package app.vigil.security.email

import app.vigil.security.core.Severity
import app.vigil.security.proof.Proofs
import org.junit.Assert.*
import org.junit.BeforeClass
import org.junit.Test

class SenderVerificationTest {
    companion object { @BeforeClass @JvmStatic fun load() = app.vigil.security.ml.FreshMessagesTest.load() }
    private val auth = "mx.google.com; spf=pass smtp.mailfrom=a@vendor.org; dkim=pass header.d=vendor.org; dmarc=pass header.from=vendor.org"
    private fun scan(body:String, name:String="Sam", results:String=auth) = EmailScanner.scanMail(null,
        "Re: Invoice 102", "$name <a@vendor.org>", body, auth=results,mailbox="work@example.net")

    @Test fun authenticatedEmailStillNeedsIndependentPaymentConfirmation() {
        val report = scan("Please use our new bank details for this invoice.")
        assertEquals("VERIFIED",report.senderCheck)
        assertFalse(report.vouched)
        assertTrue(report.severity >= Severity.MEDIUM)
        val rows = Proofs.mail(null,report).verification
        assertTrue(rows.first().value.contains("takeover"))
        assertTrue(rows.first().note.contains("Call"))
        assertEquals(3,rows.count { it.good })
        assertTrue(rows.any { it.value == "work@example.net" })
    }

    @Test fun authenticatingOneDomainDoesNotProveABrand() {
        val report = scan("Please send me your verification code.","Microsoft Security")
        val rows = SenderVerification.rows(report)
        assertTrue(rows.any { it.label.contains("Microsoft") && it.bad })
        assertTrue(rows.any { it.label.startsWith("DMARC") && it.good })
        assertTrue(report.request.contains("password or code"))
    }

    @Test fun commentsAndFileHeadersAreNotProviderResults() {
        val r = scan("Thanks",results="mx.google.com; dkim=fail (spf=pass; dmarc=pass)")
        val rows = SenderVerification.rows(r)
        assertFalse(rows.any { it.good })
        assertTrue(rows.any { it.label.startsWith("DKIM") && it.bad })
        val copy = r.copy(source = r.source!!.copy(auth=auth,providerAuth=false))
        assertFalse(SenderVerification.rows(copy).any { it.good })
    }

    @Test fun ordinaryMailAndQuotedChanges() {
        assertEquals("",SenderVerification.sensitive("Meeting","Thanks!\n> We have new payment instructions."))
        assertEquals("",SenderVerification.sensitive("Safety","Never share your password."))
        assertEquals("",SenderVerification.sensitive("Re: invoice","Payment received. Thank you."))
        assertEquals(MailFileChecks.UNKNOWN,MailFileChecks.signature("multipart/signed; protocol=application/pkcs7-signature","b","truncated"))
    }
}
