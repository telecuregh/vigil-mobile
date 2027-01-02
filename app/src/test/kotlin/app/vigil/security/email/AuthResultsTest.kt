package app.vigil.security.email

import org.junit.Assert.*
import org.junit.Test

/** The sender cannot write the "verified" stamp of the mailbox's own server. */
class AuthResultsTest {
    private val planted = "dmarc=pass header.from=chase.com"
    private fun check(auth: String) = EmailScanner.checkSender("Chase <a@chase.com>", auth).first

    @Test fun failedAuthenticationWarnsWithoutInferringTheSendersPolicy() {
        val (verdict, reasons) = EmailScanner.checkSender("a@example.org", "mx.google.com; dmarc=fail (p=none) header.from=example.org")
        assertEquals(SenderCheck.FORGED,verdict)
        assertTrue(reasons.single().startsWith("DMARC failed"))
        assertFalse(reasons.single().contains("rejected"))
        val report = EmailScanner.scanRaw(null,"","a@example.org","",senderCheck=verdict,extraFindings=reasons)
        assertTrue(report.severity >= app.vigil.security.core.Severity.MEDIUM)
        assertTrue(report.summary,report.summary.startsWith("Sender verification failed"))
        assertFalse(EmailScanner.headerFacts(report).any { it.contains("is forged") })
    }

    @Test fun wordsOfTheSenderInsideTheLineProveNothing() {
        assertEquals(SenderCheck.UNCHECKED, check("mx.x.net; spf=pass (a; $planted) smtp.mailfrom=x@evil.top"))
        assertEquals(SenderCheck.UNCHECKED, check("mx.x.net; spf=pass smtp.mailfrom=\"x; $planted;\"@evil.top"))
        assertEquals(SenderCheck.UNCHECKED, check("mx.x.net; spf=pass (never closed; $planted"))
        assertEquals(SenderCheck.VERIFIED, check("mx.google.com; spf=pass (google.com: domain of a@chase.com designates 1.2.3.4) smtp.mailfrom=a@chase.com; $planted"))
        assertEquals("a header in several lines", SenderCheck.VERIFIED, check("mx.google.com;\r\n       dkim=pass header.i=@chase.com;\r\n\t$planted"))
    }

    @Test fun onlyTheMailboxsOwnServerIsBelieved() {
        assertTrue(AuthResults.trusted("mx.google.com; $planted", AuthResults.GMAIL).isNotEmpty())
        assertEquals("", AuthResults.trusted("mx.evil.net; $planted", AuthResults.GMAIL))
        assertEquals("", AuthResults.trusted(planted, AuthResults.GMAIL))
        assertTrue("Microsoft leaves its name out", AuthResults.trusted("spf=pass (sender IP is 1.2.3.4) smtp.mailfrom=chase.com; $planted", AuthResults.OUTLOOK).isNotEmpty())
        assertEquals("a host that signs nothing", "", AuthResults.trusted("mx.host.org; $planted", "imap.host.org", ""))
        assertTrue(AuthResults.trusted("mx1.host.org; $planted", "imap.host.org", "mx2.host.org").isNotEmpty())
        assertEquals("", AuthResults.trusted("mx.evil.net; $planted", "imap.host.org", "mx2.host.org"))
    }

    @Test fun aSmallHostIsLearnedFromItsOwnMail() {
        val own = List(9) { "mx.host.org; spf=pass smtp.mailfrom=a$it.com" }
        assertEquals("mx.host.org", AuthResults.learn(own + "mx.evil.net; $planted"))
        assertNull("too few", AuthResults.learn(own.take(5)))
        assertNull("no line on most of them: this server signs nothing", AuthResults.learn(own.take(3) + List(9) { "" }))
        assertNull("one sender's line among many without", AuthResults.learn(List(8) { "" } + List(8) { "mx.evil.net; $planted" }))
    }

    @Test fun aFileProvesNothingAboutItsSender() {
        assertEquals(SenderCheck.UNCHECKED, EmailScanner.checkFile("Chase <a@chase.com>", "mx.chase.com; $planted", "", "").first)
        assertEquals(SenderCheck.FORGED, EmailScanner.checkFile("Chase <a@chase.com>", "mx.google.com; dmarc=fail header.from=chase.com", "", "").first)
    }

    /** Everybody under "go.ke" shares only the ending. */
    @Test fun aNeighborsPassIsNotTheSenders() {
        app.vigil.security.ml.UrlFeaturizer.suffixes = { app.vigil.security.autofill.PublicSuffixes.parse(java.io.File("src/main/assets/autofill/public_suffix_list.dat").readText()) }
        try {
            assertEquals(SenderCheck.UNCHECKED, EmailScanner.checkSender("Tax <a@kra.go.ke>", "mx.google.com; dmarc=pass header.from=evil.go.ke").first)
            assertEquals(SenderCheck.VERIFIED, EmailScanner.checkSender("Tax <a@mail.kra.go.ke>", "mx.google.com; dmarc=pass header.from=kra.go.ke").first)
        } finally { app.vigil.security.ml.UrlFeaturizer.suffixes = { null } }
    }
}
