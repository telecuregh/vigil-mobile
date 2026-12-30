package app.vigil.security.email

import app.vigil.security.core.Severity
import org.junit.Assert.*
import org.junit.BeforeClass
import org.junit.Test

/** Links count whoever sent them, and a famous name counts only when the mail server confirmed it. */
class SenderTrustTest {
    companion object { @BeforeClass @JvmStatic fun load() = app.vigil.security.ml.FreshMessagesTest.load() }
    private fun auth(d: String) = "mx.google.com; dkim=pass header.i=@$d; spf=pass smtp.mailfrom=a@$d; dmarc=pass header.from=$d"
    private fun page(link: String, shown: String = "Keep my mailbox") = "<html><body>Dear Sam, IT helpdesk: your mailbox will be deleted today. <a href=\"$link\">$shown</a> Verify your password now.</body></html>"
    /** The way Gmail and IMAP hand an email over, without and with the designed version. */
    private fun both(from: String, html: String) = from.substringAfter('@').trimEnd('>').let { d -> listOf(null, html).map { EmailScanner.scanMail(null, "Mailbox full", from, MailBody.seen("", html), html = it, auth = auth(d)) } }

    @Test fun aRiskyLinkFromAGoodSenderIsStillRisky() {
        for (d in listOf("google.com", "dropbox.com", "docusign.net")) for (link in listOf("https://mailbox-quota-verify.net/login", "http://203.0.113.9/login", "https://chase.com.verify-user.net/a", "https://xn--pypal-4ve.com/"))
            for (r in both("Notice <no-reply@$d>", page(link))) assertTrue("$d $link ${r.severity} ${r.findings}", r.severity >= Severity.HIGH && r.findings.none { it.startsWith("Mentions a risky") })
        FamiliarSenders.forTest = setOf("oldsupplier.org")
        try { for (r in both("Ann <ann@oldsupplier.org>", page("https://mailbox-quota-verify.net/login"))) assertTrue("a supplier whose mailbox was taken over ${r.severity}", r.severity >= Severity.HIGH) }
        finally { FamiliarSenders.forTest = null }
    }

    @Test fun manyGoodLinksDoNotHideATrick() {
        val good = listOf("google.com", "youtube.com", "android.com", "gmail.com", "chrome.com", "blogger.com", "google.com/maps").joinToString("") { "<a href='https://www.$it/'>site</a> " }
        val r = both("Notice <no-reply@google.com>", "<html><body>$good<a href=http://203.0.113.9/login>Sign in to keep your account</a></body></html>")[1]
        assertTrue("${r.severity} ${r.findings}", r.severity >= Severity.HIGH)
    }

    @Test fun theLastLinkOfALongMailIsJudgedToo() {
        val r = both("Notice <no-reply@google.com>", "<html><body>" + (1..60).joinToString("") { "<a href='https://www.google.com/p$it'>page</a> " } + "<a href='https://mailbox-quota-verify.net/login'>Keep my mailbox</a> Verify your password now.</body></html>")[1]
        assertTrue("${r.severity} ${r.findings}", r.links.any { it.host == "mailbox-quota-verify.net" } && r.severity >= Severity.HIGH)
        // A page made to be slow to read.
        for (odd in listOf("<a ".repeat(130_000), "<a href='http://x.example/'>".repeat(14_000), "<a href=" + "x".repeat(300_000))) {
            val t = System.nanoTime(); EmailScanner.scanMail(null, "x", "A <a@quiet-meadow.com>", "Hello there", html = odd); val ms = (System.nanoTime() - t) / 1_000_000
            assertTrue("$ms ms", ms < 8_000)
        }
    }

    @Test fun aLinkThatShowsAnotherSiteIsNamed() {
        val r = both("Ann <ann@oldsupplier.org>", page("https://files-viewer.net/x", "https://www.chase.com/statements"))[1]
        assertTrue("${r.severity} ${r.findings}", r.severity >= Severity.HIGH && r.findings.any { it.startsWith("Link text shows www.chase.com") })
        // A school that counts clicks and shows its own address does nothing wrong.
        val news = "<p>Hello all, the spring concert is on May 4 at 7 in the school hall. See the program at <a href=\"https://click.mailer-service.com/ls/x81kd\">https://www.riverside-school.org/concert</a> and bring a friend.</p>"
        val n = EmailScanner.scanMail(null, "Spring concert", "Riverside School <news@riverside-school.org>", MailBody.seen("", news), html = news, auth = auth("riverside-school.org"), lookup = { 3000 })
        assertTrue("${n.severity} ${n.findings}", n.severity < Severity.MEDIUM)
    }

    @Test fun aFamousNameWithoutProofVouchesForNothing() {
        val r = EmailScanner.scanMail(null, "Parcel fee", "USPS <a@usps.com>", "Your parcel is held. Pay the \$1.99 redelivery fee here: https://parcel-release-desk.net/pay", auth = "mx.x.net; spf=none; dkim=none")
        assertTrue("${r.severity} ${r.findings}", r.severity >= Severity.HIGH); assertTrue(r.senderNote, r.senderNote.startsWith("could not confirm"))
        // By itself it is no alarm: real mail is often pasted or shared without a check.
        for ((s, f, b) in listOf(Triple("Your statement is ready", "Chase <no-reply@alertsp.chase.com>", "Your credit card statement is available. Sign in at https://www.chase.com to view it."),
            Triple("Security alert", "Google <no-reply@accounts.google.com>", "A new sign-in on Android. If this was you, you don't need to do anything. If not, check activity: https://myaccount.google.com/notifications"),
            Triple("USPS expected delivery", "USPS <auto-reply@usps.com>", "Your item is arriving on Tuesday between 9 and 1. Track it at https://tools.usps.com/go/track"))) {
            val real = EmailScanner.scanMail(null, s, f, b)
            assertTrue("$f ${real.severity} ${real.findings}", real.severity < Severity.MEDIUM); assertTrue(real.summary, "could not confirm" in real.summary)
        }
    }
}
