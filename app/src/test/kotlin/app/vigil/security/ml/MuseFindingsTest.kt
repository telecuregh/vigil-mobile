package app.vigil.security.ml

import app.vigil.security.core.Severity
import app.vigil.security.email.EmailScanner
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.File

/** The false alarms an outside review found on the phone: each must stay quiet. One clue is never enough. */
class MuseFindingsTest {
    companion object {
        @BeforeClass @JvmStatic fun loadModels() {
            fun m(name: String) = LinearModel.fromBytes(File("src/main/assets/models/$name").readBytes())
            Models.loadForTest(m("scam_text.vgm"), m("url_phish.vgm"), m("scam_text_es.vgm"))
            app.vigil.security.ml.MessageModel.load(java.io.File("src/main/assets/models/message.onnx").readBytes(), java.io.File("src/main/assets/models/message_words.txt").readLines())
        }
    }

    @Test fun privateAddressesAreNotPhishingSites() {
        for (u in listOf("http://172.20.0.32/", "http://172.20.0.32:8080/login", "https://172.20.0.32/alerts/view?id=41",
            "http://192.168.1.1/admin/login.php", "http://10.0.0.5:3000/account/verify", "http://127.0.0.1:8000/secure/login")) {
            val v = UrlAnalyzer.analyze(null, u)
            assertTrue("$u -> ${v.severity} ${v.score} ${v.reasons}", v.severity < Severity.MEDIUM)
        }
    }

    private fun quiet(subject: String, from: String, body: String) {
        val r = EmailScanner.scanRaw(null, subject, from, body)
        val alerts = r.severity >= Severity.HIGH && r.evidence.isNotEmpty()
        assertTrue("$subject -> ${r.severity} ${r.confidence} ${r.evidence} ${r.findings}", !alerts)
    }

    @Test fun yourOwnSecurityMonitorIsNotAFakeAlert() {
        quiet("[Castra] Critical alert: suspicious login blocked", "Castra Security <alerts@getonthejob.com>",
            "Castra detected a critical security event on host web-01. Severity: critical. Action required: review the alert " +
                "immediately at http://172.20.0.32/alerts/8841 and verify the account activity. This is an automated security alert.")
        quiet("Castra alert: malware detected on endpoint", "Castra <support@getonthejob.com>",
            "Urgent: malware was detected and quarantined on DESKTOP-7. Log in to the console to review: http://172.20.0.32:8443/login")
    }

    @Test fun brandNewslettersAreNotScams() {
        quiet("Galaxy Week: exclusive offers end tonight", "Samsung <samsung@email.samsung.com>",
            "Last chance! Claim your exclusive reward: up to \$500 off the new Galaxy. Limited time offer, act now before it expires. " +
                "Shop now https://www.samsung.com/us/smartphones/ Unsubscribe https://www.samsung.com/us/unsubscribe")
        quiet("Your Samsung account: new sign-in", "Samsung account <noreply@samsung.com>",
            "A new sign-in to your Samsung account was detected. If this wasn't you, change your password at https://account.samsung.com")
    }

    @Test fun oneWeakClueIsNotAnAlert() {
        // hidden characters alone, a download word alone, urgency alone
        for (t in listOf("Meeting notes​ attached, see you at 3", "Your download has finished: report-q3.pdf",
            "URGENT: staff meeting moved to 2pm today")) {
            val v = ScamAnalyzer.analyze(null, t)
            assertTrue("$t -> ${v.severity} ${v.evidence}", !(v.severity >= Severity.HIGH && v.evidence.isNotEmpty()))
        }
    }

    @Test fun repliesToARealOrganizationAreNormal() {
        val off = EmailScanner::replyLooksOff
        // sent through a mailing service, replies go to the agency or company itself
        assertTrue(!off("govdelivery.com", "mass.gov"))
        assertTrue(!off("public.govdelivery.com".let { "govdelivery.com" }, "dor.state.ma.us".let { "mass.gov" }))
        assertTrue(!off("mailchimpapp.net", "irs.gov"))
        assertTrue(!off("sendgrid.net", "support.microsoft.com"))
        assertTrue(!off("samsung.com", "email.samsung.com"))
        assertTrue(!off("some-newsletter.com", "acme-plumbing.com"))   // a different, ordinary domain proves nothing
        // steered to a personal mailbox or a throwaway domain: that is the scam pattern
        assertTrue(off("chase.com", "gmail.com"))
        assertTrue(off("mass.gov", "outlook.com"))
        assertTrue(!off("gmail.com", "yahoo.com"))                     // person to person
        quiet("MassTaxConnect: your return was received", "Massachusetts Department of Revenue <dor@public.govdelivery.com>",
            "Your return was received. You can check the status of your refund at https://www.mass.gov/how-to/check-the-status-of-your-ma-income-tax-refund")
    }

    // ---- The sender is checked first, from the headers, and the content is read second ----

    private fun auth(dom: String) = "mx.google.com; dkim=pass header.i=@$dom header.s=s1 header.b=AbCd; " +
        "spf=pass (google.com: domain of support@$dom designates 203.0.113.9 as permitted sender) smtp.mailfrom=support@$dom; " +
        "dmarc=pass (p=NONE sp=NONE dis=NONE) header.from=$dom"
    private val quoted = "Castra quarantined a phishing email pretending to be Microsoft: 'Your account is suspended, verify your password at http://micros0ft-login.top/verify'. No action needed."
    private val unquoted = "Phishing email quarantined. Sender claimed to be Microsoft. Your account is suspended wording used. Phishing URL: http://micros0ft-login.top/verify . No action needed."

    @Test fun senderCheckReadsTheMailServersVerdict() {
        val c = EmailScanner::checkSender
        assertTrue(c("Castra <support@getonthejob.com>", auth("getonthejob.com"), "", "").first == app.vigil.security.email.SenderCheck.VERIFIED)
        // a pass for somebody else's domain proves nothing about the name in the From line
        assertTrue(c("PayPal <service@paypal.com>", auth("evil-mailer.com"), "", "").first != app.vigil.security.email.SenderCheck.VERIFIED)
        // forwarded mail breaks SPF; the signature still proves the sender
        val fwd = c("Bank <news@chase.com>", "mx.google.com; spf=softfail smtp.mailfrom=fwd@lists.example.org; dkim=pass header.d=chase.com; dmarc=pass header.from=chase.com", "", "<fwd@lists.example.org>")
        assertTrue(fwd.first == app.vigil.security.email.SenderCheck.VERIFIED && fwd.second.isEmpty())
        val bad = c("PayPal <service@paypal.com>", "mx.google.com; spf=fail smtp.mailfrom=x@evil.top; dkim=none; dmarc=fail header.from=paypal.com", "", "")
        assertTrue(bad.first == app.vigil.security.email.SenderCheck.FORGED && bad.second.any { it.startsWith("DMARC") })
        assertTrue(c("A <a@b.com>", "", "", "").first == app.vigil.security.email.SenderCheck.UNCHECKED)
    }

    @Test fun castraAlertsFromTheRealSenderStayQuiet() {
        val from = "Castra <support@getonthejob.com>"
        val mails = listOf(
            "[AI CISO][CRITICAL] Vulnerability scanner blocked on holysteps.getonthejob.com" to "Castra Edge blocked a vulnerability scanner.\nSource IP: 91.148.245.81\nTarget: holysteps.getonthejob.com\nRequests: 214 in 60s\nPaths: /.env, /wp-login.php, /.git/config, /admin/login\nAction: IP blocked for 24h.",
            "[AI CISO][HIGH] Credential stuffing attempt against login" to "Multiple failed logins detected for account admin@tallova.app from 45.155.205.10. Your account was temporarily locked. Verify the activity and reset the password immediately if this was not you: https://castra.getonthejob.com/identity/alerts/51",
            "[AI CISO][HIGH] Secrets file access attempt" to "An attacker requested http://zenify.tallova.app/.env and http://172.20.0.32:8080/secrets.yml. Urgent: confirm no credentials were exposed. Action required within 1 hour.",
            "[AI CISO][CRITICAL] Phishing email quarantined" to quoted,
            "[AI CISO][CRITICAL] Phishing URL detected" to unquoted,
        )
        for ((s, b) in mails) {
            val r = EmailScanner.scanMail(null, s, from, b, auth = auth("getonthejob.com"))
            assertTrue("$s -> ${r.severity} ${r.evidence}", r.severity < Severity.MEDIUM && r.senderCheck == "VERIFIED")
        }
    }

    @Test fun theSameWordsFromAForgedSenderStillAlert() {
        val s = "[AI CISO][CRITICAL] Phishing URL detected"
        // forged: the mail server says this did not come from getonthejob.com
        val forged = EmailScanner.scanMail(null, s, "Castra <support@getonthejob.com>", "Your account is suspended. Verify your password at http://micros0ft-login.top/verify",
            auth = "mx.google.com; spf=fail smtp.mailfrom=x@mailer.top; dmarc=fail header.from=getonthejob.com")
        assertTrue("forged -> ${forged.severity}", forged.severity >= Severity.HIGH && forged.senderCheck == "FORGED")
        // a real, confirmed sender nobody knows, sending you to the scam site: confirmed is not the same as honest
        val stranger = EmailScanner.scanMail(null, "Account notice", "Security Team <alerts@acct-notices.com>",
            "Your account is suspended. Verify your password at http://micros0ft-login.top/verify", auth = auth("acct-notices.com"))
        assertTrue("stranger -> ${stranger.severity}", stranger.severity >= Severity.HIGH)
        // a look-alike domain passes its own check and is still a fake
        val alike = EmailScanner.scanMail(null, "Your PayPal account is limited", "PayPal <service@paypa1.com>",
            "Your account is limited. Confirm your identity today.", auth = auth("paypa1.com"))
        assertTrue("alike -> ${alike.findings}", alike.findings.any { "misspelling" in it || "Display name" in it })
    }

    @Test fun quotedAddressesAndFamiliarSenders() {
        // a confirmed sender Vigil has never seen, quoting the scam it blocked
        val q = EmailScanner.scanMail(null, "Blocked message report", "Acme SecOps <alerts@acme-secops.com>", quoted, auth = auth("acme-secops.com"))
        assertTrue("quoted -> ${q.severity} ${q.evidence}", q.severity < Severity.HIGH)
        assertTrue(EmailScanner.isQuoted(quoted, "http://micros0ft-login.top/verify") && !EmailScanner.isQuoted(unquoted, "http://micros0ft-login.top/verify"))
        assertTrue(!EmailScanner.isQuoted("It's urgent: verify at http://x.top/a now, don't wait", "http://x.top/a"))
        // once that sender is familiar to this mailbox, its plain reports are quiet too
        app.vigil.security.email.FamiliarSenders.forTest = setOf("acme-secops.com")
        try {
            val f = EmailScanner.scanMail(null, "Blocked message report", "Acme SecOps <alerts@acme-secops.com>", unquoted, auth = auth("acme-secops.com"))
            assertTrue("familiar -> ${f.severity} ${f.evidence}", f.severity < Severity.MEDIUM)
        } finally { app.vigil.security.email.FamiliarSenders.forTest = null }
    }
}
