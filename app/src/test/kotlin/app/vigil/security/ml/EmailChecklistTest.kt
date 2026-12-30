package app.vigil.security.ml

import app.vigil.security.email.EmailScanner
import app.vigil.security.core.Severity
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.File

/** The email checklist: sender first, then links and attachments, then what the message asks for. */
class EmailChecklistTest {
    companion object {
        @BeforeClass @JvmStatic fun loadModels() {
            fun m(name: String) = LinearModel.fromBytes(File("src/main/assets/models/$name").readBytes())
            Models.loadForTest(m("scam_text.vgm"), m("url_phish.vgm"), m("scam_text_es.vgm"))
            app.vigil.security.ml.MessageModel.load(java.io.File("src/main/assets/models/message.onnx").readBytes(), java.io.File("src/main/assets/models/message_words.txt").readLines())
        }
    }
    private fun p(tag: String, subject: String, from: String, body: String, replyTo: String = "", att: List<String> = emptyList(), html: String? = null) {
        val r = EmailScanner.scanMail(null, subject, from, body, replyTo, att, html)
        val (min, max, clue) = want[tag.substringBefore('.')] ?: error(tag)
        assertTrue("$tag -> ${r.severity} ${r.findings}", r.severity >= min && r.severity <= max && (clue.isEmpty() || r.findings.any { clue in it }))
    }
    private val want: Map<String, Triple<Severity, Severity, String>> = mapOf(
        "rn-typo" to Triple(Severity.HIGH, Severity.CRITICAL, "misspelling"), "homograph" to Triple(Severity.HIGH, Severity.CRITICAL, "misspelling"),
        "homograph-link" to Triple(Severity.HIGH, Severity.CRITICAL, "Risky link"),
        // one weak clue is noted, never an alarm
        "freemail-billing" to Triple(Severity.LOW, Severity.MEDIUM, "free mailbox"), "freemail-ceo" to Triple(Severity.LOW, Severity.MEDIUM, "free mailbox"),
        "reply-free" to Triple(Severity.MEDIUM, Severity.CRITICAL, "Replies go to"), "shortener" to Triple(Severity.LOW, Severity.MEDIUM, "Shortened link"),
        "ip-url" to Triple(Severity.HIGH, Severity.CRITICAL, "raw IP"), "open-redirect" to Triple(Severity.HIGH, Severity.CRITICAL, "bounces through"),
        "http-login" to Triple(Severity.HIGH, Severity.CRITICAL, "Risky link"), "cloud-login" to Triple(Severity.LOW, Severity.MEDIUM, "free hosting"),
        "cloud-login2" to Triple(Severity.HIGH, Severity.CRITICAL, "free hosting"), "anchor" to Triple(Severity.HIGH, Severity.CRITICAL, "Link text shows"),
        "bad-att" to Triple(Severity.MEDIUM, Severity.CRITICAL, "Risky attachment"), "ok-att" to Triple(Severity.INFO, Severity.LOW, ""),
        /* Reads like phishing, threatens, and the address says nothing about whose it is. */ "urgency" to Triple(Severity.INFO, Severity.HIGH, ""), "mfa" to Triple(Severity.HIGH, Severity.CRITICAL, "codes, passwords"),
        "giftcard" to Triple(Severity.HIGH, Severity.CRITICAL, ""), "bank-change" to Triple(Severity.HIGH, Severity.CRITICAL, "Bank-details"),
        "generic" to Triple(Severity.LOW, Severity.MEDIUM, "Generic greeting"), "fake-invoice" to Triple(Severity.HIGH, Severity.CRITICAL, ""),
        /* An unasked job, a private number, an address nobody confirmed. */ "whatsapp" to Triple(Severity.LOW, Severity.HIGH, "WhatsApp"), /* Only crypto or a wire, from an address nobody confirmed. */ "crypto" to Triple(Severity.INFO, Severity.CRITICAL, "Unusual payment"),
        "combo" to Triple(Severity.HIGH, Severity.CRITICAL, "free mailbox"),
    )
    @Test fun everyItemOnTheChecklist() {
        val ok = "Hello, here is the update we talked about last week. Thanks, Dana"
        p("rn-typo", "Notice", "Microsoft <support@rnicrosoft.com>", ok)
        p("homograph", "Notice", "Apple <support@аpple.com>", ok)
        p("homograph-link", "Notice", "Dana <dana@acme-plumbing.com>", "See https://pаypal.com/signin")
        p("freemail-billing", "Invoice", "Billing Department <billing.dept.office@gmail.com>", "Your invoice is attached. Please pay today.")
        p("freemail-ceo", "Quick task", "CEO Office <ceo.office1@outlook.com>", "Are you at your desk? I need a quick task done.")
        p("reply-free", "Invoice", "Acme Supplies <ar@acmesupplies.com>", ok, replyTo = "acme.ar77@gmail.com")
        p("shortener", "Notice", "Dana <dana@acme-plumbing.com>", "Your account needs review: https://bit.ly/3xYzAb")
        p("ip-url", "Notice", "Dana <dana@acme-plumbing.com>", "Log in here: http://192.0.2.1/login")
        p("open-redirect", "Notice", "Dana <dana@acme-plumbing.com>", "Sign in: https://www.google.com/url?q=http://evil-site.top/login")
        p("http-login", "Notice", "Dana <dana@acme-plumbing.com>", "Sign in to your account: http://secure-portal-login.com/login")
        p("cloud-login", "Notice", "Dana <dana@acme-plumbing.com>", "Sign in to view the document: https://storage.googleapis.com/bkt-9912/login.html")
        p("cloud-login2", "Notice", "Dana <dana@acme-plumbing.com>", "Verify your Microsoft password: https://office365-login.web.app/")
        p("anchor", "Notice", "Dana <dana@acme-plumbing.com>", "x", html = "<a href=\"https://evil-site.com/x\">https://www.chase.com/login</a>")
        for (a in listOf("invoice.html", "scan.htm", "docs.zip", "setup.iso", "disk.img", "report.docm", "sheet.xlsm", "photo.jpg", "statement.pdf"))
            p((if (a.endsWith("jpg") || a.endsWith("pdf")) "ok-att." else "bad-att.") + a, "Documents", "Dana <dana@acme-plumbing.com>", "Please see the attached file. The password is 1234.", att = listOf(a))
        p("urgency", "Account suspended", "Service <no-reply@acct-services.com>", "Your account will be suspended in 24 hours. Unauthorized login detected. Act now.")
        p("mfa", "Verification", "Service <no-reply@acct-services.com>", "Please reply with the 6-digit verification code we just sent you.")
        p("giftcard", "Favor", "Dana <dana@acme-plumbing.com>", "I need you to buy 5 Apple gift cards and send me the codes.")
        p("bank-change", "Updated banking details", "Acme AR <ar@acme-supplies.com>", "Please note our bank details have changed. Send all future wire payments to the new account below. Routing 021000021 Account 483920112.")
        p("generic", "Dear Valued Customer", "Bank <no-reply@acct-services.com>", "Dear Valued Customer, we noticed a problem with your account.")
        p("fake-invoice", "Invoice 4471", "Billing <billing@acct-services.com>", "Thank you for your order of Norton 360 for \$399.99. If you did not place this order call 1-808-555-0142 to cancel.")
        p("whatsapp", "Job", "HR <hr@acct-services.com>", "To continue the interview please message me on WhatsApp +1 808 555 0142 or Telegram @hr_recruit.")
        // weak clues together with a request: now it is proof
        p("combo", "Invoice overdue", "Billing Department <billing.dept.office@gmail.com>", "Dear Valued Customer, your invoice is overdue. Pay now with your card here: https://bit.ly/3xYzAb")
        p("crypto", "Payment", "Service <no-reply@acct-services.com>", "Payment must be made in Bitcoin or by wire transfer or Zelle only. No refunds.")
    }

    @Test fun domainsRegisteredDaysAgo() {
        val ages = mapOf("acct-notices.com" to 4, "fresh-portal.com" to 12, "acme-plumbing.com" to 3650)
        val asked = ArrayList<String>()
        fun scan(from: String, body: String) = EmailScanner.scanRaw(null, "Account notice", from, body, domainAge = { asked += it; ages[it] })
        // a new sender domain alone is noted, never an alarm (new businesses exist)
        val alone = scan("Dana <dana@acct-notices.com>", "Hello, here is the update we talked about last week. Thanks, Dana")
        assertTrue("alone -> ${alone.severity} ${alone.findings}", alone.severity <= Severity.MEDIUM && alone.findings.any { "registered only 4 days ago" in it })
        // a new domain beside a request for a password is proof
        val ask = scan("Account Team <team@acct-notices.com>", "Dear Valued Customer, verify your password today to keep your account.")
        assertTrue("ask -> ${ask.severity} ${ask.evidence}", ask.severity >= Severity.HIGH && ask.evidence.any { "registered only" in it })
        // a link to a site made days ago is noted too; an old domain says nothing
        val link = scan("Dana <dana@acme-plumbing.com>", "The form is here: https://fresh-portal.com/form")
        assertTrue("link -> ${link.findings}", link.findings.any { "fresh-portal.com" in it && "12 days" in it } && link.findings.none { "acme-plumbing.com" in it })
        // domains Vigil already knows and free mailboxes are never sent for a lookup
        asked.clear(); scan("Chase <no-reply@chase.com>", "Your statement is ready at https://www.chase.com/statements"); scan("Sam <sam@gmail.com>", "Lunch?")
        assertTrue("asked $asked", asked.isEmpty())
    }
}
