package app.vigil.security.email

import app.vigil.security.core.Severity
import app.vigil.security.ml.LinearModel
import app.vigil.security.ml.MessageModel
import app.vigil.security.ml.Models
import app.vigil.security.ml.SiteFacts
import app.vigil.security.ml.UrlAnalyzer
import app.vigil.security.proof.Fit
import app.vigil.security.proof.Proofs
import app.vigil.security.screening.LinkFollowUp
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.File

/** An email that asks to be sent something is held against everything known about its sender. Asking alone is no sign of a scam. */
class MismatchTest {
    companion object {
        @BeforeClass @JvmStatic fun load() {
            fun m(n: String) = LinearModel.fromBytes(File("src/main/assets/models/$n").readBytes())
            Models.loadForTest(m("scam_text.vgm"), m("url_phish.vgm"), m("scam_text_es.vgm"))
            MessageModel.load(File("src/main/assets/models/message.onnx").readBytes(), File("src/main/assets/models/message_words.txt").readLines())
        }
        fun pass(d: String) = "mx.google.com; spf=pass (google.com: domain of a@$d designates 198.51.100.7 as permitted sender) smtp.mailfrom=$d; dkim=pass header.d=$d; dmarc=pass header.from=$d"
    }
    @After fun clean() = SiteFacts.clear()
    private fun mail(subject: String, from: String, body: String, auth: String = "", reply: String = "", age: Int? = 4000, more: MailHeaders = MailHeaders()) =
        EmailScanner.scanMail(null, subject, from, body, reply, auth = auth, lookup = { age }, mailbox = "sam@example.com", more = more)

    @Test fun requestsWhoseSenderDoesNotFitAreCaught() {
        val bad = listOf(
            mail("Next of kin", "Barrister John Eze <j.eze.chambers@gmail.com>", "Dear Friend,\nI am the attorney of a client who died without a will and left 8.5 million dollars. You will stand as his next of kin. Send your full name, bank details and a copy of your ID, and 350 dollars for the affidavit.\nWrite to me at barr.eze.legal@outlook.com", pass("gmail.com"), "barr.eze.legal@outlook.com"),
            mail("WINNING NOTIFICATION", "Euro Lottery Board <claims@web-board.info>", "Attention: Winner\nYour email address won 2,500,000 euros in our international email lottery. Pay the insurance fee of 480 euros by Western Union to release your prize. Contact our agent at agent.lottoboard@yahoo.com", "mx; spf=softfail smtp.mailfrom=web-board.info", age = 11),
            mail("Quick favor", "Karen Mills, CEO <office.desk.4471@gmail.com>", "Are you free? I'm in a meeting and can't talk. Please buy five 100 dollar Apple gift cards, scratch the back and send me pictures of the codes. I'll pay you back tonight.", pass("gmail.com")),
            mail("Final notice of warrant", "US Marshals Service <marshal.unit@consultant.com>", "You missed jury duty and a warrant was issued. To avoid arrest pay the bond of 1,900 dollars in bitcoin at a crypto kiosk today. Do not discuss this with anyone.", "mx; spf=none", age = 5),
        )
        for (r in bad) { assertTrue("${r.subject}: ${r.severity} ${r.verdictStage} ${r.evidence}", r.severity >= Severity.HIGH); assertTrue("${r.source?.gaps}", r.source!!.gaps.isNotEmpty()) }
        assertTrue("${bad[0].evidence}", bad[0].evidence.any { "the sender does not fit" in it })
    }

    @Test fun askingToSendSomethingIsNotSuspiciousByItself() {
        val good = listOf(
            mail("Rent for January", "Paul Boateng <paul.boateng71@gmail.com>", "Hi Sam,\nplease send the rent of 1,150 dollars by Zelle before the 5th, same number as always. The plumber comes Thursday.\nPaul", pass("gmail.com")),
            mail("Field trip money", "Oak Street School <office@oakstreetschool.org>", "Dear parents,\nplease send 12 dollars in an envelope with your child by Friday for the museum trip. Checks are fine too.\nMs. Clark", pass("oakstreetschool.org")),
            mail("Documents for payroll", "Northfield Clinic HR <hr@northfieldclinic.org>", "Hello Sam,\nwelcome to the team. Please bring a copy of your ID and your bank details for payroll on your first day, or upload them in the staff portal.\nDana Ortiz, Human Resources", pass("northfieldclinic.org")),
            mail("Invoice 2231", "Larsen Plumbing <billing@larsenplumbing.com>", "Hello Sam,\nattached is invoice 2231 for 340 dollars. Please pay by check or bank transfer to the account you used last time. Thank you.\nErik Larsen", pass("larsenplumbing.com")),
            mail("Gift for Dana", "Nadia Khan <nadia.khan@northfieldclinic.org>", "Hi all,\nwe're collecting for Dana's baby gift. If you like, send me 10 dollars by Venmo and I'll buy a gift card for the baby store.\nNadia", pass("northfieldclinic.org")),
            mail("Your withdrawal of 0.02 BTC", "Coinbase <no-reply@coinbase.com>", "Your withdrawal of 0.02 BTC to your wallet is complete. If you did not make it, lock your account in the app. Coinbase will never ask you to send crypto to keep it safe.", pass("coinbase.com")),
            mail("Your aunt's estate", "Clark & Fischer Law <m.fischer@clarkfischerlaw.com>", "Dear Mr. Danquah,\nwe are handling the estate of your late aunt. You are named as a beneficiary. Please call our office for an appointment and bring your ID. There is nothing for you to pay.\nMaria Fischer", pass("clarkfischerlaw.com")),
            mail("Can you send me the photos?", "Mom <helen.danquah@yahoo.com>", "Hi honey, can you send me the photos from Sunday? And the recipe. Love, Mom", pass("yahoo.com")),
        )
        for (r in good) assertTrue("${r.subject}: ${r.severity} ${r.verdictStage} ${r.evidence} ${r.source?.gaps}", r.severity <= Severity.LOW)
    }

    @Test fun theComputerAnEmailCameFromIsRead() {
        val t = MailTrail.read(MailHeaders(listOf("by 2002:a05:7300:1 with SMTP id x; Sat, 26 Dec 2026", "from dsl-187-20-4-9.pool.telenet.example (dsl-187-20-4-9.pool.telenet.example. [187.20.4.9]) by mx.google.com with ESMTP id k1", "from bank.example (forged [10.0.0.4]) by relay"), "<123@billing-desk.top>"), "", "")
        assertEquals("187.20.4.9", t.ip); assertTrue(t.home); assertEquals("billing-desk.top", t.idDomain)
        val g = MailTrail.read(MailHeaders(listOf("from mail-sor-f41.google.com (mail-sor-f41.google.com. [209.85.220.41]) by mx.google.com with SMTPS")), "mx.google.com; spf=pass (google.com: domain of a@gmail.com designates 209.85.220.41 as permitted sender)", "")
        assertEquals("209.85.220.41", g.ip); assertEquals("Google", g.service); assertTrue(!g.home)
        val none = MailTrail.read(MailHeaders(), "", ""); assertEquals("", none.ip); assertTrue(!none.home)
        val s = MailTrail.read(MailHeaders(listOf("from o12.ptr77.sendgrid.net (o12.ptr77.sendgrid.net [167.89.1.1]) by mx")), "", ""); assertEquals("SendGrid", s.service)
        val r = mail("Account notice", "Chase <alerts@chase-notice.top>", "Dear customer, verify your account: https://chase-notice.top/login", "mx; spf=fail smtp.mailfrom=chase-notice.top", more = MailHeaders(listOf("from x (cpe-24-5-6-7.res.example.net [24.5.6.7]) by mx.google.com")))
        assertEquals(Fit.DIFFERS, Proofs.mail(null, r).steps.first { it.part == "The computer that sent it" }.fit)
    }

    @Test fun aShortLinkIsJudgedByWhereItGoes() {
        val hops = mapOf("https://bit.ly/3xYz" to "https://tinyurl.com/abc9", "https://tinyurl.com/abc9" to "https://chase.com.secure-login.top/x")
        assertEquals("https://chase.com.secure-login.top/x", LinkFollowUp.follow("bit.ly/3xYz") { hops[it] })
        assertNull(LinkFollowUp.follow("bit.ly/none") { null }); assertNull(LinkFollowUp.follow("bit.ly/loop") { "https://bit.ly/loop" })
        val before = UrlAnalyzer.analyze(null, "https://bit.ly/3xYz")
        SiteFacts.setTarget("https://bit.ly/3xYz", "https://chase.com.secure-login.top/x")
        val after = UrlAnalyzer.analyze(null, "bit.ly/3xYz")
        assertTrue(after.severity > before.severity && after.severity >= Severity.HIGH); assertEquals("bit.ly", after.openHost); assertTrue(after.reasons.any { "really goes to chase.com.secure-login.top" in it })
        SiteFacts.setTarget("bit.ly/ok", "https://www.usps.com/manage"); assertTrue(UrlAnalyzer.analyze(null, "https://bit.ly/ok").severity <= Severity.LOW)
    }

    @Test fun aSiteThatIsDaysOldIsWorthALookAndNoMore() {
        assertTrue(UrlAnalyzer.analyze(null, "https://green-garden.net/menu").severity <= Severity.LOW)
        SiteFacts.setAge("green-garden.net", 3)
        val v = UrlAnalyzer.analyze(null, "https://green-garden.net/menu"); assertEquals(Severity.MEDIUM, v.severity); assertTrue(v.reasons.first(), "3 days" in v.reasons.first())
    }
}

/** Knowing a bank's own site must never make an email that only writes the bank's address as its sender look better. */
class SpoofedBankSenderTest {
    @org.junit.Test fun aBankSiteIsKnownAsALinkAndNotAsASender() {
        for (d in listOf("standardbank.co.za", "tsb.co.uk")) {
            org.junit.Assert.assertEquals(d, app.vigil.security.ml.UrlFeaturizer.ReputationTier.UNKNOWN, app.vigil.security.ml.UrlFeaturizer.reputationTier(d))
            org.junit.Assert.assertEquals(d, app.vigil.security.ml.UrlFeaturizer.ReputationTier.KNOWN, app.vigil.security.ml.UrlFeaturizer.hostReputationTier("www.$d"))
        }
    }
}
