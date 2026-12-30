package app.vigil.security.email

import app.vigil.security.core.Severity
import app.vigil.security.ml.ScamJudge
import app.vigil.security.ml.ScamJudge.Outcome
import org.junit.Assert.*
import org.junit.Test
import java.io.File

/** Real company mail is left alone, and scams are still caught. */
class RealMailTest {
    companion object {
        @org.junit.BeforeClass @JvmStatic fun loadModels() {
            fun m(name: String) = app.vigil.security.ml.LinearModel.fromBytes(java.io.File("src/main/assets/models/$name").readBytes())
            app.vigil.security.ml.Models.loadForTest(m("scam_text.vgm"), m("url_phish.vgm"), m("scam_text_es.vgm"))
            app.vigil.security.ml.MessageModel.load(File("src/main/assets/models/message.onnx").readBytes(), File("src/main/assets/models/message_words.txt").readLines())
        }
    }
    private fun onScreen(m: SampleMail.M) = EmailScanner.scanRaw(null, m.subject, "", m.body)
    private fun original(m: SampleMail.M, age: Int? = null) = EmailScanner.scanMail(null, m.subject, "${m.name} <no_reply@${m.domain}>", m.body,
        auth = "mx.google.com; dkim=pass header.i=@${m.domain}; dmarc=pass header.from=${m.domain}", lookup = { age })
    private fun real(id: String) = SampleMail.real.single { it.id == id }
    private fun scam(id: String) = SampleMail.scams.single { it.id == id }
    private fun ai(r: EmailReport, m: SampleMail.M, claim: String, ask: String): Outcome {
        val v = ScamJudge.Verdict("scam", "", claim, ask, "")
        return SenderProof.weigh(r, v, ScamJudge.decide(v, "From: ${m.name}\nSubject: ${m.subject}\n${m.body}", false)).outcome
    }

    @Test fun rulesNeverFlagRealMail() = SampleMail.real.forEach { m ->
        assertTrue(m.id, onScreen(m).severity < Severity.MEDIUM)
        assertTrue(m.id, original(m, 6000).severity < Severity.MEDIUM)
        assertTrue(m.id, original(m).senderCheck == "VERIFIED")
    }

    @Test fun anAiMistakeOnConfirmedMailIsDropped() {
        // What the on-phone model really answered about these two.
        val amazon = real("amazon payment"); val claim = "We're having trouble authorizing your payment"; val ask = "Please verify or update your payment method"
        assertEquals(Outcome.NONE, ai(original(amazon), amazon, claim, ask))
        // Read off the screen with no mailbox connected, the AI's opinion alone is still not enough.
        assertEquals(Outcome.NONE, ai(onScreen(amazon), amazon, claim, ask))
        val bill = real("electric")
        assertEquals(Outcome.NONE, ai(original(bill, 9000), bill, "Your bill of \$142.18 is due", "Pay online"))
        assertTrue(original(bill, 9000).senderNote.contains("registered 24 years ago"))
    }

    @Test fun aScammersOwnConfirmedDomainProvesNothing() {
        val m = scam("job")
        val r = EmailScanner.scanMail(null, m.subject, "HR <hr@fast-hire-desk.com>", m.body, auth = "mx; dkim=pass header.i=@fast-hire-desk.com", lookup = { 90 })
        assertEquals("VERIFIED", r.senderCheck)
        assertFalse(r.vouched)
        assertEquals(Outcome.ALERT, ai(r, m, "You are hired", "Deposit it and send the remainder by Zelle"))
        val young = EmailScanner.scanMail(null, "Notice", "Desk <a@fast-hire-desk.com>", "Dear customer, please log in to verify your account.", auth = "mx; dkim=pass header.i=@fast-hire-desk.com", lookup = { 4 })
        assertTrue("${young.findings}", young.findings.any { "registered only 4 days ago" in it })
    }

    @Test fun secretsAskedThroughARealCompanyAreStillListed() {
        val m = SampleMail.M("note", "PayPal", "paypal.com", "Invoice", "Note from seller: reply with the code we texted you to release the payment.")
        val r = original(m).copy(evidence = emptyList(), severity = Severity.LOW)
        assertEquals(Outcome.CHECK, ai(r, m, "Note from seller", "reply with the code we texted you"))
    }

    @Test fun scamsAreStillCaughtByTheRules() {
        val missed = SampleMail.scams.filter { onScreen(it).severity < Severity.HIGH }.map { it.id }
        assertEquals(emptyList<String>(), missed)
    }

    @Test fun theOriginalIsFoundByItsSubjectAndText() {
        val m = real("apple receipt"); val o = original(m)
        val shown = "Inbox\n${m.subject}\nApple\nto me"
        assertSame(o, MailOriginal.pick(listOf(o to m.body), shown, m.body))
        // Same subject, other text: not the same email.
        assertNull(MailOriginal.pick(listOf(o to m.body), shown, scam("apple phish").body))
        // Other subject.
        assertNull(MailOriginal.pick(listOf(o to m.body), "Inbox\nHello there", m.body))
        // A copy of the real email from a forged sender: the worse one is taken.
        val fake = EmailScanner.scanMail(null, m.subject, "Apple <no_reply@apple.com>", m.body, auth = "mx; spf=fail; dkim=fail; dmarc=fail")
        assertSame(fake, MailOriginal.pick(listOf(o to m.body, fake to m.body), shown, m.body))
    }

    @Test fun smallAndUnknownSendersAreLeftAlone() {
        val wrong = SmallSenders.list.mapNotNull { m ->
            val d = m.address.substringAfter('@')
            // The worst case: the domain's age could not be looked up.
            val r = EmailScanner.scanMail(null, m.subject, "\"${m.name}\" <${m.address}>", m.body, auth = "mx.google.com; dkim=pass header.i=@$d; dmarc=pass header.from=$d", mailbox = "sam@gmail.com")
            // A site with an ending that scams use a lot (.work) may be listed to check, never called a scam.
            if (r.severity >= (if (d.endsWith(".work")) Severity.HIGH else Severity.MEDIUM)) "${m.name}: ${r.severity} ${r.evidence}" else null
        }
        assertEquals(emptyList<String>(), wrong)
    }
}
