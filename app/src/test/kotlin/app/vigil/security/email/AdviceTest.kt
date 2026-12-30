package app.vigil.security.email

import app.vigil.security.core.Severity
import app.vigil.security.ml.*
import org.junit.Assert.*
import org.junit.Test

/** "Do not share your PIN" is advice, and one sign is not a scam. */
class AdviceTest {
    companion object {
        @org.junit.BeforeClass @JvmStatic fun loadModels() {
            fun m(name: String) = LinearModel.fromBytes(java.io.File("src/main/assets/models/$name").readBytes())
            Models.loadForTest(m("scam_text.vgm"), m("url_phish.vgm"), m("scam_text_es.vgm"))
        }
    }
    private fun all(m: SafetyAdvice.M) = listOf(EmailScanner.scanRaw(null, m.subject, "", m.body),
        EmailScanner.scanMail(null, m.subject, "${m.name} <no_reply@${m.domain}>", m.body, lookup = { null })).map { it.severity } + ScamAnalyzer.analyze(null, m.body).severity

    @Test fun nobodyIsWarnedAboutGoodAdvice() = (SafetyAdvice.real + SafetyAdvice.unseen).forEach { m -> assertTrue("${m.subject} ${all(m)}", all(m).all { it < Severity.HIGH }) }

    @Test fun adviceIsNoCoverForAScam() {
        // The money mule text needs the reading model, which is not loaded here.
        SafetyAdvice.scams.filter { it.subject != "Protect your money" }.forEach { m -> assertTrue("${m.subject} ${all(m)}", all(m).max() >= Severity.HIGH) }
    }

    @Test fun onlyTheAdviceIsTakenOut() {
        fun left(t: String) = Advice.without(t).replace(Regex("\\s+"), " ").trim()
        assertEquals("Hello. . Thanks.", left("Hello. Do not share your PIN with anyone. Thanks."))
        assertTrue("send us the code" in left("Never share your PIN with strangers. To stop it, send us the code you got."))
        assertTrue("reply with your card number" in left("Do not share your PIN, but reply with your card number."))
        assertEquals("If you do not send the code your account closes.", left("If you do not send the code your account closes."))
        assertEquals("Share your PIN with me", left("Share your PIN with me"))
    }

    @Test fun anAiThatPointsToAdviceIsNotBelieved() {
        val text = "Subject: Your card\nYour card is active. Do not share your PIN with anyone. Call the number on your card with questions."
        assertEquals(ScamJudge.Outcome.NONE, ScamJudge.decide(ScamJudge.Verdict("scam", "", "Your card is active", "Do not share your PIN with anyone", ""), text, false).outcome)
        assertEquals(ScamJudge.Outcome.NONE, ScamJudge.decide(ScamJudge.Verdict("scam", "", "Your card is active", "share your PIN", ""), text, false).outcome)
        val scam = "Your card is blocked. Do not share your PIN with anyone. Send us your PIN to unlock it."
        assertEquals(ScamJudge.Outcome.ALERT, ScamJudge.decide(ScamJudge.Verdict("scam", "", "Your card is blocked", "Send us your PIN to unlock it", ""), scam, false).outcome)
    }

    @Test fun soundingLikeAScamNeedsTwoMoreSigns() {
        val sounds = Proof(ScamAnalyzer.WORDING, "Its wording closely matches real scams", true)
        fun strong(vararg k: Signs.Kind, close: Boolean = false) = ScamAnalyzer.backed(listOf(sounds), k.toSet(), false, close).first().strong
        assertFalse(strong()); assertFalse(strong(Signs.Kind.PUSH)); assertTrue(strong(Signs.Kind.PUSH, Signs.Kind.WANT)); assertTrue(strong(Signs.Kind.LINK, close = true))
        // Who it claims to be and what it wants: that rule holds two signs in itself.
        assertTrue(ScamAnalyzer.backed(listOf(Proof("gov", "x", true)), emptySet(), false).first().strong)
        val s = Signs.read("Dear customer, your mailbox is full. Verify your account within 24 hours or it will be deleted.", emptyList())
        assertEquals(setOf(Signs.Kind.WANT, Signs.Kind.TROUBLE, Signs.Kind.PUSH, Signs.Kind.WHO), s)
        assertTrue(Signs.read("Lunch tomorrow at noon?", emptyList()).isEmpty())
    }

    @Test fun theWarningNamesTheMailboxTheSenderAndEveryReason() {
        val r = EmailScanner.scanMail(null, "Account locked", "PayPal <help@secure-pay-verify.top>", "Dear customer, your PayPal account is locked. Verify it here within 24 hours: http://secure-pay-verify.top/login", mailbox = "sam@example.com", lookup = { null })
        val n = EmailScanner.notice(r, "Gmail").lines()
        assertEquals("From: PayPal <help@secure-pay-verify.top>", n[0]); assertEquals("Received in: sam@example.com (Gmail)", n[1]); assertEquals("Subject: Account locked", n[2])
        assertTrue(n.toString(), n.count { Regex("^\\d\\. .+").matches(it) } >= 2)
        val seen = EmailScanner.scanRaw(null, "Card blocked", "", "Reply with your card number and PIN to unlock it.")
        assertTrue(EmailScanner.notice(seen, "Gmail", "Bank Security")[0] == 'F' && "Bank Security (" in EmailScanner.notice(seen, "Gmail", "Bank Security"))
    }
}
