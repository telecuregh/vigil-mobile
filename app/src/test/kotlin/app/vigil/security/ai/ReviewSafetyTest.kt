package app.vigil.security.ai

import app.vigil.security.core.EventKind
import app.vigil.security.core.SecurityEvent
import app.vigil.security.core.Severity
import app.vigil.security.gateway.UserAiPolicy
import app.vigil.security.incident.NextRisk
import app.vigil.security.ml.CredentialLure
import app.vigil.security.ml.ScamJudge
import app.vigil.security.overlay.ScreenCheck
import app.vigil.security.overlay.ScreenRules
import app.vigil.security.overlay.ScreenRules.Finding
import app.vigil.security.overlay.ScreenRules.Level
import app.vigil.security.screening.NoticeWindow
import org.junit.Assert.*
import org.junit.Test

/** Structural regression tests only. No personal data or message corpus. */
class ReviewSafetyTest {
    @Test fun onlyEligibleReviewsCanUseOptInBackup() {
        val plain = "abcdefghijklmnopqrstuvwxyz ".repeat(6)
        assertTrue(ScamJudge.readable(plain))
        assertFalse(AiScamCheck.mayUseBackup(plain, false))
        val url = "https://example.test/path"
        assertTrue(AiScamCheck.mayUseBackup(url, false))
        assertFalse(AiScamCheck.mayUseBackup(url, true))
    }

    @Test fun delayedReviewStaysWithItsSource() {
        fun key(pkg: String, head: String, body: String) =
            ScreenRules.reviewKey(pkg, ScreenRules.Kind.MAIL, body, listOf(head))
        val id = key("pkg","one","Aa")
        val last = ScreenCheck("name","pkg",1,Level.CHECK,listOf("pending"))
        val risk = Finding(Level.RISK, listOf("link"))
        for (other in listOf(key("pkg","one","BB"), key("pkg","two","Aa"), key("other","one","Aa"), null))
            assertNull(ScreenRules.resolve(last, other, id, risk, false))
        assertNull(ScreenRules.resolve(last, id, id, risk, true))
        assertNull(ScreenRules.resolve(last.copy(cant = ScreenRules.Cant.SECRET), id, id, risk, false))
        assertEquals(Level.OK, ScreenRules.resolve(last, id, id, Finding(Level.OK), false, "pending")!!.level)
        val raised = ScreenRules.resolve(last, id, id, risk, false)!!
        assertEquals(Level.RISK, raised.level)
        assertNull(ScreenRules.resolve(raised, id, id, Finding(Level.OK), false, "pending"))
    }

    @Test fun senderAndTimeMatterForDelivery() {
        val seen = NoticeWindow()
        fun repeatAt(t: Long, vararg ids: String) = seen.duplicate("pkg","title","body",ids.toList(),t)
        assertFalse(repeatAt(0,"a","b"))
        assertTrue(repeatAt(119999,"b","a"))
        assertFalse(repeatAt(119999,"c"))
        assertFalse(repeatAt(120000,"a","b"))
    }

    @Test fun priorityHasFiniteOvertakingAndFifoTies() {
        val order = mutableListOf<Int>()
        val jobs = (0..15).map { n -> AiScamCheck.Review(n.toLong(), n != 0) { order += n } }
        jobs.reversed().sorted().forEach { it.run() }
        assertEquals((1..11).toList() + 0 + (12..15), order)
    }

    @Test fun pairedLoginFieldsAreLocalAndCannotAloneCauseAnAlarm() {
        // Field labels from public smishing samples, with dummy values and a reserved domain.
        val label = "Login: x P****ord: y"
        assertTrue(UserAiPolicy.localOnly(label, emptyList()))
        assertTrue(UserAiPolicy.localOnly("P\u0332a\u0332ssword： x", emptyList()))
        assertNull(CredentialLure.review(label))
        assertNull(CredentialLure.review("Login: x https://example.test"))
        val text = "$label https://example.test"
        val signs = VigilAutoReview.signals(text)
        assertTrue(signs.any { it.id == "loginfields" })
        assertTrue(VigilAutoReview.needsLocalRead(signs))
        assertTrue(signs.none { it.strong || "P****" in it.text })
    }

    @Test fun internationalReviewNeedsAllThreeSignsAndSkipsAdvice() {
        // Unordered public report vocabulary only, with no contact details.
        for (tokens in listOf(listOf("cuenta","bloqueada","verifique"),
                listOf("entrega","pendiente","confirme"), listOf("betaalpas","vervalt","vraag"),
                listOf("schuld","beslag","betaal"))) {
            val together = tokens.joinToString(" / ")
            assertNotNull(InternationalRequest.review(together))
            assertTrue(VigilAutoReview.needsLocalRead(VigilAutoReview.signals(together)))
            assertTrue(VigilAutoReview.signals(together).none { it.strong })
            assertNotNull(VigilAutoReview.mailReview(together).firstOrNull())
            assertNull(InternationalRequest.review("Phishing. $together"))
            assertTrue(VigilAutoReview.mailReview("> $together").isEmpty())
            tokens.indices.forEach { i ->
                assertNull(InternationalRequest.review(tokens.filterIndexed { j, _ -> i != j }.joinToString(" / ").padEnd(30)))
            }
        }
    }

    @Test fun aClaimAndAnUnrelatedSiteDoNotMakeARequest() {
        val claim = "account information"
        val verdict = ScamJudge.Verdict("scam", "", claim, "", "")
        val decision = ScamJudge.decide(verdict, "$claim https://example.test", false)
        assertEquals(ScamJudge.Outcome.CHECK, decision.outcome)
        assertFalse("reads this as a scam" in decision.evidence)
        assertFalse(ScamJudge.inMessage("transfer", "transferred"))
    }

    @Test fun orderedWarningsAndCurrentEvidenceGuideTheNextStep() {
        val now = 90_000_000L
        fun entry(index: Long, kind: EventKind) = SecurityEvent(index, now - 100 + index, kind, Severity.HIGH, "", "")
        val mail = entry(1,EventKind.EMAIL).copy(tags=listOf("reason:bankchange"))
        val link = entry(2,EventKind.LINK)
        val access = entry(3,EventKind.PERMISSION)
        val pair = listOf(mail,link)
        val ordered = PhoneDetection.evaluate(pair + access, now)
        assertEquals(ordered, PhoneDetection.evaluate(listOf(access,link,mail), now))
        assertNotEquals(ordered.reason, PhoneDetection.evaluate(listOf(mail,access),now).reason)
        assertEquals(NextRisk.Path.TRANSFER.step, PhoneDetection.evaluate(listOf(mail),now).guidance)
        assertNotEquals(NextRisk.Path.TRANSFER.step, PhoneDetection.evaluate(listOf(mail.copy(tags=emptyList())),now).guidance)
    }
}
