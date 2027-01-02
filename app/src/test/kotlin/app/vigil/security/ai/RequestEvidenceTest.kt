package app.vigil.security.ai

import app.vigil.security.ml.ScamJudge
import app.vigil.security.core.Severity
import app.vigil.security.ml.ScamAnalyzer
import app.vigil.security.ml.Genuine
import app.vigil.security.ml.Proof
import app.vigil.security.ml.UrlVerdict
import app.vigil.security.ml.ScamJudge.Outcome
import org.junit.Assert.*
import org.junit.Test

/** Vocabulary fragments only. The offline field comparison runs separately. */
class RequestEvidenceTest {
    @Test fun independentSignsInTheSamePassage() {
        for ((topic, pressure, action) in listOf(
            Triple("bank account","blocked","reactivate"),
            Triple("cuenta","no podrá utilizar","activar"),
            Triple("rekening","zone geplaatst","verifieer"),
            Triple("colis","affranchissement","suivez"),
            Triple("ANTAI","infraction","payer"),
            Triple("Paket","angehalten","bezahlen"),
            Triple("Zugang","gesperrt","bestätigen"),
            Triple("accesso","non autorizzato","seguire"),
            Triple("pacco","trattenuto","pagare")
        )) {
            val parts = listOf(topic, pressure, action)
            val text = parts.joinToString(" / ").padEnd(36)
            val finding = VigilAutoReview.signals(text).single { it.id == "accountrequest" }
            assertFalse(finding.strong)
            assertTrue(VigilAutoReview.needsLocalRead(listOf(finding)))
            assertTrue(VigilAutoReview.mailReview(text).contains(finding.text))
            for (i in parts.indices) {
                assertNull(InternationalRequest.review(parts.filterIndexed { j, _ -> j != i }.joinToString(" / ").padEnd(36)))
            }
            assertNull(InternationalRequest.review("Phishing / $text"))
            assertNull(InternationalRequest.review("$topic " + "x ".repeat(180) + "$pressure / $action"))
        }
    }

    @Test fun adviceLinksRedactionsAndOverlappingPhrasesDoNotCountAsRequests() {
        for (text in listOf("colis / erreur / suivez / ne cliquez jamais",
            "konto / gesperrt / bestätigen / offizielle App",
            "carta / sospesa / seguire / non cliccare",
            "cuenta / bloqueada / https://example.test/activar",
            "account / suspended / [URL]", "dispositivo / non autorizzato / [URL]",
            "nuovo dispositivo / seguire", "cuenta / bloqueada / [URL]")) {
            assertNull(InternationalRequest.review(text))
        }
    }

    @Test fun aiRequiresCorroborationForTheQuotedRequest() {
        val domain = "https://example.test"
        val action = "verify your account"
        val ai = ScamJudge.Verdict("scam", "", "", action, "")
        fun judge(text: String, ask: String = action) = ScamJudge.decide(ai.copy(ask = ask), text, false)
        assertEquals(Outcome.CHECK, judge("$action.\nPrivacy policy $domain").outcome)
        assertEquals(Outcome.CHECK, judge("$domain\n$action").outcome)
        assertEquals(Outcome.CHECK, judge("> $action $domain").outcome)
        assertEquals(Outcome.CHECK, judge("do not $action $domain").outcome)
        assertEquals(Outcome.CHECK, judge("leave a review $domain", "leave a review").outcome)
        assertEquals(Outcome.CHECK, judge("send feedback $domain", "send feedback").outcome)
        assertEquals(Outcome.ALERT, judge("$action $domain").outcome)
        val advice = "do not click"
        assertEquals(Outcome.CHECK, judge("$advice $domain", advice).outcome)
        assertEquals(Outcome.CHECK, ScamJudge.decide(ai.copy(claim = "your account"), "$action $domain", true).outcome)
        val quoted = "$action $domain"
        assertFalse(domain in judge(quoted, quoted).evidence)
        assertEquals(Outcome.ALERT, ScamJudge.decide(ai, "$action\nPrivacy policy $domain", false,
            Outcome.ALERT, "independent").outcome)
    }
    @Test fun oneModelVoteIsNotTwoIndependentReasons() {
        val site = UrlVerdict("example.test", "example.test", "example.test", 0.25f, Severity.LOW, emptyList(), "example.test")
        val related = listOf(Proof(ScamAnalyzer.WORDING, "model", true), Proof("asks", Genuine.ASKS, true),
            Proof("sign-link", "site", false))
        val review = ScamAnalyzer.separateSiteEvidence(related, listOf(site), "call / example.test")
        assertEquals("sitecheck", review.single().id)
        assertFalse(review.single().strong)
        assertTrue(VigilAutoReview.needsLocalRead(review))
        for (other in listOf(site.copy(severity = Severity.MEDIUM), site.copy(url = "https://example.test"),
                site.copy(openHost = "other.test"))) {
            assertSame(related, ScamAnalyzer.separateSiteEvidence(related, listOf(other), "call"))
        }
        for (id in listOf("code", "remote", "sign-want", "sign-name", "sign-story")) {
            val independent = related + Proof(id, id, false)
            assertSame(independent, ScamAnalyzer.separateSiteEvidence(independent, listOf(site), "call"))
        }
        assertFalse(ScamJudge.backed("a call", "a call / example.test"))
        assertTrue(ScamJudge.backed("call the number", "call the number"))
    }
}
