package app.vigil.security.email

import app.vigil.security.core.*
import app.vigil.security.ml.UrlAnalyzer
import app.vigil.security.proof.*
import kotlinx.serialization.json.Json
import kotlinx.serialization.encodeToString
import kotlinx.serialization.decodeFromString
import org.junit.Assert.*
import org.junit.BeforeClass
import org.junit.Test

class WarningBasisTest {
    companion object {
        @BeforeClass @JvmStatic fun load() = app.vigil.security.ml.FreshMessagesTest.load()
    }

    private val contact = "hi@creativefabrica.com"

    @Test fun officialContactAndReviewsAreContextOnly() {
        val rows = PublicSenderContext.rows(contact)
        assertTrue(rows.any { it.label == "Published contact" })
        assertTrue(rows.any { it.label == "Customer reviews" })
        assertTrue(rows.none { it.bad || it.good })
        assertTrue(rows.last().value.contains("help.creativefabrica.com"))
        assertTrue(rows.last().value.contains("trustpilot.com"))
        assertEquals(rows, PublicSenderContext.rows("Creative Fabrica <" + contact + ">"))
        assertTrue(PublicSenderContext.rows(contact + ".invalid").isEmpty())
        assertTrue(PublicSenderContext.rows(contact + " <other@example.org>").isEmpty())
        assertTrue(PublicSenderContext.rows("other@creativefabrica.com").none { it.label == "Published contact" })
    }

    @Test fun publicAddressAndHomePageAloneDoNotExplainAPhishingAlert() {
        val site = UrlAnalyzer.analyze(null, "https://www.creativefabrica.com/")
        assertTrue(site.reasons.toString(), site.severity < Severity.MEDIUM)
        val r = EmailScanner.scanRaw(null, "", contact, "https://www.creativefabrica.com/")
        assertTrue(r.summary + " " + r.findings, r.severity < Severity.MEDIUM)
        val proof = Proofs.mail(null, r)
        assertTrue(proof.verification.any { it.label == "Customer reviews" })
        val neutral = proof.copy(verification = proof.verification.filterNot { it in PublicSenderContext.rows(contact) })
        assertEquals(RiskScore.score(neutral), RiskScore.score(proof))
        assertEquals("UNCHECKED", r.senderCheck)
        assertFalse(r.vouched)
    }

    @Test fun authenticationIsNotAComplaint() {
        val report = EmailScanner.scanRaw(null, "", contact, "", senderCheck = SenderCheck.FORGED)
        assertEquals(WarningBasis.AUTH, report.basis)
        assertEquals("Sender verification failed", EmailScanner.warning(report))
        assertEquals(report.basis, Proofs.mail(null, report).basis)
        assertFalse(report.vouched)
        assertFalse(report.summary.contains("phish", true))
    }

    @Test fun riskCannotTurnAFileOrAnAiEstimateIntoAConfirmedScam() {
        for (kind in EventKind.entries) {
            val high = SecurityEvent(1,2,kind,Severity.CRITICAL,"","")
            assertEquals(WarningBasis.forEvent(kind), high.basis)
            assertTrue(high.basis.guidance.isNotBlank())
        }
        assertEquals(WarningBasis.FILE, WarningBasis.forEvent(EventKind.SECURITY,listOf("file")))
        assertEquals(WarningBasis.AI, WarningBasis.forEvent(EventKind.EMAIL,listOf("ai")))
        val c = Proofs.plain(Place.FILE, listOf("File warning"), Sure.STRONG)
        assertEquals(WarningBasis.FILE,c.basis)
        assertEquals(WarningBasis.FILE.guidance, RiskScore.card(c).next)
        assertFalse(Proofs.told(c).contains("How sure: proven"))
    }

    @Test fun existingRecordsStillOpenAndNewEvidenceSurvivesStorage() {
        val old = Json.decodeFromString<CaseFile>("{}")
        assertNull(old.basis)
        val f = old.copy(basis=WarningBasis.DOMAIN)
        assertEquals(f, Json.decodeFromString<CaseFile>(Json.encodeToString(f)))
        val event=SecurityEvent(1,2,EventKind.EMAIL,Severity.HIGH,"","",warningBasis=WarningBasis.AUTH)
        assertEquals(event, Json.decodeFromString<SecurityEvent>(Json.encodeToString(event)))
    }

    @Test fun destinationEvidenceHasItsOwnLabelAndNeverIncludesThePrivatePath() {
        val url = UrlAnalyzer.analyze(null,"https://example.org/private?code=unpublished")
        val report = EmailScanner.scanRaw(null,"","","")
        for (type in listOf(WarningBasis.POLICY, WarningBasis.LINK_REPORT, WarningBasis.PARTIAL)) {
            val v = url.copy(severity = Severity.HIGH, basis = type)
            assertEquals(type, Proofs.linkBasis(listOf(v)))
            val row = SenderVerification.rows(report.copy(links = listOf(v), riskySites = listOf(v.host)))
                .single { it.label == type.label }
            assertEquals("example.org",row.value)
            assertTrue(row.bad)
            assertFalse(row.toString().contains("unpublished"))
        }
    }
}
