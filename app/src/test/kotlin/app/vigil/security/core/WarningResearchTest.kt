package app.vigil.security.core

import app.vigil.security.ml.SiteFacts
import app.vigil.security.ml.UrlVerdict
import app.vigil.security.email.DomainAge
import app.vigil.security.email.EmailReport
import app.vigil.security.email.EmailScanner
import app.vigil.security.email.MailSource
import app.vigil.security.email.SenderVerification
import app.vigil.security.proof.CaseFile
import app.vigil.security.proof.Proofs
import app.vigil.security.proof.Row
import app.vigil.security.proof.Sure
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.Assert.*
import org.junit.Test

class WarningResearchTest {
    companion object {
        @org.junit.BeforeClass @JvmStatic fun load() = app.vigil.security.ml.FreshMessagesTest.load()
    }
    private val e = SecurityEvent(14L, 1000L, EventKind.EMAIL, Severity.MEDIUM, "private-title", "private-detail",
        warningBasis = WarningBasis.LINK)
    private val proof = CaseFile(sure = Sure.POSSIBLE, text = "private-marker",
        headers = listOf(Row("From", "mail@example.com"), Row("DMARC · From domain alignment", "pass")),
        links = listOf(Row("example.com", "https://example.com/", bad = true)), basis = WarningBasis.LINK,
        verification = listOf(Row("Assessment", EmailScanner.GENERAL_REVIEW, bad = true),
            Row("Domain authentication", SenderVerification.alignedResult("example.com"))))
    private val facts = SiteFacts.Registration(1850, false, communityChecked = true)
    private fun row(original: SecurityEvent = e, file: CaseFile = proof,
                    record: SiteFacts.Registration = facts, local: Severity = Severity.LOW,
                    statement: Boolean = true, safeLinks: Boolean = true) =
        WarningResearch.decide(original, file, "example.com", record, local, statement, safeLinks, 6000L)

    @Test fun weakAuthenticatedSameSiteStatementCanBeCorrectedWithoutChangingTheEvidence() {
        val checked = row()
        assertEquals(UpdateReview.Change.WEAKER, checked.change)
        assertEquals(DomainFinding.Conclusion.CORRECTED, checked.research?.conclusion)
        val saved = UpdateReview.Report(216, 7000, mapOf(e.id to checked), resetBefore = 0)
        assertNull(saved.active(e))
        assertEquals(e.severity, saved.prior(e)?.old)
        assertEquals(e.copy(ts = 10L), saved.active(e.copy(ts = 10L)))
        assertTrue(saved.visible(emptyList()).isEmpty())
        val encoded = Json.encodeToString(saved)
        assertEquals(saved, Json.decodeFromString<UpdateReview.Report>(encoded))
        assertFalse(encoded.contains("private-") || encoded.contains("mail@") || encoded.contains("https://"))
        assertFalse(WarningResearch.due(e, checked, 10_000))
        assertTrue(WarningResearch.due(e, checked, 6 * 3_600_000L + 6000))
    }

    @Test fun neverTrustAReportGapOrFamiliarDomainAlone() {
        val records = listOf(facts.copy(days = null), facts.copy(days = 5), facts.copy(reported = null),
            facts.copy(community = 1), facts.copy(reported = true))
        for (r in records) assertEquals(Severity.MEDIUM, row(record = r).current)
        assertEquals(Severity.MEDIUM, row(statement = false).current)
        assertEquals(Severity.MEDIUM, row(safeLinks = false).current)
        assertEquals(Severity.CRITICAL, row(local = Severity.CRITICAL).current)
        assertEquals(Severity.HIGH, row(e.copy(severity = Severity.HIGH)).current)
        for (kind in listOf(EventKind.SMS, EventKind.CALL, EventKind.LINK, EventKind.MESSAGE))
            assertEquals(Severity.MEDIUM, row(e.copy(kind = kind)).current)
        assertFalse(WarningResearch.candidate(e.copy(kind = EventKind.CALL)))
    }

    @Test fun actualSavedMailEvidenceCanBeRecheckedButSensitiveAssessmentsRemainActive() {
        val link = UrlVerdict("https://example.com/", "https://example.com/", "example.com",
            .5f, Severity.MEDIUM, emptyList(), "example.com")
        val source = MailSource("private-marker", emptyList(), emptySet(), false, "example.com", false,
            mailbox = "recipient@example.org", auth = "mx.example.org; dmarc=pass header.from=example.com", providerAuth = true)
        val mail = EmailReport("", "mail@example.com", "", Severity.MEDIUM, .5f,
            emptyList(), listOf(link), emptyList(), "", EmailScanner.GENERAL_REVIEW,
            senderCheck = "VERIFIED", source = source, basis = WarningBasis.LINK, riskySites = listOf("example.com"))
        fun stored(r: EmailReport) = Json.decodeFromString<CaseFile>(Json.encodeToString(Proofs.mail(null, r)))
        val saved = stored(mail)
        assertTrue(saved.verification.first().bad)
        assertEquals(Severity.LOW, row(file = saved).current)
        for (other in listOf(mail.copy(request = "sensitive-marker"),
            mail.copy(summary = "specific-warning-marker"), mail.copy(senderCheck = "UNCHECKED"),
            mail.copy(source = source.copy(providerAuth = false)), mail.copy(attachments = listOf("file.pdf")),
            mail.copy(source = source.copy(auth = "mx.example.org; dmarc=fail header.from=example.com")))) {
            assertEquals(Severity.MEDIUM, row(file = stored(other)).current)
        }
    }

    @Test fun missingOrBrokenReportsDoNotMeanZeroComplaints() {
        fun read(fields: String) = DomainAge.decode("""{"ages":{"example.com":1850},$fields}""",
            listOf("example.com")).getValue("example.com")
        assertEquals(Severity.LOW, row(record = read(""""reported":[],"community":{}""")).current)
        for (fields in listOf(""""reported":[]""", """"reported":null,"community":{}""",
            """"reported":[null],"community":{}""", """"reported":[],"community":{"example.com":-1}""")) {
            assertEquals(Severity.MEDIUM, row(record = read(fields)).current)
        }
        assertEquals(Severity.MEDIUM, row(file = proof.copy(verification = emptyList())).current)
        assertEquals(Severity.MEDIUM, row(file = proof.copy(text = "a".repeat(8000))).current)
    }

    @Test fun neverDowngradeFailedAuthenticationIncompleteEvidenceOrSensitiveRequests() {
        for (file in listOf(proof.copy(headers = emptyList()), proof.copy(sure = Sure.PROVEN),
                proof.copy(headers = proof.headers.dropLast(1) + Row("DMARC · From domain alignment", "fail")),
                proof.copy(headers = proof.headers + Row("Attachment", "private")),
                proof.copy(links = listOf(Row("", "https://different.example/"))),
                proof.copy(note = "Incomplete"), proof.copy(basis = WarningBasis.AUTH))) {
            assertEquals(Severity.MEDIUM, row(file = file).current)
        }
        assertEquals(Severity.MEDIUM, row(e.copy(tags = listOf("reason:code"))).current)
        for (basis in listOf(WarningBasis.AUTH, WarningBasis.REQUEST, WarningBasis.DOMAIN, WarningBasis.LINK_REPORT)) {
            val warning = e.copy(warningBasis = basis)
            assertEquals(Severity.MEDIUM, row(warning).current)
            val partial = UpdateReview.Row(e.ts, e.severity, Severity.INFO)
            assertEquals(e.severity, WarningResearch.protectOriginal(warning, partial).current)
        }
    }
}
