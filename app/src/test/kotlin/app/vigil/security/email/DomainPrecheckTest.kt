package app.vigil.security.email

import app.vigil.security.autofill.PublicSuffixes
import app.vigil.security.ml.*
import app.vigil.security.core.Severity
import java.io.File
import org.junit.Assert.*
import org.junit.BeforeClass
import org.junit.Test

class DomainPrecheckTest {
    companion object {
        private val suffixes by lazy { PublicSuffixes.parse(File("src/main/assets/autofill/public_suffix_list.dat").readText()) }
        @BeforeClass @JvmStatic fun load() {
            FreshMessagesTest.load()
            GovernmentDirectory.load(File("src/main/assets/registry/us-gov.tsv").inputStream())
        }
    }

    @Test fun domainAndPublishedContactHaveSeparateMeaning() {
        val raw = EmailScanner.scanRaw(null,"","Legal@loc.gov","https://ask.loc.gov/")
        assertEquals("Library of Congress",raw.government?.organization)
        assertEquals(false,raw.government?.contact)
        assertFalse(raw.vouched)
        assertEquals("loc.gov",raw.links.first().government?.domain)
        for (site in listOf("westsac.gov","www.westsac.gov")) {
            val official = UrlAnalyzer.analyze(null,"https://" + site + "/")
            assertEquals(official.reasons.toString(),"City of West Sacramento",official.government?.organization)
            assertTrue(official.reasons.toString(),official.safe)
        }
        assertEquals(listOf("loc.gov"),ScamAnalyzer.extractUrls("loc.gov"))
        val address = "Security@loc.gov"
        val mail = EmailScanner.scanMail(null,"",address,"",auth="mx.example; dmarc=pass header.from=loc.gov")
        assertTrue(mail.government?.contact == true)
        assertTrue(SenderVerification.rows(mail).single { it.label == "Listed government contact" }.note.contains("passed"))
        val forged = EmailScanner.scanMail(null,"",address,"",auth="mx.example; dmarc=fail header.from=loc.gov")
        assertTrue(forged.severity >= Severity.MEDIUM)
        assertTrue(SenderVerification.rows(forged).single { it.label == "Listed government contact" }.note.contains("failed"))
        assertTrue(SenderVerification.rows(raw).single { it.label == "U.S. government domain" }.note.contains("unverified"))
    }

    @Test fun lookalikesAndNestedDomainsDoNotBorrowAnIdentity() {
        assertNull(GovernmentDirectory.find(null,"loc.gov.example.org"))
        assertNull(GovernmentDirectory.find(null,"notloc.gov"))
        assertNull(GovernmentDirectory.find(null,"loc..gov"))
        assertNull(GovernmentDirectory.find(null,".loc.gov"))
        assertNull(GovernmentDirectory.sender(null,"security@loc.gov <other@example.org>","security@loc.gov"))
        assertFalse(GovernmentDirectory.find(null,"ask.loc.gov","security@ask.loc.gov")!!.contact)
        assertNull(UrlAnalyzer.analyze(null,"https://example.org/?url=https://loc.gov").government)
    }

    @Test fun onlyUnknownRegistrableDomainsAreEligible() {
        val hosts = DomainAge.hosts("https://mail.creativefabrica.com/private?receipt=123 https://127.0.0.1/ https://test.github.io/x",
            listOf("hi@creativefabrica.com", "person@localhost", "a@private.local"))
        assertEquals(listOf("creativefabrica.com"),DomainAge.domains(hosts,suffixes))
        assertTrue(DomainAge.domains(sequenceOf("a@b.com","user:password@test.org","a.local","192.168.0.1",
            "accounts.google.com", "com", "abc.onion", "a.github.io", "co.uk"),suffixes).isEmpty())
        assertEquals(5, DomainAge.domains((1..20).asSequence().map { "case" + it + ".org" },suffixes).size)
    }

    @Test fun staleUnknownUnrequestedAndInvalidDataAreNotEvidence() {
        val response = """{"ages":{"example.org":450,"example.net":null,"other.org":-2,"wrong.org":99},"reported":["example.net","wrong.org"],"community":{"example.org":3,"wrong.org":1}}"""
        val checked = DomainAge.decode(response,listOf("example.org","example.net","other.org"))
        assertEquals(3,checked.size)
        assertEquals(3, checked["example.org"]?.community)
        assertEquals(450,checked["example.org"]?.days)
        assertNull(checked["other.org"]?.days)
        assertTrue(checked["example.net"]?.reported == true)
        val missing = DomainAge.decode("""{"ages":{"example.org":null}}""",listOf("example.org")).values.single()
        assertNull(missing.reported)
        assertFalse(missing.valid(missing.at + 600000L))
        assertFalse(checked.values.first().valid(checked.values.first().at + 86400000L))
    }

    @Test fun compareActualRequestsWithoutTreatingPublicFeedbackAsEvidence() {
        // Creative Fabrica, "How does the subscription billing work?", help article 360029857911.
        val publicText = "Your subscription will automatically renew unless you cancel the subscription."
        val company = "hi@creativefabrica.com"
        val report = EmailScanner.scanRaw(null, "", company, publicText)
        assertTrue(report.comparison.contains("cannot confirm"))
        assertTrue(report.findings.toString(), report.severity < Severity.MEDIUM)
        val rows = SenderVerification.rows(report)
        val comparison = rows.indexOfFirst { it.label == ReportComparison.LABEL }
        assertTrue(comparison > rows.indexOfFirst { it.label == "Customer reviews" })
        assertTrue(comparison < rows.indexOfFirst { it.label == "Domain authentication" })
        assertFalse(rows[comparison].bad || rows[comparison].good)
        val quote = EmailScanner.scanRaw(null,"",company,"> " + publicText)
        assertTrue(quote.comparison.startsWith("No clear"))
        assertTrue(EmailScanner.scanRaw(null,"","",publicText).comparison.isBlank())
        assertFalse(ReportComparison.mail(emptyList(),publicText,emptyList(),setOf("example.org")).startsWith("A sensitive"))
    }
}
