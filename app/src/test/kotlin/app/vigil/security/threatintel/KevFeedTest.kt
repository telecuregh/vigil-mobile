package app.vigil.security.threatintel

import org.junit.Assert.*
import org.junit.Test

class KevFeedTest {
    // Shaped like the real catalog (field names checked against cisa.gov in December 2026); the entries are made up for the test.
    private val catalog = """{
      "title": "CISA Catalog of Known Exploited Vulnerabilities", "catalogVersion": "2026.12.22", "dateReleased": "2026-12-22T17:44:22.387Z", "count": 5,
      "vulnerabilities": [
        {"cveID": "CVE-2026-138442", "vendorProject": "Example", "product": "Example Platform", "vulnerabilityName": "Example Platform Unsafe Reflection Vulnerability",
         "dateAdded": "2026-12-22", "shortDescription": "…", "requiredAction": "Apply mitigations.", "dueDate": "2027-01-12", "knownRansomwareCampaignUse": "Unknown", "notes": "", "cwes": ["CWE-470"]},
        {"cveID": "cve-2025-0002", "vendorProject": "Sample", "product": "Router", "vulnerabilityName": "", "dateAdded": "2025-03-01"},
        {"cveID": "CVE-2025-0002", "vendorProject": "Sample", "product": "Router", "vulnerabilityName": "Listed twice", "dateAdded": "2025-03-01"},
        {"cveID": "not-a-cve", "vulnerabilityName": "Broken row"},
        {"vendorProject": "No id"},
        "not an object"
      ]}"""

    @Test fun `the catalog is read into entries`() {
        val c = KevFeed.parse(catalog)
        assertEquals("2026.12.22", c.version)
        assertEquals(listOf("CVE-2026-138442", "CVE-2025-0002"), c.entries.map { it.value })
        assertTrue(c.entries.all { it.kind == IntelKind.VULNERABILITY && it.conf == KevFeed.CONFIDENCE && it.exp == 0L && it.ref.isEmpty() })
        assertEquals("Example Platform Unsafe Reflection Vulnerability", c.entries[0].note)
        assertEquals("a missing name falls back to the product", "Sample Router", c.entries[1].note)
    }

    @Test fun `a reply that is not the catalog is an error and never an empty list`() {
        for (bad in listOf("", "<html>Service unavailable</html>", "[]", "{}", "{\"vulnerabilities\":[]}", "{\"vulnerabilities\":[{\"cveID\":\"nope\"}]}", "{\"vulnerabilities\":\"x\"}"))
            assertThrows(bad, Exception::class.java) { KevFeed.parse(bad) }
    }

    @Test fun `an oversized catalog keeps the newest additions`() {
        val rows = (0 until KevFeed.MAX_ENTRIES + 10).joinToString(",") {
            "{\"cveID\":\"CVE-2020-${10000 + it}\",\"vulnerabilityName\":\"Flaw $it\",\"dateAdded\":\"${if (it < 10) "2019-01-01" else "2024-06-01"}\"}"
        }
        val c = KevFeed.parse("{\"catalogVersion\":\"x\",\"vulnerabilities\":[$rows]}")
        assertEquals(KevFeed.MAX_ENTRIES, c.entries.size)
        assertTrue("the ten oldest are the ones left out", c.entries.none { it.value == "CVE-2020-10000" || it.value == "CVE-2020-10009" })
    }

    @Test fun `the stored list follows the catalog and never becomes proof`() {
        val clock = TestClock()
        val core = IntelCore(clock = clock)
        assertEquals(2, core.local.replaceSource(KevFeed.SOURCE, KevFeed.parse(catalog).entries))
        assertEquals(0, core.local.replaceSource(KevFeed.SOURCE, KevFeed.parse(catalog).entries))
        val f = core.lookup(IntelKind.VULNERABILITY, "CVE-2025-0002").finding!!
        assertEquals(IntelBand.SUPPORT, f.band)
        assertFalse(f.signed)
        // No checker reads flaw numbers: links, files, names and numbers are unaffected by the catalog.
        assertNull(core.checkLink("example.com", "https://example.com/CVE-2025-0002"))
        assertNull(core.dnsBlock("cve-2025-0002.example"))
        assertTrue(core.matches.list().isEmpty())
    }
}
