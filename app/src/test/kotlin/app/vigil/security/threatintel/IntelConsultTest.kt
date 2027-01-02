package app.vigil.security.threatintel

import org.junit.Assert.*
import org.junit.Test

class IntelConsultTest {
    private val clock = TestClock()
    private fun core() = IntelCore(clock = clock).also {
        it.applyPack(listOf(
            ind("domain", "proof.example", 95, "URL list", "ShieldLark reports", why = "Phishing page"),
            ind("domain", "proof80.example", 80, "URL list"),
            ind("domain", "likely.example", 60, "URL list"),
            ind("domain", "hint.example", 30, "URL list"),
            ind("url", "https://shared.example/docs/evil", 95, "URL list"),
            ind("sha256", SHA_A, 95, "Malware list", why = "Banking trojan"),
            ind("sha256", SHA_B, 60, "Malware list"),
            ind("phone", "+15551230001", 90, "ShieldLark reports", "Complaint list", why = "Fake bank call"),
            ind("phone", "+15551230002", 60, "ShieldLark reports"),
            ind("phone", "+15551230003", 20, "ShieldLark reports"),
        ), 5)
    }
    private fun find(c: IntelCore, d: String) = c.findHost(d)!!

    // ---- links ----

    @Test fun `proof makes a link high risk and very strong proof critical`() {
        val c = core()
        val e = IntelConsult.link(find(c, "proof.example"), 0.1f, userTrusted = false, exactLink = false)
        assertEquals(0.92f, e.score, 0.0001f)
        assertTrue(e.first)
        assertEquals("This site is listed by 2 threat sources: URL list, ShieldLark reports. Reported as: Phishing page", e.reason)
        assertEquals(0.8f, IntelConsult.link(find(c, "proof80.example"), 0.1f, false, false).score, 0.0001f)
    }

    @Test fun `a likely listing alone is suspicious and never reaches the alert line`() {
        val c = core()
        val e = IntelConsult.link(find(c, "likely.example"), 0.05f, false, false)
        assertEquals(0.5f, e.score, 0.0001f)
        assertTrue("0.75 is where a link alerts", e.score < 0.75f)
        assertFalse(e.first)
        assertEquals("This site is listed by 1 threat source: URL list (medium confidence)", e.reason)
    }

    @Test fun `a likely listing adds one step to a link the checker already found suspicious`() {
        val f = find(core(), "likely.example")
        assertEquals(0.75f, IntelConsult.link(f, 0.55f, false, false).score, 0.0001f)
        assertEquals("never above 0.89 without proof", 0.89f, IntelConsult.link(f, 0.8f, false, false).score, 0.0001f)
    }

    @Test fun `a hint is shown and keeps the verdict safe`() {
        val e = IntelConsult.link(find(core(), "hint.example"), 0.05f, false, false)
        assertEquals(0.3f, e.score, 0.0001f)
        assertTrue("0.5 is where a link stops being safe", e.score < 0.5f)
        assertEquals("This site is listed by 1 threat source: URL list (low confidence, a hint only)", e.reason)
    }

    @Test fun `a listing never lowers what the link checker already found`() {
        val c = core()
        for (d in listOf("proof.example", "proof80.example", "likely.example", "hint.example"))
            for (s in listOf(0f, 0.2f, 0.45f, 0.5f, 0.74f, 0.9f, 0.95f, 1f))
                assertTrue("$d at $s", IntelConsult.link(find(c, d), s, false, false).score >= s)
    }

    @Test fun `a site the person trusts keeps its verdict and the listing is mentioned`() {
        val e = IntelConsult.link(find(core(), "proof.example"), 0.05f, userTrusted = true, exactLink = false)
        assertEquals(0.05f, e.score, 0.0001f)
        assertTrue(e.reason.startsWith("This site is listed by 2 threat sources"))
        assertTrue(e.reason.endsWith("You marked this site as trusted, so ShieldLark did not change its verdict"))
    }

    @Test fun `host matching follows label boundaries and parent domains`() {
        val c = core()
        assertNotNull(c.checkLink("proof.example", "https://proof.example/"))
        assertNotNull("a page on a subdomain belongs to the listed site", c.checkLink("login.secure.proof.example", "https://login.secure.proof.example/a"))
        assertNotNull(c.checkLink("WWW.Proof.Example.", "https://WWW.Proof.Example./"))
        assertEquals("proof.example", c.checkLink("a.b.proof.example", "http://a.b.proof.example")!!.finding.value)
        assertNull("a longer name that merely ends the same way is another site", c.checkLink("notproof.example", "https://notproof.example/"))
        assertNull(c.checkLink("proof.example.other.example", "https://proof.example.other.example/"))
        assertNull(c.checkLink("example", "https://example/"))
        assertNull(c.checkLink("", "not a link"))
    }

    @Test fun `the strongest of site and exact page wins`() {
        val c = core()
        val page = c.checkLink("shared.example", "https://shared.example/docs/evil?id=7")!!
        assertTrue(page.exactLink)
        assertEquals(IntelKind.URL, page.finding.kind)
        assertEquals("This exact link is listed by 1 threat source: URL list", IntelConsult.link(page.finding, 0f, false, page.exactLink).reason)
        c.local.put(IntelKind.URL, "hint.example/page", "feed-one", 60)
        val both = c.checkLink("hint.example", "https://hint.example/page")!!
        assertEquals("the page is listed more strongly (60) than the site (30)", IntelKind.URL, both.finding.kind)
        assertEquals(IntelBand.SUPPORT, both.finding.band)
    }

    @Test fun `international names match in either spelling`() {
        val c = IntelCore(clock = clock)
        c.applyPack(listOf(ind("domain", "xn--bcher-kva.example", 90, "a")), 1)
        assertNotNull(c.checkLink("bücher.example", "https://bücher.example/"))
        assertNotNull(c.dnsBlock("shop.xn--bcher-kva.example"))
    }

    // ---- files ----

    @Test fun `file text states the evidence for each band`() {
        val c = core()
        assertEquals("Known malicious file, listed by 1 threat source: Malware list. Reported as: Banking trojan. Don't open it.", IntelConsult.fileText(c.checkFile(SHA_A)!!))
        assertEquals("This exact file is listed by 1 threat source: Malware list (medium confidence). Only open it if you were expecting it.", IntelConsult.fileText(c.checkFile(SHA_B.uppercase())!!))
        assertEquals(IntelBand.PROOF, c.checkFile(SHA_A)!!.band)
        assertEquals(IntelBand.SUPPORT, c.checkFile(SHA_B)!!.band)
        assertNull(c.checkFile("c".repeat(64)))
        assertNull(c.checkFile("not a hash"))
    }

    // ---- DNS Guard ----

    @Test fun `DNS Guard refuses a name only on proof`() {
        val c = core()
        assertNotNull(c.dnsBlock("proof.example"))
        assertNotNull(c.dnsBlock("cdn.proof.example"))
        assertNotNull(c.dnsBlock("proof80.example"))
        assertNull(c.dnsBlock("likely.example"))
        assertNull(c.dnsBlock("hint.example"))
        assertNull(c.dnsBlock("notproof.example"))
        assertNull("a listed page does not condemn its whole site", c.dnsBlock("shared.example"))
        assertNull(c.dnsBlock("unlisted.example"))
        assertFalse(IntelConsult.blocksDns(null))
    }

    @Test fun `corroborated listings can become blockable and stop when the proof lapses`() {
        val c = IntelCore(clock = clock)
        c.applyPack(listOf(ind("domain", "rising.example", 60, "a", exp = clock.now + DAY)), 1)
        assertNull(c.dnsBlock("rising.example"))
        c.local.put(IntelKind.DOMAIN, "rising.example", "feed-one", 60)
        assertNotNull("60 signed and 60 unsigned fuse to 84 with the signed list at 50 or more", c.dnsBlock("rising.example"))
        clock.advance(2 * DAY)
        assertNull("the signed part expired, so there is no proof any more", c.dnsBlock("rising.example"))
    }

    // ---- phone numbers ----

    @Test fun `number effects keep a weak listing under the alert line`() {
        val c = core()
        val proof = IntelConsult.phone(c.checkPhone("+15551230001")!!)
        assertTrue(proof.proof)
        assertTrue("0.55 is high risk for a number", proof.risk >= 0.55f)
        assertEquals("Listed by 2 threat sources: ShieldLark reports, Complaint list. Reported as: Fake bank call", proof.reason)
        val likely = IntelConsult.phone(c.checkPhone("+15551230002")!!)
        assertFalse(likely.proof)
        assertTrue("0.3 is where a number alerts", likely.risk < 0.3f && likely.risk > 0.1f)
        val hint = IntelConsult.phone(c.checkPhone("+15551230003")!!)
        assertFalse(hint.proof)
        assertTrue(hint.risk < likely.risk && hint.risk > 0.1f)
        assertTrue("a hint and a likely listing together still do not reach proof", hint.risk + likely.risk < 0.49f)
    }

    @Test fun `numbers match exactly and only in international form`() {
        val c = core()
        assertNotNull(c.checkPhone("+1 (555) 123-0001"))
        assertNull("a longer number that starts the same is another number", c.checkPhone("+155512300019"))
        assertNull(c.checkPhone("+1555123000"))
        assertNull("no country code, so it cannot be matched", c.checkPhone("5551230001"))
        assertNull(c.checkPhone("AMAZON"))
        assertNull(c.checkPhone("72345"))
        assertNull(c.checkPhone(""))
    }

    // ---- lookup box ----

    @Test fun `the lookup box recognizes what was typed`() {
        fun kind(s: String) = IntelQuery.classify(s)?.kind
        assertEquals(IntelKind.URL, kind("https://proof.example/login?x=1"))
        assertEquals(IntelKind.URL, kind("proof.example/login"))
        assertEquals(IntelKind.DOMAIN, kind("  Proof.Example  "))
        assertEquals(IntelKind.FILE_HASH, kind(SHA_A.uppercase()))
        assertEquals(IntelKind.PHONE, kind("+1 (555) 123-0001"))
        assertEquals(IntelKind.PHONE, kind("555-123-0001"))
        assertEquals(IntelKind.PHONE, kind("555.123.0001"))
        assertEquals(IntelKind.IP, kind("203.0.113.9"))
        assertEquals(IntelKind.IP, kind("192.168.100.200"))
        assertEquals(IntelKind.VULNERABILITY, kind("cve-2026-138442"))
        assertNull(kind(""))
        assertNull(kind("hello there"))
        assertNull(kind("12345"))
        assertEquals("+15551230001", IntelQuery.classify("555-123-0001")!!.text)
        assertEquals("+442079460000", IntelQuery.classify("0044 20 7946 0000")!!.text)
    }

    @Test fun `lookups answer by type with plain headlines`() {
        val c = core()
        val site = c.lookupAny("https://login.proof.example/a")!!
        assertEquals(IntelBand.PROOF, site.finding!!.band)
        assertFalse(site.exactLink)
        assertEquals("Known threat", IntelConsult.headline(site.finding!!.band, site.kind))
        assertTrue(c.lookupAny("shared.example/docs/evil/")!!.exactLink)
        assertEquals("Likely threat", IntelConsult.headline(c.lookupAny("likely.example")!!.finding!!.band, IntelKind.DOMAIN))
        assertEquals("Weak signal", IntelConsult.headline(c.lookupAny("hint.example")!!.finding!!.band, IntelKind.DOMAIN))
        assertEquals(IntelBand.PROOF, c.lookupAny("555-123-0001")!!.finding!!.band)
        assertEquals(IntelBand.PROOF, c.lookupAny(SHA_A)!!.finding!!.band)
        val unknown = c.lookupAny("never-heard-of.example")!!
        assertNull(unknown.finding)
        assertEquals("Not listed", IntelConsult.headline(IntelBand.NONE, unknown.kind))
        assertTrue(IntelConsult.advice(IntelBand.NONE, unknown.kind).contains("not proof it is safe"))
        assertNull(c.lookupAny("???"))
        // A typed lookup by an explicit type tolerates a full link where a site was expected.
        assertEquals(IntelBand.PROOF, c.lookup(IntelKind.DOMAIN, "https://proof.example/x").finding!!.band)
        assertNull(c.lookup(IntelKind.PHONE, "not a number").finding)
    }

    @Test fun `a listed flaw is described as a flaw not as malware`() {
        val c = core()
        c.local.replaceSource(IntelFusion.KEV_SOURCE, listOf(SourceEntry(IntelKind.VULNERABILITY, "CVE-2026-138442", 95, note = "Example Platform Unsafe Reflection Vulnerability")))
        val a = c.lookupAny("cve-2026-138442")!!
        assertEquals(IntelKind.VULNERABILITY, a.kind)
        val f = a.finding!!
        assertEquals("the unsigned cap applies", 60, f.score)
        assertEquals(IntelBand.SUPPORT, f.band)
        assertEquals("Being used in attacks", IntelConsult.headline(f.band, a.kind))
        assertEquals(listOf("CISA exploited-flaw list"), f.sources)
        assertEquals("Example Platform Unsafe Reflection Vulnerability", f.why)
        assertNull(c.lookupAny("CVE-2026-0000")!!.finding)
    }

    // ---- normal forms ----

    @Test fun `normal forms`() {
        assertEquals("bad.example", IntelNorm.domain(" WWW.Bad.Example. "))
        assertEquals("www.example", IntelNorm.domain("www.example"))
        assertNull(IntelNorm.domain("exa mple.com"))
        assertNull(IntelNorm.domain("-bad.example"))
        assertNull(IntelNorm.domain("a".repeat(64) + ".example"))
        assertNull(IntelNorm.domain("com.au"))
        assertEquals("shop.com.au", IntelNorm.domain("shop.com.au"))
        assertEquals("host.example/a/b", IntelNorm.url("HTTPS://user:pw@Host.Example:443/A/b/?q=1#f"))
        assertEquals("host.example:8443/a", IntelNorm.url("http://host.example:8443/a"))
        assertEquals("host.example", IntelNorm.url("host.example/"))
        assertNull(IntelNorm.url("https:///nohost"))
        assertNull(IntelNorm.url("x".repeat(5000)))
        assertEquals("+15551230001", IntelNorm.phone("+1 555-123-0001"))
        assertNull(IntelNorm.phone("15551230001"))
        assertNull(IntelNorm.phone("+1234567890123456"))
        assertEquals(SHA_A, IntelNorm.hash(" ${SHA_A.uppercase()} "))
        assertEquals("ab".repeat(20), IntelNorm.hash("AB:".repeat(20).trimEnd(':')))
        assertEquals("203.0.113.9", IntelNorm.ip("203.0.113.9:443"))
        assertNull(IntelNorm.ip("999.0.113.9"))
        assertEquals("CVE-2024-12345", IntelNorm.cve(" cve-2024-12345 "))
        assertNull(IntelNorm.cve("CVE-24-1"))
    }
}
