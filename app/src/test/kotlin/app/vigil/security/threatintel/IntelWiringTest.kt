package app.vigil.security.threatintel

import app.vigil.security.core.Severity
import app.vigil.security.files.FileScanner
import app.vigil.security.knowledge.PackIndicator
import app.vigil.security.ml.UrlAnalyzer
import app.vigil.security.screening.NumberIntel
import app.vigil.security.vpnguard.DnsBlocker
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test

/**
 * The real link checker, file scanner and DNS blocker, asking the real engine. This is the point of threat
 * intelligence: a listing must change what the checks say, and must never lower it.
 */
class IntelWiringTest {
    @Before fun clean() = ThreatIntelEngine.resetForTest()
    @After fun cleanUp() = ThreatIntelEngine.resetForTest()

    private fun signed(type: String, value: String, conf: Int, vararg sources: String = arrayOf("URL list")) =
        PackIndicator(type, value, conf, sources.toList())
    private val ordinary = "https://my-church-events.org/christmas"
    private val ordinaryHost = "my-church-events.org"

    // ---- link checker ----

    @Test fun `a proven listing makes an ordinary looking link high risk`() {
        val before = UrlAnalyzer.analyze(null, ordinary)
        assertTrue("the test needs a link the checker finds safe by itself", before.safe)
        ThreatIntelEngine.applyPack(listOf(signed("domain", ordinaryHost, 95, "URL list", "ShieldLark reports")), 1)
        val after = UrlAnalyzer.analyze(null, ordinary)
        assertEquals(Severity.CRITICAL, after.severity)
        assertEquals("This site is listed by 2 threat sources: URL list, ShieldLark reports", after.reasons.first())
        assertTrue(after.score >= before.score)
        assertEquals("80 to 89 is high risk, not critical", Severity.HIGH, run {
            ThreatIntelEngine.applyPack(listOf(signed("domain", ordinaryHost, 82)), 2); UrlAnalyzer.analyze(null, ordinary).severity })
    }

    @Test fun `a likely listing alone is suspicious and a hint stays safe`() {
        ThreatIntelEngine.applyPack(listOf(signed("domain", ordinaryHost, 60)), 1)
        val likely = UrlAnalyzer.analyze(null, ordinary)
        assertEquals(Severity.MEDIUM, likely.severity)
        assertTrue(likely.reasons.any { it == "This site is listed by 1 threat source: URL list (medium confidence)" })

        ThreatIntelEngine.applyPack(listOf(signed("domain", ordinaryHost, 30)), 2)
        val hint = UrlAnalyzer.analyze(null, ordinary)
        assertTrue("a single low-confidence source must not make a link unsafe", hint.safe)
        assertTrue(hint.reasons.any { it.endsWith("(low confidence, a hint only)") })
    }

    @Test fun `a listing never lowers the link checker's own verdict`() {
        val phishing = listOf("http://paypa1-login.com/signin", "https://appleid.apple.com.verify-account.ru/", "https://amazon-account-verify.top/login")
        val before = phishing.map { UrlAnalyzer.analyze(null, it) }
        ThreatIntelEngine.applyPack(before.map { signed("domain", it.host, 20) }, 1)
        val after = phishing.map { UrlAnalyzer.analyze(null, it) }
        for (i in phishing.indices) {
            assertTrue(phishing[i], after[i].score >= before[i].score)
            assertTrue(phishing[i], after[i].severity >= before[i].severity)
            assertTrue("the checker's own reasons are all still there", after[i].reasons.containsAll(before[i].reasons))
        }
    }

    @Test fun `an unlisted link is judged exactly as before`() {
        val links = listOf(ordinary, "https://www.google.com/search?q=x", "http://paypa1-login.com/signin", "http://192.168.1.1/admin")
        val before = links.map { UrlAnalyzer.analyze(null, it) }
        ThreatIntelEngine.applyPack(listOf(signed("domain", "something-else.example", 95), signed("url", "https://my-church-events.org/other-page", 95)), 1)
        assertEquals(before, links.map { UrlAnalyzer.analyze(null, it) })
    }

    @Test fun `whole site listings of well known sites and shared hosts are ignored but one bad page is not`() {
        val google = UrlAnalyzer.analyze(null, "https://www.google.com/")
        val page = "https://sites.google.com/view/claim-your-parcel"
        val pageBefore = UrlAnalyzer.analyze(null, page)
        ThreatIntelEngine.applyPack(listOf(
            signed("domain", "google.com", 99), signed("domain", "github.io", 99), signed("domain", "sites.google.com", 99),
            signed("url", page, 95),
        ), 1)
        assertEquals(3, ThreatIntelEngine.status().list.skipped.protectedSite)
        assertEquals(google, UrlAnalyzer.analyze(null, "https://www.google.com/"))
        assertFalse(DnsBlocker.shouldBlock("www.google.com"))
        assertFalse(DnsBlocker.shouldBlock("someone.github.io"))
        assertFalse(DnsBlocker.shouldBlock("sites.google.com"))
        val pageAfter = UrlAnalyzer.analyze(null, page)
        assertTrue(pageAfter.severity >= Severity.HIGH && pageAfter.severity > pageBefore.severity)
        assertEquals("This exact link is listed by 1 threat source: URL list", pageAfter.reasons.first())
        assertEquals("another page on the same host is untouched", UrlAnalyzer.analyze(null, "https://sites.google.com/view/school-fair").reasons,
            run { ThreatIntelEngine.resetForTest(); UrlAnalyzer.analyze(null, "https://sites.google.com/view/school-fair").reasons })
    }

    @Test fun `an address on the person's own network is never matched`() {
        val router = UrlAnalyzer.analyze(null, "http://192.168.1.1/admin")
        kotlinx.coroutines.runBlocking {
            ThreatIntelEngine.ingest(ThreatIntelEngine.IndicatorType.IP, "192.168.1.1", ThreatIntelEngine.Verdict.MALICIOUS, -1f, 0.9f, "some-feed")
        }
        assertEquals(router, UrlAnalyzer.analyze(null, "http://192.168.1.1/admin"))
    }

    // ---- file scanner ----

    private val pdf = "%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n%%EOF".toByteArray()
    private val pdfSha = ThreatIntelEngine.sha256Hex(pdf)

    @Test fun `a file on the list is dangerous by its fingerprint alone`() {
        assertEquals(FileScanner.Level.CLEAN, FileScanner.scanBytes(null, "report.pdf", pdf).level)
        ThreatIntelEngine.applyPack(listOf(PackIndicator("sha256", pdfSha, 95, listOf("Malware list"), 0, "Banking trojan")), 1)
        val v = FileScanner.scanBytes(null, "report.pdf", pdf)
        assertEquals(FileScanner.Level.DANGEROUS, v.level)
        assertEquals("Known malicious file, listed by 1 threat source: Malware list. Reported as: Banking trojan. Don't open it.", v.findings.first().text)
        assertEquals(Severity.CRITICAL, v.findings.first().severity)
        assertTrue(v.summary.startsWith("Dangerous: Known malicious file"))
        assertEquals("a different file is not affected", FileScanner.Level.CLEAN, FileScanner.scanBytes(null, "other.pdf", pdf + 0x0A).level)
    }

    @Test fun `one weaker listing is a note and never notifies by itself`() {
        // DownloadWatcher notifies for SUSPICIOUS and DANGEROUS only.
        for ((n, confidence) in listOf(60, 30).withIndex()) {
            ThreatIntelEngine.applyPack(listOf(signed("sha256", pdfSha, confidence, "Malware list")), n + 1)
            val v = FileScanner.scanBytes(null, "report.pdf", pdf)
            assertEquals("confidence $confidence", FileScanner.Level.CLEAN, v.level)
            assertEquals(Severity.LOW, v.findings.single().severity)
            assertTrue("a listed file is never shown as if nothing was found: ${v.summary}", v.weakReport && v.summary.startsWith("No proof of a threat, but: This exact file is listed"))
        }
    }

    @Test fun `a medium listing beside another finding is a caution`() {
        val js = "%PDF-1.7\n<< /S /JavaScript /JS (x) >>".toByteArray()
        assertEquals(FileScanner.Level.SUSPICIOUS, FileScanner.scanBytes(null, "form.pdf", js).level)
        ThreatIntelEngine.applyPack(listOf(signed("sha256", ThreatIntelEngine.sha256Hex(js), 60, "Malware list")), 1)
        val v = FileScanner.scanBytes(null, "form.pdf", js)
        assertEquals(FileScanner.Level.SUSPICIOUS, v.level)
        assertEquals(listOf(Severity.MEDIUM, Severity.MEDIUM), v.findings.map { it.severity })
        // When the other finding is lifted (an app's own update, signed by its developer), the listing stands alone again.
        val apk = FileScanner.Finding("Android app (APK). Only install apps from stores or makers you trust.", Severity.MEDIUM)
        val listed = FileScanner.supportFinding("listed", listOf(apk))
        val update = FileScanner.trustedUpdate(v.copy(level = FileScanner.Level.SUSPICIOUS, findings = listOf(apk, listed)), "Update for X")
        assertEquals(FileScanner.Level.CLEAN, update.level)
        assertEquals(listOf(Severity.INFO, Severity.LOW), update.findings.map { it.severity })
    }

    // ---- numbers the person knows ----

    @Test fun `proof about a number counts even when the person saved it or talked with it`() {
        ThreatIntelEngine.applyPack(listOf(signed("phone", "+12025550143", 95, "Scam numbers"), signed("phone", "+12025550144", 60, "Scam numbers")), 1)
        for (contact in listOf(true, false)) {
            val bad = NumberIntel.familiar("+12025550143", contact, ThreatIntelEngine.checkPhone("+12025550143"))
            assertEquals(Severity.HIGH, bad.severity)
            assertEquals(contact, bad.inContacts)
            assertTrue("the listing is the first reason: ${bad.reasons}", bad.reasons.first().startsWith("Listed by") && bad.reasons.size == 2)
            // One medium listing, or none, changes nothing for a number the person knows.
            for (n in listOf("+12025550144", "+12025550145")) {
                val v = NumberIntel.familiar(n, contact, ThreatIntelEngine.checkPhone(n))
                assertEquals(Severity.INFO, v.severity)
                assertEquals(1, v.reasons.size)
            }
        }
    }

    @Test fun `a listing never lowers a file verdict`() {
        val exe = "MZ\u0090\u0000 program".toByteArray()
        val before = FileScanner.scanBytes(null, "invoice.pdf", exe)
        assertEquals(FileScanner.Level.DANGEROUS, before.level)
        ThreatIntelEngine.applyPack(listOf(signed("sha256", before.sha256, 10, "Malware list")), 1)
        val after = FileScanner.scanBytes(null, "invoice.pdf", exe)
        assertEquals(FileScanner.Level.DANGEROUS, after.level)
        assertTrue(after.findings.map { it.text }.containsAll(before.findings.map { it.text }))
    }

    // ---- DNS Guard ----

    @Test fun `DNS Guard refuses proven names and nothing weaker`() {
        assertFalse(DnsBlocker.shouldBlock("cdn.evil-shop.example"))
        ThreatIntelEngine.applyPack(listOf(signed("domain", "evil-shop.example", 95), signed("domain", "maybe-shop.example", 70), signed("domain", "rumor-shop.example", 30)), 1)
        assertTrue(DnsBlocker.shouldBlock("evil-shop.example"))
        assertTrue(DnsBlocker.shouldBlock("CDN.Evil-Shop.Example."))
        assertFalse(DnsBlocker.shouldBlock("maybe-shop.example"))
        assertFalse(DnsBlocker.shouldBlock("rumor-shop.example"))
        assertFalse(DnsBlocker.shouldBlock("notevil-shop.example"))
        assertTrue(DnsBlocker.recentlyBlocked().any { it.first == "evil-shop.example" })
    }

    @Test fun `DNS Guard off or a name the person allowed is never refused`() {
        ThreatIntelEngine.applyPack(listOf(signed("domain", "evil-shop.example", 95)), 1)
        assertFalse("DNS Guard lists are switched off", DnsBlocker.shouldBlock("evil-shop.example", lists = false))
        DnsBlocker.addToWhitelist("evil-shop.example")
        try {
            assertFalse("the person's allow list wins", DnsBlocker.shouldBlock("evil-shop.example"))
            assertFalse(DnsBlocker.shouldBlock("cdn.evil-shop.example"))
        } finally { DnsBlocker.removeFromWhitelist("evil-shop.example") }
        assertTrue(DnsBlocker.shouldBlock("evil-shop.example"))
    }

    // ---- match history ----

    @Test fun `what the checks matched shows up as matches on this phone`() {
        ThreatIntelEngine.applyPack(listOf(signed("domain", ordinaryHost, 95), signed("sha256", pdfSha, 95), signed("domain", "evil-shop.example", 95)), 1)
        assertTrue(ThreatIntelEngine.recentMatches().isEmpty())
        UrlAnalyzer.analyze(null, "$ordinary?session=secret")
        FileScanner.scanBytes(null, "report.pdf", pdf)
        DnsBlocker.shouldBlock("evil-shop.example"); DnsBlocker.shouldBlock("evil-shop.example")
        val m = ThreatIntelEngine.recentMatches()
        assertEquals(setOf(IntelMatchLog.WHERE_LINK to ordinaryHost, IntelMatchLog.WHERE_FILE to pdfSha, IntelMatchLog.WHERE_DNS to "evil-shop.example"),
            m.map { it.where to it.value }.toSet())
        assertEquals(2, m.first { it.where == IntelMatchLog.WHERE_DNS }.count)
        assertTrue(m.all { it.band == IntelBand.PROOF && it.sources == listOf("URL list") })
    }
}
