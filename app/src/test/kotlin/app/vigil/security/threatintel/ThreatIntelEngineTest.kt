package app.vigil.security.threatintel

import app.vigil.security.knowledge.PackIndicator
import app.vigil.security.threatintel.ThreatIntelEngine.IndicatorType
import app.vigil.security.threatintel.ThreatIntelEngine.Verdict
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test

/**
 * The public engine object, used the way the rest of the app uses it. These tests replace the four older ones, which
 * only built data classes by hand and so could not notice that the engine shipped made-up ".test" indicators; the
 * same four statements are now checked against the real engine, in memory (init is not called, so nothing is saved).
 */
class ThreatIntelEngineTest {
    @Before fun clean() = ThreatIntelEngine.resetForTest()
    @After fun cleanUp() = ThreatIntelEngine.resetForTest()

    private fun signed(type: String, value: String, conf: Int, vararg sources: String, why: String = "") =
        PackIndicator(type, value, conf, sources.toList(), 0, why)

    @Test fun `unknown indicator returns UNKNOWN verdict`() = runBlocking {
        val result = ThreatIntelEngine.lookup(IndicatorType.DOMAIN, "never-listed.example")
        assertEquals(Verdict.UNKNOWN, result.verdict)
        assertNull(result.indicator)
        assertEquals(0f, result.confidence, 0.001f)
        assertEquals(0, result.score)
        assertTrue(result.offline)
        assertEquals("Not on any threat list ShieldLark has. That is not proof it is safe.", result.explanation)
    }

    @Test fun `a fresh engine holds no indicators and the old sample domains are unknown`() = runBlocking {
        assertTrue(ThreatIntelEngine.allIndicators().isEmpty())
        assertEquals(0, ThreatIntelEngine.stats()["total"])
        assertEquals(-1, ThreatIntelEngine.status().list.packVersion)
        for (d in listOf("malware.test", "phishing.test", "c2.test")) {
            assertEquals(d, Verdict.UNKNOWN, ThreatIntelEngine.lookup(IndicatorType.DOMAIN, d).verdict)
            assertEquals(d, Verdict.UNKNOWN, ThreatIntelEngine.lookup(IndicatorType.URL, "http://$d/login").verdict)
            assertNull(d, ThreatIntelEngine.checkLink(d, "http://$d/"))
            assertNull(d, ThreatIntelEngine.blocksDomain(d))
        }
        assertTrue(ThreatIntelEngine.recentMatches().isEmpty())
    }

    @Test fun `malicious verdict requires evidence`() = runBlocking {
        ThreatIntelEngine.applyPack(listOf(signed("domain", "evil.example", 92, "list-a", "list-b", why = "Phishing page")), 3)
        val r = ThreatIntelEngine.lookup(IndicatorType.DOMAIN, "login.evil.example")
        assertEquals(Verdict.MALICIOUS, r.verdict)
        assertEquals(92, r.score)
        assertEquals(2, r.sourceCount)
        assertEquals(listOf("list-a", "list-b"), r.sources)
        assertTrue(r.confidence >= 0.85f && r.reputation < 0f)
        val ind = r.indicator!!
        assertEquals("DOMAIN:evil.example", ind.id)
        assertTrue(ind.sources.isNotEmpty())
        assertEquals("Listed by 2 threat sources: list-a, list-b. Reported as: Phishing page. Don't open it and don't type anything into it.", r.explanation)

        // A source recorded on the phone is not signed: however sure it claims to be, it is never "malicious" alone.
        val local = ThreatIntelEngine.ingest(IndicatorType.DOMAIN, "claimed.example", Verdict.MALICIOUS, -1f, 0.99f, "some-feed")
        assertEquals(Verdict.SUSPICIOUS, local.verdict)
        assertEquals(0.6f, local.confidence, 0.001f)
        assertNull(ThreatIntelEngine.blocksDomain("claimed.example"))
    }

    @Test fun `user report starts as SUSPICIOUS with low confidence`() = runBlocking {
        val ind = ThreatIntelEngine.reportUserObservation(IndicatorType.URL, "http://Maybe-Bad.example/login?x=1", suspectedMalicious = true, note = "looked wrong")
        assertEquals(Verdict.SUSPICIOUS, ind.verdict)
        assertTrue(ind.confidence < 0.5f)
        assertEquals("maybe-bad.example/login", ind.value)
        assertEquals(listOf("Your own report"), ind.sources.map { it.name })
        assertEquals("looked wrong", ind.notes)
        assertEquals(1, ThreatIntelEngine.allIndicators().size)

        // "It was fine" records nothing: there is no such thing as marking something safe here.
        val fine = ThreatIntelEngine.reportUserObservation(IndicatorType.DOMAIN, "fine.example", suspectedMalicious = false)
        assertEquals(Verdict.UNKNOWN, fine.verdict)
        assertTrue(fine.sources.isEmpty())
        val benign = ThreatIntelEngine.ingest(IndicatorType.DOMAIN, "fine.example", Verdict.BENIGN, 1f, 1f, "some-feed")
        assertEquals(Verdict.UNKNOWN, benign.verdict)
        assertEquals(1, ThreatIntelEngine.allIndicators().size)
    }

    @Test fun `sha256 helper produces consistent digest`() {
        val a = ThreatIntelEngine.sha256Hex("test".toByteArray())
        val b = ThreatIntelEngine.sha256Hex("test".toByteArray())
        assertEquals(a, b)
        assertEquals(64, a.length)
        assertEquals("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", a)
    }

    @Test fun `every public indicator type exists in the engine and phone numbers are a type`() {
        assertEquals(IndicatorType.entries.map { it.name }, IntelKind.entries.map { it.name })
        assertTrue(IndicatorType.entries.any { it == IndicatorType.PHONE })
    }

    @Test fun `phone numbers are looked up by type`() = runBlocking {
        ThreatIntelEngine.applyPack(listOf(signed("phone", "+15551230001", 90, "ShieldLark reports")), 1)
        assertEquals(Verdict.MALICIOUS, ThreatIntelEngine.lookup(IndicatorType.PHONE, "(555) 123-0001").verdict)
        assertEquals(Verdict.UNKNOWN, ThreatIntelEngine.lookup(IndicatorType.PHONE, "+15551230002").verdict)
        // The number is not a domain, link or file, and is never found under another type.
        assertEquals(Verdict.UNKNOWN, ThreatIntelEngine.lookup(IndicatorType.DOMAIN, "+15551230001").verdict)
        assertNotNull(ThreatIntelEngine.checkPhone("+15551230001"))
    }

    @Test fun `a new pack replaces the old one and keeps what the phone recorded`() = runBlocking {
        ThreatIntelEngine.reportUserObservation(IndicatorType.DOMAIN, "mine.example", true)
        ThreatIntelEngine.applyPack(listOf(signed("domain", "one.example", 90, "a"), signed("domain", "two.example", 60, "a")), 1)
        assertEquals(mapOf("total" to 3, "MALICIOUS" to 1, "SUSPICIOUS" to 2), ThreatIntelEngine.stats())
        val before = ThreatIntelEngine.revision.value
        ThreatIntelEngine.applyPack(listOf(signed("domain", "three.example", 90, "b")), 2, issuedAt = 1_800_000_000_000L)
        assertTrue("screens are told to refresh", ThreatIntelEngine.revision.value > before)
        assertEquals(Verdict.UNKNOWN, ThreatIntelEngine.lookup(IndicatorType.DOMAIN, "one.example").verdict)
        assertEquals(Verdict.MALICIOUS, ThreatIntelEngine.lookup(IndicatorType.DOMAIN, "three.example").verdict)
        assertEquals(Verdict.SUSPICIOUS, ThreatIntelEngine.lookup(IndicatorType.DOMAIN, "mine.example").verdict)
        val s = ThreatIntelEngine.status()
        assertEquals(2, s.list.packVersion)
        assertEquals(1_800_000_000_000L, s.list.packIssuedAt)
        assertEquals(2, s.list.total)
        assertEquals("only what the phone recorded is listed as objects", listOf("mine.example"), ThreatIntelEngine.allIndicators().map { it.value })
    }

    @Test fun `the status line says what is really loaded`() = runBlocking {
        assertFalse(ThreatIntelEngine.hasList())
        assertEquals("No threat list yet", ThreatIntelEngine.healthLine())
        ThreatIntelEngine.applyPack(listOf(signed("domain", "seeded.example", 90, "a")), 0)
        assertEquals("Built-in threat list · 1 entry", ThreatIntelEngine.healthLine())
        ThreatIntelEngine.applyPack((1..1500).map { signed("domain", "d$it.example", 90, "a") }, 12)
        ThreatIntelEngine.reportUserObservation(IndicatorType.DOMAIN, "mine.example", true)
        assertTrue(ThreatIntelEngine.hasList())
        assertEquals("Signed threat list version 12 · 1,500 entries · 1 recorded on this phone", ThreatIntelEngine.healthLine())
        ThreatIntelEngine.applyPack(emptyList(), 13)
        assertFalse("an empty list gives the checks nothing to ask", ThreatIntelEngine.hasList())
    }

    @Test fun `an ingested indicator stops counting when it expires`() = runBlocking {
        ThreatIntelEngine.ingest(IndicatorType.DOMAIN, "brief.example", Verdict.MALICIOUS, -0.7f, 0.7f, "some-feed", expiresInMs = 40)
        assertEquals(Verdict.SUSPICIOUS, ThreatIntelEngine.lookup(IndicatorType.DOMAIN, "brief.example").verdict)
        Thread.sleep(80)
        assertEquals(Verdict.UNKNOWN, ThreatIntelEngine.lookup(IndicatorType.DOMAIN, "brief.example").verdict)
        assertEquals(0, ThreatIntelEngine.stats()["total"])
    }

    @Test fun `a broken pack entry or a pack problem never throws`() {
        ThreatIntelEngine.applyPack(listOf(PackIndicator("", "", 90), PackIndicator("domain", "\u0000", 90), PackIndicator("domain", "unrated.example"),
            signed("domain", "ok.example", 90, "a")), 1)
        assertEquals(1, ThreatIntelEngine.status().list.total)
        assertEquals(2, ThreatIntelEngine.status().list.skipped.invalid)
        assertEquals(1, ThreatIntelEngine.status().list.skipped.noConfidence)
        ThreatIntelEngine.reportPackProblem("  No connection.  ")
        assertEquals("No connection.", ThreatIntelEngine.status().packProblem)
        ThreatIntelEngine.applyPack(emptyList(), 2)
        assertNull("a pack that applies clears the problem", ThreatIntelEngine.status().packProblem)
        assertNull(ThreatIntelEngine.lookupAny("???"))
    }
}
