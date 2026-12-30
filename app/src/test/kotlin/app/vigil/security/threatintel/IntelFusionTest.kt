package app.vigil.security.threatintel

import org.junit.Assert.*
import org.junit.Test

class IntelFusionTest {
    private val clock = TestClock()
    private fun core() = IntelCore(clock = clock)

    @Test fun `several sources fuse into one bounded score`() {
        assertEquals(0, IntelFusion.score(emptyList()))
        assertEquals(60, IntelFusion.score(listOf(60)))
        assertEquals(84, IntelFusion.score(listOf(60, 60)))
        assertEquals(64, IntelFusion.score(listOf(40, 40)))
        assertEquals(100, IntelFusion.score(listOf(100, 30)))
        // Never above 100, never below the best single source, and garbage input is clamped.
        assertEquals(100, IntelFusion.score(listOf(99, 99, 99, 99)))
        assertEquals(70, IntelFusion.score(listOf(70, 0, -5)))
        assertEquals(100, IntelFusion.score(listOf(250)))
    }

    @Test fun `bands follow the stated rule`() {
        assertEquals(IntelBand.NONE, IntelFusion.band(0, 0))
        assertEquals(IntelBand.HINT, IntelFusion.band(49, 49))
        assertEquals(IntelBand.SUPPORT, IntelFusion.band(50, 50))
        assertEquals(IntelBand.SUPPORT, IntelFusion.band(79, 79))
        assertEquals(IntelBand.PROOF, IntelFusion.band(80, 80))
        // A high score is not proof unless the signed list itself rates the indicator at least 50.
        assertEquals(IntelBand.SUPPORT, IntelFusion.band(95, 0))
        assertEquals(IntelBand.SUPPORT, IntelFusion.band(95, 49))
        assertEquals(IntelBand.PROOF, IntelFusion.band(95, 50))
    }

    @Test fun `one low confidence source is a hint not proof`() {
        val c = core()
        c.applyPack(listOf(ind("domain", "weak.example", 30, "one-list")), 1)
        val f = c.find(IntelKind.DOMAIN, "weak.example")!!
        assertEquals(IntelBand.HINT, f.band)
        assertEquals(30, f.score)
        assertEquals(1, f.sourceCount)
        assertNull("a hint never blocks a site", c.dnsBlock("weak.example"))
    }

    @Test fun `a signed high confidence listing is proof`() {
        val c = core()
        c.applyPack(listOf(ind("domain", "bad.example", 90, "list-a", "list-b", why = "Phishing page")), 3)
        val f = c.find(IntelKind.DOMAIN, "bad.example")!!
        assertEquals(IntelBand.PROOF, f.band)
        assertEquals(90, f.score)
        assertEquals(listOf("list-a", "list-b"), f.sources)
        assertEquals(2, f.sourceCount)
        assertTrue(f.signed)
        assertEquals(3, f.packVersion)
        assertEquals("Listed by 2 threat sources: list-a, list-b", f.listedText())
        assertEquals("Phishing page", f.why)
    }

    @Test fun `the persons own report alone is only a hint`() {
        val c = core()
        c.local.put(IntelKind.DOMAIN, "odd.example", IntelFusion.USER_SOURCE, 100)
        val f = c.find(IntelKind.DOMAIN, "odd.example")!!
        assertEquals("a report cannot count for more than the user cap", IntelFusion.CAP_USER, f.score)
        assertEquals(IntelBand.HINT, f.band)
        assertFalse(f.signed)
        assertEquals(listOf("Your own report"), f.sources)
    }

    @Test fun `unsigned third party data never becomes proof however many sources agree`() {
        val c = core()
        for (s in listOf("feed-one", "feed-two", "feed-three", "feed-four")) c.local.put(IntelKind.DOMAIN, "claimed.example", s, 100)
        val f = c.find(IntelKind.DOMAIN, "claimed.example")!!
        assertTrue("four capped sources still fuse high", f.score >= 95)
        assertEquals(IntelBand.SUPPORT, f.band)
        assertFalse(f.signed)
        assertEquals(4, f.sourceCount)
        assertNull("unsigned data alone never blocks a site", c.dnsBlock("claimed.example"))
    }

    @Test fun `unsigned data cannot lift a weak signed listing to proof`() {
        val c = core()
        c.applyPack(listOf(ind("domain", "thin.example", 10, "list-a")), 1)
        c.local.put(IntelKind.DOMAIN, "thin.example", "feed-one", 100)
        c.local.put(IntelKind.DOMAIN, "thin.example", "feed-two", 100)
        val f = c.find(IntelKind.DOMAIN, "thin.example")!!
        assertTrue(f.score >= 80)
        assertEquals("the signed list rates it under 50, so it stays below proof", IntelBand.SUPPORT, f.band)
    }

    @Test fun `local evidence corroborates a likely signed listing`() {
        val c = core()
        c.applyPack(listOf(ind("phone", "+15551230001", 70, "reports")), 1)
        assertEquals(IntelBand.SUPPORT, c.find(IntelKind.PHONE, "+15551230001")!!.band)
        c.local.put(IntelKind.PHONE, "+15551230001", IntelFusion.USER_SOURCE, 25)
        c.local.put(IntelKind.PHONE, "+15551230001", "feed-one", 60)
        val f = c.find(IntelKind.PHONE, "+15551230001")!!
        // 1 - 0.30 * 0.75 * 0.40 = 0.91
        assertEquals(91, f.score)
        assertEquals(IntelBand.PROOF, f.band)
        assertEquals(3, f.sourceCount)
    }

    @Test fun `a source already counted by the signed list is not counted twice`() {
        val c = core()
        c.applyPack(listOf(ind("domain", "same.example", 60, "feed-one")), 1)
        c.local.put(IntelKind.DOMAIN, "same.example", "Feed-One", 60)
        val f = c.find(IntelKind.DOMAIN, "same.example")!!
        assertEquals(60, f.score)
        assertEquals(1, f.sourceCount)
    }

    @Test fun `an unknown indicator is unknown and a dot test domain is not special`() {
        val c = core()
        c.applyPack(listOf(ind("domain", "bad.example", 90, "list-a")), 1)
        for (d in listOf("malware.test", "phishing.test", "c2.test", "anything-else.example")) {
            assertNull(d, c.find(IntelKind.DOMAIN, d))
            assertNull(d, c.findHost(d))
            assertNull(d, c.checkLink(d, "http://$d/"))
            assertNull(d, c.dnsBlock(d))
            assertNull(d, c.lookup(IntelKind.DOMAIN, d).finding)
        }
        assertTrue(c.matches.list().isEmpty())
    }

    @Test fun `an empty engine answers nothing and records nothing`() {
        val c = core()
        assertNull(c.checkLink("bad.example", "https://bad.example/x"))
        assertNull(c.checkFile(SHA_A))
        assertNull(c.checkPhone("+15551230001"))
        assertNull(c.dnsBlock("bad.example"))
        val s = c.status()
        assertEquals(-1, s.packVersion)
        assertEquals(0, s.total)
        assertTrue(s.byKind.isEmpty() && s.bySource.isEmpty())
    }

    @Test fun `expiry is honored for signed and local evidence`() {
        val c = core()
        c.applyPack(listOf(
            ind("domain", "short.example", 90, "list-a", exp = clock.now + DAY),
            ind("domain", "forever.example", 90, "list-a"),
            ind("domain", "gone.example", 90, "list-a", exp = clock.now - 1),
        ), 1)
        c.local.put(IntelKind.DOMAIN, "local.example", "feed-one", 60, expiresAt = clock.now + DAY)
        assertNull("already expired when the pack arrived", c.find(IntelKind.DOMAIN, "gone.example"))
        assertEquals(1, c.pack.skipped.expired)
        assertNotNull(c.dnsBlock("short.example"))
        assertEquals(clock.now + DAY, c.find(IntelKind.DOMAIN, "short.example")!!.expiresAt)
        assertEquals("no expiry is reported as 0", 0L, c.find(IntelKind.DOMAIN, "forever.example")!!.expiresAt)
        assertNotNull(c.find(IntelKind.DOMAIN, "local.example"))

        clock.advance(DAY + 1)
        assertNull(c.find(IntelKind.DOMAIN, "short.example"))
        assertNull(c.dnsBlock("short.example"))
        assertNull(c.checkLink("short.example", "https://short.example/"))
        assertNull(c.find(IntelKind.DOMAIN, "local.example"))
        assertNotNull(c.dnsBlock("forever.example"))
        val s = c.status()
        assertEquals("expired entries are not counted", 1, s.total)
        assertEquals(1, s.strong)
    }

    @Test fun `mixed expiry reports the last evidence to lapse`() {
        val c = core()
        c.applyPack(listOf(ind("domain", "mix.example", 60, "list-a", exp = clock.now + DAY)), 1)
        c.local.put(IntelKind.DOMAIN, "mix.example", "feed-one", 60, expiresAt = clock.now + 3 * DAY)
        assertEquals(clock.now + 3 * DAY, c.find(IntelKind.DOMAIN, "mix.example")!!.expiresAt)
        clock.advance(2 * DAY)
        val f = c.find(IntelKind.DOMAIN, "mix.example")!!
        assertFalse("the signed part has lapsed", f.signed)
        assertEquals(IntelBand.SUPPORT, f.band)
    }
}
