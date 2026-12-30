package app.vigil.security.threatintel

import app.vigil.security.knowledge.PackIndicator
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

class IntelPackTest {
    private val clock = TestClock()
    private fun core(protect: (String) -> Boolean = { false }, limit: Int = 200_000) = IntelCore(clock = clock, protectedDomain = protect, packLimit = limit)

    @Test fun `a new pack replaces the previous pack and leaves other sources alone`() {
        val c = core()
        c.local.put(IntelKind.DOMAIN, "mine.example", IntelFusion.USER_SOURCE, 25)
        c.local.put(IntelKind.DOMAIN, "both.example", "feed-one", 60)
        c.applyPack(listOf(ind("domain", "old-only.example", 90, "a"), ind("domain", "both.example", 90, "a"), ind("sha256", SHA_A, 95, "a")), 1)
        assertNotNull(c.find(IntelKind.DOMAIN, "old-only.example"))
        assertEquals(IntelBand.PROOF, c.find(IntelKind.DOMAIN, "both.example")!!.band)
        assertNotNull(c.checkFile(SHA_A))

        c.applyPack(listOf(ind("domain", "new-only.example", 90, "b")), 2)
        assertEquals(2, c.pack.version)
        assertNull("gone with the old pack", c.find(IntelKind.DOMAIN, "old-only.example"))
        assertNull(c.checkFile(SHA_A))
        assertNotNull(c.find(IntelKind.DOMAIN, "new-only.example"))
        assertEquals("the person's report is untouched", IntelBand.HINT, c.find(IntelKind.DOMAIN, "mine.example")!!.band)
        val both = c.find(IntelKind.DOMAIN, "both.example")!!
        assertFalse("only the local source is left", both.signed)
        assertEquals(listOf("feed-one"), both.sources)
        assertEquals(2, c.local.size)

        c.applyPack(emptyList(), 3)
        assertEquals(0, c.pack.total)
        assertNull(c.find(IntelKind.DOMAIN, "new-only.example"))
        assertEquals(2, c.local.size)
    }

    @Test fun `applying the same pack twice gives the same result`() {
        val c = core()
        val pack = listOf(ind("domain", "bad.example", 90, "a"), ind("phone", "+15551230001", 85, "b"))
        c.applyPack(pack, 4); val first = c.status()
        c.applyPack(pack, 4); val second = c.status()
        assertEquals(first.total, second.total)
        assertEquals(first.byKind, second.byKind)
        assertEquals(2, second.total)
    }

    @Test fun `a lookup during a swap sees a whole pack never a mixture`() {
        val c = core()
        // Pack A lists every a-site, pack B every b-site. A reader must always find exactly one family complete.
        val a = (0 until 3000).map { ind("domain", "a$it.example", 90, "a") }
        val b = (0 until 3000).map { ind("domain", "b$it.example", 90, "b") }
        c.applyPack(a, 1)
        val stop = AtomicBoolean(false)
        val bad = AtomicReference<String?>(null)
        val reader = thread {
            while (!stop.get()) {
                val p = c.pack
                val hasA = p.find(IntelKind.DOMAIN, "a0.example") >= 0
                val lastA = p.find(IntelKind.DOMAIN, "a2999.example") >= 0
                val hasB = p.find(IntelKind.DOMAIN, "b0.example") >= 0
                val lastB = p.find(IntelKind.DOMAIN, "b2999.example") >= 0
                if (hasA != lastA || hasB != lastB || hasA == hasB) bad.set("a=$hasA/$lastA b=$hasB/$lastB")
            }
        }
        repeat(40) { c.applyPack(if (it % 2 == 0) b else a, it + 2) }
        stop.set(true); reader.join()
        assertNull(bad.get())
    }

    @Test fun `values are normalized so the same indicator always matches`() {
        val c = core()
        c.applyPack(listOf(
            ind("domain", "WWW.Bad.Example.", 90, "a"),
            ind("url", "HTTPS://Shared.Example/Docs/Evil/?utm=1#top", 90, "a"),
            ind("sha256", SHA_A.uppercase(), 90, "a"),
            ind("phone", "+1 (555) 123-0001", 90, "a"),
            ind("DOMAIN", "caps-type.example", 90, "a"),
        ), 1)
        assertEquals(5, c.pack.total)
        assertNotNull(c.find(IntelKind.DOMAIN, "bad.example"))
        assertNotNull(c.find(IntelKind.DOMAIN, "caps-type.example"))
        assertNotNull(c.find(IntelKind.URL, "shared.example/docs/evil"))
        assertNotNull(c.checkFile(SHA_A))
        assertNotNull(c.checkPhone("+15551230001"))
        // A link listed as https also matches over http, with or without the trailing slash or a different query.
        for (u in listOf("http://shared.example/docs/evil", "https://shared.example/docs/evil/", "https://SHARED.example/docs/evil?x=2", "shared.example/docs/evil#frag"))
            assertTrue(u, c.checkLink("shared.example", u)!!.exactLink)
        assertNull("another page on the same site is not listed", c.checkLink("shared.example", "https://shared.example/docs/fine"))
    }

    @Test fun `invalid entries are counted and left out`() {
        val c = core()
        c.applyPack(listOf(
            ind("domain", "ok.example", 90, "a"),
            ind("ipv4", "203.0.113.9", 90, "a"),            // not a pack type
            ind("domain", "not a domain", 90, "a"),
            ind("domain", "203.0.113.9", 90, "a"),          // an address is not a domain
            ind("domain", "localhost", 90, "a"),
            ind("domain", "co.uk", 90, "a"),                // a whole registry, never one site
            ind("sha256", "abc123", 90, "a"),
            ind("sha256", "c".repeat(40), 90, "a"),         // SHA-1 is not SHA-256
            ind("phone", "5551230001", 90, "a"),            // no country code
            ind("phone", "+12", 90, "a"),
            ind("url", "", 90, "a"),
            ind("domain", "zero.example", 0, "a"),
            PackIndicator("domain", "nothing-stated.example"),
        ), 1)
        assertEquals(1, c.pack.total)
        assertEquals(10, c.pack.skipped.invalid)
        assertEquals(2, c.pack.skipped.noConfidence)
        assertNull(c.find(IntelKind.DOMAIN, "zero.example"))
        assertNull(c.find(IntelKind.DOMAIN, "co.uk"))
        assertNull(c.findHost("anything.co.uk"))
    }

    @Test fun `well known sites and shared hosts are never listed as a whole`() {
        val protect = setOf("bigbank.example", "sharedhost.example")
        val c = core(protect = { it in protect })
        c.applyPack(listOf(
            ind("domain", "bigbank.example", 99, "a"),
            ind("domain", "sharedhost.example", 99, "a"),
            ind("domain", "scam-page.sharedhost.example", 95, "a"),
            ind("url", "https://bigbank.example/hacked/page", 95, "a"),
        ), 1)
        assertEquals(2, c.pack.skipped.protectedSite)
        assertNull(c.dnsBlock("bigbank.example"))
        assertNull(c.dnsBlock("www.bigbank.example"))
        assertNull(c.dnsBlock("other.sharedhost.example"))
        assertNotNull("one bad subdomain of a shared host can still be listed", c.dnsBlock("scam-page.sharedhost.example"))
        assertTrue("one bad page on a well-known site can still be listed", c.checkLink("bigbank.example", "https://bigbank.example/hacked/page")!!.exactLink)
        assertNull(c.checkLink("bigbank.example", "https://bigbank.example/login"))
    }

    @Test fun `duplicates merge into one entry with the stronger statement`() {
        val c = core()
        c.applyPack(listOf(
            ind("domain", "dup.example", 60, "a", exp = clock.now + DAY, why = "weak"),
            ind("domain", "www.dup.example", 90, "b", exp = clock.now + 2 * DAY, why = "strong"),
        ), 1)
        assertEquals(1, c.pack.total)
        assertEquals(1, c.pack.skipped.merged)
        val f = c.find(IntelKind.DOMAIN, "dup.example")!!
        assertEquals(90, f.score)
        assertEquals(listOf("a", "b"), f.sources)
        assertEquals("strong", f.why)
        assertEquals(clock.now + 2 * DAY, f.expiresAt)
    }

    @Test fun `over the size limit the least certain entries are dropped`() {
        val c = core(limit = 100)
        val pack = (0 until 150).map { ind("domain", "d$it.example", if (it < 60) 20 else 90, "a") } +
            ind("domain", "old.example", 99, "a", exp = clock.now - 1)
        c.applyPack(pack, 1)
        assertEquals(100, c.pack.total)
        assertEquals(50, c.pack.skipped.overLimit)
        assertEquals(1, c.pack.skipped.expired)
        assertNotNull("every high-confidence entry survives", c.find(IntelKind.DOMAIN, "d149.example"))
        assertNotNull(c.find(IntelKind.DOMAIN, "d60.example"))
        assertEquals(90, (60 until 150).count { c.find(IntelKind.DOMAIN, "d$it.example") != null })
        assertEquals(10, (0 until 60).count { c.find(IntelKind.DOMAIN, "d$it.example") != null })
    }

    @Test fun `counts by type and by source are real counts`() {
        val c = core()
        c.applyPack(listOf(
            ind("domain", "a.example", 90, "list-a", "list-b"),
            ind("domain", "b.example", 40, "list-a"),
            ind("url", "https://c.example/x", 90, "list-b"),
            ind("sha256", SHA_A, 90, "list-c"),
            ind("phone", "+15551230001", 90),
        ), 7, issuedAt = 123L)
        c.local.put(IntelKind.DOMAIN, "a.example", IntelFusion.USER_SOURCE, 25)      // same indicator as the pack: one, not two
        c.local.put(IntelKind.VULNERABILITY, "CVE-2026-1234", IntelFusion.KEV_SOURCE, 95)
        val s = c.status()
        assertEquals(7, s.packVersion); assertEquals(123L, s.packIssuedAt); assertEquals(clock.now, s.packAppliedAt)
        assertEquals(6, s.total)
        assertEquals(4, s.strong)
        assertEquals(mapOf(IntelKind.DOMAIN to 2, IntelKind.URL to 1, IntelKind.FILE_HASH to 1, IntelKind.PHONE to 1, IntelKind.VULNERABILITY to 1), s.byKind.toMap())
        assertEquals(mapOf("list-a" to 2, "list-b" to 2, "list-c" to 1, PackIndex.DEFAULT_SOURCE to 1, "Your own report" to 1, "CISA exploited-flaw list" to 1), s.bySource.toMap())
        assertEquals(2, s.onThisPhone)
    }

    @Test fun `source names and descriptions from a pack are cleaned before they are shown`() {
        val c = core()
        c.applyPack(listOf(PackIndicator("domain", "x.example", 90, listOf("  spaced \n name  ", "", "x".repeat(90), "spaced name"), 0, "line one\u0007\u0000 " + "y".repeat(400))), 1)
        val f = c.find(IntelKind.DOMAIN, "x.example")!!
        assertEquals(listOf("spaced name", "x".repeat(40)), f.sources)
        assertTrue(f.why.length <= 160 && f.why.none { it.isISOControl() })
    }

    @Test fun `a large pack builds and answers quickly`() {
        val c = core()
        val pack = ArrayList<PackIndicator>(200_000)
        for (i in 0 until 120_000) pack += ind("domain", "site$i.bad-${i % 977}.example", 50 + i % 50, "list-${i % 5}")
        for (i in 0 until 50_000) pack += ind("url", "https://host$i.example/path/$i", 90, "list-a")
        for (i in 0 until 20_000) pack += ind("sha256", String.format("%064x", i), 90, "list-b")
        for (i in 0 until 10_000) pack += ind("phone", "+1555${(1_000_000 + i)}", 90, "list-c")
        val t0 = System.nanoTime()
        c.applyPack(pack, 9)
        val buildMs = (System.nanoTime() - t0) / 1_000_000
        assertEquals(200_000, c.pack.total)
        assertTrue("build took $buildMs ms", buildMs < 20_000)
        val t1 = System.nanoTime()
        var hits = 0
        repeat(100_000) { i ->
            if (c.dnsBlock("cdn.site${i % 150_000}.bad-${(i % 150_000) % 977}.example", record = false) != null) hits++
        }
        val perLookupMicros = (System.nanoTime() - t1) / 1000.0 / 100_000
        assertTrue("hits=$hits", hits > 30_000)
        assertTrue("a DNS check took $perLookupMicros microseconds", perLookupMicros < 200.0)
    }
}
