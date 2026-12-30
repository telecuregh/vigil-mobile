package app.vigil.security.threatintel

import org.junit.Assert.*
import org.junit.Test

class IntelStoreTest {
    private val clock = TestClock()
    private fun store(blobs: IntelBlobs?, max: Int = 20_000, journalMax: Int = 64) =
        LocalIntelStore(blobs, clock, max, journalMax).also { assertTrue(it.open()) }

    // ---- dedup ----

    @Test fun `the same indicator from two sources is one record and a repeat updates its source`() {
        val s = store(MemBlobs())
        s.put(IntelKind.DOMAIN, "Bad.Example", "feed-one", 40)
        clock.advance(1000)
        s.put(IntelKind.DOMAIN, "www.bad.example.", "feed-two", 50)
        s.put(IntelKind.DOMAIN, "bad.example", "FEED-ONE", 55)
        assertEquals(1, s.size)
        val rec = s.get(IntelKind.DOMAIN, "bad.example")!!
        assertEquals(listOf("feed-two", "FEED-ONE"), rec.sources.map { it.name })
        assertEquals(55, rec.sources.last().conf)
        assertEquals(clock.now - 1000, rec.first)
        assertEquals(clock.now, rec.last)
    }

    @Test fun `values that are not valid indicators are refused`() {
        val s = store(MemBlobs())
        assertNull(s.put(IntelKind.DOMAIN, "not a domain", "feed", 50))
        assertNull(s.put(IntelKind.PHONE, "5551230001", "feed", 50))
        assertNull(s.put(IntelKind.FILE_HASH, "xyz", "feed", 50))
        assertNull(s.put(IntelKind.DOMAIN, "ok.example", "   ", 50))
        assertEquals(0, s.size)
    }

    // ---- incremental, encrypted-blob persistence ----

    @Test fun `a single change writes the small journal not the whole store`() {
        val blobs = MemBlobs()
        val s = store(blobs)
        s.replaceSource("big-list", (0 until 500).map { SourceEntry(IntelKind.VULNERABILITY, "CVE-2025-${10000 + it}", 95) })
        assertEquals("the bulk load is one base write", 1, s.baseWrites)
        val baseSize = blobs.data[LocalIntelStore.BASE]!!.length
        val baseWritesBefore = s.baseWrites

        s.put(IntelKind.DOMAIN, "one.example", IntelFusion.USER_SOURCE, 25)
        s.put(IntelKind.DOMAIN, "two.example", IntelFusion.USER_SOURCE, 25)
        assertEquals("no base rewrite for two reports", baseWritesBefore, s.baseWrites)
        assertEquals(baseSize, blobs.data[LocalIntelStore.BASE]!!.length)
        assertTrue("the journal is a small fraction of the store", blobs.data[LocalIntelStore.JOURNAL]!!.length * 20 < baseSize)

        val again = store(blobs)
        assertEquals(502, again.size)
        assertNotNull(again.get(IntelKind.DOMAIN, "two.example"))
        assertEquals(s.all().sortedBy { it.id }, again.all().sortedBy { it.id })
    }

    @Test fun `the journal is folded into the base once it grows`() {
        val blobs = MemBlobs()
        val s = store(blobs, journalMax = 5)
        repeat(5) { s.put(IntelKind.DOMAIN, "d$it.example", "feed", 50) }
        assertEquals(0, s.baseWrites)
        s.put(IntelKind.DOMAIN, "d5.example", "feed", 50)
        assertEquals(1, s.baseWrites)
        assertEquals(6, store(blobs).size)
        // After folding, the journal starts again from empty.
        s.put(IntelKind.DOMAIN, "d6.example", "feed", 50)
        assertEquals(1, s.baseWrites)
        assertEquals(7, store(blobs).size)
    }

    @Test fun `a stale journal left by a crash does not undo newer changes`() {
        val blobs = MemBlobs()
        val s = store(blobs, journalMax = 2)
        s.put(IntelKind.DOMAIN, "a.example", "feed", 40)
        s.put(IntelKind.DOMAIN, "b.example", "feed", 40)
        val staleJournal = blobs.data[LocalIntelStore.JOURNAL]!!
        s.put(IntelKind.DOMAIN, "a.example", "feed", 90)                 // third change: folds everything into the base
        assertEquals(1, s.baseWrites)
        blobs.data[LocalIntelStore.JOURNAL] = staleJournal               // the crash: the old journal is still on disk
        val again = store(blobs)
        assertEquals(90, again.get(IntelKind.DOMAIN, "a.example")!!.sources.single().conf)
        assertEquals(2, again.size)
    }

    @Test fun `a failed save is carried by the next one`() {
        val blobs = MemBlobs()
        val s = store(blobs)
        blobs.failWrites.add(LocalIntelStore.JOURNAL)
        s.put(IntelKind.DOMAIN, "a.example", "feed", 50)
        assertNotNull(s.problem)
        assertFalse(s.healthy)
        assertNotNull("still answered from memory", s.get(IntelKind.DOMAIN, "a.example"))
        blobs.failWrites.clear()
        s.put(IntelKind.DOMAIN, "b.example", "feed", 50)
        assertNull(s.problem)
        assertEquals(2, store(blobs).size)
    }

    @Test fun `a failed base rewrite is retried before anything else is journaled`() {
        val blobs = MemBlobs()
        val s = store(blobs, journalMax = 1)
        s.put(IntelKind.DOMAIN, "a.example", "feed", 50)
        blobs.failWrites.add(LocalIntelStore.BASE)
        s.put(IntelKind.DOMAIN, "b.example", "feed", 50)                 // needs a rewrite, which fails
        assertNotNull(s.problem)
        blobs.failWrites.clear()
        s.put(IntelKind.DOMAIN, "c.example", "feed", 50)
        assertNull(s.problem)
        assertEquals(setOf("a.example", "b.example", "c.example"), store(blobs).all().map { it.key }.toSet())
    }

    @Test fun `an unreadable store runs from memory and writes nothing until reset`() {
        val blobs = MemBlobs()
        store(blobs).put(IntelKind.DOMAIN, "saved.example", "feed", 50)
        blobs.failReads.add(LocalIntelStore.BASE)
        blobs.data[LocalIntelStore.BASE] = "garbage"
        val s = LocalIntelStore(blobs, clock)
        assertFalse(s.open())
        assertNotNull(s.problem)
        val before = blobs.writes.toMap()
        s.put(IntelKind.DOMAIN, "later.example", "feed", 50)
        assertEquals("nothing is written over a store that could not be read", before, blobs.writes.toMap())
        assertNotNull(s.get(IntelKind.DOMAIN, "later.example"))

        s.reset()
        assertNull(s.problem)
        s.put(IntelKind.DOMAIN, "fresh.example", "feed", 50)
        assertEquals("the unreadable file is gone; what this run recorded is kept", setOf("later.example", "fresh.example"), store(blobs).all().map { it.key }.toSet())
    }

    @Test fun `an unreadable journal is dropped and the base kept`() {
        val blobs = MemBlobs()
        val s = store(blobs, journalMax = 1)
        s.put(IntelKind.DOMAIN, "a.example", "feed", 50)
        s.put(IntelKind.DOMAIN, "b.example", "feed", 50)                 // folded into the base
        s.put(IntelKind.DOMAIN, "c.example", "feed", 50)                 // in the journal
        blobs.failReads.add(LocalIntelStore.JOURNAL)
        val again = store(blobs, journalMax = 1)
        assertEquals(setOf("a.example", "b.example"), again.all().map { it.key }.toSet())
        again.put(IntelKind.DOMAIN, "d.example", "feed", 50)
        assertEquals(3, store(blobs).size)
    }

    @Test fun `records made before the store was opened are kept and saved`() {
        val blobs = MemBlobs()
        store(blobs).put(IntelKind.DOMAIN, "saved.example", "feed-one", 50)
        val s = LocalIntelStore(blobs, clock)
        s.put(IntelKind.DOMAIN, "early.example", IntelFusion.USER_SOURCE, 25)
        s.put(IntelKind.DOMAIN, "saved.example", "feed-two", 40)
        assertTrue("nothing saved yet", blobs.writes.values.sum() == 1)
        assertTrue(s.open())
        assertEquals(2, s.size)
        assertEquals(setOf("feed-one", "feed-two"), s.get(IntelKind.DOMAIN, "saved.example")!!.sources.map { it.name }.toSet())
        assertEquals(s.all().sortedBy { it.id }, store(blobs).all().sortedBy { it.id })
    }

    // ---- expiry and eviction ----

    @Test fun `expired statements are dropped on prune and on load`() {
        val blobs = MemBlobs()
        val s = store(blobs)
        s.put(IntelKind.DOMAIN, "short.example", "feed", 50, expiresAt = clock.now + HOUR)
        s.put(IntelKind.DOMAIN, "mixed.example", "feed-one", 50, expiresAt = clock.now + HOUR)
        s.put(IntelKind.DOMAIN, "mixed.example", "feed-two", 50)
        s.put(IntelKind.DOMAIN, "keeps.example", "feed", 50)
        clock.advance(2 * HOUR)
        val loaded = store(blobs)
        assertNull(loaded.get(IntelKind.DOMAIN, "short.example"))
        assertEquals(listOf("feed-two"), loaded.get(IntelKind.DOMAIN, "mixed.example")!!.sources.map { it.name })
        assertEquals(2, s.prune())
        assertEquals(0, s.prune())
        assertEquals(2, s.size)
    }

    @Test fun `over the limit expired entries go first then the least certain then the oldest`() {
        val s = store(MemBlobs(), max = 4)
        s.put(IntelKind.DOMAIN, "expiring.example", "feed", 60, expiresAt = clock.now + HOUR)
        clock.advance(10); s.put(IntelKind.DOMAIN, "weak.example", "feed", 10)
        clock.advance(10); s.put(IntelKind.DOMAIN, "old-mid.example", "feed", 40)
        clock.advance(10); s.put(IntelKind.DOMAIN, "new-mid.example", "feed", 40)
        clock.advance(2 * HOUR)
        s.put(IntelKind.DOMAIN, "fifth.example", "feed", 50)
        assertEquals(4, s.size)
        assertNull("the expired entry is the first to go", s.get(IntelKind.DOMAIN, "expiring.example"))
        s.put(IntelKind.DOMAIN, "sixth.example", "feed", 50)
        assertNull("then the lowest confidence", s.get(IntelKind.DOMAIN, "weak.example"))
        s.put(IntelKind.DOMAIN, "seventh.example", "feed", 50)
        assertNull("then the oldest of equals", s.get(IntelKind.DOMAIN, "old-mid.example"))
        assertNotNull(s.get(IntelKind.DOMAIN, "new-mid.example"))
        assertEquals(4, s.size)
    }

    @Test fun `the entry being added is never the one evicted`() {
        val s = store(MemBlobs(), max = 2)
        s.put(IntelKind.DOMAIN, "a.example", "feed", 90)
        s.put(IntelKind.DOMAIN, "b.example", "feed", 90)
        assertNotNull(s.put(IntelKind.DOMAIN, "weakest.example", "feed", 5))
        assertNotNull(s.get(IntelKind.DOMAIN, "weakest.example"))
        assertEquals(2, s.size)
    }

    // ---- a complete third-party list ----

    @Test fun `refreshing a complete list saves only what changed`() {
        val blobs = MemBlobs()
        val s = store(blobs)
        val v1 = (1..300).map { SourceEntry(IntelKind.VULNERABILITY, "CVE-2026-${1000 + it}", 95, note = "Flaw $it") }
        assertEquals(300, s.replaceSource("cisa-kev", v1))
        val writes = blobs.writes.values.sum()
        assertEquals("an unchanged list writes nothing", 0, s.replaceSource("cisa-kev", v1))
        assertEquals(writes, blobs.writes.values.sum())

        val v2 = v1.drop(1) + SourceEntry(IntelKind.VULNERABILITY, "cve-2026-9999", 95, note = "New flaw")
        val baseWrites = s.baseWrites
        assertEquals("one removed, one added", 2, s.replaceSource("cisa-kev", v2))
        assertEquals("a small difference goes to the journal", baseWrites, s.baseWrites)
        assertNull(s.get(IntelKind.VULNERABILITY, "CVE-2026-1001"))
        assertEquals("New flaw", s.get(IntelKind.VULNERABILITY, "CVE-2026-9999")!!.note)
        assertEquals(300, store(blobs).size)
    }

    @Test fun `switching a list off removes only what that list said`() {
        val s = store(MemBlobs())
        s.replaceSource("cisa-kev", listOf(SourceEntry(IntelKind.VULNERABILITY, "CVE-2026-1001", 95), SourceEntry(IntelKind.VULNERABILITY, "CVE-2026-1002", 95)))
        s.put(IntelKind.VULNERABILITY, "CVE-2026-1002", IntelFusion.USER_SOURCE, 25)
        s.put(IntelKind.DOMAIN, "mine.example", IntelFusion.USER_SOURCE, 25)
        assertEquals(2, s.removeSource("cisa-kev"))
        assertNull(s.get(IntelKind.VULNERABILITY, "CVE-2026-1001"))
        assertEquals(listOf(IntelFusion.USER_SOURCE), s.get(IntelKind.VULNERABILITY, "CVE-2026-1002")!!.sources.map { it.name })
        assertEquals(2, s.size)
    }

    // ---- migration from the plaintext store of versions up to 2.1.84 ----

    private val legacy = """[
      {"id":"DOMAIN:malware.test","type":"DOMAIN","value":"malware.test","verdict":"MALICIOUS","reputation":-0.95,"confidence":0.99,
       "sources":[{"name":"local-seed","confidence":0.99,"observedAt":1700000000000,"reference":"built-in"}],"firstSeen":1700000000000,"lastSeen":1700000000000,
       "expiresAt":null,"tags":["seed","test"],"notes":"Built-in test indicator; replace with signed feeds in production","history":[]},
      {"id":"DOMAIN:phishing.test","type":"DOMAIN","value":"phishing.test","verdict":"MALICIOUS","reputation":-0.95,"confidence":0.99,
       "sources":[{"name":"local-seed","confidence":0.99,"observedAt":1700000000000,"reference":"built-in"}],"firstSeen":1700000000000,"lastSeen":1700000000000,"tags":["seed","test"]},
      {"id":"DOMAIN:c2.test","type":"DOMAIN","value":"c2.test","verdict":"MALICIOUS","reputation":-0.95,"confidence":0.99,
       "sources":[{"name":"local-seed","confidence":0.99,"observedAt":1700000000000,"reference":"built-in"}],"firstSeen":1700000000000,"lastSeen":1700000000000,"tags":["seed","test"]},
      {"id":"URL:reported.example/login","type":"URL","value":"reported.example/login","verdict":"SUSPICIOUS","reputation":-0.3,"confidence":0.25,
       "sources":[{"name":"user-report","confidence":0.25,"observedAt":1750000000000,"reference":""}],"firstSeen":1750000000000,"lastSeen":1750000000000,
       "expiresAt":null,"tags":[],"notes":"looked wrong","history":[{"ts":1750000000000,"action":"created","detail":"source=user-report verdict=SUSPICIOUS"}]},
      {"id":"DOMAIN:old-feed.example","type":"DOMAIN","value":"old-feed.example","verdict":"MALICIOUS","reputation":-0.75,"confidence":0.75,
       "sources":[{"name":"threatfox","confidence":0.75,"observedAt":1740000000000,"reference":"https://threatfox.abuse.ch"}],"firstSeen":1740000000000,"lastSeen":1740000000000,
       "expiresAt":1740604800000,"tags":["feed"],"notes":"ThreatFox IOC"},
      {"id":"VULNERABILITY:cve-2024-0001","type":"VULNERABILITY","value":"cve-2024-0001","verdict":"MALICIOUS","reputation":-0.85,"confidence":0.95,
       "sources":[{"name":"cisa-kev","confidence":0.95,"observedAt":1760000000000,"reference":"https://www.cisa.gov/known-exploited-vulnerabilities-catalog"}],
       "firstSeen":1760000000000,"lastSeen":1760000000000,"tags":["feed","kev"],"notes":"Example Product Flaw"},
      {"id":"DOMAIN:nothing-said.example","type":"DOMAIN","value":"nothing-said.example","verdict":"UNKNOWN","reputation":0.0,"confidence":0.25,
       "sources":[{"name":"user-report","confidence":0.25,"observedAt":1750000000000}],"firstSeen":1750000000000,"lastSeen":1750000000000},
      {"id":"DOMAIN:allowed.example","type":"DOMAIN","value":"allowed.example","verdict":"BENIGN","reputation":1.0,"confidence":0.9,
       "sources":[{"name":"user-report","confidence":0.9,"observedAt":1750000000000}],"firstSeen":1750000000000,"lastSeen":1750000000000},
      {"id":"NEWTYPE:x","type":"SOMETHING_ELSE","value":"x","verdict":"MALICIOUS","reputation":-1.0,"confidence":0.9,
       "sources":[{"name":"misp","confidence":0.7,"observedAt":1750000000000}],"firstSeen":1750000000000,"lastSeen":1750000000000}
    ]"""

    @Test fun `migration keeps real records and leaves the sample data behind`() {
        val blobs = MemBlobs()
        val s = store(blobs)
        assertEquals(2, s.importLegacy(legacy))
        assertEquals(2, s.size)
        for (fake in listOf("malware.test", "phishing.test", "c2.test")) assertNull(fake, s.get(IntelKind.DOMAIN, fake))
        val report = s.get(IntelKind.URL, "reported.example/login")!!
        assertEquals(LocalSource("user-report", 25, 1750000000000, 0, ""), report.sources.single())
        assertEquals("looked wrong", report.note)
        assertEquals(1750000000000, report.first)
        assertNotNull(s.get(IntelKind.VULNERABILITY, "CVE-2024-0001"))
        assertNull("expired long ago", s.get(IntelKind.DOMAIN, "old-feed.example"))
        assertNull("said nothing bad", s.get(IntelKind.DOMAIN, "nothing-said.example"))
        assertNull("nothing here can mark a site safe", s.get(IntelKind.DOMAIN, "allowed.example"))
        assertEquals("saved encrypted-side in one write", 1, s.baseWrites)
        assertEquals(2, store(blobs).size)
    }

    @Test fun `migration can leave a switched off list behind and running it twice changes nothing`() {
        val blobs = MemBlobs()
        val s = store(blobs)
        assertEquals(1, s.importLegacy(legacy) { it != "cisa-kev" })
        assertNull(s.get(IntelKind.VULNERABILITY, "CVE-2024-0001"))
        val snapshot = s.all()
        val writes = blobs.writes.values.sum()
        assertEquals(1, s.importLegacy(legacy) { it != "cisa-kev" })
        assertEquals(snapshot, s.all())
        assertEquals("the second run had nothing new to save", writes, blobs.writes.values.sum())
    }

    @Test fun `a file that is not the old format is reported not half read`() {
        val s = store(MemBlobs())
        assertThrows(Exception::class.java) { s.importLegacy("VIGIL1\n\u0001\u0002 not json") }
        assertThrows(Exception::class.java) { s.importLegacy("{\"an\":\"object\"}") }
        assertEquals(0, s.importLegacy("[]"))
        assertEquals(0, s.size)
    }

    // ---- match history ----

    @Test fun `repeat matches are counted on one row and the list is bounded`() {
        val log = IntelMatchLog(max = 3, repeatWindowMs = HOUR)
        val c = IntelCore(clock = clock)
        c.applyPack((1..5).map { ind("domain", "d$it.example", 90, "a") }, 1)
        fun f(n: Int) = c.find(IntelKind.DOMAIN, "d$n.example")!!
        assertTrue(log.record(f(1), IntelMatchLog.WHERE_DNS, clock.now))
        assertFalse(log.record(f(1), IntelMatchLog.WHERE_DNS, clock.now + 1000))
        assertTrue("a different check is a different row", log.record(f(1), IntelMatchLog.WHERE_LINK, clock.now + 2000))
        assertEquals(listOf(1, 2), log.list().map { it.count })
        assertTrue("after the window it is a new row", log.record(f(1), IntelMatchLog.WHERE_DNS, clock.now + 2 * HOUR))
        log.record(f(2), IntelMatchLog.WHERE_DNS, clock.now + 3 * HOUR)
        assertEquals(3, log.list().size)
        assertEquals("d2.example", log.list().first().value)

        val restored = IntelMatchLog(max = 3)
        restored.load(log.encode())
        assertEquals(log.list(), restored.list())
        assertThrows(Exception::class.java) { restored.load("not a list") }
    }

    @Test fun `checks record matches and lookups do not`() {
        val c = IntelCore(clock = clock)
        c.applyPack(listOf(ind("domain", "bad.example", 90, "a"), ind("sha256", SHA_A, 90, "a"), ind("phone", "+15551230001", 90, "a"),
            ind("url", "https://shared.example/x?token=secret", 90, "a")), 1)
        c.lookup(IntelKind.DOMAIN, "bad.example"); c.lookupAny(SHA_A); c.lookupAny("+1 555 123 0001"); c.lookupAny("https://bad.example/")
        assertTrue("a manual lookup is not a match on this phone", c.matches.list().isEmpty())
        c.checkLink("login.bad.example", "https://login.bad.example/a?session=abc")
        c.checkLink("shared.example", "https://shared.example/x?token=mine")
        c.checkFile(SHA_A); c.checkPhone("+15551230001"); c.dnsBlock("bad.example"); c.dnsBlock("bad.example")
        val m = c.matches.list()
        assertEquals(5, m.size)
        assertEquals(setOf(IntelMatchLog.WHERE_LINK, IntelMatchLog.WHERE_FILE, IntelMatchLog.WHERE_PHONE, IntelMatchLog.WHERE_DNS), m.map { it.where }.toSet())
        assertEquals(2, m.first { it.where == IntelMatchLog.WHERE_DNS }.count)
        assertTrue("no query strings are kept", m.none { '?' in it.value || "mine" in it.value || "abc" in it.value })
    }
}
