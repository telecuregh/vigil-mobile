package app.vigil.security.threatintel

import org.junit.Assert.*
import org.junit.Test

/** What happens to saved data when the app starts: opening, the two-strike rule, and taking over the old plaintext file. */
class IntelStartTest {
    private val clock = TestClock()
    private fun core(blobs: MemBlobs) = IntelCore(blobs = blobs, clock = clock)

    private val legacy = """[
      {"id":"DOMAIN:malware.test","type":"DOMAIN","value":"malware.test","verdict":"MALICIOUS","reputation":-0.95,"confidence":0.99,
       "sources":[{"name":"local-seed","confidence":0.99,"observedAt":1700000000000,"reference":"built-in"}],"firstSeen":1700000000000,"lastSeen":1700000000000,"tags":["seed","test"]},
      {"id":"DOMAIN:reported.example","type":"DOMAIN","value":"reported.example","verdict":"SUSPICIOUS","reputation":-0.3,"confidence":0.25,
       "sources":[{"name":"user-report","confidence":0.25,"observedAt":1750000000000}],"firstSeen":1750000000000,"lastSeen":1750000000000},
      {"id":"VULNERABILITY:cve-2024-0001","type":"VULNERABILITY","value":"cve-2024-0001","verdict":"MALICIOUS","reputation":-0.85,"confidence":0.95,
       "sources":[{"name":"cisa-kev","confidence":0.95,"observedAt":1760000000000}],"firstSeen":1760000000000,"lastSeen":1760000000000}
    ]"""

    @Test fun `a new phone starts empty and can save`() {
        val blobs = MemBlobs(); val host = TestHost()
        val c = core(blobs)
        c.start(host)
        assertEquals(0, c.local.size)
        assertTrue(c.local.healthy)
        assertEquals(0, host.strikeCount)
        assertFalse(host.legacyDeleted)
        c.local.put(IntelKind.DOMAIN, "mine.example", IntelFusion.USER_SOURCE, 25)
        blobs.restart()
        assertEquals(1, core(blobs).also { it.start(TestHost()) }.local.size)
    }

    @Test fun `the old plaintext file is taken over once then deleted`() {
        val blobs = MemBlobs(); val host = TestHost(legacy)
        val c = core(blobs)
        c.start(host)
        assertTrue("the plaintext file is gone", host.legacyDeleted)
        assertNull("the made-up sample domain was not carried over", c.find(IntelKind.DOMAIN, "malware.test"))
        assertEquals(IntelBand.HINT, c.find(IntelKind.DOMAIN, "reported.example")!!.band)
        assertNotNull(c.find(IntelKind.VULNERABILITY, "CVE-2024-0001"))
        assertTrue("the records are in the encrypted store", blobs.data[LocalIntelStore.BASE]!!.contains("reported.example"))
        assertFalse(blobs.data.values.any { it.contains("malware.test") })

        // Next start: no old file any more, same records.
        blobs.restart()
        val again = core(blobs); val host2 = TestHost()
        again.start(host2)
        assertEquals(2, again.local.size)
        assertFalse(host2.legacyDeleted)
    }

    @Test fun `entries of a switched off list are not carried over`() {
        val c = core(MemBlobs())
        c.start(TestHost(legacy)) { source -> source != IntelFusion.KEV_SOURCE }
        assertNull(c.find(IntelKind.VULNERABILITY, "CVE-2024-0001"))
        assertEquals(1, c.local.size)
    }

    @Test fun `a damaged old file is deleted and nothing is invented from it`() {
        for (bad in listOf("", "not json at all", "{\"records\":1}", "VIGIL1\n\u0003\u0004")) {
            val host = TestHost(bad); val c = core(MemBlobs())
            c.start(host)
            assertTrue(bad, host.legacyDeleted)
            assertEquals(bad, 0, c.local.size)
        }
    }

    @Test fun `one failed read keeps everything and the old file waits`() {
        val blobs = MemBlobs()
        core(blobs).also { it.start(TestHost()); it.local.put(IntelKind.DOMAIN, "kept.example", "feed", 50) }
        val savedJournal = blobs.data[LocalIntelStore.JOURNAL]

        blobs.restart(); blobs.failReads.add(LocalIntelStore.BASE)
        val host = TestHost(legacy)
        val c = core(blobs)
        c.start(host)
        assertEquals(1, host.strikeCount)
        assertNotNull(c.local.problem)
        assertFalse("with nowhere safe to put it, the old file is left alone", host.legacyDeleted)
        assertNull(c.find(IntelKind.DOMAIN, "reported.example"))
        assertEquals("nothing saved was touched", savedJournal, blobs.data[LocalIntelStore.JOURNAL])

        // The fault passes: the next start finds everything, clears the strike, and then takes over the old file.
        blobs.restart(); blobs.failReads.clear()
        val ok = core(blobs)
        ok.start(host)
        assertEquals(0, host.strikeCount)
        assertNotNull(ok.find(IntelKind.DOMAIN, "kept.example"))
        assertNotNull(ok.find(IntelKind.DOMAIN, "reported.example"))
        assertTrue(host.legacyDeleted)
    }

    @Test fun `a store that cannot be read twice in a row is replaced so saving works again`() {
        val blobs = MemBlobs()
        core(blobs).also { it.start(TestHost()); it.local.replaceSource("big", (1..100).map { n -> SourceEntry(IntelKind.DOMAIN, "d$n.example", 50) }) }
        blobs.failReads.add(LocalIntelStore.BASE)
        val host = TestHost(legacy)
        blobs.restart(); core(blobs).start(host)
        assertEquals(1, host.strikeCount)
        blobs.restart()
        val c = core(blobs)
        c.start(host)
        assertEquals(0, host.strikeCount)
        assertNull(c.local.problem)
        assertTrue(c.local.healthy)
        assertTrue("now that saving works, the old file is taken over", host.legacyDeleted)
        assertEquals(2, c.local.size)
        c.local.put(IntelKind.DOMAIN, "after.example", "feed", 50)
        blobs.restart()
        assertEquals(3, core(blobs).also { it.start(TestHost()) }.local.size)
    }

    @Test fun `match history survives a restart and a damaged history is dropped`() {
        val blobs = MemBlobs()
        val c = core(blobs)
        c.saveMatches()
        assertNull("nothing is written before the saved history was read", blobs.data[IntelMatchLog.BLOB])
        c.start(TestHost())
        c.applyPack(listOf(ind("domain", "bad.example", 90, "a")), 1)
        c.dnsBlock("bad.example")
        c.saveMatches()

        blobs.restart()
        val again = core(blobs)
        again.start(TestHost())
        assertEquals(listOf("bad.example"), again.matches.list().map { it.value })

        blobs.restart(); blobs.data[IntelMatchLog.BLOB] = "damaged"
        val third = core(blobs)
        third.start(TestHost())
        assertTrue(third.matches.list().isEmpty())
        third.applyPack(listOf(ind("domain", "bad.example", 90, "a")), 1)
        third.dnsBlock("bad.example")
        third.saveMatches()
        blobs.restart()
        assertEquals(1, core(blobs).also { it.start(TestHost()) }.matches.list().size)
    }

    @Test fun `without storage the engine works from memory`() {
        val c = IntelCore(clock = clock)
        c.start(TestHost(legacy))
        c.saveMatches()
        assertEquals(2, c.local.size)
        assertTrue(c.local.healthy)
    }
}
