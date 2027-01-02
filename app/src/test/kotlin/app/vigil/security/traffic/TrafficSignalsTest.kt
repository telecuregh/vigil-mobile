package app.vigil.security.traffic

import app.vigil.security.vpnguard.BlockReason
import org.junit.Assert.*
import org.junit.Test

class TrafficSignalsTest {
    private val quiet = Bytes(30_000, 20_000)
    private val upload = Bytes(30_000, 750_000)
    private val download = Bytes(6_000_000, 20_000)
    private fun learned(own: Boolean = false) = RateChange(own).apply {
        read(0, null)
        for (n in 1..12) assertNull(read(n * 1000L, quiet))
    }

    @Test fun sustainedChangeNeedsPriorReadingsAndFourSeconds() {
        val watch = learned()
        for (n in 13..15) assertNull(watch.read(n * 1000L, upload))
        val flag = requireNotNull(watch.read(16000, upload))
        assertEquals("Upload spike", flag.title)
        assertEquals(20_000L, flag.previous)
        assertEquals(750_000L, flag.minimum)
        assertEquals(4, flag.seconds)
        assertNull(flag.volume)
        assertNull(flag.average)
        assertFalse(flag.own)
        for (n in 17..50) assertNull(watch.read(n * 1000L, upload))
    }

    @Test fun spikeUsesActualCounterDeltasAndOnlyItsOwnDirection() {
        val meter = TrafficMeter()
        val detector = RateChange(false)
        var at = 0L
        var boot = Bytes.ZERO
        fun step(ms: Long, added: Bytes): RateFlag? {
            at += ms
            boot += added
            val sample = meter.read(at, boot)
            return detector.read(at, sample.perSecond, sample.intervalBytes)
        }
        assertNull(step(0, Bytes.ZERO))
        repeat(12) { assertNull(step(1000, quiet)) }
        assertNull(step(800, Bytes(300_000, 400_000)))
        assertNull(step(1200, Bytes(300_000, 960_000)))
        assertNull(step(1100, Bytes(300_000, 660_000)))
        val flag = requireNotNull(step(1100, Bytes(300_000, 500_000)))
        assertTrue(flag.upload)
        assertEquals(4200L, flag.durationMs)
        assertEquals(2_520_000L, flag.volume)
        assertEquals(600_000L, flag.average)
        assertEquals(800_000L, flag.peak)
        assertEquals(20_000L, flag.previous)
    }

    @Test fun downloadFromIdleDoesNotInventAnUploadOrPriorTraffic() {
        val detector = RateChange(true)
        detector.read(0, null)
        repeat(12) { assertNull(detector.read(1000L * (it + 1), Bytes.ZERO, Bytes.ZERO)) }
        for (i in 13..15) assertNull(detector.read(i * 1000L, download, download))
        val flag = requireNotNull(detector.read(16000, download, download))
        assertFalse(flag.upload)
        assertEquals(24_000_000L, flag.volume)
        assertEquals(0L, flag.previous)
        assertEquals(6_000_000L, flag.average)
    }

    @Test fun directionsAreIndependentAndScopeIsExplicit() {
        val watch = learned(true)
        for (n in 13..15) assertNull(watch.read(n * 1000L, download))
        val flag = requireNotNull(watch.read(16000, download))
        assertEquals("Download spike", flag.title)
        assertTrue(flag.own)
        assertEquals(30_000L, flag.previous)
    }

    @Test fun oneBurstUnavailableCountersAndLongGapsDoNotRaiseAnAlarm() {
        val watch = learned()
        val seq = listOf(upload, quiet, upload, upload, null, upload, upload, upload, Bytes(-1, -1), upload)
        seq.forEachIndexed { i, r -> assertNull(watch.read((i + 13) * 1000L, r)) }
        assertNull(watch.read(29_000, upload))
        assertNull(watch.read(30_000, upload))
        assertNull(watch.read(30_000, upload))
        assertNull(watch.read(31_000, upload))
    }

    @Test fun noClaimOfAnomalyDuringWarmup() {
        val watch = RateChange(false)
        watch.read(0, null)
        for (i in 1..3) assertNull(watch.read(i * 1000L, Bytes(0, 4_000_000)))
        val flagged = requireNotNull(watch.read(4000, Bytes(0, 4_000_000)))
        assertEquals("Heavy upload", flagged.title)
        assertNull(flagged.previous)
        val receiving = RateChange(false)
        receiving.read(0, null)
        for (i in 1..3) assertNull(receiving.read(i * 1000L, Bytes(16_000_000, 0)))
        assertEquals("Heavy download", receiving.read(4000, Bytes(16_000_000, 0))?.title)
    }

    @Test fun fastSamplesAndSteadyStreamingAreNotSpikes() {
        val watch = learned()
        for (i in 1..7) assertNull(watch.read(12000L + i * 500L, upload))
        assertEquals(4, watch.read(16_000, upload)?.seconds)
        val ordinary = RateChange(true)
        ordinary.read(0, null)
        for (i in 1..120) assertNull(ordinary.read(i * 1000L, Bytes(4_000_000, 300_000)))
    }

    @Test fun moderateChangesAndSmallTransfersRemainQuiet() {
        val steady = RateChange(false)
        steady.read(0, null)
        for (i in 1..12) assertNull(steady.read(i * 1000L, Bytes(900_000, 200_000)))
        for (i in 13..25) assertNull(steady.read(i * 1000L, Bytes(4_000_000, 800_000)))
        val tiny = learned()
        for (i in 13..30) assertNull(tiny.read(i * 1000L, Bytes(800_000, 100_000)))
    }

    @Test fun personalAndAdBlocksNeverBecomeThreatsAndDnsRetriesAreQuiet() {
        val gate = DnsNoticeGate()
        for (reason in listOf(null, BlockReason.ADS, BlockReason.PARENTAL, BlockReason.PERSON)) {
            assertNull(threatTitle(reason))
            assertFalse(gate.accept(reason, 0))
        }
        assertTrue(gate.accept(BlockReason.PHISHING, 0))
        assertFalse(gate.accept(BlockReason.PHISHING, 299_999))
        assertTrue(gate.accept(BlockReason.THREAT_LIST, 100_000))
        assertTrue(gate.accept(BlockReason.PHISHING, 300_000))
        assertNotEquals(threatTitle(BlockReason.THREAT_LIST), threatTitle(BlockReason.PHISHING))
    }
}
