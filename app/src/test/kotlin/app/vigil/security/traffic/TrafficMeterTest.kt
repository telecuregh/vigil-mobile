package app.vigil.security.traffic

import app.vigil.security.ai.FeatureGuide
import org.junit.Assert.*
import org.junit.Test

class TrafficMeterTest {
    private val before = UsageReport(true, true, true, listOf(
        UsageRow(1, "One", "app.one", Bytes(1000, 5000)),
        UsageRow(2, "Two", "app.two", Bytes(8000, 1000))
    ), dayStart = 100L, observedAt = 200L)

    @Test fun dailyTotalsAndRecentIncreasesSortBySelectedDirection() {
        val after = before.copy(observedAt = 300L, apps = listOf(
            before.apps.first().copy(bytes = Bytes(1500, 5001)),
            before.apps.last().copy(bytes = Bytes(8010, 1300))
        ))
        val changes = after.increasesSince(before)
        assertEquals(Bytes(500, 1), changes[1])
        assertEquals(Bytes(10, 300), changes[2])
        assertEquals(1, after.sortedFor(true, emptyMap()).first().uid)
        assertEquals(2, after.sortedFor(false, emptyMap()).first().uid)
        assertEquals(2, after.sortedFor(true, changes).first().uid)
        assertEquals(1, after.sortedFor(false, changes).first().uid)
    }

    @Test fun usageComparisonRequiresContinuousAccessCoverageAndAppIdentity() {
        val after = before.copy(observedAt = 300L)
        for (snapshot in listOf(null, before.copy(wifi = false), before.copy(mobile = false),
            before.copy(dayStart = 0L), before.copy(allowed = false), before.copy(observedAt = 301L))) {
            assertTrue(after.increasesSince(snapshot).isEmpty())
        }
        val row = before.apps.first()
        for (value in listOf(row.copy(pkg = null), row.copy(pkg = "other.app"),
            row.copy(uid = 3), row.copy(bytes = Bytes(999, 9000)))) {
            assertTrue(after.copy(apps = listOf(value)).increasesSince(before).isEmpty())
        }
    }

    @Test fun firstSampleIsABaseline() {
        val r = TrafficMeter().read(11, Bytes(2000000, 3333))
        assertEquals(Bytes.ZERO, r.session)
        assertNull(r.perSecond)
        assertFalse(r.gaps)
    }

    @Test fun elapsedTimeAndDirectionsAreIndependent() {
        val meter = TrafficMeter()
        meter.read(1000, Bytes(100, 100))
        val r = meter.read(2500, Bytes(1000, 400))
        assertEquals(Bytes(600, 200), r.perSecond)
        assertEquals(Bytes(900, 300), r.session)
        assertEquals(Bytes.ZERO, meter.read(3500, Bytes(1000, 400)).perSecond)
        assertEquals(Bytes(1000, 400), meter.read(4000, Bytes(1100, 500)).session)
    }

    @Test fun invalidOrMissingSamplesNeverClaimZero() {
        val m = TrafficMeter()
        m.read(0, Bytes(1, 1))
        for ((idx, input) in listOf(null, Bytes(-1, 12), Bytes(100, -1)).withIndex()) {
            val r = m.read(idx * 1000L + 1000, input)
            assertNull(r.boot)
            assertNull(r.perSecond)
            assertTrue(r.gaps)
        }
        assertNull(m.read(4000, Bytes(203, 1400)).perSecond)
        assertEquals(Bytes(3, 5), m.read(5000, Bytes(206, 1405)).session)
    }

    @Test fun counterResetNeverLooksLikeAnUpload() {
        val meter = TrafficMeter()
        meter.read(0, Bytes(100000, 200000))
        val after = meter.read(1000, Bytes(100005, 42))
        assertTrue(after.gaps)
        assertNull(after.perSecond)
        assertEquals(Bytes.ZERO, after.session)
        assertEquals(Bytes(10, 8), meter.read(2000, Bytes(100015, 50)).perSecond)
    }

    @Test fun gapsAndDuplicateTicksCannotInventASpike() {
        val m = TrafficMeter()
        val first = m.read(125, Bytes(0, 0))
        assertSame(first, m.read(125, Bytes(0, 10000)))
        assertSame(first, m.read(110, Bytes(10, 15000)))
        val suspended = m.read(70125, Bytes(500, 700))
        assertNull(suspended.perSecond)
        assertEquals(Bytes(500, 700), suspended.session)
    }

    @Test fun historyAndAppActivityRemainSeparateAndBounded() {
        val phone = TrafficMeter()
        val own = TrafficMeter()
        repeat(200) { i ->
            phone.read(i * 1000L, Bytes(i * 100L, i * 43L))
            own.read(i * 1000L, Bytes(i * 3L, i.toLong()))
        }
        assertEquals(60, phone.read(200000, Bytes(20000, 8600)).trend.size)
        assertEquals(Bytes(3, 1), own.read(200000, Bytes(600, 200)).perSecond)
    }

    @Test fun mergingBucketsRetainsDirectionAndSortsByUploads() {
        val rows = AppVolumes()
        rows.add(11, Bytes(500, 30))
        rows.add(22, Bytes(12, 25))
        rows.add(22, Bytes(10, 20))
        rows.add(22, Bytes(-1, 89))
        rows.add(-1, Bytes(125, 124))
        rows.add(33, Bytes.ZERO)
        assertEquals(listOf(22 to Bytes(22, 45), 11 to Bytes(500, 30)), rows.rows())
    }

    @Test fun malformedDomainsAndPersonalUrlPartsAreDiscarded() {
        val b = DestinationBuffer()
        listOf("127.0.0.1", "::1", "intranet", "local.lan.local", "x.arpa", "user@example.com", "name.example/path",
            "example.test?token=123", "https://example.test", "secret.example:8443", "tag\nhost.test",
            "a".repeat(64) + ".test").forEach { b.add(it, "DNS lookup", true, false, 0) }
        assertTrue(b.snapshot().isEmpty())
    }

    @Test fun repeatedLookupsDoNotHideABlockedEventOrImplyAppOwnership() {
        val b = DestinationBuffer()
        b.add("Example.org.", "DNS lookup", true, false, 1)
        b.add("example.org", "Ad or tracker", true, true, 2)
        b.add("example.org", "Device service", false, false, 3)
        b.add("example.ORG", "DNS lookup", true, false, 4)
        assertEquals(3, b.snapshot().size)
        assertEquals(2, b.snapshot().first().count)
        assertEquals(4L, b.snapshot().first().time)
        assertTrue(b.snapshot().last().blocked)
        assertFalse(b.snapshot()[1].dns)
    }

    @Test fun retentionAndClear() {
        val b = DestinationBuffer()
        repeat(100) { b.add("s$it.example", "DNS lookup", true, false, it.toLong()) }
        assertEquals(40, b.snapshot().size)
        assertEquals(60L, b.snapshot().last().time)
        b.clear()
        assertTrue(b.snapshot().isEmpty())
    }

    @Test fun unitsAndOverflow() {
        assertEquals("—", byteLabel(-1))
        assertEquals("0 B", byteLabel(0))
        assertTrue(byteLabel(123456789012L).endsWith("GB"))
        assertEquals(Long.MAX_VALUE, (Bytes(Long.MAX_VALUE, 0) + Bytes(3, 8)).incoming)
    }

    @Test fun assistantFindsTheMonitor() {
        assertEquals("live_traffic", FeatureGuide.find("show me my network traffic")?.route)
        assertEquals("live_traffic", FeatureGuide.find("incoming data")?.route)
    }
}
