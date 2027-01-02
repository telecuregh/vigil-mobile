package app.vigil.security.traffic

import org.junit.Assert.*
import org.junit.Test

class TrafficEvidenceTest {
    private val flag = RateFlag(true, false, 400000, 4, 64000, 9000)
    private fun event(dns: Boolean = true, blocked: Boolean = false, seen: Long = 8800) =
        Destination("analytics.example", "DNS lookup", dns, blocked, 1, observedAt = seen)

    @Test fun filterIsExactAndCountsRetriesWithoutTreatingAnAttemptAsTracking() {
        val seen = event().copy(host = "ad.doubleclick.net", tracker = true, count = 3)
        val blocked = seen.copy(blocked = true, count = 2)
        assertEquals("DoubleClick", AdServices.name(seen))
        assertNull(AdServices.name(seen.copy(host = "notdoubleclick.net")))
        assertNull(AdServices.name(seen.copy(host = "doubleclick.net.example")))
        assertNull(AdServices.name(seen.copy(tracker = false)))
        assertNull(AdServices.name(seen.copy(dns = false)))
        assertEquals(5 to 2, AdServices.totals(listOf(seen, blocked, seen.copy(dns = false), event())))
    }

    @Test fun transferRequiresAnActualResponseAndNoPersonalUrlParts() {
        val log = TrafficEvidence()
        for (status in listOf(-1, 0, 101, 600)) log.transfer(Outbound.MESSAGE, null, status, 100, 200)
        assertTrue(log.snapshot().isEmpty())
        log.transfer(Outbound.CHAT, "api.example?secret", 403, 1, 100)
        val denied = log.snapshot().single()
        assertFalse(denied.accepted)
        assertNull(denied.host)
        assertFalse(denied.toString().contains("secret"))
        log.transfer(Outbound.LOCATION, "APP.example.", 204, 2, 101)
        val sent = log.snapshot().first()
        assertTrue(sent.accepted)
        assertEquals("app.example", sent.host)
        assertEquals("ShieldLark", sent.owner)
        assertEquals(Outbound.LOCATION, sent.outbound)
        assertEquals(FindingType.TRANSFER, sent.type)
    }

    @Test fun blockedDnsRetriesNeverBecomeSuccessfulTransfers() {
        val log = TrafficEvidence()
        repeat(12) { log.blocked("Threat list match", "first.example", null, it.toLong(), 100) }
        log.blocked("Threat list match", "other.example", null, 15, 100)
        assertEquals(listOf(1,12), log.snapshot().map { it.count })
        assertTrue(log.snapshot().all { !it.accepted && it.type == FindingType.THREAT })
        log.identify(15, "first.example", "wrong")
        assertTrue(log.snapshot().all { it.owner == null })
        log.identify(15, "other.example", "app.example")
        assertEquals("app.example", log.snapshot().first().owner)
        log.clear()
        log.identify(15, "other.example", "app.example")
        assertTrue(log.snapshot().isEmpty())
    }

    @Test fun staleAndBlockedLookupsCannotBeCitedAsASpike() {
        val log = TrafficEvidence()
        log.rate(flag.copy(at = 2000), 99, listOf(event(seen = -1)), null)
        assertNull(log.snapshot().first().nearby)
        log.rate(flag, 100, listOf(event(blocked = true), event(seen = 4999), event(seen = 9500)), null)
        assertNull(log.snapshot().first().nearby)
        log.rate(flag.copy(own = true), 100, listOf(event()), null)
        assertNull(log.snapshot().first().nearby)
        log.rate(flag, 100, listOf(event()), null)
        val latest = log.snapshot().first()
        assertEquals("analytics.example", latest.nearby?.host)
        assertNull(latest.host)
        assertNull(latest.owner)
        assertNull(latest.outbound)
    }

    @Test fun hourOfActivityIsBoundedAndForgettable() {
        val log = TrafficEvidence()
        repeat(3600) { log.rate(flag.copy(at = it * 1000L), it.toLong(), emptyList(), null) }
        assertEquals(20, log.snapshot().size)
        assertEquals(3599L, log.snapshot().first().time)
        log.clear()
        assertTrue(log.snapshot().isEmpty())
    }

    @Test fun samplesRequireARecentRepeatedMajorityAndNeverExplainDownloads() {
        val apps = SampledApps()
        apps.add(2000, "old")
        apps.add(6500, "one")
        apps.add(6700, "one")
        assertNull(apps.frequent(flag))
        apps.add(6900, "one")
        assertEquals("one", apps.frequent(flag))
        assertNull(apps.frequent(flag.copy(upload = false)))
        repeat(3) { apps.add(7100 + it * 200L, "two") }
        assertNull(apps.frequent(flag))
        apps.clear()
        assertNull(apps.frequent(flag))
    }

    @Test fun endpointsAreIndependentOfPacketDataAndUnsupportedTrafficRemainsUnknown() {
        val p = ByteArray(48)
        p[0] = 0x45
        p[3] = 48
        p[9] = 6
        p[12] = 10
        p[15] = 1
        p[16] = 10
        p[19] = 2
        p[20] = 1
        p[23] = 80
        p[32] = 0x50
        val socket = checkNotNull(VpnSocket.outgoing(p, p.size))
        assertEquals(256, socket.local.port)
        assertEquals(80, socket.remote.port)
        assertEquals("10.0.0.1", socket.local.address.hostAddress)
        assertEquals("10.0.0.2", socket.remote.address.hostAddress)
        p[40] = 11
        assertEquals(socket, VpnSocket.outgoing(p, p.size))
        for (len in -1..49) if (len != 48) assertNull(VpnSocket.outgoing(p, len))
        p[23] = 53
        assertNull(VpnSocket.outgoing(p, p.size))
        p[23] = 80
        p[6] = 32
        assertNull(VpnSocket.outgoing(p, p.size))
        p.fill(0)
        assertNull(VpnSocket.outgoing(p, p.size))
        assertEquals("10.0.0.1", socket.local.address.hostAddress)
    }

    @Test fun udpIpv6IsSupportedButExtensionsAndEmptyPacketsAreSkipped() {
        val p = ByteArray(49)
        p[0] = 0x60
        p[5] = 9
        p[6] = 17
        p[23] = 1
        p[39] = 2
        p[41] = 5
        p[43] = 6
        p[45] = 9
        assertEquals(17, VpnSocket.outgoing(p, 49)?.protocol)
        p[6] = 44
        assertNull(VpnSocket.outgoing(p, 49))
        p[6] = 17
        p[5] = 8
        p[45] = 8
        assertNull(VpnSocket.outgoing(p, 48))
    }
}
