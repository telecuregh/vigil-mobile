package app.vigil.security.vpnguard

import org.junit.Assert.*
import org.junit.Test
import java.net.InetAddress

class GuardPolicyTest {
    private val dns = listOf(InetAddress.getByName("192.168.1.1"))

    @Test fun `only a proven guard is active`() {
        for (s in GuardState.values()) assertEquals(s == GuardState.ACTIVE, GuardStatus(s).active)
        assertFalse(GuardStatus(GuardState.OFF).on)
        assertTrue(GuardStatus(GuardState.PRIVATE_DNS).line.startsWith("Not protecting"))
        assertTrue(GuardStatus(GuardState.PAUSED).line.startsWith("Not protecting"))
    }

    @Test fun `the test lookup passes only if it came through the tunnel and got the guard's answer`() {
        var n = 0L
        val c = SelfCheck { ++n }
        val a = c.newName(); val b = c.newName()
        assertNotEquals(a, b)
        assertFalse("answered elsewhere, never seen here", c.passed(a, SelfCheck.ADDRESSES))
        val reply = c.answer(a, Dns.query(a))!!
        assertArrayEquals(SelfCheck.ADDRESSES[0].address, reply.takeLast(4).toByteArray())
        assertArrayEquals(SelfCheck.ADDRESSES[1].address, c.answer(b, Dns.query(b, 28))!!.takeLast(16).toByteArray())
        assertFalse("seen, but the app got something else", c.passed(b, dns))
        assertTrue(c.passed(a, listOf(SelfCheck.ADDRESSES[0])))
        assertFalse("each name counts once", c.passed(a, listOf(SelfCheck.ADDRESSES[0])))
        c.answer(b, Dns.query(b)); assertFalse("seen, but no answer reached the app", c.passed(b, emptyList()))
        assertNotNull("other record types get an empty answer", c.answer(a, Dns.query(a, 65)))
        assertNull(c.answer("example.com", Dns.query("example.com")))
    }

    @Test fun `strict Private DNS keeps the tunnel down and automatic does not`() {
        val wifi = NetView(1, dns, true, 2)
        assertTrue(GuardPolicy.tunnelAllowed(wifi))
        assertFalse(GuardPolicy.tunnelAllowed(wifi.copy(strictDns = "dns.example")))
        assertFalse(GuardPolicy.tunnelAllowed(null))
    }

    @Test fun `follows the network Android would use`() {
        val cell = NetView(1, dns, true, 1); val wifi = NetView(2, dns, true, 2)
        assertEquals(wifi, GuardPolicy.pick(listOf(cell, wifi)))
        assertEquals("Wi-Fi without internet", cell, GuardPolicy.pick(listOf(cell, wifi.copy(validated = false))))
        assertEquals("Wi-Fi without a DNS server", cell, GuardPolicy.pick(listOf(cell, wifi.copy(dnsServers = emptyList()))))
        assertNull(GuardPolicy.pick(emptyList()))
    }

    @Test fun `steps aside only after failures that last`() {
        val h = UpstreamHealth(failuresNeeded = 3, spanMs = 5000)
        assertFalse(h.failed(0)); assertFalse(h.failed(1)); assertFalse("many at once is one bad moment", h.failed(2))
        assertTrue(h.failed(5000))
        val k = UpstreamHealth(failuresNeeded = 3, spanMs = 5000)
        k.failed(0); k.failed(1); k.answered(); assertFalse("one answer clears it", k.failed(6000))
        assertTrue(GuardPolicy.retryDelayMs(1) < GuardPolicy.retryDelayMs(2)); assertEquals(GuardPolicy.retryDelayMs(3), GuardPolicy.retryDelayMs(50))
    }

    @Test fun `encrypted DNS to the VPN's own server is refused and nothing else`() {
        fun p(proto: Int, port: Int, last: Int = 1) = ByteArray(40).also { it[0] = 0x45; it[9] = proto.toByte(); it[16] = 1; it[17] = 1; it[18] = 1; it[19] = last.toByte(); it[22] = (port shr 8).toByte(); it[23] = port.toByte() }
        val servers = listOf(byteArrayOf(1, 1, 1, 1))
        fun enc(b: ByteArray, n: Int = b.size) = EncryptedDnsPolicy.isEncryptedDns(b, n, servers)
        assertTrue(enc(p(6, 853))); assertTrue(enc(p(17, 853))); assertTrue(enc(p(17, 443)))
        assertFalse("a web page", enc(p(6, 443))); assertFalse(enc(p(17, 53))); assertFalse(enc(p(6, 853, last = 2)))
        assertFalse(enc(p(1, 853))); for (n in 0 until 28) assertFalse(enc(p(6, 853), n))
        assertFalse(EncryptedDnsPolicy.isEncryptedDns(p(6, 853), 40, emptyList()))
    }

    /** The tunnel is built with Android classes, so its settings are checked in the source. Each one missing was a real fault. */
    @Test fun `the tunnel names its DNS server and leaves other traffic alone`() {
        val f = listOf("src/main/kotlin/", "app/src/main/kotlin/").map { java.io.File(it + "app/vigil/security/vpnguard/LocalVpnService.kt") }.first { it.exists() }
        val source = f.readText()
        for (needed in listOf(".addDnsServer(DNS_ADDRESS)", ".addRoute(DNS_ADDRESS, 32)", ".allowFamily(OsConstants.AF_INET)", ".allowFamily(OsConstants.AF_INET6)", ".setMetered(false)"))
            assertTrue(needed, needed in source)
        assertEquals("one route only", 1, Regex("""\.addRoute\(""").findAll(source).count())
    }
}
