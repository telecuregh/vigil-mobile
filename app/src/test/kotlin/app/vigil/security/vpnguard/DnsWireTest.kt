package app.vigil.security.vpnguard

import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.Random

/** Builds DNS messages for the tests in this package. */
internal object Dns {
    fun query(name: String, type: Int = 1, id: Int = 0x1234, edns: Int? = null): ByteArray = ByteArrayOutputStream().apply {
        write(byteArrayOf((id shr 8).toByte(), id.toByte(), 1, 0, 0, 1, 0, 0, 0, 0, 0, if (edns != null) 1 else 0))
        name.split('.').filter { it.isNotEmpty() }.forEach { write(it.length); write(it.toByteArray(Charsets.ISO_8859_1)) }
        write(byteArrayOf(0, (type shr 8).toByte(), type.toByte(), 0, 1))
        if (edns != null) write(byteArrayOf(0, 0, 41, (edns shr 8).toByte(), edns.toByte(), 0, 0, 0, 0, 0, 0))
    }.toByteArray()

    /** An answer to [q] padded to [size] bytes. */
    fun answer(q: ByteArray, size: Int = q.size + 16, rcode: Int = 0, tc: Boolean = false): ByteArray =
        q.copyOf(maxOf(size, q.size)).also { it[2] = (0x81 or if (tc) 2 else 0).toByte(); it[3] = (0x80 or rcode).toByte(); it[7] = 1 }
}

class DnsWireTest {
    @Test fun `reads name type and class whatever the case`() {
        for (type in listOf(1, 28, 65, 16)) {
            val q = DnsWire.question(Dns.query("WWW.Example.COM", type))!!
            assertEquals("www.example.com", q.name); assertEquals(type, q.type); assertEquals(1, q.qclass)
        }
        assertEquals("the root itself is a valid question", "", DnsWire.question(Dns.query("", 2))!!.name)
    }

    @Test fun `an unusual name is read and can't pose as another site`() {
        val q = Dns.query("My Printer.local")
        assertNull("the old reader gave up here and the lookup was dropped", DnsQuery.extractQuestionName(q))
        assertEquals("my\\032printer.local", DnsWire.question(q)!!.name)
        val dotInside = Dns.query("aXevil.example").also { it[14] = '.'.code.toByte() }
        assertEquals("a\\046evil.example", DnsWire.question(dotInside)!!.name)
    }

    @Test fun `every cut short or damaged message is refused without crashing`() {
        val q = Dns.query("www.example.com", edns = 1232)
        for (n in 0 until 33) assertNull("$n bytes", DnsWire.question(q.copyOf(n)))
        val r = Random(7)
        repeat(50_000) {
            val m = if (it % 2 == 0) ByteArray(r.nextInt(80)).also(r::nextBytes) else q.clone().also { b -> repeat(3) { b[r.nextInt(b.size)] = r.nextInt().toByte() } }
            DnsWire.question(m); DnsWire.reply(m, 3); DnsWire.rejectMalformed(m); DnsWire.udpLimit(m); DnsWire.fitUdp(m, ByteArray(2000)); DnsWire.answers(q, m); DnsWire.answers(m, q)
        }
        val loop = q.clone().also { it[12] = 0xC0.toByte(); it[13] = 12 }
        assertNull("a name that points at itself", DnsWire.question(loop))
    }

    @Test fun `a blocked name does not exist for any record type`() {
        for (type in listOf(1, 28, 65)) {
            val q = Dns.query("bad.example", type, edns = 1232)
            val a = DnsWire.reply(q, DnsWire.NXDOMAIN)!!
            assertEquals(DnsWire.NXDOMAIN, DnsWire.rcode(a))
            assertTrue(DnsWire.answers(q, a))
            assertEquals("no records", 0, a.slice(6..11).sum())
            assertEquals("ends after the question", DnsWire.question(q)!!.end, a.size)
        }
    }

    @Test fun `something that isn't a lookup gets an error and an answer gets none`() {
        val q = Dns.query("a.example")
        assertNull("never answer an answer", DnsWire.rejectMalformed(Dns.answer(q)))
        assertNull(DnsWire.rejectMalformed(ByteArray(11)))
        assertEquals(DnsWire.FORMERR, DnsWire.rcode(DnsWire.rejectMalformed(q.clone().also { it[5] = 2 })!!))
        assertEquals(DnsWire.NOTIMP, DnsWire.rcode(DnsWire.rejectMalformed(q.clone().also { it[2] = 0x28 })!!))
    }

    @Test fun `only an answer to this very question counts`() {
        val q = Dns.query("bank.example", id = 77)
        assertTrue(DnsWire.answers(q, Dns.answer(q)))
        assertTrue("case may differ", DnsWire.answers(q, Dns.answer(Dns.query("BANK.example", id = 77))))
        assertFalse(DnsWire.answers(q, Dns.answer(Dns.query("bank.example", id = 78))))
        assertFalse(DnsWire.answers(q, Dns.answer(Dns.query("evil.example", id = 77))))
        assertFalse(DnsWire.answers(q, Dns.answer(Dns.query("bank.example", type = 28, id = 77))))
        assertFalse("a question is not an answer", DnsWire.answers(q, q))
    }

    @Test fun `a long answer is cut only when the app can't take it`() {
        val plain = Dns.query("big.example"); val edns = Dns.query("big.example", edns = 1232); val huge = Dns.query("big.example", edns = 9000)
        assertEquals(512, DnsWire.udpLimit(plain)); assertEquals(1232, DnsWire.udpLimit(edns)); assertEquals(DnsWire.MAX_UDP, DnsWire.udpLimit(huge))
        val a = Dns.answer(plain, 900)
        val cut = DnsWire.fitUdp(plain, a)
        assertTrue(DnsWire.isTruncated(cut)); assertTrue(cut.size <= 512); assertTrue(DnsWire.answers(plain, cut))
        assertEquals(900, DnsWire.fitUdp(edns, Dns.answer(edns, 900)).size)
    }

    @Test fun `names between a phone and its DNS server stay here`() {
        assertEquals(DnsWire.NOERROR, LocalNames.rcodeFor("_dns.resolver.arpa"))
        assertEquals(DnsWire.NXDOMAIN, LocalNames.rcodeFor("use-application-dns.net"))
        assertNull(LocalNames.rcodeFor("notresolver.arpa")); assertNull(LocalNames.rcodeFor("example.com"))
    }

    // ---- the packet around it ----

    private fun udp(payload: ByteArray, edit: (ByteArray) -> Unit = {}): ByteArray =
        Ipv4UdpPacket.buildResponse(Ipv4UdpPacket("10.19.19.2", "10.19.19.1", 40000, 53, ByteArray(0)), payload).also(edit)

    @Test fun `packets with lengths that don't add up are refused`() {
        val p = udp(Dns.query("a.example"))
        assertNotNull(Ipv4UdpPacket.parse(p, p.size))
        for (n in 0 until p.size) assertNull("$n of ${p.size} bytes", Ipv4UdpPacket.parse(p, n))
        assertNull("message length 0", udp(ByteArray(20)) { it[24] = 0; it[25] = 0 }.let { Ipv4UdpPacket.parse(it, it.size) })
        assertNull("longer than the packet", udp(ByteArray(20)) { it[25] = 100 }.let { Ipv4UdpPacket.parse(it, it.size) })
        assertNull("first fragment", udp(ByteArray(20)) { it[6] = 0x20 }.let { Ipv4UdpPacket.parse(it, it.size) })
        assertNull("later fragment", udp(ByteArray(20)) { it[7] = 5 }.let { Ipv4UdpPacket.parse(it, it.size) })
        assertNotNull("don't-fragment is normal", udp(ByteArray(20)) { it[6] = 0x40 }.let { Ipv4UdpPacket.parse(it, it.size) })
    }
}
