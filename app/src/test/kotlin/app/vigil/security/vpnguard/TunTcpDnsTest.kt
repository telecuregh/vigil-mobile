package app.vigil.security.vpnguard

import org.junit.Assert.*
import org.junit.Test
import java.util.Random

/** Plays the app's side of a TCP connection against the guard. */
class TunTcpDnsTest {
    private val server = byteArrayOf(10, 19, 19, 1)
    private val sent = ArrayList<ByteArray>()
    private val asked = ArrayList<Pair<TunTcpDns.Key, ByteArray>>()
    private var now = 1000L
    private val tcp = TunTcpDns(server, { sent += it }, { now }, { -5 }, { k, q -> asked += k to q })   // sequence numbers wrap around at once

    private class Seg(p: ByteArray) {
        val sport = u16(p, 20); val dport = u16(p, 22); val seq = i32(p, 24); val ack = i32(p, 28)
        val flags = p[33].toInt() and 0x3F
        val data = p.copyOfRange(20 + (p[32].toInt() and 0xFF shr 4) * 4, p.size)
        val sums = TunTcpDns.checksum(p, 0, 20, 0) == 0 && TunTcpDns.checksum(p, 20, p.size - 20,
            (u16(p, 12) + u16(p, 14) + u16(p, 16) + u16(p, 18) + 6 + p.size - 20).toLong()) == 0
        val fin get() = flags and 1 != 0; val syn get() = flags and 2 != 0; val rst get() = flags and 4 != 0
        private fun u16(b: ByteArray, i: Int) = (b[i].toInt() and 0xFF shl 8) or (b[i + 1].toInt() and 0xFF)
        private fun i32(b: ByteArray, i: Int) = (u16(b, i) shl 16) or u16(b, i + 2)
    }

    private fun packet(seq: Int, ack: Int, flags: Int, data: ByteArray = ByteArray(0), port: Int = 5000, dport: Int = 53, window: Int = 65535): ByteArray {
        val p = ByteArray(40 + data.size)
        fun p16(i: Int, v: Int) { p[i] = (v shr 8).toByte(); p[i + 1] = v.toByte() }
        fun p32(i: Int, v: Int) { p16(i, v ushr 16); p16(i + 2, v) }
        p[0] = 0x45; p16(2, p.size); p[6] = 0x40; p[8] = 64; p[9] = 6
        byteArrayOf(10, 19, 19, 2).copyInto(p, 12); server.copyInto(p, 16)
        p16(20, port); p16(22, dport); p32(24, seq); p32(28, ack); p[32] = 0x50; p[33] = flags.toByte(); p16(34, window)
        data.copyInto(p, 40)
        return p
    }
    private fun give(p: ByteArray): List<Seg> { sent.clear(); assertTrue(tcp.onPacket(p, p.size)); return out() }
    private fun out() = sent.map { Seg(it) }.also { l -> assertTrue("checksums", l.all { it.sums }) }
    private fun framed(q: ByteArray) = byteArrayOf((q.size shr 8).toByte(), q.size.toByte()) + q

    /** Opens a connection; returns (our next sequence number, the guard's next sequence number). */
    private fun open(port: Int = 5000, window: Int = 65535): Pair<Int, Int> {
        val s = give(packet(100, 0, 2, port = port, window = window)).single { it.dport == port }   // a full table also says goodbye to the oldest
        assertTrue(s.syn); assertEquals(101, s.ack); assertEquals(53, s.sport); assertEquals(port, s.dport)
        assertEquals(emptyList<Seg>(), give(packet(101, s.seq + 1, 16, port = port, window = window)))
        return 101 to s.seq + 1
    }

    @Test fun `a lookup over TCP is answered and the connection closes cleanly`() {
        val (me, it0) = open()
        val q = Dns.query("big.example")
        assertEquals(me + q.size + 2, give(packet(me, it0, 24, framed(q))).single().ack)
        assertArrayEquals(q, asked.single().second)
        val a = Dns.answer(q, 4000)
        sent.clear(); tcp.answer(asked.single().first, a)
        val parts = out()
        assertEquals("split to the size the app takes", 536, parts.first().data.size)
        assertArrayEquals(framed(a), parts.fold(ByteArray(0)) { acc, s -> assertEquals(it0 + acc.size, s.seq); acc + s.data })
        val end = it0 + a.size + 2
        val bye = give(packet(me + q.size + 2, end, 17))
        assertTrue(bye.any { it.fin })
        give(packet(me + q.size + 3, end + 1, 16))
        assertEquals(0, tcp.open)
    }

    @Test fun `a lookup in single bytes, repeated and out of order still arrives once`() {
        val (me, it0) = open()
        val f = framed(Dns.query("a.example"))
        give(packet(me + 3, it0, 24, f.copyOfRange(3, f.size)))       // a hole before it: ignored
        assertTrue(asked.isEmpty())
        for (i in f.indices) { give(packet(me + i, it0, 24, byteArrayOf(f[i]))); give(packet(me + i, it0, 24, byteArrayOf(f[i]))) }
        assertEquals(1, asked.size)
        give(packet(me, it0, 24, f + framed(Dns.query("b.example"))))  // overlaps what came before
        assertEquals(2, asked.size)
        assertEquals("b.example", DnsWire.question(asked[1].second)!!.name)
    }

    @Test fun `waits when the app's window is full`() {
        val (me, it0) = open(window = 1000)
        val q = Dns.query("a.example"); give(packet(me, it0, 24, framed(q), window = 1000))
        sent.clear(); tcp.answer(asked[0].first, Dns.answer(q, 3000))
        assertEquals(1000, out().sumOf { it.data.size })
        val more = give(packet(me + q.size + 2, it0 + 1000, 16, window = 1000))
        assertEquals(it0 + 1000, more.first().seq); assertEquals(1000, more.sumOf { it.data.size })
        assertTrue("window closed", give(packet(me + q.size + 2, it0 + 2000, 16, window = 0)).isEmpty())
    }

    @Test fun `what got lost is sent again`() {
        val (me, it0) = open()
        val q = Dns.query("a.example"); give(packet(me, it0, 24, framed(q)))
        tcp.answer(asked[0].first, Dns.answer(q, 300)); sent.clear()
        now += 500; tcp.tick(); assertTrue(out().isEmpty())
        now += 600; tcp.tick()
        assertEquals(302, out().single().data.size); assertEquals(it0, out().single().seq)
    }

    @Test fun `encrypted DNS and other ports are refused at once`() {
        for (port in listOf(853, 443, 80)) {
            val r = give(packet(100, 0, 2, dport = port)).single()
            assertTrue(r.rst); assertEquals(101, r.ack); assertEquals(port, r.sport)
        }
        assertEquals(0, tcp.open)
        assertTrue("no connection to talk on", give(packet(5, 9, 16)).single().rst)
    }

    @Test fun `idle and excess connections are dropped`() {
        for (p in 1..100) open(port = 6000 + p)
        assertEquals(TunTcpDns.MAX_CONNECTIONS, tcp.open)
        now += TunTcpDns.IDLE_MS + 1; tcp.tick()
        assertEquals(0, tcp.open)
    }

    @Test fun `nonsense inside a connection closes it`() {
        val (me, it0) = open()
        assertTrue(give(packet(me, it0, 24, byteArrayOf(0, 3, 1, 2, 3))).any { it.rst })
        assertEquals(0, tcp.open); assertTrue(asked.isEmpty())
        tcp.answer(TunTcpDns.Key(1, 2), ByteArray(20))                 // an answer for a connection that is gone
    }

    @Test fun `random packets never crash it`() {
        val r = Random(3)
        val base = packet(100, 0, 2)
        repeat(100_000) {
            val p = (if (it % 3 == 0) ByteArray(r.nextInt(120)).also(r::nextBytes) else packet(100 + r.nextInt(50), -4 + r.nextInt(50), r.nextInt(64), ByteArray(r.nextInt(40)).also(r::nextBytes)))
            if (it % 5 == 0 && p.size > 40) p[r.nextInt(p.size)] = r.nextInt().toByte()
            tcp.onPacket(p, p.size)
            if (it % 7 == 0 && asked.isNotEmpty()) tcp.answer(asked.removeAt(asked.size - 1).first, ByteArray(r.nextInt(3000)))
            now += 5; if (it % 50 == 0) tcp.tick()
            sent.clear()
        }
        assertFalse(tcp.onPacket(base, base.size + 1)); assertTrue(tcp.open <= TunTcpDns.MAX_CONNECTIONS)
        val v6 = base.clone().also { it[0] = 0x60 }; assertFalse(tcp.onPacket(v6, v6.size))
    }
}
