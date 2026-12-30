package app.vigil.security.vpnguard

import org.junit.After
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.DataInputStream
import java.net.*
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/** Real sockets against small DNS servers on this computer. */
class DnsForwarderTest {
    private val open = ArrayList<AutoCloseable>()
    @After fun close() = open.forEach { runCatching { it.close() } }
    private val local = InetAddress.getByName("127.0.0.1")

    private inner class Server(at: InetAddress, port: Int = 0, val onTcp: ((ByteArray) -> ByteArray?)? = null, val onUdp: (ByteArray) -> List<ByteArray>) {
        val tcp = ServerSocket(port, 5, at).also { open += it }
        val udp = DatagramSocket(tcp.localPort, at).also { open += it }
        val port = tcp.localPort
        val hits = AtomicInteger()
        init {
            thread(isDaemon = true) { runCatching { while (true) {
                val p = DatagramPacket(ByteArray(4096), 4096); udp.receive(p); hits.incrementAndGet()
                onUdp(p.data.copyOf(p.length)).forEach { udp.send(DatagramPacket(it, it.size, p.socketAddress)) }
            } } }
            thread(isDaemon = true) { runCatching { while (true) tcp.accept().use { s ->
                val i = DataInputStream(s.getInputStream()); val q = ByteArray(i.readUnsignedShort()); i.readFully(q)
                onTcp?.invoke(q)?.let { a -> s.getOutputStream().write(byteArrayOf((a.size shr 8).toByte(), a.size.toByte()) + a) }
            } } }
        }
    }
    private fun forwarder(port: Int, vararg servers: InetAddress, ok: Boolean = true) =
        DnsForwarder(servers.toList(), { ok }, { ok }, port, intArrayOf(300, 300))
    private val q = Dns.query("site.example", id = 9)

    @Test fun `passes the lookup on unchanged and returns the answer`() {
        var got: ByteArray? = null
        val s = Server(local) { got = it; listOf(Dns.answer(it)) }
        assertArrayEquals(Dns.answer(q), forwarder(s.port, local).resolve(q))
        assertArrayEquals(q, got)
    }

    @Test fun `asks again over TCP when the answer is cut short`() {
        val s = Server(local, onTcp = { Dns.answer(it, 5000) }) { listOf(Dns.answer(it, tc = true)) }
        assertEquals(5000, forwarder(s.port, local).resolve(q)!!.size)
        val noTcp = Server(local) { listOf(Dns.answer(it, tc = true)) }
        assertTrue("still says there is more", DnsWire.isTruncated(forwarder(noTcp.port, local).resolve(q)!!))
    }

    @Test fun `forged answers are ignored and the real one is used`() {
        val s = Server(local) { listOf(Dns.answer(Dns.query("site.example", id = 10)), Dns.answer(Dns.query("evil.example", id = 9)), ByteArray(3), Dns.answer(it, 99)) }
        assertEquals(99, forwarder(s.port, local).resolve(q)!!.size)
    }

    @Test fun `moves to the next server when one is silent or failing and remembers it`() {
        val two = InetAddress.getByName("127.0.0.2")
        val good = Server(two) { listOf(Dns.answer(it)) }
        val bad = Server(local, good.port) { listOf(Dns.answer(it, rcode = 2)) }
        val f = forwarder(good.port, local, two)
        assertEquals(0, DnsWire.rcode(f.resolve(q)!!)); assertEquals(1, bad.hits.get())
        f.resolve(q); assertEquals("the good one first from now on", 1, bad.hits.get())
        assertEquals("a failure is passed on if nobody does better", 2, DnsWire.rcode(forwarder(good.port, local).resolve(q)!!))
    }

    @Test fun `a site that doesn't exist is an answer`() {
        val s = Server(local) { listOf(Dns.answer(it, rcode = 3)) }
        assertEquals(3, DnsWire.rcode(forwarder(s.port, local).resolve(q)!!)); assertEquals(1, s.hits.get())
    }

    @Test fun `never sends through a socket that would loop back into the tunnel`() {
        val s = Server(local) { listOf(Dns.answer(it)) }
        assertNull(forwarder(s.port, local, ok = false).resolve(q)); assertEquals(0, s.hits.get())
        assertNull(forwarder(s.port).resolve(q))
    }

    @Test fun `gives up in time when nobody answers`() {
        val s = Server(local) { emptyList() }
        val t = System.nanoTime(); assertNull(forwarder(s.port, local).resolve(q))
        assertTrue((System.nanoTime() - t) / 1_000_000 < 3000)
    }

    @Test fun `works with an IPv6 server`() {
        val six = InetAddress.getByName("::1")
        assumeTrue("this computer has no IPv6", runCatching { DatagramSocket(0, six).close() }.isSuccess)
        val s = Server(six, onTcp = { Dns.answer(it, 2000) }) { listOf(Dns.answer(it, tc = true)) }
        assertEquals(2000, forwarder(s.port, six).resolve(q)!!.size)
    }
}
