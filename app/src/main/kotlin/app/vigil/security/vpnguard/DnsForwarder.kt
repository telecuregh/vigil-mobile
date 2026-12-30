package app.vigil.security.vpnguard

import java.io.DataInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Sends a lookup to the DNS servers of the network the phone is on and returns the answer.
 *
 * Every socket goes through [prepareUdp] / [prepareTcp] before it is used. On the phone these keep the socket outside
 * the guard's own tunnel; if that fails the lookup is given up, because sending it anyway would loop it back to the guard.
 *
 * Servers can be IPv4 or IPv6. The one that answered last is asked first. If an answer is cut short, the lookup is
 * repeated over TCP. Only an answer with the right id and question, from the server that was asked, is accepted.
 */
class DnsForwarder(
    private val servers: List<InetAddress>,
    private val prepareUdp: (DatagramSocket) -> Boolean,
    private val prepareTcp: (Socket) -> Boolean,
    private val port: Int = 53,
    private val tryMs: IntArray = intArrayOf(1200, 2000),
) {
    @Volatile private var preferred = 0

    /** The answer, or null if no server gave one. Blocks for a few seconds at most. */
    fun resolve(query: ByteArray): ByteArray? {
        if (servers.isEmpty()) return null
        var second: ByteArray? = null            // a server's "I can't": used only if no server does better
        val first = preferred
        val deadline = System.nanoTime() + TOTAL_MS * 1_000_000
        for (wait in tryMs) for (n in servers.indices) {
            val left = ((deadline - System.nanoTime()) / 1_000_000).toInt()
            if (left < 50) return second
            val i = (first + n) % servers.size
            val a = runCatching { udp(servers[i], query, minOf(wait, left)) }.getOrNull() ?: continue
            val code = DnsWire.rcode(a)
            if (code == DnsWire.SERVFAIL || code == DnsWire.REFUSED || code == DnsWire.NOTIMP) { second = a; continue }
            preferred = i
            if (!DnsWire.isTruncated(a)) return a
            // If TCP fails too, the short answer still tells the app the truth: there is more.
            return runCatching { tcp(servers[i], query) }.getOrNull() ?: a
        }
        return second
    }

    private fun udp(server: InetAddress, query: ByteArray, waitMs: Int): ByteArray? = DatagramSocket().use { s ->
        if (!prepareUdp(s)) return null
        s.connect(InetSocketAddress(server, port))
        s.send(DatagramPacket(query, query.size))
        val end = System.nanoTime() + waitMs * 1_000_000L
        val buf = ByteArray(65535)
        while (true) {
            val left = ((end - System.nanoTime()) / 1_000_000).toInt()
            if (left <= 0) return null
            s.soTimeout = left
            val p = DatagramPacket(buf, buf.size)
            s.receive(p)
            val a = buf.copyOf(p.length)
            if (DnsWire.answers(query, a)) return a
        }
        @Suppress("UNREACHABLE_CODE") null
    }

    private fun tcp(server: InetAddress, query: ByteArray): ByteArray? = Socket().use { s ->
        s.bind(InetSocketAddress(0))             // the socket must exist before it can be kept out of the tunnel
        if (!prepareTcp(s)) return null
        s.connect(InetSocketAddress(server, port), TCP_MS)
        s.soTimeout = TCP_MS
        s.getOutputStream().apply { write(byteArrayOf((query.size ushr 8).toByte(), query.size.toByte()) + query); flush() }
        val input = DataInputStream(s.getInputStream())
        val a = ByteArray(input.readUnsignedShort())
        input.readFully(a)
        a.takeIf { DnsWire.answers(query, it) && !DnsWire.isTruncated(it) }
    }

    private companion object {
        const val TOTAL_MS = 4_800L              // Android waits 5 seconds for a DNS server
        const val TCP_MS = 3_000
    }
}
