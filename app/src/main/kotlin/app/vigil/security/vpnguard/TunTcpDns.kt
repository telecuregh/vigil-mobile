package app.vigil.security.vpnguard

import java.io.ByteArrayOutputStream

/**
 * Just enough TCP to answer DNS lookups inside Network Guard's tunnel. Apps switch to TCP when an answer doesn't fit in
 * one packet, so without this, sites with long answers would fail to open.
 *
 * It only ever talks to apps on this phone, over the tunnel, for one address ([server]). Port 53 is answered; every other
 * port is refused at once, so Android's try for encrypted DNS (port 853) gives up right away instead of waiting.
 *
 * [emit] sends a finished packet to the phone. [onQuery] receives one lookup; its answer comes back through [answer],
 * from any thread. Call [tick] about once a second: it resends what was lost and drops idle connections.
 */
class TunTcpDns(
    private val server: ByteArray,
    private val emit: (ByteArray) -> Unit,
    private val clock: () -> Long,
    private val newSeq: () -> Int,
    private val onQuery: (Key, ByteArray) -> Unit,
) {
    data class Key(val ip: Int, val port: Int)

    private class Conn(var rcvNxt: Int, val isn: Int) {
        /** Everything not yet acknowledged by the app, starting at sequence number [una]. */
        var out = ByteArray(0)
        var una = isn + 1
        var nxt = isn + 1
        var window = 0
        var mss = 536
        val input = ByteArrayOutputStream()
        var established = false
        var peerClosed = false
        var finSent = false
        var pending = 0
        var lastSeen = 0L
        var lastSent = 0L
    }

    private val conns = LinkedHashMap<Key, Conn>()

    val open: Int @Synchronized get() = conns.size

    /** Handles one packet from the tunnel. Returns false if it isn't TCP for [server] (then nothing was done). */
    fun onPacket(buf: ByteArray, len: Int): Boolean {
        if (len < 40 || len > buf.size || u8(buf, 0) ushr 4 != 4) return false
        val ihl = (u8(buf, 0) and 0x0F) * 4
        val total = u16(buf, 2)
        if (ihl < 20 || total > len || total < ihl + 20 || u8(buf, 9) != 6) return false
        if (u16(buf, 6) and 0x3FFF != 0) return false                                 // a fragment
        for (i in 0..3) if (buf[16 + i] != server[i]) return false
        val doff = (u8(buf, ihl + 12) ushr 4) * 4
        if (doff < 20 || ihl + doff > total) return false
        val key = Key(i32(buf, 12), u16(buf, ihl))
        val queries = ArrayList<ByteArray>()
        synchronized(this) { segment(buf, ihl, doff, total, key, queries) }
        queries.forEach { onQuery(key, it) }
        return true
    }

    private fun segment(b: ByteArray, t: Int, doff: Int, total: Int, key: Key, queries: MutableList<ByteArray>) {
        val dport = u16(b, t + 2)
        val seq = i32(b, t + 4)
        val ack = i32(b, t + 8)
        val flags = u8(b, t + 13)
        val dataAt = t + doff
        val dataLen = total - dataAt
        val syn = flags and SYN != 0
        val fin = flags and FIN != 0
        val hasAck = flags and ACK != 0
        if (flags and RST != 0) { if (dport == 53) conns.remove(key); return }

        fun refuse() {
            val covered = dataLen + (if (syn) 1 else 0) + (if (fin) 1 else 0)
            if (hasAck) send(key, dport, ack, 0, RST) else send(key, dport, 0, seq + covered, RST or ACK)
        }
        if (dport != 53) { refuse(); return }

        if (syn) {
            if (hasAck) { refuse(); return }
            val old = conns[key]
            // The same opening packet again means our reply got lost: send the same reply. A new one replaces the old connection.
            val c = if (old != null && !old.established && old.rcvNxt == seq + 1) old else Conn(seq + 1, newSeq())
            c.mss = mssOption(b, t + 20, dataAt).coerceIn(536, MSS)
            c.window = u16(b, t + 14)
            c.lastSeen = clock()
            if (key !in conns && conns.size >= MAX_CONNECTIONS) {
                val idle = conns.entries.minByOrNull { it.value.lastSeen }!!.key
                drop(idle)
            }
            conns[key] = c
            send(key, 53, c.isn, c.rcvNxt, SYN or ACK)
            return
        }
        val c = conns[key]
        if (c == null) { refuse(); return }
        if (!hasAck) return
        c.lastSeen = clock()
        c.window = u16(b, t + 14)

        // What the app has received so far.
        val acked = ack - c.una
        val sentEnd = c.una + c.out.size + (if (c.finSent) 1 else 0)
        if (acked >= 0 && sentEnd - ack >= 0) {
            c.established = true
            if (acked > 0) {
                if (c.finSent && ack == sentEnd) { conns.remove(key); return }          // our goodbye arrived: finished
                c.out = c.out.copyOfRange(minOf(acked, c.out.size), c.out.size)
                c.una = ack
                if (c.nxt - c.una < 0) c.nxt = c.una
            }
        }
        if (!c.established) { drop(key); return }

        // New data. Anything already received is trimmed off; anything after a hole is left for the app to resend.
        val skip = c.rcvNxt - seq
        if (dataLen > 0 || fin) {
            if (skip in 0..dataLen && !c.peerClosed) {
                val fresh = dataLen - skip
                if (fresh > 0) { c.input.write(b, dataAt + skip, fresh); c.rcvNxt += fresh }
                if (fin) { c.rcvNxt += 1; c.peerClosed = true }
                if (!frames(c, queries)) { queries.clear(); drop(key); return }
            }
            send(key, 53, c.nxt, c.rcvNxt, ACK)
        }
        flush(key, c)
    }

    /** Cuts complete lookups (two length bytes, then the message) out of the received bytes. False if it isn't DNS. */
    private fun frames(c: Conn, queries: MutableList<ByteArray>): Boolean {
        val all = c.input.toByteArray()
        var i = 0
        while (all.size - i >= 2) {
            val n = u16(all, i)
            if (n < 12) return false
            if (all.size - i - 2 < n) break
            if (c.pending >= MAX_PENDING) return false
            c.pending++
            queries += all.copyOfRange(i + 2, i + 2 + n)
            i += 2 + n
        }
        if (i > 0) { c.input.reset(); c.input.write(all, i, all.size - i) }
        return c.input.size() <= 65537
    }

    /** The answer to a lookup from [onQuery]. A null answer closes the connection, so the app can try again. */
    @Synchronized
    fun answer(key: Key, message: ByteArray?) {
        val c = conns[key] ?: return
        if (c.pending == 0) return               // the connection it belonged to is gone and the port was reused
        c.pending--
        if (message == null || message.size > 65535) { drop(key); return }
        c.out = c.out + byteArrayOf((message.size ushr 8).toByte(), message.size.toByte()) + message
        flush(key, c)
    }

    private fun flush(key: Key, c: Conn) {
        while (true) {
            val offset = c.nxt - c.una
            val room = minOf(c.window - offset, c.out.size - offset, c.mss)
            if (room <= 0) break
            send(key, 53, c.nxt, c.rcvNxt, ACK or PSH, c.out, offset, room)
            c.nxt += room
            c.lastSent = clock()
        }
        // The app has closed its side and has everything it asked for: close ours.
        if (c.peerClosed && c.pending == 0 && !c.finSent && c.nxt - c.una == c.out.size) {
            c.finSent = true
            send(key, 53, c.nxt, c.rcvNxt, FIN or ACK)
            c.lastSent = clock()
        }
    }

    @Synchronized
    fun tick() {
        val now = clock()
        for (key in conns.filterValues { now - it.lastSeen > IDLE_MS }.keys) drop(key)
        for ((key, c) in conns.toMap()) {
            if (now - c.lastSent < RESEND_MS) continue
            if (c.nxt != c.una) { c.nxt = c.una; c.finSent = false; flush(key, c) }
            else if (c.finSent) { c.finSent = false; flush(key, c) }
        }
    }

    private fun drop(key: Key) {
        val c = conns.remove(key) ?: return
        send(key, 53, c.nxt, c.rcvNxt, RST or ACK)
    }

    private fun mssOption(b: ByteArray, from: Int, to: Int): Int {
        var i = from
        while (i < to) {
            when (u8(b, i)) {
                0 -> return 536
                1 -> i++
                else -> {
                    if (i + 1 >= to) return 536
                    val l = u8(b, i + 1)
                    if (l < 2 || i + l > to) return 536
                    if (u8(b, i) == 2 && l == 4) return u16(b, i + 2)
                    i += l
                }
            }
        }
        return 536
    }

    private fun send(key: Key, sport: Int, seq: Int, ack: Int, flags: Int, data: ByteArray = EMPTY, from: Int = 0, n: Int = 0) {
        val opt = if (flags and SYN != 0) 4 else 0
        val out = ByteArray(40 + opt + n)
        out[0] = 0x45
        p16(out, 2, out.size)
        p16(out, 6, 0x4000)                      // don't fragment
        out[8] = 64; out[9] = 6
        System.arraycopy(server, 0, out, 12, 4)
        p32(out, 16, key.ip)
        p16(out, 10, checksum(out, 0, 20, 0))
        p16(out, 20, sport); p16(out, 22, key.port)
        p32(out, 24, seq); p32(out, 28, ack)
        out[32] = ((20 + opt) / 4 shl 4).toByte()
        out[33] = flags.toByte()
        p16(out, 34, 65535)
        if (opt > 0) { out[40] = 2; out[41] = 4; p16(out, 42, MSS) }
        System.arraycopy(data, from, out, 40 + opt, n)
        val tcpLen = out.size - 20
        val pseudo = (u16(out, 12) + u16(out, 14) + u16(out, 16) + u16(out, 18) + 6 + tcpLen).toLong()
        p16(out, 36, checksum(out, 20, tcpLen, pseudo))
        emit(out)
    }

    companion object {
        private const val FIN = 1
        private const val SYN = 2
        private const val RST = 4
        private const val PSH = 8
        private const val ACK = 16
        const val MSS = 1460
        const val MAX_CONNECTIONS = 64
        const val MAX_PENDING = 16
        const val IDLE_MS = 15_000L
        const val RESEND_MS = 1_000L
        private val EMPTY = ByteArray(0)

        private fun u8(b: ByteArray, i: Int) = b[i].toInt() and 0xFF
        private fun u16(b: ByteArray, i: Int) = (u8(b, i) shl 8) or u8(b, i + 1)
        private fun i32(b: ByteArray, i: Int) = (u16(b, i) shl 16) or u16(b, i + 2)
        private fun p16(b: ByteArray, i: Int, v: Int) { b[i] = (v ushr 8).toByte(); b[i + 1] = v.toByte() }
        private fun p32(b: ByteArray, i: Int, v: Int) { p16(b, i, v ushr 16); p16(b, i + 2, v) }

        internal fun checksum(b: ByteArray, from: Int, n: Int, start: Long): Int {
            var sum = start
            var i = from
            while (i + 1 < from + n) { sum += u16(b, i); i += 2 }
            if (i < from + n) sum += u8(b, i) shl 8
            while (sum ushr 16 != 0L) sum = (sum and 0xFFFF) + (sum ushr 16)
            return (sum.inv() and 0xFFFF).toInt()
        }
    }
}
