package app.vigil.security.vpnguard

/**
 * The parts of the DNS message format Network Guard needs, on plain bytes so it can be tested without a phone.
 *
 * Unlike [DnsQuery], which only accepts ordinary website names, this reads any valid question. A lookup with an unusual
 * name (a printer called "My Printer", for example) must be passed on, not dropped, or that feature breaks.
 */
object DnsWire {
    const val NOERROR = 0
    const val FORMERR = 1
    const val SERVFAIL = 2
    const val NXDOMAIN = 3
    const val NOTIMP = 4
    const val REFUSED = 5

    private const val HEADER = 12
    /** Largest answer sent back in one packet through the guard's 1500-byte tunnel, with room for the headers. */
    const val MAX_UDP = 1452

    /** The one question of a lookup. [end] is the index just past it in the message. */
    data class Question(val name: String, val type: Int, val qclass: Int, val end: Int)

    /**
     * The question of a standard one-question lookup, or null. The name comes back in lower case without a final dot.
     * Bytes that aren't plain text, and dots inside a label, are written as \DDD, so they can never look like another site.
     */
    fun question(msg: ByteArray): Question? {
        if (msg.size < HEADER || u8(msg, 2) and 0xF8 != 0 || u16(msg, 4) != 1) return null   // must be a query, opcode 0
        return questionAt(msg)
    }

    private fun questionAt(msg: ByteArray): Question? {
        val sb = StringBuilder()
        var i = HEADER
        while (true) {
            if (i >= msg.size) return null
            val l = u8(msg, i)
            if (l == 0) { i++; break }
            if (l > 63 || i + l >= msg.size || i + 1 + l - HEADER > 254) return null
            if (sb.isNotEmpty()) sb.append('.')
            for (j in i + 1..i + l) {
                val c = u8(msg, j)
                if (c in 33..126 && c != '.'.code && c != '\\'.code) sb.append(c.toChar().lowercaseChar())
                else sb.append('\\').append(c.toString().padStart(3, '0'))
            }
            i += 1 + l
        }
        if (i + 4 > msg.size) return null
        return Question(sb.toString(), u16(msg, i), u16(msg, i + 2), i + 4)
    }

    /** An answer without records: [rcode] and the question, same transaction id. Null if [query] isn't a question. */
    fun reply(query: ByteArray, rcode: Int): ByteArray? {
        val q = question(query) ?: return null
        return header(query, q.end, rcode, truncated = false)
    }

    /**
     * What to say to a message that isn't a lookup the guard understands: a plain error, so the app doesn't sit waiting.
     * Null for something that isn't a DNS request at all (too short, or itself an answer): never reply to those.
     */
    fun rejectMalformed(msg: ByteArray): ByteArray? {
        if (msg.size < HEADER || u8(msg, 2) and 0x80 != 0) return null
        return header(msg, HEADER, if (u8(msg, 2) and 0x78 != 0) NOTIMP else FORMERR, truncated = false).also { it[5] = 0 }
    }

    private fun header(query: ByteArray, end: Int, rcode: Int, truncated: Boolean): ByteArray {
        val out = query.copyOf(end)
        out[2] = (0x80 or (u8(query, 2) and 0x79) or (if (truncated) 2 else 0)).toByte()   // QR, opcode and RD echoed
        out[3] = (0x80 or (rcode and 0x0F)).toByte()                                       // RA
        out[4] = 0; out[5] = 1
        for (i in 6..11) out[i] = 0
        return out
    }

    /** True if [answer] really answers [query]: same id and same question. Anything else on the socket is ignored. */
    fun answers(query: ByteArray, answer: ByteArray): Boolean {
        if (answer.size < HEADER || query.size < HEADER) return false
        if (query[0] != answer[0] || query[1] != answer[1] || u8(answer, 2) and 0x80 == 0) return false
        val q = question(query) ?: return false
        // A server that refuses or can't read a lookup may leave the question out.
        if (u16(answer, 4) == 0) return rcode(answer) != NOERROR && rcode(answer) != NXDOMAIN
        if (u16(answer, 4) != 1) return false
        val a = questionAt(answer) ?: return false
        return a.name == q.name && a.type == q.type && a.qclass == q.qclass
    }

    fun rcode(msg: ByteArray): Int = if (msg.size < 4) SERVFAIL else u8(msg, 3) and 0x0F
    fun isTruncated(msg: ByteArray): Boolean = msg.size >= 4 && u8(msg, 2) and 0x02 != 0

    /** [answer] with the transaction id of [query]. */
    fun withIdOf(query: ByteArray, answer: ByteArray): ByteArray = answer.copyOf().also { it[0] = query[0]; it[1] = query[1] }

    /** How large an answer the app said it can take in one packet: 512 bytes unless its lookup carries an EDNS record. */
    fun udpLimit(query: ByteArray): Int {
        val q = question(query) ?: return 512
        var i = q.end
        val records = u16(query, 6) + u16(query, 8) + u16(query, 10)
        for (n in 0 until minOf(records, 16)) {
            i = skipName(query, i) ?: return 512
            if (i + 10 > query.size) return 512
            if (u16(query, i) == 41) return u16(query, i + 2).coerceIn(512, MAX_UDP)
            i += 10 + u16(query, i + 8)
        }
        return 512
    }

    private fun skipName(m: ByteArray, from: Int): Int? {
        var i = from
        while (i < m.size) {
            val l = u8(m, i)
            if (l == 0) return i + 1
            if (l and 0xC0 == 0xC0) return i + 2
            if (l > 63) return null
            i += 1 + l
        }
        return null
    }

    /**
     * [answer] as it can be sent in one packet. If it is too big for the app, an empty answer marked "truncated" goes out
     * instead, which tells the app to ask again over TCP, where there is no limit.
     */
    fun fitUdp(query: ByteArray, answer: ByteArray): ByteArray {
        if (answer.size <= udpLimit(query)) return answer
        val q = question(query) ?: return answer.copyOf(HEADER)
        return header(query, q.end, rcode(answer), truncated = true)
    }

    private fun u8(b: ByteArray, i: Int) = b[i].toInt() and 0xFF
    private fun u16(b: ByteArray, i: Int) = (u8(b, i) shl 8) or u8(b, i + 1)
}

/** Names Network Guard answers itself and never passes on. */
object LocalNames {
    /**
     * The answer code for a name that has a fixed meaning between a phone and its DNS server, or null for all others.
     *  - "resolver.arpa" asks the server where its encrypted version is (RFC 9462). A forwarder must not pass it on: the
     *    phone would then go straight to that server, around the guard. "No data" is the answer the standard gives.
     *  - "use-application-dns.net" is how Firefox asks whether the network filters DNS. "No such name" tells it to keep
     *    using the phone's DNS unless the person chose otherwise.
     */
    fun rcodeFor(name: String): Int? = when {
        name == "resolver.arpa" || name.endsWith(".resolver.arpa") -> DnsWire.NOERROR
        name == "use-application-dns.net" -> DnsWire.NXDOMAIN
        else -> null
    }
}
