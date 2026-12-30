package app.vigil.security.vpnguard

/** Reads just the question name out of a raw DNS message — enough to know what domain is being
 *  looked up, nothing more. Returns null on anything it doesn't recognize rather than guessing. */
object DnsQuery {
    fun extractQuestionName(msg: ByteArray): String? {
        questionNameEnd(msg) ?: return null
        val sb = StringBuilder()
        var i = 12 // DNS header is always 12 bytes
        while (i < msg.size) {
            val labelLen = msg[i].toInt() and 0xFF
            if (labelLen == 0) return sb.toString().ifBlank { null }
            if (labelLen and 0xC0 != 0) return null // compression pointer / extended label in a question name — bail rather than misparse
            i++
            if (i + labelLen > msg.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(msg, i, labelLen, Charsets.US_ASCII))
            i += labelLen
        }
        return null
    }

    /**
     * Builds the NXDOMAIN answer for a query we refuse to resolve: same transaction id and question section,
     * QR/RA set, RCODE 3, no answer records. Returns null if the query is not a well-formed single-question query.
     */
    fun buildNxdomain(query: ByteArray): ByteArray? {
        val questionEnd = (questionNameEnd(query) ?: return null) + 4
        val out = query.copyOfRange(0, questionEnd)
        val rd = out[2].toInt() and 0x01
        out[2] = (0x80 or rd).toByte()       // QR=1, opcode 0, AA=0, TC=0, RD echoed
        out[3] = 0x83.toByte()               // RA=1, RCODE=3 (NXDOMAIN)
        out[6] = 0; out[7] = 0               // ANCOUNT
        out[8] = 0; out[9] = 0               // NSCOUNT
        out[10] = 0; out[11] = 0             // ARCOUNT
        return out
    }

    /** QTYPE of the single question (1 = A, 28 = AAAA, 65 = HTTPS ...), or null if the query is not a plain one-question query. */
    fun questionType(query: ByteArray): Int? {
        val end = questionNameEnd(query) ?: return null
        if (end + 4 > query.size) return null
        return ((query[end].toInt() and 0xFF) shl 8) or (query[end + 1].toInt() and 0xFF)
    }

    /** Index just past the question name's root label, or null for anything unusual (compression, several questions). */
    private fun questionNameEnd(query: ByteArray): Int? {
        if (query.size < 17 || (query[2].toInt() and 0xFA) != 0) return null
        val qdCount = ((query[4].toInt() and 0xFF) shl 8) or (query[5].toInt() and 0xFF)
        if (qdCount != 1) return null
        var i = 12
        while (i < query.size) {
            val l = query[i].toInt() and 0xFF
            if (l == 0) return (i + 1).takeIf { i > 12 && i - 12 < 255 && i + 5 <= query.size }
            if (l > 63 || i + l >= query.size) return null
            for (j in i + 1..i + l) {
                if (query[j].toInt() !in 33..126 || query[j].toInt() == 46) return null
            }
            i += 1 + l
        }
        return null
    }

    /**
     * A NOERROR answer to [query] with one record per address in [addrs] (all of type [qtype]; an empty list gives an
     * empty answer). Same transaction id and question; TTL 300 s, so a change of settings takes effect within minutes.
     */
    fun buildAnswer(query: ByteArray, qtype: Int, addrs: List<java.net.InetAddress>): ByteArray? {
        val end = questionNameEnd(query) ?: return null
        val questionEnd = end + 4
        if (questionType(query) != qtype || query[end + 2].toInt() != 0 || query[end + 3].toInt() != 1) return null
        val records = addrs.filter { (qtype == 1 && it.address.size == 4) || (qtype == 28 && it.address.size == 16) }
        val out = java.io.ByteArrayOutputStream()
        val head = query.copyOfRange(0, questionEnd)
        val rd = head[2].toInt() and 0x01
        head[2] = (0x80 or rd).toByte()          // QR=1, opcode 0, RD echoed
        head[3] = 0x80.toByte()                  // RA=1, RCODE=0
        if (records.size > 65535) return null
        head[6] = (records.size ushr 8).toByte(); head[7] = records.size.toByte()
        head[8] = 0; head[9] = 0; head[10] = 0; head[11] = 0
        out.write(head)
        for (a in records) {
            val b = a.address
            out.write(byteArrayOf(0xC0.toByte(), 0x0C,                       // name: pointer to the question
                (qtype shr 8).toByte(), qtype.toByte(), 0, 1,                // type, class IN
                0, 0, 0x01, 0x2C,                                            // TTL 300
                0, b.size.toByte()))
            out.write(b)
        }
        return out.toByteArray()
    }
}
