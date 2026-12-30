package app.vigil.security.vpnguard

/**
 * Minimal, deliberately narrow IPv4/UDP (de)serialization for LocalVpnService. Only handles plain
 * IPv4 packets with no options (20-byte header) carrying UDP (protocol 17) — exactly what a DNS
 * query/response looks like, which is the only traffic this guard's routes ever deliver to it.
 * Anything else (IPv6, IP options, TCP, fragmented packets) is rejected by parse() returning null,
 * and the caller drops it — never crashes trying to force-interpret a shape it doesn't recognize.
 */
data class Ipv4UdpPacket(val srcIp: String, val destIp: String, val srcPort: Int, val destPort: Int, val payload: ByteArray) {
    companion object {
        fun parse(buf: ByteArray, len: Int): Ipv4UdpPacket? {
            if (len < 28) return null // 20 (IPv4, no options) + 8 (UDP) minimum
            val version = (buf[0].toInt() and 0xF0) ushr 4
            val ihl = (buf[0].toInt() and 0x0F) * 4
            if (version != 4 || ihl != 20) return null // reject anything with IP options — out of scope
            val total = u16(buf, 2)
            if (total > len || total < 28) return null // cut short, or the lengths don't add up
            if (u16(buf, 6) and 0x3FFF != 0) return null // a fragment: only part of a message
            val protocol = buf[9].toInt() and 0xFF
            if (protocol != 17) return null // UDP only
            val srcIp = "${u8(buf[12])}.${u8(buf[13])}.${u8(buf[14])}.${u8(buf[15])}"
            val destIp = "${u8(buf[16])}.${u8(buf[17])}.${u8(buf[18])}.${u8(buf[19])}"
            val udpOffset = ihl
            val srcPort = u16(buf, udpOffset)
            val destPort = u16(buf, udpOffset + 2)
            val udpLen = u16(buf, udpOffset + 4)
            val payloadOffset = udpOffset + 8
            val payloadLen = udpLen - 8
            if (payloadLen < 0 || payloadOffset + payloadLen > total) return null
            return Ipv4UdpPacket(srcIp, destIp, srcPort, destPort, buf.copyOfRange(payloadOffset, payloadOffset + payloadLen))
        }

        /** Builds the response packet: swapped src/dest (the real DNS server is now the source), UDP
         *  checksum left at 0 ("not computed", valid for IPv4 per RFC 768) so only the mandatory IPv4
         *  header checksum needs to be correct. */
        fun buildResponse(request: Ipv4UdpPacket, dnsResponse: ByteArray): ByteArray {
            val udpLen = 8 + dnsResponse.size
            val totalLen = 20 + udpLen
            val out = ByteArray(totalLen)
            out[0] = 0x45 // version 4, IHL 5 (20 bytes, no options)
            out[1] = 0
            putU16(out, 2, totalLen)
            putU16(out, 4, 0) // identification
            putU16(out, 6, 0) // flags/fragment offset
            out[8] = 64 // TTL
            out[9] = 17 // UDP
            putU16(out, 10, 0) // checksum placeholder
            putIp(out, 12, request.destIp) // swapped: the DNS server is the source now
            putIp(out, 16, request.srcIp)
            val checksum = ipv4HeaderChecksum(out)
            putU16(out, 10, checksum)

            putU16(out, 20, 53) // UDP src port
            putU16(out, 22, request.srcPort) // UDP dest port = original requester's port
            putU16(out, 24, udpLen)
            putU16(out, 26, 0) // UDP checksum: 0 = not computed (valid for IPv4)
            System.arraycopy(dnsResponse, 0, out, 28, dnsResponse.size)
            return out
        }

        private fun u8(b: Byte) = b.toInt() and 0xFF
        private fun u16(buf: ByteArray, off: Int) = ((buf[off].toInt() and 0xFF) shl 8) or (buf[off + 1].toInt() and 0xFF)
        private fun putU16(buf: ByteArray, off: Int, v: Int) { buf[off] = ((v ushr 8) and 0xFF).toByte(); buf[off + 1] = (v and 0xFF).toByte() }
        private fun putIp(buf: ByteArray, off: Int, dotted: String) { dotted.split(".").map { it.toInt() }.forEachIndexed { i, b -> buf[off + i] = b.toByte() } }

        /** Standard one's-complement-of-sum-of-16-bit-words checksum, computed with the checksum field itself zeroed. */
        private fun ipv4HeaderChecksum(header: ByteArray): Int {
            var sum = 0L
            for (i in 0 until 20 step 2) sum += u16(header, i).toLong()
            while (sum shr 16 != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
            return (sum.inv() and 0xFFFF).toInt()
        }
    }
}
