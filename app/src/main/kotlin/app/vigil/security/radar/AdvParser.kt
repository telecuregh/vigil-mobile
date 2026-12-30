package app.vigil.security.radar

/** The parts of a Bluetooth LE advertisement (plus scan response) that say what a device is. */
class Adv(
    val name: String?,
    /** Company ID -> manufacturer data after the 2-byte ID. */
    val manufacturer: Map<Int, ByteArray>,
    /** 16-bit service UUIDs, including 128-bit ones built on the Bluetooth base UUID. */
    val services: Set<Int>,
    /** 16-bit service UUID -> its service data. */
    val serviceData: Map<Int, ByteArray>,
    /** GAP appearance (category << 6 | subcategory), when the device announces one. */
    val appearance: Int?,
)

/** Reads raw advertising data (length, type, value records). Pure Kotlin so it is unit-tested with real captures. */
object AdvParser {
    // Bluetooth base UUID 0000xxxx-0000-1000-8000-00805F9B34FB, as the 12 trailing bytes appear over the air (little-endian).
    private val BASE_LE = byteArrayOf(0xFB.toByte(), 0x34, 0x9B.toByte(), 0x5F, 0x80.toByte(), 0x00, 0x00, 0x80.toByte(), 0x00, 0x10, 0x00, 0x00)

    fun parse(raw: ByteArray?): Adv {
        var name: String? = null
        var shortName: String? = null
        val mfr = LinkedHashMap<Int, ByteArray>()
        val svc = LinkedHashSet<Int>()
        val sd = LinkedHashMap<Int, ByteArray>()
        var appearance: Int? = null
        if (raw != null) {
            var i = 0
            while (i < raw.size) {
                val len = raw[i].toInt() and 0xFF
                if (len == 0 || i + len >= raw.size) break
                val type = raw[i + 1].toInt() and 0xFF
                val data = raw.copyOfRange(i + 2, i + 1 + len)
                when (type) {
                    0x02, 0x03 -> for (k in 0 until data.size / 2) svc += le16(data, k * 2)
                    0x06, 0x07 -> for (k in 0 until data.size / 16) uuid128To16(data, k * 16)?.let { svc += it }
                    0x08 -> shortName = text(data)
                    0x09 -> name = text(data)
                    0x16 -> if (data.size >= 2) { val u = le16(data, 0); if (u !in sd) sd[u] = data.copyOfRange(2, data.size); svc += u }
                    0x19 -> if (data.size >= 2) appearance = le16(data, 0)
                    0xFF -> if (data.size >= 2) { val c = le16(data, 0); if (c !in mfr) mfr[c] = data.copyOfRange(2, data.size) }
                }
                i += len + 1
            }
        }
        return Adv(name ?: shortName, mfr, svc, sd, appearance)
    }

    private fun le16(d: ByteArray, at: Int) = (d[at].toInt() and 0xFF) or ((d[at + 1].toInt() and 0xFF) shl 8)

    private fun uuid128To16(d: ByteArray, at: Int): Int? {
        for (k in 0 until 12) if (d[at + k] != BASE_LE[k]) return null
        if (d[at + 14] != 0.toByte() || d[at + 15] != 0.toByte()) return null
        return le16(d, at + 12)
    }

    /** A usable name: printable, trimmed, not empty. Some devices pad names with zeros. */
    private fun text(d: ByteArray): String? =
        String(d, Charsets.UTF_8).trimEnd('\u0000').trim().takeIf { s -> s.isNotEmpty() && s.none { it.isISOControl() } }
}
