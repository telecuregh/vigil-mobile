package app.vigil.security.vault.docs

import java.io.ByteArrayOutputStream

/** Puts JPEG pages into one PDF, as they are, without a file and without decoding them again. */
object PagePdf {
    class Jpeg(val width: Int, val height: Int, val colors: Int)

    /** Size and colors from a JPEG's own header. */
    fun look(b: ByteArray): Jpeg {
        require(b.size > 4 && b[0] == 0xFF.toByte() && b[1] == 0xD8.toByte()) { "Not a JPEG" }
        fun two(i: Int) = (b[i].toInt() and 255 shl 8) or (b[i + 1].toInt() and 255)
        var i = 2
        while (i + 9 < b.size) {
            if (b[i] != 0xFF.toByte()) { i++; continue }
            val m = b[i + 1].toInt() and 255
            when {
                m == 0xFF -> i++
                m in 0xC0..0xCF && m != 0xC4 && m != 0xC8 && m != 0xCC -> return Jpeg(two(i + 7), two(i + 5), b[i + 9].toInt() and 255)
                m == 0x01 || m in 0xD0..0xD8 -> i += 2
                else -> i += 2 + two(i + 2)
            }
        }
        throw IllegalArgumentException("Damaged JPEG")
    }

    fun write(pages: List<ByteArray>): ByteArray {
        require(pages.isNotEmpty())
        val out = Wiped(pages.sumOf { it.size } + 2048 + 512 * pages.size)
        val at = ArrayList<Int>()
        fun put(s: String) = out.write(s.toByteArray(Charsets.ISO_8859_1))
        fun obj(body: () -> Unit) { at += out.size(); put("${at.size} 0 obj\n"); body(); put("\nendobj\n") }
        put("%PDF-1.4\n%\u00e2\u00e3\u00cf\u00d3\n")
        obj { put("<< /Type /Catalog /Pages 2 0 R >>") }
        obj { put("<< /Type /Pages /Count ${pages.size} /Kids [${pages.indices.joinToString(" ") { "${3 + it * 3} 0 R" }}] >>") }
        for ((n, jpg) in pages.withIndex()) {
            val j = look(jpg)
            // The longer side is 11 inches, as on a letter page.
            val scale = 792.0 / maxOf(j.width, j.height)
            val w = "%.2f".format(java.util.Locale.US, j.width * scale); val h = "%.2f".format(java.util.Locale.US, j.height * scale)
            val draw = "q $w 0 0 $h 0 0 cm /P Do Q"
            obj { put("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 $w $h] /Resources << /XObject << /P ${5 + n * 3} 0 R >> >> /Contents ${4 + n * 3} 0 R >>") }
            obj { put("<< /Length ${draw.length} >>\nstream\n$draw\nendstream") }
            obj {
                put("<< /Type /XObject /Subtype /Image /Width ${j.width} /Height ${j.height} /ColorSpace /${if (j.colors == 1) "DeviceGray" else "DeviceRGB"} /BitsPerComponent 8 /Filter /DCTDecode /Length ${jpg.size} >>\nstream\n")
                out.write(jpg); put("\nendstream")
            }
        }
        val xref = out.size()
        put("xref\n0 ${at.size + 1}\n0000000000 65535 f \n"); at.forEach { put("%010d 00000 n \n".format(java.util.Locale.US, it)) }
        put("trailer\n<< /Size ${at.size + 1} /Root 1 0 R >>\nstartxref\n$xref\n%%EOF\n")
        return out.toByteArray().also { out.wipe() }
    }

    /** Overwrites what it held once it is no longer needed. */
    class Wiped(size: Int) : ByteArrayOutputStream(size) { fun wipe() { buf.fill(0); reset() } }

    // ---- Size --------------------------------------------------------------------------------------------------------------

    /** Below the 10 MB that one attached file may have in the vault and in sync, with room for the PDF around the pages. */
    const val MAX_BYTES = 9_500_000
    const val MAX_PAGES = 20
    /** Longest side in dots and JPEG quality, best first. The last one still fits 20 pages. */
    val STEPS = listOf(2200 to 85, 2000 to 72, 1700 to 60, 1400 to 48)
    /** The first step that can be worth trying for pages that take [bytes] at step [now], or null when they fit. */
    fun next(bytes: Long, now: Int): Int? = if (bytes <= MAX_BYTES || now >= STEPS.lastIndex) null else now + 1
}
