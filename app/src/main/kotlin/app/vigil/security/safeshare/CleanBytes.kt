package app.vigil.security.safeshare

import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream

/**
 * The bytes of the new files. A phone's own picture writer can add a color profile, a second picture for bright screens or other parts, so
 * everything that is not needed to show the picture is taken out here, and [leftovers] reads the finished file as a stranger would.
 * Only what is on a short list may stay; anything unknown counts as left over. Pure Kotlin.
 */
object CleanBytes {
    class Broken(message: String) : Exception(message)

    private fun u8(b: ByteArray, i: Int) = if (i in b.indices) b[i].toInt() and 255 else throw Broken("cut off")
    private fun u16(b: ByteArray, i: Int) = u8(b, i) shl 8 or u8(b, i + 1)
    private fun u32(b: ByteArray, i: Int) = u16(b, i).toLong() shl 16 or u16(b, i + 2).toLong()
    private fun ascii(b: ByteArray, i: Int, n: Int) = if (i < 0 || i + n > b.size) "" else String(b, i, n, Charsets.ISO_8859_1)

    // ── JPEG ──

    /** One part of a JPEG: its marker, where it starts, and where the next one starts. For the picture data itself [marker] is 0. */
    class Part(val marker: Int, val from: Int, val to: Int)

    fun jpegParts(b: ByteArray): List<Part> {
        if (b.size < 4 || u16(b, 0) != 0xFFD8) throw Broken("not a JPEG")
        val out = arrayListOf(Part(0xD8, 0, 2)); var i = 2
        while (true) {
            if (u8(b, i) != 0xFF) throw Broken("bad marker")
            val from = i; while (u8(b, i) == 0xFF) i++
            val m = u8(b, i++)
            if (m == 0xD9) { out += Part(m, from, i); return out }
            if (m == 0x01 || m in 0xD0..0xD7) { out += Part(m, from, i); continue }
            val len = u16(b, i); if (len < 2) throw Broken("bad length")
            val end = i + len; if (end > b.size) throw Broken("cut off")
            out += Part(m, from, end); i = end
            if (m == 0xDA) {
                while (!(u8(b, i) == 0xFF && u8(b, i + 1).let { it != 0 && it !in 0xD0..0xD7 && it != 0xFF })) i++
                out += Part(0, end, i)
            }
        }
    }

    /** What a JPEG needs to be drawn: tables, size, scans. The APP and comment parts and all bytes after the end go. */
    private fun needed(marker: Int) = marker == 0 || marker == 0xD8 || marker == 0xD9 || marker == 0xDA || marker == 0xDB || marker == 0xC4 || marker == 0xDD || marker in 0xC0..0xC2
    private val JFIF = byteArrayOf(-1, 0xE0.toByte(), 0, 16, 'J'.code.toByte(), 'F'.code.toByte(), 'I'.code.toByte(), 'F'.code.toByte(), 0, 1, 1, 0, 0, 1, 0, 1, 0, 0)

    fun cleanJpeg(b: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(b.size)
        jpegParts(b).forEach { p -> if (needed(p.marker)) { out.write(b, p.from, p.to - p.from); if (p.marker == 0xD8) out.write(JFIF) } }
        return out.toByteArray()
    }

    // ── PNG ──

    private val PNG = byteArrayOf(-119, 80, 78, 71, 13, 10, 26, 10)
    private fun isPng(b: ByteArray) = b.size > 8 && PNG.indices.all { b[it] == PNG[it] }
    private val PNG_NEEDED = setOf("IHDR", "PLTE", "tRNS", "IDAT", "IEND")

    /** Name, start and end of each PNG part. */
    fun pngParts(b: ByteArray): List<Triple<String, Int, Int>> {
        if (!isPng(b)) throw Broken("not a PNG")
        val out = ArrayList<Triple<String, Int, Int>>(); var i = 8
        while (true) { val n = u32(b, i); if (n > b.size - i - 12) throw Broken("cut off"); val name = ascii(b, i + 4, 4); val end = i + 12 + n.toInt()
            out += Triple(name, i, end); i = end; if (name == "IEND") return out }
    }

    fun cleanPng(b: ByteArray): ByteArray { val out = ByteArrayOutputStream(b.size); out.write(b, 0, 8); pngParts(b).forEach { if (it.first in PNG_NEEDED) out.write(b, it.second, it.third - it.second) }; return out.toByteArray() }

    /** Everything in the file besides the picture. Empty means that nothing else is in there. */
    fun leftovers(b: ByteArray): List<String> = try {
        if (isPng(b)) { val parts = pngParts(b); parts.map { it.first }.filter { it !in PNG_NEEDED } + if (parts.last().third < b.size) listOf("data after the end") else emptyList() }
        else { val parts = jpegParts(b)
            parts.filter { p -> !needed(p.marker) && !(p.marker == 0xE0 && p.to - p.from == JFIF.size && JFIF.indices.all { b[p.from + it] == JFIF[it] }) }.map { "part " + it.marker.toString(16) } +
                if (parts.last().to < b.size) listOf("data after the end") else emptyList() }
    } catch (e: Broken) { listOf("not readable: ${e.message}") }

    // ── PDF ──

    /**
     * Writes a PDF whose pages are pictures and nothing else: no text, title, author, dates, notes or attachments. Android's own PDF writer keeps
     * every page in memory until the end and adds its own details; this one needs the memory of one page.
     */
    class PdfWriter(private val out: OutputStream) {
        private var at = 0L
        private val places = ArrayList<Long>() // of object 3 and up; 1 and 2 are written last
        private fun put(s: String) = put(s.toByteArray(Charsets.ISO_8859_1))
        private fun put(b: ByteArray) { out.write(b); at += b.size }
        private fun num(v: Float) = String.format(java.util.Locale.US, "%.2f", v)
        init { put("%PDF-1.4\n") }
        /** [jpeg] must already be clean. [w] and [h]: its pixels; [pw] and [ph]: the size of the paper in points. */
        fun page(jpeg: ByteArray, w: Int, h: Int, pw: Float, ph: Float) {
            val n = 3 + places.size
            places += at; put("$n 0 obj\n<</Type /XObject /Subtype /Image /Width $w /Height $h /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${jpeg.size}>>\nstream\n"); put(jpeg); put("\nendstream\nendobj\n")
            val draw = "q ${num(pw)} 0 0 ${num(ph)} 0 0 cm /Im0 Do Q"
            places += at; put("${n + 1} 0 obj\n<</Length ${draw.length}>>\nstream\n$draw\nendstream\nendobj\n")
            places += at; put("${n + 2} 0 obj\n<</Type /Page /Parent 2 0 R /MediaBox [0 0 ${num(pw)} ${num(ph)}] /Resources <</XObject <</Im0 $n 0 R>>>> /Contents ${n + 1} 0 R>>\nendobj\n")
        }
        fun end() {
            val pages = places.size / 3
            val one = at; put("1 0 obj\n<</Type /Catalog /Pages 2 0 R>>\nendobj\n")
            val two = at; put("2 0 obj\n<</Type /Pages /Count $pages /Kids [${(0 until pages).joinToString(" ") { "${5 + it * 3} 0 R" }}]>>\nendobj\n")
            val table = at; val all = listOf(one, two) + places
            put("xref\n0 ${all.size + 1}\n0000000000 65535 f \n"); all.forEach { put(String.format(java.util.Locale.US, "%010d 00000 n \n", it)) }
            put("trailer\n<</Size ${all.size + 1} /Root 1 0 R>>\nstartxref\n$table\n%%EOF\n"); out.flush()
        }
    }

    private val PDF_NAMES = setOf("Type", "Catalog", "Pages", "Count", "Kids", "Page", "Parent", "MediaBox", "Resources", "XObject", "Im0", "Contents", "Length",
        "Subtype", "Image", "Width", "Height", "ColorSpace", "DeviceRGB", "BitsPerComponent", "Filter", "DCTDecode", "Size", "Root")

    /** The same check for a new PDF, read from start to end with one page in memory. [pages] is how many it must have. */
    fun pdfLeftovers(s: InputStream, pages: Int): List<String> {
        val left = LinkedHashSet<String>(); var pictures = 0; var ended = false; var first = true
        val line = StringBuilder(); var length = -1
        fun next(): String? { line.setLength(0); while (true) { val c = s.read(); if (c < 0) return if (line.isEmpty()) null else line.toString(); if (c == '\n'.code) return line.toString(); line.append(c.toChar()); if (line.length > 200_000) return line.toString() } }
        try {
            while (true) {
                val l = next() ?: break
                if (first) { if (!l.startsWith("%PDF-")) return listOf("not a PDF"); first = false; continue }
                if (ended) { left += "data after the end"; break }
                if (l == "%%EOF") { ended = true; continue }
                if (l == "stream") {
                    if (length !in 0..80_000_000) return listOf("not readable")
                    val b = ByteArray(length); var n = 0; while (n < b.size) { val k = s.read(b, n, b.size - n); if (k < 0) throw EOFException(); n += k }
                    if (length > 1 && u16(b, 0) == 0xFFD8) { pictures++; left += leftovers(b) }
                    else if (!Regex("q [\\d.]+ 0 0 [\\d.]+ 0 0 cm /Im0 Do Q").matches(String(b, Charsets.ISO_8859_1))) left += "unknown content"
                    length = -1; continue
                }
                Regex("/([A-Za-z0-9.#]+)").findAll(l).forEach { if (it.groupValues[1] !in PDF_NAMES) left += "/" + it.groupValues[1] }
                if ('(' in l || '%' in l) left += "text"
                Regex("/Length (\\d+)").find(l)?.let { length = it.groupValues[1].toIntOrNull() ?: -1 }
            }
        } catch (_: java.io.IOException) { left += "cut off" }
        if (!ended) left += "no end"
        if (pictures != pages) left += "$pictures of $pages pages"
        return left.toList()
    }
}

/** What an original file carries besides what you can see, read from its bytes. Place, time and phone come from the picture's EXIF part elsewhere. */
object HiddenParts {
    enum class Hidden(val words: String) {
        VIDEO("A short video from the moment of the photo"), THUMBNAIL("A small copy of the picture, which can still show what was cropped or covered later"),
        EDITS("Details written by an editing app"), COMMENT("A comment inside the file"), CAPTION("A caption, names or keywords"), MORE_PICTURES("A second picture for bright screens"),
        AUTHOR("The author's name"), TITLE("A title or subject"), PROGRAM("The program it was made with"), DATES("Dates it was made and changed"), FILES("Files attached inside it"),
        NOTES("Notes, comments or form fields"), SCRIPT("Small programs that can run"), OLDER("Earlier versions of the document"),
    }

    fun picture(b: ByteArray): Set<Hidden> {
        val out = LinkedHashSet<Hidden>()
        fun text(from: Int, to: Int, n: Int = 40) = String(b, from.coerceAtMost(b.size), (to - from).coerceIn(0, minOf(n, b.size - from.coerceAtMost(b.size))), Charsets.ISO_8859_1)
        try {
            if (b.size > 3 && b[0].toInt() == -1 && (b[1].toInt() and 255) == 0xD8) {
                val parts = CleanBytes.jpegParts(b)
                for (p in parts) { val s = text(p.from + 4, p.to)
                    when {
                        p.marker == 0xE1 && "ns.adobe.com/xap" in s || p.marker == 0xE1 && "ns.adobe.com/xmp" in s -> out += Hidden.EDITS
                        p.marker == 0xED -> out += Hidden.CAPTION
                        p.marker == 0xFE -> out += Hidden.COMMENT
                        p.marker == 0xE2 && s.startsWith("MPF") -> out += Hidden.MORE_PICTURES
                    } }
                val end = parts.last().to
                if (end < b.size - 16) { val tail = String(b, end, minOf(b.size - end, 4_000_000), Charsets.ISO_8859_1)
                    if ("ftyp" in tail || "MotionPhoto" in tail) out += Hidden.VIDEO }
            } else if (b.size > 8 && b[0].toInt() == -119) CleanBytes.pngParts(b).forEach { (n, from, to) -> if (n == "iTXt" || n == "tEXt" || n == "zTXt") out += if ("XML:com.adobe.xmp" in text(from + 8, to)) Hidden.EDITS else Hidden.COMMENT }
            else if (text(0, 4) == "RIFF" && text(8, 12) == "WEBP") { var i = 12
                while (i + 8 <= b.size) { if (text(i, i + 4) == "XMP ") out += Hidden.EDITS
                    val n = (b[i + 4].toLong() and 255) or (b[i + 5].toLong() and 255 shl 8) or (b[i + 6].toLong() and 255 shl 16) or (b[i + 7].toLong() and 255 shl 24); if (n > b.size) break; i += 8 + (n + (n and 1)).toInt() } }
        } catch (_: CleanBytes.Broken) { /* A damaged file still opens in many viewers; nothing is claimed about it. */ }
        return out
    }

    /** Only what lies open in the file. Newer PDFs pack these parts, so nothing found is never shown as "nothing there". */
    fun pdf(file: String): Set<Hidden> {
        val out = LinkedHashSet<Hidden>()
        // Packed data can hold any letters by chance, so only what stands between it counts.
        val head = buildString { var i = 0
            while (true) { val s = file.indexOf("stream", i); if (s < 0) { append(file, i, file.length); break }
                if (file.startsWith("end", s - 3)) { i = s + 6; continue }
                append(file, i, s); val e = file.indexOf("endstream", s); if (e < 0) break; i = e + 9 } }
        fun has(vararg k: String) = k.any { Regex("/$it(?![A-Za-z])").containsMatchIn(head) }
        if (Regex("/Author\\s*[(<]\\s*[^)>\\s]").containsMatchIn(head) || "<dc:creator" in head) out += Hidden.AUTHOR
        if (Regex("/(?:Title|Subject|Keywords)\\s*[(<]\\s*[^)>\\s]").containsMatchIn(head)) out += Hidden.TITLE
        if (has("Producer", "Creator")) out += Hidden.PROGRAM
        if (has("CreationDate", "ModDate")) out += Hidden.DATES
        if (has("EmbeddedFile", "EmbeddedFiles", "Filespec")) out += Hidden.FILES
        if (has("Annots", "AcroForm")) out += Hidden.NOTES
        if (has("JavaScript", "JS")) out += Hidden.SCRIPT
        if (Regex("%%EOF").findAll(head).count() > 1 && !has("Linearized")) out += Hidden.OLDER
        return out
    }
}

/** Which shared files may be opened. */
object SafeSource {
    /** Only another app's content provider: never a file path, and never one of Vigil's own providers, whose files an app must not get at through Vigil. */
    fun allowed(scheme: String?, authority: String?, ownPackage: String): Boolean {
        if (scheme != "content" || authority.isNullOrBlank()) return false
        val a = authority.substringAfterLast('@').lowercase(); val own = ownPackage.lowercase()
        return a != own && !a.startsWith("$own.")
    }
}
