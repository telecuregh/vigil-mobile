package app.vigil.security.safeshare

import com.google.zxing.BarcodeFormat
import com.google.zxing.MultiFormatWriter
import com.google.zxing.common.BitMatrix
import org.junit.Assert.*
import org.junit.Test

class CodeFinderTest {
    private class Sheet(val w: Int = 900, val h: Int = 1100) {
        val px = ByteArray(w * h) { -1 }
        /** Draws a real code and gives back the frame of its black part. */
        fun put(text: String, f: BarcodeFormat, x: Int, y: Int, cw: Int, ch: Int, turned: Boolean = false): Area {
            val m: BitMatrix = MultiFormatWriter().encode(text, f, cw, ch); var a: Area? = null
            for (j in 0 until m.height) for (i in 0 until m.width) if (m.get(i, j)) { val (dx, dy) = if (turned) (m.height - 1 - j) to i else i to j
                px[(y + dy) * w + x + dx] = 0; val c = Area(x + dx + 0f, y + dy + 0f, x + dx + 1f, y + dy + 1f); a = a?.plus(c) ?: c }
            return a!!
        }
        fun find() = CodeFinder.find(CodeFinder.Gray(px.copyOf(), w, h))
    }
    private fun covers(all: List<CodeSpot>, text: String, a: Area) { val c = all.firstOrNull { it.text == text }; assertNotNull("$text not found in $all", c)
        val b = c!!.area; assertTrue("$b does not hold $a", b.left <= a.left + 1 && b.top <= a.top + 1 && b.right >= a.right - 1 && b.bottom >= a.bottom - 1); assertTrue("$b is far too big for $a", b.size < 4 * a.size) }

    @Test fun wholeCodesAreFramed() {
        val s = Sheet(); val qr = s.put("https://example.com/t?id=1", BarcodeFormat.QR_CODE, 50, 50, 240, 240); val two = s.put("WIFI:T:WPA;S:Home;P:secret;;", BarcodeFormat.QR_CODE, 600, 60, 200, 200)
        val bar = s.put("TICKET-00417", BarcodeFormat.CODE_128, 100, 500, 420, 120); val pdf = s.put("M1DOE/JANE            EABC123 BOSJFKAA 0123", BarcodeFormat.PDF_417, 100, 800, 500, 180)
        val f = s.find(); covers(f, "https://example.com/t?id=1", qr); covers(f, "WIFI:T:WPA;S:Home;P:secret;;", two); covers(f, "TICKET-00417", bar); covers(f, "M1DOE/JANE            EABC123 BOSJFKAA 0123", pdf)
        // Painted over with these frames, nothing reads any more.
        val g = CodeFinder.Gray(s.px.copyOf(), s.w, s.h); f.forEach { g.white(it.area) }; assertEquals(emptyList<CodeSpot>(), CodeFinder.find(g))
    }
    @Test fun aBarcodeOnItsSide() { val s = Sheet(); val a = s.put("TICKET-00417", BarcodeFormat.CODE_128, 300, 200, 420, 120, true); covers(s.find(), "TICKET-00417", a) }
    @Test fun storeBarcodesAreMarked() { val s = Sheet(); s.put("036000291452", BarcodeFormat.UPC_A, 100, 100, 300, 120); assertTrue(s.find().single().product) }
    @Test fun anEmptyPageHasNone() { assertEquals(emptyList<CodeSpot>(), Sheet(300, 300).find()); assertEquals(emptyList<CodeSpot>(), Sheet(20, 20).find()) }
}
