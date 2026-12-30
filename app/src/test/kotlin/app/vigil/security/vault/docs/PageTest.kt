package app.vigil.security.vault.docs

import org.junit.Assert.*
import org.junit.Test
import java.util.Random
import kotlin.math.abs
import kotlin.math.hypot

class PageTest {
    private val tilted = Corners(listOf(Pt(0.2f, 0.15f), Pt(0.85f, 0.2f), Pt(0.8f, 0.9f), Pt(0.12f, 0.8f)))

    @Test fun cornersLandOnThePagesCorners() {
        val m = PageShape.map(tilted, 3000, 2000, 1600, 1100)!!
        val want = listOf(Pt(0f, 0f), Pt(1600f, 0f), Pt(1600f, 1100f), Pt(0f, 1100f))
        tilted.points.zip(want).forEach { (c, w) -> val p = PageShape.apply(m, c.x * 3000, c.y * 2000); assertEquals(w.x, p.x, 0.5f); assertEquals(w.y, p.y, 0.5f) }
        // Straight lines stay straight: the crossing of the diagonals goes to the middle.
        val (a, b, c, d) = tilted.points; val t = ((b.x - a.x) * (b.y - d.y) - (b.y - a.y) * (b.x - d.x)) / ((c.x - a.x) * (b.y - d.y) - (c.y - a.y) * (b.x - d.x))
        val mid = PageShape.apply(m, (a.x + t * (c.x - a.x)) * 3000, (a.y + t * (c.y - a.y)) * 2000); assertEquals(800f, mid.x, 1f); assertEquals(550f, mid.y, 1f)
    }
    @Test fun wholePictureIsLeftAlone() { val m = PageShape.map(Corners.WHOLE, 400, 300, 400, 300)!!; val p = PageShape.apply(m, 123f, 45f); assertEquals(123f, p.x, 0.01f); assertEquals(45f, p.y, 0.01f) }
    @Test fun size() {
        assertEquals(400 to 300, PageShape.size(Corners.WHOLE, 400, 300, 2200)); assertEquals(2200 to 1650, PageShape.size(Corners.WHOLE, 4000, 3000, 2200))
        assertEquals("a quarter turn swaps the sides", 300 to 400, PageShape.size(Corners.WHOLE.turned(), 400, 300, 2200)); assertEquals(tilted, tilted.turned().turned().turned().turned())
    }
    @Test fun impossibleCorners() {
        assertNull("folded over", tilted.with(0, Pt(0.95f, 0.95f))); assertNull(tilted.with(1, Pt(0.2f, 0.151f))); assertNotNull(tilted.with(0, Pt(-1f, -1f)))
        assertFalse(Corners(List(4) { Pt(0.5f, 0.5f) }).usable); assertNull(PageShape.map(Corners(List(4) { Pt(0.5f, 0.5f) }), 100, 100, 10, 10)); assertTrue(Corners.WHOLE.usable)
    }
    @Test fun orderOfCorners() { val p = tilted.points; assertEquals(tilted, EdgeGuess.ordered(listOf(p[2], p[0], p[3], p[1]))) }

    // ---- Edges ------------------------------------------------------------------------------------------------------------------

    private fun inside(c: Corners, x: Float, y: Float) = (0..3).all { i -> val a = c.points[i]; val b = c.points[(i + 1) % 4]; (b.x - a.x) * (y - a.y) - (b.y - a.y) * (x - a.x) >= 0 }
    private fun scene(c: Corners?, w: Int, h: Int, page: Int, table: Int, noise: Int, print: Boolean): IntArray { val r = Random(7)
        return IntArray(w * h) { i -> val x = i % w; val y = i / w; val fx = x / (w - 1f); val fy = y / (h - 1f)
            var v = if (c != null && inside(c, fx, fy)) { if (print && y % 9 in 0..1 && fx in 0.35f..0.65f && fy in 0.35f..0.65f && x % 5 != 0) 60 else page } else table + (30 * fx).toInt()
            v += if (noise > 0) r.nextInt(2 * noise + 1) - noise else 0; v.coerceIn(0, 255) } }
    private fun near(want: Corners, got: Corners?) { assertNotNull(got); want.points.zip(got!!.points).forEach { (a, b) -> assertTrue("$a and $b", hypot(a.x - b.x, a.y - b.y) < 0.03f) } }

    @Test fun findsAPageOnATable() {
        near(tilted, EdgeGuess.find(scene(tilted, 200, 150, 220, 70, 0, true), 200, 150)); near(tilted, EdgeGuess.find(scene(tilted, 150, 200, 225, 90, 12, true), 150, 200))
        val dark = Corners(listOf(Pt(0.25f, 0.3f), Pt(0.75f, 0.28f), Pt(0.77f, 0.7f), Pt(0.24f, 0.72f))); near(dark, EdgeGuess.find(scene(dark, 200, 150, 60, 170, 6, false), 200, 150))
    }
    @Test fun saysNothingWithoutAPage() {
        assertNull(EdgeGuess.find(scene(null, 200, 150, 0, 120, 0, false), 200, 150)); assertNull(EdgeGuess.find(scene(null, 200, 150, 0, 120, 25, false), 200, 150)); assertNull(EdgeGuess.find(IntArray(100), 10, 10))
        val r = Random(3); assertNull(EdgeGuess.find(IntArray(200 * 150) { r.nextInt(256) }, 200, 150))
    }

    // ---- Clearer ----------------------------------------------------------------------------------------------------------------

    @Test fun shadowBecomesWhiteAndPrintStaysDark() {
        val w = 300; val h = 200
        fun row(y: Int) = IntArray(w) { x -> val light = 1f - 0.5f * x / w; val v = ((if (y % 12 < 2 && x % 4 != 0) 50 else 230) * light).toInt(); (255 shl 24) or (v shl 16) or (v shl 8) or v }
        val c = ClearPage(w, h); for (y in 0 until h) c.measure(row(y), y)
        for (y in 0 until h) { val r = row(y); c.clear(r, y); for (x in 0 until w) { val v = r[x] and 255; if (y % 12 < 2 && x % 4 != 0) assertTrue("print at $x,$y is $v", v < 90) else assertTrue("paper at $x,$y is $v", v > 215) } }
    }

    // ---- PDF --------------------------------------------------------------------------------------------------------------------

    /** The parts of a JPEG that say how large it is, and some filling. */
    private fun jpeg(w: Int, h: Int, colors: Int, body: Int = 50) = byteArrayOf(-1, 0xD8.toByte(), -1, 0xE0.toByte(), 0, 4, 1, 2, -1, 0xC0.toByte(), 0, 8 , 8, (h shr 8).toByte(), h.toByte(), (w shr 8).toByte(), w.toByte(), colors.toByte()) + ByteArray(body) { (it * 7).toByte() } + byteArrayOf(-1, 0xD9.toByte())

    @Test fun jpegHeader() { val j = PagePdf.look(jpeg(1700, 2200, 3)); assertEquals(listOf(1700, 2200, 3), listOf(j.width, j.height, j.colors)); assertThrows(IllegalArgumentException::class.java) { PagePdf.look(ByteArray(20)) } }
    @Test fun pdfIsWellFormed() {
        val pages = listOf(jpeg(1700, 2200, 3), jpeg(800, 600, 1, 90), jpeg(2200, 1400, 3)); val pdf = PagePdf.write(pages); val s = String(pdf, Charsets.ISO_8859_1)
        assertTrue(s.startsWith("%PDF-1.4")); assertTrue(s.endsWith("%%EOF\n")); assertTrue("/Count 3 /Kids [3 0 R 6 0 R 9 0 R]" in s)
        val table = s.substringAfterLast("startxref\n").substringBefore("\n").toInt(); assertTrue(s.startsWith("xref\n0 12\n", table))
        val rows = s.substring(table).lines().drop(3).takeWhile { it.endsWith(" n ") }; assertEquals(11, rows.size); rows.forEachIndexed { i, r -> assertEquals(20, r.length + 1); assertTrue(s.startsWith("${i + 1} 0 obj\n", r.take(10).toInt())) }
        pages.forEach { p -> val raw = String(p, Charsets.ISO_8859_1); assertTrue("/Length ${p.size} >>\nstream\n$raw\nendstream" in s) }
        assertTrue("/MediaBox [0 0 612.00 792.00]" in s); assertTrue("/DeviceGray" in s)
    }
    @Test fun sizesStayBelowTheVaultsLimit() {
        assertNull(PagePdf.next(PagePdf.MAX_BYTES.toLong(), 0)); assertEquals(1, PagePdf.next(PagePdf.MAX_BYTES + 1L, 0)); assertNull(PagePdf.next(Long.MAX_VALUE, PagePdf.STEPS.lastIndex)); assertTrue(PagePdf.MAX_BYTES + 100_000 < 10 * 1024 * 1024)
        assertTrue(PagePdf.STEPS.zipWithNext().all { (a, b) -> a.first > b.first && a.second > b.second }); assertTrue(abs(PagePdf.STEPS[0].first - 2200) == 0)
    }
}
