package app.vigil.security.safeshare

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.MultiFormatReader
import com.google.zxing.ReaderException
import com.google.zxing.Result
import com.google.zxing.common.HybridBinarizer
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min

/**
 * Finds QR codes and barcodes with their place on the page. The decoder names only a few points of a code, so each find is grown to the
 * whole code, painted white and looked for again until nothing reads any more. No Android in here.
 */
internal object CodeFinder {
    /** Gray values of a page, one byte a pixel. [px] is changed while looking. */
    class Gray(val px: ByteArray, val w: Int, val h: Int) {
        fun at(x: Int, y: Int) = px[y * w + x].toInt() and 255
        fun turned(): Gray { val o = ByteArray(px.size); for (y in 0 until h) for (x in 0 until w) o[(w - 1 - x) * h + y] = px[y * w + x]; return Gray(o, h, w) }
        fun half(): Gray { val nw = w / 2; val nh = h / 2; val o = ByteArray(nw * nh)
            for (y in 0 until nh) for (x in 0 until nw) o[y * nw + x] = ((at(2 * x, 2 * y) + at(2 * x + 1, 2 * y) + at(2 * x, 2 * y + 1) + at(2 * x + 1, 2 * y + 1)) / 4).toByte()
            return Gray(o, nw, nh) }
        fun white(a: Area) { for (y in max(0, a.top.toInt())..min(h - 1, a.bottom.toInt())) for (x in max(0, a.left.toInt())..min(w - 1, a.right.toInt())) px[y * w + x] = -1 }
    }
    private class Source(val g: Gray) : LuminanceSource(g.w, g.h) {
        override fun getRow(y: Int, row: ByteArray?): ByteArray { val r = if (row == null || row.size < width) ByteArray(width) else row; System.arraycopy(g.px, y * width, r, 0, width); return r }
        override fun getMatrix(): ByteArray = g.px
    }

    private val FLAT = listOf(BarcodeFormat.CODE_128, BarcodeFormat.CODE_39, BarcodeFormat.CODE_93, BarcodeFormat.CODABAR, BarcodeFormat.ITF, BarcodeFormat.EAN_13, BarcodeFormat.EAN_8, BarcodeFormat.UPC_A, BarcodeFormat.UPC_E)
    private val HINTS = mapOf(DecodeHintType.TRY_HARDER to true, DecodeHintType.ALSO_INVERTED to true,
        DecodeHintType.POSSIBLE_FORMATS to FLAT + listOf(BarcodeFormat.QR_CODE, BarcodeFormat.PDF_417, BarcodeFormat.DATA_MATRIX, BarcodeFormat.AZTEC))
    private val PRODUCT = setOf(BarcodeFormat.EAN_13, BarcodeFormat.EAN_8, BarcodeFormat.UPC_A, BarcodeFormat.UPC_E)
    private const val MOST = 14

    fun find(page: Gray, stopped: () -> Boolean = { false }): List<CodeSpot> {
        val out = ArrayList<CodeSpot>()
        // Codes that fill a large picture often read only when it is made smaller; barcodes on their side only when it is turned.
        var g = page; var scale = 1
        while (min(g.w, g.h) >= 40 && scale <= 4) {
            val work = Gray(g.px.copyOf(), g.w, g.h)
            out.forEach { work.white(Area(it.area.left / scale, it.area.top / scale, it.area.right / scale, it.area.bottom / scale)) }
            pass(work, stopped).forEach { (r, a) -> out += CodeSpot(r.text.orEmpty(), r.barcodeFormat in PRODUCT, Area(a.left * scale, a.top * scale, a.right * scale, a.bottom * scale)) }
            val side = work.turned()
            pass(side, stopped).forEach { (r, a) -> // back from the turned picture
                out += CodeSpot(r.text.orEmpty(), r.barcodeFormat in PRODUCT, Area((g.w - a.bottom) * scale, a.left * scale, (g.w - a.top) * scale, a.right * scale)) }
            if (min(g.w, g.h) < 80) break
            g = g.half(); scale *= 2
        }
        return join(out)
    }

    private fun pass(g: Gray, stopped: () -> Boolean): List<Pair<Result, Area>> {
        val out = ArrayList<Pair<Result, Area>>()
        repeat(MOST) {
            if (stopped()) return out
            val r = try { MultiFormatReader().decode(BinaryBitmap(HybridBinarizer(Source(g))), HINTS) } catch (_: ReaderException) { return out } catch (_: RuntimeException) { return out }
            val a = whole(g, r); out += r to a; g.white(a)
        }
        return out
    }

    /** The frame of the whole code from the few points the decoder gives. */
    private fun whole(g: Gray, r: Result): Area {
        val p = r.resultPoints.orEmpty().filterNotNull()
        if (p.isEmpty()) return Area(0f, 0f, g.w.toFloat(), g.h.toFloat())
        var xs = p.map { it.x }; var ys = p.map { it.y }
        if (r.barcodeFormat in FLAT) {
            val y = ys.average().toInt().coerceIn(0, g.h - 1); val l = xs.min(); val rr = xs.max(); val side = 0.12f * (rr - l) + 4
            val x0 = max(0, l.toInt()); val x1 = min(g.w - 1, rr.toInt())
            val (t, b) = bars(g, y, x0, x1)
            // The number printed under the bars says the same as the bars.
            return clip(g, Area(l - side, t - 4f, rr + side, b + max(12f, 0.28f * (b - t))))
        }
        val margin: Float
        if (r.barcodeFormat == BarcodeFormat.QR_CODE && p.size >= 3) {
            // Points are the middles of the three corner squares: bottom left, top left, top right. The fourth corner follows from them.
            xs = xs.take(3) + (p[0].x + p[2].x - p[1].x); ys = ys.take(3) + (p[0].y + p[2].y - p[1].y); margin = 0.34f
        } else margin = 0.16f
        val a = Area(xs.min(), ys.min(), xs.max(), ys.max()); val m = margin * max(a.width, a.height) + 3
        return clip(g, Area(a.left - m, a.top - m, a.right + m, a.bottom + m))
    }

    /** How far up and down the same bars go: rows are compared with the row that was read. */
    private fun bars(g: Gray, y: Int, x0: Int, x1: Int): Pair<Float, Float> {
        val step = max(1, (x1 - x0) / 400); val xs = (x0..x1 step step).toList()
        fun dark(row: Int): BooleanArray { val v = IntArray(xs.size) { g.at(xs[it], row) }; val mid = (v.min() + v.max()) / 2; return BooleanArray(v.size) { v.max() - v.min() > 40 && v[it] < mid } }
        val mine = dark(y)
        fun same(row: Int): Boolean { val d = dark(row); return d.indices.count { d[it] == mine[it] } >= 0.8f * d.size && d.count { it } > mine.count { it } * 0.5f }
        fun go(dir: Int): Int { var last = y; var row = y + dir; while (row in 0 until g.h && abs(row - last) <= 6) { if (same(row)) last = row; row += dir }; return last }
        return go(-1).toFloat() to go(1).toFloat()
    }

    private fun clip(g: Gray, a: Area) = Area(max(0f, a.left), max(0f, a.top), min(g.w.toFloat(), a.right), min(g.h.toFloat(), a.bottom))

    /** The same code found in parts or twice is one code. */
    private fun join(all: List<CodeSpot>): List<CodeSpot> {
        val out = ArrayList<CodeSpot>()
        for (c in all) {
            val at = out.indexOfFirst { it.text == c.text && it.area.shared(Area(c.area.left - 20, c.area.top - 20, c.area.right + 20, c.area.bottom + 20)) > 0 }
            if (at >= 0) out[at] = out[at].copy(area = out[at].area + c.area) else out += c
        }
        return out
    }
}
