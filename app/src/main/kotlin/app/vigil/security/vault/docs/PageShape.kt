package app.vigil.security.vault.docs

import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt
import kotlin.math.sin

data class Pt(val x: Float, val y: Float)

/** The four corners of a page in a photo, from 0 to 1, clockwise from the top left of the finished page. */
data class Corners(val points: List<Pt>) {
    init { require(points.size == 4) }

    /** Moves one corner. Null if the four would no longer be a shape that can be straightened. */
    fun with(i: Int, p: Pt): Corners? = Corners(points.toMutableList().also { it[i] = Pt(p.x.coerceIn(0f, 1f), p.y.coerceIn(0f, 1f)) }).takeIf { it.usable }
    /** A quarter turn to the right: what was the bottom left becomes the top left. */
    fun turned() = Corners(listOf(points[3], points[0], points[1], points[2]))

    /** Goes round one way without folding over, and is not a sliver. */
    val usable: Boolean get() {
        for (i in 0..3) {
            val a = points[i]; val b = points[(i + 1) % 4]; val c = points[(i + 2) % 4]
            if ((b.x - a.x) * (c.y - b.y) - (b.y - a.y) * (c.x - b.x) < 0.002f) return false
        }
        return area > 0.01f
    }
    val area: Float get() = abs((0..3).sumOf { i -> val a = points[i]; val b = points[(i + 1) % 4]; (a.x * b.y - b.x * a.y).toDouble() }.toFloat() / 2)

    companion object {
        val WHOLE = Corners(listOf(Pt(0f, 0f), Pt(1f, 0f), Pt(1f, 1f), Pt(0f, 1f)))
    }
}

/** Straightens a page that was photographed at an angle. */
object PageShape {
    /** The finished page's size: each side as long as the longer of the two it comes from, at most [limit]. */
    fun size(c: Corners, w: Int, h: Int, limit: Int): Pair<Int, Int> {
        fun side(a: Pt, b: Pt) = hypot((a.x - b.x) * w, (a.y - b.y) * h)
        val (tl, tr, br, bl) = c.points
        val wide = max(side(tl, tr), side(bl, br)); val tall = max(side(tl, bl), side(tr, br))
        val scale = min(1f, limit / max(wide, tall))
        return max(1, (wide * scale).roundToInt()) to max(1, (tall * scale).roundToInt())
    }

    /**
     * The nine numbers of the projective map that takes the corners in a [w] by [h] photo to an [outW] by [outH] page, in the
     * order android.graphics.Matrix wants. Null when the corners do not allow one.
     */
    fun map(c: Corners, w: Int, h: Int, outW: Int, outH: Int): FloatArray? {
        val to = listOf(0.0 to 0.0, outW.toDouble() to 0.0, outW.toDouble() to outH.toDouble(), 0.0 to outH.toDouble())
        val m = Array(8) { DoubleArray(9) }
        for (i in 0..3) {
            val x = c.points[i].x.toDouble() * w; val y = c.points[i].y.toDouble() * h; val (u, v) = to[i]
            m[2 * i] = doubleArrayOf(x, y, 1.0, 0.0, 0.0, 0.0, -u * x, -u * y, u)
            m[2 * i + 1] = doubleArrayOf(0.0, 0.0, 0.0, x, y, 1.0, -v * x, -v * y, v)
        }
        for (col in 0..7) {
            val pivot = (col..7).maxByOrNull { abs(m[it][col]) }!!
            if (abs(m[pivot][col]) < 1e-9) return null
            val t = m[col]; m[col] = m[pivot]; m[pivot] = t
            for (r in 0..7) if (r != col) { val f = m[r][col] / m[col][col]; if (f != 0.0) for (k in col..8) m[r][k] -= f * m[col][k] }
        }
        return FloatArray(9) { if (it == 8) 1f else (m[it][8] / m[it][it]).toFloat() }
    }

    fun apply(m: FloatArray, x: Float, y: Float): Pt {
        val d = m[6] * x + m[7] * y + m[8]
        return Pt((m[0] * x + m[1] * y + m[2]) / d, (m[3] * x + m[4] * y + m[5]) / d)
    }
}

/**
 * Guesses where the page's edges are: finds the straight lines in a small gray picture and takes the four that make the best page
 * shape. It says nothing when no four lines are clear enough; the person then moves the corners by hand.
 */
object EdgeGuess {
    private const val ANGLES = 180
    private val SIN = DoubleArray(ANGLES) { sin(it * PI / ANGLES) }
    private val COS = DoubleArray(ANGLES) { cos(it * PI / ANGLES) }
    private class Line(val angle: Int, val rho: Double, val votes: Int)

    /** [gray]: brightness 0 to 255, [w] by [h], best around 200 on the longer side. */
    fun find(gray: IntArray, w: Int, h: Int): Corners? {
        if (w < 40 || h < 40 || gray.size < w * h) return null
        val g = blur(blur(gray, w, h), w, h)
        val strength = IntArray(w * h); val dir = IntArray(w * h)
        for (y in 1 until h - 1) for (x in 1 until w - 1) {
            val i = y * w + x
            val gx = g[i - w + 1] + 2 * g[i + 1] + g[i + w + 1] - g[i - w - 1] - 2 * g[i - 1] - g[i + w - 1]
            val gy = g[i + w - 1] + 2 * g[i + w] + g[i + w + 1] - g[i - w - 1] - 2 * g[i - w] - g[i - w + 1]
            strength[i] = abs(gx) + abs(gy)
            dir[i] = ((Math.atan2(gy.toDouble(), gx.toDouble()) * ANGLES / PI).roundToInt() + 2 * ANGLES) % ANGLES
        }
        // An edge must stand out from the rest of the picture, and from noise on an even table.
        val limit = max(48, strength.sortedArray()[(w * h * 0.88).toInt()])
        val far = hypot(w.toDouble(), h.toDouble()).toInt() + 1
        val votes = Array(ANGLES) { IntArray(2 * far + 1) }
        for (y in 1 until h - 1) for (x in 1 until w - 1) {
            val i = y * w + x
            // Only the crest of an edge votes, so a soft edge is one line and not five.
            if (strength[i] < limit || !crest(strength, dir[i], i, w)) { strength[i] = -abs(strength[i]); continue }
            for (d in -7..7) { val a = (dir[i] + d + ANGLES) % ANGLES; votes[a][(x * COS[a] + y * SIN[a]).roundToInt() + far]++ }
        }
        val least = min(w, h) / 3
        val lines = ArrayList<Line>()
        val all = ArrayList<Line>()
        // An edge that runs a little askew falls into neighboring distances, so those count half.
        for (a in 0 until ANGLES) for (r in 1 until 2 * far) { val v = votes[a][r - 1] + 2 * votes[a][r] + votes[a][r + 1]; if (v >= least) all += Line(a, (r - far).toDouble(), v) }
        for (l in all.sortedByDescending { it.votes }) {
            if (lines.size >= 24) break
            if (lines.none { same(it, l) }) lines += l
        }
        val upright = lines.filter { min(it.angle, ANGLES - it.angle) <= 40 }.take(10); val level = lines.filter { abs(it.angle - 90) <= 40 }.take(10)

        var best: Corners? = null; var top = 0.0
        for (i in upright.indices) for (j in i + 1 until upright.size) for (k in level.indices) for (l in k + 1 until level.size) {
            val c = shape(upright[i], upright[j], level[k], level[l], w, h) ?: continue
            val sides = (0..3).map { s -> support(c.points[s], c.points[(s + 1) % 4], strength, w, h) }
            if (sides.min() < 0.45 || sides.average() < 0.62) continue
            val score = sides.average() + 0.35 * c.area
            if (score > top) { top = score; best = c }
        }
        return best
    }

    private fun blur(p: IntArray, w: Int, h: Int): IntArray {
        val out = p.copyOf()
        for (y in 1 until h - 1) for (x in 1 until w - 1) { val i = y * w + x
            out[i] = (4 * p[i] + 2 * (p[i - 1] + p[i + 1] + p[i - w] + p[i + w]) + p[i - w - 1] + p[i - w + 1] + p[i + w - 1] + p[i + w + 1]) / 16 }
        return out
    }
    private fun crest(s: IntArray, dir: Int, i: Int, w: Int): Boolean {
        val step = when (dir) { in 23..67 -> w + 1; in 68..112 -> w; in 113..157 -> w - 1; else -> 1 }
        val here = abs(s[i]); return here >= abs(s[i - step]) && here > abs(s[i + step])
    }
    private fun same(a: Line, b: Line): Boolean {
        val d = abs(a.angle - b.angle)
        return if (d <= 8) abs(a.rho - b.rho) < 7 else ANGLES - d <= 8 && abs(a.rho + b.rho) < 7
    }
    private fun cross(a: Line, b: Line): Pair<Double, Double>? {
        val d = COS[a.angle] * SIN[b.angle] - SIN[a.angle] * COS[b.angle]
        if (abs(d) < 0.3) return null
        return (a.rho * SIN[b.angle] - b.rho * SIN[a.angle]) / d to (b.rho * COS[a.angle] - a.rho * COS[b.angle]) / d
    }

    private fun shape(v1: Line, v2: Line, h1: Line, h2: Line, w: Int, h: Int): Corners? {
        val pts = listOf(cross(v1, h1), cross(v2, h1), cross(v2, h2), cross(v1, h2)).map { p ->
            p ?: return null
            // A corner may lie a little outside the photo, not far.
            if (p.first < -0.06 * w || p.first > 1.06 * w || p.second < -0.06 * h || p.second > 1.06 * h) return null
            Pt((p.first / (w - 1)).toFloat().coerceIn(0f, 1f), (p.second / (h - 1)).toFloat().coerceIn(0f, 1f))
        }
        val c = ordered(pts)
        return c.takeIf { it.usable && it.area > 0.12f && it.area < 0.97f && square(it, w, h) }
    }

    /** Clockwise from the corner nearest the top left. */
    fun ordered(p: List<Pt>): Corners {
        val cx = p.sumOf { it.x.toDouble() } / 4; val cy = p.sumOf { it.y.toDouble() } / 4
        val round = p.sortedBy { Math.atan2(it.y - cy, it.x - cx) }
        val first = round.indices.minByOrNull { round[it].x + round[it].y }!!
        return Corners(List(4) { round[(first + it) % 4] })
    }

    /** Seen from any sensible angle, a page's corners stay between 50 and 130 degrees. */
    private fun square(c: Corners, w: Int, h: Int) = (0..3).all { i ->
        val o = c.points[i]; val a = c.points[(i + 1) % 4]; val b = c.points[(i + 3) % 4]
        val ax = (a.x - o.x) * w; val ay = (a.y - o.y) * h; val bx = (b.x - o.x) * w; val by = (b.y - o.y) * h
        abs((ax * bx + ay * by) / (hypot(ax, ay) * hypot(bx, by) + 1e-6f)) < 0.643f
    }

    /** How much of a side really has an edge under it. */
    private fun support(a: Pt, b: Pt, strength: IntArray, w: Int, h: Int): Double {
        val x0 = a.x * (w - 1); val y0 = a.y * (h - 1); val x1 = b.x * (w - 1); val y1 = b.y * (h - 1)
        val n = max(8, hypot(x1 - x0, y1 - y0).toInt()); var hit = 0
        val sideways = abs(x1 - x0) >= abs(y1 - y0)
        for (i in 0..n) {
            val x = (x0 + (x1 - x0) * i / n).roundToInt(); val y = (y0 + (y1 - y0) * i / n).roundToInt()
            if ((-2..2).any { d -> val px = if (sideways) x else x + d; val py = if (sideways) y + d else y; px in 0 until w && py in 0 until h && strength[py * w + px] > 0 }) hit++
        }
        return hit.toDouble() / (n + 1)
    }
}

/**
 * "Clearer": evens out shadows and makes paper white and print dark, in gray. The light on each part of the page is measured in
 * tiles and divided out.
 */
class ClearPage(private val w: Int, private val h: Int) {
    private val tile = max(16, max(w, h) / 48)
    private val across = (w + tile - 1) / tile; private val down = (h + tile - 1) / tile
    private val counts = Array(across * down) { IntArray(64) }
    private val light by lazy { smooth(IntArray(across * down) { i -> bright(counts[i]) }) }

    private fun gray(p: Int) = ((p shr 16 and 255) * 77 + (p shr 8 and 255) * 150 + (p and 255) * 29) shr 8
    /** First pass: every row once. */
    fun measure(row: IntArray, y: Int) { val t = y / tile * across; for (x in 0 until w) counts[t + x / tile][gray(row[x]) shr 2]++ }

    /** The paper's brightness: what nine of ten dots in a tile stay under. */
    private fun bright(c: IntArray): Int { val all = c.sum(); var n = 0; for (i in 0..63) { n += c[i]; if (n * 10 >= all * 9) return i * 4 + 3 }; return 255 }
    private fun smooth(v: IntArray): IntArray {
        // A tile that is all dark (a photo, a stripe) takes the light of its neighbors, so it stays dark instead of turning white.
        val up = IntArray(v.size) { i -> val x = i % across; val y = i / across; var m = 0
            for (dy in -1..1) for (dx in -1..1) if (x + dx in 0 until across && y + dy in 0 until down) m = max(m, v[(y + dy) * across + x + dx]); m }
        return IntArray(v.size) { i -> val x = i % across; val y = i / across; var s = 0; var n = 0
            for (dy in -1..1) for (dx in -1..1) if (x + dx in 0 until across && y + dy in 0 until down) { s += up[(y + dy) * across + x + dx]; n++ }; max(40, s / n) }
    }

    /** Second pass: changes a row in place. */
    fun clear(row: IntArray, y: Int) {
        val fy = ((y + 0.5f) / tile - 0.5f).coerceIn(0f, down - 1f); val y0 = fy.toInt(); val y1 = min(down - 1, y0 + 1); val ty = fy - y0
        for (x in 0 until w) {
            val fx = ((x + 0.5f) / tile - 0.5f).coerceIn(0f, across - 1f); val x0 = fx.toInt(); val x1 = min(across - 1, x0 + 1); val tx = fx - x0
            val l = (light[y0 * across + x0] * (1 - tx) + light[y0 * across + x1] * tx) * (1 - ty) + (light[y1 * across + x0] * (1 - tx) + light[y1 * across + x1] * tx) * ty
            val r = gray(row[x]) / l
            // Below a third of the paper's brightness is black, above nine tenths is white.
            val v = ((r - 0.33f) / 0.57f * 255f).toInt().coerceIn(0, 255)
            row[x] = (255 shl 24) or (v shl 16) or (v shl 8) or v
        }
    }
}
