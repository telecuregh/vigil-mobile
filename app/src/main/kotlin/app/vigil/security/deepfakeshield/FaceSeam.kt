package app.vigil.security.deepfakeshield

import kotlin.math.abs

/**
 * Looks for the two things a pasted-in or re-rendered face most often gets wrong:
 *
 *  1. A SEAM: a thin line at the side of the face where the skin color jumps from one value to another, with skin on
 *     both sides of the line. A real jaw or cheek edge has hair or background outside it, never more skin of a
 *     different color, so this does not fire on ordinary face edges.
 *  2. A COLOR MISMATCH inside the face: forehead, cheeks and chin should have nearly the same skin color (chroma)
 *     even when the light is uneven. Face swaps blended from another photo often don't.
 *
 * Both are hints. Make-up, strong colored light, a beard, a hand across the cheek or a sunburn can trigger them, and a
 * good fake can pass. Pure Kotlin on ARGB pixels so it can be unit-tested without a phone.
 */
object FaceSeam {
    enum class Side { LEFT, RIGHT }

    /** A color step at [x] (pixel column) on one side of the face. [step] is in chroma + luma units, [ratio] is how much it stands out from its surroundings. */
    data class Seam(val side: Side, val x: Int, val step: Double, val ratio: Double)

    /** [regionSpread] is the largest skin-chroma difference between face patches, or null when fewer than three patches show skin. */
    data class Check(val seam: Seam?, val regionSpread: Double?)

    const val SEAM_STEP_MIN = 14.0
    const val SEAM_RATIO_MIN = 2.5
    const val REGION_SPREAD_LIMIT = 12.0

    private const val FLANK_NEAR = 3
    private const val FLANK_FAR = 8
    private const val RIDGE_OFFSET = FLANK_FAR + FLANK_NEAR + 1

    private fun cb(p: Int): Double { val r = (p shr 16) and 255; val g = (p shr 8) and 255; val b = p and 255; return 128 - 0.1687 * r - 0.3313 * g + 0.5 * b }
    private fun cr(p: Int): Double { val r = (p shr 16) and 255; val g = (p shr 8) and 255; val b = p and 255; return 128 + 0.5 * r - 0.4187 * g - 0.0813 * b }
    private fun yy(p: Int): Double { val r = (p shr 16) and 255; val g = (p shr 8) and 255; val b = p and 255; return 0.299 * r + 0.587 * g + 0.114 * b }
    private fun skin(cbv: Double, crv: Double) = cbv in 77.0..127.0 && crv in 133.0..173.0

    fun inspect(argb: IntArray, w: Int, h: Int, face: FaceConsistency.Box): Check {
        val seams = listOfNotNull(findSeam(argb, w, h, face, Side.LEFT), findSeam(argb, w, h, face, Side.RIGHT))
        return Check(seams.maxByOrNull { it.step }, regionSpread(argb, w, h, face))
    }

    /**
     * Searches a band around one vertical side of the face for a sharp skin-to-skin color step. Each pixel column is
     * averaged over the skin-colored pixels in it only; columns that are mostly hair, background or shadow are ignored.
     */
    fun findSeam(argb: IntArray, w: Int, h: Int, face: FaceConsistency.Box, side: Side): Seam? {
        val fw = face.width; val fh = face.height
        val edge = if (side == Side.LEFT) face.left else face.right
        val reach = maxOf(8, fw / 5)
        val x0 = maxOf(FLANK_FAR, edge - reach); val x1 = minOf(w - 1 - FLANK_FAR, edge + reach)
        if (x1 - x0 < 8) return null
        val y0 = (face.top + fh * 3 / 10).coerceIn(0, h - 1); val y1 = (face.bottom - fh / 8).coerceIn(y0 + 1, h)
        val rows = y1 - y0
        if (rows < 12) return null

        // The step profile is measured a little beyond the search band so a seam can be compared with points clear of it.
        val ex0 = maxOf(FLANK_FAR, x0 - RIDGE_OFFSET); val ex1 = minOf(w - 1 - FLANK_FAR, x1 + RIDGE_OFFSET)
        val lo = ex0 - FLANK_FAR; val hi = ex1 + FLANK_FAR
        val n = hi - lo + 1
        val mY = DoubleArray(n); val mCb = DoubleArray(n); val mCr = DoubleArray(n); val ok = BooleanArray(n)
        for (xi in 0 until n) {
            val x = lo + xi
            var cnt = 0; var sy = 0.0; var sb = 0.0; var sr = 0.0
            for (y in y0 until y1) {
                val p = argb[y * w + x]
                val b = cb(p); val r = cr(p)
                if (skin(b, r)) { cnt++; sy += yy(p); sb += b; sr += r }
            }
            if (cnt * 10 >= rows * 4) { ok[xi] = true; mY[xi] = sy / cnt; mCb[xi] = sb / cnt; mCr[xi] = sr / cnt }
        }

        fun flank(from: Int, to: Int): DoubleArray? {          // mean Y, Cb, Cr over columns from..to (inclusive), valid ones only
            var c = 0; var a = 0.0; var b = 0.0; var d = 0.0
            for (x in from..to) { val i = x - lo; if (i in 0 until n && ok[i]) { c++; a += mY[i]; b += mCb[i]; d += mCr[i] } }
            return if (c >= 4) doubleArrayOf(a / c, b / c, d / c) else null
        }
        fun stepAt(x: Int): Double? {
            val l = flank(x - FLANK_FAR, x - FLANK_NEAR) ?: return null
            val r = flank(x + FLANK_NEAR, x + FLANK_FAR) ?: return null
            return abs(r[1] - l[1]) + abs(r[2] - l[2]) + abs(r[0] - l[0]) / 3.0
        }

        val steps = HashMap<Int, Double>()
        for (x in ex0..ex1) stepAt(x)?.let { steps[x] = it }
        val inBand = steps.filterKeys { it in x0..x1 }
        if (inBand.size < 6) return null
        val best = inBand.maxByOrNull { it.value } ?: return null
        if (best.value < SEAM_STEP_MIN) return null
        // A real seam is a ridge: measured one full window width away on either side (where both flanks lie on one side of
        // the line) the step falls back to nothing. A gradual change in light keeps the same step everywhere.
        val far = listOfNotNull(steps[best.key - RIDGE_OFFSET], steps[best.key + RIDGE_OFFSET])
        val base = maxOf(if (far.isNotEmpty()) far.max() else inBand.values.sorted().let { it[it.size / 2] }, 1.0)
        val ratio = best.value / base
        return if (ratio >= SEAM_RATIO_MIN) Seam(side, best.key, best.value, ratio) else null
    }

    /** Largest skin-chroma difference between forehead, both cheeks and chin. */
    fun regionSpread(argb: IntArray, w: Int, h: Int, face: FaceConsistency.Box): Double? {
        val fw = face.width; val fh = face.height
        val cx = (face.left + face.right) / 2
        fun patch(l: Int, t: Int, r: Int, b: Int): DoubleArray? {
            var n = 0; var skinN = 0; var sb = 0.0; var sr = 0.0
            for (y in t.coerceAtLeast(0) until b.coerceAtMost(h)) for (x in l.coerceAtLeast(0) until r.coerceAtMost(w)) {
                n++
                val p = argb[y * w + x]; val bb = cb(p); val rr = cr(p)
                if (skin(bb, rr)) { skinN++; sb += bb; sr += rr }
            }
            return if (n >= 40 && skinN * 10 >= n * 4) doubleArrayOf(sb / skinN, sr / skinN) else null
        }
        val patches = listOfNotNull(
            patch(cx - fw / 5, face.top + fh / 20, cx + fw / 5, face.top + fh / 4),                       // forehead
            patch(face.left + fw * 12 / 100, face.top + fh / 2, face.left + fw * 32 / 100, face.top + fh * 7 / 10),   // left cheek
            patch(face.right - fw * 32 / 100, face.top + fh / 2, face.right - fw * 12 / 100, face.top + fh * 7 / 10), // right cheek
            patch(cx - fw * 15 / 100, face.top + fh * 8 / 10, cx + fw * 15 / 100, face.top + fh * 92 / 100),          // chin
        )
        if (patches.size < 3) return null
        var worst = 0.0
        for (i in patches.indices) for (j in i + 1 until patches.size)
            worst = maxOf(worst, abs(patches[i][0] - patches[j][0]) + abs(patches[i][1] - patches[j][1]))
        return worst
    }

    /** Plain-language hint about seams across one or more frames, or null when nothing stands out. */
    fun seamHint(checks: List<Check>): String? {
        if (checks.isEmpty()) return null
        val bad = checks.count { it.seam != null }
        if (bad * 2 <= checks.size && !(checks.size == 1 && bad == 1)) return null
        return "A thin line of changing skin color runs down the side of the face" + (if (checks.size > 1) " in $bad of ${checks.size} frames" else "") +
            ". Where a replaced face is blended into the original, this seam often shows. Make-up and colored light can do it too. A hint, not proof."
    }

    /** Plain-language hint about color mismatch inside the face across one or more frames, or null when nothing stands out. */
    fun regionHint(checks: List<Check>): String? {
        val spreads = checks.mapNotNull { it.regionSpread }
        if (spreads.isEmpty()) return null
        val bad = spreads.count { it > REGION_SPREAD_LIMIT }
        if (bad * 2 <= spreads.size && !(spreads.size == 1 && bad == 1)) return null
        return "Skin color differs between parts of the face (forehead, cheeks, chin)" + (if (spreads.size > 1) " in $bad of ${spreads.size} frames" else "") +
            ". A face pasted in from another photo often doesn't match itself. Make-up and colored light can do it too. A hint, not proof."
    }
}
