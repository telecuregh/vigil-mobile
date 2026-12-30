package app.vigil.security.deepfakeshield

import kotlin.math.abs

/**
 * Compares how sharp a face is with the skin and background right around it. Face swaps, AI face edits and heavy
 * beauty filters often leave a face that is smoother than its surroundings, or that changes sharpness from one frame
 * to the next. Real photos can do this too (portrait blur, skin smoothing), so the result is only ever a hint.
 * Pure Kotlin on luma values, so it can be unit-tested without a phone.
 */
object FaceConsistency {
    data class Box(val left: Int, val top: Int, val right: Int, val bottom: Int) {
        val width get() = right - left
        val height get() = bottom - top
    }

    fun luma(argb: IntArray): IntArray = IntArray(argb.size) { i ->
        val p = argb[i]
        (((p shr 16) and 255) * 299 + ((p shr 8) and 255) * 587 + (p and 255) * 114) / 1000
    }

    /** A face box from the eye midpoint and eye distance, as Android's FaceDetector reports them. */
    fun boxFromEyes(midX: Float, midY: Float, eyeDist: Float, w: Int, h: Int): Box? {
        if (eyeDist < 8f) return null
        val l = (midX - 1.1f * eyeDist).toInt().coerceIn(0, w - 1)
        val r = (midX + 1.1f * eyeDist).toInt().coerceIn(0, w)
        val t = (midY - 1.1f * eyeDist).toInt().coerceIn(0, h - 1)
        val b = (midY + 1.7f * eyeDist).toInt().coerceIn(0, h)
        return if (r - l >= 16 && b - t >= 16) Box(l, t, r, b) else null
    }

    /** Variance of a 4-neighbour Laplacian (the usual sharpness measure) over [box], or over the ring between [box] and [outer]. */
    private fun sharpness(gray: IntArray, w: Int, h: Int, outer: Box, hole: Box?): Double? {
        var n = 0; var sum = 0.0; var sumSq = 0.0
        val x0 = maxOf(1, outer.left); val x1 = minOf(w - 1, outer.right)
        val y0 = maxOf(1, outer.top); val y1 = minOf(h - 1, outer.bottom)
        for (y in y0 until y1) for (x in x0 until x1) {
            if (hole != null && x >= hole.left - 2 && x < hole.right + 2 && y >= hole.top - 2 && y < hole.bottom + 2) continue   // skip the face and its edge
            val i = y * w + x
            val lap = (4 * gray[i] - gray[i - 1] - gray[i + 1] - gray[i - w] - gray[i + w]).toDouble()
            n++; sum += lap; sumSq += lap * lap
        }
        if (n < 200) return null
        val mean = sum / n
        return sumSq / n - mean * mean
    }

    /** Face sharpness divided by the sharpness of the area around it. Below 1 means the face is smoother than its surroundings. */
    fun ratio(gray: IntArray, w: Int, h: Int, face: Box): Double? {
        val grow = maxOf(face.width, face.height) / 2
        val ring = Box((face.left - grow).coerceAtLeast(0), (face.top - grow).coerceAtLeast(0), (face.right + grow).coerceAtMost(w), (face.bottom + grow).coerceAtMost(h))
        val f = sharpness(gray, w, h, face, null) ?: return null
        val r = sharpness(gray, w, h, ring, face) ?: return null
        if (r < 1.0) return null            // a flat background (plain wall, dark frame) says nothing
        return f / r
    }

    /** Plain-language hint from the ratios of one picture (one value) or several video frames, or null when nothing stands out. */
    fun hint(ratios: List<Double>): String? {
        if (ratios.isEmpty()) return null
        val smooth = ratios.count { it < 0.35 }
        if (smooth * 2 > ratios.size || (ratios.size == 1 && smooth == 1)) {
            return "The face is much smoother than the skin and background around it" +
                (if (ratios.size > 1) " in $smooth of ${ratios.size} frames" else "") +
                ". Face swaps, AI face edits and beauty filters all do this. A hint, not proof."
        }
        if (ratios.size >= 4) {
            val mean = ratios.average()
            val sd = kotlin.math.sqrt(ratios.sumOf { (it - mean) * (it - mean) } / ratios.size)
            if (mean > 0 && sd / mean > 0.5) {
                return "How sharp the face is jumps around from frame to frame, which can happen when a face has been replaced or re-rendered. It also happens with fast movement. A hint, not proof."
            }
        }
        return null
    }


    private fun cbcr(argb: IntArray, w: Int, h: Int, l: Int, t: Int, r: Int, b: Int): Pair<Double, Double>? {
        var n = 0; var sb = 0.0; var sr = 0.0
        for (y in t.coerceAtLeast(0) until b.coerceAtMost(h)) for (x in l.coerceAtLeast(0) until r.coerceAtMost(w)) {
            val p = argb[y * w + x]; val rr = (p shr 16) and 255; val gg = (p shr 8) and 255; val bb = p and 255
            sb += 128 - 0.1687 * rr - 0.3313 * gg + 0.5 * bb
            sr += 128 + 0.5 * rr - 0.4187 * gg - 0.0813 * bb
            n++
        }
        return if (n < 50) null else sb / n to sr / n
    }

    private fun skinLike(c: Pair<Double, Double>) = c.first in 77.0..127.0 && c.second in 133.0..173.0

    /**
     * How different the face's skin color is from the neck just below it (blue and red chroma, 0 = identical).
     * A pasted or re-rendered face often doesn't match the neck. Null when the neck is hidden by clothes, hair or a beard,
     * which is detected by the area below not looking like skin.
     */
    fun neckColorGap(argb: IntArray, w: Int, h: Int, face: Box): Double? {
        val fw = face.width; val fh = face.height
        val inner = cbcr(argb, w, h, face.left + fw / 5, face.top + fh * 2 / 5, face.right - fw / 5, face.bottom - fh / 5) ?: return null
        val cx = (face.left + face.right) / 2
        val neck = cbcr(argb, w, h, cx - fw * 3 / 10, face.bottom + 2, cx + fw * 3 / 10, face.bottom + 2 + fh * 35 / 100) ?: return null
        if (!skinLike(inner) || !skinLike(neck)) return null
        return abs(inner.first - neck.first) + abs(inner.second - neck.second)
    }

    const val NECK_GAP_LIMIT = 14.0

    fun colorHint(gaps: List<Double>): String? {
        if (gaps.isEmpty()) return null
        val bad = gaps.count { it > NECK_GAP_LIMIT }
        if (bad * 2 <= gaps.size && !(gaps.size == 1 && bad == 1)) return null
        return "The skin color of the face doesn't match the neck below it" + (if (gaps.size > 1) " in $bad of ${gaps.size} frames" else "") +
            ". A swapped or re-rendered face often looks like this. Uneven lighting can too. A hint, not proof."
    }

    fun medianOf(v: List<Double>): Double = v.sorted().let { if (it.isEmpty()) 0.0 else it[it.size / 2] }
    fun absDiff(a: Double, b: Double) = abs(a - b)
}
