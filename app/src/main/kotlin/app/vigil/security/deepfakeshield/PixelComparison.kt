package app.vigil.security.deepfakeshield

import kotlin.math.abs

/** Descriptive RGB differences, not a classifier or evidence of AI authorship. */
object PixelComparison {
    data class Result(val pixels: Int, val changed: Int, val meanAbsoluteDifference: Double) {
        val changedPercent: Double get() = 100.0 * changed / pixels
    }
    fun compare(reference: IntArray, candidate: IntArray): Result {
        require(reference.isNotEmpty() && reference.size == candidate.size)
        var changed = 0
        var total = 0L
        for (i in reference.indices) {
            val a = reference[i]; val b = candidate[i]
            var delta = 0
            for (shift in intArrayOf(16, 8, 0)) {
                delta += abs(((a ushr shift) and 255) - ((b ushr shift) and 255))
            }
            if (delta != 0) changed++
            total += delta
        }
        return Result(reference.size, changed, total.toDouble() / (3.0 * reference.size))
    }
}
