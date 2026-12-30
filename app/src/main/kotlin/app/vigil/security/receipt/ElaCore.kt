package app.vigil.security.receipt

import kotlin.math.abs
import kotlin.math.max

/**
 * Pure-Kotlin Error Level Analysis core (no Android types so it is unit-testable on a JVM).
 *
 * Input: the pixels of an image decoded from a JPEG, and the pixels of the SAME image after being
 * re-encoded as JPEG at a fixed quality. Blocks that were saved fewer times / at a different quality
 * than the rest of the picture (pasted or retouched content) sit further from the JPEG "fixed point"
 * and show a higher error level than their surroundings.
 *
 * This is a heuristic, not proof: it can say "this area behaves differently", never "this is forged".
 */
internal object ElaCore {
    const val BLOCK = 16

    class Cluster(val x: Int, val y: Int, val w: Int, val h: Int, val meanError: Float, val blocks: Int)

    class Result(
        val blocksX: Int, val blocksY: Int,
        val blockError: FloatArray,
        val median: Float, val p90: Float, val max: Float,
        val flaggedFraction: Float,
        val clusters: List<Cluster>,
    )

    fun analyze(orig: IntArray, re: IntArray, w: Int, h: Int): Result? {
        val bx = w / BLOCK; val by = h / BLOCK
        if (bx < 4 || by < 4 || orig.size < w * h || re.size < w * h) return null
        val err = FloatArray(bx * by)
        for (j in 0 until by) for (i in 0 until bx) {
            var sum = 0L
            for (py in 0 until BLOCK) {
                var idx = (j * BLOCK + py) * w + i * BLOCK
                for (px in 0 until BLOCK) {
                    val a = orig[idx]; val b = re[idx]; idx++
                    sum += abs(((a shr 16) and 255) - ((b shr 16) and 255)) +
                        abs(((a shr 8) and 255) - ((b shr 8) and 255)) +
                        abs((a and 255) - (b and 255))
                }
            }
            err[j * bx + i] = sum / (BLOCK * BLOCK * 3f)
        }
        val sorted = err.sortedArray()
        val median = sorted[sorted.size / 2]
        val p90 = sorted[(sorted.size * 9 / 10).coerceAtMost(sorted.size - 1)]
        val mx = sorted.last()

        // A block is anomalous when it is clearly above what this particular image normally shows.
        val threshold = max(max(p90 * 2.5f, median + 3f), 3f)
        val flagged = BooleanArray(err.size) { err[it] > threshold }
        val flaggedCount = flagged.count { it }

        // Connected components (4-neighbourhood) of anomalous blocks
        val seen = BooleanArray(err.size)
        val clusters = ArrayList<Cluster>()
        val stack = IntArray(err.size)
        for (start in err.indices) {
            if (!flagged[start] || seen[start]) continue
            var sp = 0; stack[sp++] = start; seen[start] = true
            var minX = bx; var minY = by; var maxX = 0; var maxY = 0; var n = 0; var sum = 0f
            while (sp > 0) {
                val cur = stack[--sp]; val cx = cur % bx; val cy = cur / bx
                n++; sum += err[cur]
                if (cx < minX) minX = cx; if (cx > maxX) maxX = cx; if (cy < minY) minY = cy; if (cy > maxY) maxY = cy
                if (cx > 0 && flagged[cur - 1] && !seen[cur - 1]) { seen[cur - 1] = true; stack[sp++] = cur - 1 }
                if (cx < bx - 1 && flagged[cur + 1] && !seen[cur + 1]) { seen[cur + 1] = true; stack[sp++] = cur + 1 }
                if (cy > 0 && flagged[cur - bx] && !seen[cur - bx]) { seen[cur - bx] = true; stack[sp++] = cur - bx }
                if (cy < by - 1 && flagged[cur + bx] && !seen[cur + bx]) { seen[cur + bx] = true; stack[sp++] = cur + bx }
            }
            clusters += Cluster(minX * BLOCK, minY * BLOCK, (maxX - minX + 1) * BLOCK, (maxY - minY + 1) * BLOCK, sum / n, n)
        }
        clusters.sortByDescending { it.blocks * it.meanError }
        return Result(bx, by, err, median, p90, mx, flaggedCount.toFloat() / err.size, clusters)
    }
}
