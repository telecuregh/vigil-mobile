package app.vigil.security.deepfake

import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.exp
import kotlin.math.ln
import kotlin.math.sin
import kotlin.math.sqrt

/** Minimal, allocation-light DSP for on-device acoustic analysis. */
object Dsp {
    /** In-place iterative radix-2 FFT. re/im length must be a power of two. */
    fun fft(re: FloatArray, im: FloatArray) {
        val n = re.size
        var j = 0
        for (i in 1 until n) {
            var bit = n shr 1
            while (j and bit != 0) { j = j xor bit; bit = bit shr 1 }
            j = j xor bit
            if (i < j) { var t = re[i]; re[i] = re[j]; re[j] = t; t = im[i]; im[i] = im[j]; im[j] = t }
        }
        var len = 2
        while (len <= n) {
            val ang = -2.0 * PI / len
            val wr = cos(ang).toFloat(); val wi = sin(ang).toFloat()
            var i = 0
            while (i < n) {
                var cr = 1f; var ci = 0f
                for (k in 0 until len / 2) {
                    val ur = re[i + k]; val ui = im[i + k]
                    val vr = re[i + k + len / 2] * cr - im[i + k + len / 2] * ci
                    val vi = re[i + k + len / 2] * ci + im[i + k + len / 2] * cr
                    re[i + k] = ur + vr; im[i + k] = ui + vi
                    re[i + k + len / 2] = ur - vr; im[i + k + len / 2] = ui - vi
                    val ncr = cr * wr - ci * wi; ci = cr * wi + ci * wr; cr = ncr
                }
                i += len
            }
            len = len shl 1
        }
    }

    fun hann(n: Int) = FloatArray(n) { (0.5 * (1 - cos(2 * PI * it / (n - 1)))).toFloat() }

    fun rms(x: FloatArray, off: Int, len: Int): Float { var s = 0.0; for (i in off until off + len) s += x[i] * x[i]; return sqrt(s / len).toFloat() }

    fun zcr(x: FloatArray, off: Int, len: Int): Float { var z = 0; for (i in off + 1 until off + len) if ((x[i] >= 0) != (x[i - 1] >= 0)) z++; return z.toFloat() / len }

    /**
     * Pitch (F0) via normalized autocorrelation, 60..400 Hz. Returns (f0, periodicity 0..1).
     * Periodicity doubles as a voicing / harmonicity measure.
     */
    fun pitch(x: FloatArray, off: Int, len: Int, sr: Int): Pair<Float, Float> {
        val minLag = sr / 400; val maxLag = sr / 60
        var e0 = 0.0; for (i in off until off + len) e0 += x[i] * x[i]
        if (e0 < 1e-6) return 0f to 0f
        var bestLag = 0; var best = 0.0
        var lag = minLag
        while (lag <= maxLag && lag < len) {
            var s = 0.0; var e1 = 0.0
            for (i in off until off + len - lag) { s += x[i] * x[i + lag]; e1 += x[i + lag] * x[i + lag] }
            val r = s / sqrt(e0 * e1 + 1e-9)
            if (r > best) { best = r; bestLag = lag }
            lag++
        }
        if (bestLag == 0) return 0f to 0f
        return (sr.toFloat() / bestLag) to best.toFloat().coerceIn(0f, 1f)
    }

    data class Spectral(val centroid: Float, val flatness: Float, val rolloff: Float, val hfRatio: Float)

    /** Spectral stats of one frame. mag must be the first n/2 bins. */
    fun spectral(mag: FloatArray, sr: Int, nfft: Int): Spectral {
        val bins = mag.size
        var sum = 0.0; var wsum = 0.0; var logsum = 0.0; var hf = 0.0
        val hfStart = (4000.0 * nfft / sr).toInt().coerceAtMost(bins - 1)
        for (i in 1 until bins) {
            val m = mag[i].toDouble()
            sum += m; wsum += m * i * sr / nfft; logsum += ln(m + 1e-9)
            if (i >= hfStart) hf += m
        }
        val centroid = if (sum > 0) (wsum / sum).toFloat() else 0f
        val flat = if (sum > 0) (exp(logsum / (bins - 1)) / (sum / (bins - 1))).toFloat() else 0f
        var acc = 0.0; var roll = 0
        for (i in 1 until bins) { acc += mag[i]; if (acc >= 0.85 * sum) { roll = i; break } }
        return Spectral(centroid, flat.coerceIn(0f, 1f), (roll * sr / nfft).toFloat(), if (sum > 0) (hf / sum).toFloat() else 0f)
    }

    fun mean(a: List<Float>) = if (a.isEmpty()) 0f else (a.sum() / a.size)
    fun std(a: List<Float>): Float { if (a.size < 2) return 0f; val m = mean(a); var s = 0.0; for (v in a) s += (v - m) * (v - m); return sqrt(s / (a.size - 1)).toFloat() }
    /** mean absolute relative difference between consecutive values (jitter/shimmer definition) */
    fun relDiff(a: List<Float>): Float { if (a.size < 2) return 0f; var s = 0.0; var n = 0; for (i in 1 until a.size) { val d = (a[i] + a[i - 1]) / 2; if (d > 0) { s += abs(a[i] - a[i - 1]) / d; n++ } }; return if (n == 0) 0f else (s / n).toFloat() }
}
