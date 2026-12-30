package app.vigil.security.voice

import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sin
import kotlin.math.sqrt

/* Hearing the person while Vigil's own voice comes out of the speaker. No Android here, so it can be tested. */

/** A plain 512 point transform. */
internal class Fft(private val n: Int) {
    private val wr = FloatArray(n / 2) { cos(2 * PI * it / n).toFloat() }
    private val wi = FloatArray(n / 2) { -sin(2 * PI * it / n).toFloat() }
    private val rev = IntArray(n).also { r -> val bits = Integer.numberOfTrailingZeros(n); for (i in 0 until n) r[i] = Integer.reverse(i) ushr (32 - bits) }

    fun run(re: FloatArray, im: FloatArray, inverse: Boolean) {
        for (i in 0 until n) { val j = rev[i]; if (j > i) { val a = re[i]; re[i] = re[j]; re[j] = a; val b = im[i]; im[i] = im[j]; im[j] = b } }
        var len = 2
        while (len <= n) {
            val half = len / 2; val step = n / len
            var i = 0
            while (i < n) {
                var k = 0
                for (j in i until i + half) {
                    val r = wr[k]; val m = if (inverse) -wi[k] else wi[k]
                    val tr = re[j + half] * r - im[j + half] * m; val ti = re[j + half] * m + im[j + half] * r
                    re[j + half] = re[j] - tr; im[j + half] = im[j] - ti
                    re[j] += tr; im[j] += ti
                    k += step
                }
                i += len
            }
            len = len shl 1
        }
        if (inverse) for (i in 0 until n) { re[i] /= n; im[i] /= n }
    }
}

/**
 * Takes Vigil's own voice out of the microphone. It learns how the sound travels from the speaker to the microphone (a
 * partitioned block Kalman filter in the frequency domain) and keeps that from one reply to the next. Works on [BLOCK]
 * samples at 16 kHz and reaches back [PARTS] blocks.
 */
class EchoCancel {
    private val hr = Array(PARTS) { FloatArray(N) }; private val hi = Array(PARTS) { FloatArray(N) }
    private val p = Array(PARTS) { FloatArray(BINS) { 1f } }
    private val xr = Array(PARTS) { FloatArray(N) }; private val xi = Array(PARTS) { FloatArray(N) }
    private var newest = 0
    private val old = FloatArray(BLOCK)
    private val fft = Fft(N)
    private val a = FloatArray(N); private val b = FloatArray(N)
    private val x2 = FloatArray(BINS); private val pe = FloatArray(BINS)
    private val window = FloatArray(BLOCK) { (0.5 - 0.5 * cos(2 * PI * (it + 1) / (BLOCK + 1))).toFloat() }

    /** The microphone without the echo goes to [out], the echo it found to [echo]. [ref] is what was played at that time. */
    fun block(mic: FloatArray, ref: FloatArray, out: FloatArray, echo: FloatArray) {
        newest = (newest + PARTS - 1) % PARTS
        val nr = xr[newest]; val ni = xi[newest]
        for (i in 0 until BLOCK) { nr[i] = old[i]; nr[i + BLOCK] = ref[i]; old[i] = ref[i] }
        ni.fill(0f)
        fft.run(nr, ni, false)
        a.fill(0f); b.fill(0f); x2.fill(0f); pe.fill(0f)
        for (m in 0 until PARTS) {
            val r = xr[(newest + m) % PARTS]; val i = xi[(newest + m) % PARTS]; val h = hr[m]; val g = hi[m]; val q = p[m]
            for (k in 0 until BINS) {
                a[k] += h[k] * r[k] - g[k] * i[k]; b[k] += h[k] * i[k] + g[k] * r[k]
                val e = r[k] * r[k] + i[k] * i[k]
                pe[k] += 0.5f * q[k] * e
            }
        }
        mirror(a, b)
        fft.run(a, b, true)
        for (i in 0 until BLOCK) { echo[i] = a[i + BLOCK]; out[i] = mic[i] - echo[i] }
        a.fill(0f); b.fill(0f)
        for (i in 0 until BLOCK) a[i + BLOCK] = out[i] * window[i]
        fft.run(a, b, false)
        for (k in 0 until BINS) pe[k] += NOISE * (a[k] * a[k] + b[k] * b[k]) + 1e-10f
        for (m in 0 until PARTS) {
            val r = xr[(newest + m) % PARTS]; val i = xi[(newest + m) % PARTS]; val h = hr[m]; val g = hi[m]; val q = p[m]
            for (k in 0 until BINS) {
                val mu = q[k] / pe[k]
                val e = r[k] * r[k] + i[k] * i[k]
                q[k] = max(0f, KEEP * KEEP * (1 - 0.5f * mu * e) * q[k]) + (1 - KEEP * KEEP) * (h[k] * h[k] + g[k] * g[k])
                // The error times the reference turned round.
                h[k] += mu * (r[k] * a[k] + i[k] * b[k]); g[k] += mu * (r[k] * b[k] - i[k] * a[k])
            }
            mirror(h, g)
            // Only the first half may hold anything, or blocks would wrap into each other.
            fft.run(h, g, true)
            for (n in BLOCK until N) h[n] = 0f
            g.fill(0f)
            fft.run(h, g, false)
        }
        if (!out.all { it.isFinite() }) { reset(); mic.copyInto(out) }
    }

    private fun mirror(re: FloatArray, im: FloatArray) { im[0] = 0f; im[BLOCK] = 0f; for (k in 1 until BLOCK) { re[N - k] = re[k]; im[N - k] = -im[k] } }

    fun reset() {
        for (m in 0 until PARTS) { hr[m].fill(0f); hi[m].fill(0f); p[m].fill(1f); xr[m].fill(0f); xi[m].fill(0f) }
        old.fill(0f)
    }

    companion object {
        const val BLOCK = 256
        const val PARTS = 24
        private const val N = 512
        private const val BINS = 257
        private const val KEEP = 0.999f
        private const val NOISE = 0.3f
        /** The filter was tuned for sound near full scale; a phone's microphone records far below that. */
        const val SCALE = 40f
    }
}

/** Whether somebody else is talking in what is left of the microphone after [EchoCancel]. Measured with voices over voices: see docs/RELEASE-2.17.0.md. */
class OverTalk {
    private var floor = 1e-3f
    /** How much of the echo is still left over, learned as it goes. */
    private var leak = 0.5f
    private var echo = 0f
    private var seen = 0
    private var recent = 0L
    private val left = Band(); private val taken = Band()
    /** This block alone was louder than the leftover can be. */
    var hit = false
        private set

    /** True once a voice is clearly there. */
    fun block(rest: FloatArray, found: FloatArray): Boolean {
        val r = left.rms(rest) + 1e-9f
        echo = max(taken.rms(found), 0.75f * echo)
        seen++
        hit = seen > 12 && r > max(2.5f * floor, 3e-4f) + 1.8f * leak * echo
        floor = if (r < floor) max(1e-5f, r) else floor * 1.004f
        if (echo > 5e-4f) leak = (leak * if (r - floor > leak * echo) 1.04f else 0.996f).coerceIn(0.02f, 1f)
        recent = ((recent shl 1) or (if (hit) 1L else 0L)) and ((1L shl WINDOW) - 1)
        return java.lang.Long.bitCount(recent) >= NEED
    }
    /** Enough of the last fifth of a second to pass the sound on to be understood. */
    val voice: Boolean get() = java.lang.Long.bitCount(recent and 0xFFF) >= 6
    /** A new reply: what was learned about the room and the leftover stays. */
    fun next() { recent = 0; seen = 0; echo = 0f }

    /** Loudness between 300 and 3400 Hz, where voices are. */
    private class Band {
        private var lx = 0f; private var low = 0f; private var lp = 0f
        fun rms(x: FloatArray): Float {
            var sum = 0.0
            for (v in x) { low += LOW * (v - low); val h = v - low; lp += HIGH * (h - lp); lx = lp; sum += lx * lx }
            return sqrt(sum / x.size).toFloat()
        }
        private companion object { const val LOW = 0.111f; const val HIGH = 0.737f }
    }
    companion object { private const val WINDOW = 30; private const val NEED = 11 }
}

/** Brings a voice to the level the models were trained at, whether it is near or across the room. */
class Loudness(private val most: Float = 150f) {
    private var gain = 20f
    fun raise(x: FloatArray) {
        var sum = 0.0
        for (v in x) sum += v * v
        val rms = sqrt(sum / x.size).toFloat()
        if (rms > SILENT) gain = 0.94f * gain + 0.06f * (LEVEL / rms).coerceIn(1f, most)
        gain = speechGain(x, gain)
        for (i in x.indices) x[i] *= gain
    }
    companion object {
        const val LEVEL = 0.08f
        /** A phone records talk at arm's length near 0.004 of full scale, and from across a room near 0.001. */
        const val SILENT = 0.001f
    }
}

/** When the person starts and stops talking, from loudness above the room's own. Fed blocks of 16 ms. */
class SpeechGate {
    private var floor = 0.01f
    private var run = 0
    private var still = 0
    var talking = false
        private set
    fun block(x: FloatArray): Boolean {
        var sum = 0.0
        for (v in x) sum += v * v
        val rms = sqrt(sum / x.size).toFloat()
        val loud = rms > max(2.6e-4f, floor * 2.2f)
        floor = if (rms < floor) max(1e-6f, rms) else min(rms, floor * 1.003f + 1e-8f)
        if (loud) { run++; still = 0 } else { still++; if (still > 3) run = 0 }
        if (!talking && run >= 5) talking = true
        if (talking && still >= HANG) talking = false
        level = ((20 * kotlin.math.log10(rms + 1e-7f) + 62) / 34f).coerceIn(0f, 1f).let { if (abs(it) < 0.08f) 0f else it }
        return talking
    }
    /** How long it has been quiet, in blocks. */
    val quiet: Int get() = still
    var level = 0f
        private set
    private companion object { const val HANG = 19 }
}

/**
 * What Vigil's natural voice is playing, and when each part of it is heard, so [EchoCancel] can be given the same moment.
 * Kept in memory for a few seconds and never written down.
 */
object PlayedSound {
    private val ring = FloatArray(1 shl 18)
    private var from = 0L
    private var written = 0L
    private var rate = 24_000
    private var atFrame = 0L
    private var atNano = 0L
    private var known = false
    private var volume = 1f
    private var open = false
    /** Ahead of the microphone by this much, so that small errors in the two clocks never make the echo come first. */
    private const val AHEAD = 40_000_000L

    @Synchronized fun begin(rate: Int) { this.rate = rate; from = 0; written = 0; known = false; volume = 1f; open = true }
    @Synchronized fun add(x: FloatArray, at: Int, n: Int) { for (i in at until at + n) { ring[(written and MASK).toInt()] = x[i]; written++ } }
    /** Frame [frame] is heard at [nano]. */
    @Synchronized fun heard(frame: Long, nano: Long) { atFrame = frame; atNano = nano; known = true }
    @Synchronized fun volume(v: Float) { volume = v }
    /** [rang]: it was heard to its end, and the last of it is still on its way through the room. After a stop there is nothing more to take out. */
    @Synchronized fun end(rang: Boolean = false) { open = false; if (!rang) known = false }
    val playing: Boolean get() = open

    /** Fills [out] with what was heard at 16 kHz from [nano] on. False when nothing was playing. */
    @Synchronized fun at(nano: Long, out: FloatArray): Boolean {
        if (!known) { out.fill(0f); return false }
        val step = rate / 16_000.0
        var pos = atFrame + (nano + AHEAD - atNano) * rate / 1e9
        var any = false
        for (i in out.indices) {
            val k = Math.floor(pos).toLong()
            // A short average keeps sound above 8 kHz from folding down.
            out[i] = if (k < 1 || k + 2 >= written || k < written - ring.size + 4) 0f else {
                any = true
                val f = (pos - k).toFloat()
                fun s(j: Long) = ring[(j and MASK).toInt()]
                val now = 0.25f * s(k - 1) + 0.5f * s(k) + 0.25f * s(k + 1); val next = 0.25f * s(k) + 0.5f * s(k + 1) + 0.25f * s(k + 2)
                (now + (next - now) * f) * volume
            }
            pos += step
        }
        return any
    }
    private const val MASK = (1L shl 18) - 1
}

/** Limit gain before amplification so loud onsets retain their shape after quiet passages. */
internal fun speechGain(samples: FloatArray, requested: Float): Float {
    var peak = 0f
    for (value in samples) peak = max(peak, abs(value))
    return if (peak * requested > .92f) .92f / peak else requested
}

/** A short answer may yield its first token only after the recognizer receives trailing silence. */
internal class SpeechBoundary {
    private var heardVoice = false
    private var quiet = 0
    fun reset() { heardVoice = false; quiet = 0 }
    fun finish(talking: Boolean, hasWords: Boolean, unchangedBlocks: Int): Boolean {
        if (talking) { heardVoice = true; quiet = 0 } else quiet++
        // 16 ms blocks. Let a sustained syllable finish before the noise timeout.
        return ((heardVoice || hasWords) && quiet >= 31) ||
            (hasWords && unchangedBlocks >= if (talking) 188 else 94)
    }
}
