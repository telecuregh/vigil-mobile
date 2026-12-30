package app.vigil.security.voice

import kotlin.math.max
import kotlin.math.sqrt

/**
 * Follows whose voice is heard, moment by moment, so that only the person's own words count as theirs and their turn ends when they
 * stop, not when the television does. It is given the sound after everybody else was taken out of it as far as possible, and how much
 * the last second and a half sounds like the person. Measured in docs/RELEASE-2.23.0.md. No Android and no model here.
 */
class OwnTurn {
    private class Look(val from: Float, val to: Float, val like: Float)
    private val looks = ArrayDeque<Look>()
    private var peak = 0f
    private var now = 0f
    private var smooth = 0f
    private var voiced = 0f
    /** The person, or something nearly as loud, is heard right now. */
    var loud = false
        private set
    /** The best likeness in this sentence, or -1 before the first look. */
    var best = -1f
        private set
    /** Seconds of voice in this sentence. */
    val said get() = voiced

    /** One block of [seconds]. */
    fun block(y: FloatArray, seconds: Float) {
        var sum = 0.0; for (v in y) sum += v * v
        smooth = 0.8f * smooth + 0.2f * sqrt(sum / y.size).toFloat()
        peak = max(peak * 0.9995f, smooth)
        loud = smooth > max(QUIET, peak * FAR)
        now += seconds
        if (loud) voiced += seconds
    }

    /** What a look at the last [span] seconds gave. */
    fun look(like: Float, span: Float = SPAN) { looks.addLast(Look(now - span, now, like)); while (looks.size > 240) looks.removeFirst(); best = max(best, like) }

    /** Whether the word that began at [at] seconds is the person's. The looks that hold it well inside decide; without any, the sentence does. */
    fun mine(at: Float): Boolean {
        val c = looks.filter { it.from + EDGE <= at && at <= it.to - EDGE }
        return c.isEmpty() || c.maxOf { it.like } >= LIKE
    }

    /** Words from the [tokens] of the speech model, without those that somebody else said. */
    fun words(tokens: Array<String>, times: FloatArray): String {
        val out = StringBuilder(); var keep = true
        for (i in tokens.indices) {
            val t = tokens[i].replace('\u2581', ' ')
            if (t.startsWith(' ') || i == 0) keep = mine(times.getOrElse(i) { 0f })
            if (keep) out.append(t)
        }
        return out.toString().replace(Regex("\\s+"), " ").trim().trimStart(',', '.', '?', '!').trim()
    }

    /** Whether the sentence as a whole is the person's: it has to sound clearly like them at least once. A word or two is judged more gently. */
    val somebodyElse get() = best > -1f && best < if (voiced >= SURE) CLEARLY else SHORT
    /** Enough was heard to say who it is. */
    val told get() = best > -1f

    fun restart() { looks.clear(); now = 0f; voiced = 0f; best = -1f }

    companion object {
        /** At this likeness 95 of 100 looks at the person count as theirs with a television beside them, and 1 of 100 at others. */
        const val LIKE = 0.28f
        /** Of 16 people nobody stayed under 0.51 with their own voice, and none of 47 strangers came over 0.49. Lower, for a tired or hoarse day. */
        const val CLEARLY = 0.45f
        private const val SHORT = 0.2f
        /** Seconds one look covers. */
        const val SPAN = 1.5f
        private const val EDGE = 0.45f
        private const val SURE = 1f
        private const val QUIET = 0.004f
        private const val FAR = 0.06f
        fun likeness(a: FloatArray, b: FloatArray): Float { var s = 0f; for (i in a.indices) s += a[i] * b[i]; return s }
        fun unit(v: FloatArray): FloatArray { var s = 0.0; for (x in v) s += x * x; val n = sqrt(s).toFloat().coerceAtLeast(1e-9f); return FloatArray(v.size) { v[it] / n } }
        /** The loudest [n] samples in a row. */
        fun loudest(x: FloatArray, n: Int): FloatArray {
            if (x.size <= n) return x.copyOf(n)
            var s = 0.0; for (i in 0 until n) s += x[i] * x[i]
            var top = s; var at = 0
            for (i in n until x.size) { s += x[i] * x[i] - x[i - n] * x[i - n]; if (s > top) { top = s; at = i - n + 1 } }
            return x.copyOfRange(at, at + n)
        }
    }
}
