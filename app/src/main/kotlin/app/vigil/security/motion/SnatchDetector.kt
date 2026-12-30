package app.vigil.security.motion

import kotlin.math.abs

internal const val GRAVITY = 9.81

/**
 * Looks for a phone being pulled out of someone's hand and carried off. Pure; times are elapsed milliseconds.
 *
 * All of these must hold, because any one of them alone happens every day:
 * 1. the phone was held fairly calmly just before (rules out someone already running, or breaking into a run step by step),
 * 2. it did not just fall (a drop has free fall before the hit),
 * 3. one violent jerk together with a fast twist,
 * 4. it keeps moving hard for the next three seconds (a phone that hit the floor, a table or a pothole does not).
 */
class SnatchDetector {
    private class S(val t: Long, val g: Double)
    private val accel = ArrayDeque<S>()      // magnitude of acceleration, m/s^2, gravity included
    private val gyro = ArrayDeque<S>()       // magnitude of rotation, rad/s
    private var yankAt = -1L
    private var quietUntil = 0L

    fun reset() { accel.clear(); gyro.clear(); yankAt = -1L }

    fun onGyro(t: Long, rad: Double) {
        gyro.addLast(S(t, rad))
        while (gyro.isNotEmpty() && t - gyro.first().t > KEEP_MS) gyro.removeFirst()
    }

    /** True once, when a grab-and-run has been seen. */
    fun onAccel(t: Long, magnitude: Double): Boolean {
        accel.addLast(S(t, magnitude))
        while (accel.isNotEmpty() && t - accel.first().t > KEEP_MS) accel.removeFirst()
        if (yankAt < 0) {
            if (t >= quietUntil && abs(magnitude - GRAVITY) >= YANK && calmBefore(t) && !fellBefore(t)) yankAt = t
            return false
        }
        if (t - yankAt < FLIGHT_END_MS) return false
        val start = yankAt
        yankAt = -1L
        val twisted = gyro.any { it.t in (start - 400)..(start + 600) && it.g >= TWIST }
        if (!twisted || !keptMoving(start)) return false
        quietUntil = t + 30_000
        return true
    }

    private fun calmBefore(t: Long): Boolean {
        val w = accel.filter { it.t in (t - 2000)..(t - 250) }
        if (w.size < 10 || w.first().t > t - 1500) return false      // not enough history: never guess
        return w.all { abs(it.g - GRAVITY) < 8.0 } && w.sumOf { abs(it.g - GRAVITY) } / w.size < CALM
    }

    private fun fellBefore(t: Long): Boolean {
        var since = -1L
        for (s in accel) {
            if (s.t < t - 1000) continue
            if (s.g < 3.0) { if (since < 0) since = s.t; if (s.t - since >= 120) return true } else since = -1L
        }
        return false
    }

    private fun keptMoving(start: Long): Boolean {
        var moving = 0
        var sum = 0.0
        var count = 0
        for (i in 0 until BUCKETS) {
            val from = start + FLIGHT_START_MS + i * BUCKET_MS
            val w = accel.filter { it.t >= from && it.t < from + BUCKET_MS }
            if (w.isEmpty()) continue
            val s = w.sumOf { abs(it.g - GRAVITY) }
            if (s / w.size > 2.0) moving++
            sum += s; count += w.size
        }
        return moving >= BUCKETS - 1 && count > 0 && sum / count >= 3.5
    }

    private companion object {
        const val YANK = 14.0; const val TWIST = 3.0; const val CALM = 2.5
        const val FLIGHT_START_MS = 600L; const val BUCKET_MS = 400L; const val BUCKETS = 6
        const val FLIGHT_END_MS = FLIGHT_START_MS + BUCKETS * BUCKET_MS
        const val KEEP_MS = 5500L
    }
}
