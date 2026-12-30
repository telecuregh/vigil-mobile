package app.vigil.security.motion

import kotlin.math.abs
import kotlin.math.acos
import kotlin.math.sqrt

/**
 * Looks for a fall with the phone on the body: free fall, a hard hit, then lying still in a changed position.
 * Pure; times are elapsed milliseconds and values are accelerometer m/s^2, gravity included.
 *
 * It misses slow slumps, slides down a wall, falls that end sitting or upright, falls where the person keeps moving,
 * and any fall without the phone. A phone dropped on the floor and left there can look like a fall; the countdown is
 * what catches that.
 */
class FallDetector {
    private class S(val t: Long, val x: Double, val y: Double, val z: Double) { val g = sqrt(x * x + y * y + z * z) }
    private enum class State { IDLE, FALLING, AFTER }

    private val history = ArrayDeque<S>()
    private var state = State.IDLE
    private var lowSince = -1L
    private var deadline = 0L
    private var impactAt = 0L
    private var before: DoubleArray? = null
    private val still = ArrayList<S>()

    fun reset() { history.clear(); still.clear(); state = State.IDLE; lowSince = -1L; before = null }

    /** True once, when a likely fall has been seen (about 10 seconds after the hit). */
    fun onAccel(t: Long, x: Double, y: Double, z: Double): Boolean {
        val s = S(t, x, y, z)
        if (!s.g.isFinite()) return false
        if (state != State.AFTER) {
            history.addLast(s)
            while (history.isNotEmpty() && t - history.first().t > 3000) history.removeFirst()
        }
        when (state) {
            State.IDLE -> {
                if (s.g < FREE_FALL) {
                    if (lowSince < 0) lowSince = t
                    if (t - lowSince >= FREE_FALL_MS) {
                        before = direction(history.filter { it.t < lowSince - 200 })
                        state = State.FALLING; deadline = t + 1000
                    }
                } else lowSince = -1L
            }
            State.FALLING -> {
                if (s.g >= IMPACT) { state = State.AFTER; impactAt = t; still.clear() }
                else if (s.g < FREE_FALL) deadline = t + 1000
                else if (t > deadline) reset()
            }
            State.AFTER -> {
                val since = t - impactAt
                if (since < SETTLE_MS) return false              // bouncing and rolling
                if (abs(s.g - GRAVITY) > 6.0) { reset(); return false }   // got up, or someone picked the phone up
                still.add(s)
                if (since >= SETTLE_MS + STILL_MS) {
                    val fell = lyingStill() && changedPosition()
                    reset()
                    return fell
                }
            }
        }
        return false
    }

    private fun lyingStill(): Boolean {
        if (still.size < 20) return false                       // gaps in the data prove nothing
        val mean = still.sumOf { it.g } / still.size
        val spread = sqrt(still.sumOf { (it.g - mean) * (it.g - mean) } / still.size)
        return spread < 1.2 && abs(mean - GRAVITY) < 1.5
    }

    private fun changedPosition(): Boolean {
        val a = before ?: return true
        val b = direction(still) ?: return true
        val cos = (a[0] * b[0] + a[1] * b[1] + a[2] * b[2]).coerceIn(-1.0, 1.0)
        return Math.toDegrees(acos(cos)) >= TURNED_DEGREES
    }

    private fun direction(samples: List<S>): DoubleArray? {
        if (samples.size < 5) return null
        val x = samples.sumOf { it.x }; val y = samples.sumOf { it.y }; val z = samples.sumOf { it.z }
        val n = sqrt(x * x + y * y + z * z)
        return if (n < 1e-6) null else doubleArrayOf(x / n, y / n, z / n)
    }

    private companion object {
        const val FREE_FALL = 4.9; const val FREE_FALL_MS = 150L; const val IMPACT = 25.0
        const val SETTLE_MS = 2000L; const val STILL_MS = 8000L; const val TURNED_DEGREES = 40.0
    }
}
