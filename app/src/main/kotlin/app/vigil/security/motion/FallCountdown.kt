package app.vigil.security.motion

/** The wait between "that looked like a fall" and texting anyone. Pure; sends at most once. Times are elapsed milliseconds. */
class FallCountdown(private val durationMs: Long = DURATION_MS) {
    private var endsAt = 0L
    var running = false
        private set

    /** False when a countdown is already running: a second hit must not restart the wait. */
    fun start(now: Long): Boolean {
        if (running) return false
        running = true; endsAt = now + durationMs
        return true
    }

    fun secondsLeft(now: Long): Int = if (!running) 0 else ((endsAt - now + 999) / 1000).coerceAtLeast(0).toInt()

    /** I'm OK. False when there was nothing left to stop. */
    fun cancel(): Boolean = running.also { running = false }

    /** True exactly once, when nobody answered in time or the person asked for help. */
    fun send(now: Long, askedForHelp: Boolean = false): Boolean {
        if (!running || (!askedForHelp && now < endsAt)) return false
        running = false
        return true
    }

    companion object { const val DURATION_MS = 30_000L }
}
