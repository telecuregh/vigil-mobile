package app.vigil.security.honeypot

/** How often the trap is allowed to record and alert: once a minute per caller, and ten times in ten minutes overall. */
internal class TripLimiter(private val perCallerMs: Long = 60_000, private val windowMs: Long = 600_000, private val maxInWindow: Int = 10) {
    private val last = HashMap<Int, Long>()
    private val recent = ArrayDeque<Long>()

    @Synchronized fun allow(uid: Int, now: Long): Boolean {
        while (recent.isNotEmpty() && now - recent.first() >= windowMs) recent.removeFirst()
        last.values.removeAll { now - it >= perCallerMs }
        if (uid in last || recent.size >= maxInWindow) return false
        last[uid] = now
        recent.addLast(now)
        return true
    }
}
