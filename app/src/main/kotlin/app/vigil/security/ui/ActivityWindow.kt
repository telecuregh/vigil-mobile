package app.vigil.security.ui

/** Rolling hour buckets, oldest first. A clock change must not put future events in today's counts. */
internal class ActivityWindow(private val now: Long) {
    val counts = IntArray(24)
    val warnings = IntArray(24)

    fun add(timestamp: Long, warning: Boolean): Boolean {
        if (timestamp > now || timestamp <= now - 86_400_000L) return false
        val slot = 23 - ((now - timestamp) / 3_600_000L).toInt()
        counts[slot]++
        if (warning) warnings[slot]++
        return true
    }
}
