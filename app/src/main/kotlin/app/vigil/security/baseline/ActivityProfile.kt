package app.vigil.security.baseline

import kotlinx.serialization.Serializable
import kotlin.math.abs

/** Daily samples are part of the existing encrypted Change Watch file. No destinations or app names. */
@Serializable
data class DaySample(val day: Long, val apps: Int? = null, val bytes: Long = 0, val duration: Long = 0)

@Serializable
data class ActivityProfile(
    val days: List<DaySample> = emptyList(),
    val previousBytes: Long = -1,
    val elapsed: Long = -1,
    val at: Long = 0
) {
    companion object {
        const val DAY = 86_400_000L
        const val HOUR = 3_600_000L
        const val NEEDED = 7
    }
    /** Ignore resets, clock corrections and intervals spanning long gaps. Never count repeat checks as extra days. */
    fun learn(now: Long, uptime: Long, total: Long, apps: Int?, pending: Boolean): ActivityProfile {
        val today = now / DAY
        val past = days.filter { it.day in (today - 28)..today }.takeLast(29)
        val current = past.lastOrNull()?.takeIf { it.day == today } ?: DaySample(today)
        val dt = uptime - elapsed
        val valid = !pending && previousBytes >= 0 && total >= previousBytes && elapsed >= 0 &&
            dt in 1..(12 * HOUR) && now > at && abs(now - at - dt) < 60_000
        val next = current.copy(
            apps = if (pending) current.apps else apps ?: current.apps,
            bytes = current.bytes + if (valid) total - previousBytes else 0,
            duration = current.duration + if (valid) dt else 0
        )
        return ActivityProfile(past.filter { it.day != today } + next,
            if (pending) -1 else total, uptime, now)
    }

    /** Prior days only. Median and median absolute deviation keep one exceptional day from defining normal. */
    fun trend(data: Boolean): String {
        fun value(d: DaySample): Long? = if (!data) d.apps?.toLong() else if (d.duration < 4 * HOUR) null
            else (d.bytes.toDouble() * HOUR / d.duration / 1_000_000).toLong()
        val past = days.dropLast(1).mapNotNull(::value)
        val unit = if (data) "MB per observed hour" else "visible apps"
        val label = if (data) "Data use" else "App count"
        if (past.size < NEEDED) return "$label is still learning. I have ${past.size} of $NEEDED prior days."
        fun median(values: List<Long>) = values.sorted()[values.size / 2]
        val normal = median(past)
        val spread = median(past.map { abs(it - normal) })
        val now = days.lastOrNull()?.let(::value)
        val first = "Your usual level is $normal $unit across ${past.size} prior days."
        if (now == null) return "$first I need more observations for the latest day."
        val limit = maxOf(4 * spread, if (data) maxOf(50L, normal) else maxOf(3L, normal / 10))
        val change = when {
            now > normal + limit -> "above your usual range"
            now < normal - limit -> "below your usual range"
            else -> "within your usual range"
        }
        return "$first The latest day is $change at $now."
    }
}
