package app.vigil.security.traffic

import app.vigil.security.vpnguard.BlockReason
import kotlin.math.abs
import kotlin.math.roundToLong

/** Counts alone can show a change in volume. Never infer contents, infection or an app from phone totals. */
internal data class RateFlag(
    val upload: Boolean, val own: Boolean, val minimum: Long, val seconds: Int,
    val previous: Long?, val at: Long,
    val durationMs: Long = seconds * 1000L,
    val volume: Long? = null,
    val peak: Long? = null
) {
    val average get() = volume?.let { (it * 1000.0 / durationMs).roundToLong() }
    val title get() = when {
        upload && previous != null -> "Upload spike"
        upload -> "Heavy upload"
        previous != null -> "Download spike"
        else -> "Heavy download"
    }
}

/** Each session has independent windows for incoming and outgoing, both for Android and for our own UID.
 * Compare the last four or more seconds with earlier samples. No clock, destinations or disk history. */
internal class RateChange(private val own: Boolean) {
    private data class Point(val duration: Long, val rate: Bytes, val change: Bytes?)
    private val points = ArrayDeque<Point>()
    private var last: Long? = null
    private var uploadUntil = 0L
    private var downloadUntil = 0L
    fun read(now: Long, rate: Bytes?, change: Bytes? = null): RateFlag? {
        val previous = last
        if (previous != null && now <= previous) return null
        val dt = previous?.let { now - it }
        last = now
        if (rate == null || !rate.valid() || dt == null || dt !in 500L..2000L) {
            points.clear()
            return null
        }
        points.addLast(Point(dt, rate, change?.takeIf { it.valid() }))
        while (points.size > 40) points.removeFirst()
        if (points.size < 4) return null
        var interval = 0L
        var split = points.size
        while (split > 0 && (interval < 4000 || points.size - split < 4)) {
            interval += points[--split].duration
        }
        if (interval < 4000) return null
        fun assess(upload: Boolean): RateFlag? {
            if (now < (if (upload) uploadUntil else downloadUntil)) return null
            fun direction(bytes: Bytes) = if (upload) bytes.outgoing else bytes.incoming
            fun value(i: Int) = direction(points[i].rate)
            val minimum = (split until points.size).minOf(::value)
            val floor = if (upload) 250_000L else 3_000_000L
            if (minimum < floor) return null
            val median = if (split < 12) {
                // Before a baseline exists label only very high sustained volumes as heavy, never unusual.
                if (minimum < if (upload) 3_000_000L else 12_000_000L) return null
                null
            } else {
                val prior = (0 until split).map(::value).sorted()
                val center = prior[prior.size / 2]
                val spread = prior.map { abs(it - center) }.sorted()[prior.size / 2]
                if (minimum < center * 5.0 || minimum < center + 8.0 * spread) return null
                center
            }
            // Use measured counter differences, never extrapolate from the lowest rate.
            val window = split until points.size
            val volume = if (window.all { points[it].change != null }) {
                window.sumOf { direction(checkNotNull(points[it].change)) }
            } else null
            return RateFlag(upload, own, minimum, (interval / 1000).toInt(), median, now,
                interval, volume, window.maxOf(::value))
        }
        return (assess(true) ?: assess(false))?.also {
            if (it.upload) uploadUntil = now + 60_000 else downloadUntil = now + 60_000
        }
    }
}

/** Only signed threat intelligence and phishing-list hits merit the threat notice. */
internal fun threatTitle(reason: BlockReason?): String? = when (reason) {
    BlockReason.PHISHING -> "Phishing list match"
    BlockReason.THREAT_LIST -> "Threat list match"
    else -> null
}

/** Bound phone interruptions even for retries across thousands of hosts. No hostname stored. */
internal class DnsNoticeGate {
    private val last = mutableMapOf<BlockReason, Long>()
    @Synchronized fun accept(reason: BlockReason?, now: Long): Boolean {
        if (reason == null || threatTitle(reason) == null) return false
        if (last[reason]?.let { now - it < 300_000 } == true) return false
        last[reason] = now
        return true
    }
}
