package app.vigil.security.radar

import app.vigil.security.radar.BluetoothTracker.TrackerType
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.max
import kotlin.math.pow
import kotlin.math.sqrt

/** One located reading: where the phone was, how accurate that fix was, and how strong the device sounded there. */
data class Reading(val ts: Long, val lat: Double, val lng: Double, val accM: Float, val rssi: Int)

/** Where a device probably is: a center and a radius it is very likely inside. */
data class Estimate(val lat: Double, val lng: Double, val radiusM: Double, val spots: Int) {
    /** Heard from one spot only: Bluetooth gives distance, not direction, so it is somewhere within the circle around you. */
    val distanceOnly: Boolean get() = spots < MIN_SPOTS

    companion object { const val MIN_SPOTS = 3 }
}

/** One tracked entry as the new-address check sees it: what it looks like, when it was heard, and how strong. */
data class Seen(val key: String, val look: String?, val firstMs: Long, val lastMs: Long, val firstRssi: Int, val lastRssi: Int)

/** Pure decoding and geometry for tracker detection. No Android calls, so it is unit-tested directly. */
object TrackerMath {
    private const val REF_TX_POWER_DBM = -59
    private const val PATH_LOSS_EXPONENT = 2.5
    private const val M_PER_DEG = 111_320.0

    private const val HANDOFF_QUIET_MS = 8_000L     // the old address has stopped
    private const val HANDOFF_OVERLAP_MS = 3_000L   // scan results can arrive slightly out of order
    private const val HANDOFF_GAP_MS = 30_000L      // the new address starts right after the old one stops
    private const val HANDOFF_RSSI_DB = 15          // at about the same signal strength

    /**
     * Phones, watches, earbuds and laptops change their private Bluetooth address about every 15 minutes, which lists
     * one device again and again. When an entry stops and exactly one look-alike starts within seconds at about the
     * same signal, and nothing else could be its successor, it is the same device on a new address.
     * Returns new key -> old key. Two look-alikes changing at once, or signals that overlap, are left apart: no guessing.
     */
    fun handoffs(seen: List<Seen>, now: Long): Map<String, String> {
        val out = mutableMapOf<String, String>()
        for (group in seen.filter { it.look != null }.groupBy { it.look }.values) {
            if (group.size < 2) continue
            fun fits(old: Seen, new: Seen) = new.firstMs > old.firstMs && new.lastMs > old.lastMs &&
                now - old.lastMs >= HANDOFF_QUIET_MS &&
                new.firstMs >= old.lastMs - HANDOFF_OVERLAP_MS && new.firstMs - old.lastMs <= HANDOFF_GAP_MS &&
                abs(new.firstRssi - old.lastRssi) <= HANDOFF_RSSI_DB
            for (new in group) {
                val old = group.singleOrNull { fits(it, new) } ?: continue
                if (group.count { fits(old, it) } == 1) out[new.key] = old.key
            }
        }
        return out
    }

    /** Log-distance path-loss estimate. Returns meters, clamped to 0.1..100. */
    fun distanceFromRssi(rssi: Int, txPower: Int = Int.MIN_VALUE): Double {
        if (rssi == 0 || rssi < -127) return Double.NaN
        val tx = if (txPower == Int.MIN_VALUE || txPower > 0 || txPower < -100) REF_TX_POWER_DBM else txPower
        return 10.0.pow((tx - rssi) / (10.0 * PATH_LOSS_EXPONENT)).coerceIn(0.1, 100.0)
    }

    /** The signal strength [distanceFromRssi] maps back to [meters] (used by tests and the meter's scale). */
    fun rssiAt(meters: Double, txPower: Int = REF_TX_POWER_DBM): Int = (txPower - 10.0 * PATH_LOSS_EXPONENT * kotlin.math.log10(meters)).toInt()

    /**
     * Apple's Find My "offline finding" advertisement (manufacturer data 0x12, length 0x19) is sent only by a device that is
     * away from its owner. Bits 4-5 of the status byte say what kind of device it is. Only an AirTag is an AirTag: iPhones,
     * iPads, Macs and Watches send the same advertisement when their owner's phone isn't nearby, and those are not trackers.
     * Returns null when this is not that advertisement (for example the short one a device sends while its owner is near).
     */
    fun appleFindMyType(d: ByteArray?): TrackerType? {
        if (d == null || d.size < 3 || d[0] != 0x12.toByte() || d[1] != 0x19.toByte()) return null
        return when ((d[2].toInt() and 0x30) shr 4) {
            1 -> TrackerType.AIRTAG
            2 -> TrackerType.FIND_MY_TAG
            3 -> TrackerType.AIRPODS
            else -> TrackerType.APPLE_DEVICE
        }
    }

    /**
     * Google Find My network tags (Eddystone service FEAA). Frame 0x41 means "unwanted tracking protection": the tag has
     * been away from its owner. Frame 0x40 is a tag sitting with its owner (a friend's keys in your car), not a follower.
     */
    fun googleFindMyType(serviceData: ByteArray?): TrackerType? =
        if (serviceData != null && serviceData.isNotEmpty() && serviceData[0] == 0x41.toByte()) TrackerType.GOOGLE_FIND_MY else null

    private val TILE_WORD = Regex("\\btile\\b")

    /** Tags that announce themselves by name. Whole words only: a speaker called "Volatile" is not a Tile. */
    fun typeFromName(raw: String?): TrackerType? {
        val name = raw?.lowercase() ?: return null
        return when {
            name.contains("airtag") -> TrackerType.AIRTAG
            name.contains("smarttag") -> TrackerType.SMARTTAG
            name.contains("chipolo") -> TrackerType.CHIPOLO
            TILE_WORD.containsMatchIn(name) -> TrackerType.TILE
            else -> null
        }
    }

    /**
     * Where a device probably is, from where the phone heard it and how strong it was.
     *
     * Bluetooth gives distance, not direction. Heard from one spot, the device is somewhere within that distance of you,
     * so the answer is a circle around you. Heard from several spots while you walk, each reading is a circle around where
     * you stood; the point that best fits all of them is the estimate, and how badly they disagree (never less than the
     * GPS accuracy) is the radius. Returns null without located readings.
     */
    fun estimate(readings: List<Reading>, txPower: Int = Int.MIN_VALUE): Estimate? {
        val located = readings.filter { (it.lat != 0.0 || it.lng != 0.0) && !distanceFromRssi(it.rssi, txPower).isNaN() }
        if (located.isEmpty()) return null
        val lat0 = located[0].lat
        val lng0 = located[0].lng
        val mPerDegLng = M_PER_DEG * cos(Math.toRadians(lat0))
        // Local flat coordinates in meters (fine at walking scale), plus each reading's distance estimate.
        val pts = located.map { r -> Triple((r.lng - lng0) * mPerDegLng, (r.lat - lat0) * M_PER_DEG, distanceFromRssi(r.rssi, txPower)) }
        val gps = located.map { it.accM.toDouble() }.filter { it > 0 }.let { if (it.isEmpty()) 5.0 else it.average() }

        // Distinct spots the phone stood at (3 m apart): one spot can only tell distance.
        val spots = ArrayList<Pair<Double, Double>>()
        for ((x, y, _) in pts) if (spots.none { hypot(it.first - x, it.second - y) < 3.0 }) spots += x to y
        val dists = pts.map { it.third }.sorted()
        val medianD = dists[dists.size / 2]
        if (spots.size < Estimate.MIN_SPOTS) {
            val cx = pts.map { it.first }.average()
            val cy = pts.map { it.second }.average()
            return Estimate(lat0 + cy / M_PER_DEG, lng0 + cx / mPerDegLng, max(medianD, gps).coerceIn(3.0, 100.0), spots.size)
        }

        // Start at the strength-weighted center (closer readings count more), then fit |position - spot| = distance.
        var sw = 0.0; var ex = 0.0; var ey = 0.0
        for ((x, y, d) in pts) { val w = 1.0 / max(d, 1.0).pow(2); sw += w; ex += w * x; ey += w * y }
        ex /= sw; ey /= sw
        repeat(60) {
            var gx = 0.0; var gy = 0.0; var n = 0.0
            for ((x, y, d) in pts) {
                val dx = ex - x; val dy = ey - y
                val r = hypot(dx, dy).coerceAtLeast(0.3)
                val w = 1.0 / max(d, 1.0)
                gx += w * (r - d) * dx / r; gy += w * (r - d) * dy / r; n += w
            }
            ex -= 0.6 * gx / n; ey -= 0.6 * gy / n
        }
        val misfit = sqrt(pts.map { (x, y, d) -> (hypot(ex - x, ey - y) - d).let { it * it } }.average())
        val radius = max(max(misfit, gps), 3.0).coerceAtMost(100.0)
        return Estimate(lat0 + ey / M_PER_DEG, lng0 + ex / mPerDegLng, radius, spots.size)
    }

    /** Meters between two points (flat approximation, accurate at walking distances). */
    fun meters(lat1: Double, lng1: Double, lat2: Double, lng2: Double): Double {
        val x = (lng2 - lng1) * M_PER_DEG * cos(Math.toRadians((lat1 + lat2) / 2))
        val y = (lat2 - lat1) * M_PER_DEG
        return hypot(x, y)
    }

}
