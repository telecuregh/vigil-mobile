package app.vigil.security.radar

/**
 * Which Bluetooth devices look like a card skimmer. The rules follow "Please Pay Inside" (Bhaskar et al., USENIX Security
 * 2019): Bluetooth scans at 1,185 US gas stations, 64 skimmers found and taken out by law enforcement. Every one of them
 * announced no kind of device ("Uncategorized"); 45 had the address prefix 00:06:66 and the rest 98:D3 or a date-like
 * 20:YY:MM; 36 had the module's default name, 18 none, 10 a name someone had given them.
 * The same modules sit in speed signs, weather sensors, scales and vehicle trackers, so a match is a reason to look, not
 * proof. Pure Kotlin, unit-tested.
 */
object SkimmerRules {
    /** What Bluetooth calls a device that does not say what kind it is. */
    const val UNCATEGORIZED = 0x1F00

    enum class Grade {
        /** Nothing about it fits a skimmer. */
        NONE,
        /** The radio is a kind skimmers use, but the name is that of ordinary equipment. */
        EQUIPMENT,
        /** Fits what was found in real skimmers. */
        SUSPECT,
    }

    data class Reading(val grade: Grade, val why: List<String> = emptyList())

    private val DEFAULT_NAME = Regex("(?i)^(?:rnbt-[0-9a-f]{4}|rn-?4[12](?:-[0-9a-f]{4})?|firefly-[0-9a-f]{4}|hc-?0[3-6]|linvor|jdy-3[0-3](?:-spp)?|bt0?4-a|spp-?ca|spp_ca|bt[ _-]?spp)$")
    private val EQUIPMENT = Regex("(?i)\\b(?:teletrac|obd-?(?:ii|2)?|elm ?327|v-?link|speed ?sign|radar ?sign|weather|scale|printer|zebra|scanner|barcode|gps|tracker|eld|fleet)\\b")

    /** Prefixes seen on recovered skimmers. The 20:YY:MM ones are not registered to any maker and look like a build date. */
    fun knownPrefix(mac: String): Boolean {
        val m = mac.uppercase()
        if (m.startsWith("00:06:66") || m.startsWith("98:D3:")) return true
        val p = m.split(':')
        return p.size == 6 && p[0] == "20" && p[1].toIntOrNull() in 10..29 && p[2].length == 2 && p[2].toIntOrNull() in 1..12
    }

    fun defaultName(name: String?): Boolean = name != null && DEFAULT_NAME.matches(name.trim())

    /**
     * [kind]: the major class the device announces, or null when Android did not say. [lowEnergyOnly]: a device without
     * classic Bluetooth. Those change their address at random, so a prefix means nothing there.
     */
    fun judge(name: String?, mac: String, kind: Int?, lowEnergyOnly: Boolean = false): Reading {
        // A headset, a phone or a car says what it is. None of the recovered skimmers did.
        if (lowEnergyOnly || (kind != null && kind != UNCATEGORIZED)) return Reading(Grade.NONE)
        val prefix = knownPrefix(mac)
        val default = defaultName(name)
        if (!prefix && !default) return Reading(Grade.NONE)
        if (prefix && name != null && EQUIPMENT.containsMatchIn(name))
            return Reading(Grade.EQUIPMENT, listOf("The radio is a kind skimmers use, but its name is that of ordinary equipment. A name can be faked, so check if its signal is strongest at the card reader."))
        // Without the kind, an address alone is too little.
        if (kind == null && !default) return Reading(Grade.NONE)
        return Reading(Grade.SUSPECT, listOfNotNull(
            if (prefix) "Its address is of a kind found in real skimmers." else null,
            if (default) "It has the factory name of a radio module, not of a product." else if (name.isNullOrBlank()) "It gives no name." else null,
            if (kind != null) "It does not say what kind of device it is." else null,
        ))
    }
}

/**
 * Whether the person is getting closer to one signal. Radio strength jumps around and metal weakens it, so the middle value
 * of the last few readings counts, and only a clear change is called one. It never gives a distance. Pure Kotlin.
 */
class SignalFollower {
    enum class Trend { WAITING, CLOSER, FARTHER, STEADY, LOST }
    private val readings = ArrayDeque<Pair<Long, Int>>()

    /** The strongest smoothed reading so far. */
    var best: Int? = null; private set

    fun add(rssi: Int, now: Long) {
        // Android reports -32768 or 0 and above when it has no reading.
        if (rssi !in -120..-1) return
        readings.addLast(now to rssi)
        while (readings.size > 12) readings.removeFirst()
        level(now)?.let { if (readings.size >= 2) best = maxOf(best ?: it, it) }
    }

    private fun middle(l: List<Int>) = l.sorted()[l.size / 2]
    private fun fresh(now: Long) = readings.filter { now - it.first <= FRESH_MS }.map { it.second }

    /** The smoothed strength in dBm, or null when the signal has not been heard lately. */
    fun level(now: Long): Int? = fresh(now).takeLast(3).takeIf { it.isNotEmpty() }?.let(::middle)

    fun trend(now: Long): Trend {
        if (readings.isEmpty()) return Trend.WAITING
        val r = fresh(now)
        if (r.isEmpty()) return Trend.LOST
        if (r.size < 4) return Trend.WAITING
        val change = middle(r.takeLast(3)) - middle(r.dropLast(minOf(3, r.size - 1)).takeLast(3))
        return when { change >= CLEAR -> Trend.CLOSER; change <= -CLEAR -> Trend.FARTHER; else -> Trend.STEADY }
    }

    companion object {
        const val FRESH_MS = 45_000L
        /** A smaller change than this in dBm is noise. */
        const val CLEAR = 5
        /** Readings at pumps in the study ran from about -80 to -40. */
        const val NEAR = -60
        fun share(level: Int): Float = ((level + 95) / 55f).coerceIn(0.03f, 1f)
    }
}
