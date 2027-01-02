package app.vigil.security.traffic

/** Chosen at the originating call site, never inferred from the hostname or inspected content. */
internal enum class Outbound(val label: String, val advice: String) {
    LOCATION("Location", "Check family sharing and device location requests."),
    BROKER("Personal search details", "Check whether you started a data broker search."),
    PHONE("Phone number", "Check your recent public caller lookups."),
    MESSAGE("Filtered message text", "Review online message checks if you want to keep them local."),
    CHAT("Assistant question and context", "Check online assistant settings if you want local answers only."),
    SCREEN("Assistant task and screen context", "Stop assistant control if you didn’t request help."),
    VAULT("Encrypted vault data", "Check your sync devices if you didn’t expect a backup."),
    EXAMPLE("Shared training example", "Review your example sharing choices."),
    PLACE("Place search terms", "Check the place you asked the assistant to find.")
}

internal enum class FindingType { THREAT, TRANSFER, RATE }

internal data class TrafficFinding(
    val type: FindingType,
    val title: String,
    val time: Long,
    val at: Long,
    val host: String? = null,
    val owner: String? = null,
    val signal: RateFlag? = null,
    val nearby: Destination? = null,
    val outbound: Outbound? = null,
    val accepted: Boolean = false,
    val count: Int = 1
)

/** A watch holds fixed descriptions only. Elapsed time drives correlation, wall time is for display. */
internal class TrafficEvidence {
    private val events = mutableListOf<TrafficFinding>()

    fun clear() = events.clear()
    fun snapshot() = events.toList()

    private fun add(row: TrafficFinding) {
        val same = events.firstOrNull { row.type != FindingType.RATE && row.type == it.type &&
            row.title == it.title && row.host == it.host && row.owner == it.owner &&
            row.outbound == it.outbound && row.accepted == it.accepted && row.at - it.at in 0..10_000L }
        if (same != null) events.remove(same)
        events.add(0, row.copy(count = (same?.count ?: 0) + 1))
        if (events.size > 20) events.removeAt(events.lastIndex)
    }

    fun blocked(title: String, host: String?, owner: String?, now: Long, wall: Long) {
        add(TrafficFinding(FindingType.THREAT, title, wall, now, host?.let(DomainName::clean), owner))
    }

    fun identify(at: Long, host: String, owner: String) {
        val i = events.indexOfFirst { it.type == FindingType.THREAT && it.at == at && it.host == host }
        if (i >= 0) events[i] = events[i].copy(owner = owner)
    }

    fun transfer(kind: Outbound, host: String?, status: Int, now: Long, wall: Long) {
        if (status !in 200..599) return
        val accepted = status in 200..299
        add(TrafficFinding(FindingType.TRANSFER,
            if (accepted) "Sensitive data sent" else "Sensitive request attempted",
            wall, now, host?.let(DomainName::clean), "ShieldLark", outbound = kind, accepted = accepted))
    }

    fun rate(flag: RateFlag, wall: Long, recent: List<Destination>, activeApp: String?) {
        // A matching request is context only. A blocked lookup cannot explain transferred bytes.
        val window = flag.seconds * 1000L + 1000L
        val near = recent.firstOrNull { !it.blocked && it.observedAt >= 0 && flag.at - it.observedAt in 0..window &&
            (!flag.own || !it.dns) }
        add(TrafficFinding(FindingType.RATE, flag.title, wall, flag.at, signal = flag, nearby = near,
            owner = if (flag.upload) activeApp else null))
    }
}
