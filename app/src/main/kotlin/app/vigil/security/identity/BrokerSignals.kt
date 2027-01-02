package app.vigil.security.identity

import app.vigil.security.core.EventKind
import app.vigil.security.core.ReportTarget
import app.vigil.security.core.SecurityEvent

/** A domain in saved checks is a lead. It never confirms that a broker has someone's information. */
internal data class BrokerSignal(
    val domain: String, val channels: Set<EventKind>, val lastSeen: Long,
    val directory: DataBroker?, val registrations: List<Registration>
)

internal object BrokerSignals {
    private const val WINDOW = 90L * 86_400_000L
    private val directory by lazy { DataBrokerRemoval.ALL_BROKERS.associateBy { it.website.lowercase().removePrefix("www.") } }

    fun find(events: List<SecurityEvent>, registry: BrokerRegistry, now: Long): List<BrokerSignal> {
        val signals = mutableMapOf<String, BrokerSignal>()
        for (event in events) {
            if (event.ts !in now - WINDOW..now || (event.kind != EventKind.EMAIL && event.kind != EventKind.LINK)) continue
            val source = ReportTarget.of(event.kind, event.source) ?: continue
            val host = source.value.substringAfterLast('@').removePrefix("www.")
            val broker = directory[host]
            val registered = registry.lookup(host)
            if (broker == null && registered.isEmpty()) continue
            val old = signals[host]
            signals[host] = BrokerSignal(host, old?.channels.orEmpty() + event.kind, maxOf(old?.lastSeen ?: event.ts, event.ts), broker, registered)
        }
        return signals.values.sortedByDescending { it.lastSeen }
    }
}
