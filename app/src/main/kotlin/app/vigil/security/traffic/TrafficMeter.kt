package app.vigil.security.traffic

import java.util.Locale
import kotlin.math.roundToLong

/** Android returns cumulative counters per interface/UID. Never derive a rate from wall time. */
internal data class Bytes(val incoming: Long, val outgoing: Long) {
    fun valid() = incoming >= 0 && outgoing >= 0
    operator fun plus(other: Bytes) = Bytes(
        incoming + other.incoming.coerceIn(0, Long.MAX_VALUE - incoming),
        outgoing + other.outgoing.coerceIn(0, Long.MAX_VALUE - outgoing)
    )
    companion object { val ZERO = Bytes(0, 0) }
}

internal data class TrafficSample(
    val boot: Bytes? = null,
    val session: Bytes = Bytes.ZERO,
    val perSecond: Bytes? = null,
    val trend: List<Bytes?> = emptyList(),
    val gaps: Boolean = false,
    val intervalBytes: Bytes? = null
)

internal class TrafficMeter {
    private var lastMs: Long? = null
    private var state = TrafficSample()

    fun read(now: Long, current: Bytes?): TrafficSample {
        val previous = state.boot
        val since = lastMs
        if (since != null && now <= since) return state
        val valid = current?.takeIf { it.valid() }
        val elapsed = if (since != null) now - since else 0L
        val change = if (previous != null && valid != null &&
            valid.incoming >= previous.incoming && valid.outgoing >= previous.outgoing) {
            Bytes(valid.incoming - previous.incoming, valid.outgoing - previous.outgoing)
        } else null
        val rate = if (change != null && elapsed in 1..3500) {
            Bytes((change.incoming * 1000.0 / elapsed).roundToLong(), (change.outgoing * 1000.0 / elapsed).roundToLong())
        } else null
        lastMs = now
        state = TrafficSample(valid, state.session + (change ?: Bytes.ZERO), rate,
            (state.trend + rate).takeLast(60), state.gaps || since != null && change == null,
            change?.takeIf { rate != null })
        return state
    }
}

internal fun byteLabel(amount: Long): String {
    if (amount < 0) return "—"
    if (amount < 1000) return "$amount B"
    var num = amount.toDouble()
    var suffix = ""
    for (unit in listOf("KB", "MB", "GB", "TB", "PB", "EB")) {
        num /= 1000.0
        suffix = unit
        if (num < 999.95) break
    }
    return String.format(Locale.getDefault(), if (num >= 100.0) "%.0f %s" else "%.1f %s", num, suffix)
}

/** One Android UID may have multiple packages and several network/state buckets. */
internal class AppVolumes {
    private val volumes = mutableMapOf<Int, Bytes>()
    fun add(uid: Int, bytes: Bytes) {
        if (uid < 0 || !bytes.valid() || bytes == Bytes.ZERO) return
        volumes[uid] = (volumes[uid] ?: Bytes.ZERO) + bytes
    }
    fun rows() = volumes.toList().sortedWith(compareByDescending<Pair<Int, Bytes>> { it.second.outgoing }
        .thenByDescending { it.second.incoming }.thenBy { it.first })
}

internal data class Destination(val host: String, val purpose: String, val dns: Boolean, val blocked: Boolean, val time: Long, val count: Int = 1, val observedAt: Long = -1, val tracker: Boolean = false, val owner: String? = null)

/** Bounded, opt-in memory for the active display. Never pass a URL, payload, query string or header. */
internal object DomainName {
    private val label = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")

    fun clean(host: String): String? {
        if (host.length !in 3..254) return null
        val name = host.removeSuffix(".").lowercase(Locale.ROOT)
        if (name.length > 253 || '.' !in name || !name.last().isLetter() ||
            name.split('.').any { !label.matches(it) } || name.endsWith(".local") ||
            name.endsWith(".arpa") || name.endsWith(".internal")) return null
        return name
    }
}

internal class DestinationBuffer {
    private val records = mutableListOf<Destination>()
    fun add(host: String, purpose: String, dns: Boolean, blocked: Boolean, now: Long, elapsed: Long = -1, tracker: Boolean = false): Destination? {
        val name = DomainName.clean(host) ?: return null
        val index = records.indexOfFirst { it.owner == null && it.host == name && it.purpose == purpose && it.dns == dns && it.blocked == blocked && it.tracker == tracker }
        val count = if (index < 0) 1 else records.removeAt(index).count + 1
        records.add(0, Destination(name, purpose, dns, blocked, now, count, elapsed, tracker))
        if (records.size > 40) records.removeAt(records.lastIndex)
        return records.first()
    }
    /** Attribute only the specific sample. An earlier lookup of the same domain can belong to another app. */
    fun identify(sample: Destination, owner: String) {
        val i = records.indexOfFirst { it === sample }
        if (i < 0 || !sample.dns || !sample.tracker || sample.owner != null || owner.isBlank()) return
        records.removeAt(i)
        if (sample.count > 1) records.add(i, sample.copy(count = sample.count - 1))
        val previous = records.indexOfFirst { it.owner == owner && it.host == sample.host &&
            it.blocked == sample.blocked && it.purpose == sample.purpose }
        val n = if (previous < 0) 1 else records.removeAt(previous).count + 1
        records.add(i.coerceAtMost(records.size), sample.copy(owner = owner, count = n))
        if (records.size > 40) records.removeAt(records.lastIndex)
    }
    fun clear() = records.clear()
    fun snapshot() = records.toList()
}
