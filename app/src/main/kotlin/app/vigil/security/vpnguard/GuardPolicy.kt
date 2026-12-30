package app.vigil.security.vpnguard

/** What Network Guard is really doing right now. Only [ACTIVE] means lookups are being screened. */
enum class GuardState { OFF, STARTING, CHECKING, ACTIVE, PRIVATE_DNS, NO_NETWORK, PAUSED, LOCKDOWN }

/** The guard's state in words a person can act on. */
data class GuardStatus(val state: GuardState, val detail: String = "") {
    /** The person has it switched on, whether or not it can work at the moment. */
    val on: Boolean get() = state != GuardState.OFF
    val active: Boolean get() = state == GuardState.ACTIVE

    val line: String get() = when (state) {
        GuardState.OFF -> "Off"
        GuardState.STARTING, GuardState.CHECKING -> "Checking that lookups pass through the guard"
        GuardState.ACTIVE -> "Active: a test lookup passed through the guard"
        GuardState.PRIVATE_DNS -> "Not protecting: Private DNS goes around the guard"
        GuardState.NO_NETWORK -> "Waiting for a network"
        GuardState.PAUSED -> "Not protecting right now. Your internet works as usual"
        GuardState.LOCKDOWN -> "Your internet is blocked by an Android setting"
    }
}

/**
 * The guard's test lookup: a name that exists nowhere, made new each time. The guard notes it when it arrives through the
 * tunnel and answers it itself. If the note is there and the app got that answer, lookups on this phone really pass
 * through the guard. ".invalid" is reserved for this kind of use (RFC 2606), so nobody else is ever asked for it.
 */
class SelfCheck(private val random: () -> Long) {
    private val seen = java.util.Collections.newSetFromMap(java.util.concurrent.ConcurrentHashMap<String, Boolean>())

    fun newName(): String {
        if (seen.size > 50) seen.clear()
        return PREFIX + java.lang.Long.toHexString(random()).padStart(16, '0') + SUFFIX
    }

    /** The guard's answer if [name] is a test lookup (and notes that it arrived), else null. */
    fun answer(name: String, query: ByteArray): ByteArray? {
        if (!name.startsWith(PREFIX) || !name.endsWith(SUFFIX)) return null
        seen += name
        val type = DnsWire.question(query)?.type ?: return null
        return DnsQuery.buildAnswer(query, type, ADDRESSES) ?: DnsWire.reply(query, DnsWire.NOERROR)
    }

    /** True if the lookup for [name] came through the tunnel and [resolved] is what the guard answered. */
    fun passed(name: String, resolved: List<java.net.InetAddress>): Boolean =
        seen.remove(name) && resolved.isNotEmpty() && resolved.all { it in ADDRESSES }

    companion object {
        private const val PREFIX = "vigil-check-"
        private const val SUFFIX = ".invalid"
        // Addresses set aside for documentation (RFC 5737, RFC 3849): nothing answers there.
        val ADDRESSES: List<java.net.InetAddress> = listOf("192.0.2.53", "2001:db8::53").map { java.net.InetAddress.getByName(it) }
    }
}

/** A network the phone has, as far as the guard cares. */
data class NetView(
    val id: Long,
    val dnsServers: List<java.net.InetAddress>,
    val validated: Boolean,
    val rank: Int,                               // 3 cable, 2 Wi-Fi, 1 mobile data, 0 other
    /** The provider of strict Private DNS, or null when Private DNS is off or automatic. */
    val strictDns: String? = null,
)

object GuardPolicy {
    /** Android's own default choice, for versions that don't tell apps what it is while a VPN is on (before Android 12). */
    fun pick(networks: Collection<NetView>): NetView? =
        networks.filter { it.dnsServers.isNotEmpty() }.maxWithOrNull(compareBy({ it.validated }, { it.rank }, { it.id }))

    /**
     * Whether to have the tunnel up on [net].
     *
     * With strict Private DNS ("Private DNS provider hostname" in Android settings) Android sends every lookup encrypted to
     * that provider, also while a VPN is on. The guard can't see those. Worse, Android then looks for a route to the
     * provider inside the guard's tunnel, finds none, and lookups can fail altogether. So the tunnel stays down, the
     * internet keeps working, and the person is told.
     */
    fun tunnelAllowed(net: NetView?): Boolean = net != null && net.strictDns == null

    /** How long to stay out of the way after the [failures]-th pause in a row, before trying again. */
    fun retryDelayMs(failures: Int): Long = when { failures <= 1 -> 60_000L; failures == 2 -> 180_000L; else -> 900_000L }
}

/**
 * Notices when the guard can't get answers although the network works. Then the guard steps aside, because a phone without
 * DNS is a phone without internet. One slow lookup or a short drop is not enough.
 */
class UpstreamHealth(private val failuresNeeded: Int = 6, private val spanMs: Long = 8_000L) {
    private var failures = 0
    private var firstAt = 0L

    @Synchronized fun answered() { failures = 0 }

    /** True when it is time to step aside. */
    @Synchronized fun failed(now: Long): Boolean {
        if (failures == 0 || now < firstAt) firstAt = now
        failures++
        return failures >= failuresNeeded && now - firstAt >= spanMs
    }
}

/**
 * Encrypted DNS inside the full Vigil VPN. With Private DNS on "Automatic", Android tries encrypted DNS (port 853, and
 * port 443 over UDP for some providers) with the VPN's DNS servers, and if that works no lookup can be screened any more.
 * Refusing those tries makes Android keep using ordinary lookups, which stay encrypted inside the VPN tunnel anyway.
 */
object EncryptedDnsPolicy {
    /** True if this packet to one of [dnsServers] (IPv4) is such a try. */
    fun isEncryptedDns(buf: ByteArray, len: Int, dnsServers: Collection<ByteArray>): Boolean {
        if (len < 28 || len > buf.size || (buf[0].toInt() and 0xF0) != 0x40) return false
        val ihl = (buf[0].toInt() and 0x0F) * 4
        if (ihl < 20 || len < ihl + 4) return false
        val udp = when (buf[9].toInt()) { 17 -> true; 6 -> false; else -> return false }
        val port = ((buf[ihl + 2].toInt() and 0xFF) shl 8) or (buf[ihl + 3].toInt() and 0xFF)
        if (port != 853 && !(udp && port == 443)) return false
        return dnsServers.any { d -> d.size == 4 && (0..3).all { buf[16 + it] == d[it] } }
    }
}
