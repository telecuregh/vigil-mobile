package app.vigil.security.traffic

import android.net.TrafficStats
import android.os.Process
import app.vigil.security.core.Notifier
import app.vigil.security.core.Severity
import app.vigil.security.core.NoticeIds
import app.vigil.security.vpnguard.BlockReason
import app.vigil.security.vpnguard.DnsBlocker
import android.os.SystemClock
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

internal data class LiveReading(
    val phone: TrafficSample = TrafficSample(),
    val app: TrafficSample = TrafficSample(),
    val elapsed: Long = 0,
    val remaining: Int = 0,
    val domains: Boolean = false,
    val recent: List<Destination> = emptyList(),
    val flag: RateFlag? = null,
    val dnsWarning: String? = null,
    val findings: List<TrafficFinding> = emptyList(),
    val transfer: TrafficFinding? = null
)

/** One sampler even during navigation, rotation and optional notification monitoring.
 * No file, network client, VPN, packet capture, or inspection of message contents. */
internal object TrafficWatch {
    const val WINDOW_MS = 120_000L
    private val mutable = MutableStateFlow(LiveReading())
    val current: StateFlow<LiveReading> = mutable
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var worker: Job? = null
    private var phone = TrafficMeter()
    private var app = TrafficMeter()
    private var deviceChange = RateChange(false)
    private var ownChange = RateChange(true)
    private val dnsGate = DnsNoticeGate()
    private val evidence = TrafficEvidence()
    private val sampled = SampledApps()
    @Volatile private var generation = 0L
    private val packetBusy = java.util.concurrent.atomic.AtomicBoolean()
    private val dnsBusy = java.util.concurrent.atomic.AtomicBoolean()
    private val trackerBusy = java.util.concurrent.atomic.AtomicBoolean()
    @Volatile private var nextTracker = 0L
    @Volatile private var nextSample = 0L
    private var started = 0L
    private var until = 0L
    private var screens = 0
    private var homeScreens = 0
    private val buffer = DestinationBuffer()
    @Volatile private var showing = false

    @Synchronized fun enter(home: Boolean = false) {
        if (home) homeScreens++
        screens++
        startIfNeeded()
    }
    @Synchronized fun leave(home: Boolean = false) {
        if (home) {
            if (homeScreens == 0) return
            homeScreens--
        } else if (screens == homeScreens) return
        screens--
        cleanIfIdle()
    }

    @Synchronized fun startTimer() {
        if (until == 0L) until = SystemClock.elapsedRealtime() + WINDOW_MS
        startIfNeeded()
        mutable.value = mutable.value.copy(remaining = remaining(SystemClock.elapsedRealtime()))
    }
    @Synchronized fun endTimer() {
        until = 0L
        mutable.value = mutable.value.copy(remaining = 0)
        cleanIfIdle()
    }

    @Synchronized fun includeNames(enabled: Boolean) {
        showing = enabled && worker != null && (screens > homeScreens || until > SystemClock.elapsedRealtime())
        buffer.clear()
        generation++
        sampled.clear()
        if (!showing) evidence.clear()
        mutable.value = mutable.value.copy(domains = showing, recent = emptyList(),
            findings = evidence.snapshot(), transfer = if (showing) mutable.value.transfer else null,
            flag = if (showing) mutable.value.flag else null,
            dnsWarning = if (showing) mutable.value.dnsWarning else null)
    }
    @Synchronized fun reset() {
        buffer.clear()
        generation++
        sampled.clear()
        evidence.clear()
        nextSample = 0L
        phone = TrafficMeter()
        app = TrafficMeter()
        deviceChange = RateChange(false)
        ownChange = RateChange(true)
        started = SystemClock.elapsedRealtime()
        mutable.value = LiveReading(remaining = remaining(started), domains = showing)
    }

    private fun deviceCounters() =
        runCatching { Bytes(TrafficStats.getTotalRxBytes(), TrafficStats.getTotalTxBytes()) }.getOrNull()

    private fun ownCounters() =
        runCatching { Bytes(TrafficStats.getUidRxBytes(Process.myUid()), TrafficStats.getUidTxBytes(Process.myUid())) }.getOrNull()

    /** One explicit assistant measurement, independent of the screen session and domains. */
    suspend fun measure(): Pair<Bytes?, Bytes?> = withContext(Dispatchers.Default) {
        val deviceMeter = TrafficMeter()
        val uidMeter = TrafficMeter()
        val first = SystemClock.elapsedRealtime()
        deviceMeter.read(first, deviceCounters())
        uidMeter.read(first, ownCounters())
        delay(1000)
        val next = SystemClock.elapsedRealtime()
        deviceMeter.read(next, deviceCounters()).perSecond to uidMeter.read(next, ownCounters()).perSecond
    }

    private fun startIfNeeded() {
        if (worker != null) return
        reset()
        worker = scope.launch {
            while (isActive) {
                val now = SystemClock.elapsedRealtime()
                val device = deviceCounters()
                val own = ownCounters()
                synchronized(this@TrafficWatch) {
                    if (!isActive) return@launch
                    if (now >= started) {
                        if (mutable.value.phone.trend.isEmpty()) started = now
                        val phoneSample = phone.read(now, device)
                        val appSample = app.read(now, own)
                        val whole = deviceChange.read(now, phoneSample.perSecond, phoneSample.intervalBytes)
                        val ours = ownChange.read(now, appSample.perSecond, appSample.intervalBytes)
                        val change = listOfNotNull(ours, whole).maxByOrNull { if (it.upload) 1 else 0 }
                        val recent = if (showing) buffer.snapshot() else emptyList()
                        if (change != null) evidence.rate(change, System.currentTimeMillis(), recent, sampled.frequent(change))
                        mutable.value = mutable.value.copy(phone = phoneSample, app = appSample, elapsed = now - started,
                            remaining = remaining(now), domains = showing, recent = recent,
                            flag = change ?: mutable.value.flag, findings = evidence.snapshot())
                    }
                }
                delay(1000)
            }
        }
    }
    private fun remaining(now: Long) = ((until - now + 999).coerceAtLeast(0) / 1000).toInt()
    private fun cleanIfIdle() {
        // A return to Home must never extend the detail screen's destination consent.
        if (until != 0L) return
        if (screens == homeScreens && showing) includeNames(false)
        if (screens != 0) return
        worker?.cancel()
        worker = null
        showing = false
        reset()
    }

    @Synchronized fun dismissFlag() {
        val state = mutable.value
        mutable.value = when {
            state.dnsWarning != null -> state.copy(dnsWarning = null)
            state.transfer != null && state.transfer.at > (state.flag?.at ?: -1L) -> state.copy(transfer = null)
            else -> state.copy(flag = null)
        }
    }

    // Only actual DNS services call this. Screening remains independent of counters and display consent.
    fun blockedLookup(ctx: android.content.Context, reason: BlockReason?, host: String? = null,
                      packet: app.vigil.security.vpnguard.Ipv4UdpPacket? = null) {
        val title = threatTitle(reason) ?: return
        val now = SystemClock.elapsedRealtime()
        val notify = dnsGate.accept(reason, now)
        val watching = synchronized(this) {
            val active = screens > 0 || until > now
            if (active) {
                val name = if (showing && host != null) DomainName.clean(host) else null
                evidence.blocked(title, name, null, now, System.currentTimeMillis())
                mutable.value = mutable.value.copy(dnsWarning = if (notify) title else mutable.value.dnsWarning,
                    findings = evidence.snapshot())
                if (name != null && packet != null && dnsBusy.compareAndSet(false, true)) {
                    val socket = runCatching { VpnSocket.dns(packet) }.getOrNull()
                    if (socket != null) lookup(ctx, socket, now, generation, name, dnsBusy) else dnsBusy.set(false)
                }
            }
            active
        }
        if (!notify) return
        val context = ctx.applicationContext
        scope.launch {
            runCatching {
                Notifier.alert(context, title,
                    "DNS Guard flagged a risky destination. Review blocked lookups.",
                    Severity.HIGH, route = if (watching) "live_traffic" else "vpn",
                    id = NoticeIds.DNS_RISK)
            }
        }
    }

    private fun lookup(ctx: android.content.Context, socket: VpnSocket, at: Long, session: Long,
                       host: String?, busy: java.util.concurrent.atomic.AtomicBoolean, tracker: Destination? = null) {
        scope.launch(Dispatchers.IO) {
            try {
                if (session != generation || SystemClock.elapsedRealtime() - at !in 0L..750L) return@launch
                val pkg = socket.owner(ctx) ?: return@launch
                synchronized(this@TrafficWatch) {
                    if (!showing || generation != session || SystemClock.elapsedRealtime() - at !in 0L..1500L) return@launch
                    if (tracker != null) buffer.identify(tracker,pkg)
                    else if (host == null) sampled.add(at, pkg)
                    else {
                        evidence.identify(at, host, pkg)
                        mutable.value = mutable.value.copy(findings = evidence.snapshot())
                    }
                }
            } finally { busy.set(false) }
        }
    }

    /** Full VPN only, at most four OS lookups a second. Never wait on the OS in the forwarding loop. */
    fun forwarded(ctx: android.content.Context, packet: ByteArray, length: Int) {
        val session = generation
        if (!showing) return
        val now = SystemClock.elapsedRealtime()
        if (now < nextSample || !packetBusy.compareAndSet(false, true)) return
        nextSample = now + 250
        val socket = runCatching { VpnSocket.outgoing(packet, length) }.getOrNull()
        if (socket == null) packetBusy.set(false) else lookup(ctx, socket, now, session, null, packetBusy)
    }

    /** Called only for a known outbound body, after receiving the HTTP status. No payload is passed. */
    @Synchronized fun outgoing(host: String, kind: Outbound, status: Int) {
        if (worker == null || status !in 200..599) return
        val now = SystemClock.elapsedRealtime()
        if (screens == 0 && until <= now) return
        evidence.transfer(kind, if (showing) host else null, status, now, System.currentTimeMillis())
        val rows = evidence.snapshot()
        mutable.value = mutable.value.copy(findings = rows, transfer = rows.first())
    }

    /** Hooks are observers only. DNS and request execution never depend on this view. */
    fun dns(host: String, reason: String?, ctx: android.content.Context? = null,
            packet: app.vigil.security.vpnguard.Ipv4UdpPacket? = null) {
        val session = generation
        val entry = observe(host, reason ?: "DNS lookup", true, reason != null) ?: return
        if (!entry.tracker || ctx == null || packet == null || session != generation ||
            entry.observedAt < nextTracker || !trackerBusy.compareAndSet(false,true)) return
        nextTracker = entry.observedAt + 250
        val socket = runCatching { VpnSocket.dns(packet) }.getOrNull()
        if (socket == null) trackerBusy.set(false)
        else lookup(ctx,socket,entry.observedAt,session,null,trackerBusy,entry)
    }
    fun request(host: String, purpose: String) { observe(host, purpose, false, false) }
    private fun observe(host: String, reason: String, dns: Boolean, blocked: Boolean): Destination? {
        if (!showing) return null
        synchronized(this) {
            if (showing && (screens > 0 || until > SystemClock.elapsedRealtime())) {
                val tracker = dns && (reason == BlockReason.ADS.label ||
                    DnsBlocker.adMatch(host.lowercase(java.util.Locale.ROOT).removeSuffix(".")))
                return buffer.add(host, reason, dns, blocked, System.currentTimeMillis(), SystemClock.elapsedRealtime(), tracker)
            }
            return null
        }
    }
}
