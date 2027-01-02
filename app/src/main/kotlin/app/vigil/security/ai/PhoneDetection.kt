package app.vigil.security.ai

import app.vigil.security.core.*
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*

/**
 * An online empirical baseline over the encrypted Activity Log. Refit after each change so
 * clearing, correcting or hiding a record removes its influence. Never read event payloads.
 */
internal object PhoneDetection {
    private const val WINDOW = 10 * 60_000L
    private const val HISTORY = 24
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val clock = MutableStateFlow(0L)
    private val state = MutableStateFlow<Review?>(null)
    val review = state.asStateFlow()

    data class Review(val count: Int, val warnings: Int, val peak: Severity,
                      val reason: String?, val guidance: String?, val ids: Set<Long>)

    fun refresh() { clock.value = System.nanoTime() }

    fun start() {
        scope.launch {
            EventLog.awaitLoaded()
            combine(EventLog.events, UpdateReview.report, clock) { events, report, _ ->
                runCatching { evaluate(UpdateReview.current(events, report), System.currentTimeMillis()) }
                    .onFailure { CrashReporter.recordCaught("PhoneDetection", it) }.getOrNull()
            }.collect { state.value = it }
        }
    }

    // Bound periodic reevaluation to visible screens. A new event triggers a review even in the background.
    suspend fun whileVisible() {
        while (currentCoroutineContext().isActive) { refresh(); delay(60_000) }
    }

    private enum class Area { CONTACT, LINK, ACCESS, IDENTITY, DEVICE, STATUS }
    private fun area(kind: EventKind) = when (kind) {
        EventKind.CALL, EventKind.SMS, EventKind.MESSAGE, EventKind.EMAIL, EventKind.DEEPFAKE -> Area.CONTACT
        EventKind.LINK -> Area.LINK
        EventKind.OVERLAY, EventKind.PERMISSION, EventKind.APPLOCK -> Area.ACCESS
        EventKind.IDENTITY -> Area.IDENTITY
        EventKind.NETWORK, EventKind.PARENTAL, EventKind.RADAR, EventKind.SECURITY,
        EventKind.BEHAVIORAL, EventKind.RANSOMWARE, EventKind.HONEYPOT -> Area.DEVICE
        EventKind.UPDATE, EventKind.SYSTEM, EventKind.SOS, EventKind.FAMILY, EventKind.VAULT -> Area.STATUS
    }

    fun evaluate(events: List<SecurityEvent>, now: Long): Review {
        val bins = IntArray(HISTORY + 1)
        val recent = mutableListOf<SecurityEvent>()
        var baseline = false
        var count = 0
        for (e in events) {
            if (e.ts !in 1..now) continue
            val age = now - e.ts
            if (age >= WINDOW * (HISTORY + 1)) baseline = true
            if (age >= 86_400_000L) continue
            count++
            if (!e.isThreat || e.severity < Severity.MEDIUM || age >= WINDOW * (HISTORY + 1)) continue
            val bucket = (age / WINDOW).toInt()
            bins[bucket]++
            if (bucket == 0) recent.add(e)
        }
        // Treat coincident signals as a reason to investigate, never proof of a shared sender.
        val contact = recent.filter { area(it.kind) == Area.CONTACT }.minOfOrNull { it.ts }
        val later = recent.filter { contact != null && it.ts > contact }.map { area(it.kind) }
        val burst = baseline && bins[0] >= 3 && (1..HISTORY).count { bins[it] >= bins[0] } <= 1
        val link = recent.filter { contact != null && it.ts > contact && area(it.kind) == Area.LINK }.minOfOrNull { it.ts }
        val afterLink = recent.filter { link != null && it.ts > link }.map { area(it.kind) }
        val reason = when {
            Area.ACCESS in afterLink -> "Message or call, link, then device access warnings in ten minutes."
            Area.IDENTITY in afterLink && Area.ACCESS !in later -> "Message or call, link, then identity warnings in ten minutes."
            Area.ACCESS in later -> "A device access warning followed a communication warning."
            Area.IDENTITY in later -> "An identity warning followed a communication warning."
            Area.LINK in later -> "A link warning followed a communication warning."
            burst -> "More warnings than in at least 23 of the previous 24 ten-minute periods."
            else -> null
        }
        val peak = recent.maxWithOrNull(compareBy<SecurityEvent> { it.severity }.thenBy { it.ts }.thenBy { it.id })
        val path = peak?.takeIf { area(it.kind) == Area.CONTACT && it.severity >= Severity.HIGH }
            ?.let { app.vigil.security.incident.NextRisk.path(it.tags) }
        val advice = when {
            Area.ACCESS in afterLink -> "Stop sharing your screen and review recent app access."
            Area.IDENTITY in afterLink && Area.ACCESS !in later -> "Check recent sign-ins in the official app. Reject unexpected approvals."
            Area.ACCESS in later -> "Review recently granted permissions before continuing."
            Area.IDENTITY in later -> "Review sign-ins through the official account settings."
            path != null -> path.step
            Area.LINK in later -> "Check the request through a trusted contact before opening links."
            peak == null -> null
            else -> when (area(peak.kind)) {
                Area.CONTACT -> "Verify the request independently before replying or paying."
                Area.LINK -> "Use a known address to reach the service."
                Area.ACCESS -> "Review access in Android settings."
                Area.IDENTITY -> "Review sign-ins through the official account settings."
                Area.DEVICE -> "Open the device warning and review the affected app or connection."
                Area.STATUS -> null
            }
        }
        return Review(count, recent.size, peak?.severity ?: Severity.INFO, reason, advice, recent.mapTo(mutableSetOf()) { it.id })
    }
}
