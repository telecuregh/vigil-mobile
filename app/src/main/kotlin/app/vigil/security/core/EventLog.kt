package app.vigil.security.core

import android.content.Context
import android.os.Looper
import android.util.Base64
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

enum class EventKind { CALL, SMS, MESSAGE, EMAIL, LINK, DEEPFAKE, OVERLAY, HONEYPOT, PERMISSION, UPDATE, VAULT, SYSTEM, RANSOMWARE, SOS, APPLOCK, FAMILY, IDENTITY, NETWORK, PARENTAL, SECURITY, RADAR, BEHAVIORAL }
private val CAREGIVER_KINDS = setOf(EventKind.CALL, EventKind.SMS, EventKind.MESSAGE, EventKind.EMAIL, EventKind.LINK, EventKind.DEEPFAKE)
enum class Severity { INFO, LOW, MEDIUM, HIGH, CRITICAL }

/** Not security threats, so never listed under "Threats" or counted against the score: app updates, the vault,
 *  SOS and family check-ins, and Vigil's own system notes (VPN connection problems, a failed install, and so on). */
private val NON_THREAT_KINDS = setOf(EventKind.UPDATE, EventKind.SYSTEM, EventKind.VAULT, EventKind.SOS, EventKind.FAMILY)
val SecurityEvent.isThreat: Boolean get() = kind !in NON_THREAT_KINDS

@Serializable
data class SecurityEvent(
    val id: Long,
    val ts: Long,
    val kind: EventKind,
    val severity: Severity,
    val title: String,
    val detail: String,
    val source: String = "",       // phone number, package name, URL host...
    val score: Float = 0f,         // model probability where applicable
    val tags: List<String> = emptyList(),
    val warningBasis: WarningBasis? = null,
) {
    val basis: WarningBasis get() = warningBasis ?: WarningBasis.forEvent(kind, tags)
}

/**
 * Append-only, encrypted event log. Each line is a Keystore-AES-GCM-sealed JSON record (base64).
 * Encrypting per line means a crash mid-write never corrupts earlier records.
 */
object EventLog {
    fun current() = UpdateReview.current(events.value)

    /** Found by reading the screen. The accessibility page promises that nothing read there is sent, so this never leaves the phone. */
    const val TAG_READ_ON_SCREEN = "read-on-screen"
    private lateinit var file: File
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
    private val _events = MutableStateFlow<List<SecurityEvent>>(emptyList())
    private const val MAX = 2000
    private const val COMPACT_OVER = 2_000_000L

    /** Guards the file and [sealed]. Never held while the log is being read and decrypted. */
    private val lock = Any()
    /** The stored line of each event, so that rewriting the file does not encrypt everything again. */
    private val sealed = HashMap<Long, String>()
    private var compactAt = COMPACT_OVER
    @Volatile private var loading: CountDownLatch? = null
    private val disk = Executors.newSingleThreadExecutor { r -> Thread(r, "vigil-events").apply { isDaemon = true } }

    /**
     * On screen the flow is collected and fills in when the log has been read. Code in the background that reads the value
     * once waits for it instead, so it never mistakes "not read yet" for "nothing happened".
     */
    val events: StateFlow<List<SecurityEvent>> get() { if (!onMainThread()) awaitLoaded(); return _events }
    // A ringing phone cannot wait for the encrypted log to load.
    internal fun loadedForCalls(): List<SecurityEvent> = _events.value

    /** Returns at once: reading and decrypting up to [MAX] records takes too long for the app's start-up. */
    fun init(ctx: Context) {
        val latch: CountDownLatch
        synchronized(lock) {
            file = File(ctx.filesDir, "events.vlog")
            sealed.clear()
            compactAt = COMPACT_OVER
            _events.value = emptyList()
            latch = CountDownLatch(1)
            loading = latch
        }
        disk.execute {
            try { readFailed=false; load() } catch (t: Throwable) { readFailed=true; CrashReporter.recordCaught("EventLog.load", t) } finally { latch.countDown() }
        }
    }

    /** Blocks until the stored log has been read. */
    fun awaitLoaded() { runCatching { loading?.await(30, TimeUnit.SECONDS) } }

    internal fun reviewEvents(): List<SecurityEvent>? {
        awaitLoaded()
        return _events.value.takeIf { loading?.count == 0L && !readFailed }
    }
    @Volatile private var readFailed = false

    internal fun stored(id: Long): Boolean = synchronized(lock) { id in sealed }

    private fun onMainThread() = runCatching { Looper.getMainLooper().isCurrentThread }.getOrDefault(false)

    private fun load() {
        val lines = synchronized(lock) { if (file.exists()) file.readLines() else emptyList() }
        val read = ArrayList<SecurityEvent>(lines.size)
        val kept = HashMap<Long, String>()
        for (line in lines) {
            val ev = runCatching {
                val blob = Base64.decode(line, Base64.NO_WRAP)
                json.decodeFromString<SecurityEvent>(String(KeystoreCrypto.open(KeystoreCrypto.KEY_LOG, blob)))
            }.getOrNull()?.let(::retire) ?: continue
            read += ev
            kept[ev.id] = line
        }
        synchronized(lock) {
            sealed.putAll(kept)
            // Events added while the file was being read are already in the list.
            val added = _events.value
            val ids = added.mapTo(HashSet()) { it.id }
            _events.value = (added + read.filterNot { it.id in ids }).sortedByDescending { it.ts }.take(MAX)
        }
    }

    private fun seal(ev: SecurityEvent): String =
        Base64.encodeToString(KeystoreCrypto.seal(KeystoreCrypto.KEY_LOG, json.encodeToString(ev).toByteArray()), Base64.NO_WRAP)

    /** Older versions listed messages with ordinary wording as "flagged (suppressed)" warnings. They had no proof, so
     *  they are shown as what they were: screened and normal. */
    private fun retire(e: SecurityEvent): SecurityEvent = when {
        e.title.contains("flagged (suppressed") || e.title.contains("(low confidence, suppressed)") ->
            e.copy(severity = Severity.INFO, title = e.title.substringBefore(" flagged").substringBefore(":") + " screened: looks normal")
        else -> e
    }

    fun add(kind: EventKind, severity: Severity, title: String, detail: String, source: String = "", score: Float = 0f, tags: List<String> = emptyList(), warningBasis: WarningBasis? = null): SecurityEvent {
        val ev = SecurityEvent(System.nanoTime(), System.currentTimeMillis(), kind, severity, title, detail, source, score, tags, warningBasis)
        var list: List<SecurityEvent> = emptyList()
        synchronized(lock) {
            // Never let a logging failure (Keystore hiccup, full disk, called before init) take down the caller.
            if (::file.isInitialized) {
                try {
                    val line = seal(ev)
                    file.appendText(line + "\n")
                    sealed[ev.id] = line
                } catch (_: Exception) { /* keep the event in memory for this session */ }
            }
            list = (listOf(ev) + _events.value).take(MAX)
            _events.value = list
        }
        if (severity >= Severity.HIGH) app.vigil.security.watch.WatchBridge.publishSoon()   // the watch tile shows the latest alert
        // Caregiver mode: only if this person opted in; sends the event TYPE and number, never message text.
        if (app.vigil.security.edition.Edition.FULL && severity >= Severity.HIGH && kind in CAREGIVER_KINDS) runCatching { if (Prefs.caregiverShare && TAG_READ_ON_SCREEN !in tags) app.vigil.security.family.Caregiver.reportAlert(severity, kind.name, title, source) }
        if (::file.isInitialized && file.length() > compactAt) disk.execute { runCatching { trim() } }
        // Independent engines: correlate into incidents + preserve evidence (non-blocking, fail-safe).
        // Only threat-class events with meaningful severity are forwarded.
        if (ev.isThreat && severity >= Severity.LOW) {
            runCatching { forwardToIndependentEngines(ev) }
        }
        return ev
    }

    /**
     * Forwards a security event to the independent Incident Correlation and Evidence engines.
     * Runs off the calling thread so detectors are never blocked by persistence.
     */
    private fun forwardToIndependentEngines(ev: SecurityEvent) {
        val appCtx = runCatching { app.vigil.security.VigilApp.instance }.getOrNull() ?: return
        kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.IO).launch {
            runCatching { if (WarningResearch.candidate(ev) && WarningResearch.allowed(ev)) WarningResearch.followUp(appCtx) }
            val incident = runCatching {
                app.vigil.security.incident.IncidentCorrelationEngine.onEvent(appCtx, ev)
            }.getOrNull()
            runCatching {
                val strength = when {
                    ev.score >= 0.6f || ev.severity >= Severity.HIGH ->
                        app.vigil.security.evidence.EvidenceRepository.FindingStrength.SUSPECTED
                    else ->
                        app.vigil.security.evidence.EvidenceRepository.FindingStrength.OBSERVED
                }
                app.vigil.security.evidence.EvidenceRepository.store(
                    kind = ev.kind.name,
                    title = ev.title,
                    originalPayload = "${ev.title}\n${ev.detail}".take(4000),
                    indicators = listOfNotNull(ev.source.takeIf { it.isNotBlank() }) + ev.tags,
                    sources = listOf(ev.kind.name),
                    analysis = listOf(
                        app.vigil.security.evidence.EvidenceRepository.AnalysisResult(
                            engine = ev.kind.name,
                            ts = ev.ts,
                            result = ev.detail.take(500),
                            score = ev.score,
                            isAiPrediction = "ai" in ev.tags.map { it.lowercase() }
                        )
                    ),
                    confidence = ev.score.takeIf { it.isFinite() && it > 0f }?.coerceAtMost(1f) ?: 0f,
                    strength = strength,
                    deviceContext = mapOf("eventId" to ev.id.toString()),
                    incidentId = incident?.id,
                    actor = "EventLog"
                )
            }
        }
    }

    /** Same as [isThreat], reachable as EventLog's member for callers that don't import the extension. */
    fun SecurityEvent.isThreatEvent(): Boolean = isThreat

    /** The proof of an alert goes with the alert. */
    private fun followed(left: List<SecurityEvent>) { app.vigil.security.watch.WatchBridge.publishSoon(0); runCatching { app.vigil.security.proof.ProofStore.follow(app.vigil.security.VigilApp.instance, left.mapTo(HashSet()) { it.id }) } }

    fun clear(): Boolean {
        awaitLoaded()
        synchronized(lock) {
            if (loading?.count?.let { it != 0L } == true || !::file.isInitialized) return false
            if (file.exists() && !file.delete()) return false
            sealed.clear()
            _events.value = emptyList()
            readFailed = false
        }
        followed(emptyList())
        return true
    }

    fun dismiss(id: Long) { change { list -> list.filter { it.id != id } } }

    /** Removes every event that matches (for example, the alerts about an app the person then said they know). Returns how many. */
    fun dismissWhere(match: (SecurityEvent) -> Boolean): Int = change { list -> list.filterNot(match) }

    /** Rewrites matching events in place (an alert that a later check proved false) and saves the log. Returns how many changed. */
    fun relabel(match: (SecurityEvent) -> Boolean, change: (SecurityEvent) -> SecurityEvent): Int =
        change { list -> list.map { if (match(it)) change(it).also { new -> sealed.remove(new.id) } else it } }

    fun clearKinds(vararg kinds: EventKind) {
        val kindsSet = kinds.toSet()
        change { list -> list.filter { it.kind !in kindsSet } }
    }

    /** Applies [edit] to the whole log, which must have been read first: rewriting a half-read log would lose the rest. */
    private fun change(edit: (List<SecurityEvent>) -> List<SecurityEvent>): Int {
        awaitLoaded()
        if (loading?.count != 0L && loading != null) return 0
        synchronized(lock) {
            val old = _events.value
            val new = edit(old)
            val changed = if (new.size != old.size) old.size - new.size else new.indices.count { new[it] !== old[it] }
            if (changed > 0) {
                if (readFailed || runCatching { rewrite(new) }.isFailure) {
                    sealed.clear()
                    return 0
                }
                _events.value = new
                sealed.keys.retainAll(new.map { it.id }.toSet())
                if (new.size < old.size) followed(new)
            }
            return changed
        }
    }

    private fun rewrite(list: List<SecurityEvent>) {
        if (!::file.isInitialized) return
        replaceWith(list.asReversed().map { ev -> sealed[ev.id] ?: seal(ev).also { sealed[ev.id] = it } })
    }

    /** Drops the oldest lines beyond [MAX]. No decrypting or encrypting, and nothing that is shown is lost. */
    private fun trim() = synchronized(lock) {
        if (!file.exists() || file.length() <= compactAt) return@synchronized
        replaceWith(file.readLines().takeLast(MAX))
        // [MAX] long records can be bigger than the limit on their own: then wait for real growth before trimming again.
        compactAt = maxOf(COMPACT_OVER, file.length() + COMPACT_OVER / 2)
    }

    private fun replaceWith(lines: List<String>) {
        val tmp = File(file.parentFile, "events.tmp")
        tmp.bufferedWriter().use { w -> lines.forEach { w.write(it); w.newLine() } }
        check(tmp.renameTo(file)) { "Cannot replace the saved event log" }
    }
}
