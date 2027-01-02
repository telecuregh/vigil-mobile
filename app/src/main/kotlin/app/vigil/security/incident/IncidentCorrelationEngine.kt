package app.vigil.security.incident

import android.content.Context
import android.os.Handler
import android.os.Looper
import android.util.Log
import app.vigil.security.core.AlertDedup
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.PrivateRecords
import app.vigil.security.core.SecurityEvent
import app.vigil.security.core.Severity
import app.vigil.security.core.StoreRecovery
import app.vigil.security.core.StoreStrikes
import app.vigil.security.radar.SpyAdvice
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

/**
 * The one incident system: every threat event Vigil's tools log is read here, and the ones that belong together
 * become an attack story (see [StoryEngine] for the rules and [SignalMapper] for how events are read).
 *
 * What this object adds to the plain-Kotlin engine: the encrypted store, the catch-up over existing history, the
 * single "Attack in progress" alert per story and level, and the older [Incident] view that the assistant and the
 * Cases list still read. An [Incident] is a story seen through the old shape; there is no second list.
 *
 * Rules that hold here as in the engine:
 * - Events are never combined merely because they happened close together, except along a named chain whose next
 *   step is rare (a new accessibility service minutes after a flagged call).
 * - One event never alerts. A lone event is still recorded, quietly, so the Cases list and evidence can point to it.
 * - Every original event is preserved in the event log; a story only refers to them.
 *
 * Threads: the store is sealed with a Keystore key and written with a sync to disk, so everything that saves runs on
 * the I/O dispatcher, whoever calls it. Only [init] reads on the caller's thread, because the stories must be in
 * memory before the first detector forwards an event; it looks up no app names there.
 */
object IncidentCorrelationEngine {

    private const val TAG = "IncidentCorr"
    private const val ROUTE = "incidents"
    private const val FILE = "incidents.vjson"
    private val mutex = Mutex()
    private val json = Json { ignoreUnknownKeys = true }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private lateinit var storeFile: PrivateRecords
    val storageError: Boolean get() = ::storeFile.isInitialized && storeFile.error

    @Volatile private var engine = StoryEngine()
    @Volatile private var appCtx: Context? = null
    /** When this process opened the store. Events logged before it are history; events after it arrive through [onEvent]. */
    @Volatile private var startedAt = 0L
    @Volatile private var caughtUp = false
    private val labels = ConcurrentHashMap<String, String>()

    /**
     * Set by the app to its plan check. While it returns false, events are still correlated quietly (the Cases list
     * and the assistant keep working), but no story event is logged and nothing is notified.
     */
    @Volatile var allowed: () -> Boolean = { true }

    private val _stories = MutableStateFlow<List<Story>>(emptyList())
    private val _active = MutableStateFlow<List<Story>>(emptyList())
    /** Every story, newest change first, with app names filled in. */
    val stories: StateFlow<List<Story>> get() = _stories
    /** Only the attacks in progress. */
    val active: StateFlow<List<Story>> get() = _active

    enum class IncidentStatus {
        OPEN, INVESTIGATING, CONTAINED, RESOLVED, FALSE_POSITIVE
    }

    enum class ConfidenceLevel {
        LOW, MEDIUM, HIGH, CONFIRMED
    }

    /** A story in the shape older screens and the assistant read. Built from the story on demand; also the format of the store before attack stories. */
    @Serializable
    data class Incident(
        val id: String,
        val createdAt: Long,
        val updatedAt: Long,
        val title: String,
        val summary: String,
        val severity: Severity,
        val confidence: ConfidenceLevel,
        val status: IncidentStatus,
        val eventIds: List<Long>,
        val indicators: List<String>,          // phone, domain, package, hash, …
        val detectionSources: List<String>,
        val correlationExplanation: String,
        val recommendedActions: List<String>,
        val actionsPerformed: List<ActionRecord> = emptyList(),
        val auditHistory: List<AuditEntry> = emptyList(),
        val affectedDevice: String = "local",
        val tags: List<String> = emptyList()
    )

    @Serializable
    data class ActionRecord(
        val ts: Long,
        val action: String,
        val result: String,
        val actor: String
    )

    @Serializable
    data class AuditEntry(
        val ts: Long,
        val actor: String,
        val change: String
    )

    /** Safe to call once at start-up. Reads the encrypted store; the event log is read later, when it is ready (see [refresh]). */
    fun init(ctx: Context) {
        val app = ctx.applicationContext
        appCtx = app
        startedAt = System.currentTimeMillis()
        storeFile = PrivateRecords(File(ctx.filesDir, FILE))
        load(app)
        // Start-up runs on the main thread, and asking Android for the name of every app in every stored story does
        // not belong there. The stories are published as stored now (an app shows by its id for a moment) and again
        // with names from the background thread.
        publish(lookUpNames = false)
        scope.launch { runCatching { mutex.withLock { publish() } } }
        Log.i(TAG, "IncidentCorrelationEngine ready (${engine.all().size} stories)")
    }

    /**
     * Takes in a new security event. Returns the incident it now belongs to, or null when the event is not a
     * signal (a working note, or a kind no chain uses).
     *
     * Events the engine wrote itself (tag `story`) are never correlated; they return the story they announce.
     */
    suspend fun onEvent(ctx: Context, event: SecurityEvent): Incident? {
        storyIdOf(event)?.let { id -> return if (id.isEmpty()) null else get(id) }
        catchUp(live = event.id)
        val quiet = !runCatching { allowed() }.getOrDefault(false)
        val (incident, alert) = mutex.withLock {
            val swept = engine.sweep(System.currentTimeMillis())
            val r = ingest(event, quiet)
            if (r.changed || swept) { persist(); publish() }
            r.story?.let(::toIncident) to r.alert
        }
        if (alert != null) raise(ctx.applicationContext, alert)
        return incident
    }

    /** The correlation step on its own, with no clock and no alert, so the linking rules can be unit-tested with fixed times. */
    internal suspend fun correlate(event: SecurityEvent): Incident? = mutex.withLock {
        if (storyIdOf(event) != null) return@withLock null
        val r = ingest(event, quiet = true)
        if (r.changed) { persist(); publish() }
        r.story?.let(::toIncident)
    }

    private fun ingest(event: SecurityEvent, quiet: Boolean): StoryEngine.Result = engine.ingest(signalsOf(event), quiet)

    private fun signalsOf(e: SecurityEvent): List<Signal> =
        SignalMapper.fromEvent(e.id, e.ts, e.kind.name, e.severity.ordinal, e.title, e.detail, e.source, e.tags, engine.watchWords())

    /** Null for an ordinary event; for one of the engine's own "Attack in progress" events, the story id it carries ("" if none). */
    private fun storyIdOf(event: SecurityEvent): String? {
        if (event.tags.none { it.equals("story", ignoreCase = true) || it.startsWith("story:", ignoreCase = true) }) return null
        return event.tags.firstOrNull { it.startsWith("story:", ignoreCase = true) }?.substringAfter(':').orEmpty()
    }

    /**
     * Reads the events that were logged before this process started and that the engine has not seen: the whole
     * history on the first run after an upgrade, or an event missed by a restart. They build state and never alert.
     */
    private suspend fun catchUp(live: Long = 0L) {
        if (caughtUp) return
        val history = runCatching { EventLog.events.value }.getOrDefault(emptyList())
        mutex.withLock {
            if (caughtUp) return
            val batch = history.asSequence().filter { it.ts < startedAt && it.id != live && storyIdOf(it) == null }
                .sortedBy { it.ts }.map(::signalsOf).filter { it.isNotEmpty() }.toList()
            val n = runCatching { engine.replay(batch) }.onFailure { CrashReporter.recordCaught("IncidentCorrelationEngine.catchUp", it) }.getOrDefault(0)
            val swept = engine.sweep(System.currentTimeMillis())
            caughtUp = true
            if (n > 0 || swept) { persist(); publish() }
        }
    }

    /** On-demand spoken reviews must wait for catch-up, unlike a screen observing a live flow. */
    internal suspend fun reviewSnapshot(): List<Story>? = withContext(Dispatchers.IO) {
        if (!::storeFile.isInitialized) return@withContext null
        catchUp()
        mutex.withLock {
            if (engine.sweep(System.currentTimeMillis())) { persist(); publish() }
            if (storageError && _stories.value.isEmpty()) null else _stories.value
        }
    }

    /** Brings the lists up to date with the clock and with history. Screens call this when they open. */
    fun refresh() {
        scope.launch {
            runCatching {
                catchUp()
                mutex.withLock { if (engine.sweep(System.currentTimeMillis())) { persist(); publish() } }
            }.onFailure { CrashReporter.recordCaught("IncidentCorrelationEngine.refresh", it) }
        }
    }

    /**
     * Manually open an incident from a set of event IDs (analyst workflow). It is listed, never scored, and never alerts.
     */
    suspend fun createManual(
        title: String,
        eventIds: List<Long>,
        indicators: List<String>,
        severity: Severity,
        explanation: String
    ): Incident = withContext(Dispatchers.IO) {
        mutex.withLock {
            val s = engine.createManual(title, eventIds, indicators, severity.ordinal, explanation, System.currentTimeMillis())
            persist(); publish()
            toIncident(s)
        }
    }

    // Readers get the last published list, so they never look at the engine while an event is being taken in.
    fun get(id: String): Incident? = _stories.value.firstOrNull { it.id == id }?.let(::incidentOf)
    fun all(): List<Incident> = _stories.value.map(::incidentOf)
    fun openIncidents(): List<Incident> = _stories.value.filter { it.open }.map(::incidentOf)

    /** "Resolved": closes the story. */
    suspend fun resolve(id: String): Story? = close(id, CloseReason.RESOLVED, "user", "")

    /** "This was me": closes the story and mutes the same chain about the same number, site or app for 30 days. */
    suspend fun thisWasMe(id: String): Story? = close(id, CloseReason.THIS_WAS_ME, "user", "")

    // The screen's buttons call these from the main thread. Sealing and writing the store happens on the I/O dispatcher.
    private suspend fun close(id: String, reason: CloseReason, actor: String, note: String): Story? = withContext(Dispatchers.IO) {
        mutex.withLock {
            val s = engine.close(id, reason, System.currentTimeMillis(), actor, note) ?: return@withLock null
            persist(); publish()
            s
        }
    }

    /**
     * The person gave the all-clear for one finding on its own screen: they confirmed a payee request was real
     * (Trusted payees), said a change was their own doing (Change Watch), or marked a message "not a scam". The sign
     * behind [eventId] leaves its story and the story is judged again on what is left, so it does not go on saying
     * "Attack in progress" about something the person already cleared. Returns at once; never alerts.
     */
    fun retract(eventId: Long) {
        if (eventId == 0L) return
        scope.launch { runCatching { retractNow(eventId) }.onFailure { CrashReporter.recordCaught("IncidentCorrelationEngine.retract", it) } }
    }

    /**
     * The same for a message marked "not a scam" from the activity log, where the caller has the message as it was
     * logged ([kind], [source] and [detail] of the event the button was on) and not its id.
     */
    fun retractMessage(kind: String, source: String, detail: String) {
        scope.launch {
            runCatching {
                val ids = EventLog.events.value.asSequence()
                    .filter { it.kind.name.equals(kind, ignoreCase = true) && it.source == source && it.detail == detail && storyIdOf(it) == null }
                    .map { it.id }.toList()
                for (id in ids) retractNow(id)
            }.onFailure { CrashReporter.recordCaught("IncidentCorrelationEngine.retractMessage", it) }
        }
    }

    /** [retract], waiting for the result. Null when the event is in no story. */
    internal suspend fun retractNow(eventId: Long): Story? = withContext(Dispatchers.IO) {
        mutex.withLock {
            val s = engine.retract(eventId, System.currentTimeMillis()) ?: return@withLock null
            persist(); publish()
            s
        }
    }

    suspend fun updateStatus(
        id: String,
        status: IncidentStatus,
        actor: String = "system",
        note: String = ""
    ): Incident? = when (status) {
        IncidentStatus.RESOLVED, IncidentStatus.CONTAINED -> close(id, CloseReason.RESOLVED, actor, note)
        IncidentStatus.FALSE_POSITIVE -> close(id, CloseReason.THIS_WAS_ME, actor, note)
        IncidentStatus.OPEN, IncidentStatus.INVESTIGATING -> withContext(Dispatchers.IO) {
            mutex.withLock { engine.reopen(id, System.currentTimeMillis(), actor)?.also { persist(); publish() } }
        }
    }?.let(::toIncident)

    suspend fun recordAction(
        id: String,
        action: String,
        result: String,
        actor: String = "system"
    ): Incident? = withContext(Dispatchers.IO) {
        mutex.withLock {
            val s = engine.addNote(id, System.currentTimeMillis(), actor, "$ACTION_PREFIX$action$ACTION_ARROW$result") ?: return@withLock null
            persist(); publish()
            toIncident(s)
        }
    }

    // ── The alert ──────────────────────────────────────────────────────────────────────────────────────────────

    /** One log entry and one notification for a story that just became an attack in progress, or just turned critical. */
    private fun raise(ctx: Context, alert: StoryEngine.Alert) {
        runCatching {
            val s = rendered(alert.story)
            val severity = if (alert.band >= 2) Severity.CRITICAL else Severity.HIGH
            val title = "Attack in progress: ${s.title}"
            val clock = SimpleDateFormat("MMM d, h:mm a", Locale.US)
            val detail = buildString {
                appendLine(s.summary)
                s.timeline.forEach { appendLine("${clock.format(Date(it.ts))}  ${it.line.ifBlank { StoryText.phrase(it) }}") }
                if (s.actions.isNotEmpty()) appendLine("What to do now:")
                s.actions.forEach { appendLine("• ${it.text}") }
            }.trim()
            // Whoever installed a spying app may be looking at the screen, so the notice names nothing; the story is inside Vigil.
            val spying = s.signals.any { it.type == SignalType.STALKERWARE }
            // Tagged `story`, so this event is not read back in as a new signal.
            EventLog.add(EventKind.SECURITY, severity, title, detail, source = mainEntity(s), score = s.score / 100f, tags = listOf("story", "story:${s.id}") + (if (spying) listOf(SpyAdvice.TAG_PRIVATE) else emptyList()))
            if (AlertDedup.first("attack story ${s.id} level ${alert.band}"))
                if (spying) Notifier.alert(ctx, SpyAdvice.NOTICE_TITLE, SpyAdvice.NOTICE_TEXT, severity, route = ROUTE)
                else Notifier.alert(ctx, title, listOfNotNull(s.summary, s.actions.firstOrNull()?.text).joinToString(" "), severity, route = ROUTE)
        }.onFailure { CrashReporter.recordCaught("IncidentCorrelationEngine.raise", it) }
    }

    /** The number, website or app the story is mostly about, in the form the event log uses for `source`. */
    private fun mainEntity(s: Story): String {
        val byWeight = s.signals.sortedByDescending { it.type.weight }
        byWeight.firstOrNull { sig -> sig.entities.any { it.startsWith(Entities.PHONE) || it.startsWith(Entities.SENDER) } && sig.subject.isNotBlank() }?.let { return it.subject }
        s.entities.firstOrNull { it.startsWith(Entities.HOST) }?.let { return it.removePrefix(Entities.HOST) }
        s.entities.firstOrNull { it.startsWith(Entities.PKG) }?.let { return it.removePrefix(Entities.PKG) }
        return ""
    }

    // ── Views ──────────────────────────────────────────────────────────────────────────────────────────────────

    /** [lookUpNames] false: use only app names already known in this run, and ask Android for none (see [init]). */
    private fun publish(lookUpNames: Boolean = true) {
        val list = engine.all().map { rendered(it, lookUpNames) }
        _stories.value = list
        _active.value = list.filter { it.state == StoryState.ACTIVE }
    }

    /** The installed app's name for a package, remembered for this run. Null before start-up or when the app is gone. */
    private fun label(pkg: String): String? {
        labels[pkg]?.let { return it.ifEmpty { null } }
        val ctx = appCtx ?: return null
        val name = runCatching { ctx.packageManager.getApplicationLabel(ctx.packageManager.getApplicationInfo(pkg, 0)).toString() }.getOrNull().orEmpty()
        labels[pkg] = name   // an empty name is remembered too, so an uninstalled app is not looked up on every refresh
        return name.ifEmpty { null }
    }

    private fun knownLabel(pkg: String): String? = labels[pkg]?.ifEmpty { null }

    private fun text(t: String, lookUp: Boolean = true): String =
        if ('{' in t) StoryText.render(t, if (lookUp) ::label else ::knownLabel) else t

    /** The story with app names written in. Only for showing; the stored story keeps the package tokens. */
    private fun rendered(s: Story, lookUp: Boolean = true): Story = s.copy(
        title = text(s.title, lookUp), summary = text(s.summary, lookUp), why = s.why.map { text(it, lookUp) },
        actions = s.actions.map { it.copy(text = text(it.text, lookUp)) },
        signals = s.signals.map { it.copy(line = text(it.line, lookUp), subject = text(it.subject, lookUp)) },
    )

    private const val ACTION_PREFIX = "action: "
    private const val ACTION_ARROW = " → "

    private fun toIncident(story: Story): Incident = incidentOf(rendered(story))

    /** [s] already has app names written in. */
    private fun incidentOf(s: Story): Incident {
        val lines = s.timeline.map { it.line.ifBlank { StoryText.phrase(it) } }
        return Incident(
            id = s.id,
            createdAt = s.firstTs,
            updatedAt = s.changedAt,
            title = s.title,
            summary = (listOf(s.summary).filter { it.isNotBlank() } + lines.take(8).map { "• $it" }).joinToString("\n"),
            severity = Severity.entries[s.severity.coerceIn(0, Severity.entries.lastIndex)],
            confidence = when { s.band >= 2 -> ConfidenceLevel.HIGH; s.band == 1 -> ConfidenceLevel.MEDIUM; else -> ConfidenceLevel.LOW },
            status = when {
                s.state == StoryState.FORMING -> IncidentStatus.OPEN
                s.state == StoryState.ACTIVE -> IncidentStatus.INVESTIGATING
                s.closeReason == CloseReason.THIS_WAS_ME || s.closeReason == CloseReason.CLEARED -> IncidentStatus.FALSE_POSITIVE
                else -> IncidentStatus.RESOLVED
            },
            eventIds = s.eventIds,
            indicators = s.entities,
            detectionSources = s.signals.map { it.kind }.filter { it.isNotBlank() }.distinct().ifEmpty { listOf(if (s.manual) "analyst" else "history") },
            correlationExplanation = s.why.lastOrNull() ?: "One event so far. ShieldLark is watching for a follow-up.",
            recommendedActions = s.actions.map { it.text },
            actionsPerformed = s.notes.filter { it.text.startsWith(ACTION_PREFIX) }.map {
                val body = it.text.removePrefix(ACTION_PREFIX)
                ActionRecord(it.ts, body.substringBefore(ACTION_ARROW), body.substringAfter(ACTION_ARROW, ""), it.actor)
            },
            auditHistory = s.notes.map { AuditEntry(it.ts, it.actor, it.text) },
            tags = listOfNotNull("story:${s.id}", s.pattern?.let { "pattern:$it" }),
        )
    }

    // ── Storage ────────────────────────────────────────────────────────────────────────────────────────────────

    private fun load(app: Context) {
        if (!::storeFile.isInitialized) return
        var older = false
        val read = runCatching { storeFile.read { text -> older = isOlderFormat(text); decode(text) } }
        val file = File(app.filesDir, FILE)
        val step = runCatching { StoreRecovery.afterOpen(read.isSuccess, file, StoreStrikes(app, FILE)) }.getOrDefault(StoreRecovery.Step.KEEP_AND_WAIT)
        if (read.isSuccess) {
            val book = read.getOrNull() ?: return
            engine = StoryEngine(book)
            // Rewrite an older store in the current format straight away, so it is converted once.
            if (older) persist()
            return
        }
        Log.w(TAG, "Failed to load incidents")
        // What the person closed or said was their own doing is in the file that could not be read. Reading the whole
        // event history again without it would bring those stories back as if they were new, so this run starts from
        // now: only events from here on are read.
        engine = StoryEngine(StoryBook(seenThroughTs = startedAt))
        caughtUp = true
        if (step == StoreRecovery.Step.START_FRESH) {
            // Second failed start in a row: the file was set aside as "incidents.vjson.bad" and a new store begins.
            storeFile = PrivateRecords(file)
            runCatching { storeFile.read { decode(it) } }
            persist()
            logLater("Attack stories started again from now",
                "ShieldLark could not open its saved attack stories on two starts in a row, so it set that file aside and started a new one. " +
                    "Stories from before today are gone from the list; the alerts themselves are still in your activity log. Nothing else was lost.")
        }
    }

    /**
     * One plain entry in the activity log about something that happened while the app was starting. The activity log
     * is opened after this engine, so the entry is written once start-up has finished.
     */
    private fun logLater(title: String, detail: String) {
        runCatching {
            Handler(Looper.getMainLooper()).post {
                scope.launch { runCatching { EventLog.add(EventKind.SYSTEM, Severity.LOW, title, detail) } }
            }
        }
    }

    /** Before attack stories the store was a bare list of incidents. */
    private fun isOlderFormat(text: String): Boolean = text.trimStart().startsWith("[")

    /** Reads the current store, or the list of incidents an earlier version wrote. Internal so the conversion is unit-tested. */
    internal fun decode(text: String): StoryBook =
        if (isOlderFormat(text)) carryOver(json.decodeFromString<List<Incident>>(text)) else json.decodeFromString<StoryBook>(text)

    /**
     * The earlier version made one open incident per event and never closed any. Those are rebuilt properly from the
     * event log. Incidents the person had already resolved or marked as a false positive are kept as closed records, so
     * their decision stands and the events are not raised again.
     */
    private fun carryOver(old: List<Incident>): StoryBook = StoryBook(stories = old
        .filter { it.status == IncidentStatus.RESOLVED || it.status == IncidentStatus.FALSE_POSITIVE || it.status == IncidentStatus.CONTAINED }
        .sortedByDescending { it.updatedAt }.take(StoryRules.MAX_STORIES / 2)
        .map { inc ->
            Story(
                id = inc.id, state = StoryState.CLOSED,
                closeReason = if (inc.status == IncidentStatus.FALSE_POSITIVE) CloseReason.THIS_WAS_ME else CloseReason.RESOLVED,
                firstTs = inc.createdAt, lastTs = inc.updatedAt, changedAt = inc.updatedAt,
                title = inc.title.take(120), summary = inc.summary.lineSequence().firstOrNull().orEmpty().take(300),
                entities = inc.indicators.take(StoryRules.MAX_ENTITIES), extraEventIds = inc.eventIds, baseSeverity = inc.severity.ordinal,
                why = listOf(inc.correlationExplanation.take(300)),
                notes = inc.auditHistory.takeLast(10).map { StoryNote(it.ts, it.actor, it.change) } + StoryNote(inc.updatedAt, "system", "carried over from the earlier incident list"),
            )
        })

    private fun persist() {
        if (!::storeFile.isInitialized) return
        runCatching {
            storeFile.write(json.encodeToString(engine.snapshot()))
        }.onFailure { Log.w(TAG, "Failed to persist incidents") }
    }
}
