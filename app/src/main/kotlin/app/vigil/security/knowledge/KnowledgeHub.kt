package app.vigil.security.knowledge

import app.vigil.security.train.OwnerFiles
import android.content.Context
import android.telephony.TelephonyManager
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.PrivateRecords
import app.vigil.security.core.Severity
import app.vigil.security.breachlist.BreachWatch
import app.vigil.security.license.Licensing
import app.vigil.security.malware.AppCheck
import app.vigil.security.threatintel.ThreatIntelEngine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import java.io.File
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

/** Everything the Knowledge screen shows. Every number is counted from the pack that is really loaded. */
data class KnowledgeStatus(
    /** False until the pack has been read from storage. */
    val loaded: Boolean = false,
    /** 0 means only the knowledge built into the app is in use. */
    val version: Int = 0,
    val issuedAt: Long = 0,
    val source: PackSource = PackSource.SEED,
    val playbooks: Int = 0,
    val patterns: Int = 0,
    val quietPatterns: Int = 0,
    val skippedPatterns: Int = 0,
    val indicators: Int = 0,
    val checking: Boolean = false,
    val lastCheck: Long = 0,
    val lastSuccess: Long = 0,
    val lastResult: String = "",
    /** Why the most recent check failed, in plain words; "" when it went well or none has run. */
    val lastFailure: String = "",
    /** A saved update that could not be used, in plain words, or "". */
    val note: String = "",
    val improveDetection: Boolean = false,
    val mobileData: Boolean = false,
    /** After three days without a check, a small update may use mobile data (see [MobileRule]). */
    val mobileBackup: Boolean = true,
    /** False when the plan does not include knowledge updates: the built-in knowledge is used and nothing is fetched. */
    val updatesAllowed: Boolean = true,
)

/**
 * The on-phone security knowledge: the playbooks the assistant answers from, the extra wording patterns the message
 * screening uses, and the indicators handed to threat intelligence. It starts from the seed pack inside the app and
 * keeps itself current with signed packs from Vigil's server.
 *
 * A pack can only add knowledge and detections. Nothing here can mark something safe, lower a verdict or switch a
 * protection off.
 */
object KnowledgeHub {
    /** Set by the app to the license check. When it returns false: no downloads, no pattern matching, no events. */
    @Volatile var allowed: () -> Boolean = { true }

    private const val SETTINGS = "knowledge_settings"
    private const val KEY_IMPROVE = "improve_detection"
    private const val KEY_REFUSED = "last_refused"
    private const val COUNTS_FILE = "knowledge_counts.vjson"

    private val _status = MutableStateFlow(KnowledgeStatus())
    val status: StateFlow<KnowledgeStatus> get() = _status

    @Volatile private var app: Context? = null
    @Volatile private var active: ActiveKnowledge = ActiveKnowledge.EMPTY
    @Volatile private var loaded = false
    @Volatile private var improve = false
    private var counts = PatternCounts()
    private var countsFile: PrivateRecords? = null
    private val loadLock = Any()
    private val syncLock = Any()
    private val publishLock = Any()
    /** Checks asked for or running. The only source of "Checking…": each one is taken back in a `finally`, so it cannot stick. */
    private val checks = AtomicInteger(0)
    /** The plan answer the schedule and the threat list were last set up for; null before the first time. */
    private var appliedPlan: Boolean? = null
    private val background = Executors.newSingleThreadExecutor { r -> Thread(r, "vigil-knowledge").apply { isDaemon = true } }

    // Throwable, not Exception: a very large pack can run the phone out of memory while it is read, and that must leave
    // this feature idle, not take the app down.
    private inline fun guarded(label: String, block: () -> Unit) {
        try { block() } catch (t: Throwable) { CrashReporter.recordCaught("KnowledgeHub.$label", t) }
    }

    internal fun isAllowed() = runCatching { allowed() }.getOrDefault(false)

    /**
     * Call once from the app's start-up. Returns at once: reading the pack, handing indicators to threat intelligence
     * and scheduling the daily check all happen on a background thread. Calling it again does nothing.
     */
    fun init(ctx: Context) {
        if (app != null) return
        synchronized(loadLock) { if (app != null) return; app = ctx.applicationContext }
        guarded("init") {
            background.execute {
                guarded("load") { ensureLoaded() }
                guarded("plan") { followPlan() }
            }
        }
        // A plan bought, changed or removed while the app runs takes effect at once. (The first value arrives right
        // away and finds nothing to do.) A plan that simply runs out is noticed at the next daily check.
        CoroutineScope(SupervisorJob() + Dispatchers.Default).launch {
            Licensing.current.collect { planMayHaveChanged() }
        }
    }

    /**
     * Called when the license changed or was just confirmed online (a new license counts only after that). Returns at
     * once, and does nothing when the plan still gives the same answer.
     */
    fun planMayHaveChanged() {
        if (app == null) return
        guarded("planChanged") { background.execute { guarded("plan") { followPlan() } } }
    }

    /**
     * Brings the daily job and the threat list in line with the plan. Allowed: the job is scheduled and the pack's
     * indicators count. Not allowed: the job is cancelled and the indicators stop counting.
     */
    @Synchronized private fun followPlan() {
        val ctx = app ?: return
        val now = isAllowed()
        if (appliedPlan == now) return
        if (now) KnowledgeSync.schedule(ctx) else KnowledgeSync.cancel(ctx)
        // Without a loaded pack there is nothing to hand over yet; this runs again at the next check.
        if (loaded) { if (now) applyIndicators() else { ThreatIntelEngine.clearPack(); AppCheck.applyPack(null); BreachWatch.applyPack(ctx, null, 0) }; appliedPlan = now }
        publish()
    }

    /** Reads the pack if that has not happened yet. Blocks the caller while it does, so never call it on the main thread. */
    private fun ensureLoaded(): Boolean {
        if (loaded) return true
        val ctx = app ?: return false
        synchronized(loadLock) {
            if (loaded) return true
            active = KnowledgeStore.get(ctx).load()
            improve = ctx.getSharedPreferences(SETTINGS, Context.MODE_PRIVATE).getBoolean(KEY_IMPROVE, false)
            guarded("counts") {
                val file = PrivateRecords(File(ctx.filesDir, COUNTS_FILE))
                counts = file.read { PatternCounts.decode(it) } ?: PatternCounts()
                countsFile = file
            }
            loaded = true
        }
        publish()
        // The indicators are handed to threat intelligence by followPlan(), which always runs after a load.
        return true
    }

    /** [ensureLoaded] for the callers that answer a question: a pack that cannot be read is "no knowledge", not a crash. */
    private fun ready(): Boolean = try { ensureLoaded() } catch (t: Throwable) { CrashReporter.recordCaught("KnowledgeHub.load", t); false }

    /** For background work that must use the newest rules: loads the pack and hands it over, if that has not happened yet. Blocking. */
    fun waitUntilReady() { if (ready()) guarded("plan") { followPlan() } }

    /** Pack indicators only ever add to threat intelligence. The engine replaces the previous pack's set as a whole. */
    private fun applyIndicators() {
        if (!isAllowed()) return
        val now = active
        ThreatIntelEngine.applyPack(now.pack.indicators, now.version, now.issuedAt)
        AppCheck.applyPack(now.pack.appRules)
        app?.let { BreachWatch.applyPack(it, now.pack.breaches, now.issuedAt) }
    }

    // One at a time, reading every field fresh inside the lock, so an older snapshot can never land after a newer one.
    private fun publish() {
        val ctx = app ?: return
        synchronized(publishLock) { _status.value = currentStatus(ctx) }
    }

    private fun currentStatus(ctx: Context): KnowledgeStatus {
        val now = active
        return KnowledgeStatus(
            loaded = loaded, version = now.version, issuedAt = now.issuedAt, source = now.source,
            playbooks = now.pack.playbooks.size, patterns = now.patterns.size, quietPatterns = now.patterns.quietCount,
            skippedPatterns = now.patterns.skipped, indicators = now.pack.indicators.size, checking = checks.get() > 0,
            lastCheck = KnowledgeSync.lastCheck(ctx), lastSuccess = KnowledgeSync.lastOk(ctx), lastResult = KnowledgeSync.lastResult(ctx),
            lastFailure = KnowledgeSync.lastFailure(ctx), note = now.note.orEmpty(), improveDetection = improve,
            mobileData = KnowledgeSync.mobileData(ctx), mobileBackup = KnowledgeSync.mobileBackup(ctx), updatesAllowed = isAllowed(),
        )
    }

    // ── Answers ──────────────────────────────────────────────────────────────────────────────────────────────────

    /**
     * The playbooks that confidently answer [query], best first; empty when the knowledge has nothing. [country] is a
     * two-letter code ([country] with a context gives the phone's). Reads the pack on first use, so call it from a
     * background thread.
     */
    fun search(query: String, country: String = ""): List<SearchHit> {
        if (!ready()) return emptyList()
        return try { active.search.search(query, country) } catch (t: Throwable) { CrashReporter.recordCaught("KnowledgeHub.search", t); emptyList() }
    }

    /** Guides for the on-device model to read, less strict than [search]. See [KnowledgeSearch.candidates]. */
    fun candidates(query: String, country: String = "", limit: Int = 2): List<Playbook> =
        if (!ready()) emptyList() else try { active.search.candidates(query, country, limit) } catch (t: Throwable) { CrashReporter.recordCaught("KnowledgeHub.candidates", t); emptyList() }

    fun playbook(id: String): Playbook? = if (ready()) active.search.byId(id) else null

    /** The most recently updated playbooks, for browsing and for "what is new?". */
    fun newest(limit: Int = 20): List<Playbook> =
        if (!ready()) emptyList() else active.pack.playbooks.sortedByDescending { it.updated }.take(limit.coerceAtLeast(0))

    /** Version and date of the knowledge in use (0 and the seed's date while only the built-in pack is loaded). */
    fun packVersion(): Int = if (ready()) active.version else 0
    fun packDate(): Long = if (ready()) active.issuedAt else 0L

    /** The phone's country as a two-letter code: the network it is on, else its SIM, else the language region. */
    fun country(ctx: Context): String {
        val tm = runCatching { ctx.getSystemService(TelephonyManager::class.java) }.getOrNull()
        val code = runCatching { tm?.networkCountryIso }.getOrNull().orEmpty().ifBlank { runCatching { tm?.simCountryIso }.getOrNull().orEmpty() }
            .ifBlank { Locale.getDefault().country }
        return code.uppercase(Locale.ROOT).takeIf { it.length == 2 }.orEmpty()
    }

    // ── Screening ────────────────────────────────────────────────────────────────────────────────────────────────

    /**
     * What the pack's wording patterns find in a message. Fast, and never blocks: until the pack has been read, or
     * when the plan does not include it, the answer is "nothing". Only pattern ids are ever counted, and only when the
     * person switched on "Help improve detection".
     */
    fun matchMessage(text: String): PatternMatch {
        if (!loaded || !isAllowed()) return PatternMatch.NONE
        val match = try { active.patterns.match(text) } catch (t: Throwable) { CrashReporter.recordCaught("KnowledgeHub.match", t); PatternMatch.NONE }
        if (improve && !match.isEmpty) {
            counts.matched(match.hits.map { it.id } + match.quietIds)
            saveCountsSoon()
        }
        return match
    }

    /** The person marked a message "not a scam". If a pack pattern matches it, that pattern's false-alarm count goes up. */
    fun noteNotScam(text: String) {
        if (!loaded || !improve || !isAllowed()) return
        guarded("notScam") {
            val match = active.patterns.match(text)
            if (!match.isEmpty) { counts.notScam(match.hits.map { it.id } + match.quietIds); saveCountsSoon() }
        }
    }

    private fun saveCountsSoon() = guarded("counts") { background.execute { guarded("saveCounts") { countsFile?.write(counts.encode()) } } }

    // ── Settings ─────────────────────────────────────────────────────────────────────────────────────────────────

    /** Off by default. Switching it off also deletes the counts collected so far. */
    fun setImproveDetection(ctx: Context, on: Boolean) {
        improve = on
        ctx.applicationContext.getSharedPreferences(SETTINGS, Context.MODE_PRIVATE).edit().putBoolean(KEY_IMPROVE, on).apply()
        if (!on) { counts.clear(); saveCountsSoon() }
        publish()
    }

    fun setMobileData(ctx: Context, on: Boolean) {
        KnowledgeSync.setMobileData(ctx, on)
        publish()
    }

    fun setMobileBackup(ctx: Context, on: Boolean) {
        KnowledgeSync.setMobileBackup(ctx, on)
        publish()
    }

    // ── Updates ──────────────────────────────────────────────────────────────────────────────────────────────────

    /** "Check now": returns at once; the result arrives in [status]. */
    fun checkNow(ctx: Context) {
        guarded("files") { OwnerFiles.checkNow(ctx) }
        if (app == null) init(ctx)
        if (!checks.compareAndSet(0, 1)) return
        publish()
        try {
            background.execute { try { guarded("sync") { syncBlocking(ctx) } } finally { checkDone() } }
        } catch (t: Throwable) {
            checkDone()
            CrashReporter.recordCaught("KnowledgeHub.checkNow", t)
        }
    }

    private fun checkDone() {
        checks.decrementAndGet()
        guarded("publish") { publish() }
    }

    /**
     * One check for a newer pack, on the calling background thread. Null when the plan does not include updates (then
     * nothing is fetched). Used by "Check now" and by the daily job. A pack larger than [maxBytes] is left for later.
     */
    fun syncBlocking(ctx: Context, maxBytes: Long = PackLimits.MAX_BYTES): SyncResult? {
        if (app == null) init(ctx)
        ensureLoaded()
        val appCtx = app ?: return null
        followPlan()
        if (!isAllowed()) { publish(); return null }
        checks.incrementAndGet()
        try { return sync(appCtx, maxBytes) } finally { checkDone() }
    }

    private fun sync(appCtx: Context, maxBytes: Long): SyncResult {
        return synchronized(syncLock) {
            publish()
            val before = active.version
            val result = try { KnowledgeSync.check(appCtx, maxBytes) } finally { active = KnowledgeStore.get(appCtx).active() }
            if (result.outcome == SyncOutcome.UPDATED && active.version != before) {
                guarded("indicators") { applyIndicators() }
                guarded("event") {
                    EventLog.add(EventKind.UPDATE, Severity.INFO, "Security knowledge updated to version ${active.version}",
                        "${active.pack.playbooks.size} playbooks, ${active.patterns.size} wording patterns and ${active.pack.indicators.size} indicators. " +
                            "Issued ${AnswerCards.date(active.issuedAt)}.", source = "knowledge", tags = listOf("knowledge"))
                }
            }
            if (result.outcome == SyncOutcome.REFUSED) guarded("refused") { recordRefusal(appCtx, result) }
            guarded("feedback") { sendCounts(appCtx) }
            result
        }
    }

    /**
     * A pack that fails its checks is listed once in the activity log (never as a notification). A bad signature or
     * altered bytes are worth a second look, so those are listed as suspicious; the rest are informational.
     */
    private fun recordRefusal(ctx: Context, result: SyncResult) {
        val key = "${result.refusal}|${result.detail}"
        val sp = ctx.getSharedPreferences(SETTINGS, Context.MODE_PRIVATE)
        if (sp.getString(KEY_REFUSED, "") == key) return
        sp.edit().putString(KEY_REFUSED, key).apply()
        if (result.refusal == Refusal.NOT_NEWER) return
        val serious = result.refusal == Refusal.BAD_SIGNATURE || result.refusal == Refusal.WRONG_HASH
        EventLog.add(EventKind.UPDATE, if (serious) Severity.MEDIUM else Severity.LOW, "A knowledge update was refused",
            result.plain + if (result.detail.isNotEmpty()) " (${result.detail})" else "", source = "knowledge", tags = listOf("knowledge"))
    }

    private fun sendCounts(ctx: Context) {
        if (!improve || counts.isEmpty()) return
        val batch = PatternCounts.batch(counts.snapshot())
        if (batch.isEmpty()) return
        if (KnowledgeSync.sendFeedback(ctx, PatternCounts.body(batch))) {
            counts.subtract(batch)
            countsFile?.write(counts.encode())
        }
    }
}
