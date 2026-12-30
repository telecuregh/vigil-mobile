package app.vigil.security.baseline

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.database.ContentObserver
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import android.telecom.TelecomManager
import androidx.core.content.ContextCompat
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import app.vigil.security.core.AlertDedup
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.Severity
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

/**
 * Baseline and drift: learns what is normal on this phone and flags what changes. Everything happens on the phone; this
 * feature makes no network calls.
 *
 * The parts: [BaselineCollector] reads the phone, [BaselineEngine] compares and rates (pure Kotlin, unit-tested),
 * [BaselineStore] keeps the result sealed on disk, and this object runs the checks, writes the security events and
 * exposes [state] to [BaselineScreen].
 *
 * A check runs: about every six hours; a few seconds after an app is installed, updated or removed; a few seconds
 * after one of the watched settings changes (while Vigil's process is alive); and when the app calls [checkSoon] (a
 * phone call ended, Vigil's accessibility service connected, the app was opened). After a call two more checks follow
 * a few minutes apart, because a scam caller often gets the victim to change something shortly after hanging up.
 */
object Baseline {
    /**
     * The plan check, set by the app. While it returns false nothing is collected, no event is written and no
     * notification is posted. A check that is already scheduled looks again when it runs.
     */
    @Volatile var allowed: () -> Boolean = { true }

    /** What the screen shows. [data] is the engine's state; the lists on screen are derived from it by the engine. */
    data class UiState(
        val loaded: Boolean = false,
        val checking: Boolean = false,
        /** The saved baseline exists but could not be opened; what is learned now lasts until the app restarts. */
        val storeError: Boolean = false,
        /** The last attempt to save failed; the next check tries again. */
        val saveError: Boolean = false,
        val data: BaselineState = BaselineState(),
    )

    /** One line for the Protection Hub, built from the real state. */
    data class Health(
        val everChecked: Boolean, val learning: Boolean, val needsReview: Int, val watchedItems: Int,
        val unavailableFacets: Int, val storeError: Boolean, val detail: String,
    )

    const val ROUTE = "baseline"
    /** The name people see for this feature, used by the screen and offered to the Protection Hub. */
    const val TITLE = "Change Watch"
    internal const val KEY_REASON = "reason"
    internal const val KEY_SOON = "soon"

    internal const val WORK_PERIODIC = "vigil_baseline_check"
    private const val WORK_SOON = "vigil_baseline_soon"
    private const val WORK_FOLLOW_1 = "vigil_baseline_after_call_1"
    private const val WORK_FOLLOW_2 = "vigil_baseline_after_call_2"
    private const val PERIOD_HOURS = 6L
    private const val FOLLOW_UP_1_MS = 6 * 60_000L
    private const val FOLLOW_UP_2_MS = 20 * 60_000L
    /** Small settings file of this feature: only the time the last phone call ended (never who it was with). */
    private const val PREFS = "vigil_baseline_run"
    private const val KEY_CALL_ENDED_AT = "call_ended_at"
    private const val WAS_ME = " (you said this was you)"
    private const val NOT_ME = " (you said this was not you)"

    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> get() = _state

    /** Guards [data]. Held only for quick, in-memory work, so the screen never waits on a read of the phone. */
    private val lock = Any()
    /** One check at a time. */
    private val checkLock = Any()
    private val loadLock = Any()
    private val soonLock = Any()
    private val io = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "vigil-baseline").apply { isDaemon = true } }

    private var data = BaselineState()
    @Volatile private var engine: BaselineEngine? = null
    @Volatile private var store: BaselineStore? = null
    @Volatile private var checking = false
    @Volatile private var started = false
    @Volatile private var periodicScheduled = false
    private val reported = HashSet<String>()

    private val planner = CheckPlanner()
    /** Timers used only when WorkManager is not ready yet. Guarded by soonLock. */
    private val timers = HashMap<String, ScheduledFuture<*>>()

    /**
     * Called once from the application's onCreate, after WorkManager is initialized. Returns at once: the saved
     * baseline is opened on a background thread, the periodic check is scheduled, the watchers are registered and a
     * first check is requested. Never throws.
     */
    fun init(ctx: Context) {
        try {
            val app = ctx.applicationContext ?: ctx
            synchronized(loadLock) { if (started) return; started = true }
            io.execute { guard("Baseline.load") { ensureLoaded(app) } }
            ensurePeriodic(app)
            guard("Baseline.watch") { watch(app) }
            // Android starts Vigil's process many times a day. A phone looked at minutes ago needs no look for that alone.
            if (CheckPlanner.startupDue(BaselineStore.lastCheckAt(app), System.currentTimeMillis())) checkSoon(app, Trigger.STARTUP)
        } catch (t: Throwable) { report("Baseline.init", t) }
    }

    /** True when the plan allows this feature right now. A plan check that fails counts as "no". */
    fun permitted(): Boolean = try { allowed() } catch (_: Throwable) { false }

    /**
     * Reads the phone now and returns the entries this check created. Blocking: call it from a background thread.
     * Does nothing and returns an empty list while the plan does not allow the feature. Never throws.
     */
    fun checkNow(ctx: Context, reason: String): List<Drift> {
        if (!permitted()) return emptyList()
        val app = ctx.applicationContext ?: ctx
        return try {
            synchronized(checkLock) { run(app, reason) }
        } catch (t: Throwable) {
            report("Baseline.checkNow", t)
            emptyList()
        } finally {
            checking = false
            runCatching { publish() }
        }
    }

    /**
     * Asks for a check in about twenty seconds and returns at once; safe on the main thread. Calls that arrive close
     * together become one check. The check is handed to WorkManager, so it still runs if Android stops Vigil's process
     * in the meantime (a call-state broadcast may be the only reason the process was started).
     */
    fun checkSoon(ctx: Context, reason: String) {
        try {
            if (!permitted()) return
            val app = ctx.applicationContext ?: ctx
            val plan = planner.request(reason, SystemClock.elapsedRealtime())
            // Each new request pushes the check back a little, so a burst is read once; REPLACE restarts the timer. A
            // start-up request never replaces: the queued check may be the very reason this process was started.
            if (plan is CheckPlanner.Plan.Schedule)
                schedule(app, WORK_SOON, plan.reason, CheckPlanner.DEBOUNCE_MS, if (plan.restart) ExistingWorkPolicy.REPLACE else ExistingWorkPolicy.KEEP, soon = true)
            if (reason == Trigger.CALL_ENDED) {
                // Remembered on disk too: the check that finds the change may run in a later process.
                runCatching { app.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putLong(KEY_CALL_ENDED_AT, System.currentTimeMillis()).apply() }
                schedule(app, WORK_FOLLOW_1, Trigger.AFTER_CALL, FOLLOW_UP_1_MS, ExistingWorkPolicy.REPLACE, soon = false)
                schedule(app, WORK_FOLLOW_2, Trigger.AFTER_CALL, FOLLOW_UP_2_MS, ExistingWorkPolicy.REPLACE, soon = false)
            }
        } catch (t: Throwable) { report("Baseline.checkSoon", t) }
    }

    /** "This was me": the change becomes part of what is normal on this phone. */
    fun approve(id: String) = decide(id, mine = true)

    /** "Not me": the change stays flagged until it is no longer on the phone. */
    fun reject(id: String) = decide(id, mine = false)

    /** Locks a critical facet's list as it stands; later additions are flagged at HIGH. */
    fun lock(facet: Facet) = mutate("Baseline.lock") { e, s, now -> e.lock(s, facet, now) }

    fun unlock(facet: Facet) = mutate("Baseline.unlock") { e, s, _ -> e.unlock(s, facet) }

    internal fun care(on:Boolean) = mutate("Baseline.care") { _, s, _ ->
        s.copy(care=if (on) s.care ?: CareHistory() else null)
    }

    fun activity(on: Boolean) = mutate("Baseline.activity") { _, s, _ ->
        s.copy(activity = if (on) s.activity ?: ActivityProfile() else null)
    }

    /** Ends the learning period for the app lists now, after the person looked at what was learned. */
    fun watchNow() = mutate("Baseline.watchNow") { e, s, now -> e.establish(s, now) }

    /**
     * Forgets what was learned and takes a fresh, silent first snapshot. Entries the person marked "Not me" stay
     * flagged. Returns at once; the work runs in the background.
     */
    fun relearn(ctx: Context) {
        try {
            val app = ctx.applicationContext ?: ctx
            io.execute {
                guard("Baseline.relearn") {
                    val e = ensureLoaded(app)
                    // A saved file that cannot be opened is replaced only here, because the person asked to start over.
                    if (store?.error == true) store?.reset()
                    synchronized(lock) { data = e.relearn(data, System.currentTimeMillis()) }
                    save(); publish()
                    checkNow(app, Trigger.RELEARN)
                }
            }
        } catch (t: Throwable) { report("Baseline.relearn", t) }
    }

    fun health(): Health {
        val ui = _state.value
        val s = BaselineEngine("").summary(ui.data)
        val detail = when {
            !ui.loaded || !s.everChecked -> "Has not looked at this phone yet"
            s.needsReview > 0 -> "${s.needsReview} ${if (s.needsReview == 1) "change needs" else "changes need"} your review"
            ui.storeError -> "Could not open what it had learned; open to start again"
            s.learning -> "Learning what is normal on this phone · ${s.watchedItems} things watched"
            else -> "Watching ${s.watchedItems} things · nothing to review"
        }
        return Health(s.everChecked, s.learning, s.needsReview, s.watchedItems, s.facetsUnavailable, ui.storeError, detail)
    }

    // ---- the check ----

    private fun run(app: Context, reason: String): List<Drift> {
        val e = ensureLoaded(app)
        if (!periodicScheduled) ensurePeriodic(app)
        checking = true
        publish()
        val before = synchronized(lock) { data }
        val now = System.currentTimeMillis()
        val full = CheckPlanner.wantsAppList(reason, before.facet(Facet.APPS).lastAt, Build.FINGERPRINT.orEmpty() != before.fingerprint, now)
        val facets = if (full) Facet.entries.toSet() else BaselineCollector.QUICK
        // A change found within half an hour of a call ending says so in its text: that is the remote-access scam pattern.
        val callEnded = runCatching { app.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getLong(KEY_CALL_ENDED_AT, 0L) }.getOrDefault(0L)
        val call = if (callEnded in 1..now && now - callEnded <= Policy.AFTER_CALL_WINDOW_MS) callEnded else 0L
        // The phone is read outside the lock; only the comparison holds it.
        val obs = BaselineCollector.collect(app, facets, reason, call)
        val first = synchronized(lock) { e.observe(data, obs).also { data = it.state } }
        if (before.care != null) {
            val reading=runCatching { CareReading.read(app,obs.at) }.getOrNull()
            if (reading!=null) synchronized(lock) {
                data=data.copy(care=data.care?.learn(reading,data.drifts.any { it.live }))
            }
        }
        if (before.activity != null) {
            val bytes = runCatching {
                val rx = android.net.TrafficStats.getTotalRxBytes()
                val tx = android.net.TrafficStats.getTotalTxBytes()
                if (rx < 0 || tx < 0) -1L else rx + tx
            }.getOrDefault(-1L)
            synchronized(lock) {
                val apps = data.facet(Facet.APPS).takeIf { it.available && it.lastAt == obs.at }?.items?.size
                data = data.copy(activity = data.activity?.learn(obs.at, android.os.SystemClock.elapsedRealtime(), bytes,
                    apps, data.drifts.any { it.live }))
            }
        }
        val created = first.created.map { it.id }.toMutableSet()

        // Proof before alarm: anything about to buzz the phone is read a second time. If it is no longer there, the
        // engine closes the entry and no alert goes out.
        val again = first.announce.filter { it.severity >= Severity.HIGH && !it.alerted }.mapNotNull { Facet.of(it.facet) }.toSet()
        if (again.isNotEmpty()) {
            val confirm = BaselineCollector.collect(app, again, reason, call)
            val second = synchronized(lock) { e.observe(data, confirm).also { data = it.state } }
            created += second.created.map { it.id }
        }
        // Saved before the events are written, so a stop in between repeats at most the event, never loses the finding.
        save()
        announce(app, e)
        save()
        planner.finished(SystemClock.elapsedRealtime())
        return synchronized(lock) { data.drifts.filter { it.id in created } }
    }

    /** Writes the security event for every entry that still needs one, and notifies once for HIGH and above. */
    private fun announce(app: Context, e: BaselineEngine) {
        val pending = synchronized(lock) { e.pendingAnnouncements(data) }
        for (d in pending) {
            if (!permitted()) return
            val event = EventLog.add(EventKind.SECURITY, d.severity, d.title, d.detail, source = DriftEvents.source(d), tags = DriftEvents.tags(d))
            if (DriftEvents.shouldAlert(d)) {
                val text = d.summary.ifBlank { "Tap to review." }
                if (AlertDedup.first("${d.title}\n$text")) runCatching { Notifier.alert(app, d.title, text, d.severity, route = ROUTE) }
            }
            synchronized(lock) { data = e.markAnnounced(data, d.id, event.id, alerted = d.severity >= Severity.HIGH) }
        }
    }

    // ---- decisions ----

    private fun decide(id: String, mine: Boolean) {
        try {
            val e = engine ?: return
            val now = System.currentTimeMillis()
            val changed: Drift? = synchronized(lock) {
                val before = data.drifts.firstOrNull { it.id == id }
                data = if (mine) e.approve(data, id, now) else e.reject(data, id, now)
                data.drifts.firstOrNull { it.id == id }?.takeIf { it != before }
            }
            if (changed == null) return
            publish()
            io.execute { guard("Baseline.decide") { reflectInLog(e, changed, mine); save(); publish() } }
        } catch (t: Throwable) { report("Baseline.decide", t) }
    }

    /**
     * Keeps the activity log in step with the person's answer. "This was me" leaves the record in the history but it
     * no longer counts as a threat. "Not me" raises the record to the entry's level, or writes one if the change was
     * only a quiet note until now.
     */
    private fun reflectInLog(e: BaselineEngine, d: Drift, mine: Boolean) {
        if (mine) {
            if (d.eventId != 0L) EventLog.relabel({ it.id == d.eventId }) {
                it.copy(severity = Severity.INFO, title = it.title.removeSuffix(NOT_ME).removeSuffix(WAS_ME) + WAS_ME)
            }
            // The person's own doing is no longer a sign in an attack story.
            app.vigil.security.incident.IncidentCorrelationEngine.retract(d.eventId)
            return
        }
        val relabeled = if (d.eventId == 0L) 0 else EventLog.relabel({ it.id == d.eventId }) {
            it.copy(severity = maxOf(it.severity, d.severity), title = it.title.removeSuffix(WAS_ME).removeSuffix(NOT_ME) + NOT_ME)
        }
        if (relabeled == 0 && permitted()) {
            val event = EventLog.add(EventKind.SECURITY, d.severity, d.title + NOT_ME, d.detail, source = DriftEvents.source(d), tags = DriftEvents.tags(d))
            synchronized(lock) { data = e.markAnnounced(data, d.id, event.id, alerted = true) }
        }
    }

    private fun mutate(tag: String, change: (BaselineEngine, BaselineState, Long) -> BaselineState) {
        try {
            val e = engine ?: return
            synchronized(lock) { data = change(e, data, System.currentTimeMillis()) }
            publish()
            io.execute { guard(tag) { save(); publish() } }
        } catch (t: Throwable) { report(tag, t) }
    }

    // ---- loading, saving, publishing ----

    private fun ensureLoaded(app: Context): BaselineEngine {
        engine?.let { return it }
        synchronized(loadLock) {
            engine?.let { return it }
            val s = BaselineStore(app)
            val loaded = s.load()
            synchronized(lock) { data = loaded }
            store = s
            val e = BaselineEngine(app.packageName)
            engine = e
            publish()
            return e
        }
    }

    private fun save() {
        val s = synchronized(lock) { data }
        store?.save(s)
    }

    /** Published under the lock, so the screen can never be handed an older state after a newer one. */
    private fun publish() {
        synchronized(lock) {
            _state.value = UiState(loaded = engine != null, checking = checking, storeError = store?.error == true, saveError = store?.saveFailed == true, data = data)
        }
    }

    // ---- scheduling ----

    internal fun ensurePeriodic(app: Context) {
        try {
            val request = PeriodicWorkRequestBuilder<BaselineWorker>(PERIOD_HOURS, TimeUnit.HOURS)
                .setInputData(workDataOf(KEY_REASON to Trigger.SCHEDULED))
                .build()
            // KEEP: the six-hour rhythm is not restarted every time the app starts. No network or other constraint.
            WorkManager.getInstance(app).enqueueUniquePeriodicWork(WORK_PERIODIC, ExistingPeriodicWorkPolicy.KEEP, request)
            periodicScheduled = true
        } catch (_: Throwable) {
            // WorkManager is not initialized yet. The next check tries again.
            periodicScheduled = false
        }
    }

    private fun schedule(app: Context, name: String, reason: String, delayMs: Long, policy: ExistingWorkPolicy, soon: Boolean) {
        try {
            val request = OneTimeWorkRequestBuilder<BaselineWorker>()
                .setInitialDelay(delayMs, TimeUnit.MILLISECONDS)
                .setInputData(workDataOf(KEY_REASON to reason, KEY_SOON to soon))
                .build()
            WorkManager.getInstance(app).enqueueUniqueWork(name, policy, request)
        } catch (_: Throwable) {
            // WorkManager is not ready (a very early call): a timer inside this process does the same job.
            synchronized(soonLock) {
                timers[name]?.cancel(false)
                timers[name] = io.schedule({ runScheduled(app, reason, soon) }, delayMs, TimeUnit.MILLISECONDS)
            }
        }
    }

    internal fun runScheduled(app: Context, reason: String, soon: Boolean) {
        // Requests folded in after the debounced check was queued may carry a more telling reason.
        checkNow(app, if (soon) planner.begin(reason) else reason)
    }

    // ---- watchers (only while Vigil's process is alive; the scheduled checks cover the rest) ----

    private fun watch(app: Context) {
        val packages = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addDataScheme("package")
        }
        guard("Baseline.watchPackages") {
            ContextCompat.registerReceiver(app, object : BroadcastReceiver() {
                override fun onReceive(context: Context, intent: Intent) {
                    // Vigil updating itself is not a change to look into.
                    if (intent.data?.schemeSpecificPart == app.packageName) return
                    checkSoon(app, Trigger.APP_CHANGED)
                }
            }, packages, ContextCompat.RECEIVER_NOT_EXPORTED)
        }
        guard("Baseline.watchDialer") {
            ContextCompat.registerReceiver(app, object : BroadcastReceiver() {
                override fun onReceive(context: Context, intent: Intent) = checkSoon(app, Trigger.SETTING_CHANGED)
            }, IntentFilter(TelecomManager.ACTION_DEFAULT_DIALER_CHANGED), ContextCompat.RECEIVER_NOT_EXPORTED)
        }
        // Android tells an observer that a setting changed without any permission; the value is read in the check.
        val observer = object : ContentObserver(Handler(Looper.getMainLooper())) {
            override fun onChange(selfChange: Boolean) = checkSoon(app, Trigger.SETTING_CHANGED)
        }
        val settings = listOf(
            Settings.Secure.getUriFor(Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES),
            Settings.Secure.getUriFor("enabled_notification_listeners"),
            Settings.Secure.getUriFor("sms_default_application"),
            Settings.Secure.getUriFor("dialer_default_application"),
            Settings.Secure.getUriFor("always_on_vpn_lockdown"),
            Settings.Global.getUriFor(Settings.Global.ADB_ENABLED),
            Settings.Global.getUriFor("adb_wifi_enabled"),
            Settings.Global.getUriFor("private_dns_mode"),
            Settings.Global.getUriFor("private_dns_specifier"),
        )
        for (uri in settings) runCatching { app.contentResolver.registerContentObserver(uri, false, observer) }
    }

    // ---- errors ----

    private inline fun guard(tag: String, block: () -> Unit) {
        try { block() } catch (t: Throwable) { report(tag, t) }
    }

    /** Recorded once per kind per run, so a repeating fault cannot fill the crash report. */
    private fun report(tag: String, t: Throwable) {
        val first = synchronized(reported) { reported.add(tag) }
        if (first) CrashReporter.recordCaught(tag, t)
    }
}

/** Runs a check for WorkManager: the six-hourly one, the debounced one, and the follow-ups after a call. */
class BaselineWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result {
        try {
            val reason = inputData.getString(Baseline.KEY_REASON) ?: Trigger.SCHEDULED
            val soon = inputData.getBoolean(Baseline.KEY_SOON, false)
            withContext(Dispatchers.IO) { Baseline.runScheduled(applicationContext, reason, soon) }
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            CrashReporter.recordCaught("BaselineWorker", t)
        }
        // Never retried: the next trigger or the next scheduled check covers a run that failed.
        return Result.success()
    }
}
