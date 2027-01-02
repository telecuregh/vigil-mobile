package app.vigil.security.parental

import app.vigil.security.i18n.tr
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.edit
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import app.vigil.security.R
import app.vigil.security.VigilApp
import app.vigil.security.antitheft.DeviceAdmin
import app.vigil.security.core.A11y
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Notifier
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import app.vigil.security.edition.Edition
import app.vigil.security.family.Caregiver
import app.vigil.security.license.Licensing
import app.vigil.security.overlay.VigilAccessibilityService
import app.vigil.security.ui.MainActivity
import app.vigil.security.vpnguard.NetworkFilter
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import java.util.concurrent.TimeUnit

/** A child's phone as its parent sees it: which switches were on at the last check-in, and when that was. */
data class ReportingPhone(val name: String, val lastSeen: Long, val paused: Boolean, val offSwitches: List<String>)

/**
 * Notices when parental controls are switched off or tampered with, shows a standing notice on the child's phone while
 * they are on, and, if the parent turned it on behind the PIN, tells the parent through the Vigil family.
 *
 * It must never become hidden surveillance: updates go out only while the notice can be seen on the child's phone, the
 * locked Parental Controls page says exactly what is shared, and only the fixed kinds in [ParentEvent] are ever sent.
 */
object ParentalWatch {
    private const val FILE = "vigil_parental_watch"
    private const val KEY_MEMORY = "memory"
    private const val KEY_SHARE = "share"
    private const val KEY_FAMILIES = "families"
    private const val KEY_LEAVING = "leaving"
    private const val KEY_QUEUE = "queue"
    private const val KEY_HIDDEN = "notice_hidden"
    private const val KEY_LAST_OK = "last_ok"
    private const val KEY_LAST_ERROR = "last_error"
    private const val KEY_SENT_STATE = "sent_state"
    private const val KEY_GUARD = "guard_settings"
    private const val NOTICE_ID = app.vigil.security.core.NoticeIds.PARENTAL_WATCH
    private const val WORK = "vigil_parental_watch"
    private const val WORK_SEND = "vigil_parental_send"
    private const val CHECK_IN_MS = 6 * 3_600_000L
    private const val MAX_QUEUE = 50

    @Serializable
    private data class Pending(val type: String, val at: Long, val family: Long)

    private val json = Json { ignoreUnknownKeys = true }
    // One at a time: checks and sends never overlap, and callers on the main thread never wait.
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    private val lane = Dispatchers.IO.limitedParallelism(1)
    private val scope = CoroutineScope(SupervisorJob() + lane)
    private val ctx: Context get() = VigilApp.instance.applicationContext
    private val sp: SharedPreferences get() = ctx.getSharedPreferences(FILE, Context.MODE_PRIVATE)

    /** True while the Settings pages about Vigil should ask for the parental PIN. Kept ready for [SettingsGuard]. */
    @Volatile var guardSettings = false
        private set

    fun start(context: Context) {
        val app = context.applicationContext
        scope.launch { CrashReporter.guard("ParentalWatch.start") { look(); if (ParentalPin.isSetup || controlsOn()) schedule(app) } }
    }

    /** After a settings change, off the caller's thread. [afterMs] gives Android time to finish switching something off. */
    fun checkSoon(afterMs: Long = 0) {
        scope.launch {
            if (afterMs > 0) delay(afterMs)
            CrashReporter.guard("ParentalWatch.check") { look(); if (controlsOn()) schedule(ctx) }
        }
    }

    fun controlsOn(): Boolean = Licensing.has(Licensing.Feature.PARENTAL) && (ScreenTimeManager.getConfig().enabled || ContentFilter.getConfig().enabled || AppCategoryManager.holdsApps())

    var keepSettingsLocked: Boolean
        get() = sp.getBoolean(KEY_GUARD, true)
        set(v) { sp.edit { putBoolean(KEY_GUARD, v) }; checkSoon() }

    private fun state() = PhoneState(
        controlsOn = controlsOn(),
        accessibility = A11y.isEnabled(ctx, VigilAccessibilityService::class.java),
        usageAccess = ScreenTimeManager.hasPermission(),
        deviceAdmin = Edition.FULL && DeviceAdmin.isActive(ctx),
        webFilterWanted = ContentFilter.getConfig().enabled,
        webFilterNetwork = NetworkFilter.now().inPlace,
    )

    @Synchronized
    private fun look() {
        if (ParentalClock.look(ctx, ScreenTimeManager.getConfig().enabled)) write(ParentEvent.CLOCK_CHANGED)
        CrashReporter.guard("ParentalWatch.apps") { AppCategoryManager.checkInstalled() }
        val now = state()
        val last = sp.getString(KEY_MEMORY, null)?.let { runCatching { json.decodeFromString<WatchMemory>(it) }.getOrNull() } ?: WatchMemory()
        val (events, memory) = WatchRules.compare(last, now, System.currentTimeMillis())
        sp.edit(commit = true) { putString(KEY_MEMORY, json.encodeToString(memory)) }
        guardSettings = Edition.FULL && now.controlsOn && ParentalPin.isSetup && keepSettingsLocked
        showNotice(now.controlsOn)
        checkNoticeVisible(now.controlsOn)
        for (e in events) write(e)
        ParentalRecovery.slowLeftMs()
        send()
    }

    /* ── Events ── */

    fun record(e: ParentEvent) { scope.launch { CrashReporter.guard("ParentalWatch.record") { write(e); send() } } }

    /** One entry in this phone's own log, one notice for a person who may not know, and a place in the queue for the parent. */
    private fun write(e: ParentEvent) {
        val now = ParentalClock.now()
        val key = "at_" + e.name
        val lastAt = if (sp.contains(key)) sp.getLong(key, 0) else null
        // On and off are always told: a quick off, on, off must not leave the parent with the wrong picture.
        val always = e == ParentEvent.CONTROLS_ON || e == ParentEvent.CONTROLS_OFF
        if (!always && !WatchRules.mayRepeat(lastAt, now)) return
        sp.edit { putLong(key, now) }
        EventLog.add(EventKind.PARENTAL, if (e == ParentEvent.CONTROLS_ON) Severity.INFO else Severity.MEDIUM, e.local, "")
        if (!always && e != ParentEvent.PIN_RESET && e != ParentEvent.PIN_REMOVED)
            Notifier.alert(ctx, "Parental controls", e.local + ".", VigilApp.CH_PARENTAL, route = "parental")
        if (sharing && !sp.getBoolean(KEY_HIDDEN, false)) queue(e, now)
    }

    private fun queue(e: ParentEvent, at: Long) {
        saveQueue((queued() + families().map { Pending(e.name, at, it) }).takeLast(MAX_QUEUE))
    }
    private fun queued(): List<Pending> = sp.getString(KEY_QUEUE, null)?.let { runCatching { json.decodeFromString<List<Pending>>(it) }.getOrNull() } ?: emptyList()
    private fun saveQueue(q: List<Pending>) = sp.edit(commit = true) { putString(KEY_QUEUE, json.encodeToString(q)) }

    /* ── The standing notice on the child's phone ── */

    fun noticeCanShow(): Boolean {
        if (!Notifier.canNotify(ctx)) return false
        val ch = ctx.getSystemService(NotificationManager::class.java)?.getNotificationChannel(VigilApp.CH_SERVICE)
        return ch == null || ch.importance != NotificationManager.IMPORTANCE_NONE
    }

    private fun showNotice(on: Boolean) {
        val nm = NotificationManagerCompat.from(ctx)
        if (!on) { nm.cancel(NOTICE_ID); return }
        if (!noticeCanShow()) return
        val open = Intent(ctx, MainActivity::class.java).apply { flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP; putExtra("route", "parental") }
        val pi = PendingIntent.getActivity(ctx, NOTICE_ID, open, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val text = if (sharing) "Your parent is told if they are switched off or someone tries to get around them. Tap to see what is shared."
            else "Limits set by a parent apply to this phone. Tap to see what they cover."
        val n = NotificationCompat.Builder(ctx, VigilApp.CH_SERVICE).setSmallIcon(R.drawable.ic_notif)
            .setContentTitle(tr("Parental controls are on")).setContentText(tr(text)).setStyle(NotificationCompat.BigTextStyle().bigText(tr(text)))
            .setOngoing(true).setOnlyAlertOnce(true).setSilent(true).setShowWhen(false).setContentIntent(pi).setPriority(NotificationCompat.PRIORITY_LOW).build()
        try { nm.notify(NOTICE_ID, n) } catch (_: SecurityException) { }
    }

    /** With the notice hidden the child could be watched without knowing, so the parent hears that one thing and then nothing. */
    private fun checkNoticeVisible(on: Boolean) {
        if (!sharing || !on) return
        val hidden = !noticeCanShow()
        if (hidden == sp.getBoolean(KEY_HIDDEN, false)) return
        if (hidden) queue(ParentEvent.NOTICE_HIDDEN, System.currentTimeMillis())
        sp.edit(commit = true) { putBoolean(KEY_HIDDEN, hidden); if (!hidden) remove(KEY_SENT_STATE) }
    }

    /* ── Telling the parent ── */

    val sharing: Boolean get() = Edition.FULL && sp.getBoolean(KEY_SHARE, false)
    val paused: Boolean get() = sp.getBoolean(KEY_HIDDEN, false)
    val waiting: Int get() = queued().size
    val lastSentAt: Long get() = sp.getLong(KEY_LAST_OK, 0)
    val lastError: String? get() = sp.getString(KEY_LAST_ERROR, null)
    private fun families(): List<Long> = sp.getStringSet(KEY_FAMILIES, null).orEmpty().mapNotNull { it.toLongOrNull() }

    /** Called behind the PIN. Fails, and says why, unless a parent's phone in the family will really be told. */
    suspend fun startSharing(): Result<Int> = withContext(lane) {
        runCatching {
            check(noticeCanShow()) { "Allow notifications for ShieldLark first. The child must be able to see that controls are on." }
            check(controlsOn()) { "Turn parental controls or the web filter on first." }
            check(Prefs.orgToken.isNotBlank()) { "This phone isn't connected to a ShieldLark family yet. Join one in the Family screen." }
            val ids = (Caregiver.http("GET", "/api/family/mine") as? JsonArray).orEmpty().mapNotNull { it.jsonObject["id"]?.jsonPrimitive?.longOrNull }
            check(ids.isNotEmpty()) { "Join your ShieldLark family on this phone first (Family screen)." }
            var parents = 0; val joined = HashSet<String>(); var why: Throwable? = null
            for (id in ids) runCatching { share(id, true) }.onSuccess { parents += it; joined += id.toString() }.onFailure { why = it }
            if (joined.isEmpty()) throw why ?: IllegalStateException("No parent's phone was found in your ShieldLark family.")
            sp.edit(commit = true) {
                putBoolean(KEY_SHARE, true); putStringSet(KEY_FAMILIES, joined); remove(KEY_LEAVING); remove(KEY_QUEUE); putBoolean(KEY_HIDDEN, false)
                putLong(KEY_LAST_OK, System.currentTimeMillis()); putString(KEY_SENT_STATE, stateJson().toString()); remove(KEY_LAST_ERROR)
            }
            showNotice(true); schedule(ctx)
            parents
        }
    }

    /** Works offline: this phone stops at once, and the parent is told that it stopped as soon as there is internet. */
    fun stopSharing() {
        sp.edit(commit = true) {
            putStringSet(KEY_LEAVING, sp.getStringSet(KEY_FAMILIES, null).orEmpty().toSet()); putBoolean(KEY_SHARE, false)
            remove(KEY_FAMILIES); remove(KEY_QUEUE); putBoolean(KEY_HIDDEN, false)
        }
        checkSoon()
    }

    private fun stateJson(): JsonObject { val s = state(); return buildJsonObject {
        put("controls", s.controlsOn); put("accessibility", s.accessibility); put("usageAccess", s.usageAccess); put("deviceAdmin", s.deviceAdmin)
        if (s.webFilterWanted) put("webFilter", s.webFilterNetwork)
    } }

    private fun share(family: Long, on: Boolean): Int =
        (Caregiver.http("POST", "/api/family/$family/parental/share", buildJsonObject { put("enabled", on); if (on) put("state", stateJson()) }) as? JsonObject)
            ?.get("parents")?.jsonPrimitive?.intOrNull ?: 0

    /** Sends what is waiting, then checks in when something changed or six hours passed. Anything unsent stays queued. */
    @Synchronized
    private fun send(): Boolean {
        if (!Edition.FULL) return true   // the Google Play edition reports nothing to a parent
        if (Prefs.orgToken.isBlank()) return true
        var error: Throwable? = null
        for (id in sp.getStringSet(KEY_LEAVING, null).orEmpty().toSet()) runCatching { share(id.toLong(), false) }
            .onSuccess { sp.edit(commit = true) { putStringSet(KEY_LEAVING, sp.getStringSet(KEY_LEAVING, null).orEmpty() - id) } }.onFailure { error = it }
        if (sharing) {
            for (p in queued()) runCatching {
                Caregiver.http("POST", "/api/family/${p.family}/parental/event", buildJsonObject { put("type", p.type); put("at", p.at) })
            }.onSuccess { saveQueue(queued() - p); sp.edit { putLong(KEY_LAST_OK, System.currentTimeMillis()) } }.onFailure {
                // A server from before this kind of event existed will never take it. It stays in this phone's own log.
                if (it.message == "unknown event") saveQueue(queued() - p) else error = it
            }
            val now = System.currentTimeMillis()
            val st = stateJson().toString()
            // Checking in un-pauses this phone on the server, so it waits until the queue is empty and the notice is visible.
            if (error == null && !paused && (st != sp.getString(KEY_SENT_STATE, null) || now - lastSentAt !in 0..CHECK_IN_MS))
                runCatching { families().forEach { share(it, true) } }
                    .onSuccess { sp.edit { putLong(KEY_LAST_OK, now); putString(KEY_SENT_STATE, st) } }.onFailure { error = it }
        }
        val e = error
        sp.edit { if (e == null) remove(KEY_LAST_ERROR) else putString(KEY_LAST_ERROR, e.message ?: "Could not reach ShieldLark's server.") }
        if (e is app.vigil.security.enterprise.EnterpriseClient.Offline) WorkManager.getInstance(ctx).enqueueUniqueWork(WORK_SEND, ExistingWorkPolicy.KEEP,
            OneTimeWorkRequestBuilder<ParentalWatchWorker>().setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()).build())
        return e == null
    }

    /** For the parent's phone: the children's phones that report to it. */
    suspend fun reportingPhones(): Result<List<ReportingPhone>> = withContext(Dispatchers.IO) {
        runCatching {
            val fams = (Caregiver.http("GET", "/api/family/mine") as? JsonArray).orEmpty().map { it.jsonObject }
                .filter { it["isOwner"]?.jsonPrimitive?.booleanOrNull == true || it["role"]?.jsonPrimitive?.contentOrNull == "admin" }
                .mapNotNull { it["id"]?.jsonPrimitive?.longOrNull }
            val names = mapOf("controls" to "controls", "accessibility" to "app limits (accessibility)", "usageAccess" to "screen time (usage access)",
                "deviceAdmin" to "device admin", "webFilter" to "whole-phone web filter")
            fams.flatMap { id ->
                Caregiver.http("GET", "/api/family/$id/parental").jsonObject["phones"]?.jsonArray.orEmpty().map { it.jsonObject }.map { p ->
                    val st = p["state"] as? JsonObject ?: JsonObject(emptyMap())
                    ReportingPhone(p["name"]?.jsonPrimitive?.contentOrNull ?: "Family member", p["lastSeen"]?.jsonPrimitive?.longOrNull ?: 0,
                        p["paused"]?.jsonPrimitive?.booleanOrNull == true, names.filter { (k, _) -> st[k]?.jsonPrimitive?.booleanOrNull == false }.values.toList())
                }
            }
        }
    }

    private fun schedule(c: Context) {
        WorkManager.getInstance(c).enqueueUniquePeriodicWork(WORK, ExistingPeriodicWorkPolicy.KEEP,
            PeriodicWorkRequestBuilder<ParentalWatchWorker>(15, TimeUnit.MINUTES).build())
    }

    internal suspend fun work() = withContext(lane) { CrashReporter.guard("ParentalWatch.work") { look() } }
}

/** Every 15 minutes, the shortest Android allows: notices what changed while Vigil was closed, and sends what is waiting. */
class ParentalWatchWorker(c: Context, p: WorkerParameters) : CoroutineWorker(c, p) {
    override suspend fun doWork(): Result { ParentalWatch.work(); return Result.success() }
}
