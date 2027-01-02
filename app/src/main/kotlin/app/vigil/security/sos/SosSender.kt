package app.vigil.security.sos

import android.Manifest
import android.app.AlarmManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.BatteryManager
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import android.telephony.SmsManager
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import app.vigil.security.R
import app.vigil.security.VigilApp
import app.vigil.security.agent.Outbox
import app.vigil.security.antitheft.LocationReporter
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.NoticeIds
import app.vigil.security.core.Notifier
import app.vigil.security.core.Prefs
import app.vigil.security.core.PrivateRecords
import app.vigil.security.core.Severity
import app.vigil.security.family.FamilySosManager
import app.vigil.security.i18n.tr
import app.vigil.security.ui.MainActivity
import app.vigil.security.watch.WatchBridge
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.util.concurrent.atomic.AtomicLong

/** What to send. Built off the main thread, because it may read the family list. */
class SosRequest(val source: SosSource, val message: String, val to: Collection<String>, val from: String = "", val wantsPlace: Boolean = true,
    val battery: Boolean = false, val place: SosPlace? = null, val watch: String = "")

/**
 * The one sender of emergency texts: SOS button, family SOS, watch, crash, fall and Behavior lock. Plain texts, so no internet
 * and no server. Each one is noted down (sealed) before it is handed over, counts as sent only when Android says it left, and is
 * tried again for two hours. An alarm carries on where it stopped if Android closes Vigil; so does the next start of Vigil.
 * What is decided is in [SosRules], what is said in [SosWords].
 */
object SosSender {
    private const val TAG = "SosSender"
    private val json = Json { ignoreUnknownKeys = true }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO + CoroutineExceptionHandler { _, e -> CrashReporter.recordCaught("SosSender", e) })
    private val ids = AtomicLong(0)
    private var file: File? = null
    private var store: PrivateRecords? = null
    private var book: SosBook? = null
    private var pumping = false
    private var pumpUntil = 0L
    private var shown: Pair<String, String>? = null
    private val logged = HashMap<Long, String>()
    private val changes = MutableStateFlow(0)
    private val _results = MutableStateFlow<List<SosResult>>(emptyList())
    /** Newest first. */
    val results: StateFlow<List<SosResult>> get() = _results

    private fun allowed(ctx: Context) = SosManager.hasPermissions(ctx)

    // ---- starting ----

    /** Starts at once and goes on without the caller: leaving the screen does not stop it. Returns the alert's number. */
    fun start(ctx: Context, build: () -> SosRequest): Long {
        val app = ctx.applicationContext
        val now = System.currentTimeMillis()
        val id = ids.updateAndGet { maxOf(it + 1, now) }
        stayAwake(app, SosRules.FIND_FOR + 60_000L)
        scope.launch {
            try {
                val r = try { build() } catch (e: Exception) { CrashReporter.recordCaught("SosSender.build", e); SosRequest(SosSource.FAMILY, Prefs.sosMessage, Prefs.sosContacts) }
                var a = SosRules.open(id, now, r.source, r.from, r.message, r.to, r.wantsPlace, if (r.battery) batteryPct(app) else -1, allowed(app), canText(app), r.watch)
                r.place?.let { a = SosRules.withPlace(a, it) }
                add(app, a)
                keepGoing(app, SosRules.FIND_FOR + 60_000L)
                if (a.problem == null) { if (r.wantsPlace) place(app, a.id, first = true) else change(app, id) { ready(it) } }
            } catch (e: Exception) {
                CrashReporter.recordCaught("SosSender.start", e)
                // Whatever went wrong, the texts must not wait for it.
                change(app, id) { ready(it) }
            }
        }
        return id
    }

    /** What alert [id] did: when each text was answered once, or as far as it got in [waitMs]. */
    suspend fun result(id: Long, waitMs: Long): SosResult {
        withTimeoutOrNull(waitMs) { results.first { l -> l.any { it.alert == id && it.answered } } }
        return results.value.firstOrNull { it.alert == id } ?: SosResult(id, SosSource.BUTTON, id, 1, 0, 1, 0, 0, false, null)
    }

    /** The person ended it. Texts that have not left do not go any more. */
    /** Ends every emergency text that still waits, whoever started it. */
    fun stopAll(ctx: Context) { val app = ctx.applicationContext; scope.launch { open(app).forEach { id -> change(app, id) { SosRules.stop(it, System.currentTimeMillis()) } } } }
    @Synchronized private fun open(ctx: Context) = all(ctx).alerts.filter { SosRules.nextAt(it) != null }.map { it.id }

    fun stop(ctx: Context, id: Long) { val app = ctx.applicationContext; scope.launch { change(app, id) { SosRules.stop(it, System.currentTimeMillis()) } } }

    /** The watch gets the news later, if a text leaves (or none will) after it was told "not yet". */
    fun oweWatch(ctx: Context, id: Long, node: String, request: String = "") { val app = ctx.applicationContext; scope.launch { change(app, id) { it.copy(watch = node, owesWatch = true, watchRequest = request) } } }

    /** After Vigil was closed, or the phone restarted. Texts that still wait go on. */
    fun resume(ctx: Context) {
        val app = ctx.applicationContext
        if (!File(app.filesDir, FILE).exists()) return
        scope.launch {
            try {
                val open = all(app).alerts.filter { SosRules.nextAt(it) != null }
                if (open.isEmpty()) return@launch
                stayAwake(app, SosRules.FIND_FOR)
                keepGoing(app, SosRules.FIND_FOR)
                open.filter { SosRules.searching(it, System.currentTimeMillis()) }.forEach { a -> launch { place(app, a.id, first = false) } }
            } catch (e: Exception) { CrashReporter.recordCaught("SosSender.resume", e) }
        }
    }

    // ---- the place ----

    private fun ready(a: SosAlert) = System.currentTimeMillis().let { now -> a.copy(texts = a.texts.map { if (it.state == TextState.WAITING && it.tries == 0) it.copy(nextAt = now) else it }) }

    /** Waits briefly for a place, lets the texts go with the best one there is, and keeps looking for a fresh one for a few minutes. */
    private suspend fun place(app: Context, id: Long, first: Boolean) {
        val until = SystemClock.elapsedRealtime() + SosRules.FIND_FOR
        val find = scope.async { fresh(app, until) }
        if (first) {
            val now = withTimeoutOrNull(SosRules.PLACE_WAIT) { find.await() }
            val best = now ?: SosRules.best(listOf(LocationReporter.lastKnown(app), FamilySosManager.lastPlace()))
            change(app, id) { a -> ready(if (best == null) a else SosRules.withPlace(a, best)) }
            if (now != null) return
        }
        while (find.isActive && alert(app, id)?.let { SosRules.searching(it, System.currentTimeMillis()) } == true) withTimeoutOrNull(5_000) { find.join() }
        if (find.isActive) { find.cancel(); return }   // ended, or found another way: the GPS goes off
        val later = find.await() ?: return
        change(app, id) { SosRules.withPlace(it, later) }
    }

    @Synchronized private fun alert(ctx: Context, id: Long) = all(ctx).alerts.firstOrNull { it.id == id }

    private suspend fun fresh(app: Context, until: Long): SosPlace? {
        while (true) {
            val left = until - SystemClock.elapsedRealtime()
            if (left <= 0) return null
            val p = try { LocationReporter.getOneShotLocation(app, left)?.let(LocationReporter::place) } catch (e: SecurityException) { return null }
            if (SosRules.fresh(p, System.currentTimeMillis())) return p
            delay(5_000)   // location is switched off, or only an old place came
        }
    }

    private fun batteryPct(ctx: Context) = runCatching { ctx.getSystemService(BatteryManager::class.java).getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY) }.getOrDefault(-1)

    // ---- the list ----

    private const val FILE = "sos-texts.sealed"

    @Synchronized private fun all(ctx: Context): SosBook {
        book?.let { return it }
        val f = File(ctx.filesDir, FILE).also { file = it }
        fun read() = PrivateRecords(f).also { store = it }.read { json.decodeFromString<SosBook>(it) } ?: SosBook()
        val b = try { read() } catch (e: Exception) {
            CrashReporter.recordCaught("SosSender.read", e)
            // Android's key store can fail for a moment, above all right after a restart.
            Thread.sleep(300)
            runCatching { read() }.getOrElse {
                // A list that cannot be read must not stop the next SOS from being kept. It is moved aside, not deleted.
                File(ctx.filesDir, "$FILE.unread").let { old -> old.delete(); if (!f.renameTo(old)) f.delete() }
                runCatching { read() }.getOrDefault(SosBook())
            }
        }
        return SosRules.keep(b, System.currentTimeMillis()).also { k -> book = k; _results.value = k.alerts.map(SosRules::result).sortedByDescending { it.alert } }
    }

    /** An emergency text goes even when it cannot be noted down; it then lasts only as long as Vigil runs. */
    private fun save(ctx: Context, next: SosBook) {
        val old = book ?: SosBook()
        book = next
        runCatching { if (next.alerts.isEmpty()) file?.delete() else store!!.write(json.encodeToString(next)) }.onFailure { CrashReporter.recordCaught("SosSender.save", it) }
        _results.value = next.alerts.map(SosRules::result).sortedByDescending { it.alert }
        changes.value++
        alarm(ctx, next)
        runCatching { tell(ctx, old, next) }.onFailure { CrashReporter.recordCaught("SosSender.tell", it) }
    }

    @Synchronized private fun add(ctx: Context, a: SosAlert) {
        val now = System.currentTimeMillis()
        val b = all(ctx)
        save(ctx, SosRules.keep(b.copy(alerts = b.alerts.map { SosRules.replaceOlder(it, a, now) } + a), now))
    }

    @Synchronized private fun change(ctx: Context, id: Long, f: (SosAlert) -> SosAlert) {
        val b = all(ctx)
        val next = b.alerts.map { if (it.id == id) SosRules.followUps(f(it), System.currentTimeMillis()) else it }
        if (next != b.alerts) save(ctx, b.copy(alerts = next))
        flush(ctx)
    }

    // ---- sending ----

    private fun canText(ctx: Context) = ctx.packageManager.hasSystemFeature(PackageManager.FEATURE_TELEPHONY)

    private fun sms(ctx: Context): SmsManager? = runCatching {
        @Suppress("DEPRECATION")
        val m = if (android.os.Build.VERSION.SDK_INT >= 31) ctx.getSystemService(SmsManager::class.java) else SmsManager.getDefault()
        // Two SIMs and "ask every time": nobody can be asked now, so the first working SIM is used.
        if (SubscriptionManager.getDefaultSmsSubscriptionId() == SubscriptionManager.INVALID_SUBSCRIPTION_ID && ContextCompat.checkSelfPermission(ctx, Manifest.permission.READ_PHONE_STATE) == PackageManager.PERMISSION_GRANTED) {
            val sub = ctx.getSystemService(SubscriptionManager::class.java)?.activeSubscriptionInfoList?.firstOrNull()?.subscriptionId
            @Suppress("DEPRECATION")
            if (sub == null) m else if (android.os.Build.VERSION.SDK_INT >= 31) m?.createForSubscriptionId(sub) else SmsManager.getSmsManagerForSubscriptionId(sub)
        } else m
    }.onFailure { CrashReporter.recordCaught("SosSender.sms", it) }.getOrNull()

    private fun noLine(ctx: Context): SosProblem = when {
        Settings.Global.getInt(ctx.contentResolver, Settings.Global.AIRPLANE_MODE_ON, 0) != 0 -> SosProblem.RADIO_OFF
        ctx.getSystemService(TelephonyManager::class.java)?.simState == TelephonyManager.SIM_STATE_ABSENT -> SosProblem.NO_SIM
        else -> SosProblem.NO_SIGNAL
    }

    /** Hands over whatever is due now. */
    @Synchronized private fun flush(ctx: Context) {
        val now = System.currentTimeMillis()
        val b = all(ctx)
        val settled = b.copy(alerts = b.alerts.map { SosRules.followUps(SosRules.settle(it, now), now) })
        if (settled != b) save(ctx, settled)
        val line = Outbox.line(ctx)
        for (id in settled.alerts.map { it.id }) {
            val a = book!!.alerts.firstOrNull { it.id == id } ?: continue
            val due = SosRules.due(a, now)
            val rested = SosRules.rest(a, due, now)
            if (rested != a) put(ctx, rested)
            for (i in due) hand(ctx, id, i, line)
        }
    }

    private fun put(ctx: Context, a: SosAlert, parts: List<Long> = emptyList()) = book!!.let { b -> save(ctx, b.copy(alerts = b.alerts.map { if (it.id == a.id) a else it }, parts = b.parts + parts)) }

    private fun hand(ctx: Context, id: Long, i: Int, line: Boolean) {
        val a = book!!.alerts.firstOrNull { it.id == id } ?: return
        val t = a.texts[i]
        val now = System.currentTimeMillis()
        fun set(x: SosSending, parts: List<Long> = emptyList()) = book!!.alerts.first { it.id == id }.let { b -> put(ctx, b.copy(texts = b.texts.mapIndexed { j, y -> if (j == i) x else y }), parts) }
        var pieces: ArrayList<String>? = null
        try {
            if (!allowed(ctx)) { set(SosRules.refused(t, now, SosProblem.NO_PERMISSION)); return }
            val sms = sms(ctx)
            if (sms == null) { set(SosRules.refused(t.copy(tries = t.tries + 1), now, SosProblem.NO_SIM)); return }
            pieces = sms.divideMessage(SosWords.text(a, t.follow, now))
            val later = SosRules.hold(t, a, now, line, pieces.size, book!!.parts)
            if (later != null) { set(t.copy(nextAt = later, why = if (line) t.why else noLine(ctx))); return }
            val next = SosRules.handed(t, now, pieces.size, SosRules.fresh(a.place, now))
            set(next, List(pieces.size) { now })
            val answers = ArrayList(pieces.indices.map { p -> broadcast(ctx, Uri.parse("vigil-sos:$id/$i/${next.tries}/$p"), ACTION_SENT, PendingIntent.FLAG_ONE_SHOT) })
            sms.sendMultipartTextMessage(t.to, null, pieces, answers, null)
        } catch (e: Exception) {
            Log.e(TAG, "handing over failed", e)
            CrashReporter.recordCaught("SosSender.hand", e)
            val tried = if (pieces == null) t.copy(tries = t.tries + 1) else book!!.alerts.first { it.id == id }.texts[i]
            set(SosRules.refused(tried, now, when (e) { is SecurityException -> SosProblem.NO_PERMISSION; is IllegalArgumentException -> SosProblem.BAD_NUMBER; else -> SosProblem.REFUSED }))
        }
    }

    /** Android's answer for one piece. */
    @Synchronized internal fun answered(ctx: Context, id: Long, i: Int, n: Int, piece: Int, code: Int) = change(ctx, id) { a ->
        val x = SosRules.answered(a, i, n, piece, code, System.currentTimeMillis())
        // "No service" is also what Android says in airplane mode or without a SIM; the person should hear which it is.
        val t = x.texts.getOrNull(i)
        if (t?.why == SosProblem.NO_SIGNAL && t.state == TextState.WAITING) x.copy(texts = x.texts.mapIndexed { j, y -> if (j == i) y.copy(why = noLine(ctx)) else y }) else x
    }

    // ---- staying alive ----

    private var lock: PowerManager.WakeLock? = null
    private val lockGuard = Any()   // of its own, because the main thread asks for it
    private fun stayAwake(ctx: Context, ms: Long) = synchronized(lockGuard) {
        val l = lock ?: ctx.getSystemService(PowerManager::class.java).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "vigil:sos").apply { setReferenceCounted(false) }.also { lock = it }
        // A shorter wish must not cut a longer one off.
        awakeUntil = maxOf(awakeUntil, SystemClock.elapsedRealtime() + ms)
        l.acquire(awakeUntil - SystemClock.elapsedRealtime())
    }
    private var awakeUntil = 0L
    private fun rest() = synchronized(lockGuard) { awakeUntil = 0L; runCatching { lock?.let { if (it.isHeld) it.release() } }; Unit }

    /** While an alert is young the processor stays on and Vigil itself looks after it. Later the alarm does. */
    @Synchronized private fun keepGoing(ctx: Context, ms: Long) {
        pumpUntil = maxOf(pumpUntil, SystemClock.elapsedRealtime() + ms)
        stayAwake(ctx, ms)
        if (pumping) return
        pumping = true
        scope.launch {
            try { while (true) {
                val seen = changes.value
                flush(ctx)
                val wait = pause(ctx) ?: return@launch
                withTimeoutOrNull(wait) { changes.first { it != seen } }
            } } catch (e: Exception) { CrashReporter.recordCaught("SosSender.pump", e); synchronized(this@SosSender) { pumping = false; rest() } }
        }
    }

    /** How long to wait before looking again, or null when there is nothing left for now. Decided under the lock, so a new alert never finds a pump that is about to stop. */
    @Synchronized private fun pause(ctx: Context): Long? {
        val left = pumpUntil - SystemClock.elapsedRealtime()
        val now = System.currentTimeMillis()
        val open = all(ctx).alerts
        val wait = open.mapNotNull(SosRules::nextAt).minOrNull()?.let { it - now } ?: Long.MAX_VALUE
        if (left > 0 && (wait <= left || open.any { SosRules.searching(it, now) })) return wait.coerceIn(500, 30_000)
        pumping = false; rest()
        return null
    }

    private fun broadcast(ctx: Context, data: Uri?, action: String, extra: Int = 0): PendingIntent =
        PendingIntent.getBroadcast(ctx, 0, Intent(ctx, SosReceiver::class.java).setAction(action).setData(data), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT or extra)

    /** Wakes a sleeping phone too. Android may be some minutes late, but not hours. Needs no permission. */
    private fun alarm(ctx: Context, b: SosBook) {
        val am = ctx.getSystemService(AlarmManager::class.java) ?: return
        val pi = broadcast(ctx, null, ACTION_LOOK)
        runCatching {
            val next = b.alerts.mapNotNull(SosRules::nextAt).minOrNull()
            if (next == null) am.cancel(pi) else am.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, maxOf(next, System.currentTimeMillis() + 10_000L), pi)
        }.onFailure { CrashReporter.recordCaught("SosSender.alarm", it) }
    }

    internal fun look(ctx: Context) { stayAwake(ctx, 60_000L); keepGoing(ctx, 45_000L) }

    // ---- telling ----

    private fun tell(ctx: Context, old: SosBook, next: SosBook) {
        for (a in next.alerts) {
            val r = SosRules.result(a)
            if (a.owesWatch && (r.sent > 0 || r.over)) scope.launch { if (paid(ctx, a.id)) WatchBridge.reply(ctx, a.watch, WatchBridge.PATH_SOS_STATUS, r.sent > 0, SosWords.status(r), SosWords.wire(r), a.watchRequest) }
            if (r.answered && old.alerts.none { it == a }) log(a, r)
        }
        notice(ctx)
    }

    /** True for the one caller that may tell the watch. */
    @Synchronized private fun paid(ctx: Context, id: Long): Boolean {
        val a = all(ctx).alerts.firstOrNull { it.id == id && it.owesWatch } ?: return false
        put(ctx, a.copy(owesWatch = false)); return true
    }

    private fun log(a: SosAlert, r: SosResult) {
        val title = if (a.source == SosSource.STRANGER) (if (r.sent > 0) "Family alert text sent" else if (r.waiting > 0) "Family alert text not sent yet" else "Family alert text NOT sent") else SosWords.title(r)
        val words = SosWords.status(r)
        if (logged.put(a.id, title + r.over) == title + r.over) return
        EventLog.add(when (a.source) { SosSource.STRANGER -> EventKind.BEHAVIORAL; SosSource.BUTTON, SosSource.FALL, SosSource.WATCH -> EventKind.SOS; else -> EventKind.FAMILY },
            if (a.source == SosSource.STRANGER) Severity.MEDIUM else if (r.sent > 0) Severity.CRITICAL else Severity.HIGH, title, words)
    }

    /** The family SOS started or ended, so the notice gains or loses its End SOS. */
    fun refresh(ctx: Context) { val app = ctx.applicationContext; scope.launch { synchronized(this@SosSender) { all(app); runCatching { notice(app) } } } }

    /** One notice for the newest alert. It says what is true now, and holds End SOS on every plan. */
    private fun notice(ctx: Context) {
        val r = _results.value.firstOrNull { it.source != SosSource.STRANGER }
        val active = FamilySosManager.isActive()
        val nm = NotificationManagerCompat.from(ctx)
        if (r == null || (r.over && r.stopped > 0 && !active)) { if (shown != null) nm.cancel(NoticeIds.SOS_TEXTS); shown = null; return }
        val title = SosWords.title(r)
        val key = title to (SosWords.status(r) + active + r.over)
        if (shown == key) return
        // Vigil was started again long after this alert was over.
        if (shown == null && r.over && !active && System.currentTimeMillis() - r.at > SosRules.GOOD_FOR) return
        val loud = SosWords.loud(r) && shown?.first != title
        shown = key
        if (!Notifier.canNotify(ctx)) return
        val open = PendingIntent.getActivity(ctx, NoticeIds.SOS_TEXTS, Intent(ctx, MainActivity::class.java).putExtra("route", "sos")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val text = tr(SosWords.status(r))
        val n = NotificationCompat.Builder(ctx, VigilApp.CH_FAMILY).setSmallIcon(R.drawable.ic_notif).setContentTitle(tr(title)).setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text)).setContentIntent(open).setCategory(NotificationCompat.CATEGORY_ALARM)
            .setPriority(NotificationCompat.PRIORITY_MAX).setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setSilent(!loud).setOngoing(active || !r.over).setAutoCancel(!active && r.over)
        if (active) n.addAction(0, tr("End SOS"), broadcast(ctx, null, ACTION_END))
        else if (!r.over) n.addAction(0, tr("Stop trying"), broadcast(ctx, Uri.parse("vigil-sos:${r.alert}"), ACTION_STOP))
        try { nm.notify(NoticeIds.SOS_TEXTS, n.build()) } catch (_: SecurityException) { }
    }

    internal const val ACTION_SENT = "app.vigil.security.sos.SENT"
    internal const val ACTION_LOOK = "app.vigil.security.sos.LOOK"
    internal const val ACTION_STOP = "app.vigil.security.sos.STOP"
    internal const val ACTION_END = "app.vigil.security.sos.END"
}

/** Android's answers, the alarm and the notice's buttons. Not exported: only Vigil's own requests reach it. */
class SosReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, i: Intent) {
        val app = ctx.applicationContext
        val code = resultCode
        val key = i.data?.schemeSpecificPart.orEmpty().split('/').mapNotNull { it.toLongOrNull() }
        val done = goAsync()
        Thread {
            try {
                when (i.action) {
                    SosSender.ACTION_SENT -> if (key.size == 4) SosSender.answered(app, key[0], key[1].toInt(), key[2].toInt(), key[3].toInt(), code)
                    SosSender.ACTION_LOOK -> SosSender.look(app)
                    SosSender.ACTION_STOP -> key.firstOrNull()?.let { SosSender.stop(app, it) }
                    // After Vigil was closed the SOS may no longer be known as running. Its texts have to stop all the same.
                    SosSender.ACTION_END -> { FamilySosManager.deactivate(app); SosSender.stopAll(app) }
                }
            } catch (e: Exception) { CrashReporter.recordCaught("SosReceiver", e) } finally { done.finish() }
        }.start()
    }
}
