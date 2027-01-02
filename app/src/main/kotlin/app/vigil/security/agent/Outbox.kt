package app.vigil.security.agent

import android.Manifest
import android.app.Activity
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import android.telephony.ServiceState
import android.telephony.SmsManager
import android.telephony.TelephonyManager
import androidx.core.content.ContextCompat
import androidx.work.CoroutineWorker
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.Notifier
import app.vigil.security.core.PrivateRecords
import app.vigil.security.core.Severity
import app.vigil.security.edition.Edition
import app.vigil.security.i18n.tr
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Every text Vigil sends goes through here, so none goes twice and none is called sent before Android says so. Without a line an
 * approved text waits up to two hours. The list is sealed on this phone, and the words are removed once a text is finished.
 */
object Outbox {
    private val json = Json { ignoreUnknownKeys = true }
    private val list = ListSerializer(Sending.serializer())
    private var store: PrivateRecords? = null
    private var entries: List<Sending>? = null
    val changes = MutableStateFlow(0)

    @Synchronized fun all(ctx: Context): List<Sending> {
        entries?.let { return it }
        val s = store ?: PrivateRecords(File(ctx.applicationContext.filesDir, "outbox.sealed")).also { store = it }
        val read = s.read { json.decodeFromString(list, it) } ?: emptyList()
        return OutboxRules.settle(read, System.currentTimeMillis()).also { entries = it }
    }

    /** Throws when it cannot be kept: a text that cannot be noted down is not sent. */
    private fun save(next: List<Sending>) { store!!.write(json.encodeToString(list, next)); entries = next; changes.value++ }
    private fun put(ctx: Context, s: Sending) = save(all(ctx).filterNot { it.id == s.id } + s)

    /** The earlier text these words would repeat. */
    @Synchronized fun repeat(ctx: Context, to: String, text: String): Sending? = runCatching { OutboxRules.repeat(all(ctx), to, text, System.currentTimeMillis()) }.getOrNull()

    private fun allowed(ctx: Context, permission: String) = ContextCompat.checkSelfPermission(ctx, permission) == PackageManager.PERMISSION_GRANTED

    /** False only when Android says there is no way out for a text. */
    fun line(ctx: Context): Boolean {
        val state = service(ctx)
        if (state != null) return state
        return Settings.Global.getInt(ctx.contentResolver, Settings.Global.AIRPLANE_MODE_ON, 0) == 0
    }

    /** Null when Android does not tell: it wants the location permission for this. */
    internal fun service(ctx: Context): Boolean? = runCatching {
        if (!allowed(ctx, Manifest.permission.READ_PHONE_STATE)) null
        else ctx.getSystemService(TelephonyManager::class.java)?.serviceState?.let { it.state == ServiceState.STATE_IN_SERVICE }
    }.getOrNull()

    /**
     * Sends an approved text, or keeps it until there is a line. [again]: the person saw that it is a repeat and wants it anyway.
     * Returns null when it repeats one and nobody agreed to that.
     */
    @Synchronized fun submit(ctx: Context, to: String, name: String, text: String, again: Boolean = false): Sending? {
        check(Edition.FULL && allowed(ctx, Manifest.permission.SEND_SMS)) { "not allowed to send" }
        val now = System.currentTimeMillis()
        if (!again) OutboxRules.repeat(all(ctx), to, text, now)?.let { return null }
        val id = (all(ctx).maxOfOrNull { it.id } ?: 0L).coerceAtLeast(now) + 1
        val waiting = Sending(id, to, name, text, OutboxRules.key(to, text), now, SendState.QUEUED, now)
        if (!line(ctx)) { put(ctx, waiting); later(ctx); return waiting }
        return hand(ctx, waiting)
    }

    /** Written down first, then handed over. If Vigil dies in between, the text counts as "not known" and is never repeated by itself. */
    private fun hand(ctx: Context, s: Sending): Sending {
        @Suppress("DEPRECATION")
        val sms = if (android.os.Build.VERSION.SDK_INT >= 31) ctx.getSystemService(SmsManager::class.java) else SmsManager.getDefault()
        val pieces = sms.divideMessage(s.text)
        val sending = OutboxRules.move(s, SendState.SENDING, System.currentTimeMillis(), pieces.size)
        put(ctx, sending)
        val answers = ArrayList(pieces.indices.map { i ->
            PendingIntent.getBroadcast(ctx, 0, Intent(ctx, SentReceiver::class.java).setData(Uri.parse("vigil-sent:${s.id}/$i")), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_ONE_SHOT)
        })
        try { sms.sendMultipartTextMessage(s.to, null, pieces, answers, null) }
        catch (e: Exception) { put(ctx, OutboxRules.move(sending, SendState.FAILED, System.currentTimeMillis(), 0)); throw e }
        return sending
    }

    @Synchronized internal fun answered(ctx: Context, id: Long, ok: Boolean) {
        val s = all(ctx).firstOrNull { it.id == id } ?: return
        val next = OutboxRules.answered(s, ok, System.currentTimeMillis())
        if (next == s) return
        put(ctx, next)
        if (next.state == SendState.FAILED && s.state != SendState.FAILED) tell(ctx, "Text not sent", tr("Android could not send your text to") + " " + s.name + ". " + tr("Ask ShieldLark to send it again when you have signal."))
        else if (next.state == SendState.SENT && s.changedAt - s.approvedAt > 60_000L) tell(ctx, "Text sent", tr("Your waiting text went to") + " " + s.name + ".", Severity.LOW)
    }

    @Synchronized fun cancel(ctx: Context, id: Long): Boolean {
        val s = all(ctx).firstOrNull { it.id == id && it.state == SendState.QUEUED } ?: return false
        put(ctx, OutboxRules.move(s, SendState.CANCELLED, System.currentTimeMillis())); return true
    }

    /** Only finished entries. A text that still waits has to be cancelled, not forgotten. */
    @Synchronized fun clear(ctx: Context) = save(all(ctx).filter { it.state == SendState.QUEUED || it.state == SendState.SENDING })

    /** Looks at what waits. True when something still does. */
    @Synchronized fun flush(ctx: Context): Boolean {
        val now = System.currentTimeMillis()
        val settled = OutboxRules.settle(all(ctx), now)
        if (settled != entries) save(settled)
        for (s in settled.filter { it.state == SendState.QUEUED }) {
            when (OutboxRules.next(s, now, line(ctx) && allowed(ctx, Manifest.permission.SEND_SMS), wroteAt(ctx, s))) {
                SendState.SENDING -> runCatching { hand(ctx, s) }.onFailure { CrashReporter.recordCaught("Outbox.flush", it) }
                SendState.EXPIRED -> { put(ctx, OutboxRules.move(s, SendState.EXPIRED, now)); tell(ctx, "Text not sent", tr("There was no signal for two hours, so your text to") + " " + s.name + " " + tr("was not sent. Ask again if you still want it.")) }
                SendState.CHANGED -> { put(ctx, OutboxRules.move(s, SendState.CHANGED, now)); tell(ctx, "Text not sent", s.name + " " + tr("wrote to you while your text was waiting, so ShieldLark did not send it. Read theirs first, then ask again.")) }
                else -> Unit
            }
        }
        return all(ctx).any { it.state == SendState.QUEUED }
    }

    private fun wroteAt(ctx: Context, s: Sending): Long = runCatching {
        if (!allowed(ctx, Manifest.permission.READ_SMS)) return 0L
        ctx.contentResolver.query(Uri.parse("content://sms/inbox"), arrayOf("address", "date"), "date > ?", arrayOf(s.approvedAt.toString()), "date DESC")?.use { c ->
            while (c.moveToNext()) if (OutboxRules.number(c.getString(0).orEmpty()) == OutboxRules.number(s.to)) return c.getLong(1)
        }
        0L
    }.getOrDefault(0L)

    private fun tell(ctx: Context, title: String, text: String, severity: Severity = Severity.MEDIUM) = Notifier.alert(ctx, title, text, severity, "outbox")

    internal fun later(ctx: Context, policy: ExistingWorkPolicy = ExistingWorkPolicy.APPEND_OR_REPLACE) {
        val request = OneTimeWorkRequestBuilder<OutboxWorker>().setInitialDelay(1, TimeUnit.MINUTES).build()
        WorkManager.getInstance(ctx).enqueueUniqueWork("vigil.outbox", policy, request)
    }

    /** When Vigil comes on screen. Off the main thread. */
    fun onAppOpened(ctx: Context) { if (Edition.FULL) runCatching { if (flush(ctx)) later(ctx, ExistingWorkPolicy.KEEP) }.onFailure { CrashReporter.recordCaught("Outbox.open", it) } }
}

/** Looks again every minute or so while a text waits, and stops when none does. */
class OutboxWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result = try {
        if (Edition.FULL && Outbox.flush(applicationContext)) Outbox.later(applicationContext)
        Result.success()
    } catch (e: Exception) { CrashReporter.recordCaught("OutboxWorker", e); Result.failure() }
}

/** Android's answer for one piece of a text. Not exported: only Vigil's own request can reach it. */
class SentReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, i: Intent) {
        val id = i.data?.schemeSpecificPart?.substringBefore('/')?.toLongOrNull() ?: return
        val ok = resultCode == Activity.RESULT_OK
        val done = goAsync()
        Thread { try { Outbox.answered(ctx.applicationContext, id, ok) } catch (e: Exception) { CrashReporter.recordCaught("SentReceiver", e) } finally { done.finish() } }.start()
    }
}
