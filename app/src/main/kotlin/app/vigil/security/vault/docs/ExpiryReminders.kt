package app.vigil.security.vault.docs

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import app.vigil.security.R
import app.vigil.security.behavioral.TrustManager
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.NoticeIds
import app.vigil.security.core.Notifier
import app.vigil.security.core.Prefs
import app.vigil.security.core.Quiet.hush
import app.vigil.security.i18n.tr
import app.vigil.security.license.Licensing
import app.vigil.security.ui.MainActivity
import app.vigil.security.vault.VaultCrypto
import app.vigil.security.vault.VaultHints
import app.vigil.security.vault.VaultItem
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.time.Duration
import java.time.LocalDate
import java.time.LocalTime
import java.time.ZonedDateTime
import java.util.concurrent.TimeUnit

/**
 * "Your passport expires in 60 days", also while the vault is locked. Outside the vault it keeps per document a scrambled id, one of
 * five kinds, the date and the chosen times; in a second file which reminders went out. No title, name or number.
 */
internal object ExpiryReminders : VaultHints.Part {
    override val name = "expiry"
    private const val SENT = "expirysent"
    private const val JOB = "vigil.vault.expiry"
    private const val CHANNEL = "vault_reminders"
    private const val HOUR = 10
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

    @Serializable private data class One(val id: String, val kind: String, val due: String, val times: String)
    @Serializable private data class Kept(val salt: String, val items: List<One> = emptyList())
    @Serializable private data class Gone(val key: String, val day: String)

    /** The list as it is, null to start a new one. Throws [NotNow] when it is there and can't be read at this moment. */
    private fun kept(ctx: Context): Kept? = load(ctx, name) { json.decodeFromString<Kept>(it) }
    private class NotNow : Exception()
    private fun <T> load(ctx: Context, file: String, decode: (String) -> T): T? = when (val l = VaultHints.look(ctx, file)) {
        is VaultHints.Look.Found -> try { decode(String(l.bytes)) } catch (_: IllegalArgumentException) { null }
        VaultHints.Look.NotNow -> throw NotNow()
        else -> null
    }
    private fun bytes(hex: String) = hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    override fun update(ctx: Context, items: List<VaultItem>) {
        // Not readable just now: a new salt would forget which reminders went out. The next unlock or change tries again.
        val old = try { kept(ctx) } catch (_: NotNow) { return }
        val salt = old?.salt?.takeIf { it.length == 64 } ?: VaultCrypto.randomBytes(32).joinToString("") { "%02x".format(it) }
        val now = Kept(salt, DocItems.entries(items, bytes(salt)).map { One(it.id, it.kind.key, it.due.toString(), ReminderPlan.choice(it.leads)) }.sortedBy { it.id })
        if (now != old && (old != null || now.items.isNotEmpty())) VaultHints.write(ctx, name, json.encodeToString(now).toByteArray())
        sync(ctx, now.items.isNotEmpty())
    }

    /** Keeps the daily look in step with the switch and with whether there is anything to look at. */
    fun sync(ctx: Context, any: Boolean = try { kept(ctx)?.items?.isNotEmpty() == true } catch (_: NotNow) { true }) {
        try {
            val wm = WorkManager.getInstance(ctx.applicationContext)
            if (!Prefs.expiryReminders || !any) { wm.cancelUniqueWork(JOB); wm.cancelUniqueWork("$JOB.day"); return }
            wm.enqueueUniquePeriodicWork(JOB, ExistingPeriodicWorkPolicy.KEEP, PeriodicWorkRequestBuilder<ExpiryWorker>(24, TimeUnit.HOURS).setInitialDelay(untilMorning(), TimeUnit.MINUTES).build())
        } catch (e: Throwable) { CrashReporter.recordCaught("ExpiryReminders.sync", e) }
    }
    private fun untilMorning(): Long {
        val now = ZonedDateTime.now(); val today = now.with(LocalTime.of(HOUR, 0))
        return Duration.between(now, if (today.isAfter(now)) today else today.plusDays(1)).toMinutes().coerceAtLeast(1)
    }
    fun switch(ctx: Context, on: Boolean) { Prefs.expiryReminders = on; val app = ctx.applicationContext; kotlin.concurrent.thread(name = "vault-expiry", isDaemon = true) { sync(app) } }

    /** One look at the dates. */
    fun look(ctx: Context) {
        if (!Prefs.expiryReminders || !Licensing.has(Licensing.Feature.VAULT)) return
        // Someone else is using the phone, or notices are off: nothing is marked as sent, so it comes at the next chance.
        if (TrustManager.restrictions.value?.canAccessVault == false || !Notifier.canNotify(ctx)) return
        if (LocalTime.now().hour !in 8..20) {
            // The daily job drifts with the phone's sleep and with time zones. Nobody is woken: it is sent in the morning.
            WorkManager.getInstance(ctx).enqueueUniqueWork("$JOB.day", ExistingWorkPolicy.KEEP, OneTimeWorkRequestBuilder<ExpiryWorker>().setInitialDelay(untilMorning(), TimeUnit.MINUTES).build())
            return
        }
        val (kept, sent) = try { kept(ctx) to load(ctx, SENT) { t -> json.decodeFromString<List<Gone>>(t).map { ReminderPlan.Sent(it.key, LocalDate.parse(it.day)) } }.orEmpty() } catch (_: NotNow) { return }
        val entries = kept?.items.orEmpty().mapNotNull { o -> runCatching { val k = DocKind.of(o.kind) ?: DocKind.OTHER; ReminderPlan.Entry(o.id, k, LocalDate.parse(o.due), ReminderPlan.leads(o.times, k).orEmpty()) }.getOrNull() }
        if (entries.isEmpty()) return
        val turn = ReminderPlan.turn(entries, sent, LocalDate.now())
        if (turn.notices.isNotEmpty()) show(ctx, turn.notices)
        if (turn.sent != sent) VaultHints.write(ctx, SENT, json.encodeToString(turn.sent.map { Gone(it.key, it.day.toString()) }).toByteArray())
    }

    private fun show(ctx: Context, notices: List<ReminderPlan.Notice>) {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, tr("Document reminders"), NotificationManager.IMPORTANCE_DEFAULT).apply { lockscreenVisibility = NotificationCompat.VISIBILITY_PRIVATE })
        if (notices.size <= 3) for (n in notices) post(ctx, nm, n.entry.id, ReminderPlan.title(n.entry.kind, n.days), ReminderPlan.advice(n.entry.kind, n.days), "vault/${n.entry.id}")
        else post(ctx, nm, "many", "${notices.size} documents or cards in your vault need a look", "They expire soon or have expired. Tap to see them in your vault.", "vault")
    }
    private fun post(ctx: Context, nm: NotificationManager, tag: String, title: String, text: String, route: String) {
        val open = Intent(ctx, MainActivity::class.java).setIdentifier("vault-reminder-$tag").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP).putExtra("route", route)
        val pi = PendingIntent.getActivity(ctx, NoticeIds.VAULT_EXPIRY, open, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        fun base() = NotificationCompat.Builder(ctx, CHANNEL).setSmallIcon(R.drawable.ic_notif).setCategory(NotificationCompat.CATEGORY_REMINDER)
        val locked = base().setContentTitle("ShieldLark").setContentText(tr("You have a reminder. Unlock the phone to see it.")).build()
        val n = base().setContentTitle(tr(title)).setContentText(tr(text)).setStyle(NotificationCompat.BigTextStyle().bigText(tr(text))).setContentIntent(pi).setAutoCancel(true)
            .hush(ctx, title).setVisibility(NotificationCompat.VISIBILITY_PRIVATE).setPublicVersion(locked).build()
        try { nm.notify(tag, NoticeIds.VAULT_EXPIRY, n) } catch (_: SecurityException) { }
    }

    /** The item a tapped reminder is about: null when it is not in the vault. Throws when nobody can say. Reads a file: not on the main thread. */
    fun itemFor(ctx: Context, outsideId: String, items: List<VaultItem>): String? {
        val salt = bytes(checkNotNull(kept(ctx)?.salt))
        return items.firstOrNull { !it.decoy && DocItems.outsideId(it.id, salt) == outsideId }?.id
    }
}

class ExpiryWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result {
        try { ExpiryReminders.look(applicationContext) } catch (e: Exception) { CrashReporter.recordCaught("ExpiryWorker", e) }
        return Result.success()
    }
}
