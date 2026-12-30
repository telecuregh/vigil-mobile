package app.vigil.security.ai

import app.vigil.security.i18n.tr
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import androidx.work.*
import app.vigil.security.core.*
import app.vigil.security.license.Licensing
import java.time.ZoneId
import java.time.Instant
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CancellationException

/** One local, opt-in job. Android may defer work during sleep. Never post message or contact details. */
class BriefingWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    companion object {
        private const val JOB = "vigil.personal.briefing"
        private const val CHANNEL = "personal_briefings"
        private const val ID = app.vigil.security.core.NoticeIds.BRIEFING
        private fun prefs(ctx: Context) = ctx.getSharedPreferences(JOB, Context.MODE_PRIVATE)
        fun enabled(ctx: Context) = prefs(ctx).getBoolean("enabled", false)
        fun available(ctx: Context) = Notifier.canNotify(ctx) &&
            ctx.getSystemService(NotificationManager::class.java).getNotificationChannel(CHANNEL)?.importance != NotificationManager.IMPORTANCE_NONE

        fun configure(ctx: Context, on: Boolean) {
            val wm = WorkManager.getInstance(ctx)
            val nm = ctx.getSystemService(NotificationManager::class.java)
            if (!on) {
                prefs(ctx).edit().clear().apply()
                wm.cancelUniqueWork(JOB)
                nm.cancel(ID)
                return
            }
            nm.createNotificationChannel(NotificationChannel(CHANNEL, tr("Personal AI briefings"), NotificationManager.IMPORTANCE_DEFAULT))
            check(available(ctx) && Licensing.has(Licensing.Feature.AI_ASSISTANT))
            val request = PeriodicWorkRequestBuilder<BriefingWorker>(30, TimeUnit.MINUTES).build()
            prefs(ctx).edit().putBoolean("enabled", true).apply()
            try {
                wm.enqueueUniquePeriodicWork(JOB, ExistingPeriodicWorkPolicy.KEEP, request).result.get()
            } catch (t: Exception) {
                prefs(ctx).edit().clear().apply()
                throw t
            }
        }

        internal fun lost(previous: Set<String>, items: List<FeatureHealth.Item>) =
            items.filter { it.id in previous && it.state in PersonalAi.gaps }.map { it.id }.toSet()
    }

    override suspend fun doWork(): Result {
        val ctx = applicationContext
        if (!enabled(ctx) || !Licensing.has(Licensing.Feature.AI_ASSISTANT) || !available(ctx)) return Result.success()
        return try {
            val now = System.currentTimeMillis()
            val local = Instant.ofEpochMilli(now).atZone(ZoneId.systemDefault())
            val prefs = prefs(ctx)
            val items = PersonalAi.health(ctx)
            val previous = prefs.getStringSet("active", emptySet()).orEmpty()
            val lost = lost(previous, items)
            val active = items.filter { it.state == FeatureHealth.State.MONITORING || it.state == FeatureHealth.State.ACTIVE }.map { it.id }.toSet()
            val daily = local.hour >= 8 && local.hour < 21 && prefs.getString("date", "") != local.toLocalDate().toString()
            val changes = prefs.edit().putStringSet("active", active)
            if (!enabled(ctx) || isStopped) return Result.success()
            if (daily || lost.isNotEmpty()) {
                val warnings = PersonalAi.recent(EventLog.current(), now).size
                val text = if (lost.isNotEmpty()) "${lost.size} previously active protections need attention. Tap to review."
                    else "$warnings alerts in the last 24 hours. ${PersonalAi.priority(items).size} protection settings need attention."
                val dates = runCatching {
                    val rows = Subscriptions.load(ctx)
                    val due = Subscriptions.due(rows, local.toLocalDate())
                    val pending = rows.count { !it.confirmed && it.days(local.toLocalDate()) >= 0 }
                    buildString {
                        if (due.isNotEmpty()) append(" Subscription dates · ${due.size} within 7 days, ${due.count { it.date == local.toLocalDate().toString() }} today.")
                        if (pending > 0) append(" Subscription notices to review · $pending.")
                    }
                }.getOrDefault("")
                Notifier.alert(ctx, "Vigil Personal AI", text + dates, CHANNEL, Severity.LOW, "assistant", ID)
                if (daily) changes.putString("date", local.toLocalDate().toString())
            }
            changes.apply()
            Result.success()
        } catch (e: CancellationException) { throw e }
        catch (_: Exception) { if (runAttemptCount < 2) Result.retry() else Result.failure() }
    }
}
