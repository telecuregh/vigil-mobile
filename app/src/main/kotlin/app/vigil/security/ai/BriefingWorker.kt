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

        /** Only counts are ever sent to Android. The action opens an existing screen. */
        internal data class Note(val title: String, val text: String, val route: String)
        internal fun brief(lost: Int, warnings: Int, gaps: Int, today: Int, soon: Int, pending: Int): Note? {
            if (lost > 0) return Note("Protection changed", "Review interrupted checks · $lost", "protect")
            val safety = listOfNotNull(
                if (warnings > 0) "New warnings · $warnings" else null,
                if (gaps > 0) "Settings to review · $gaps" else null
            )
            val bills = when {
                today > 0 -> "Subscription dates today · $today"
                soon > 0 -> "Subscription dates this week · $soon"
                pending > 0 -> "Notices to review · $pending"
                else -> null
            }
            if (safety.isEmpty() && bills == null) return null
            // A date today always has room in the two-line summary.
            val lines = listOfNotNull(safety.firstOrNull(), bills ?: safety.getOrNull(1))
            val route = when {
                bills != null && safety.isNotEmpty() -> "home"
                bills != null -> "subscriptions"
                warnings > 0 -> "log"
                else -> "protect"
            }
            return Note("Daily review", lines.joinToString("\n"), route)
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
                val since = prefs.getLong("lastReview", 0L).takeIf { it in 1..now } ?: 0L
                val warnings = PersonalAi.recent(EventLog.current(), now).count { it.ts > since }
                val gaps = PersonalAi.priority(items).map { it.id }.toSet()
                val newGaps = gaps - prefs.getStringSet("gaps", emptySet()).orEmpty()
                var today = 0
                var soon = 0
                var pending = 0
                if (daily && lost.isEmpty()) {
                    val date = local.toLocalDate()
                    runCatching {
                        val rows = Subscriptions.load(ctx)
                        val due = Subscriptions.due(rows, date)
                        val waiting = rows.count { !it.confirmed && it.days(date) >= 0 }
                        today = due.count { it.days(date) == 0L }
                        // Mention the first upcoming date, changes in count, tomorrow and the due day.
                        if (due.size > prefs.getInt("due", 0) || due.any { it.days(date) in setOf(1L, 7L) }) soon = due.size
                        if (waiting > prefs.getInt("pending", 0)) pending = waiting
                        changes.putInt("due", due.size).putInt("pending", waiting)
                    }.onFailure { if (it is CancellationException) throw it }
                    changes.putStringSet("gaps", gaps).putLong("lastReview", now).putString("date", date.toString())
                }
                val note = brief(lost.size, warnings, newGaps.size, today, soon, pending)
                if (!enabled(ctx) || isStopped) return Result.success()
                if (note != null) Notifier.alert(ctx, note.title, note.text, CHANNEL, Severity.LOW,
                    note.route, ID, routine = lost.isEmpty())
            }
            changes.apply()
            Result.success()
        } catch (e: CancellationException) { throw e }
        catch (_: Exception) { if (runAttemptCount < 2) Result.retry() else Result.failure() }
    }
}
