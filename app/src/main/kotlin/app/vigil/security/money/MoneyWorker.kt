package app.vigil.security.money

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.Notifier
import app.vigil.security.core.Severity
import app.vigil.security.i18n.tr
import java.time.LocalDate
import java.time.LocalTime
import java.util.concurrent.TimeUnit

/**
 * Finds subscriptions and sends reminders and warnings by itself: on a schedule, and a moment after a new mail, text or
 * payment notification added something. Does nothing once the owner switches detection off.
 */
class MoneyWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result {
        val ctx = applicationContext
        if (!Money.allowed(ctx)) return Result.success()
        return try {
            val state = Money.load(ctx)
            if (inputData.getBoolean("now", false) || System.currentTimeMillis() - state.lastDeepScan >= 20 * 3_600_000L ||
                state.scanned != MoneySources.sources(ctx)) MoneySources.scan(ctx)
            tell(ctx)
            Result.success()
        } catch (e: kotlinx.coroutines.CancellationException) { throw e }
        catch (e: Exception) { CrashReporter.recordCaught("MoneyWorker", e); if (runAttemptCount < 2) Result.retry() else Result.success() }
    }

    private fun tell(ctx: Context) {
        // At night nothing buzzes; the next pass in the day sends it, because nothing is marked as sent here.
        if (LocalTime.now().hour !in 8..20 || !Notifier.canNotify(ctx)) return
        val items = Money.items(ctx)
        val state = Money.load(ctx)
        val fresh = items.filter { it.key !in state.known && it.counted }
        val sent = state.sent.toSet()
        val messages = (MoneyHub.warnings(items, sent) + MoneyHub.reminders(items, LocalDate.now(), sent)).take(6)
        ctx.getSystemService(NotificationManager::class.java)
            .createNotificationChannel(NotificationChannel(CHANNEL, tr("Bills and subscriptions"), NotificationManager.IMPORTANCE_DEFAULT))
        if (fresh.isNotEmpty()) Notifier.alert(ctx, "New subscriptions found",
            fresh.take(5).joinToString { it.name } + if (fresh.size > 5) "…" else "", CHANNEL, Severity.LOW, "subscriptions", 73600)
        messages.forEach { Notifier.alert(ctx, "Bills and subscriptions", it.text, CHANNEL, Severity.LOW, "subscriptions", 73700 + (it.id.hashCode() and 0xfff)) }
        Money.update(ctx) { s -> s.copy(known = (s.known + items.map { it.key }).distinct().takeLast(500), sent = (s.sent + messages.map { it.id }).takeLast(500)) }
    }

    companion object {
        private const val CHANNEL = "money_reminders"
        private const val JOB = "vigil.money"

        /** Safe to call at every start: keeps the schedule in step with the owner's switch. */
        fun sync(ctx: Context) {
            try {
                val wm = WorkManager.getInstance(ctx.applicationContext)
                if (app.vigil.security.ai.Subscriptions.enabled(ctx))
                    wm.enqueueUniquePeriodicWork(JOB, ExistingPeriodicWorkPolicy.KEEP, PeriodicWorkRequestBuilder<MoneyWorker>(3, TimeUnit.HOURS).build())
                else wm.cancelUniqueWork(JOB)
            } catch (e: Throwable) { CrashReporter.recordCaught("MoneyWorker.sync", e) }
        }

        private fun once(ctx: Context, name: String, now: Boolean, delaySeconds: Long) {
            try {
                WorkManager.getInstance(ctx.applicationContext).enqueueUniqueWork("$JOB.$name", ExistingWorkPolicy.KEEP,
                    OneTimeWorkRequestBuilder<MoneyWorker>().setInputData(workDataOf("now" to now)).setInitialDelay(delaySeconds, TimeUnit.SECONDS).build())
            } catch (e: Throwable) { CrashReporter.recordCaught("MoneyWorker.once", e) }
        }

        /** Something new was read. The short wait lets one pass cover a burst of messages. */
        fun changed(ctx: Context) { sync(ctx); once(ctx, "changed", false, 60) }

        fun scanNow(ctx: Context) = once(ctx, "now", true, 0)
    }
}
