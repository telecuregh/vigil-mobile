package app.vigil.security.email

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import app.vigil.security.core.CrashReporter
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.isActive

/**
 * Periodic fetch + local scan of new mail for connected Gmail / Outlook accounts.
 * Scheduled only while at least one account is connected (see EmailScreen).
 */
class EmailSyncWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result = try {
        val retry = withContext(Dispatchers.IO) {
            EmailFetcher.fetchAll(applicationContext) { isActive && !isStopped }
        }
        if (app.vigil.security.email.memory.MailSync.ready(applicationContext)) {
            app.vigil.security.email.memory.MailSync.refresh(applicationContext, 90_000)
            app.vigil.security.email.memory.MailSync.schedule(applicationContext)
        }
        // WorkManager backs off between retries. Bound that backoff so a broken account
        // cannot keep healthy accounts from their regular fifteen-minute schedule.
        if (!retry) Result.success() else if (runAttemptCount < 2) Result.retry() else Result.failure()
    } catch (e: kotlinx.coroutines.CancellationException) {
        throw e
    } catch (e: Throwable) {
        CrashReporter.recordCaught("EmailSyncWorker", e)
        if (runAttemptCount < 2) Result.retry() else Result.failure()
    }

    companion object {
        internal const val WORK = "vigil_email_sync"

        fun enqueue(ctx: Context) {
            try {
                val req = PeriodicWorkRequestBuilder<EmailSyncWorker>(15, TimeUnit.MINUTES)
                    .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                    .build()
                WorkManager.getInstance(ctx.applicationContext).enqueueUniquePeriodicWork(WORK, ExistingPeriodicWorkPolicy.KEEP, req)
            } catch (e: Throwable) { CrashReporter.recordCaught("EmailSyncWorker.enqueue", e) }
        }

        fun cancel(ctx: Context) {
            try { WorkManager.getInstance(ctx.applicationContext).cancelUniqueWork(WORK) }
            catch (e: Throwable) { CrashReporter.recordCaught("EmailSyncWorker.cancel", e) }
        }
    }
}
