package app.vigil.security.identity

import android.content.Context
import androidx.work.*
import app.vigil.security.VigilApp
import app.vigil.security.core.Notifier
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.*

/** WorkManager never receives listing URLs, categories or names. */
class ListingWatchWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val file = ListingEvidence.file(applicationContext)
        val pending = runCatching { ListingEvidence.read(file) }.getOrElse { return@withContext Result.retry() }
        // Bound each run and prioritize the oldest checks.
        val due = pending.filter { it.watchDue(System.currentTimeMillis()) }
            .sortedBy { it.history.lastOrNull { obs -> obs.kind == "check" }?.at ?: 0L }.take(12)
        for (row in due) {
            ensureActive()
            if (PrivacyActivity.paused.value) break
            if (ListingEvidence.read(file).none { it == row }) continue
            val code = runCatching { ListingEvidence.check(row, automatic=true) }.getOrDefault(0)
            ensureActive()
            // A changed or deleted record must never be recreated by an in-flight check.
            val updated = row.record("check",System.currentTimeMillis(),code)
            if (runCatching { ListingEvidence.replace(file,row,updated) }.isFailure) continue
            row.alertFor(code)?.let { message ->
                runCatching {
                    Notifier.alert(applicationContext,"Listing check",message,VigilApp.CH_IDENTITY,route="broker_tracker")
                }
            }
        }
        Result.success()
    }

    companion object {
        fun schedule(ctx: Context) {
            val work = PeriodicWorkRequestBuilder<ListingWatchWorker>(6,TimeUnit.HOURS)
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                .build()
            WorkManager.getInstance(ctx).enqueueUniquePeriodicWork("vigil_listing_watch",ExistingPeriodicWorkPolicy.KEEP,work)
        }
    }
}
