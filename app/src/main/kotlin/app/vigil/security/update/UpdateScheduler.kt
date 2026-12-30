package app.vigil.security.update

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.Prefs
import java.util.concurrent.TimeUnit

/** Periodic background update check. Does nothing (and cancels itself) unless an update channel is configured. */
object UpdateScheduler {
    internal const val WORK = "vigil_update_check"

    fun ensureScheduled(ctx: Context) {
        try {
            val wm = WorkManager.getInstance(ctx.applicationContext)
            if (UpdateManager.channelUrl().isBlank()) { wm.cancelUniqueWork(WORK); return }
            // The manifest is a few hundred bytes, so the CHECK runs on any connection; the Wi-Fi-only setting is applied to the APK download itself.
            val req = PeriodicWorkRequestBuilder<UpdateCheckWorker>(3, TimeUnit.HOURS)
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                .build()
            // UPDATE so a changed Wi-Fi-only setting takes effect immediately
            wm.enqueueUniquePeriodicWork(WORK, ExistingPeriodicWorkPolicy.UPDATE, req)
        } catch (e: Throwable) {
            CrashReporter.recordCaught("UpdateScheduler.ensureScheduled", e)
        }
    }
}

class UpdateCheckWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result = try {
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { UpdateManager.check(applicationContext, manual = false) }
        Result.success()
    } catch (e: Throwable) {
        CrashReporter.recordCaught("UpdateCheckWorker", e)
        Result.success() // never retry-storm; next period will try again
    }
}
