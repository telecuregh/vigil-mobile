package app.vigil.security.ai

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import app.vigil.security.core.CrashReporter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.concurrent.TimeUnit

/**
 * Downloads the chosen model in the background. Android ends such work after about ten minutes, so it runs in stretches:
 * each one stops cleanly, keeps what it has, and the next goes on from there. No extra permission is needed for that.
 */
class ModelWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    companion object {
        private const val JOB = "vigil.ai.model"
        private const val MOBILE = "mobile"
        /** Ends a stretch before Android does. */
        private const val STRETCH_MS = 9 * 60_000L

        fun start(ctx: Context, mobileData: Boolean) {
            val request = OneTimeWorkRequestBuilder<ModelWorker>()
                .setConstraints(Constraints.Builder().setRequiredNetworkType(if (mobileData) NetworkType.CONNECTED else NetworkType.UNMETERED).build())
                .setBackoffCriteria(BackoffPolicy.LINEAR, 15, TimeUnit.SECONDS)
                .setInputData(workDataOf(MOBILE to mobileData)).build()
            WorkManager.getInstance(ctx).enqueueUniqueWork(JOB, ExistingWorkPolicy.REPLACE, request)
        }
        fun stop(ctx: Context) { WorkManager.getInstance(ctx).cancelUniqueWork(JOB) }
    }

    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val mobile = inputData.getBoolean(MOBILE, false)
        val until = System.currentTimeMillis() + STRETCH_MS
        var looked = 0L
        var allowed = true
        val again = try {
            LocalLlm.fetch(applicationContext) {
                val now = System.currentTimeMillis()
                // Leaving Wi-Fi in the middle must not go on over mobile data. Asked about twice a second, not for every piece.
                if (!mobile && now - looked > 500) { looked = now; allowed = unmetered() }
                !isStopped && now < until && allowed
            }
        } catch (t: Throwable) { CrashReporter.recordCaught("ModelWorker", t); true }
        if (again) Result.retry() else Result.success()
    }

    private fun unmetered(): Boolean = runCatching {
        val cm = applicationContext.getSystemService(ConnectivityManager::class.java)
        cm.getNetworkCapabilities(cm.activeNetwork)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == true
    }.getOrDefault(false)
}
