package app.vigil.security.voice.neural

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

/** Downloads and unpacks the voice in the background, in stretches that fit inside Android's limit, like the AI model. */
class VoiceWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    companion object {
        private const val JOB = "vigil.voice.pack"
        private const val MOBILE = "mobile"
        private const val STRETCH_MS = 9 * 60_000L

        fun start(ctx: Context, mobileData: Boolean) {
            val request = OneTimeWorkRequestBuilder<VoiceWorker>()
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
        // Once the whole file is here, leaving Wi-Fi no longer matters: unpacking uses no data.
        val again = try {
            NeuralVoice.fetch(applicationContext) {
                val now = System.currentTimeMillis()
                if (!mobile && NeuralVoice.state.value is NeuralVoice.State.Downloading && now - looked > 500) { looked = now; allowed = unmetered() }
                !isStopped && now < until && (allowed || NeuralVoice.state.value == NeuralVoice.State.Unpacking)
            }
        } catch (t: Throwable) { CrashReporter.recordCaught("VoiceWorker", t); true }
        if (again) Result.retry() else Result.success()
    }

    private fun unmetered(): Boolean = runCatching {
        val cm = applicationContext.getSystemService(ConnectivityManager::class.java)
        cm.getNetworkCapabilities(cm.activeNetwork)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == true
    }.getOrDefault(false)
}
