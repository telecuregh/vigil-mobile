package app.vigil.watch

import android.content.Context
import android.os.BatteryManager
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import java.util.concurrent.TimeUnit

/**
 * "Your phone isn't with you": the watch buzzes when it loses its Bluetooth connection to the phone.
 *
 * Android tells the watch when the phone goes out of reach; Vigil waits 45 seconds (so a short drop doesn't buzz)
 * and checks again. When the watch can still reach the phone over Wi-Fi or a cellular plan, Android may not say so
 * right away, so a check also runs every 15 minutes. One buzz per separation, none while the watch is charging.
 */
object LeftBehind {
    private const val CHECK = "left-behind-check"
    private const val PERIODIC = "left-behind-periodic"

    fun scheduleCheck(ctx: Context, delayMs: Long) {
        WorkManager.getInstance(ctx).enqueueUniqueWork(CHECK, ExistingWorkPolicy.REPLACE,
            OneTimeWorkRequestBuilder<CheckWorker>().setInitialDelay(delayMs, TimeUnit.MILLISECONDS).build())
    }

    fun schedulePeriodic(ctx: Context, on: Boolean) {
        val wm = WorkManager.getInstance(ctx)
        if (on) wm.enqueueUniquePeriodicWork(PERIODIC, ExistingPeriodicWorkPolicy.KEEP, PeriodicWorkRequestBuilder<CheckWorker>(15, TimeUnit.MINUTES).build())
        else { wm.cancelUniqueWork(PERIODIC); wm.cancelUniqueWork(CHECK) }
    }

    suspend fun check(ctx: Context) {
        val nearby = PhoneLink.phones(ctx, reachable = true).any { it.isNearby }
        if (nearby) {
            WatchStore.setAlerted(ctx, false)
            Alerts.cancelLeftBehind(ctx)
            return
        }
        val knowsPhone = PhoneLink.phones(ctx, reachable = false).isNotEmpty()
        val charging = runCatching { ctx.getSystemService(BatteryManager::class.java).isCharging }.getOrDefault(false)
        val alert = LeftBehindRule.shouldAlert(
            enabled = WatchStore.leftBehindOn(ctx),
            premium = WatchStore.state(ctx)?.premium == true,
            knowsPhone = knowsPhone,
            phoneNearby = false,
            charging = charging,
            now = System.currentTimeMillis(),
            snoozedUntil = WatchStore.snoozedUntil(ctx),
            alreadyAlerted = WatchStore.alerted(ctx),
        )
        if (alert) {
            WatchStore.setAlerted(ctx, true)
            Alerts.leftBehind(ctx)
        }
    }

    class CheckWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
        override suspend fun doWork(): Result {
            runCatching { check(applicationContext) }
            return Result.success()
        }
    }
}
