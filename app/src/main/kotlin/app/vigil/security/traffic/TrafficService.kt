package app.vigil.security.traffic

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import app.vigil.security.R
import app.vigil.security.VigilApp
import app.vigil.security.core.NoticeIds
import app.vigil.security.core.Notifier
import app.vigil.security.i18n.tr
import app.vigil.security.ui.MainActivity
import kotlinx.coroutines.*

/** A person explicitly asks to keep the meter visible while they switch apps. No boot/start receivers. */
class TrafficService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var running = false
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action != START) { finishWatch(); return START_NOT_STICKY }
        if (running) return START_NOT_STICKY
        try {
            val initial = notification(tr("Starting live traffic…"))
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(NoticeIds.TRAFFIC, initial, ServiceInfo.FOREGROUND_SERVICE_TYPE_SHORT_SERVICE)
            } else startForeground(NoticeIds.TRAFFIC, initial)
            if (!available(this)) { finishWatch(); return START_NOT_STICKY }
            running = true
            TrafficWatch.startTimer()
            scope.launch {
                try {
                    withTimeoutOrNull(TrafficWatch.WINDOW_MS) {
                        TrafficWatch.current.collect { reading ->
                            if (reading.remaining <= 0 || !available(this@TrafficService)) {
                                finishWatch()
                                return@collect
                            }
                            val rate = reading.phone.perSecond
                            val text = if (rate == null) tr("Waiting for current rates…")
                                else "↓ " + byteLabel(rate.incoming) + "/s    ↑ " + byteLabel(rate.outgoing) + "/s"
                            val flag = reading.flag?.takeIf { SystemClock.elapsedRealtime() - it.at < 20_000L }
                            val transfer = reading.transfer?.takeIf { SystemClock.elapsedRealtime() - it.at < 20_000L }
                            val heading = when {
                                transfer != null && transfer.at > (flag?.at ?: -1L) -> tr("Sensitive request · Open Live traffic")
                                flag != null -> tr(flag.title) + " · " + tr(if (flag.own) "ShieldLark" else "Whole phone")
                                else -> tr("Live phone traffic")
                            }
                            getSystemService(NotificationManager::class.java)
                                .notify(NoticeIds.TRAFFIC, notification("$text   ·   " + reading.remaining + " s", heading))
                        }
                    }
                } catch (e: CancellationException) { throw e }
                catch (_: Exception) { /* Do not run without a visible status. */ }
                finally { if (running) finishWatch() }
            }
        } catch (_: Exception) { finishWatch() }
        return START_NOT_STICKY
    }

    private fun notification(text: String, title: String = tr("Live phone traffic")): Notification {
        val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        val open = PendingIntent.getActivity(this, NoticeIds.TRAFFIC, Intent(this, MainActivity::class.java)
            .putExtra("route", "live_traffic").addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP), flags)
        val stop = PendingIntent.getService(this, NoticeIds.TRAFFIC, Intent(this, TrafficService::class.java).setAction(STOP), flags)
        return NotificationCompat.Builder(this, VigilApp.CH_SERVICE)
            .setSmallIcon(R.drawable.ic_notif).setContentTitle(title)
            .setContentText(text).setOngoing(true).setOnlyAlertOnce(true).setSilent(true)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE).setContentIntent(open)
            .addAction(0, tr("Stop"), stop).build()
    }

    private fun finishWatch() {
        if (running) { running = false; TrafficWatch.endTimer() }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onTimeout(startId: Int) = finishWatch()
    override fun onTimeout(startId: Int, fgsType: Int) = finishWatch()
    override fun onDestroy() {
        if (running) { running = false; TrafficWatch.endTimer() }
        scope.cancel()
        super.onDestroy()
    }

    companion object {
        private const val START = "start"
        private const val STOP = "stop"
        fun available(ctx: Context) = Notifier.canNotify(ctx) &&
            (ctx.getSystemService(NotificationManager::class.java).getNotificationChannel(VigilApp.CH_SERVICE)?.importance
                ?: NotificationManager.IMPORTANCE_NONE) > NotificationManager.IMPORTANCE_NONE
        fun start(ctx: Context): Boolean = runCatching {
            if (!available(ctx)) return false
            ContextCompat.startForegroundService(ctx, Intent(ctx, TrafficService::class.java).setAction(START))
            true
        }.getOrDefault(false)
        fun stop(ctx: Context) { ctx.stopService(Intent(ctx, TrafficService::class.java)) }
    }
}
