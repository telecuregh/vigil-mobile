package app.vigil.security.radar

import app.vigil.security.i18n.tr
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import app.vigil.security.R
import app.vigil.security.core.Prefs
import app.vigil.security.ui.MainActivity

/**
 * Keeps Tracker watch running with the phone in a pocket: Android stops Bluetooth scans and location for apps that
 * aren't on screen, and "is a tag following me?" only shows up after 30+ minutes across several places.
 * A quiet ongoing notification with a Stop button is shown the whole time.
 */
class TrackerWatchService : Service() {
    companion object {
        private const val CH = "tracker_watch_silent"
        private const val NID = app.vigil.security.core.NoticeIds.TRACKER_WATCH
        private const val ACTION_STOP = "app.vigil.security.TRACKER_WATCH_STOP"

        /** Start from the foreground (a tap in the app); Android refuses location services started from the background. */
        fun start(ctx: Context): Boolean {
            Prefs.trackerWatch = true
            if (!app.vigil.security.core.ForegroundStart.locationAllowed(ctx)) return false
            return runCatching { ContextCompat.startForegroundService(ctx.applicationContext, Intent(ctx.applicationContext, TrackerWatchService::class.java)); true }.getOrDefault(false)
        }
        fun stop(ctx: Context) {
            Prefs.trackerWatch = false
            BluetoothTracker.stopMonitoring()
            runCatching { ctx.applicationContext.stopService(Intent(ctx.applicationContext, TrackerWatchService::class.java)) }
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) { stop(this); stopSelf(); return START_NOT_STICKY }
        val ok = runCatching {
            val n = notif()
            if (Build.VERSION.SDK_INT >= 29) startForeground(NID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION) else startForeground(NID, n)
        }.isSuccess
        if (!ok) app.vigil.security.core.ForegroundStart.satisfy(this, NID) { notif() }
        if (!ok || !BluetoothTracker.startMonitoring(this)) { stopSelf(); return START_NOT_STICKY }
        return START_STICKY
    }

    override fun onDestroy() {
        if (!Prefs.trackerWatch) BluetoothTracker.stopMonitoring()
        super.onDestroy()
    }

    private fun notif(): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CH, tr("Tracker watch (silent)"), NotificationManager.IMPORTANCE_MIN).apply { setShowBadge(false) })
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java).putExtra("route", "followed"), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(this, 1, Intent(this, TrackerWatchService::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE)
        return NotificationCompat.Builder(this, CH).setSmallIcon(R.drawable.ic_notif)
            .setContentTitle(tr("Tracker watch"))
            .setContentText(tr("Silent. You'll only hear from ShieldLark if a tracker follows you."))
            .setOngoing(true).setPriority(NotificationCompat.PRIORITY_MIN).setSilent(true).setContentIntent(open)
            .addAction(0, tr("Stop"), stop).build()
    }
}
