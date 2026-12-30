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
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.launch

/**
 * Keeps Cell Guard running with a quiet status-bar notification that shows the current network ("4G · T-Mobile · tower
 * known"). Android stops apps from reading cell towers in the background unless a visible service like this runs.
 */
class CellGuardService : Service() {
    companion object {
        private const val CH = "cell_guard_status"
        private const val NID = app.vigil.security.core.NoticeIds.CELL_GUARD
        private const val ACTION_STOP = "app.vigil.security.CELL_GUARD_STOP"

        /** Start from the app (a tap). At boot it only works when location is allowed all the time. */
        fun start(ctx: Context): Boolean {
            Prefs.cellGuard = true
            if (!app.vigil.security.core.ForegroundStart.locationAllowed(ctx)) return false
            return runCatching { ContextCompat.startForegroundService(ctx.applicationContext, Intent(ctx.applicationContext, CellGuardService::class.java)); true }.getOrDefault(false)
        }
        fun stop(ctx: Context) {
            Prefs.cellGuard = false
            CellGuard.stop()
            runCatching { ctx.applicationContext.stopService(Intent(ctx.applicationContext, CellGuardService::class.java)) }
        }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) { stop(this); stopSelf(); return START_NOT_STICKY }
        val ok = runCatching {
            val n = notif("Starting…")
            if (Build.VERSION.SDK_INT >= 29) startForeground(NID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION) else startForeground(NID, n)
        }.isSuccess
        if (!ok) app.vigil.security.core.ForegroundStart.satisfy(this, NID) { notif("Cell Guard") }
        if (!ok || !CellGuard.start(this)) { stopSelf(); return START_NOT_STICKY }
        scope.launch {
            CellGuard.live.combine(CellGuard.findings) { l, f ->
                val alerts = f.count { it.level == CgLevel.ALERT && System.currentTimeMillis() - it.ts < 86_400_000L }
                val net = l?.let { listOfNotNull(it.gen, it.operator).joinToString(" · ") } ?: "Waiting for the network"
                val tower = l?.let { if (it.gen == "No service") null else if (it.known) "tower known" else "new tower" }
                listOfNotNull(net, tower, if (alerts > 0) "$alerts alert${if (alerts > 1) "s" else ""} today" else "no alerts").joinToString(" · ")
            }.distinctUntilChanged().collect { text ->
                runCatching { getSystemService(NotificationManager::class.java).notify(NID, notif(text)) }
            }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        scope.cancel()
        if (!Prefs.cellGuard) CellGuard.stop()
        super.onDestroy()
    }

    private fun notif(text: String): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CH, tr("Cell Guard (status)"), NotificationManager.IMPORTANCE_MIN).apply { setShowBadge(false) })
        val open = PendingIntent.getActivity(this, 7, Intent(this, MainActivity::class.java).putExtra("route", "cell_guard"), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(this, 8, Intent(this, CellGuardService::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE)
        return NotificationCompat.Builder(this, CH).setSmallIcon(R.drawable.ic_notif)
            .setContentTitle(tr("Cell Guard"))
            .setContentText(tr(text))
            .setOngoing(true).setPriority(NotificationCompat.PRIORITY_MIN).setSilent(true).setOnlyAlertOnce(true).setContentIntent(open)
            .addAction(0, tr("Stop"), stop).build()
    }
}
