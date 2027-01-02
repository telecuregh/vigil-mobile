package app.vigil.security.core

import app.vigil.security.core.Quiet.hush

import app.vigil.security.i18n.tr
import android.Manifest
import android.app.Notification
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import app.vigil.security.R
import app.vigil.security.VigilApp
import app.vigil.security.ui.MainActivity

object Notifier {
    /** App permission alone does not mean that a particular warning can reach the user. */
    fun canAlert(ctx: Context, channel: String = VigilApp.CH_ALERTS): Boolean = runCatching {
        canNotify(ctx) && (Build.VERSION.SDK_INT < 26 ||
            (ctx.getSystemService(android.app.NotificationManager::class.java)
                .getNotificationChannel(channel)?.importance ?: 0) > android.app.NotificationManager.IMPORTANCE_NONE)
    }.getOrDefault(false)

    private val seq = java.util.concurrent.atomic.AtomicInteger(kotlin.random.Random.nextInt(100_000, 1_000_000_000))

    /**
     * POST_NOTIFICATIONS only exists on Android 13+; on older releases checkSelfPermission() reports it as
     * denied even though notifications work, so there we rely on the user-level notification switch instead.
     */
    fun canNotify(ctx: Context): Boolean {
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(ctx, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return false
        return NotificationManagerCompat.from(ctx).areNotificationsEnabled()
    }

    fun alert(ctx: Context, title: String, text: String, severity: Severity = Severity.HIGH, route: String? = null, id: Int = seq.getAndIncrement(), bridgeTag: String? = null) {
        if (!canNotify(ctx)) return
        val intent = Intent(ctx, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
            route?.let { putExtra("route", it) }
        }
        val pi = PendingIntent.getActivity(ctx, id, intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val n = NotificationCompat.Builder(ctx, VigilApp.CH_ALERTS)
            .setSmallIcon(R.drawable.ic_notif)
            .setContentTitle(tr(title))
            .setContentText(tr(text))
            .setStyle(NotificationCompat.BigTextStyle().bigText(tr(text)))
            .setPriority(if (severity >= Severity.HIGH) NotificationCompat.PRIORITY_MAX else NotificationCompat.PRIORITY_DEFAULT)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setContentIntent(pi)
            .setAutoCancel(true)
            .hush(ctx, title, severity == Severity.CRITICAL)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .apply { bridgeTag?.let { extend(NotificationCompat.WearableExtender().setBridgeTag(it)) } }
            .build()
        try { NotificationManagerCompat.from(ctx).notify(id, n) } catch (_: SecurityException) { }
    }

    /** Channel-aware alert — routes notification to a specific channel (e.g. CH_FAMILY, CH_IDENTITY). */
    fun alert(ctx: Context, title: String, text: String, channel: String, severity: Severity = Severity.HIGH, route: String? = null, id: Int = seq.getAndIncrement(), routine: Boolean = false) {
        if (!canNotify(ctx)) return
        val intent = Intent(ctx, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
            route?.let { putExtra("route", it) }
        }
        val pi = PendingIntent.getActivity(ctx, id, intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val n = NotificationCompat.Builder(ctx, channel)
            .setSmallIcon(R.drawable.ic_notif)
            .setContentTitle(tr(title))
            .setContentText(tr(text))
            .setStyle(NotificationCompat.BigTextStyle().bigText(tr(text)))
            .setPriority(if (severity >= Severity.HIGH) NotificationCompat.PRIORITY_MAX else NotificationCompat.PRIORITY_DEFAULT)
            .setCategory(if (routine) NotificationCompat.CATEGORY_STATUS else NotificationCompat.CATEGORY_ALARM)
            .setContentIntent(pi)
            .setAutoCancel(true)
            .apply { if (routine) setSilent(true) else hush(ctx, title, severity == Severity.CRITICAL) }
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .build()
        try { NotificationManagerCompat.from(ctx).notify(id, n) } catch (_: SecurityException) { }
    }

    fun serviceNotification(ctx: Context, title: String, text: String): Notification {
        val pi = PendingIntent.getActivity(ctx, 1, Intent(ctx, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        return NotificationCompat.Builder(ctx, VigilApp.CH_SERVICE)
            .setSmallIcon(R.drawable.ic_notif).setContentTitle(tr(title)).setContentText(tr(text))
            .setOngoing(true).setContentIntent(pi).setPriority(NotificationCompat.PRIORITY_LOW).build()
    }

    /** Channel-aware service notification for foreground services. */
    fun serviceNotification(ctx: Context, title: String, text: String, channel: String): Notification {
        val pi = PendingIntent.getActivity(ctx, 1, Intent(ctx, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        return NotificationCompat.Builder(ctx, channel)
            .setSmallIcon(R.drawable.ic_notif).setContentTitle(tr(title)).setContentText(tr(text))
            .setOngoing(true).setContentIntent(pi).setPriority(NotificationCompat.PRIORITY_LOW).build()
    }
}
