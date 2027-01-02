package app.vigil.watch

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat

/** Notifications shown on the watch. */
object Alerts {
    private const val CH_CALL = "call_warnings"
    private const val CH_LEFT = "left_behind"
    private const val CH_STATUS = "status"
    private const val ID_CALL = 1
    private const val ID_LEFT = 2
    private const val ID_STATUS = 3

    fun createChannels(ctx: Context) {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CH_CALL, "Scam call warnings", NotificationManager.IMPORTANCE_HIGH).apply {
            description = "A call ringing on your phone looks like a scam or spam."
            enableVibration(true); vibrationPattern = longArrayOf(0, 400, 200, 400)
        })
        nm.createNotificationChannel(NotificationChannel(CH_LEFT, "Phone left behind", NotificationManager.IMPORTANCE_HIGH).apply {
            description = "Your watch lost its Bluetooth connection to your phone."
            enableVibration(true); vibrationPattern = longArrayOf(0, 600, 300, 600)
        })
        nm.createNotificationChannel(NotificationChannel(CH_STATUS, "SOS and phone replies", NotificationManager.IMPORTANCE_DEFAULT).apply {
            description = "Whether your SOS was sent, and other answers from your phone."
        })
    }

    private fun openApp(ctx: Context): PendingIntent = PendingIntent.getActivity(
        ctx, 0, Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)

    private fun action(ctx: Context, action: String, code: Int): PendingIntent = PendingIntent.getBroadcast(
        ctx, code, Intent(ctx, ActionReceiver::class.java).setAction(action), PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)

    private fun enabled(ctx: Context, channel: String): Boolean {
        val manager = ctx.getSystemService(NotificationManager::class.java)
        return manager.areNotificationsEnabled() && (manager.getNotificationChannel(channel)?.importance ?: 0) > 0
    }

    fun callEnabled(ctx: Context) = enabled(ctx, CH_CALL)
    fun disabledChannels(ctx: Context) = listOf(CH_CALL to "call warnings", CH_LEFT to "left-behind", CH_STATUS to "SOS replies")
        .filterNot { enabled(ctx, it.first) }.joinToString { it.second }

    private fun post(ctx: Context, id: Int, n: NotificationCompat.Builder): Boolean {
        val notification = n.build()
        if (!enabled(ctx, notification.channelId)) return false
        return try {
            NotificationManagerCompat.from(ctx).notify(id, notification)
            true
        } catch (_: SecurityException) { false }
    }

    fun callWarning(ctx: Context, w: CallWarning) {
        val text = listOf(w.number, w.reason).filter { it.isNotBlank() }.joinToString(" · ")
        post(ctx, ID_CALL, NotificationCompat.Builder(ctx, CH_CALL)
            .setSmallIcon(R.drawable.ic_notif)
            .setContentTitle(w.headline)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setContentIntent(openApp(ctx))
            .setTimeoutAfter(90_000)
            .setAutoCancel(true))
    }

    fun cancelCall(ctx: Context) = NotificationManagerCompat.from(ctx).cancel(ID_CALL)

    fun leftBehind(ctx: Context): Boolean {
        return post(ctx, ID_LEFT, NotificationCompat.Builder(ctx, CH_LEFT)
            .setSmallIcon(R.drawable.ic_notif)
            .setContentTitle("Phone connection lost")
            .setContentText("Your watch lost its Bluetooth connection to your phone. Did you leave it behind?")
            .setStyle(NotificationCompat.BigTextStyle().bigText("Your watch lost its Bluetooth connection to your phone. Did you leave it behind?"))
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setContentIntent(openApp(ctx))
            .addAction(NotificationCompat.Action.Builder(null, "Snooze 1 hour", action(ctx, ActionReceiver.ACTION_SNOOZE, 2)).build())
            .setAutoCancel(true))
    }

    fun cancelLeftBehind(ctx: Context) = NotificationManagerCompat.from(ctx).cancel(ID_LEFT)

    fun cancelStatus(ctx: Context) = NotificationManagerCompat.from(ctx).cancel(ID_STATUS)

    fun status(ctx: Context, title: String, text: String) {
        post(ctx, ID_STATUS, NotificationCompat.Builder(ctx, CH_STATUS)
            .setSmallIcon(R.drawable.ic_notif)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setContentIntent(openApp(ctx))
            .setAutoCancel(true))
    }
}
