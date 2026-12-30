package app.vigil.security.radar

import app.vigil.security.i18n.tr
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.media.AudioAttributes
import android.media.RingtoneManager
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import app.vigil.security.R
import app.vigil.security.ui.MainActivity

/**
 * The only tracker notification Vigil ever sends: a loud alarm when a tracker tag is actually following you.
 * Nothing is sent for "no tracker found" or for tags that are merely nearby.
 */
object TrackerAlarm {
    private const val CH = "tracker_alarm"
    private const val NID = app.vigil.security.core.NoticeIds.TRACKER_ALARM

    fun ring(ctx: Context, title: String, text: String) {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CH, tr("Tracker following you (alarm)"), NotificationManager.IMPORTANCE_HIGH).apply {
            description = tr("Rings only when a tracker tag has moved with you to several places.")
            setSound(RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM),
                AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_ALARM).setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION).build())
            enableVibration(true); vibrationPattern = longArrayOf(0, 700, 300, 700, 300, 700)
            setBypassDnd(true)
        })
        val open = PendingIntent.getActivity(ctx, 3, Intent(ctx, MainActivity::class.java).putExtra("route", "followed")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val n = NotificationCompat.Builder(ctx, CH).setSmallIcon(R.drawable.ic_notif)
            .setContentTitle(tr(title)).setContentText(tr(text)).setStyle(NotificationCompat.BigTextStyle().bigText(tr("$text\nTap to make it beep and find it.")))
            .setPriority(NotificationCompat.PRIORITY_MAX).setCategory(NotificationCompat.CATEGORY_ALARM)
            .setContentIntent(open).setAutoCancel(true).build()
        // Notifications can be switched off for Vigil at any moment: never let that stop the tracker check itself.
        runCatching { NotificationManagerCompat.from(ctx).notify(NID, n) }
    }
}
