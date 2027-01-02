package app.vigil.security.antitheft

import app.vigil.security.i18n.tr
import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.media.AudioAttributes
import android.media.AudioManager
import android.media.RingtoneManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import app.vigil.security.R
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Severity

/**
 * RING command (anti-theft): makes a lost phone ring loudly so it can be found, even when it is on silent.
 *
 * The sound is an "insistent" alarm notification, so Android itself keeps it playing (it does not depend on Vigil's
 * process staying alive) until someone taps Stop or the time runs out. The alarm volume is raised to maximum while it
 * rings and put back afterwards.
 */
object LostPhoneAlarm {
    private const val CHANNEL = "lost_phone_alarm"
    private const val NID = app.vigil.security.core.NoticeIds.FIND_MY_PHONE
    private const val PREFS = "lost_phone_alarm"
    private const val KEY_VOL = "prev_alarm_volume"

    fun ring(ctx: Context, seconds: Int = 60): String {
        val c = ctx.applicationContext
        val secs = seconds.coerceIn(10, 300)
        val nm = c.getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= 33 && ContextCompat.checkSelfPermission(c, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED)
            return "could not ring: notifications are turned off for ShieldLark on this phone"
        val sound = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM) ?: RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE)
        if (nm.getNotificationChannel(CHANNEL) == null) {
            nm.createNotificationChannel(NotificationChannel(CHANNEL, tr("Find my phone alarm"), NotificationManager.IMPORTANCE_HIGH).apply {
                description = tr(if (app.vigil.security.edition.Edition.FULL) "Rings loudly when your organization or family sends a find-my-phone request." else "Rings loudly when you tap Ring my phone on your watch.")
                setSound(sound, AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_ALARM).setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION).build())
                enableVibration(true); vibrationPattern = longArrayOf(0, 800, 400, 800, 400, 800)
                setBypassDnd(true)   // honored only if the person gave Vigil Do Not Disturb access
                lockscreenVisibility = Notification.VISIBILITY_PUBLIC
            })
        }
        // Loud even on silent: alarms use their own volume, which is raised for the duration and restored afterwards.
        runCatching {
            val am = c.getSystemService(AudioManager::class.java)
            val sp = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            if (!sp.contains(KEY_VOL)) sp.edit().putInt(KEY_VOL, am.getStreamVolume(AudioManager.STREAM_ALARM)).apply()
            am.setStreamVolume(AudioManager.STREAM_ALARM, am.getStreamMaxVolume(AudioManager.STREAM_ALARM), 0)
        }
        val stop = PendingIntent.getBroadcast(c, 0, Intent(c, StopReceiver::class.java), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val n = NotificationCompat.Builder(c, CHANNEL)
            .setSmallIcon(R.drawable.ic_notif)
            .setContentTitle(tr("Find my phone"))
            .setContentText(tr("Someone is trying to find this phone. Tap Stop to silence it."))
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setOngoing(true)
            .setTimeoutAfter(secs * 1000L)
            .setDeleteIntent(stop)
            .addAction(0, tr("Stop"), stop)
            .build()
        n.flags = n.flags or Notification.FLAG_INSISTENT
        nm.notify(NID, n)
        Handler(Looper.getMainLooper()).postDelayed({ restoreVolume(c) }, secs * 1000L + 2000L)
        EventLog.add(EventKind.SYSTEM, Severity.MEDIUM, "Find-my-phone alarm", "The phone rang for up to $secs seconds after a remote request.")
        return "ringing for up to $secs s"
    }

    fun stop(ctx: Context) {
        val c = ctx.applicationContext
        runCatching { c.getSystemService(NotificationManager::class.java).cancel(NID) }
        restoreVolume(c, stopped = true)
    }

    /** Whether the old volume comes back now. Right after Stop Android may still list the notice, so then it is not asked. Pure. */
    internal fun mayRestore(saved: Boolean, stopped: Boolean, ringing: Boolean) = saved && (stopped || !ringing)

    /** Puts the alarm volume back. Also called at app start in case the process ended while it was ringing. */
    fun restoreVolume(ctx: Context, stopped: Boolean = false) {
        val sp = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val ringing = runCatching { ctx.getSystemService(NotificationManager::class.java).activeNotifications.any { it.id == NID && it.notification.channelId == CHANNEL } }.getOrDefault(false)
        if (!mayRestore(sp.contains(KEY_VOL), stopped, ringing)) return
        runCatching { ctx.getSystemService(AudioManager::class.java).setStreamVolume(AudioManager.STREAM_ALARM, sp.getInt(KEY_VOL, 4), 0) }
        sp.edit().remove(KEY_VOL).apply()
    }

    class StopReceiver : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) = stop(context)
    }
}
