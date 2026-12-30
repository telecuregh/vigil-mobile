package app.vigil.security.ai.phone

import android.app.Notification
import android.content.Context
import android.service.notification.StatusBarNotification
import androidx.core.app.NotificationManagerCompat

/**
 * The chat messages that arrived as notifications while Vigil's listener was running. Kept in memory only, never written
 * anywhere and never sent: when Android stops the app they are gone. Only texting and chat apps are kept.
 */
object ShownMessages {
    private const val MAX = 100
    private val apps = app.vigil.security.screening.VigilNotificationListener.CHAT_APPS
    private val list = ArrayList<Pair<String, Found>>()

    fun allowed(ctx: Context): Boolean = ctx.packageName in NotificationManagerCompat.getEnabledListenerPackages(ctx)

    fun offer(ctx: Context, sbn: StatusBarNotification) {
        val pkg = sbn.packageName
        if (pkg !in apps || sbn.notification.flags and Notification.FLAG_GROUP_SUMMARY != 0) return
        val preview = app.vigil.security.screening.NoticePreview.read(sbn.notification) ?: return
        val from = preview.sender.ifBlank { "Unknown sender" }.take(80)
        val text = preview.text.take(2000)
        val label = runCatching { ctx.packageManager.getApplicationLabel(ctx.packageManager.getApplicationInfo(pkg, 0)).toString() }.getOrDefault(pkg)
        synchronized(list) {
            list.removeAll { it.first == pkg && it.second.from == from && it.second.body == text }
            list.add(pkg to Found(from, "", text, sbn.postTime, label))
            while (list.size > MAX) list.removeAt(0)
        }
    }

    /** Package and message, newest last. Empty as soon as the person takes notification access away or turns screening off. */
    fun all(ctx: Context): List<Pair<String, Found>> = synchronized(list) {
        if (!allowed(ctx) || !app.vigil.security.core.Prefs.notifScreening) list.clear()
        list.toList()
    }
}
