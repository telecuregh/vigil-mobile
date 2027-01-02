package app.vigil.security.gateway

import android.Manifest
import android.app.AppOpsManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Process

/** On demand only. No package history, chats, or permissions are persisted. */
internal object AiAppReview {
    data class Entry(val pkg: String, val name: String, val last: Long, val grants: List<String>?)
    data class Result(val message: String, val entries: List<Entry> = emptyList(), val needsAccess: Boolean = false)
    private val permissions = mapOf(
        Manifest.permission.RECORD_AUDIO to "Microphone", Manifest.permission.CAMERA to "Camera",
        Manifest.permission.READ_CONTACTS to "Contacts", Manifest.permission.ACCESS_FINE_LOCATION to "Precise location",
        Manifest.permission.ACCESS_COARSE_LOCATION to "Approximate location", Manifest.permission.READ_CALENDAR to "Calendar"
    )
    fun read(ctx: Context): Result = runCatching {
        val ops = ctx.getSystemService(AppOpsManager::class.java)
        if (ops.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), ctx.packageName) != AppOpsManager.MODE_ALLOWED)
            return Result("Android usage access is off. It permits reading app usage across your device. This review only displays supported AI apps.", needsAccess = true)
        val now = System.currentTimeMillis()
        val events = ctx.getSystemService(UsageStatsManager::class.java).queryEvents(now - 86400000L, now)
            ?: return Result("Usage history is unavailable. Try again after unlocking the phone.")
        val e = UsageEvents.Event()
        val last = mutableMapOf<String, Long>()
        while (events.hasNextEvent() && events.getNextEvent(e)) {
            if (e.eventType == UsageEvents.Event.ACTIVITY_RESUMED && e.packageName in UserAiPolicy.knownApps)
                last[e.packageName] = maxOf(e.timeStamp, last[e.packageName] ?: 0L)
        }
        val pm = ctx.packageManager
        val items = last.map { (pkg, at) ->
            val granted = runCatching {
                pm.getApplicationInfo(pkg, 0)
                permissions.filterKeys { pm.checkPermission(it, pkg) == PackageManager.PERMISSION_GRANTED }.values.toList()
            }.getOrNull()
            Entry(pkg, UserAiPolicy.knownApps.getValue(pkg), at, granted)
        }.sortedByDescending { it.last }
        Result(if (items.isEmpty()) "No supported foreground activity was visible. Android may limit the history." else "Last visible foreground activity in 24 hours", items)
    }.getOrElse { Result("Android could not provide an activity report.") }
}
