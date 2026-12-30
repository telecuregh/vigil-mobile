package app.vigil.security.money

import android.app.AppOpsManager
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.Intent
import android.os.Process

/**
 * Days since the app carrying a service's name was last on screen, from Android's own usage record. Empty without usage
 * access. An app with no record is left out: that is not proof it was never used.
 */
object Usage {
    fun idleDays(ctx: Context, items: List<Item>): Map<String, Int> = runCatching {
        val ops = ctx.getSystemService(AppOpsManager::class.java)
        if (ops.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), ctx.packageName) != AppOpsManager.MODE_ALLOWED) return emptyMap()
        val now = System.currentTimeMillis()
        val used = ctx.getSystemService(UsageStatsManager::class.java).queryAndAggregateUsageStats(now - 180L * 86_400_000L, now)
        val pm = ctx.packageManager
        val apps = pm.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0)
            .associate { MoneyHub.key(it.loadLabel(pm).toString()) to it.activityInfo.packageName }
        items.mapNotNull { i ->
            val last = apps[i.key]?.let { used[it]?.lastTimeUsed }?.takeIf { it > 0 } ?: return@mapNotNull null
            i.key to ((now - last) / 86_400_000L).toInt()
        }.toMap()
    }.getOrDefault(emptyMap())
}
