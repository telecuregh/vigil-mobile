package app.vigil.security.traffic

import android.app.AppOpsManager
import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.content.Context
import android.net.ConnectivityManager
import android.os.Process
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.Calendar

internal data class UsageRow(val uid: Int, val label: String, val pkg: String?, val bytes: Bytes)
internal data class UsageReport(
    val allowed: Boolean,
    val wifi: Boolean = false,
    val mobile: Boolean = false,
    val apps: List<UsageRow> = emptyList()
)

/** Android updates this database in batches. Never turn these buckets into a live rate. */
internal object AppTraffic {
    fun allowed(ctx: Context) = runCatching {
        ctx.getSystemService(AppOpsManager::class.java).checkOpNoThrow(
            AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), ctx.packageName
        ) == AppOpsManager.MODE_ALLOWED
    }.getOrDefault(false)

    @Suppress("DEPRECATION")
    suspend fun today(ctx: Context): UsageReport = withContext(Dispatchers.IO) {
        if (!allowed(ctx)) return@withContext UsageReport(false)
        val end = System.currentTimeMillis()
        val start = Calendar.getInstance().apply {
            timeInMillis = end
            set(Calendar.HOUR_OF_DAY, 0)
            set(Calendar.MINUTE, 0)
            set(Calendar.SECOND, 0)
            set(Calendar.MILLISECOND, 0)
        }.timeInMillis
        val manager = ctx.getSystemService(NetworkStatsManager::class.java)
        val combined = AppVolumes()
        fun read(type: Int): Boolean = runCatching {
            val stats = manager.querySummary(type, null, start, end) ?: return false
            val batch = AppVolumes()
            try {
                val bucket = NetworkStats.Bucket()
                while (stats.hasNextBucket()) {
                    if (!stats.getNextBucket(bucket)) return false
                    if (android.os.UserHandle.getUserHandleForUid(bucket.uid) == Process.myUserHandle())
                        batch.add(bucket.uid, Bytes(bucket.rxBytes, bucket.txBytes))
                }
            } finally { stats.close() }
            batch.rows().forEach { (uid, value) -> combined.add(uid, value) }
            true
        }.getOrDefault(false)
        val wifi = read(ConnectivityManager.TYPE_WIFI)
        val mobile = read(ConnectivityManager.TYPE_MOBILE)
        if (!allowed(ctx)) return@withContext UsageReport(false)
        val pm = ctx.packageManager
        val rows = combined.rows().map { (uid, bytes) ->
            val packages = runCatching { pm.getPackagesForUid(uid) }.getOrNull()
            val pkg = packages?.singleOrNull()
            val name = when {
                uid == Process.myUid() -> "ShieldLark"
                pkg != null -> runCatching { pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString().take(90) }.getOrDefault(pkg)
                (packages?.size ?: 0) > 1 -> "Shared app ID $uid"
                else -> "Android ID $uid"
            }
            UsageRow(uid, name, pkg, bytes)
        }
        UsageReport(true, wifi, mobile, rows)
    }
}
