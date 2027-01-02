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
    val apps: List<UsageRow> = emptyList(),
    val dayStart: Long = 0,
    val observedAt: Long = 0
) {
    // These are changes in delayed totals. Missing rows, shared IDs, changing coverage
    // or a reset do not provide an app-level comparison.
    fun increasesSince(before: UsageReport?): Map<Int, Bytes> {
        if (before == null || !allowed || !before.allowed || dayStart != before.dayStart ||
            observedAt <= before.observedAt || (!wifi && !mobile) ||
            wifi != before.wifi || mobile != before.mobile) return emptyMap()
        val previous = before.apps.associateBy { it.uid }
        return buildMap {
            for (row in apps) {
                val old = previous[row.uid] ?: continue
                if (row.pkg == null || row.pkg != old.pkg) continue
                val diff = Bytes(row.bytes.incoming - old.bytes.incoming, row.bytes.outgoing - old.bytes.outgoing)
                if (diff.valid()) put(row.uid, diff)
            }
        }
    }

    fun sortedFor(upload: Boolean, changes: Map<Int, Bytes>): List<UsageRow> {
        fun amount(value: Bytes) = if (upload) value.outgoing else value.incoming
        return apps.sortedWith(compareByDescending<UsageRow> { amount(changes[it.uid] ?: Bytes.ZERO) }
            .thenByDescending { amount(it.bytes) }.thenBy { it.uid })
    }
}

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
                pkg != null -> appLabel(ctx, pkg)
                (packages?.size ?: 0) > 1 -> "Shared app ID $uid"
                else -> "Android ID $uid"
            }
            UsageRow(uid, name, pkg, bytes)
        }
        UsageReport(true, wifi, mobile, rows, start, end)
    }

    fun appLabel(ctx: Context, pkg: String): String = runCatching {
        val pm = ctx.packageManager
        pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString()
            .filterNot { it.isISOControl() || it.category == CharCategory.FORMAT }
            .trim().take(90).ifBlank { pkg }
    }.getOrDefault(pkg)
}
