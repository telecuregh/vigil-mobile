package app.vigil.security.identity

import android.content.Context
import android.content.Intent
import androidx.work.*
import app.vigil.security.VigilApp
import app.vigil.security.core.Notifier
import app.vigil.security.core.NoticeIds
import app.vigil.security.core.PrivateRecords
import app.vigil.security.core.Severity
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.util.concurrent.TimeUnit

/** One short quotation and public controls per package. No account settings or browsing history. */
@Serializable
internal data class NoticeRecord(
    val risk: AdNotice.Risk, val checked: Long, val source: String = "", val passage: String = "",
    val choice: String? = null, val attempted: Long = checked,
    val sale: AdNotice.Risk? = null, val revision: Int = 0
) {
    val unavailable get() = checked == 0L || attempted > checked
    fun shouldAlert(previous: NoticeRecord?): Boolean =
        !unavailable && ((risk >= AdNotice.Risk.AD_SHARING && risk > (previous?.risk ?: AdNotice.Risk.UNKNOWN)) ||
            (sale != null && sale > (previous?.sale ?: previous?.risk?.takeIf { it == AdNotice.Risk.SALE ||
                it == AdNotice.Risk.SALE_CHOICE || it == AdNotice.Risk.DEFAULT_SALE } ?: AdNotice.Risk.UNKNOWN)))
    fun due(now: Long) = now < attempted || now - attempted >= TimeUnit.DAYS.toMillis(if (unavailable) 2 else 14)
}

internal object AdNoticeWatch {
    private const val JOB = "app-ad-notices"
    private fun prefs(ctx: Context) = ctx.getSharedPreferences("ad_notice_consent", Context.MODE_PRIVATE)
    private fun file(ctx: Context) = File(ctx.noBackupFilesDir, "ad-notices.sealed")
    private fun token(ctx: Context) = prefs(ctx).getString("enabled", null)
    fun enabled(ctx: Context) = token(ctx) != null
    val records = MutableStateFlow<Map<String,NoticeRecord>>(emptyMap())
    val busy = MutableStateFlow(false)

    @Synchronized fun load(ctx: Context): Map<String,NoticeRecord> {
        val saved = if (enabled(ctx)) PrivateRecords(file(ctx)).read { Json.decodeFromString<Map<String,NoticeRecord>>(it) } else null
        return saved.orEmpty().also { records.value = it }
    }

    @Synchronized fun set(ctx: Context, on: Boolean) {
        val wm = WorkManager.getInstance(ctx)
        if (!on) {
            check(prefs(ctx).edit().remove("enabled").commit())
            wm.cancelUniqueWork(JOB)
            records.value = emptyMap()
            ctx.getSystemService(android.app.NotificationManager::class.java)?.cancel(NoticeIds.AD_PRIVACY)
            val f = file(ctx)
            check(!f.exists() || f.delete())
            return
        }
        check(!PrivacyActivity.paused.value)
        val request = PeriodicWorkRequestBuilder<AdNoticeWorker>(4, TimeUnit.HOURS)
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED)
                .setRequiresBatteryNotLow(true).build()).build()
        check(prefs(ctx).edit().putString("enabled", java.util.UUID.randomUUID().toString()).commit())
        try { wm.enqueueUniquePeriodicWork(JOB, ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE, request) }
        catch (e: Exception) { prefs(ctx).edit().remove("enabled").commit(); throw e }
    }

    @Synchronized private fun save(ctx: Context, consent: String, result: Map<String,NoticeRecord>, alert: AdNotice.Risk?, saleAlert: Boolean) {
        if (consent != token(ctx) || PrivacyActivity.paused.value) return
        val store = PrivateRecords(file(ctx))
        store.read { Json.decodeFromString<Map<String,NoticeRecord>>(it) }
        store.write(Json.encodeToString(result))
        records.value = result
        if (alert != null) Notifier.alert(ctx, "Review app privacy", if (saleAlert)
            "An app notice mentions data sales or an opt-out. Open Data sales to see which app and review its controls."
            else if (alert >= AdNotice.Risk.DEFAULT_ADS)
            "An app notice describes a default setting. Check your account choices."
            else "An app notice mentions selling or sharing data. Review the source and your choices.",
            VigilApp.CH_IDENTITY, Severity.MEDIUM, route = if (saleAlert) "app_notices" else "ad_privacy", id = NoticeIds.AD_PRIVACY, routine = true)
    }

    suspend fun checkBatch(ctx: Context) {
        val consent = token(ctx) ?: return
        fun allowed() = !PrivacyActivity.paused.value && token(ctx) == consent
        if (!allowed()) return
        val launcher = ctx.packageManager.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER),0)
            .map { it.activityInfo.packageName }.toSet()
        val visible = ctx.packageManager.getInstalledApplications(0).map { it.packageName }.toSet()
        if (visible.isEmpty()) return
        val old = load(ctx)
        val results = old.filterKeys { it in visible }.toMutableMap()
        val now = System.currentTimeMillis()
        // Revisit older classifications once, without retrying unavailable sites every batch.
        val next = visible.filter { old[it]?.let { r -> r.revision < 1 || r.due(now) } != false }
            .sortedWith(compareBy<String> { old[it]?.attempted ?: 0L }.thenBy { AdNotice.provider(it) == null }
                .thenBy { it !in launcher }.thenBy { it }).take(10)
        var alert: AdNotice.Risk? = null
        var saleAlert = false
        for (pkg in next) {
            currentCoroutineContext().ensureActive()
            if (!allowed()) return
            val previous = old[pkg]
            val record = try {
                val url = requireNotNull(AppNotice.find(pkg, ::allowed))
                currentCoroutineContext().ensureActive()
                if (!allowed()) return
                val (hits, link) = AppNotice.inspect(url, ::allowed)
                val (risk, quote) = AdNotice.strongest(hits)
                val sale = AdNotice.sales(hits)
                NoticeRecord(risk, now, url, sale?.second ?: quote, link, sale = sale?.first, revision = 1)
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) {
                previous?.copy(attempted = now, revision = 1) ?: NoticeRecord(AdNotice.Risk.UNKNOWN, 0L, attempted = now, revision = 1)
            }
            results[pkg] = record
            if (record.shouldAlert(previous)) {
                alert = maxOf(alert ?: AdNotice.Risk.NONE, record.risk)
                saleAlert = saleAlert || record.sale != null
            }
        }
        currentCoroutineContext().ensureActive()
        if (results != old) save(ctx, consent, results, alert, saleAlert)
    }
}

class AdNoticeWorker(ctx: Context, args: WorkerParameters) : CoroutineWorker(ctx,args) {
    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        AdNoticeWatch.busy.value = true
        try { AdNoticeWatch.checkBatch(applicationContext); Result.success() }
        catch (e: CancellationException) { throw e }
        catch (_: Exception) { if (runAttemptCount < 2) Result.retry() else Result.success() }
        finally { AdNoticeWatch.busy.value = false }
    }
}
