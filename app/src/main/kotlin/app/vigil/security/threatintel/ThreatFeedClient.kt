package app.vigil.security.threatintel

import app.vigil.security.traffic.openObservedConnection

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import app.vigil.security.core.CrashReporter
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.URL
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection

/**
 * Where threat intelligence comes from over the network.
 *
 * The normal path is the knowledge pack from Vigil's own server: signed, verified on the phone by the pack client
 * (the knowledge package) and handed to [ThreatIntelEngine.applyPack]. That needs no third-party call, so nothing in
 * this file runs for an ordinary user.
 *
 * One optional direct list remains, off by default: CISA's public catalog of exploited flaws (see [KevFeed]). The two
 * other direct feeds of versions up to 2.1.84 are gone because an ordinary user could not use them: abuse.ch's
 * ThreatFox API has required a personal Auth-Key on every request since 30 June 2025, and the MISP export needs a
 * MISP server of one's own and never had a setting on screen. Data fetched here is not signed by Vigil, so it can
 * support other evidence but never raise an alert by itself; the CISA list is only read by the lookup box.
 */
object ThreatFeedClient {

    private const val PREF = "threat_feeds"
    private const val KEY_CISA_KEV = "enable_cisa_kev"
    private const val KEY_LAST_OK = "last_ok_ms"
    private const val KEY_LAST_TRY = "last_try_ms"
    private const val KEY_LAST_ERROR = "last_error"
    private const val KEY_KEV_ETAG = "kev_etag"
    private const val KEY_KEV_MODIFIED = "kev_last_modified"
    private const val KEY_KEV_VERSION = "kev_version"
    private const val KEY_KEV_COUNT = "kev_count"
    // Settings of the removed feeds, cleared at the next start so nothing stale stays behind.
    private const val KEY_THREATFOX = "enable_threatfox"
    private const val KEY_MISP_URL = "misp_export_url"
    private const val WORK = "vigil-threat-feeds"

    /** What the screen shows about the optional list. Every value is read back from what really happened. */
    data class State(
        val enabled: Boolean,
        val lastTryMs: Long,
        val lastOkMs: Long,
        /** Plain words, or null when the last try worked. */
        val lastError: String?,
        /** CISA's own version label of the copy on this phone, or blank. */
        val catalogVersion: String,
        val entries: Int,
    )

    fun isCisaKevEnabled(ctx: Context) = prefs(ctx).getBoolean(KEY_CISA_KEV, false)
    fun lastOkMs(ctx: Context) = prefs(ctx).getLong(KEY_LAST_OK, 0L)

    fun state(ctx: Context): State = prefs(ctx).let { p ->
        State(p.getBoolean(KEY_CISA_KEV, false), p.getLong(KEY_LAST_TRY, 0L), p.getLong(KEY_LAST_OK, 0L),
            p.getString(KEY_LAST_ERROR, null)?.takeIf { it.isNotBlank() }, p.getString(KEY_KEV_VERSION, "").orEmpty(), p.getInt(KEY_KEV_COUNT, 0))
    }

    /** Switching the list off also removes its entries from the phone, so no stale copy keeps answering lookups. */
    fun setCisaKevEnabled(ctx: Context, on: Boolean) {
        val app = ctx.applicationContext
        prefs(app).edit().putBoolean(KEY_CISA_KEV, on).apply()
        schedule(app)
        if (!on) {
            prefs(app).edit().remove(KEY_KEV_ETAG).remove(KEY_KEV_MODIFIED).remove(KEY_KEV_VERSION).remove(KEY_KEV_COUNT).remove(KEY_LAST_ERROR).remove(KEY_LAST_OK).remove(KEY_LAST_TRY).apply()
            CoroutineScope(Dispatchers.IO).launch {
                runCatching { ThreatIntelEngine.removeSource(KevFeed.SOURCE) }.onFailure { CrashReporter.recordCaught("ThreatFeedClient.removeSource", it) }
            }
        }
    }

    /**
     * Makes the background job match the switch: scheduled (about once a day) while the list is on, cancelled when it
     * is off. One place decides, so turning a list off can neither stop a job another list still needs nor leave a
     * job running with nothing to do, which were the two faults of the old per-switch code. Called at app start, where
     * it also cancels a job left scheduled by an older version.
     */
    fun schedule(ctx: Context) {
        val app = ctx.applicationContext
        val p = prefs(app)
        if (p.contains(KEY_THREATFOX) || p.contains(KEY_MISP_URL)) p.edit().remove(KEY_THREATFOX).remove(KEY_MISP_URL).apply()
        val wm = WorkManager.getInstance(app)
        if (!isCisaKevEnabled(app)) { wm.cancelUniqueWork(WORK); return }
        val req = PeriodicWorkRequestBuilder<FeedWorker>(24, TimeUnit.HOURS)
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
            .build()
        wm.enqueueUniquePeriodicWork(WORK, ExistingPeriodicWorkPolicy.UPDATE, req)
    }

    fun cancel(ctx: Context) {
        WorkManager.getInstance(ctx.applicationContext).cancelUniqueWork(WORK)
    }

    /**
     * Fetches the optional list once, if it is switched on. Safe to call from the UI. Returns how many entries were
     * added, changed or removed (0 when the list is off, unchanged, or the try failed; [state] says which).
     */
    suspend fun pullNow(ctx: Context): Int = withContext(Dispatchers.IO) {
        val app = ctx.applicationContext
        if (!isCisaKevEnabled(app)) return@withContext 0
        pullCisaKev(app)
    }

    private suspend fun pullCisaKev(app: Context): Int {
        val p = prefs(app)
        val now = System.currentTimeMillis()
        p.edit().putLong(KEY_LAST_TRY, now).apply()
        fun failed(why: String): Int { p.edit().putString(KEY_LAST_ERROR, why).apply(); return 0 }
        // "Not changed since last time" is only a valid answer while the last copy is still on the phone.
        val haveCopy = p.getInt(KEY_KEV_COUNT, 0) > 0 && ThreatIntelEngine.recordedCount(ThreatIntelEngine.IndicatorType.VULNERABILITY) > 0
        val reply = try {
            httpGet(KevFeed.URL, if (haveCopy) p.getString(KEY_KEV_ETAG, "").orEmpty() else "", if (haveCopy) p.getString(KEY_KEV_MODIFIED, "").orEmpty() else "")
        } catch (e: IOException) {
            return failed("Could not reach cisa.gov. ShieldLark will try again later.")
        }
        if (reply.code == 304) { p.edit().putLong(KEY_LAST_OK, now).remove(KEY_LAST_ERROR).apply(); return 0 }
        if (reply.code != 200) return failed("cisa.gov answered with an error (${reply.code}). ShieldLark will try again later.")
        val catalog = try { KevFeed.parse(reply.body) } catch (t: Throwable) {
            return failed("The list from cisa.gov could not be read. The copy on this phone was kept.")
        }
        val changed = ThreatIntelEngine.replaceSource(KevFeed.SOURCE, catalog.entries)
        p.edit().putLong(KEY_LAST_OK, now).remove(KEY_LAST_ERROR).putString(KEY_KEV_ETAG, reply.etag).putString(KEY_KEV_MODIFIED, reply.lastModified)
            .putString(KEY_KEV_VERSION, catalog.version).putInt(KEY_KEV_COUNT, catalog.entries.size).apply()
        return changed
    }

    private class Reply(val code: Int, val body: String, val etag: String, val lastModified: String)

    /**
     * Both "unchanged?" headers are sent. Checked against cisa.gov in December 2026: it answers 304 to
     * If-Modified-Since but ignores If-None-Match alone, and an unchanged list then costs no download at all. The
     * platform asks for a compressed transfer by itself, which brings the 2 MB list down to about 0.2 MB.
     */
    private fun httpGet(url: String, etag: String, lastModified: String): Reply {
        val c = (URL(url).openObservedConnection("Threat feed") as HttpsURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 15_000
            readTimeout = 30_000
            setRequestProperty("User-Agent", "ShieldLark-ThreatFeed/1.0")
            setRequestProperty("Accept", "application/json")
            if (etag.isNotBlank()) setRequestProperty("If-None-Match", etag)
            if (lastModified.isNotBlank()) setRequestProperty("If-Modified-Since", lastModified)
        }
        try {
            val code = c.responseCode
            if (code != 200) return Reply(code, "", "", "")
            val out = ByteArrayOutputStream()
            c.inputStream.use { input ->
                val buf = ByteArray(64 * 1024)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    if (out.size() + n > KevFeed.MAX_BYTES) throw IOException("list too large")
                    out.write(buf, 0, n)
                }
            }
            return Reply(code, out.toString(Charsets.UTF_8.name()), c.getHeaderField("ETag").orEmpty(), c.getHeaderField("Last-Modified").orEmpty())
        } finally { c.disconnect() }
    }

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE)

    /** The class name is stored by WorkManager for jobs scheduled by earlier versions, so it must not change. */
    class FeedWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
        override suspend fun doWork(): Result = try {
            pullNow(applicationContext)
            // A failed try is recorded for the screen; one or two quick retries cover a passing network fault.
            if (state(applicationContext).lastError != null && runAttemptCount < 2) Result.retry() else Result.success()
        } catch (t: Throwable) {
            CrashReporter.recordCaught("ThreatFeedClient.FeedWorker", t)
            Result.success()
        }
    }
}
