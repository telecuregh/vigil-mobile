package app.vigil.security.knowledge

import app.vigil.security.traffic.openObservedConnection

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import app.vigil.security.BuildConfig
import app.vigil.security.core.CrashReporter
import app.vigil.security.enterprise.EnterpriseClient
import app.vigil.security.ml.ModelUpdate
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Fetches newer knowledge from Vigil's server: about once a day in the background (on Wi-Fi unless the person allows
 * mobile data), and at once when they tap "Check now". All network work runs off the main thread. What happened at the
 * last check is kept in plain words for the Knowledge screen.
 */
internal object KnowledgeSync {
    internal const val WORK = "vigil_knowledge_sync"
    internal const val MOBILE = "vigil_knowledge_sync_mobile"
    private const val PREFS = "knowledge_sync"
    private const val KEY_MOBILE = "mobile_data"
    private const val KEY_BACKUP = "mobile_backup"
    private const val KEY_FIRST = "first_seen"
    private const val KEY_LAST_CHECK = "last_check"
    private const val KEY_LAST_OK = "last_ok"
    private const val KEY_RESULT = "last_result"
    private const val KEY_FAILURE = "last_failure"
    private const val KEY_FAILURE_AT = "last_failure_at"
    private const val KEY_ETAG = "etag"
    private const val KEY_ETAG_SHA = "etag_sha"

    fun prefs(ctx: Context) = ctx.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun mobileData(ctx: Context) = prefs(ctx).getBoolean(KEY_MOBILE, false)
    fun setMobileData(ctx: Context, on: Boolean) {
        prefs(ctx).edit().putBoolean(KEY_MOBILE, on).apply()
        schedule(ctx, replace = true)
    }

    /** Somebody who once switched mobile data off by hand said no; for everybody else the small backup check is on until they say no. */
    fun mobileBackup(ctx: Context) = prefs(ctx).run { getBoolean(KEY_BACKUP, !contains(KEY_MOBILE) || getBoolean(KEY_MOBILE, false)) }
    fun setMobileBackup(ctx: Context, on: Boolean) { prefs(ctx).edit().putBoolean(KEY_BACKUP, on).apply() }
    internal fun mobileDue(ctx: Context, now: Long = System.currentTimeMillis()) =
        MobileRule.due(mobileBackup(ctx), mobileData(ctx), now, lastOk(ctx), prefs(ctx).getLong(KEY_FIRST, 0L))

    fun lastCheck(ctx: Context) = prefs(ctx).getLong(KEY_LAST_CHECK, 0L)
    fun lastOk(ctx: Context) = prefs(ctx).getLong(KEY_LAST_OK, 0L)
    fun lastResult(ctx: Context) = prefs(ctx).getString(KEY_RESULT, "").orEmpty()
    /** The reason the most recent check failed, or "" when the most recent check went well. */
    fun lastFailure(ctx: Context) = prefs(ctx).getString(KEY_FAILURE, "").orEmpty()

    /** About daily. Android picks the exact time, and holds the job until the network and battery conditions are met. */
    fun schedule(ctx: Context, replace: Boolean = false) = runCatching {
        val network = if (mobileData(ctx)) NetworkType.CONNECTED else NetworkType.UNMETERED
        val request = PeriodicWorkRequestBuilder<KnowledgeSyncWorker>(24, TimeUnit.HOURS)
            .setConstraints(Constraints.Builder().setRequiredNetworkType(network).setRequiresBatteryNotLow(true).build())
            .build()
        val wm = WorkManager.getInstance(ctx.applicationContext)
        wm.enqueueUniquePeriodicWork(WORK, if (replace) ExistingPeriodicWorkPolicy.UPDATE else ExistingPeriodicWorkPolicy.KEEP, request)
        // Runs on any network, never while roaming, and does nothing unless [MobileRule] says so.
        if (prefs(ctx).getLong(KEY_FIRST, 0L) == 0L) prefs(ctx).edit().putLong(KEY_FIRST, System.currentTimeMillis()).apply()
        wm.enqueueUniquePeriodicWork(MOBILE, ExistingPeriodicWorkPolicy.KEEP, PeriodicWorkRequestBuilder<KnowledgeMobileWorker>(24, TimeUnit.HOURS)
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.NOT_ROAMING).setRequiresBatteryNotLow(true).build()).build())
    }.onFailure { CrashReporter.recordCaught("KnowledgeSync.schedule", it) }

    fun cancel(ctx: Context) = runCatching { WorkManager.getInstance(ctx.applicationContext).run { cancelUniqueWork(WORK); cancelUniqueWork(MOBILE) } }

    /** One check, on the calling (background) thread. Records the outcome and returns it. */
    fun check(ctx: Context, maxBytes: Long = PackLimits.MAX_BYTES): SyncResult {
        val app = ctx.applicationContext
        val store = KnowledgeStore.get(app)
        val result = try {
            PackSync.run(store, KnowledgeStore.verifier, HttpTransport(app), maxBytes)
        } catch (t: Throwable) {
            CrashReporter.recordCaught("KnowledgeSync.check", t)
            SyncResult(SyncOutcome.SERVER_ERROR, "The check could not be completed. ShieldLark will try again later.", store.active().version)
        }
        val now = System.currentTimeMillis()
        prefs(app).edit().apply {
            putLong(KEY_LAST_CHECK, now)
            putString(KEY_RESULT, result.plain)
            if (result.ok) { putLong(KEY_LAST_OK, now); remove(KEY_FAILURE); remove(KEY_FAILURE_AT) }
            else { putString(KEY_FAILURE, result.plain); putLong(KEY_FAILURE_AT, now) }
        }.apply()
        // A better detection model, if there is one. It waits for a network that costs nothing.
        ModelUpdate.soon(app)
        return result
    }

    /** Sends the per-pattern counts. True when the server accepted them. Only called when the person switched this on. */
    fun sendFeedback(ctx: Context, body: String): Boolean = runCatching {
        val c = open(ctx.applicationContext, "/api/knowledge/feedback").apply {
            requestMethod = "POST"
            doOutput = true
            setRequestProperty("Content-Type", "application/json")
        }
        try {
            c.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            c.responseCode in 200..299
        } finally { c.disconnect() }
    }.getOrDefault(false)

    /** A request to Vigil's server with this phone's license. Also used for files to learn from. */
    internal fun open(app: Context, path: String): HttpURLConnection =
        (URL(EnterpriseClient.baseUrl() + path).openObservedConnection("Knowledge update") as HttpURLConnection).apply {
            connectTimeout = 15_000
            readTimeout = 45_000
            instanceFollowRedirects = false
            setRequestProperty("User-Agent", "ShieldLark/${BuildConfig.VERSION_NAME}")
            setRequestProperty("Accept", "application/json")
            EnterpriseClient.authHeaders(app).forEach { (k, v) -> setRequestProperty(k, v) }
        }

    /** Reads at most [limit] bytes plus one, so an oversized answer is noticed without being held in memory. */
    internal fun readCapped(input: InputStream, limit: Long): ByteArray {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(64 * 1024)
        while (out.size() <= limit) {
            val n = input.read(buffer)
            if (n < 0) break
            out.write(buffer, 0, n)
        }
        return out.toByteArray()
    }

    private class HttpTransport(private val app: Context) : PackTransport {
        override fun manifest(): Reply {
            val c = open(app, "/api/knowledge/manifest")
            try {
                val code = c.responseCode
                return if (code == 200) Reply(200, c.inputStream.use { readCapped(it, PackVerifier.MAX_MANIFEST_BYTES.toLong()) }) else Reply(code)
            } finally { c.disconnect() }
        }

        override fun pack(version: Int, etag: String, maxBytes: Long): Reply {
            val sp = prefs(app)
            val c = open(app, "/api/knowledge/pack?version=$version")
            // The server's ETag is the pack's SHA-256. Send back exactly what it gave for the pack that is installed.
            if (etag.isNotEmpty()) c.setRequestProperty("If-None-Match",
                sp.getString(KEY_ETAG, "").orEmpty().takeIf { it.isNotEmpty() && sp.getString(KEY_ETAG_SHA, "") == etag } ?: "\"$etag\"")
            try {
                val code = c.responseCode
                if (code != 200) return Reply(code)
                val body = c.inputStream.use { readCapped(it, minOf(maxBytes, PackLimits.MAX_BYTES)) }
                val header = c.getHeaderField("ETag").orEmpty()
                if (header.isNotEmpty()) sp.edit().putString(KEY_ETAG, header).putString(KEY_ETAG_SHA, PackVerifier.sha256Hex(body)).apply()
                return Reply(200, body)
            } finally { c.disconnect() }
        }
    }
}

/** The daily background check. It only asks [KnowledgeHub] to do the work, so the same rules apply as for "Check now". */
class KnowledgeSyncWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result = try {
        val result = withContext(Dispatchers.IO) { KnowledgeHub.syncBlocking(applicationContext) }
        // Files that Vigil's makers sent. A long one is read in a job of its own.
        if (result != null) app.vigil.security.train.OwnerFiles.soon(applicationContext)
        if (result != null && result.retry && runAttemptCount < 3) Result.retry() else Result.success()
    } catch (e: CancellationException) {
        throw e
    } catch (t: Throwable) {
        CrashReporter.recordCaught("KnowledgeSyncWorker", t)
        Result.success()
    }
}

/** The backup check on mobile data for a phone without Wi-Fi: only when [MobileRule] says it is due, and only a small update. */
class KnowledgeMobileWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result = try {
        withContext(Dispatchers.IO) { if (KnowledgeSync.mobileDue(applicationContext)) KnowledgeHub.syncBlocking(applicationContext, MobileRule.MAX_BYTES) }
        Result.success()
    } catch (e: CancellationException) {
        throw e
    } catch (t: Throwable) {
        CrashReporter.recordCaught("KnowledgeMobileWorker", t)
        Result.success()
    }
}
