package app.vigil.security.ml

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
import java.io.File
import java.io.RandomAccessFile
import java.net.HttpURLConnection
import java.net.URL
import java.nio.MappedByteBuffer
import java.nio.channels.FileChannel
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.TimeUnit

/**
 * Live phishing lists, checked on the phone.
 *
 * Vigil's server turns the community Phishing.Database lists (hundreds of thousands of active phishing sites, refreshed
 * every few hours) into a compact Bloom filter, and the phone downloads it on Wi-Fi about twice a day. After three days
 * without Wi-Fi it uses mobile data (about 3 MB), unless the person turned that off. Links are then
 * checked against it locally: no link the person sees is ever sent anywhere for this check. A filter can, very rarely,
 * report a site that isn't on the list (about one lookup in a million); it never misses one that is.
 *
 * File format (big-endian): "VBF1", version, k, 2 reserved, m (bits, u32), n (u32), built-at (ms, u64), then m bits.
 * Entries are "h:<host>" for phishing hosts and "u:<link>" for single links on shared sites (docs.google.com, IPFS
 * gateways...), where only that one page is bad. Hashing matches the server (SHA-256, 32-bit double hashing).
 */
object PhishList {
    private const val FILE = "phishlist.bf"
    private const val HEADER = 24
    private const val MAX_BYTES = 16 * 1024 * 1024

    /** One loaded list. Swapped as a whole, so a check never mixes an old size with new bits. */
    private class Filter(val bits: MappedByteBuffer, val m: Long, val k: Int, val entries: Long, val builtAt: Long) {
        /** How often a site that isn't listed would match anyway, measured from the bits themselves. Read once, off the main thread. */
        val falseHitRate: Double by lazy {
            var set = 0L
            for (i in HEADER until HEADER + ((m + 7) / 8).toInt()) set += Integer.bitCount(bits.get(i).toInt() and 0xFF)
            PhishPolicy.falseHitRate(set, m, k)
        }
    }
    @Volatile private var filter: Filter? = null

    val builtAt get() = filter?.builtAt ?: 0L
    val entries get() = filter?.entries ?: 0L
    val ready get() = filter != null

    private fun prefs(ctx: Context) = ctx.getSharedPreferences("phishlist", Context.MODE_PRIVATE)

    /** Allow mobile data when Wi-Fi hasn't brought a list for three days. */
    fun mobileDataAllowed(ctx: Context): Boolean = prefs(ctx).getBoolean("mobile_ok", true)
    fun setMobileDataAllowed(ctx: Context, on: Boolean) { prefs(ctx).edit().putBoolean("mobile_ok", on).apply() }

    /** When the server last sent a list or confirmed that the phone has the newest one (0 = never). */
    fun lastCheckedAt(ctx: Context): Long = prefs(ctx).getLong("checked_at", 0L)

    /** How old the list is, in words: "Updated 5 hours ago" or "Not downloaded yet". */
    fun ageText(now: Long = System.currentTimeMillis()): String = PhishPolicy.ageText(now, builtAt)

    /** True if the list is recent and sound enough to refuse whole sites with (Network Guard). Not for the main thread. */
    fun usableForBlocking(now: Long = System.currentTimeMillis()): Boolean = filter?.let { PhishPolicy.canBlock(now, it.builtAt, it.falseHitRate) } == true

    /** The periodic mobile-data check: only when it is due. */
    internal fun mobileDue(ctx: Context, now: Long = System.currentTimeMillis()): Boolean =
        PhishPolicy.mobileDue(mobileDataAllowed(ctx), now, lastCheckedAt(ctx), prefs(ctx).getLong("first_seen", 0L))

    fun init(ctx: Context) {
        val sp = prefs(ctx)
        if (sp.getLong("first_seen", 0L) == 0L) sp.edit().putLong("first_seen", System.currentTimeMillis()).apply()
        runCatching { filter = load(File(ctx.filesDir, FILE)) }.onFailure { CrashReporter.recordCaught("PhishList.load", it) }
        schedule(ctx)
    }

    /** Tests only: load a filter file directly. */
    internal fun loadForTest(f: File): Boolean { filter = load(f); return filter != null }

    private fun load(f: File): Filter? {
        if (!f.exists() || f.length() < HEADER + 1) return null
        RandomAccessFile(f, "r").use { raf ->
            val map = raf.channel.map(FileChannel.MapMode.READ_ONLY, 0, raf.length())
            if (map.get(0) != 'V'.code.toByte() || map.get(1) != 'B'.code.toByte() || map.get(2) != 'F'.code.toByte() || map.get(3) != '1'.code.toByte()) return null
            val kk = map.get(5).toInt() and 0xFF
            val mm = map.getInt(8).toLong() and 0xFFFFFFFFL
            val nn = map.getInt(12).toLong() and 0xFFFFFFFFL
            val at = map.getLong(16)
            if (kk !in 1..32 || mm < 8 || HEADER + (mm + 7) / 8 > raf.length()) return null
            return Filter(map, mm, kk, nn, at)
        }
    }

    private fun mightContain(f: Filter, item: String): Boolean {
        val h = MessageDigest.getInstance("SHA-256").digest(item.toByteArray(Charsets.UTF_8))
        val h1 = int32(h, 0); val h2 = int32(h, 4) or 1
        for (i in 0 until f.k) {
            val idx = ((h1 + i * h2).toLong() and 0xFFFFFFFFL) % f.m
            val byte = f.bits.get(HEADER + (idx ushr 3).toInt()).toInt()
            if (byte and (1 shl (idx and 7).toInt()) == 0) return false
        }
        return true
    }

    private fun int32(a: ByteArray, o: Int) = ((a[o].toInt() and 0xFF) shl 24) or ((a[o + 1].toInt() and 0xFF) shl 16) or ((a[o + 2].toInt() and 0xFF) shl 8) or (a[o + 3].toInt() and 0xFF)

    /** Same normalization as the server's lists: no scheme, lower case, no trailing slash. */
    fun normalizeLink(url: String): String = url.trim().lowercase(Locale.ROOT).replace(Regex("^https?://"), "").trimEnd('/')

    /**
     * Why [url] (on [host]) is on a live phishing list, or null if it isn't (or the list isn't downloaded yet).
     * The host and each parent domain are checked ("login.evil.example" also matches "evil.example"), plus the exact link.
     */
    data class Match(val reason: String, val actionable: Boolean)
    fun match(host: String, url: String, now: Long = System.currentTimeMillis(),
              entitled: Boolean = app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.LIVE_LINKS)): Match? {
        if (!entitled) return null
        val f = filter ?: return null
        val hit = lookup(f, host, url) ?: return null
        val age = PhishPolicy.ageText(now, f.builtAt)
        val actionable = f.builtAt <= now && PhishPolicy.canBlock(now, f.builtAt, f.falseHitRate)
        return Match(if (actionable) "$hit · $age" else "Unverified match on an outdated or unreliable phishing list ($age).", actionable)
    }

    fun check(host: String, url: String): String? = match(host, url)?.takeIf { it.actionable }?.reason

    internal fun checkEntitled(host: String, url: String, entitled: Boolean): String? =
        if (!entitled) null else filter?.let { lookup(it, host, url) }

    private fun lookup(f: Filter, host: String, url: String): String? {
        val hh = host.lowercase(Locale.ROOT).trimEnd('.')
        if (hh.isBlank()) return null
        val parts = hh.split('.')
        for (i in 0 until (parts.size - 1).coerceAtLeast(1)) {
            if (mightContain(f, "h:" + parts.subList(i, parts.size).joinToString("."))) return "This site is on a live phishing list (Phishing.Database)"
        }
        if (mightContain(f, "u:" + normalizeLink(url))) return "This exact link is on a live phishing list (Phishing.Database)"
        return null
    }

    /**
     * True if [host] is on the list and refusing the whole site is safe. Stricter than [check], because a wrong block here
     * breaks a site in every app: the list must be recent, a match must be for the site itself (see
     * [PhishPolicy.blockCandidates]), and well-known sites and sites the person trusts are never refused.
     */
    fun blocksSite(host: String): Boolean =
        blocksSiteEntitled(host, app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.LIVE_LINKS), System.currentTimeMillis())

    internal fun blocksSiteEntitled(host: String, entitled: Boolean, now: Long): Boolean {
        val f = filter ?: return false
        if (!entitled || !PhishPolicy.canBlock(now, f.builtAt, f.falseHitRate)) return false
        if (PhishPolicy.blockCandidates(host).none { mightContain(f, "h:$it") }) return false
        return !UrlFeaturizer.isAllowlisted(UrlFeaturizer.parse(host)) && !TrustedSites.matches(host)
    }

    /** Downloads a newer list if there is one. Returns true when the phone has a list afterwards. Blocking. */
    fun update(ctx: Context): Boolean {
        val target = File(ctx.filesDir, FILE)
        val sp = ctx.getSharedPreferences("phishlist", Context.MODE_PRIVATE)
        val etag = sp.getString("etag", "").orEmpty()
        // The live list is a paid service (about 3 MB twice a day per phone). Free keeps the on-phone link checks.
        if (!app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.LIVE_LINKS)) return ready
        val c = (URL(app.vigil.security.enterprise.EnterpriseClient.baseUrl() + "/api/device/phishlist").openObservedConnection("Phishing list") as HttpURLConnection).apply {
            connectTimeout = 15_000; readTimeout = 60_000
            setRequestProperty("User-Agent", "ShieldLark/${BuildConfig.VERSION_NAME}")
            app.vigil.security.enterprise.EnterpriseClient.authHeaders(ctx).forEach { (k, v) -> setRequestProperty(k, v) }
            if (target.exists() && etag.isNotBlank()) setRequestProperty("If-None-Match", etag)
        }
        try {
            when (c.responseCode) {
                304 -> { sp.edit().putLong("checked_at", System.currentTimeMillis()).apply(); return ready }
                200 -> {}
                else -> return ready
            }
            val tmp = File(ctx.filesDir, "$FILE.part")
            c.inputStream.use { input -> tmp.outputStream().use { out ->
                val buf = ByteArray(64 * 1024); var total = 0
                while (true) { val n = input.read(buf); if (n < 0) break; total += n; if (total > MAX_BYTES) error("phishing list too large"); out.write(buf, 0, n) }
            } }
            // Only replace the current list with one that parses.
            val fresh = runCatching { load(tmp) }.getOrNull()
            if (fresh == null || !tmp.renameTo(target)) { tmp.delete(); return ready }
            filter = fresh
            sp.edit().putString("etag", c.getHeaderField("ETag").orEmpty()).putLong("checked_at", System.currentTimeMillis()).apply()
            return true
        } finally { c.disconnect() }
    }

    internal const val WORK = "vigil_phishlist"
    internal const val MOBILE = "vigil_phishlist_mobile"
    internal fun schedule(ctx: Context) = runCatching {
        val wm = WorkManager.getInstance(ctx.applicationContext)
        val req = PeriodicWorkRequestBuilder<PhishListWorker>(12, TimeUnit.HOURS)
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.UNMETERED).setRequiresBatteryNotLow(true).build())
            .build()
        wm.enqueueUniquePeriodicWork(WORK, ExistingPeriodicWorkPolicy.KEEP, req)
        // Runs on any network, never while roaming, and does nothing unless Wi-Fi has been missing for three days.
        val mobile = PeriodicWorkRequestBuilder<PhishListMobileWorker>(12, TimeUnit.HOURS)
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.NOT_ROAMING).setRequiresBatteryNotLow(true).build())
            .build()
        wm.enqueueUniquePeriodicWork(MOBILE, ExistingPeriodicWorkPolicy.KEEP, mobile)
    }.onFailure { CrashReporter.recordCaught("PhishList.schedule", it) }
}

class PhishListWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result = try {
        PhishList.update(applicationContext); Result.success()
    } catch (e: Throwable) {
        CrashReporter.recordCaught("PhishListWorker", e); Result.retry()
    }
}

/** The way out for a phone that never sees Wi-Fi: see [PhishPolicy.mobileDue]. */
class PhishListMobileWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result = try {
        if (PhishList.mobileDue(applicationContext)) PhishList.update(applicationContext)
        Result.success()
    } catch (e: Throwable) {
        CrashReporter.recordCaught("PhishListMobileWorker", e); Result.retry()
    }
}
