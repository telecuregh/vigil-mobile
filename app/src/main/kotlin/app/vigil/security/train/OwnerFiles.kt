package app.vigil.security.train

import android.content.Context
import android.net.Uri
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import app.vigil.security.BuildConfig
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Severity
import app.vigil.security.i18n.tr
import app.vigil.security.knowledge.BouncyCastleEd25519
import app.vigil.security.knowledge.KnowledgeSync
import app.vigil.security.knowledge.SignatureCheck
import app.vigil.security.license.Licensing
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File
import java.io.IOException
import java.security.MessageDigest

/** One file the makers of Vigil offer to phones on a paid plan. */
@Serializable
internal data class Offer(val id: Long, val name: String, val how: String, val sha256: String, val size: Long, val signature: String)

/** What to do with the server's list. Kept apart from the phone, so it can be tested. */
internal object Offers {
    @Serializable private data class Answer(val lessons: List<Offer>)
    const val MAX_LIST = 256 * 1024L
    const val MAX_FILE = 40L * 1024 * 1024
    const val TRIES = 3
    private val json = Json { ignoreUnknownKeys = true }

    /** null: not a list, so nothing may be concluded from it. */
    fun parse(body: ByteArray): List<Offer>? = if (body.size > MAX_LIST) null else runCatching { json.decodeFromString(Answer.serializer(), body.decodeToString()).lessons }.getOrNull()

    fun signedText(o: Offer) = "vigil-lesson-v1|${o.id}|${o.sha256}|${o.size}|${o.how}|${o.name}"

    /** Made by the holder of Vigil's signing key. Someone who takes over the server or the connection cannot make one. */
    fun genuine(o: Offer, keyHex: String, check: SignatureCheck): Boolean = o.id > 0 && o.size in 1..MAX_FILE && o.name.length in 1..100 && o.how in setOf("auto", "know", "scams", "real") &&
        o.sha256.matches(Regex("[0-9a-f]{64}")) && runCatching { check.verify(bytes(keyHex), signedText(o).toByteArray(), bytes(o.signature)) }.getOrDefault(false)

    private fun bytes(hex: String): ByteArray { require(hex.length % 2 == 0); return ByteArray(hex.length / 2) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() } }

    class Plan(val get: List<Offer>, val forget: Set<Long>)
    /** [have]: ids learned already. [no]: ids the person removed. [tried]: how often one was begun with this version of the app. */
    fun plan(offers: List<Offer>, have: Set<Long>, no: Set<Long>, tried: Map<Long, Int>): Plan {
        val now = offers.map { it.id }.toSet()
        return Plan(offers.filter { it.id !in have && it.id !in no && (tried[it.id] ?: 0) < TRIES }.distinctBy { it.id }.take(Library.MAX_SENT), have - now)
    }

    fun use(how: String) = when (how) { "scams" -> Library.As.SCAMS; "real" -> Library.As.REAL; else -> Library.As.KNOW }
}

/**
 * Files the makers of Vigil send to phones on a paid plan. The phone fetches them, checks the signature, reads them here like a
 * file the person chose, and answers from them. The server is told "learned" or "could not read it" for each file, and nothing
 * else. A file that is taken back is forgotten. The person can remove any of them, and it stays removed.
 */
internal object OwnerFiles {
    data class State(val busy: Boolean = false, val text: String = "", /** Files the person removed. */ val removed: Int = 0)
    private val _state = MutableStateFlow(State())
    val state: StateFlow<State> = _state
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lock = Any()

    private fun prefs(ctx: Context) = ctx.applicationContext.getSharedPreferences("vigil_owner_files", Context.MODE_PRIVATE)
    fun included() = Licensing.has(Licensing.Feature.AI_ASSISTANT)

    /** Follows the plan: without one, what was sent is not used, and it is used again when the plan is back. */
    fun init(context: Context) {
        val ctx = context.applicationContext
        scope.launch {
            _state.value = State(removed = ids(ctx, "no").size)
            Licensing.current.collect { runCatching { Library.follow(included()); if (included() && prefs(ctx).getLong("last", 0) == 0L) soon(ctx) }.onFailure { CrashReporter.recordCaught("OwnerFiles.init", it) } }
        }
    }

    /** As soon as the network allows it. Used when the server says that there is something new. */
    fun soon(ctx: Context) = runCatching {
        val network = if (KnowledgeSync.mobileData(ctx)) NetworkType.CONNECTED else NetworkType.UNMETERED
        WorkManager.getInstance(ctx.applicationContext).enqueueUniqueWork("vigil-owner-files", ExistingWorkPolicy.KEEP,
            OneTimeWorkRequestBuilder<OwnerFilesWorker>().setConstraints(Constraints.Builder().setRequiredNetworkType(network).setRequiresBatteryNotLow(true).build()).build())
    }.onFailure { CrashReporter.recordCaught("OwnerFiles.soon", it) }

    fun checkNow(context: Context) { val ctx = context.applicationContext; if (!_state.value.busy) scope.launch { sync(ctx) { false } } }

    fun remove(context: Context, l: LessonInfo) { val ctx = context.applicationContext; scope.launch {
        runCatching { save(ctx, "no", ids(ctx, "no") + l.from); forget(ctx, listOf(l)); _state.value = State(removed = ids(ctx, "no").size) }.onFailure { CrashReporter.recordCaught("OwnerFiles.remove", it) }
    } }
    fun getBack(context: Context) { val ctx = context.applicationContext; prefs(ctx).edit().remove("no").apply(); checkNow(ctx) }

    /** There is room again, so files that did not fit get another chance. */
    private fun forget(ctx: Context, gone: List<LessonInfo>) {
        Library.forget(ctx, gone)
        prefs(ctx).let { sp -> sp.edit().apply { sp.all.keys.filter { it.startsWith("try_") }.forEach { remove(it) } }.commit() }
    }
    private fun ids(ctx: Context, key: String): Set<Long> = prefs(ctx).getStringSet(key, emptySet()).orEmpty().mapNotNull { it.toLongOrNull() }.toSet()
    private fun save(ctx: Context, key: String, v: Set<Long>) { prefs(ctx).edit().putStringSet(key, v.map { it.toString() }.toSet()).commit() }
    /** Kept per version of the app: a newer one may read what this one cannot. */
    private fun tryKey(id: Long) = "try_${BuildConfig.VERSION_CODE}_$id"

    /** Blocking, on a background thread. Gives the words for the screen. */
    fun sync(ctx: Context, stopped: () -> Boolean): String = synchronized(lock) {
        if (!included()) return ""
        _state.value = State(true, removed = ids(ctx, "no").size)
        var text = ""
        try { text = run(ctx, stopped) }
        catch (e: CancellationException) { throw e }
        catch (_: IOException) { text = tr("I could not reach ShieldLark's server. I will try again later.") }
        catch (e: Exception) { CrashReporter.recordCaught("OwnerFiles", e); text = tr("The check did not finish. I will try again later.") }
        finally { _state.value = State(false, text, ids(ctx, "no").size) }
        text
    }

    private fun run(ctx: Context, stopped: () -> Boolean): String {
        val c = KnowledgeSync.open(ctx, "/api/lessons")
        val offers = try {
            val code = c.responseCode
            if (code == 402 || code == 403) return tr("These files come with a paid plan.")
            // A server that is older than the app, busy or broken says nothing about which files still count.
            if (code != 200) return if (code == 404) "" else tr("I could not reach ShieldLark's server. I will try again later.")
            Offers.parse(c.inputStream.use { KnowledgeSync.readCapped(it, Offers.MAX_LIST) }) ?: throw IOException("not a list")
        } finally { c.disconnect() }
        val good = offers.filter { Offers.genuine(it, BuildConfig.LICENSE_PUBKEY_HEX, BouncyCastleEd25519) }
        if (good.size < offers.size) EventLog.add(EventKind.UPDATE, Severity.LOW, "Refused a file without ShieldLark's signature", "Files refused: ${offers.size - good.size}. Nothing was learned from them.", source = "lessons", tags = listOf("lessons"))
        val sp = prefs(ctx); val sent = Library.all(ctx).filter { it.from != 0L }
        val plan = Offers.plan(good, sent.map { it.from }.toSet(), ids(ctx, "no"), good.associate { it.id to sp.getInt(tryKey(it.id), 0) })
        // One that a newer file of the same name replaces stays until the newer one is learned.
        val (old, gone) = sent.filter { it.from in plan.forget }.partition { s -> plan.get.any { it.name == s.name } }
        if (gone.isNotEmpty()) forget(ctx, gone)
        val learned = ArrayList<String>(); var failed = 0; var lost = false
        for (o in plan.get) {
            if (stopped()) throw CancellationException()
            val f = File.createTempFile("sent", ".bin", ctx.cacheDir)
            try {
                try { download(ctx, o, f) } catch (_: IOException) { lost = true; continue }
                // Counted before it is read, so that a file that brings the app down is not read for ever.
                sp.edit().putInt(tryKey(o.id), sp.getInt(tryKey(o.id), 0) + 1).commit()
                val state = try {
                    val found = FileReader.read(ctx, Uri.fromFile(f), o.name, stopped) { _, _ -> }
                    Library.add(ctx, found, Offers.use(o.how), o.id); learned += o.name; "learned"
                } catch (e: CancellationException) { throw e } catch (_: Library.Full) { "full" } catch (_: Unreadable) { "unreadable" }
                catch (_: OutOfMemoryError) { "error" } catch (e: Exception) { CrashReporter.recordCaught("OwnerFiles.learn", e); "error" }
                if (state != "learned") failed++
                sp.edit().apply { if (state == "learned" || state == "unreadable") putInt(tryKey(o.id), Offers.TRIES); putString("say_${o.id}", state) }.commit()
            } finally { f.delete() }
        }
        old.filter { it.name in learned }.let { if (it.isNotEmpty()) forget(ctx, it) }
        tell(ctx, good.map { it.id }.toSet())
        sp.edit().putLong("last", System.currentTimeMillis()).apply()
        if (learned.isNotEmpty()) {
            Library.warm(ctx)
            EventLog.add(EventKind.UPDATE, Severity.INFO, "ShieldLark learned new files", learned.joinToString(", ").take(400), source = "lessons", tags = listOf("lessons"))
        }
        return when {
            learned.isNotEmpty() -> tr("New files learned: ${learned.size}")
            lost -> tr("I could not reach ShieldLark's server. I will try again later.")
            failed > 0 -> tr("Files I could not learn from: $failed")
            else -> tr("Nothing new. I have everything.")
        }
    }

    private fun download(ctx: Context, o: Offer, to: File) {
        val c = KnowledgeSync.open(ctx, "/api/lessons/${o.id}/file")
        try {
            if (c.responseCode != 200) throw IOException("answer ${c.responseCode}")
            val sha = MessageDigest.getInstance("SHA-256"); var n = 0L
            c.inputStream.use { s -> to.outputStream().use { out -> val buf = ByteArray(64 * 1024)
                while (true) { val k = s.read(buf); if (k < 0) break; n += k; if (n > o.size) throw IOException("too long"); sha.update(buf, 0, k); out.write(buf, 0, k) } } }
            if (n != o.size || sha.digest().joinToString("") { "%02x".format(it) } != o.sha256) throw IOException("not the file that was signed")
        } finally { c.disconnect() }
    }

    /** One word per file, once. What did not get through goes with the next check. */
    private fun tell(ctx: Context, now: Set<Long>) {
        val sp = prefs(ctx)
        for (key in sp.all.keys.filter { it.startsWith("say_") }) {
            val id = key.removePrefix("say_").toLongOrNull(); val state = sp.getString(key, "").orEmpty()
            if (id in now) runCatching {
                val c = KnowledgeSync.open(ctx, "/api/lessons/$id/result").apply { requestMethod = "POST"; doOutput = true; setRequestProperty("Content-Type", "application/json") }
                try { c.outputStream.use { it.write((if (state == "learned") """{"state":"learned"}""" else """{"state":"failed","reason":"$state"}""").toByteArray()) }; if (c.responseCode >= 500) return@runCatching null else Unit } finally { c.disconnect() }
            }.getOrNull() ?: continue
            sp.edit().remove(key).apply()
        }
    }
}

class OwnerFilesWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        try { OwnerFiles.sync(applicationContext) { isStopped } } catch (e: CancellationException) { if (!isStopped) return@withContext Result.success(); throw e } catch (t: Throwable) { CrashReporter.recordCaught("OwnerFilesWorker", t) }
        Result.success()
    }
}
