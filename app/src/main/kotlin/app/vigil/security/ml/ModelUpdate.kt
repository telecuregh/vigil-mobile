package app.vigil.security.ml

import android.content.Context
import android.net.ConnectivityManager
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import app.vigil.security.BuildConfig
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Severity
import app.vigil.security.enterprise.EnterpriseClient
import app.vigil.security.knowledge.BouncyCastleEd25519
import app.vigil.security.knowledge.KnowledgeSync
import app.vigil.security.knowledge.Reply
import app.vigil.security.knowledge.SignatureCheck
import app.vigil.security.license.Licensing
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URI
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.TimeUnit

/** What the makers of Vigil signed about one model. */
@Serializable
internal data class ModelManifest(val kind: String, val v: Int, val version: Int, val minApp: Int, val sha256: String, val size: Long, val words: String, val issued: Long, val state: String)

/** What this phone keeps about models. [version] 0: only the model inside the app. [highest] only goes up, so nothing old comes back. */
@Serializable
internal data class ModelState(val version: Int = 0, val sha256: String = "", val size: Long = 0, val words: String = "", val highest: Int = ModelRules.BUNDLED_VERSION,
    /** How often version [failedVersion] was damaged, could not be loaded or brought the app down. At [ModelRules.TRIES] it is over for that version. */
    val failedVersion: Int = 0, val failures: Int = 0,
    /** A version that may be fetched once more although it is not above [highest], because its file was damaged. */
    val again: Int = 0)

/** Every decision about a newer model. Kept apart from the phone, so it can be tested. */
internal object ModelRules {
    /** The model inside this app. Raise it when ml/message ships a new one: it then wins over an older one from the server. */
    const val BUNDLED_VERSION = 2
    const val KIND = "vigil-message-model"
    const val MIN_SIZE = 1024L * 1024
    const val MAX_SIZE = 25L * 1024 * 1024
    const val MAX_ANSWER = 16 * 1024L
    const val SURE = 0.965f
    const val TRIES = 2
    private val HEX = Regex("[0-9a-f]{64}")
    private val json = Json { ignoreUnknownKeys = true }

    enum class Why { UNREADABLE, FORGED, NOT_A_MODEL, OLD, NEEDS_NEWER_APP, OTHER_WORDS, DAMAGED, WORSE }
    sealed interface Decision {
        data class Get(val m: ModelManifest) : Decision
        data class TakeBack(val version: Int) : Decision
        data object Nothing : Decision
        data class Refuse(val why: Why) : Decision
    }

    @Serializable private data class Answer(val manifest: String, val signature: String)

    fun decide(body: ByteArray, state: ModelState, app: Int, words: String, keyHex: String, check: SignatureCheck): Decision {
        if (body.size > MAX_ANSWER) return Decision.Refuse(Why.UNREADABLE)
        val a = runCatching { json.decodeFromString(Answer.serializer(), body.decodeToString(throwOnInvalidSequence = true)) }.getOrNull() ?: return Decision.Refuse(Why.UNREADABLE)
        val signature = signature(a.signature) ?: return Decision.Refuse(Why.FORGED)
        // The signature is checked over the exact text, before anything in that text is believed.
        if (!runCatching { check.verify(unhex(keyHex), a.manifest.toByteArray(), signature) }.getOrDefault(false)) return Decision.Refuse(Why.FORGED)
        val m = runCatching { json.decodeFromString(ModelManifest.serializer(), a.manifest) }.getOrNull() ?: return Decision.Refuse(Why.NOT_A_MODEL)
        if (m.kind != KIND || m.v != 1 || m.version < 1) return Decision.Refuse(Why.NOT_A_MODEL)
        if (m.state == "withdrawn") return if (m.version == state.version || m.version == state.again || m.version > state.highest) Decision.TakeBack(m.version) else Decision.Nothing
        if (m.state != "release" && m.state != "trial" || !HEX.matches(m.sha256) || m.size !in MIN_SIZE..MAX_SIZE) return Decision.Refuse(Why.NOT_A_MODEL)
        if (m.version == state.version && m.sha256 == state.sha256) return Decision.Nothing
        if (m.version <= BUNDLED_VERSION || m.version <= state.highest && m.version != state.again) return Decision.Refuse(Why.OLD)
        if (m.minApp > app) return Decision.Refuse(Why.NEEDS_NEWER_APP)
        if (m.words != words) return Decision.Refuse(Why.OTHER_WORDS)
        return Decision.Get(m)
    }

    private fun signature(s: String): ByteArray? = runCatching { Base64.getDecoder().decode(s) }.getOrNull()?.takeIf { it.size == 64 }
    private fun unhex(hex: String): ByteArray { require(hex.length % 2 == 0); return ByteArray(hex.length / 2) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() } }

    fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
    fun sha256(b: ByteArray) = hex(MessageDigest.getInstance("SHA-256").digest(b))
    /** A checkout on Windows may have changed the line ends; the server hashes the file with LF. */
    fun wordsHash(b: ByteArray) = sha256(if (b.none { it == '\r'.code.toByte() }) b else String(b, Charsets.ISO_8859_1).replace("\r\n", "\n").toByteArray(Charsets.ISO_8859_1))

    /** Only over HTTPS, whatever address was typed in the settings. */
    fun safeAddress(url: String) = runCatching { URI(url.trim()).let { it.scheme.equals("https", true) && !it.host.isNullOrEmpty() && it.userInfo == null } }.getOrDefault(false)

    class Row(val scam: Boolean, val text: String)
    /** The messages every new model is tried on: scam or safe, a tab, the text. */
    fun rows(tsv: String): List<Row> = tsv.lineSequence().filter { it.isNotBlank() }.map { l ->
        val p = l.split('\t'); require(p.size == 2 && p[0] in setOf("scam", "safe") && p[1].isNotBlank()) { "model_check.tsv" }
        Row(p[0] == "scam", p[1])
    }.toList()

    /** The new model may miss one more scam than the one inside the app, and may not call more ordinary messages a scam. */
    fun good(rows: List<Row>, old: List<Float?>, new: List<Float?>): Boolean {
        if (rows.isEmpty() || old.size != rows.size || new.size != rows.size || new.any { it == null || it !in 0f..1f }) return false
        fun over(s: List<Float?>, scam: Boolean, at: Float) = rows.indices.count { rows[it].scam == scam && (s[it] ?: 0f) >= at }
        return over(new, true, MessageModel.SCAM) >= over(old, true, MessageModel.SCAM) - 1 &&
            over(new, false, MessageModel.SCAM) <= over(old, false, MessageModel.SCAM) && over(new, false, SURE) <= over(old, false, SURE)
    }
}

/**
 * The newer model on this phone, in a folder that is in no backup. The state file names the one that counts, and is replaced
 * in one step, so a phone that is switched off halfway has either the old model or the new one.
 */
internal class ModelStore(private val dir: File) {
    class Stored(val version: Int, val bytes: ByteArray)

    private val json = Json { ignoreUnknownKeys = true }
    private val record = File(dir, "state.json")
    /** There while the stored model is being loaded. If it is still there at the next start, that model brought the app down. */
    private val loading = File(dir, "loading")
    private val testing = File(dir, "testing")
    val part = File(dir, "new.part")
    private fun file(version: Int) = File(dir, "model-$version.onnx")

    @Synchronized fun state(): ModelState = runCatching { json.decodeFromString(ModelState.serializer(), record.readText()) }.getOrDefault(ModelState())

    @Synchronized private fun save(s: ModelState) = write(record, json.encodeToString(ModelState.serializer(), s))
    private fun write(to: File, text: String) {
        dir.mkdirs()
        val tmp = File(dir, to.name + ".tmp")
        try {
            tmp.outputStream().use { it.write(text.toByteArray()); it.fd.sync() }
            Files.move(tmp.toPath(), to.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        } finally { tmp.delete() }
    }
    private fun tidy(keep: Int) { dir.listFiles()?.forEach { f -> if (f.name.startsWith("model-") && f != file(keep)) f.delete() } }

    /** The stored model, if it is still exactly what was tested. Its bytes are the ones that were hashed. Call [loaded] or [drop] after it. */
    @Synchronized fun take(words: String): Stored? {
        val s = state()
        if (s.version == 0) { loading.delete(); return null }
        if (s.version <= ModelRules.BUNDLED_VERSION || s.words != words) { drop(); return null }
        // The app was stopped while this model was being loaded. That can be chance, so it gets one more try.
        if (loading.exists() && !failed()) return null
        val f = file(s.version)
        val bytes = runCatching { if (f.length() == s.size && s.size <= ModelRules.MAX_SIZE) f.readBytes() else null }.getOrNull()
        if (bytes == null || ModelRules.sha256(bytes) != s.sha256) { failed(damaged = true); return null }
        // Without the mark a crash could repeat at every start, so the model inside the app is used this time.
        return if (runCatching { write(loading, "${s.version}") }.isSuccess) Stored(s.version, bytes) else null
    }
    @Synchronized fun loaded() { loading.delete() }

    private fun ModelState.oneMore(version: Int) = copy(failedVersion = version, failures = if (failedVersion == version) failures + 1 else 1)

    /**
     * The stored model could not be used. True when it stays for one more try. A [damaged] file goes at once, and the same version may
     * be fetched again. The second failure of a version ends it, until a newer one comes.
     */
    @Synchronized fun failed(damaged: Boolean = false): Boolean {
        val s = state().let { it.oneMore(it.version) }
        // Not written down means not counted: then it is over at once, so that a crash cannot repeat at every start.
        val more = s.failures < ModelRules.TRIES && runCatching { save(if (damaged) ModelState(highest = maxOf(s.highest, s.version), failedVersion = s.failedVersion, failures = s.failures, again = s.version) else s) }.isSuccess
        if (!more) { drop(); return false }
        loading.delete()
        if (damaged) tidy(0)
        return !damaged
    }

    /** Back to the model inside the app. The version is remembered, so the same one is not taken again. */
    @Synchronized fun drop(upTo: Int = 0) {
        val s = state()
        // A mark that stays when this can't be written still keeps the model from being used.
        if (runCatching { save(ModelState(highest = maxOf(s.highest, s.version, upTo), failedVersion = s.failedVersion, failures = s.failures)) }.isFailure) { if (s.version != 0) file(s.version).delete(); return }
        loading.delete(); tidy(0)
    }

    /** Not to be tried again, while the one in use stays. */
    @Synchronized fun refuse(version: Int) = state().let { save(it.copy(highest = maxOf(it.highest, version), again = if (it.again == version) 0 else it.again)) }

    fun begin(version: Int) = write(testing, "$version")
    fun end() { testing.delete() }
    /** A test that never ended: it took the app down, or Android ended the job. The second time, that version is not tried again. */
    fun settle() {
        part.delete()
        if (!testing.exists()) return
        runCatching { testing.readText().trim().toInt() }.getOrNull()?.let { v ->
            val s = synchronized(this) { state().oneMore(v).also { save(it) } }
            if (s.failures >= ModelRules.TRIES) refuse(v)
        }
        testing.delete()
    }

    @Synchronized fun keep(m: ModelManifest) {
        Files.move(part.toPath(), file(m.version).toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        save(state().let { ModelState(m.version, m.sha256, m.size, m.words, maxOf(m.version, it.highest), it.failedVersion, it.failures) })
        loading.delete(); tidy(m.version)
    }
}

/** The two requests. The app's version talks HTTPS; tests answer from memory. Both may throw an IOException. */
internal interface ModelLink {
    fun manifest(have: Int): Reply
    /** Gives the status. [read] gets the body and its announced length (-1: unknown), only for a 200. */
    fun model(version: Int, read: (InputStream, Long) -> Unit): Int
}

/** One check for a newer model, start to end. Whatever goes wrong, the model in use stays in use. */
internal class ModelUpdater(
    private val store: ModelStore, private val link: ModelLink, private val app: Int, private val words: String,
    private val keyHex: String, private val check: SignatureCheck, private val rows: List<ModelRules.Row>,
    /** Scores from the model inside the app; null when it can't be loaded right now. */
    private val old: () -> List<Float?>?,
    /** Scores from the new model. Throws when it can't be loaded or fails its own two sentences. */
    private val new: (ByteArray) -> List<Float?>,
    private val room: () -> Long,
    /** False once the network costs money or Android wants the job to end. */
    private val mayGoOn: () -> Boolean,
) {
    sealed interface Result {
        data class Updated(val version: Int) : Result
        data class TakenBack(val version: Int, val wasInUse: Boolean) : Result
        data class Refused(val why: ModelRules.Why) : Result
        data object Nothing : Result
        /** No connection, no room or no time. The next check tries again. */
        data object Later : Result
    }

    fun run(): Result = try { go() } catch (_: IOException) { Result.Later } finally { store.part.delete() }

    private fun go(): Result {
        store.settle()
        if (!mayGoOn()) return Result.Later
        val state = store.state()
        val answer = link.manifest(maxOf(state.version, ModelRules.BUNDLED_VERSION))
        when (answer.code) { 200 -> Unit; 204, 401, 402, 403, 404 -> return Result.Nothing; else -> return Result.Later }
        val m = when (val d = ModelRules.decide(answer.body, state, app, words, keyHex, check)) {
            is ModelRules.Decision.Get -> d.m
            is ModelRules.Decision.TakeBack -> {
                val mine = d.version == state.version
                if (mine) store.drop(d.version) else store.refuse(d.version)
                return Result.TakenBack(d.version, mine)
            }
            is ModelRules.Decision.Refuse -> return Result.Refused(d.why)
            ModelRules.Decision.Nothing -> return Result.Nothing
        }
        if (room() < m.size + SPARE) return Result.Later
        var whole = false
        val code = link.model(m.version) { body, length -> whole = (length < 0 || length == m.size) && fetch(body, m) }
        if (code != 200) return Result.Later
        if (!whole) return Result.Refused(ModelRules.Why.DAMAGED)
        // Read back from storage: what is tested is what was really written.
        val bytes = store.part.readBytes()
        if (ModelRules.sha256(bytes) != m.sha256) return Result.Refused(ModelRules.Why.DAMAGED)
        val before = try { old() } catch (_: Throwable) { null } ?: return Result.Later
        store.begin(m.version)
        val better = try { ModelRules.good(rows, before, new(bytes)) }
            catch (_: OutOfMemoryError) { store.end(); return Result.Later }
            catch (_: Throwable) { false }
        // The refusal is written before the mark goes, so that a stop in between can't bring the model back.
        if (!better) { store.refuse(m.version); store.end(); return Result.Refused(ModelRules.Why.WORSE) }
        store.end()
        store.keep(m)
        return Result.Updated(m.version)
    }

    private fun fetch(body: InputStream, m: ModelManifest): Boolean {
        val sha = MessageDigest.getInstance("SHA-256"); var n = 0L
        store.part.parentFile?.mkdirs()
        store.part.outputStream().use { out ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                if (!mayGoOn()) throw IOException("stopped")
                val k = body.read(buf); if (k < 0) break
                n += k; if (n > m.size) return false
                sha.update(buf, 0, k); out.write(buf, 0, k)
            }
            out.fd.sync()
        }
        return n == m.size && ModelRules.hex(sha.digest()) == m.sha256
    }

    private companion object { const val SPARE = 30L * 1024 * 1024 }
}

/**
 * A better detection model without a new app. The phone asks after its daily knowledge check, takes only what Vigil's makers
 * signed, tries it on a fixed set of messages, and keeps the model inside the app for whenever something is wrong. The server
 * learns the versions of the app and the model, and nothing about messages.
 */
internal object ModelUpdate {
    private const val WORK = "vigil-message-model"
    private const val DAILY = "vigil-message-model-daily"
    private const val CHECK = "models/model_check.tsv"
    private var kept: ModelStore? = null
    private val one = Any()

    @Synchronized fun store(ctx: Context): ModelStore = kept ?: ModelStore(File(ctx.applicationContext.noBackupFilesDir, "message_model")).also { kept = it }

    /** Every paid plan has the message checks, so every paid plan gets better models for them, also one without the assistant. */
    fun allowed() = Licensing.has(Licensing.Feature.AI_CHECK)

    private fun cheap() = Constraints.Builder().setRequiredNetworkType(NetworkType.UNMETERED).setRequiresBatteryNotLow(true).build()

    /** About once a day, whatever the plan is now: the job itself looks whether the plan includes it. */
    fun schedule(ctx: Context) {
        WorkManager.getInstance(ctx.applicationContext).enqueueUniquePeriodicWork(DAILY, ExistingPeriodicWorkPolicy.KEEP,
            PeriodicWorkRequestBuilder<ModelUpdateWorker>(24, TimeUnit.HOURS).setConstraints(cheap()).build())
    }

    /** As soon as there is a network that costs nothing. The setting for mobile data is about knowledge packs, which are small. */
    fun soon(ctx: Context) = runCatching {
        WorkManager.getInstance(ctx.applicationContext).enqueueUniqueWork(WORK, ExistingWorkPolicy.KEEP, OneTimeWorkRequestBuilder<ModelUpdateWorker>()
            .setConstraints(cheap()).build())
    }.onFailure { CrashReporter.recordCaught("ModelUpdate.soon", it) }

    /** Blocking, on a background thread. */
    fun sync(ctx: Context, link: ModelLink = Https(ctx.applicationContext), keyHex: String = BuildConfig.LICENSE_PUBKEY_HEX, stopped: () -> Boolean): ModelUpdater.Result = synchronized(one) {
        val app = ctx.applicationContext
        val list = app.assets.open(MessageModel.WORDS).use { it.readBytes() }
        val vocabulary = list.inputStream().bufferedReader().use { it.readLines() }
        val rows = ModelRules.rows(app.assets.open(CHECK).bufferedReader().use { it.readText() })
        val store = store(app)
        val result = ModelUpdater(store, link, BuildConfig.VERSION_CODE, ModelRules.wordsHash(list), keyHex, BouncyCastleEd25519, rows,
            old = { scores(app.assets.open(MessageModel.MODEL).use { it.readBytes() }, vocabulary, rows) },
            new = { scores(it, vocabulary, rows) },
            room = { app.noBackupFilesDir.usableSpace },
            mayGoOn = { !stopped() && !metered(app) }).run()
        when (result) {
            is ModelUpdater.Result.Updated -> {
                MessageModel.refresh(app)
                EventLog.add(EventKind.UPDATE, Severity.INFO, "Scam detection updated to version ${result.version}", "ShieldLark tested it on this phone before using it.", source = "model", tags = listOf("model"))
            }
            is ModelUpdater.Result.TakenBack -> if (result.wasInUse) {
                MessageModel.refresh(app)
                EventLog.add(EventKind.UPDATE, Severity.INFO, "ShieldLark went back to its built-in scam detection", "The makers of ShieldLark took back version ${result.version}. Your phone is still protected.", source = "model", tags = listOf("model"))
            }
            is ModelUpdater.Result.Refused -> if (result.why == ModelRules.Why.FORGED && once(app))
                EventLog.add(EventKind.UPDATE, Severity.LOW, "Refused a detection update without ShieldLark's signature", "Nothing was changed. The scam detection on this phone keeps working.", source = "model", tags = listOf("model"))
            else -> Unit
        }
        result
    }

    /** A phone that belongs to another company's console would say this every day. */
    private fun once(ctx: Context) = ctx.getSharedPreferences("vigil_model", Context.MODE_PRIVATE).let { sp ->
        !sp.getBoolean("said_${BuildConfig.VERSION_CODE}", false).also { sp.edit().putBoolean("said_${BuildConfig.VERSION_CODE}", true).apply() } }

    internal fun scores(model: ByteArray, vocabulary: List<String>, rows: List<ModelRules.Row>): List<Float?> = MessageModel.Reader(model, vocabulary).use { r ->
        // One text that fills the model to its limit, because some faults show only there.
        check(r.run(MessageModel.clean(rows.joinToString(" ") { it.text })) in 0f..1f)
        rows.map { r.read(it.text) }
    }

    private fun metered(ctx: Context) = runCatching { ctx.getSystemService(ConnectivityManager::class.java).isActiveNetworkMetered }.getOrDefault(true)

    /** Never follows a redirect ([KnowledgeSync.open] turns that off), so another host can't answer and never sees the license. */
    private class Https(private val app: Context) : ModelLink {
        private fun open(path: String): HttpURLConnection {
            if (!ModelRules.safeAddress(EnterpriseClient.baseUrl())) throw IOException("not a secure address")
            return KnowledgeSync.open(app, path)
        }
        override fun manifest(have: Int): Reply {
            val c = open("/api/device/model/manifest?app=${BuildConfig.VERSION_CODE}&have=$have")
            try { return if (c.responseCode == 200) Reply(200, c.inputStream.use { KnowledgeSync.readCapped(it, ModelRules.MAX_ANSWER) }) else Reply(c.responseCode) } finally { c.disconnect() }
        }
        override fun model(version: Int, read: (InputStream, Long) -> Unit): Int {
            val c = open("/api/device/model/$version")
            // The size and the hash are of the file itself, not of a compressed copy.
            c.setRequestProperty("Accept", "application/octet-stream"); c.setRequestProperty("Accept-Encoding", "identity")
            try { val code = c.responseCode; if (code == 200) c.inputStream.use { read(it, c.contentLengthLong) }; return code } finally { c.disconnect() }
        }
    }
}

class ModelUpdateWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        if (!ModelUpdate.allowed()) return@withContext Result.success()
        try {
            val r = ModelUpdate.sync(applicationContext) { isStopped }
            if (r == ModelUpdater.Result.Later && runAttemptCount < 3) Result.retry() else Result.success()
        } catch (e: CancellationException) { throw e }
        catch (t: Throwable) { CrashReporter.recordCaught("ModelUpdateWorker", t); Result.success() }
    }
}
