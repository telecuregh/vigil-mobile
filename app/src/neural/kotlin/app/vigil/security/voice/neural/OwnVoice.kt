package app.vigil.security.voice.neural

import android.content.Context
import android.content.res.AssetManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import app.vigil.security.BuildConfig
import app.vigil.security.ai.AiModel
import app.vigil.security.ai.ModelDownload
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.KeystoreCrypto
import app.vigil.security.voice.LoadNote
import app.vigil.security.voice.OwnTurn
import com.k2fsa.sherpa.onnx.OfflineSpeechDenoiserModelConfig
import com.k2fsa.sherpa.onnx.OfflineSpeechDenoiserVoxLockModelConfig
import com.k2fsa.sherpa.onnx.OnlineSpeechDenoiser
import com.k2fsa.sherpa.onnx.OnlineSpeechDenoiserConfig
import com.k2fsa.sherpa.onnx.SpeakerEmbeddingExtractor
import com.k2fsa.sherpa.onnx.SpeakerEmbeddingExtractorConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.withContext
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.TimeUnit

/** The person's voice as Vigil keeps it: a pattern, three seconds to filter with, and how loud they are on this phone. */
internal class VoiceMark(val pattern: FloatArray, val sample: FloatArray, val gain: Float) {
    fun bytes(): ByteArray = ByteBuffer.allocate(12 + pattern.size * 4 + sample.size * 2).order(ByteOrder.LITTLE_ENDIAN).apply {
        putInt(1); putInt(pattern.size); putFloat(gain); pattern.forEach { putFloat(it) }; sample.forEach { putShort((it.coerceIn(-1f, 1f) * 32767).toInt().toShort()) }
    }.array()
    companion object {
        const val SAMPLE = 48_000
        fun of(b: ByteArray): VoiceMark? = runCatching {
            val i = ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN); check(i.getInt() == 1); val n = i.getInt(); check(n in 64..2048); val g = i.getFloat()
            VoiceMark(FloatArray(n) { i.getFloat() }, FloatArray(i.remaining() / 2) { i.getShort() / 32767f }, g)
        }.getOrNull()
    }
}

/** Two models, on one thread: VoxLock takes every other voice out of the sound, CAM++ tells whether what is left is the person. */
internal class OwnEar(private val filter: OnlineSpeechDenoiser, private val who: SpeakerEmbeddingExtractor, private val mark: VoiceMark) {
    val turn = OwnTurn()
    private var gain = mark.gain
    private val chunk = FloatArray(CHUNK); private var filled = 0
    private var rest = FloatArray(0)
    private val ring = FloatArray((OwnTurn.SPAN * RATE).toInt()); private var at = 0; private var had = 0
    private val loud = BooleanArray(ring.size / BLOCK); private var loudAt = 0
    private var since = 0
    private var raw = 0.0; private var rawN = 0
    /** Seconds of work for each second of sound. */
    var load = 0f
        private set
    private var spent = 0L; private var heard = 0

    /** One block from the microphone. [out] gets what is left of it, block by block, a tenth of a second later. */
    fun push(x: FloatArray, out: (FloatArray) -> Unit) {
        val t = System.nanoTime()
        val safeGain = app.vigil.security.voice.speechGain(x, gain)
        for (v in x) { raw += v * v; chunk[filled++] = v * safeGain; if (filled == CHUNK) { filled = 0; rest += filter.run(chunk, RATE).samples } }
        rawN += x.size
        spent += System.nanoTime() - t; heard += x.size
        var i = 0
        while (i + BLOCK <= rest.size) { val y = rest.copyOfRange(i, i + BLOCK); i += BLOCK; follow(y); out(y) }
        if (i > 0) rest = rest.copyOfRange(i, rest.size)
        if (heard >= RATE * 3) { load = spent / 1e9f / (heard / RATE.toFloat()); spent = 0; heard = 0 }
    }

    private fun follow(y: FloatArray) {
        for (v in y) { ring[at] = v; at = (at + 1) % ring.size }
        had = minOf(ring.size, had + y.size)
        turn.block(y, BLOCK / RATE.toFloat())
        loud[loudAt] = turn.loud; loudAt = (loudAt + 1) % loud.size
        if (++since < EVERY || had < ring.size) return
        since = 0
        if (loud.count { it } * 3 < loud.size) { raw = 0.0; rawN = 0; return }
        val like = look()
        // The level follows the person only, or the television would be turned up while they are silent.
        if (like >= OwnTurn.LIKE + 0.1f && rawN > 0) { val r = kotlin.math.sqrt(raw / rawN).toFloat(); if (r > 1e-5f) gain = 0.8f * gain + 0.2f * (LEVEL / r).coerceIn(1f, 200f) }
        raw = 0.0; rawN = 0
    }

    private fun look(): Float {
        val t = System.nanoTime()
        val like = OwnTurn.likeness(embed(who, FloatArray(ring.size) { ring[(at + it) % ring.size] }), mark.pattern)
        spent += System.nanoTime() - t
        turn.look(like)
        return like
    }
    /** At the end of a sentence too short for a look of its own: nothing is taken for the person's without one. */
    fun settle() { if (!turn.told && had == ring.size) look() }

    /** A new sentence. What was heard just before still counts for telling who it is. */
    fun restart() = turn.restart()
    fun close() { ring.fill(0f); chunk.fill(0f); rest.fill(0f); runCatching { filter.release() }; runCatching { who.release() } }

    companion object {
        const val RATE = 16_000; const val BLOCK = 256
        /** VoxLock needs the least work with 80 ms at a time. */
        private const val CHUNK = 1_280
        private const val EVERY = 16
        private const val PAUSES = 0.09f
        const val LEVEL = 0.1f
        fun embed(who: SpeakerEmbeddingExtractor, x: FloatArray): FloatArray {
            val top = x.maxOf { kotlin.math.abs(it) }.coerceAtLeast(1e-6f)
            val s = who.createStream()
            try { s.acceptWaveform(FloatArray(x.size) { x[it] / top * 0.5f }, RATE); s.inputFinished(); return OwnTurn.unit(who.compute(s)) } finally { s.release() }
        }
        fun filter(assets: AssetManager?, enroll: String, chunk: String, sample: String) = OnlineSpeechDenoiser(assets, OnlineSpeechDenoiserConfig(OfflineSpeechDenoiserModelConfig(
            voxlock = OfflineSpeechDenoiserVoxLockModelConfig(enrollModel = enroll, chunkModel = chunk, voiceSample = sample), numThreads = 1)))
        fun who(assets: AssetManager?, model: String) = SpeakerEmbeddingExtractor(assets, SpeakerEmbeddingExtractorConfig(model, 1, false, "cpu"))

        /** The person's voice from [read], a good ten seconds of them alone. Null when it does not sound like one person near the phone. */
        fun learn(who: SpeakerEmbeddingExtractor, read: FloatArray): VoiceMark? {
            val part = RATE * 2; 
            val levels = (0..read.size - 1600 step 1600).map { i -> var s = 0.0; for (k in i until i + 1600) s += read[k] * read[k]; kotlin.math.sqrt(s / 1600).toFloat() }.sorted()
            val top = levels.last()
            // Between two sentences it is quiet, unless a television goes on.
            if (levels[levels.size / 25] > top * PAUSES) return null
            val parts = (0..read.size - part step part / 2).map { read.copyOfRange(it, it + part) }.filter { p -> rms(p) > top * 0.2f }
            if (parts.size < 5 || top < 3e-4f) return null
            val all = parts.map { embed(who, it) }
            val mean = OwnTurn.unit(FloatArray(all[0].size) { i -> all.sumOf { it[i].toDouble() }.toFloat() })
            // Pieces of one person's talk are alike. A television in the room, or two people, are not.
            if (all.map { OwnTurn.likeness(it, mean) }.sorted()[all.size / 5] < 0.55f) return null
            val g = LEVEL / parts.map(::rms).sorted()[parts.size / 2].coerceAtLeast(1e-5f)
            val best = OwnTurn.loudest(read, VoiceMark.SAMPLE); val most = best.maxOf { kotlin.math.abs(it) }.coerceAtLeast(1e-6f)
            return VoiceMark(mean, FloatArray(best.size) { best[it] / most * 0.5f }, g.coerceIn(1f, 200f))
        }
        private fun rms(x: FloatArray): Float { var s = 0.0; for (v in x) s += v * v; return kotlin.math.sqrt(s / x.size).toFloat() }
    }
}

/**
 * Listening to one person: Vigil learns their voice once and then leaves out the television, the radio and everybody else. The models
 * are fetched when the person asks for this (107 MB). The voice pattern is sealed on this phone, is in no backup and is never sent.
 */
internal object OwnVoice {
    sealed class State {
        object Unsupported : State(); object Absent : State(); object Ready : State()
        data class Getting(val pct: Int, val waiting: Boolean) : State()
        data class Failed(val why: String) : State()
    }
    val state = MutableStateFlow<State>(State.Absent)

    private fun file(id: String, name: String, bytes: Long, sha: String, source: String, license: String) = AiModel(id = id, name = name, file = "$id.onnx", bytes = bytes, sha256 = sha, license = license, source = source,
        needsRamMb = 0, needsFreeMb = 0, context = 0, tools = false, gpu = false, drafts = false, workBytes = 0)
    private const val LOCK = "https://github.com/arbazsiddiqui/voxlock/releases/download/sherpa-onnx-models-v2/"
    val FILES = listOf(
        file("campp", "WeSpeaker CAM++", 29_281_675L, "00eddc01af58afef93d870df1138e41711619b4b7c1c505b48106ee003daa833", "https://github.com/k2-fsa/sherpa-onnx/releases/download/speaker-recongition-models/wespeaker_en_voxceleb_CAM%2B%2B.onnx", "CC BY 4.0"),
        file("voxlock_enroll", "VoxLock", 21_024_406L, "850ed19ec52ff80421e4746b0028647f36ffba4997ab776b5180c49bd948f41e", LOCK + "voxlock_enroll.onnx", "Apache 2.0"),
        file("voxlock_chunk", "VoxLock", 56_561_266L, "2d1716a0df324188ec43e134ec72ba22d8ae13a7f2ce3a976a81113db844a65a", LOCK + "voxlock_chunk_int8.onnx", "Apache 2.0"))
    private val TOTAL = FILES.sumOf { it.bytes }

    private fun prefs(ctx: Context) = ctx.getSharedPreferences("neural_voice", Context.MODE_PRIVATE)
    private fun dir(ctx: Context) = File(ctx.filesDir, "ownvoice")
    private fun path(ctx: Context, i: Int) = File(dir(ctx), FILES[i].file).path
    private fun sealed(ctx: Context) = File(ctx.noBackupFilesDir, "ownvoice.sealed")
    private val build get() = "${BuildConfig.VERSION_CODE}-${Build.VERSION.INCREMENTAL.hashCode()}"
    private fun note(ctx: Context) = LoadNote.of(ctx, "own").also { n -> n.settle(build) { LoadNote.crashed(ctx) } }

    fun fits(ctx: Context) = Ears.supported(ctx) && android.app.ActivityManager.MemoryInfo().also { ctx.getSystemService(android.app.ActivityManager::class.java).getMemoryInfo(it) }.totalMem > 5_500_000_000L
    fun installed(ctx: Context) = FILES.all { File(dir(ctx), it.file).length() == it.bytes }
    fun known(ctx: Context) = sealed(ctx).exists()
    /** Whether the person wants it. On once their voice is known. */
    fun on(ctx: Context) = prefs(ctx).getBoolean("own_on", true)
    fun setOn(ctx: Context, on: Boolean) = prefs(ctx).edit().putBoolean("own_on", on).apply()
    /** This phone was too slow for it in this version. */
    fun slow(ctx: Context) = prefs(ctx).getString("own_slow", null) == build
    fun tooSlow(ctx: Context) = prefs(ctx).edit().putString("own_slow", build).apply()
    fun active(ctx: Context) = known(ctx) && on(ctx) && installed(ctx) && !slow(ctx) && fits(ctx) && note(ctx).allowed(build)

    fun refresh(ctx: Context) { state.value = when { !fits(ctx) -> State.Unsupported; installed(ctx) -> State.Ready; state.value is State.Getting || state.value is State.Failed -> state.value; else -> State.Absent } }

    /** Forgets the voice. [all]: the models too. */
    fun forget(ctx: Context, all: Boolean = false) {
        sealed(ctx).delete(); prefs(ctx).edit().remove("own_slow").apply()
        if (all) { OwnVoiceWorker.stop(ctx); dir(ctx).deleteRecursively(); state.value = State.Absent }
    }

    /** Blocking. True when the voice was learned and kept. */
    fun learn(ctx: Context, read: FloatArray): Boolean {
        val n = note(ctx); n.begin(build)
        val who = OwnEar.who(null, path(ctx, 0)); n.done()
        val mark = try { OwnEar.learn(who, read) } finally { who.release() } ?: return false
        val to = sealed(ctx); val tmp = File(to.path + ".tmp")
        tmp.writeBytes(KeystoreCrypto.seal(KeystoreCrypto.KEY_LOG, mark.bytes())); mark.sample.fill(0f)
        prefs(ctx).edit().remove("own_slow").putBoolean("own_on", true).apply()
        return tmp.renameTo(to)
    }

    /** The two models, set to this person. Blocking, under a second. Null when it cannot be used now; Vigil then listens as before. */
    fun open(ctx: Context): OwnEar? {
        if (!active(ctx)) return null
        val mark = runCatching { VoiceMark.of(KeystoreCrypto.open(KeystoreCrypto.KEY_LOG, sealed(ctx).readBytes())) }.onFailure { CrashReporter.recordCaught("OwnVoice.open", it) }.getOrNull() ?: return null
        // The engine reads the three seconds from a file. It exists only while the engine starts, in the app's private space.
        val wav = File.createTempFile("own", ".wav", ctx.noBackupFilesDir)
        val n = note(ctx); var who: SpeakerEmbeddingExtractor? = null
        try {
            wav.writeBytes(wave(mark.sample)); n.begin(build)
            who = OwnEar.who(null, path(ctx, 0))
            return OwnEar(OwnEar.filter(null, path(ctx, 1), path(ctx, 2), wav.path), who, mark)
        } catch (t: Throwable) { CrashReporter.recordCaught("OwnVoice.open", t); who?.release(); return null }
        finally { n.done(); runCatching { wav.writeBytes(ByteArray(wav.length().toInt())) }; wav.delete(); mark.sample.fill(0f) }
    }

    internal fun wave(x: FloatArray): ByteArray = ByteBuffer.allocate(44 + x.size * 2).order(ByteOrder.LITTLE_ENDIAN).apply {
        put("RIFF".toByteArray()); putInt(36 + x.size * 2); put("WAVEfmt ".toByteArray()); putInt(16); putShort(1); putShort(1); putInt(16_000); putInt(32_000); putShort(2); putShort(16)
        put("data".toByteArray()); putInt(x.size * 2); x.forEach { putShort((it.coerceIn(-1f, 1f) * 32767).toInt().toShort()) }
    }.array()

    fun download(ctx: Context, mobileData: Boolean) { note(ctx).again(); state.value = State.Getting(pct(ctx, 0), true); OwnVoiceWorker.start(ctx, mobileData) }
    private fun pct(ctx: Context, more: Long) = ((FILES.sumOf { File(dir(ctx), it.file).length() } + more) * 100 / TOTAL).toInt().coerceIn(0, 100)

    /** One stretch of the download. True when it should go on later. */
    fun fetch(ctx: Context, keepGoing: () -> Boolean): Boolean {
        for (f in FILES) {
            when (val r = ModelDownload(dir(ctx), redirects = 5).run(f, f.source, mapOf("User-Agent" to "ShieldLark/${BuildConfig.VERSION_NAME}"), keepGoing) { done, _ -> state.value = State.Getting(pct(ctx, done), false) }) {
                ModelDownload.Result.Done -> Unit
                is ModelDownload.Result.Paused -> { state.value = State.Getting(pct(ctx, 0), true); return true }
                is ModelDownload.Result.Refused -> { state.value = State.Failed(if (r.why == ModelDownload.Why.NO_SPACE) "Not enough free storage. This needs about 250 MB free." else "The download did not work. Try again later."); return false }
            }
        }
        state.value = State.Ready
        return false
    }
}

class OwnVoiceWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    companion object {
        private const val JOB = "vigil.own.voice"
        fun start(ctx: Context, mobile: Boolean) { WorkManager.getInstance(ctx).enqueueUniqueWork(JOB, ExistingWorkPolicy.REPLACE, OneTimeWorkRequestBuilder<OwnVoiceWorker>()
            .setConstraints(Constraints.Builder().setRequiredNetworkType(if (mobile) NetworkType.CONNECTED else NetworkType.UNMETERED).build())
            .setBackoffCriteria(BackoffPolicy.LINEAR, 15, TimeUnit.SECONDS).setInputData(workDataOf("mobile" to mobile)).build()) }
        fun stop(ctx: Context) { WorkManager.getInstance(ctx).cancelUniqueWork(JOB) }
    }
    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val mobile = inputData.getBoolean("mobile", false); val until = System.currentTimeMillis() + 9 * 60_000L; var looked = 0L; var free = true
        val again = try {
            OwnVoice.fetch(applicationContext) { val now = System.currentTimeMillis(); if (!mobile && now - looked > 500) { looked = now; free = unmetered() }; !isStopped && now < until && free }
        } catch (t: Throwable) { CrashReporter.recordCaught("OwnVoiceWorker", t); true }
        if (again) Result.retry() else Result.success()
    }
    private fun unmetered() = runCatching { applicationContext.getSystemService(ConnectivityManager::class.java).let { it.getNetworkCapabilities(it.activeNetwork)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == true } }.getOrDefault(false)
}
