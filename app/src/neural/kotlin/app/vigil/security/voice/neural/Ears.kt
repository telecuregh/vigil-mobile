package app.vigil.security.voice.neural

import android.annotation.SuppressLint
import android.content.Context
import android.media.AudioFormat
import android.media.AudioRecord
import android.media.AudioTimestamp
import android.media.MediaRecorder
import android.os.Build
import android.os.Handler
import android.os.Looper
import app.vigil.security.BuildConfig
import app.vigil.security.core.CrashReporter
import app.vigil.security.voice.EchoCancel
import app.vigil.security.voice.EchoCancel.Companion.BLOCK
import app.vigil.security.voice.Loudness
import app.vigil.security.voice.OverTalk
import com.k2fsa.sherpa.onnx.FeatureConfig
import com.k2fsa.sherpa.onnx.OnlineModelConfig
import com.k2fsa.sherpa.onnx.OnlineRecognizer
import com.k2fsa.sherpa.onnx.OnlineRecognizerConfig
import com.k2fsa.sherpa.onnx.OnlineTransducerModelConfig
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

/** All calls come on the main thread, and none after [Ears.stop]. */
internal interface Hearing {
    /** The words of the sentence being said, as far as they are clear. */
    fun partial(text: String) {}
    /** A finished stretch of talk. */
    fun segment(text: String)
    fun began() {}
    fun ended() {}
    /** Somebody may be talking over Vigil. False: that passed without a word. */
    fun over(maybe: Boolean) {}
    /** Somebody goes on talking over Vigil, also after it became quieter. */
    fun surely() {}
    fun level(value: Float) {}
    /** Somebody who does not sound like the person said [text], and was left out. */
    fun other(text: String) {}
    /** Everything recorded so far has been listened to: from here on words come as they are said. */
    fun ready() {}
    /** The microphone stopped by itself. */
    fun lost() {}
}

/**
 * Vigil's own ears: one microphone session for the whole conversation, turned into words by a model inside the app. It does
 * not use Android's speech recognizer, so nothing beeps, nothing restarts between sentences, and it goes on hearing while
 * Vigil talks: Vigil's own voice is taken out first. English. No sound is kept or sent.
 */
internal class Ears(private val ctx: Context, private val to: Hearing) {
    /** OVER: Vigil is talking, and only somebody else's voice is passed on. DEAF: nothing is. */
    enum class Mode { LISTEN, OVER, DEAF }
    @Volatile var mode = Mode.LISTEN
    @Volatile private var running = false
    @Volatile private var fresh = false
    @Volatile private var pass = false
    private var thread: Thread? = null
    private val main = Handler(Looper.getMainLooper())
    /** The recording's own number, to tell it from another app's. */
    @Volatile var session = 0
        private set

    /** [open]: a recording that is already going, with the sound just [before] it. */
    @SuppressLint("MissingPermission")   // the caller checks RECORD_AUDIO
    fun start(open: AudioRecord? = null, before: FloatArray? = null): Boolean {
        val r = open ?: Passing.take() ?: record() ?: return false
        session = r.audioSessionId
        running = true
        thread = Thread({ hear(r, before) }, "vigil-ears").apply { priority = Thread.MAX_PRIORITY - 1; start() }
        return true
    }

    fun start(handed: Handed) = start(handed.record, handed.before)

    /** What was half heard is dropped; the next words start a new sentence. */
    fun fresh() { fresh = true }

    /** [keep]: the microphone stays open for whoever listens next, so it is not switched off and on again. */
    fun stop(keep: Boolean = false) {
        pass = keep
        running = false
        val t = thread ?: return
        thread = null
        if (t !== Thread.currentThread()) runCatching { t.join(400) }
        main.removeCallbacksAndMessages(null)
    }

    private fun tell(what: () -> Unit) { main.post { if (running) what() } }

    private fun hear(r: AudioRecord, before: FloatArray?) {
        hold()
        var good = false; var frames = 0L
        try {
            val line = EarLine(model(ctx), cancel, lastOver, to, ::tell, OwnVoice.open(ctx))
            val raw = ShortArray(BLOCK); val mic = FloatArray(BLOCK)
            val stamp = AudioTimestamp(); var stampAt = 0L; var stampFrame = 0L; var blocks = 0L; var behind = 0; var told = false
            before?.let(line::before)
            try {
                while (running) {
                    var n = 0; val asked = System.nanoTime()
                    while (running && n < BLOCK) { val got = r.read(raw, n, BLOCK - n); if (got <= 0) error("microphone $got"); n += got }
                    if (!running) break
                    val waited = System.nanoTime() - asked > 5_000_000L
                    frames += BLOCK; blocks++
                    for (i in 0 until BLOCK) mic[i] = raw[i] / 32768f
                    if (fresh) { fresh = false; line.restart() }
                    // Which moment this block is from, so Vigil's own voice from the same moment can be taken out.
                    if (blocks % 30 == 1L && r.getTimestamp(stamp, AudioTimestamp.TIMEBASE_MONOTONIC) == AudioRecord.SUCCESS) { stampAt = stamp.nanoTime; stampFrame = stamp.framePosition }
                    val ended = if (stampAt != 0L) stampAt + (base(r) + frames - stampFrame) * 1_000_000_000L / RATE else System.nanoTime()
                    line.block(mic, ended - BLOCK * 1_000_000_000L / RATE, mode)
                    // A read that had to wait: nothing older is left.
                    if (!told && waited) { told = true; tell { to.ready() } }
                    // Hearing late is worse than hearing the television. Twelve seconds of being too slow settle it.
                    if (blocks % 188 == 0L) { if (line.load > 0.8f) behind++ else behind = 0; if (behind >= 4) { behind = 0; OwnVoice.tooSlow(ctx); line.alone() } }
                }
                good = true
            } finally { raw.fill(0); mic.fill(0f); line.close() }
        } catch (t: Throwable) {
            CrashReporter.recordCaught("Ears", t)
            tell { running = false; to.lost() }
        } finally { if (good && pass) Passing.give(r, base(r) + frames) else { runCatching { r.stop() }; runCatching { r.release() } }; letGo() }
    }

    /** Frames this recording had given out before these ears took it over. */
    private var offset = -1L
    private fun base(r: AudioRecord): Long { if (offset < 0) offset = taken.remove(r) ?: 0L; return offset }

    companion object {
        const val RATE = 16_000
        /** Frames read from a recording by the wake word, before it was handed over. */
        val taken: MutableMap<AudioRecord, Long> = java.util.Collections.synchronizedMap(HashMap())
        /** How the sound travels in this phone is learned once, not in every reply. */
        private val cancel = EchoCancel()
        private val lastOver = OverTalk()

        private val build get() = "${BuildConfig.VERSION_CODE}-${Build.VERSION.INCREMENTAL.hashCode()}"
        @Volatile private var notes: app.vigil.security.voice.LoadNote? = null
        private fun settled(ctx: Context) = notes ?: synchronized(taken) { notes ?: app.vigil.security.voice.LoadNote.of(ctx, "ears").also { n -> n.settle(build) { app.vigil.security.voice.LoadNote.crashed(ctx) }; notes = n } }
        /** These ears belong to this phone and language, whether or not they work right now. Android's recognizer, which beeps, is then never used. */
        fun fits() = Build.SUPPORTED_64_BIT_ABIS.contains("arm64-v8a") && app.vigil.security.i18n.I18n.code() == "en"
        /** English only. False after they ended the app twice in this version. */
        fun supported(ctx: Context) = fits() && (held != null || settled(ctx).allowed(build))
        fun again(ctx: Context) { settled(ctx).again(); WakeEar.again(ctx) }
        /** The speech model for the wake word, kept loaded until [giveBack]. Null when it cannot be had now. */
        fun borrow(ctx: Context): OnlineRecognizer? { hold(); return runCatching { model(ctx) }.getOrElse { CrashReporter.recordCaught("Ears.borrow", it); letGo(); null } }
        fun giveBack() = letGo()

        @SuppressLint("MissingPermission")
        fun record(): AudioRecord? {
            var made: AudioRecord? = null
            return runCatching {
                // Room for several seconds, so nothing said while the model is loading is lost.
                val r = AudioRecord(MediaRecorder.AudioSource.VOICE_RECOGNITION, RATE, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT, RATE * 2 * 6)
                made = r
                check(r.state == AudioRecord.STATE_INITIALIZED)
                r.startRecording()
                check(r.recordingState == AudioRecord.RECORDSTATE_RECORDING)
                r
            }.getOrElse { runCatching { made?.release() }; null }
        }

        @Volatile private var held: OnlineRecognizer? = null
        private var users = 0
        private var drop: ScheduledFuture<*>? = null
        private val clock = Executors.newSingleThreadScheduledExecutor { Thread(it, "vigil-ears-clock").apply { isDaemon = true } }

        /** Loads the model ahead of the first words. Blocking, about a second. */
        fun warm(ctx: Context) { if (!supported(ctx)) return; hold(); try { runCatching { model(ctx) } } finally { letGo() } }

        @Synchronized private fun hold() { users++; drop?.cancel(false); drop = null }
        @Synchronized private fun letGo() {
            if (--users > 0) return
            drop = clock.schedule({ synchronized(this) { if (users <= 0) { runCatching { held?.release() }; held = null } } }, 5, TimeUnit.MINUTES)
        }

        @Synchronized private fun model(ctx: Context): OnlineRecognizer = held ?: run {
            settled(ctx).begin(build)
            OnlineRecognizer(ctx.assets, OnlineRecognizerConfig().apply {
                featConfig = FeatureConfig(RATE, 80, 0f)
                modelConfig = OnlineModelConfig(transducer = OnlineTransducerModelConfig(encoder = "ears/encoder.onnx", decoder = "ears/decoder.onnx", joiner = "ears/joiner.onnx"),
                    tokens = "ears/tokens.txt", numThreads = 2, modelType = "zipformer2")
                enableEndpoint = false
                // Beam search: about a quarter fewer wrong words than greedy in a test with synthetic speech and a television.
                decodingMethod = "modified_beam_search"
                maxActivePaths = 8
            }).also { held = it; settled(ctx).done() }
        }

        /** What is said in a short recording, or null. Blocking. */
        fun words(ctx: Context, x: FloatArray): String? {
            if (!supported(ctx)) return null
            hold()
            try {
                val m = model(ctx); val s = m.createStream(""); val l = Loudness()
                try {
                    for (i in 0..x.size - BLOCK step BLOCK) s.acceptWaveform(x.copyOfRange(i, i + BLOCK).also { l.raise(it) }, RATE)
                    s.acceptWaveform(FloatArray(EarLine.TAIL), RATE)
                    while (m.isReady(s)) m.decode(s)
                    return EarLine.tidy(m.getResult(s).text).ifEmpty { null }
                } finally { s.release() }
            } finally { letGo() }
        }

    }
}
