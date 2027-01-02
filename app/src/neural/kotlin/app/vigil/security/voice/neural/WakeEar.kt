package app.vigil.security.voice.neural

import android.annotation.SuppressLint
import android.content.Context
import android.media.AudioFormat
import android.media.AudioRecord
import android.media.MediaRecorder
import android.os.Build
import app.vigil.security.BuildConfig
import app.vigil.security.core.CrashReporter
import app.vigil.security.voice.WakeSound
import com.k2fsa.sherpa.onnx.FeatureConfig
import com.k2fsa.sherpa.onnx.KeywordSpotter
import com.k2fsa.sherpa.onnx.KeywordSpotterConfig
import com.k2fsa.sherpa.onnx.OnlineModelConfig
import com.k2fsa.sherpa.onnx.OnlineTransducerModelConfig

/** The recording that heard "Hey Vigil", still going, with the sound just before. [sure]: false when only something close to it was heard. */
internal class Handed(val record: AudioRecord, val before: FloatArray, val sure: Boolean, val confirmed: Boolean = false) {
    fun drop() { Ears.taken.remove(record); runCatching { record.stop() }; runCatching { record.release() } }
}

/**
 * Hears "Hey Vigil" and nothing else: a small model (5 MB, on the phone) that only knows whether those words were said. It
 * listens without the gaps that Android's dictation has between two tries. No sound is kept, written down or sent.
 */
internal class WakeEar(private val ctx: Context, private val onCalled: (Handed?) -> Unit, private val onLost: () -> Unit,
                       /** The phone hands out only silence: the microphone is switched off in the quick settings, or another app has it. */
                       private val onMuted: (Boolean) -> Unit = {}) {
    @Volatile var session = 0
        private set
    @Volatile var lastFrame = 0L
        private set
    @Volatile var zeroSince = 0L
        private set
    @Volatile private var recorder: AudioRecord? = null
    @Volatile private var running = false
    @Volatile private var pass = false
    private var thread: Thread? = null

    /** False when the microphone cannot be opened now. [onLost] says later that listening ended by itself. */
    @SuppressLint("MissingPermission")   // the caller checks RECORD_AUDIO
    fun start(): Boolean {
        var made: AudioRecord? = null
        return runCatching {
            val min = AudioRecord.getMinBufferSize(RATE, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT)
            val r = Passing.take() ?: AudioRecord(MediaRecorder.AudioSource.VOICE_RECOGNITION, RATE, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT, maxOf(min, RATE * 2 * 4))   // room for the seconds the models take to load
            made = r
            check(r.state == AudioRecord.STATE_INITIALIZED)
            if (r.recordingState != AudioRecord.RECORDSTATE_RECORDING) r.startRecording()
            check(r.recordingState == AudioRecord.RECORDSTATE_RECORDING)
            session = r.audioSessionId
            recorder = r
            running = true
            thread = Thread({ hear(r) }, "vigil-wake").apply { start() }
            true
        }.getOrElse { runCatching { made?.release() }; false }
    }

    private fun hear(r: AudioRecord) {
        var called = false
        // The last second and a half, so that "Hey Vigil, what time is it" is understood in one go.
        val last = ArrayDeque<FloatArray>()
        var framesKept = 0
        var frames = Ears.taken.remove(r) ?: 0L
        var good = false
        var sure = true
        var confirmed = false
        try {
            val spotter = spotter(ctx)
            val stream = if (own.isEmpty()) spotter.createStream("") else runCatching {
                spotter.createStream(own.joinToString("/"))
            }.getOrElse {
                app.vigil.security.voice.WakeLog.note("Using built-in wake words")
                spotter.createStream("")
            }
            val sound = WakeSound()
            // The speech model listens to the first words after every pause as well: it knows far more voices than the small ear.
            val second = if (roomy(ctx)) Second(ctx) else null
            val raw = ShortArray(RATE / 10); var nothing = 0; var spoke = false
            try {
                while (running) {
                    var n = 0
                    while (running && n < raw.size) { val got = r.read(raw, n, raw.size - n); if (got <= 0) error("microphone $got"); n += got }
                    if (!running) break
                    frames += n
                    // A real microphone is never exactly silent.
                    lastFrame = android.os.SystemClock.elapsedRealtime()
                    if (raw.all { it.toInt() == 0 }) {
                        if (nothing==0) zeroSince=lastFrame
                        if (++nothing==DEAD) onMuted(true)
                    } else {
                        zeroSince=0L
                        if (nothing>=DEAD) onMuted(false)
                        nothing=0
                    }
                    last.addLast(FloatArray(n) { raw[it] / 32768f })
                    // Keep the full 2.5 s phrase plus the lead-in for confirmation, even with short reads.
                    framesKept += n
                    while (framesKept - last.first().size >= 3 * RATE) framesKept -= last.removeFirst().size
                    val pieces = sound.next(raw)
                    if (sound.loud != spoke) { spoke = sound.loud; if (spoke) {
                        app.vigil.security.voice.BackgroundListening.lastSound.value = System.currentTimeMillis()
                        app.vigil.security.voice.WakeLog.note("Heard a sound")
                    } }
                    if (second?.hears(pieces, sound.loud) == true) { called = true; sure = true; confirmed = true }
                    for (piece in pieces) {
                        stream.acceptWaveform(piece, RATE)
                        while (!called && spotter.isReady(stream)) {
                            spotter.decode(stream)
                            spotter.getResult(stream).keyword.let { if (it.isNotBlank()) { called = true; sure = !it.endsWith("_NEAR") } }
                        }
                    }
                    if (called) break
                }
                good = true
            } finally { raw.fill(0); sound.clear(); second?.close(); runCatching { stream.release() } }
        } catch (t: Throwable) { if (running) CrashReporter.recordCaught("WakeEar", t) }
        recorder = null
        val hand = called && running && Ears.supported(ctx)
        if (hand) Ears.taken[r] = frames else if (good && pass && !running) Passing.give(r, frames) else { runCatching { r.stop() }; runCatching { r.release() } }
        // After stop() nothing is reported: the caller has moved on.
        if (running) { running = false; if (called) onCalled(if (hand) Handed(r, FloatArray(last.sumOf { it.size }).also { o -> var at = 0; for (x in last) { x.copyInto(o, at); at += x.size } }, sure, confirmed) else null) else onLost() }
        else if (hand) { Ears.taken.remove(r); runCatching { r.stop() }; runCatching { r.release() } }
    }

    fun stop(keep: Boolean = false) {
        pass = keep
        running = false
        if (!keep) runCatching { recorder?.stop() } // release a pending read before joining
        val t = thread ?: return
        thread = null
        if (t !== Thread.currentThread()) runCatching { t.join(400) }
    }

    /** The first two and a half seconds after a pause, written down by the speech model, looked at and forgotten. */
    private class Second(private val ctx: Context) {
        private val taught get() = app.vigil.security.voice.BackgroundPrefs.taught(ctx)
        private var ears: com.k2fsa.sherpa.onnx.OnlineRecognizer? = null
        private var stream: com.k2fsa.sherpa.onnx.OnlineStream? = null
        @Volatile private var closed = false
        private var quiet = PAUSE; private var left = 0; private var last = ""; private var same = 0
        private val early = ArrayDeque<FloatArray>()
        private var tries = 0

        fun hears(pieces: List<FloatArray>, loud: Boolean): Boolean {
            if (ears == null && tries < 3) { tries++; ears = Ears.borrow(ctx) }
            val model = ears ?: return false
            if (loud && left == 0 && (quiet >= PAUSE || app.vigil.security.voice.AppOpens.shown)) {
                stream = model.createStream(""); left = SPAN; last = ""; same = 0
                if (pieces.size < 2) early.forEach { stream?.acceptWaveform(it, RATE) }
            }
            quiet = if (loud) 0 else quiet + 1
            pieces.forEach { early.addLast(it) }; while (early.size > 3) early.removeFirst()
            val s = stream ?: return false
            pieces.forEach { s.acceptWaveform(it, RATE) }
            while (model.isReady(s)) model.decode(s)
            var text = EarLine.tidy(model.getResult(s).text)
            left--
            if (left <= 0 || quiet >= ENOUGH) {
                // The model holds the last word back until it hears what follows.
                s.acceptWaveform(FloatArray(EarLine.TAIL), RATE); while (model.isReady(s)) model.decode(s)
                text = EarLine.tidy(model.getResult(s).text); drop()
                val called = app.vigil.security.voice.WakePhrase.called(text, taught) != null
                if (!called && text.isNotBlank()) {
                    app.vigil.security.voice.WakeLog.note("Heard talk that was not Hey ShieldLark")
                    // Shown only while the test in Settings is open, so that the person can say "that was me".
                    if (app.vigil.security.voice.BackgroundListening.testing) app.vigil.security.voice.BackgroundListening.lastHeard.value = text
                }
                return called
            }
            // Two looks alike: the word is finished, and "he vis" is not about to become "he visited".
            same = if (text == last && text.isNotEmpty()) same + 1 else 0; last = text
            return same >= 2 && app.vigil.security.voice.WakePhrase.partialCall(text, taught) && true.also { drop() }
        }
        private fun drop() { runCatching { stream?.release() }; stream = null; left = 0 }
        fun close() { if (closed) return; closed = true; drop(); early.clear(); if (ears != null) Ears.giveBack(); ears = null }

        private companion object {
            /** Tenths of a second: a pause that makes the next sound a beginning, how long it is listened to, and the silence that ends it. */
            const val PAUSE = 4; const val SPAN = 25; const val ENOUGH = 6
        }
    }

    /** The words listened for: the built-in ones and the person's own. */
    private val own = WakeTraining.lines(ctx)

    companion object {
        private const val RATE = 16_000
        /** Tenths of a second of nothing at all. */
        private const val DEAD = 40
        @Volatile private var held: KeywordSpotter? = null
        private val build get() = "${BuildConfig.VERSION_CODE}-${Build.VERSION.INCREMENTAL.hashCode()}"
        private fun note(ctx: Context) = app.vigil.security.voice.LoadNote.of(ctx, "wake")
        /** This phone can hold the speech model beside everything else. */
        private fun roomy(ctx: Context) = Ears.supported(ctx) && android.app.ActivityManager.MemoryInfo().also { ctx.getSystemService(android.app.ActivityManager::class.java).getMemoryInfo(it) }.totalMem > 5_500_000_000L

        /** False only on a phone it cannot run on, or after it ended the app twice in this version. */
        fun supported(ctx: Context): Boolean {
            if (!Build.SUPPORTED_64_BIT_ABIS.contains("arm64-v8a")) return false
            return held != null || settled(ctx).allowed(build)
        }
        @Volatile private var notes: app.vigil.security.voice.LoadNote? = null
        private fun settled(ctx: Context) = notes ?: synchronized(this) { notes ?: note(ctx).also { n -> n.settle(build) { app.vigil.security.voice.LoadNote.crashed(ctx) }; notes = n } }
        fun again(ctx: Context) = settled(ctx).again()

        @Synchronized fun spotter(ctx: Context): KeywordSpotter = held ?: run {
            settled(ctx).begin(build)
            KeywordSpotter(ctx.assets, KeywordSpotterConfig(
                featConfig = FeatureConfig(sampleRate = RATE, featureDim = 80),
                modelConfig = OnlineModelConfig(transducer = OnlineTransducerModelConfig(encoder = "wake/encoder.onnx", decoder = "wake/decoder.onnx", joiner = "wake/joiner.onnx"),
                    tokens = "wake/tokens.txt", numThreads = 1, modelType = "zipformer2"),
                maxActivePaths = 4, keywordsFile = "wake/words.txt", numTrailingBlanks = 1,
            )).also { held = it; settled(ctx).done() }
        }
    }
}
