package app.vigil.security.voice.neural

import android.app.ActivityManager
import android.content.ComponentCallbacks2
import android.content.Context
import android.content.res.Configuration
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioTrack
import android.os.Build
import android.os.PowerManager
import android.os.SystemClock
import app.vigil.security.BuildConfig
import app.vigil.security.ai.LocalLlm
import app.vigil.security.ai.ModelDownload
import app.vigil.security.core.CrashReporter
import app.vigil.security.i18n.I18n
import app.vigil.security.voice.PlayedSound
import app.vigil.security.voice.SpeechFeed
import app.vigil.security.voice.VoiceLevel
import com.k2fsa.sherpa.onnx.GenerationConfig
import com.k2fsa.sherpa.onnx.OfflineTts
import com.k2fsa.sherpa.onnx.OfflineTtsConfig
import com.k2fsa.sherpa.onnx.OfflineTtsKokoroModelConfig
import com.k2fsa.sherpa.onnx.OfflineTtsModelConfig
import kotlinx.coroutines.flow.MutableStateFlow
import java.io.File
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * The natural voice: Kokoro 82M run on the phone by sherpa-onnx. Nothing said is sent anywhere; the only network use is
 * the one download of the voice itself. Not in the Google Play edition (see src/noneural).
 *
 * The engine lives on one thread ([synth]). Sound is played from another, so the next sentence is made while one plays.
 */
object NeuralVoice {
    sealed class State {
        object Unsupported : State()
        object NotInstalled : State()
        data class Waiting(val pct: Int, val wifi: Boolean) : State()
        data class Downloading(val pct: Int) : State()
        object Unpacking : State()
        object Testing : State()
        object Ready : State()
        data class Failed(val why: String) : State()
    }
    val state = MutableStateFlow<State>(State.NotInstalled)

    private val synth = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "vigil-voice") }
    /** Goes up to stop whatever is being said. */
    private val turn = AtomicInteger()
    @Volatile private var speaking = false
    /** The sentences of the current reply that have started to play, for "what had it said" when it is interrupted. */
    @Volatile var saidSoFar = ""
        private set
    // Touched only on [synth].
    private var engine: OfflineTts? = null
    private var words: Map<String, String> = emptyMap()
    private var sleep: ScheduledFuture<*>? = null
    @Volatile private var loaded = false
    @Volatile private var watching = false
    private const val IDLE_SECONDS = 60L
    private const val TEST_SENTENCE = "ShieldLark checks your phone for scams, and tells you clearly what it found."
    private const val TEST_SENTENCE_ES = "ShieldLark revisa su teléfono y le explica claramente lo que encontró."

    // ---- Settings ----

    private fun prefs(ctx: Context) = ctx.getSharedPreferences("neural_voice", Context.MODE_PRIVATE)
    private fun dir(ctx: Context) = File(ctx.filesDir, "voice")
    private fun folder(ctx: Context) = File(dir(ctx), VoicePack.FOLDER)
    private val build: String get() = "${BuildConfig.VERSION_CODE}-${Build.VERSION.INCREMENTAL.hashCode()}"

    fun on(ctx: Context) = prefs(ctx).getBoolean("on", true)
    fun setOn(ctx: Context, on: Boolean) { prefs(ctx).edit().putBoolean("on", on).apply(); if (!on) { stop(); release() } }
    fun speed(ctx: Context) = prefs(ctx).getFloat("speed", 1f).coerceIn(VoiceRules.MIN_SPEED, VoiceRules.MAX_SPEED)
    fun setSpeed(ctx: Context, speed: Float) = prefs(ctx).edit().putFloat("speed", speed).apply()
    fun language(): String = I18n.code()
    fun voice(ctx: Context, language: String = language()) = KokoroVoices.pick(language, prefs(ctx).getString("voice:$language", null))
    fun setVoice(ctx: Context, voice: KokoroVoice) = prefs(ctx).edit().putString("voice:${voice.language}", voice.key).apply()
    /** Seconds of work for each second of speech on this phone, or 0 when not measured with this version. */
    fun measured(ctx: Context) = if (prefs(ctx).getString("rtf_build", null) == build) prefs(ctx).getFloat("rtf", 0f) else 0f

    fun installed(ctx: Context) = VoicePack.PARTS.all { File(folder(ctx), it.name).length() == it.bytes }
    /** A native library can end the whole app instead of reporting an error; a note left from such a start means do not try again. */
    private fun broken(ctx: Context) = prefs(ctx).getString("loading", null) == build && !loaded

    private fun memory(ctx: Context) = ActivityManager.MemoryInfo().also { ctx.getSystemService(ActivityManager::class.java).getMemoryInfo(it) }

    fun phoneCanRun(ctx: Context): Boolean = VoiceRules.phoneCanRun(Build.SUPPORTED_64_BIT_ABIS.contains("arm64-v8a"),
        ctx.getSystemService(ActivityManager::class.java).isLowRamDevice, memory(ctx).totalMem / 1_048_576L)

    private fun facts(ctx: Context): VoiceRules.Facts {
        val m = memory(ctx)
        return VoiceRules.Facts(
            arm64 = Build.SUPPORTED_64_BIT_ABIS.contains("arm64-v8a"),
            lowRam = ctx.getSystemService(ActivityManager::class.java).isLowRamDevice,
            totalMb = m.totalMem / 1_048_576L, freeMb = m.availMem / 1_048_576L, lowMemory = m.lowMemory,
            thermal = ctx.getSystemService(PowerManager::class.java).currentThermalStatus,
            installed = installed(ctx), on = on(ctx), broken = broken(ctx), rtf = measured(ctx), loaded = loaded, language = language(),
        )
    }

    /** Whether the natural voice would read now, and if not, why. */
    fun use(ctx: Context) = VoiceRules.use(facts(ctx))

    fun refresh(ctx: Context) {
        val now = state.value
        state.value = when {
            installed(ctx) -> if (now == State.Testing || now is State.Failed) now else State.Ready
            !phoneCanRun(ctx) -> State.Unsupported
            now is State.Waiting || now is State.Downloading || now == State.Unpacking || now is State.Failed -> now
            else -> State.NotInstalled
        }
    }

    // ---- Getting the voice ----

    @Volatile private var cancels = 0

    fun download(ctx: Context, mobileData: Boolean = false) {
        if (!phoneCanRun(ctx)) { state.value = State.Unsupported; return }
        prefs(ctx).edit().remove("loading").apply()
        state.value = State.Waiting(pct(ctx), !mobileData)
        VoiceWorker.start(ctx, mobileData)
    }
    fun cancel(ctx: Context) { cancels++; VoiceWorker.stop(ctx); state.value = State.NotInstalled; refresh(ctx) }

    fun remove(ctx: Context) {
        cancels++
        VoiceWorker.stop(ctx)
        stop()
        synth.execute { free(); synchronized(files) { dir(ctx).deleteRecursively() }; state.value = State.NotInstalled }
        prefs(ctx).edit().remove("loading").remove("rtf").remove("rtf_build").apply()
    }

    private val files = Any()
    private fun pct(ctx: Context) = (ModelDownload(dir(ctx)).have(VoicePack.ARCHIVE) * 100 / VoicePack.ARCHIVE.bytes).toInt()

    /** One stretch of the work, from [VoiceWorker]. True when it should be tried again later. */
    internal fun fetch(ctx: Context, keepGoing: () -> Boolean): Boolean = synchronized(files) {
        val mine = cancels
        val go = { cancels == mine && keepGoing() }
        if (!installed(ctx)) {
            val download = ModelDownload(dir(ctx), redirects = 5)
            // A partial file from the previous upstream archive cannot be resumed.
            val part = download.part(VoicePack.ARCHIVE)
            val key = "voice_archive_hash"
            if (prefs(ctx).getString(key, null) != VoicePack.ARCHIVE.sha256) {
                part.delete()
                prefs(ctx).edit().putString(key, VoicePack.ARCHIVE.sha256).apply()
            }
            var shown = -1
            val result = download.run(VoicePack.ARCHIVE, VoicePack.URL, mapOf("User-Agent" to "ShieldLark/${BuildConfig.VERSION_NAME}"), go) { done, _ ->
                val pct = (done * 100 / VoicePack.ARCHIVE.bytes).toInt()
                if (pct != shown && cancels == mine) { shown = pct; state.value = State.Downloading(pct) }
            }
            if (cancels != mine) return false
            when (result) {
                is ModelDownload.Result.Paused -> { state.value = State.Waiting(pct(ctx), result.why == ModelDownload.Why.NETWORK); return true }
                is ModelDownload.Result.Refused -> {
                    state.value = State.Failed(when (result.why) {
                        ModelDownload.Why.NO_SPACE -> "Not enough free storage. The natural voice needs about 1.2 GB free while it is set up."
                        ModelDownload.Why.WRONG_FILE -> "The downloaded voice was not the file ShieldLark expects, so it was deleted."
                        else -> "The voice could not be downloaded. Try again later."
                    })
                    return false
                }
                ModelDownload.Result.Done -> Unit
            }
            state.value = State.Unpacking
            val archive = download.target(VoicePack.ARCHIVE)
            try {
                if (!VoiceArchive.unpack(archive, folder(ctx), VoicePack.PARTS, VoicePack.FOLDER, go)) return cancels == mine
                archive.delete()
            } catch (t: Exception) {
                CrashReporter.recordCaught("NeuralVoice.unpack", t)
                state.value = State.Failed("The voice could not be unpacked. Check free storage and try again.")
                return false
            }
        }
        // Not by itself after a start that ended the app, or the worker's retry would end it again.
        if (cancels == mine && !broken(ctx)) test(ctx)
        false
    }

    // ---- The engine (only on [synth]) ----

    private fun load(ctx: Context): OfflineTts {
        engine?.let { return it }
        val folder = folder(ctx)
        // The engine wants a word list of its own. Vigil looks words up itself and hands over sounds, so this one is tiny.
        val own = File(folder, VoicePack.OWN_LIST).apply { writeText("a ɐ\n") }
        prefs(ctx).edit().putString("loading", build).commit()
        loaded = true   // this try is the one the note belongs to
        try {
            fun path(name: String) = File(folder, name).path
            val threads = (Runtime.getRuntime().availableProcessors() / 2).coerceIn(2, 4)
            val tts = OfflineTts(config = OfflineTtsConfig(model = OfflineTtsModelConfig(
                kokoro = OfflineTtsKokoroModelConfig(model = path("model.onnx"), voices = path("voices.bin"), tokens = path("tokens.txt"),
                    lexicon = own.path),
                numThreads = threads,
            )))
            words = File(folder, "lexicon-us-en.txt").useLines { EnglishSpeech.words(it) }
            engine = tts
            // It started. A later death of the app is not this library failing to load.
            prefs(ctx).edit().remove("loading").apply()
            watch(ctx)
            LocalLlm.beforeLoad = { releaseIfQuiet() }
            return tts
        } catch (t: Throwable) {
            loaded = false
            throw t
        }
    }

    private fun free() {
        runCatching { engine?.free() }
        engine = null
        words = emptyMap()
        loaded = false
    }

    private fun release() { synth.execute { free() } }

    /** The phone is short of memory. A sentence that is being said is finished: cut off, the talk would wait for its end for ever. */
    private fun spare() { if (!speaking) release() }

    /** Before the language model is loaded, the voice gives its memory back, unless it is in the middle of speaking. */
    private fun releaseIfQuiet() {
        if (speaking || !loaded) return
        runCatching { synth.submit { free() }.get(3, TimeUnit.SECONDS) }
    }

    private fun releaseSoon() {
        sleep?.cancel(false)
        sleep = synth.schedule({ free() }, IDLE_SECONDS, TimeUnit.SECONDS)
    }

    private fun watch(ctx: Context) {
        if (watching) return
        watching = true
        ctx.applicationContext.registerComponentCallbacks(object : ComponentCallbacks2 {
            override fun onTrimMemory(level: Int) {
                if (level == ComponentCallbacks2.TRIM_MEMORY_RUNNING_CRITICAL || level >= ComponentCallbacks2.TRIM_MEMORY_BACKGROUND) spare()
            }
            override fun onConfigurationChanged(newConfig: Configuration) {}
            @Deprecated("Deprecated in Java") override fun onLowMemory() { spare() }
        })
    }

    /** One sentence as sound symbols, or null when this voice cannot say all of it. */
    private fun sounds(sentence: String, language: String): IntArray? =
        (if (language == "es") SpanishSpeech.phonemes(sentence) else EnglishSpeech.prepare(sentence, words::get))?.codePoints()?.toArray()

    private fun generate(tts: OfflineTts, sounds: IntArray, voice: KokoroVoice, speed: Float) =
        tts.generateWithConfig("", GenerationConfig(sid = voice.id, speed = speed, phonemeCodepoints = arrayOf(sounds)))

    /** Makes one sentence and times it. Updates [state]. */
    fun test(ctx: Context) {
        state.value = State.Testing
        synth.execute {
            try {
                if (memory(ctx).availMem / 1_048_576L < VoiceRules.NEEDS_FREE_MB && !loaded) {
                    state.value = State.Failed("Not enough free memory to test the voice. Close some apps, then test again.")
                    return@execute
                }
                val tts = load(ctx)
                val language = if (language() == "es") "es" else "en"
                val piece = sounds(if (language == "es") TEST_SENTENCE_ES else TEST_SENTENCE, language) ?: error("test sentence")
                val voice = voice(ctx, language)!!
                generate(tts, piece, voice, 1f)   // the first run also sets the engine up
                val from = SystemClock.elapsedRealtime()
                val audio = generate(tts, piece, voice, 1f)
                val took = (SystemClock.elapsedRealtime() - from) / 1000f
                check(audio.samples.isNotEmpty() && audio.samples.all { it.isFinite() } && audio.samples.any { it > 0.05f }) { "no sound" }
                prefs(ctx).edit().putFloat("rtf", took / (audio.samples.size.toFloat() / audio.sampleRate)).putString("rtf_build", build).apply()
                state.value = State.Ready
                releaseSoon()
            } catch (t: Throwable) {
                CrashReporter.recordCaught("NeuralVoice.test", t)
                free()
                state.value = State.Failed("The natural voice did not work on this phone. The phone's own voice is used.")
            }
        }
    }

    // ---- Speaking ----

    /** Quieter while someone may be talking over it, so that they are heard. */
    @Volatile var ducked = false

    /** Stops at once. Safe from any thread. */
    fun stop() { turn.incrementAndGet() }

    /**
     * Reads [text] in the natural voice. False when it should be left to the phone's voice from the start. Otherwise one of
     * the two is called later, from another thread: [done] when all of it was heard, or [failed] with what still has to be
     * said. Neither is called after [stop]. [preview] reads even when the voice is switched off.
     */
    fun speak(context: Context, text: String, attributes: AudioAttributes, done: () -> Unit, failed: (String) -> Unit, preview: Boolean = false): Boolean =
        text.isNotBlank() && speak(context, SpeechFeed.of(text), attributes, done, failed, preview)

    /** The same for a reply that is still being written. After [failed], what is left in [feed] still has to be said too. */
    fun speak(context: Context, feed: SpeechFeed, attributes: AudioAttributes, done: () -> Unit, failed: (String) -> Unit, preview: Boolean = false): Boolean {
        val ctx = context.applicationContext
        saidSoFar = ""
        val use = VoiceRules.use(facts(ctx).let { if (preview) it.copy(on = true) else it })
        // A new Android or Vigil version: measured again quietly, and used from the next reply.
        if (use == VoiceRules.Use.UNTESTED && state.value != State.Testing) test(ctx)
        if (use != VoiceRules.Use.NATURAL) return false
        val language = language()
        val voice = voice(ctx, language) ?: return false
        val speed = speed(ctx)
        val mine = turn.incrementAndGet()
        fun current() = mine == turn.get()
        speaking = true
        synth.execute {
            if (!current()) return@execute
            sleep?.cancel(false)
            val queue = ArrayBlockingQueue<Any>(2)
            var player: Thread? = null
            /** Waits for room, and gives up when this reply has been stopped. */
            fun hand(item: Any): Boolean { while (current() && player?.isAlive == true) if (queue.offer(item, 100, TimeUnit.MILLISECONDS)) return true; return false }
            var pieces = emptyList<String>()
            var next = 0
            var chunk = ""
            try {
                val tts = load(ctx)
                val rate = tts.sampleRate()
                while (true) {
                    chunk = feed.take(::current) ?: break
                    pieces = SpeechText.sentences(chunk); next = 0
                    // All of it checked before any of its sound, so that a sentence does not change voice half way through.
                    val ready = pieces.map { it to sounds(it, language) }
                    if (ready.any { it.second == null }) {
                        if (player == null) { speaking = false; if (current()) failed(chunk) } else hand(chunk)
                        return@execute
                    }
                    if (player == null) player = Thread({ play(queue, rate, attributes, ::current, done, failed) }, "vigil-voice-play").apply { start() }
                for (piece in ready) {
                    if (!current()) break
                    val from = SystemClock.elapsedRealtime()
                    val audio = generate(tts, piece.second!!, voice, speed)
                    check(audio.samples.isNotEmpty() && audio.samples.all { it.isFinite() }) { "no sound" }
                    // A phone that has become much slower (hot, busy) gets the system voice next time.
                    val rtf = (SystemClock.elapsedRealtime() - from) / 1000f / (audio.samples.size.toFloat() / rate)
                    if (feed.closed && rtf > 2 * VoiceRules.MAX_RTF) prefs(ctx).edit().putFloat("rtf", rtf).apply()
                    if (!hand(piece.first to audio.samples)) break
                    next++
                }
                }
                if (player == null) { speaking = false; if (current()) done() } else hand(Unit)
            } catch (t: Throwable) {
                CrashReporter.recordCaught("NeuralVoice.speak", t)
                free()
                val rest = if (next == 0) chunk else pieces.drop(next).joinToString(" ")
                if (player == null) { speaking = false; if (current()) failed(rest) } else hand(rest)
            } finally {
                // Kept until the sound has finished, then let go after a quiet minute.
                runCatching { player?.join() }
                if (current()) speaking = false
                releaseSoon()
            }
        }
        return true
    }

    /** Plays sample arrays from [queue] until it gets [Unit] (all said) or a String (say that with the other voice). */
    private fun play(queue: ArrayBlockingQueue<Any>, rate: Int, attributes: AudioAttributes, current: () -> Boolean, done: () -> Unit, failed: (String) -> Unit) {
        // Other work on the phone must not leave holes in the voice.
        runCatching { android.os.Process.setThreadPriority(android.os.Process.THREAD_PRIORITY_URGENT_AUDIO) }
        var track: AudioTrack? = null
        var written = 0
        var whole = false
        var end: Any? = null
        // One level for each twentieth of a second, read at the place that is being heard now.
        val levels = ArrayList<Float>(256)
        var now = ""
        var volume = 1f
        val stamp = android.media.AudioTimestamp()
        fun show() { track?.let { t ->
            // The ears are told which part is being heard now, so they can take it out of the microphone.
            if (t.getTimestamp(stamp) && stamp.framePosition > 0) PlayedSound.heard(stamp.framePosition, stamp.nanoTime)
            else t.playbackHeadPosition.let { if (it > 0) PlayedSound.heard(it.toLong(), System.nanoTime() + 60_000_000L) }
            val want = if (ducked) 0.45f else 1f
            if (want != volume) { volume = want; t.setVolume(want); PlayedSound.volume(want) }
            levels.getOrNull(t.playbackHeadPosition / (rate / 20))?.let(VoiceLevel::set) } }
        ducked = false
        PlayedSound.begin(rate)
        try {
            val t = AudioTrack.Builder().setAudioAttributes(attributes)
                .setAudioFormat(AudioFormat.Builder().setEncoding(AudioFormat.ENCODING_PCM_FLOAT).setSampleRate(rate)
                    .setChannelMask(AudioFormat.CHANNEL_OUT_MONO).build())
                .setBufferSizeInBytes(maxOf(AudioTrack.getMinBufferSize(rate, AudioFormat.CHANNEL_OUT_MONO, AudioFormat.ENCODING_PCM_FLOAT), rate * 4))   // a second, against gaps
                .build()
            track = t
            t.play()
            while (current() && end == null) {
                val item = queue.poll(20, TimeUnit.MILLISECONDS)
                show()
                if (item == null) continue
                if (item !is Pair<*, *>) { end = item; continue }
                val samples = item.second as FloatArray
                now = item.first as String
                if (current()) saidSoFar = (saidSoFar + " " + item.first).trim()
                var at = 0
                while (at < samples.size && current()) {
                    val n = t.write(samples, at, minOf(samples.size - at, rate / 20), AudioTrack.WRITE_NON_BLOCKING)
                    if (n < 0) error("audio $n")
                    if (n == 0) Thread.sleep(10)
                    PlayedSound.add(samples, at, n)
                    at += n
                    written += n
                    while ((levels.size + 1) * (rate / 20) <= written) { val to = at - (written - (levels.size + 1) * (rate / 20)); levels += VoiceLevel.ofSound(samples, maxOf(0, to - rate / 20), maxOf(0, to)) }
                    show()
                }
            }
            // Let the last of it be heard. A track that never reports the end does not hold the conversation.
            val until = SystemClock.elapsedRealtime() + written * 1000L / rate + 1_000
            t.stop()
            while (current() && t.playbackHeadPosition < written && SystemClock.elapsedRealtime() < until) { show(); Thread.sleep(20) }
            whole = current()
        } catch (t: Throwable) {
            CrashReporter.recordCaught("NeuralVoice.play", t)
            end = now   // no sound came out properly: the phone's voice reads it
        } finally {
            PlayedSound.end(whole)
            if (!whole) runCatching { track?.pause(); track?.flush() }
            runCatching { track?.release() }
        }
        if (!current()) return
        speaking = false
        when (val e = end) { is String -> failed(e); else -> done() }
    }
}
