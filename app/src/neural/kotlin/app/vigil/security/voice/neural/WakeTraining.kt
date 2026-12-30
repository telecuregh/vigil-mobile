package app.vigil.security.voice.neural

import android.content.Context
import app.vigil.security.voice.BackgroundPrefs
import app.vigil.security.voice.Loudness
import app.vigil.security.voice.WakePhrase
import com.k2fsa.sherpa.onnx.FeatureConfig
import com.k2fsa.sherpa.onnx.KeywordSpotter
import com.k2fsa.sherpa.onnx.OnlineModelConfig
import com.k2fsa.sherpa.onnx.OnlineRecognizer
import com.k2fsa.sherpa.onnx.OnlineRecognizerConfig
import com.k2fsa.sherpa.onnx.OnlineTransducerModelConfig

/**
 * Teaches Vigil the person's own way of saying "Hey Vigil". The same small model that waits for the words writes down the
 * sounds it hears in a few recordings, and those are listened for from then on. The recordings are not kept.
 */
internal object WakeTraining {
    private fun prefs(ctx: Context) = ctx.getSharedPreferences("vigil_voice", Context.MODE_PRIVATE)
    fun available(ctx: Context) = WakeEar.supported(ctx)
    fun lines(ctx: Context): List<String> = prefs(ctx).getString("wake_own", null).orEmpty().split('/').filter { it.isNotBlank() }
    fun trained(ctx: Context) = lines(ctx).isNotEmpty()
    fun forget(ctx: Context) { prefs(ctx).edit().remove("wake_own").apply(); BackgroundPrefs.forgetTaught(ctx) }

    /** [heard] of [of] recordings are recognized with what was learned; [before] of them already were. */
    class Result(val heard: Int, val before: Int, val of: Int)

    /** Blocking, a few seconds. [clips] are 16 kHz recordings of the words alone. */
    fun learn(ctx: Context, clips: List<FloatArray>): Result {
        val loud = clips.map { raise(it) }
        val writer = OnlineRecognizer(ctx.assets, OnlineRecognizerConfig().apply {
            featConfig = FeatureConfig(16_000, 80, 0f)
            modelConfig = OnlineModelConfig(transducer = OnlineTransducerModelConfig(encoder = "wake/encoder.onnx", decoder = "wake/decoder.onnx", joiner = "wake/joiner.onnx"),
                tokens = "wake/tokens.txt", numThreads = 1, modelType = "zipformer2")
            enableEndpoint = false
        })
        val new = try {
            loud.mapNotNull { x ->
                val s = writer.createStream("")
                try {
                    s.acceptWaveform(x, 16_000); s.acceptWaveform(FloatArray(9_600), 16_000)
                    while (writer.isReady(s)) writer.decode(s)
                    line(writer.getResult(s).tokens.toList())
                } finally { s.release() }
            }.distinct()
        } finally { writer.release() }
        // How the ears write it down, so the words can be told from the question that follows them.
        val written = clips.map { Ears.words(ctx, it) }
        written.filterNotNull().forEach { if (WakePhrase.called(it) == null) BackgroundPrefs.teach(ctx, it) }
        val spotter = WakeEar.spotter(ctx)
        val all = (lines(ctx) + new).distinct().takeLast(10)
        fun hits(own: List<String>, taught: Set<String>) = loud.indices.count { heard(spotter, loud[it], own) || written[it]?.let { w -> WakePhrase.called(w, taught) } != null }
        val before = hits(emptyList(), emptySet()); val after = hits(all, BackgroundPrefs.taught(ctx))
        prefs(ctx).edit().putString("wake_own", all.joinToString("/")).apply()
        return Result(after, before, clips.size)
    }

    private fun raise(x: FloatArray): FloatArray {
        val l = Loudness(); val out = x.copyOf()
        // Twice, so that the first word is not too quiet while the level is still being found.
        repeat(2) { pass -> for (i in 0..x.size - 256 step 256) { val b = x.copyOfRange(i, i + 256); l.raise(b); if (pass == 1) b.copyInto(out, i) } }
        return out
    }

    private fun heard(k: KeywordSpotter, x: FloatArray, own: List<String>): Boolean {
        val s = k.createStream(own.joinToString("/"))
        try {
            s.acceptWaveform(x, 16_000); s.acceptWaveform(FloatArray(8_000), 16_000)
            while (k.isReady(s)) { k.decode(s); if (k.getResult(s).keyword.isNotBlank()) return true }
            return false
        } finally { s.release() }
    }

    /** One line of the word list, or null when the sounds are too few to be told from ordinary talk, or too many to be two words. */
    internal fun line(tokens: List<String>): String? {
        val t = tokens.map { it.replace(' ', '\u2581').trim() }.filter { it.isNotEmpty() && it != "\u2581" }
        val letters = t.joinToString("").count { it.isLetter() }
        if (t.size !in 3..8 || letters !in 5..12 || !t[0].startsWith('\u2581') || t.any { it.contains('/') || it.startsWith("<") }) return null
        return t.joinToString(" ") + " :3.0 #0.08 @OWN"
    }
}
