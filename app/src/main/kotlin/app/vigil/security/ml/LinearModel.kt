package app.vigil.security.ml

import android.content.Context
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.math.exp

/**
 * Loader for Vigil's .vgm model format (see ml/train_models.py).
 * kind 1 = hashed sparse LR, kind 2 = dense standardized LR, kind 3 = hashed sparse LR whose first mean.size indices are standardized dense features.
 */
class LinearModel private constructor(val kind: Int, val n: Int, val bias: Float, val w: FloatArray, val mean: FloatArray?, val scale: FloatArray?) {

    fun scoreSparse(features: Map<Int, Float>): Float {
        var z = bias
        for ((i, v) in features) if (i >= 0 && i < w.size) z += w[i] * v     // never index outside the model, whatever the featurizer emits
        return sigmoid(z)
    }

    fun scoreDense(x: FloatArray): Float {
        require(x.size == n) { "expected $n features, got ${x.size}" }
        val m = mean ?: throw IllegalStateException("model has no standardisation block")
        val sc = scale ?: throw IllegalStateException("model has no standardisation block")
        var z = bias
        for (i in 0 until n) z += w[i] * safeStd(x[i], m[i], sc[i])
        return sigmoid(z)
    }

    private fun safeStd(x: Float, mean: Float, scale: Float): Float {
        val s = if (scale == 0f || scale.isNaN()) 1f else scale
        val v = (x - mean) / s
        return if (v.isNaN() || v.isInfinite()) 0f else v
    }

    /** Per-feature contribution of the dense block (for explanations). Works for kind 2 and kind 3. */
    fun contributionsDense(x: FloatArray): FloatArray {
        val m = mean ?: return FloatArray(0)
        val sc = scale ?: return FloatArray(0)
        return FloatArray(m.size) { i -> if (i < x.size && i < w.size) w[i] * safeStd(x[i], m[i], sc[i]) else 0f }
    }

    /** Standardise a dense vector into sparse indices 0..d-1 (kind 3). */
    fun standardizedDense(x: FloatArray, into: MutableMap<Int, Float>) {
        val m = mean ?: return
        val sc = scale ?: return
        for (i in m.indices) if (i < x.size) into[i] = safeStd(x[i], m[i], sc[i])
    }

    companion object {
        fun sigmoid(z: Float): Float {
            if (z.isNaN()) return 0.5f
            return (1.0 / (1.0 + exp(-z.toDouble()))).toFloat()
        }

        fun load(ctx: Context, asset: String): LinearModel = fromBytes(ctx.assets.open("models/$asset").use { it.readBytes() })

        fun fromBytes(bytes: ByteArray): LinearModel {
            val bb = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
            val magic = ByteArray(4).also { bb.get(it) }
            require(String(magic) == "VGLM") { "bad model magic" }
            val version = bb.int; require(version == 1) { "unsupported model version $version" }
            val kind = bb.int; val n = bb.int
            require(kind in 1..3) { "unknown model kind $kind" }
            require(n in 1..(1 shl 22)) { "implausible model size $n" }
            val bias = bb.float
            val w = FloatArray(n) { bb.float }
            var mean: FloatArray? = null; var scale: FloatArray? = null
            if (kind == 2) { mean = FloatArray(n) { bb.float }; scale = FloatArray(n) { bb.float } }
            if (kind == 3) {
                val d = bb.int
                require(d in 1..n) { "implausible dense block size $d" }
                mean = FloatArray(d) { bb.float }; scale = FloatArray(d) { bb.float }
            }
            return LinearModel(kind, n, bias, w, mean, scale)
        }
    }
}

object Models {
    @Volatile private var text: LinearModel? = null
    @Volatile private var url: LinearModel? = null
    @Volatile private var voice: LinearModel? = null
    @Volatile private var spanish: LinearModel? = null
    @Volatile private var spanishTried = false

    /** Warms the models on a background thread. A missing/corrupt asset must never kill the process, so each load is isolated. */
    fun preload(ctx: Context) {
        val appCtx = ctx.applicationContext
        Thread {
            runCatching { text(appCtx) }.onFailure { app.vigil.security.core.CrashReporter.recordCaught("Models.text", it) }
            runCatching { url(appCtx) }.onFailure { app.vigil.security.core.CrashReporter.recordCaught("Models.url", it) }
            spanish(appCtx)
            runCatching { voice(appCtx) }.onFailure { app.vigil.security.core.CrashReporter.recordCaught("Models.voice", it) }
        }.start()
    }
    fun text(ctx: Context?) = text ?: synchronized(this) { text ?: LinearModel.load(ctx ?: error("text model not loaded"), "scam_text.vgm").also { text = it } }
    fun url(ctx: Context?) = url ?: synchronized(this) { url ?: LinearModel.load(ctx ?: error("url model not loaded"), "url_phish.vgm").also { url = it } }

    /** The Spanish wording model (see [ScamSpanish]), or null when it can't be read: the Spanish rules then work without it. */
    fun spanish(ctx: Context?): LinearModel? {
        if (spanish != null || spanishTried || ctx == null) return spanish
        return synchronized(this) {
            if (spanish == null && !spanishTried) {
                spanishTried = true
                spanish = runCatching { LinearModel.load(ctx, "scam_text_es.vgm") }
                    .onFailure { app.vigil.security.core.CrashReporter.recordCaught("Models.spanish", it) }.getOrNull()
            }
            spanish
        }
    }

    /** Unit tests load the real model files from disk, so the engines are tested exactly as they run on a phone. */
    internal fun loadForTest(text: LinearModel?, url: LinearModel?, spanish: LinearModel? = null) { this.text = text; this.url = url; if (spanish != null) this.spanish = spanish }
    fun voice(ctx: Context) = voice ?: synchronized(this) { voice ?: LinearModel.load(ctx, "voice_spoof.vgm").also { voice = it } }
}
