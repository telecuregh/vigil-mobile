package app.vigil.security.deepfakeshield

import ai.onnxruntime.OnnxTensor
import ai.onnxruntime.OrtEnvironment
import ai.onnxruntime.OrtSession
import android.content.Context
import android.graphics.Bitmap
import java.io.File
import java.nio.FloatBuffer
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import kotlin.math.exp
import kotlin.math.sqrt

internal object MediaInput {
    // Both pinned classifiers use class zero for synthetic media.
    fun synthetic(logits: FloatArray, temperature: Double): Float {
        require(logits.size == 2 && logits.all { it.isFinite() } && temperature > 0)
        return (1.0 / (1.0 + exp((logits[1] - logits[0]) / temperature))).toFloat()
    }

    fun speech(pcm: FloatArray): FloatArray? {
        if (pcm.size !in 16000..64000 || pcm.any { !it.isFinite() }) return null
        val mean = pcm.average()
        val variance = pcm.sumOf { (it - mean) * (it - mean) } / pcm.size
        if (variance < 0.003 * 0.003) return null
        val scale = sqrt(variance + 1e-7)
        return FloatArray(pcm.size) { ((pcm[it] - mean) / scale).toFloat() }
    }
}

object BundledMedia {
    private val env by lazy { OrtEnvironment.getEnvironment() }
    private val sessions = mutableMapOf<String, OrtSession>()

    // Keep large model bytes out of the Java heap. The revision identifies a disposable copy.
    @Synchronized private fun session(ctx: Context, model: String, revision: String) =
        sessions.getOrPut(model) {
            val file = File(ctx.codeCacheDir, "$model-$revision.onnx")
            if (!file.exists()) {
                val tmp = File.createTempFile(model, ".tmp", ctx.codeCacheDir)
                try {
                    ctx.assets.open("models/$model.onnx").use { input -> tmp.outputStream().use { input.copyTo(it) } }
                    Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE)
                } finally { tmp.delete() }
            }
            OrtSession.SessionOptions().use { options ->
                options.setIntraOpNumThreads(2)
                options.setInterOpNumThreads(1)
                env.createSession(file.path, options)
            }
        }

    private fun infer(session: OrtSession, name: String, input: FloatArray, shape: LongArray, temperature: Double): Float =
        OnnxTensor.createTensor(env, FloatBuffer.wrap(input), shape).use { tensor ->
            session.run(mapOf(name to tensor)).use { result ->
                MediaInput.synthetic((result[0].value as Array<*>).single() as FloatArray, temperature)
            }
        }

    fun speech(ctx: Context, pcm: FloatArray): Float? {
        val values = MediaInput.speech(pcm) ?: return null
        return try {
            infer(session(ctx, "voice", "0631b133"), "input_values", values, longArrayOf(1, values.size.toLong()), 1.5206)
        } finally { values.fill(0f) }
    }

    fun image(ctx: Context, src: Bitmap): Float {
        val scaled = Bitmap.createScaledBitmap(src, 224, 224, true)
        val pixels = IntArray(224 * 224)
        scaled.getPixels(pixels, 0, 224, 0, 0, 224, 224)
        if (scaled !== src) scaled.recycle()
        val input = FloatArray(pixels.size * 3)
        for (i in pixels.indices) for (c in 0..2)
            input[c * pixels.size + i] = ((pixels[i] ushr (16 - 8 * c)) and 255) / 127.5f - 1f
        return infer(session(ctx, "vision", "2f434e94"), "pixel_values", input, longArrayOf(1, 3, 224, 224), 1.0)
    }
}
