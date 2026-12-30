package app.vigil.security.deepfakeshield

import android.content.Context
import android.graphics.Bitmap
import android.net.Uri
import org.json.JSONObject
import org.tensorflow.lite.DataType
import org.tensorflow.lite.Interpreter
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.math.exp

/**
 * Runs a trained AI-image / face-swap classifier on the phone, when one is installed. The optional TFLite model overrides the bundled ONNX model.
 * guessing from pixels without one is not reliable. Put a TensorFlow Lite classifier at `assets/models/deepfake_image.tflite`
 * or import one with [importModel], and every picture and sampled video frame also gets a probability.
 * See `assets/models/DEEPFAKE_MODEL.md` for the accepted formats. Everything runs on the device.
 */
object DeepfakeModel {
    private const val NAME = "deepfake_image.tflite"
    private const val META = "deepfake_image.json"

    private class Loaded(val interp: Interpreter, val w: Int, val h: Int, val float: Boolean, val outSize: Int,
                         val mean: FloatArray, val std: FloatArray, val scale: Float, val fakeIndex: Int)

    @Volatile private var loaded: Loaded? = null
    @Volatile private var tried = false

    private fun modelFile(ctx: Context) = File(File(ctx.filesDir, "models"), NAME)
    private fun metaFile(ctx: Context) = File(File(ctx.filesDir, "models"), META)

    private fun readModelBytes(ctx: Context): ByteArray? = runCatching {
        val f = modelFile(ctx)
        if (f.exists()) f.readBytes() else ctx.assets.open("models/$NAME").use { it.readBytes() }
    }.getOrNull()

    private fun readMeta(ctx: Context): JSONObject? = runCatching {
        val f = metaFile(ctx)
        val text = if (f.exists()) f.readText() else ctx.assets.open("models/$META").bufferedReader().use { it.readText() }
        JSONObject(text)
    }.getOrNull()

    private fun hasOverride(ctx: Context): Boolean = modelFile(ctx).exists() || runCatching { ctx.assets.open("models/$NAME").close(); true }.getOrDefault(false)

    fun isInstalled(ctx: Context) = hasOverride(ctx) || runCatching { ctx.assets.open("models/vision.onnx").close(); true }.getOrDefault(false)

    @Synchronized private fun load(ctx: Context): Loaded? {
        loaded?.let { return it }
        if (tried) return null
        tried = true
        return runCatching {
            val bytes = readModelBytes(ctx) ?: return@runCatching null
            val buf = ByteBuffer.allocateDirect(bytes.size).order(ByteOrder.nativeOrder()).also { it.put(bytes); it.rewind() }
            val interp = Interpreter(buf)
            val shape = interp.getInputTensor(0).shape()          // [1, H, W, 3]
            require(shape.size == 4 && shape[3] == 3) { "Unsupported input shape" }
            val meta = readMeta(ctx)
            fun arr(key: String, def: Float) = meta?.optJSONArray(key)?.let { a -> FloatArray(3) { a.optDouble(it, def.toDouble()).toFloat() } } ?: FloatArray(3) { def }
            Loaded(
                interp, shape[2], shape[1], interp.getInputTensor(0).dataType() == DataType.FLOAT32,
                interp.getOutputTensor(0).shape().last(),
                arr("mean", 0f), arr("std", 1f), (meta?.optDouble("scale", 255.0) ?: 255.0).toFloat(), meta?.optInt("fake_index", 1) ?: 1,
            ).also { loaded = it }
        }.getOrNull()
    }

    /** Probability (0 to 1) that the picture is AI-made or face-swapped, or null when no usable model is installed. */
    fun score(ctx: Context, src: Bitmap): Float? {
        if (!hasOverride(ctx)) return runCatching { BundledMedia.image(ctx, src) }.getOrNull()
        val m = load(ctx) ?: return null
        return runCatching {
            val scaled = Bitmap.createScaledBitmap(src, m.w, m.h, true)
            val px = IntArray(m.w * m.h)
            scaled.getPixels(px, 0, m.w, 0, 0, m.w, m.h)
            if (scaled !== src) scaled.recycle()
            val input = ByteBuffer.allocateDirect(m.w * m.h * 3 * (if (m.float) 4 else 1)).order(ByteOrder.nativeOrder())
            for (p in px) {
                val c = intArrayOf((p shr 16) and 255, (p shr 8) and 255, p and 255)
                for (k in 0..2) {
                    if (m.float) input.putFloat((c[k] / m.scale - m.mean[k]) / m.std[k]) else input.put(c[k].toByte())
                }
            }
            input.rewind()
            val out = Array(1) { FloatArray(m.outSize) }
            synchronized(m.interp) { m.interp.run(input, out) }
            val o = out[0]
            val p = if (o.size == 1) o[0].let { if (it in 0f..1f) it else 1f / (1f + exp(-it)) }
            else {
                val i = m.fakeIndex.coerceIn(0, o.size - 1)
                if (o.all { it in 0f..1f } && kotlin.math.abs(o.sum() - 1f) < 0.01f) o[i]
                else { val mx = o.max(); val e = o.map { exp((it - mx).toDouble()) }; (e[i] / e.sum()).toFloat() }
            }
            p.coerceIn(0f, 1f)
        }.getOrNull()
    }

    /** Copies a model the person picked into the app's private storage. Returns false if it isn't a usable model. */
    fun importModel(ctx: Context, uri: Uri): Boolean = runCatching {
        val dir = File(ctx.filesDir, "models").also { it.mkdirs() }
        val bytes = ctx.contentResolver.openInputStream(uri)?.use { it.readBytes() } ?: return false
        require(bytes.size > 1024)
        val tmp = File(dir, "$NAME.tmp"); tmp.writeBytes(bytes)
        val ok = runCatching { Interpreter(tmp).use { it.getInputTensor(0).shape().size == 4 } }.getOrDefault(false)
        if (!ok) { tmp.delete(); return false }
        require(tmp.renameTo(modelFile(ctx)))
        synchronized(this) { loaded = null; tried = false }
        true
    }.getOrDefault(false)
}
