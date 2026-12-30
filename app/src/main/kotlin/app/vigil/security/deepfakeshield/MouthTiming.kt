package app.vigil.security.deepfakeshield

import android.content.Context
import android.graphics.Bitmap
import android.media.MediaMetadataRetriever
import android.net.Uri
import org.tensorflow.lite.Interpreter
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.math.*

/** Estimate a timing offset only. Dubbing, edits and background noise can all affect it. */
object MouthTiming {
    private const val STEP = 100

    internal fun delayMs(mouth: DoubleArray, sound: DoubleArray): Int? {
        if (mouth.size != sound.size || mouth.size < 32) return null
        val scores = (-5..5).mapNotNull { lag ->
            val pairs = mouth.indices.mapNotNull sample@{ i ->
                val y = sound.getOrNull(i + lag) ?: return@sample null
                if (mouth[i].isFinite() && y.isFinite()) mouth[i] to y else null
            }
            if (pairs.size < mouth.size * 0.7) return@mapNotNull null
            val x = pairs.map { it.first }.average()
            val y = pairs.map { it.second }.average()
            val xx = pairs.sumOf { (it.first - x).pow(2) }
            val yy = pairs.sumOf { (it.second - y).pow(2) }
            if (xx < pairs.size * 0.0004 || yy < pairs.size * 0.04) return@mapNotNull null
            lag to pairs.sumOf { (it.first - x) * (it.second - y) } / sqrt(xx * yy)
        }.sortedByDescending { it.second }
        val peak = scores.firstOrNull() ?: return null
        val other = scores.firstOrNull { abs(it.first - peak.first) > 1 } ?: return null
        if (peak.second < 0.65 || peak.second - other.second < 0.15 || abs(peak.first) == 5) return null
        return peak.first * STEP
    }

    fun check(ctx: Context, uri: Uri, durationMs: Long): AvOutcome = runCatching {
        if (durationMs < 3200) return AvOutcome.Failed("Timing needs at least 3.2 seconds of video.")
        val pcm = AudioDecode.decodeMono(ctx, uri, 16000, 5) ?: return AvOutcome.NoAudio
        val count = minOf(48, pcm.size / 1600, (durationMs / STEP).toInt())
        val sound = DoubleArray(count) { i ->
            var sum = 0.0
            for (j in i * 1600 until (i + 1) * 1600) sum += pcm[j] * pcm[j]
            ln(max(0.003, sqrt(sum / 1600)))
        }
        val mouth = DoubleArray(count) { Double.NaN }
        interpreter(ctx).use { model ->
            val video = MediaMetadataRetriever()
            try {
                video.setDataSource(ctx, uri)
                for (i in mouth.indices) {
                    val frame = video.getScaledFrameAtTime((i * STEP + 50) * 1000L, MediaMetadataRetriever.OPTION_CLOSEST, 480, 480) ?: continue
                    try { mouth[i] = opening(model, frame) } finally { frame.recycle() }
                }
            } finally { video.release() }
        }
        if (mouth.none { it.isFinite() }) return AvOutcome.NoFace
        AvOutcome.Timing(delayMs(mouth, sound))
    }.getOrElse { AvOutcome.Failed("Mouth timing could not be measured.") }

    fun interpreter(ctx: Context): Interpreter {
        val bytes = ctx.assets.open("models/face_landmarks_detector.tflite").use { it.readBytes() }
        return Interpreter(ByteBuffer.allocateDirect(bytes.size).order(ByteOrder.nativeOrder()).apply { put(bytes); rewind() })
    }

    private fun opening(model: Interpreter, frame: Bitmap): Double {
        val box = DeepfakeVideoAnalyzer.faceBox(frame) ?: return Double.NaN
        val crop = Bitmap.createBitmap(frame, box.left, box.top, box.width, box.height)
        val square = Bitmap.createScaledBitmap(crop, 256, 256, true)
        val rgb = IntArray(256 * 256)
        square.getPixels(rgb, 0, 256, 0, 0, 256, 256)
        if (square !== crop) square.recycle()
        if (crop !== frame) crop.recycle()
        val input = ByteBuffer.allocateDirect(rgb.size * 12).order(ByteOrder.nativeOrder())
        for (p in rgb) for (shift in 16 downTo 0 step 8) input.putFloat(((p ushr shift) and 255) / 255f)
        input.rewind()
        val points = ByteBuffer.allocateDirect(1434 * 4).order(ByteOrder.nativeOrder())
        val presence = ByteBuffer.allocateDirect(4).order(ByteOrder.nativeOrder())
        model.runForMultipleInputsOutputs(arrayOf(input), mapOf(0 to points, 1 to presence))
        if (presence.getFloat(0) < 2f) return Double.NaN
        fun distance(a: Int, b: Int) = hypot(
            points.getFloat(a * 12) - points.getFloat(b * 12),
            points.getFloat(a * 12 + 4) - points.getFloat(b * 12 + 4)).toDouble()
        val width = distance(61, 291)
        return if (width > 10) distance(13, 14) / width else Double.NaN
    }
}
