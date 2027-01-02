package app.vigil.security.deepfakeshield

import android.content.Context
import android.graphics.Bitmap
import android.media.AudioFormat
import android.media.MediaCodec
import android.media.MediaExtractor
import android.media.MediaFormat
import android.media.MediaMetadataRetriever
import android.net.Uri
import org.json.JSONObject
import org.tensorflow.lite.DataType
import org.tensorflow.lite.Interpreter
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.math.exp

// ═══════════════════════════════════════════════════════════════════════════════════════════════
// Results
// ═══════════════════════════════════════════════════════════════════════════════════════════════

/** One stretch of the video or sound the model rated: [timeMs] from the start, [fakeProb] 0 to 1. */
data class AvWindow(val timeMs: Long, val fakeProb: Float)

sealed class AvOutcome {
    /** No model file is installed. Nothing was checked. */
    object NotInstalled : AvOutcome()
    object NoAudio : AvOutcome()
    object NoFace : AvOutcome()
    data class Timing(val delayMs: Int?) : AvOutcome()
    data class Failed(val why: String) : AvOutcome()
    data class Done(val windows: List<AvWindow>) : AvOutcome() {
        val mean: Float get() = windows.map { it.fakeProb }.average().toFloat()
        val max: Float get() = windows.maxOf { it.fakeProb }
        /** Moments the model rated 0.5 or higher, worst first. */
        val worstMs: List<Long> get() = windows.filter { it.fakeProb >= 0.5f }.sortedByDescending { it.fakeProb }.take(4).map { it.timeMs }.sorted()
    }
}

// ═══════════════════════════════════════════════════════════════════════════════════════════════
// Audio decoding
// ═══════════════════════════════════════════════════════════════════════════════════════════════

object AudioDecode {
    /** Mono float samples (-1..1) of the first audio track at [targetRate], first [maxSeconds] only. Null when there is no sound or it can't be decoded. */
    fun decodeMono(ctx: Context, uri: Uri, targetRate: Int, maxSeconds: Int): FloatArray? {
        val ex = MediaExtractor()
        var codec: MediaCodec? = null
        try {
            ex.setDataSource(ctx, uri, null)
            var track = -1; var fmt: MediaFormat? = null
            for (i in 0 until ex.trackCount) {
                val f = ex.getTrackFormat(i)
                if (f.getString(MediaFormat.KEY_MIME)?.startsWith("audio/") == true) { track = i; fmt = f; break }
            }
            if (track < 0 || fmt == null) return null
            ex.selectTrack(track)
            var rate = fmt.getInteger(MediaFormat.KEY_SAMPLE_RATE)
            var ch = fmt.getInteger(MediaFormat.KEY_CHANNEL_COUNT).coerceAtLeast(1)
            var floatPcm = false
            codec = MediaCodec.createDecoderByType(fmt.getString(MediaFormat.KEY_MIME)!!)
            codec.configure(fmt, null, null, 0); codec.start()

            require(rate in 4000..192000 && ch in 1..32 && targetRate in 4000..192000 && maxSeconds in 1..120)
            var limit = maxSeconds * rate
            var buf = FloatArray(rate * 10); var n = 0
            val info = MediaCodec.BufferInfo()
            var inDone = false; var outDone = false; var idle = 0
            while (!outDone && n < limit && idle < 2000) {
                if (!inDone) {
                    val ii = codec.dequeueInputBuffer(10_000)
                    if (ii >= 0) {
                        val ib = codec.getInputBuffer(ii)!!
                        val sz = ex.readSampleData(ib, 0)
                        if (sz < 0) { codec.queueInputBuffer(ii, 0, 0, 0, MediaCodec.BUFFER_FLAG_END_OF_STREAM); inDone = true }
                        else { codec.queueInputBuffer(ii, 0, sz, ex.sampleTime, 0); ex.advance() }
                    }
                }
                val oi = codec.dequeueOutputBuffer(info, 10_000)
                if (oi >= 0) {
                    idle = 0
                    val ob = codec.getOutputBuffer(oi)!!
                    ob.position(info.offset); ob.limit(info.offset + info.size)
                    ob.order(ByteOrder.nativeOrder())
                    val frames: Int
                    if (floatPcm) {
                        val fbuf = ob.asFloatBuffer(); frames = minOf(fbuf.remaining() / ch, limit - n)
                        if (n + frames > buf.size) buf = buf.copyOf(minOf(limit, maxOf(buf.size * 2, n + frames)))
                        for (f in 0 until frames) { var s = 0f; for (c in 0 until ch) s += fbuf.get(); buf[n++] = s / ch }
                    } else {
                        val sbuf = ob.asShortBuffer(); frames = minOf(sbuf.remaining() / ch, limit - n)
                        if (n + frames > buf.size) buf = buf.copyOf(minOf(limit, maxOf(buf.size * 2, n + frames)))
                        for (f in 0 until frames) { var s = 0f; for (c in 0 until ch) s += sbuf.get(); buf[n++] = s / ch / 32768f }
                    }
                    codec.releaseOutputBuffer(oi, false)
                    if (info.flags and MediaCodec.BUFFER_FLAG_END_OF_STREAM != 0) outDone = true
                } else if (oi == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                    val nf = codec.outputFormat
                    rate = nf.getInteger(MediaFormat.KEY_SAMPLE_RATE)
                    ch = nf.getInteger(MediaFormat.KEY_CHANNEL_COUNT).coerceAtLeast(1)
                    require(rate in 4000..192000 && ch in 1..32)
                    limit = maxSeconds * rate
                    floatPcm = nf.containsKey(MediaFormat.KEY_PCM_ENCODING) && nf.getInteger(MediaFormat.KEY_PCM_ENCODING) == AudioFormat.ENCODING_PCM_FLOAT
                } else idle++
            }
            if (n < rate / 2) return null
            return resample(buf, n, rate, targetRate)
        } catch (_: Exception) {
            return null
        } finally {
            runCatching { codec?.stop() }; runCatching { codec?.release() }; runCatching { ex.release() }
        }
    }

    /** Linear-interpolation resampler. Fine for feeding a classifier; not for listening. */
    fun resample(x: FloatArray, n: Int, from: Int, to: Int): FloatArray {
        if (from == to) return x.copyOf(n)
        val outN = (n.toLong() * to / from).toInt()
        val ratio = from.toDouble() / to
        return FloatArray(outN) { i ->
            val p = i * ratio; val i0 = p.toInt().coerceAtMost(n - 1); val i1 = (i0 + 1).coerceAtMost(n - 1)
            val fr = (p - i0).toFloat()
            x[i0] * (1 - fr) + x[i1] * fr
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════════════════════════
// Shared model storage
// ═══════════════════════════════════════════════════════════════════════════════════════════════

internal class AvBundle(val interp: Interpreter, val meta: JSONObject?) {
    val videoIdx: Int
    val audioIdx: Int
    init {
        var v = -1; var a = -1
        for (i in 0 until interp.inputTensorCount) {
            val rank = interp.getInputTensor(i).shape().size
            if (rank >= 4 && v < 0) v = i else if (rank in 2..3 && a < 0) a = i
        }
        videoIdx = v; audioIdx = a
    }
    fun d(key: String, def: Double) = meta?.optDouble(key, def) ?: def
    fun i(key: String, def: Int) = meta?.optInt(key, def) ?: def
    fun s(key: String, def: String) = meta?.optString(key, def) ?: def
}

internal object AvStore {
    fun dir(ctx: Context) = File(ctx.filesDir, "models").also { it.mkdirs() }

    fun installed(ctx: Context, model: String): Boolean =
        File(dir(ctx), "$model.tflite").exists() || runCatching { ctx.assets.open("models/$model.tflite").close(); true }.getOrDefault(false)

    fun load(ctx: Context, model: String): AvBundle? = runCatching {
        val f = File(dir(ctx), "$model.tflite")
        val bytes = if (f.exists()) f.readBytes() else ctx.assets.open("models/$model.tflite").use { it.readBytes() }
        val buf = ByteBuffer.allocateDirect(bytes.size).order(ByteOrder.nativeOrder()).also { it.put(bytes); it.rewind() }
        val meta = runCatching {
            val mf = File(dir(ctx), "$model.json")
            JSONObject(if (mf.exists()) mf.readText() else ctx.assets.open("models/$model.json").bufferedReader().use { it.readText() })
        }.getOrNull()
        AvBundle(Interpreter(buf), meta)
    }.getOrNull()

    /** Accepts the model (.tflite) or its settings file (.json); the first byte tells them apart. */
    fun import(ctx: Context, uri: Uri, model: String, accepts: (AvBundle) -> Boolean): Boolean = runCatching {
        val bytes = ctx.contentResolver.openInputStream(uri)?.use { it.readBytes() } ?: return false
        val isJson = bytes.firstOrNull { !it.toInt().toChar().isWhitespace() }?.toInt()?.toChar() == '{'
        if (isJson) { JSONObject(String(bytes)); File(dir(ctx), "$model.json").writeBytes(bytes); return true }
        require(bytes.size > 1024)
        val tmp = File(dir(ctx), "$model.tflite.tmp"); tmp.writeBytes(bytes)
        val ok = runCatching { Interpreter(tmp).use { AvBundle(it, null).let(accepts) } }.getOrDefault(false)
        if (!ok) { tmp.delete(); return false }
        tmp.renameTo(File(dir(ctx), "$model.tflite"))
    }.getOrDefault(false)

    /** Turns raw output into a fake probability: single values or class scores, probabilities or logits. */
    fun fakeProb(o: FloatArray, fakeIndex: Int, output: String): Float {
        val p = if (o.size == 1) o[0].let { if (it in 0f..1f) it else 1f / (1f + exp(-it)) }
        else {
            val i = fakeIndex.coerceIn(0, o.size - 1)
            if (o.all { it in 0f..1f } && kotlin.math.abs(o.sum() - 1f) < 0.01f) o[i]
            else { val mx = o.max(); val e = o.map { exp((it - mx).toDouble()) }; (e[i] / e.sum()).toFloat() }
        }
        return (if (output == "sync_prob") 1f - p else p).coerceIn(0f, 1f)
    }

    /** Audio input for a model: raw samples [1,N], or log-mel [1,F,M] / [1,M,F]. Returns the buffer and how many samples it covers. */
    fun audioInput(b: AvBundle, pcm: FloatArray, startSample: Int): ByteBuffer? {
        val shape = b.interp.getInputTensor(b.audioIdx).shape()
        val rate = b.i("sample_rate", 16000)
        val mean = b.d("audio_mean", 0.0).toFloat(); val std = b.d("audio_std", 1.0).toFloat().takeIf { it != 0f } ?: 1f
        if (shape.size == 2) {
            val n = shape[1]
            val out = ByteBuffer.allocateDirect(n * 4).order(ByteOrder.nativeOrder())
            for (i in 0 until n) { val k = startSample + i; out.putFloat(((if (k in pcm.indices) pcm[k] else 0f) - mean) / std) }
            out.rewind(); return out
        }
        val mf = b.s("mel_layout", "fm") == "fm"
        val frames = if (mf) shape[1] else shape[2]; val mels = if (mf) shape[2] else shape[1]
        val hop = b.i("hop", 160); val win = b.i("win", 400)
        val nFft = b.i("n_fft", 512)
        val need = (frames - 1) * hop + win
        val seg = FloatArray(need) { val k = startSample + it; if (k in pcm.indices) pcm[k] else 0f }
        val mel = MelSpectrogram.compute(seg, rate, nFft, win, hop, mels, b.d("fmin", 0.0), b.d("fmax", rate / 2.0))
        if (mel.size < frames) return null
        val out = ByteBuffer.allocateDirect(frames * mels * 4).order(ByteOrder.nativeOrder())
        if (mf) for (f in 0 until frames) for (m in 0 until mels) out.putFloat((mel[f][m] - mean) / std)
        else for (m in 0 until mels) for (f in 0 until frames) out.putFloat((mel[f][m] - mean) / std)
        out.rewind(); return out
    }

    /** How many samples (at the model's rate) one audio input covers. */
    fun audioSpan(b: AvBundle): Int {
        val shape = b.interp.getInputTensor(b.audioIdx).shape()
        if (shape.size == 2) return shape[1]
        val frames = if (b.s("mel_layout", "fm") == "fm") shape[1] else shape[2]
        return (frames - 1) * b.i("hop", 160) + b.i("win", 400)
    }
}

// ═══════════════════════════════════════════════════════════════════════════════════════════════
// Lip-sync model
// ═══════════════════════════════════════════════════════════════════════════════════════════════

/**
 * Runs a trained audio-visual lip-sync model (SyncNet / Wav2Lip-detector style) on short windows of the video: a few
 * mouth crops plus the sound that goes with them. Vigil ships no such model, so nothing is checked until one is
 * installed (`assets/models/lipsync_av.tflite` or [importModel]). See `assets/models/LIPSYNC_AUDIO_MODELS.md`.
 */
object LipSyncModel {
    private const val NAME = "lipsync_av"
    private const val WINDOWS = 6
    @Volatile private var cached: AvBundle? = null
    @Volatile private var tried = false

    fun isInstalled(ctx: Context) = AvStore.installed(ctx, NAME)

    @Synchronized private fun bundle(ctx: Context): AvBundle? {
        cached?.let { return it }
        if (tried) return null
        tried = true
        return AvStore.load(ctx, NAME)?.takeIf { it.videoIdx >= 0 && it.audioIdx >= 0 }?.also { cached = it }
    }

    fun importModel(ctx: Context, uri: Uri): Boolean {
        val ok = AvStore.import(ctx, uri, NAME) { it.videoIdx >= 0 && it.audioIdx >= 0 }
        if (ok) synchronized(this) { cached = null; tried = false }
        return ok
    }

    fun check(ctx: Context, uri: Uri, durationMs: Long, hasAudio: Boolean?): AvOutcome {
        if (hasAudio == false) return AvOutcome.NoAudio
        if (!isInstalled(ctx)) return MouthTiming.check(ctx, uri, durationMs)
        val b = bundle(ctx) ?: return AvOutcome.Failed("The installed lip-sync model could not be loaded. It needs one video input ([1,T,H,W,C]) and one audio input ([1,N] or [1,F,M]).")
        if (hasAudio == false || durationMs < 1500) return AvOutcome.NoAudio
        return runCatching { run(ctx, uri, durationMs, b) }.getOrElse { AvOutcome.Failed("The lip-sync check stopped: ${it.message ?: it.javaClass.simpleName}") }
    }

    private fun run(ctx: Context, uri: Uri, durationMs: Long, b: AvBundle): AvOutcome {
        val rate = b.i("sample_rate", 16000)
        val pcm = AudioDecode.decodeMono(ctx, uri, rate, 90) ?: return AvOutcome.NoAudio
        val vShape = b.interp.getInputTensor(b.videoIdx).shape()
        val rank5 = vShape.size == 5
        val t = if (rank5) vShape[1] else 1
        val ph = if (rank5) vShape[2] else vShape[1]; val pw = if (rank5) vShape[3] else vShape[2]; val pc = if (rank5) vShape[4] else vShape[3]
        val isFloatV = b.interp.getInputTensor(b.videoIdx).dataType() == DataType.FLOAT32
        val fps = b.d("fps", 25.0)
        val span = AvStore.audioSpan(b)
        val crop = b.meta?.optJSONArray("crop")?.let { a -> DoubleArray(4) { a.optDouble(it) } } ?: doubleArrayOf(0.15, 0.55, 0.85, 1.05)
        val scale = b.d("scale", 255.0).toFloat(); val vmean = b.d("mean", 0.0).toFloat(); val vstd = b.d("std", 1.0).toFloat().takeIf { it != 0f } ?: 1f
        val fakeIndex = b.i("fake_index", 1); val output = b.s("output", "fake_prob")

        val mmr = MediaMetadataRetriever()
        val windows = ArrayList<AvWindow>()
        var sawFace = false
        try {
            mmr.setDataSource(ctx, uri)
            val windowMs = (t * 1000.0 / fps).toLong()
            val usable = durationMs - windowMs - 200
            if (usable <= 0) return AvOutcome.Failed("The video is too short for this model.")
            for (w in 0 until WINDOWS) {
                val startMs = ((w + 0.5) * usable / WINDOWS).toLong()
                val input = ByteBuffer.allocateDirect(t * ph * pw * pc * (if (isFloatV) 4 else 1)).order(ByteOrder.nativeOrder())
                var box: FaceConsistency.Box? = null
                var complete = true
                for (k in 0 until t) {
                    val ms = startMs + (k * 1000.0 / fps).toLong()
                    val bmp = mmr.getScaledFrameAtTime(ms * 1000, MediaMetadataRetriever.OPTION_CLOSEST, 640, 640)
                    if (bmp == null) { complete = false; break }
                    try {
                        box = DeepfakeVideoAnalyzer.faceBox(bmp) ?: box
                        val bx = box
                        if (bx == null) { complete = false; break }
                        putMouth(input, bmp, bx, crop, pw, ph, pc, isFloatV, scale, vmean, vstd)
                    } finally { bmp.recycle() }
                }
                if (!complete) continue
                sawFace = true
                input.rewind()
                val centerSample = ((startMs + windowMs / 2) * rate / 1000).toInt()
                val audio = AvStore.audioInput(b, pcm, centerSample - span / 2) ?: continue
                val inputs = Array<Any>(b.interp.inputTensorCount) { ByteBuffer.allocate(0) }
                inputs[b.videoIdx] = input; inputs[b.audioIdx] = audio
                val out = Array(1) { FloatArray(b.interp.getOutputTensor(0).shape().last()) }
                synchronized(b.interp) { b.interp.runForMultipleInputsOutputs(inputs, mapOf(0 to out)) }
                windows += AvWindow(startMs + windowMs / 2, AvStore.fakeProb(out[0], fakeIndex, output))
            }
        } finally { runCatching { mmr.release() } }
        if (windows.isEmpty()) return if (sawFace) AvOutcome.Failed("The model could not be run on this video.") else AvOutcome.NoFace
        return AvOutcome.Done(windows)
    }

    private fun putMouth(dst: ByteBuffer, src: Bitmap, box: FaceConsistency.Box, crop: DoubleArray, pw: Int, ph: Int, pc: Int, isFloat: Boolean, scale: Float, mean: Float, std: Float) {
        val fw = box.width; val fh = box.height
        val l = (box.left + crop[0] * fw).toInt().coerceIn(0, src.width - 2)
        val tp = (box.top + crop[1] * fh).toInt().coerceIn(0, src.height - 2)
        val r = (box.left + crop[2] * fw).toInt().coerceIn(l + 1, src.width)
        val bt = (box.top + crop[3] * fh).toInt().coerceIn(tp + 1, src.height)
        val cropped = Bitmap.createBitmap(src, l, tp, r - l, bt - tp)
        val scaled = Bitmap.createScaledBitmap(cropped, pw, ph, true)
        val px = IntArray(pw * ph); scaled.getPixels(px, 0, pw, 0, 0, pw, ph)
        if (scaled !== cropped) scaled.recycle(); cropped.recycle()
        for (p in px) {
            val rr = (p shr 16) and 255; val gg = (p shr 8) and 255; val bb = p and 255
            if (pc == 1) {
                val y = (rr * 299 + gg * 587 + bb * 114) / 1000
                if (isFloat) dst.putFloat((y / scale - mean) / std) else dst.put(y.toByte())
            } else {
                for (c in intArrayOf(rr, gg, bb)) if (isFloat) dst.putFloat((c / scale - mean) / std) else dst.put(c.toByte())
            }
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════════════════════════
// Audio-only synthetic voice model
// ═══════════════════════════════════════════════════════════════════════════════════════════════

/**
 * Runs a trained synthetic-speech classifier (anti-spoofing model) over the video's sound track. Vigil ships none;
 * install `assets/models/audio_spoof.tflite` or use [importModel]. Until then nothing is scored: a guess from the
 * sound alone, without a trained model, is how a cloned voice gets waved through.
 */
object AudioSpoofModel {
    private const val NAME = "audio_spoof"
    private const val MAX_WINDOWS = 12
    @Volatile private var cached: AvBundle? = null
    @Volatile private var tried = false

    fun isInstalled(ctx: Context) = AvStore.installed(ctx, NAME) || runCatching { ctx.assets.open("models/voice.onnx").close(); true }.getOrDefault(false)

    @Synchronized private fun bundle(ctx: Context): AvBundle? {
        cached?.let { return it }
        if (tried) return null
        tried = true
        return AvStore.load(ctx, NAME)?.takeIf { it.audioIdx >= 0 && it.videoIdx < 0 }?.also { cached = it }
    }

    fun importModel(ctx: Context, uri: Uri): Boolean {
        val ok = AvStore.import(ctx, uri, NAME) { it.audioIdx >= 0 && it.videoIdx < 0 }
        if (ok) synchronized(this) { cached = null; tried = false }
        return ok
    }

    internal fun review(ctx: Context, uri: Uri, hasAudio: Boolean?): VoiceEvidence {
        if (hasAudio == false || uri.scheme != "content") return VoiceEvidence(AvOutcome.NoAudio)
        val pcm = AudioDecode.decodeMono(ctx, uri, 16000, 120) ?: return VoiceEvidence(AvOutcome.NoAudio)
        val listener = RequestListener()
        try {
            // A failed model must not suppress an independently detected coercive request.
            val request = listener.inspect(ctx, pcm)
            val audio = runCatching { classify(ctx, pcm) }.getOrElse { AvOutcome.Failed("Voice analysis unavailable.") }
            return VoiceEvidence(audio, listener.heard, request)
        } finally { listener.clear(); pcm.fill(0f) }
    }

    private fun classify(ctx: Context, samples: FloatArray): AvOutcome {
        if (!AvStore.installed(ctx, NAME)) return runCatching {
            val pcm = samples
            val span = minOf(64000, pcm.size)
            val count = (pcm.size / 64000).coerceIn(1, MAX_WINDOWS)
            val seen = HashSet<Int>()
            val windows = (0 until count).mapNotNull { i ->
                val start = i * (pcm.size - span) / maxOf(count - 1, 1)
                val part = pcm.copyOfRange(start, start + span)
                val score = try {
                    if (!VoiceQuality.usable(part) || !seen.add(part.contentHashCode())) return@mapNotNull null
                    BundledMedia.speech(ctx, part)?.takeIf { it in 0f..1f } ?: return@mapNotNull null
                } finally { part.fill(0f) }
                AvWindow((start + span / 2) / 16L, score)
            }
            if (windows.isEmpty()) AvOutcome.Failed("Insufficient audible speech.") else AvOutcome.Done(windows)
        }.getOrElse { AvOutcome.Failed("Voice analysis unavailable on this device.") }
        val b = bundle(ctx) ?: return AvOutcome.Failed("The installed audio model could not be loaded. It needs one audio input ([1,N] or [1,F,M]) and no video input.")
        return runCatching {
            val rate = b.i("sample_rate", 16000)
            require(rate in 8000..48000)
            val pcm = if (rate == 16000) samples else AudioDecode.resample(samples, samples.size, 16000, rate)
            val span = AvStore.audioSpan(b).coerceAtLeast(rate / 2)
            if (span > pcm.size) return AvOutcome.Failed("This recording is too short for the installed model.")
            val seen = HashSet<Int>()
            val count = (pcm.size / span).coerceIn(1, MAX_WINDOWS)
            val stride = if (count <= 1) 0 else (pcm.size - span).coerceAtLeast(0) / (count - 1)
            val fakeIndex = b.i("fake_index", 1); val output = b.s("output", "fake_prob")
            val windows = ArrayList<AvWindow>()
            for (w in 0 until count) {
                val start = w * stride
                val part = pcm.copyOfRange(start, start + span)
                if (!seen.add(part.contentHashCode()) || !VoiceQuality.usable(AudioDecode.resample(part, span, rate, 16000))) continue
                val audio = AvStore.audioInput(b, pcm, start) ?: continue
                val out = Array(1) { FloatArray(b.interp.getOutputTensor(0).shape().last()) }
                synchronized(b.interp) { b.interp.run(audio, out) }
                windows += AvWindow(((start + span / 2) * 1000L) / rate, AvStore.fakeProb(out[0], fakeIndex, output))
            }
            if (windows.isEmpty()) AvOutcome.Failed("No speech was found in the sound track.") else AvOutcome.Done(windows)
        }.getOrElse { AvOutcome.Failed("The audio check stopped: ${it.message ?: it.javaClass.simpleName}") }
    }

}
