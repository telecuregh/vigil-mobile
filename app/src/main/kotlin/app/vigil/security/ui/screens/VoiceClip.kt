package app.vigil.security.ui.screens

import android.annotation.SuppressLint
import android.media.AudioFormat
import android.media.AudioRecord
import android.media.MediaRecorder
import kotlin.math.sqrt

/** A short recording for training. It is handed back and kept nowhere. */
internal object VoiceClip {
    @SuppressLint("MissingPermission")   // the caller checks RECORD_AUDIO
    fun record(ms: Int): FloatArray? {
        var r: AudioRecord? = null
        return runCatching {
            r = AudioRecord(MediaRecorder.AudioSource.VOICE_RECOGNITION, 16_000, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT, 64_000)
            val rec = r!!
            check(rec.state == AudioRecord.STATE_INITIALIZED)
            rec.startRecording()
            val all = ShortArray(16 * ms); var at = 0
            while (at < all.size) { val n = rec.read(all, at, minOf(1_600, all.size - at)); check(n > 0); at += n }
            FloatArray(all.size) { all[it] / 32768f }.also { all.fill(0) }
        }.getOrNull().also { runCatching { r?.stop() }; runCatching { r?.release() } }
    }

    /** Nothing in it stands out from the room. */
    fun silent(x: FloatArray): Boolean {
        val parts = (0..x.size - 1_600 step 1_600).map { i -> var s = 0.0; for (k in i until i + 1_600) s += x[k] * x[k]; sqrt(s / 1_600) }.sorted()
        return parts.isEmpty() || parts.last() < 4e-4 || parts.last() < 2.5 * (parts[parts.size / 4] + 1e-6)
    }
}
