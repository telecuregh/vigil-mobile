package app.vigil.security.voice

import android.annotation.SuppressLint
import android.content.Context
import android.media.AudioDeviceInfo
import android.media.AudioFormat
import android.media.AudioManager
import android.media.AudioRecord
import android.media.MediaRecorder
import android.media.audiofx.AcousticEchoCanceler
import android.media.audiofx.NoiseSuppressor
import app.vigil.security.core.CrashReporter
import kotlin.math.log10
import kotlin.math.sqrt

/**
 * Listens for the person's voice while Vigil is talking, in a conversation they opened. It measures loudness and nothing
 * else: no sound is kept, transcribed or sent. The microphone is released as soon as [stop] returns.
 */
internal class BargeMonitor(private val headset: Boolean, private val onVoice: () -> Unit) {
    @Volatile private var running = false
    private var thread: Thread? = null

    /** False when this phone cannot do it here: on its own speaker it needs an echo canceller. */
    @SuppressLint("MissingPermission")   // the caller checks RECORD_AUDIO
    fun start(): Boolean {
        if (!headset && !runCatching { AcousticEchoCanceler.isAvailable() }.getOrDefault(false)) return false
        val frame = RATE / 50
        var record: AudioRecord? = null
        var aec: AcousticEchoCanceler? = null
        var noise: NoiseSuppressor? = null
        fun release() {
            runCatching { record?.stop() }; runCatching { record?.release() }
            runCatching { aec?.release() }; runCatching { noise?.release() }
        }
        return runCatching {
            val min = AudioRecord.getMinBufferSize(RATE, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT)
            val r = AudioRecord(MediaRecorder.AudioSource.VOICE_COMMUNICATION, RATE, AudioFormat.CHANNEL_IN_MONO,
                AudioFormat.ENCODING_PCM_16BIT, maxOf(min, frame * 8))
            record = r
            check(r.state == AudioRecord.STATE_INITIALIZED)
            aec = if (AcousticEchoCanceler.isAvailable()) AcousticEchoCanceler.create(r.audioSessionId)?.also { it.enabled = true } else null
            check(headset || aec?.enabled == true)
            noise = if (NoiseSuppressor.isAvailable()) NoiseSuppressor.create(r.audioSessionId)?.also { it.enabled = true } else null
            r.startRecording()
            check(r.recordingState == AudioRecord.RECORDSTATE_RECORDING)
            running = true
            thread = Thread({
                val detector = BargeDetector(headset)
                val buffer = ShortArray(frame)
                try {
                    while (running) {
                        val n = r.read(buffer, 0, frame)
                        if (n <= 0) break
                        var sum = 0.0
                        for (i in 0 until n) sum += buffer[i].toDouble() * buffer[i]
                        val db = 20 * log10(maxOf(sqrt(sum / n), 1.0) / 32768.0)
                        if (detector.frame(db)) { if (running) onVoice(); break }
                    }
                } catch (t: Exception) { CrashReporter.recordCaught("BargeMonitor", t) }
                finally { buffer.fill(0); release() }
            }, "vigil-barge").apply { start() }
            true
        }.getOrElse { release(); false }
    }

    fun stop() {
        running = false
        val t = thread ?: return
        thread = null
        if (t !== Thread.currentThread()) runCatching { t.join(300) }
    }

    companion object {
        private const val RATE = 16_000
        private val PRIVATE_OUTPUTS = setOf(AudioDeviceInfo.TYPE_WIRED_HEADSET, AudioDeviceInfo.TYPE_WIRED_HEADPHONES,
            AudioDeviceInfo.TYPE_USB_HEADSET, AudioDeviceInfo.TYPE_BLUETOOTH_A2DP, AudioDeviceInfo.TYPE_BLE_HEADSET)

        /** Sound is going into the ears, so the microphone does not hear Vigil. (A Bluetooth speaker counts too; the echo check covers it.) */
        fun headset(ctx: Context): Boolean = runCatching {
            ctx.getSystemService(AudioManager::class.java).getDevices(AudioManager.GET_DEVICES_OUTPUTS).any { it.type in PRIVATE_OUTPUTS }
        }.getOrDefault(false)
    }
}
