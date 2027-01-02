package app.vigil.security.deepfake

import app.vigil.security.deepfakeshield.RequestListener
import app.vigil.security.deepfakeshield.VoiceQuality
import android.Manifest
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.media.*
import android.os.Build
import android.os.IBinder
import android.os.SystemClock
import androidx.core.content.ContextCompat
import app.vigil.security.core.*
import app.vigil.security.deepfakeshield.BundledMedia
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import java.util.concurrent.atomic.AtomicBoolean

internal class VoiceWindowGate {
    private var consecutive = 0
    fun observe(score: Float?): Boolean {
        consecutive = if (score != null && score in 0.90f..1f) consecutive + 1 else 0
        return consecutive == 3
    }
}

/** One explicit, time-limited microphone session. Never starts from a phone-state broadcast. */
class CallAudioService : Service() {
    private val running = AtomicBoolean()
    private var worker: Thread? = null

    override fun onBind(intent: Intent?): IBinder? = null
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (!running.compareAndSet(false, true)) return START_NOT_STICKY
        try {
            val notice = Notifier.serviceNotification(this, "ShieldLark voice check", "Speakerphone microphone active for up to 60 seconds. No audio saved.")
            if (Build.VERSION.SDK_INT >= 30) startForeground(app.vigil.security.core.NoticeIds.CALL_AUDIO, notice, ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE)
            else startForeground(app.vigil.security.core.NoticeIds.CALL_AUDIO, notice)
            state.value = LiveState(true, "Waiting for audible speech…")
            worker = Thread { analyze() }.also { it.start() }
        } catch (_: Exception) {
            state.value = LiveState(false, "Android did not allow microphone access.")
            app.vigil.security.core.ForegroundStart.satisfy(this, app.vigil.security.core.NoticeIds.CALL_AUDIO) { Notifier.serviceNotification(this, "ShieldLark voice check", "Android did not allow microphone access.") }
            stopSelf()
        }
        return START_NOT_STICKY
    }

    private fun analyze() {
        val samples = ShortArray(64000)
        val pcm = FloatArray(samples.size)
        var recorder: AudioRecord? = null
        var status = "Voice check ended. No speaker identity was verified."
        val gate = VoiceWindowGate()
        val listener = RequestListener()
        val seen = HashSet<Int>()
        try {
            if (!speakerCall(this)) { status = NEED_CALL; return }
            if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
                status = "Microphone permission is required."
                return
            }
            val min = AudioRecord.getMinBufferSize(16000, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT)
            require(min > 0)
            val rec = AudioRecord(MediaRecorder.AudioSource.VOICE_COMMUNICATION, 16000,
                AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT, maxOf(min, 64000))
            recorder = rec
            rec.startRecording()
            val end = SystemClock.elapsedRealtime() + 60000
            val meter = VoiceLevelMeter()
            fun publish(change: (LiveState) -> LiveState) {
                state.update { if (running.get() && it.active) change(it) else it }
            }
            publish { it.copy(endsAt = end) }
            var windows = 0
            var offset = 0
            while (running.get() && SystemClock.elapsedRealtime() < end && speakerCall(this)) {
                val count = rec.read(samples, offset, samples.size - offset, AudioRecord.READ_NON_BLOCKING)
                check(count >= 0)
                meter.feed(samples, offset, count)?.let { levels ->
                    publish { it.copy(levels = levels) }
                }
                offset += count
                if (offset < samples.size) { Thread.sleep(40); continue }
                offset = 0
                for (i in pcm.indices) pcm[i] = samples[i] / 32768f
                val usable = VoiceQuality.usable(pcm) && seen.add(pcm.contentHashCode())
                val reason = if (usable) listener.inspect(this, pcm) else null
                if (!running.get() || !speakerCall(this)) break
                if (reason != null) {
                    status = "$reason. Don’t send money or codes. Call back on a saved number."
                    EventLog.add(EventKind.CALL, Severity.HIGH, "Possible family impersonation", status,
                        tags = listOf("call-words", "impersonation"))
                    Notifier.alert(this, "Pause before sending anything", status, Severity.HIGH, route = "deepfake")
                    return
                }
                val score = if (usable) BundledMedia.speech(this, pcm) else null
                if (!running.get() || !speakerCall(this)) break
                if (score != null) windows++
                if (gate.observe(score)) {
                    status = "Possible synthetic speech. Hang up and call back using a saved number."
                    EventLog.add(EventKind.DEEPFAKE, Severity.HIGH, "Possible synthetic speech", status,
                        score = score ?: 0f, tags = listOf("ai", "voice"))
                    Notifier.alert(this, "Check the caller independently", status, Severity.HIGH, route = "deepfake")
                    return
                }
                publish { it.copy(message = if (score == null) "No fresh, clear speech. Android may restrict call audio."
                    else "$windows windows checked. This cannot verify who is speaking.") }
            }
            if (!listener.heard) status += " Words could not be assessed."
            if (windows == 0 && !listener.heard) status = "No usable audio. The caller could not be checked."
        } catch (_: InterruptedException) {
            status = "Voice check stopped."
        } catch (_: Throwable) {
            status = "Voice check unavailable. No conclusion."
        } finally {
            runCatching { recorder?.stop() }
            recorder?.release()
            listener.clear(); samples.fill(0); pcm.fill(0f)
            if (running.getAndSet(false)) { state.value = LiveState(false, status); stopSelf() }
        }
    }

    override fun onDestroy() {
        if (running.getAndSet(false)) state.value = LiveState(false, "Voice check stopped.")
        worker?.interrupt()
        super.onDestroy()
    }

    data class LiveState(
        val active: Boolean = false,
        val message: String = "",
        val endsAt: Long = 0L,
        val levels: List<Float> = emptyList()
    )
    companion object {
        private const val NEED_CALL = "Start a call and switch to speakerphone first."
        val state = MutableStateFlow(LiveState())
        private fun speakerCall(ctx: Context): Boolean = runCatching { speakerRoute(ctx) }.getOrDefault(false)

        internal fun readyForPermission(ctx: Context): Boolean {
            if (state.value.active) return false
            val reason = when {
                !speakerCall(ctx) -> NEED_CALL
                CallWordsService.state.value.active -> "The scam talk check is using the microphone. Stop it first."
                else -> return true
            }
            state.update { if (it.active) it else LiveState(message = reason) }
            return false
        }
        private fun speakerRoute(ctx: Context): Boolean {
            val am = ctx.getSystemService(AudioManager::class.java) ?: return false
            if (am.mode != AudioManager.MODE_IN_CALL && am.mode != AudioManager.MODE_IN_COMMUNICATION) return false
            return if (Build.VERSION.SDK_INT >= 31) am.communicationDevice?.type == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER
            else @Suppress("DEPRECATION") am.isSpeakerphoneOn
        }
        fun start(ctx: Context) {
            if (!readyForPermission(ctx)) return
            if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
                state.value = LiveState(false, "Microphone permission is required."); return
            }
            runCatching { ContextCompat.startForegroundService(ctx, Intent(ctx, CallAudioService::class.java)) }
                .onFailure { state.value = LiveState(false, "Android refused the voice check.") }
        }
        fun stop(ctx: Context) { ctx.stopService(Intent(ctx, CallAudioService::class.java)) }
    }
}
