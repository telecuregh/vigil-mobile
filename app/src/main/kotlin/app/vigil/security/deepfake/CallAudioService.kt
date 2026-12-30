package app.vigil.security.deepfake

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
            val notice = Notifier.serviceNotification(this, "Vigil voice check", "Speakerphone microphone active for up to 60 seconds. No audio saved.")
            if (Build.VERSION.SDK_INT >= 30) startForeground(app.vigil.security.core.NoticeIds.CALL_AUDIO, notice, ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE)
            else startForeground(app.vigil.security.core.NoticeIds.CALL_AUDIO, notice)
            state.value = LiveState(true, "Waiting for audible speech…")
            worker = Thread { analyze() }.also { it.start() }
        } catch (_: Exception) {
            state.value = LiveState(false, "Android did not allow microphone access.")
            app.vigil.security.core.ForegroundStart.satisfy(this, app.vigil.security.core.NoticeIds.CALL_AUDIO) { Notifier.serviceNotification(this, "Vigil voice check", "Android did not allow microphone access.") }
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
            var windows = 0
            var offset = 0
            while (running.get() && SystemClock.elapsedRealtime() < end && speakerCall(this)) {
                val count = rec.read(samples, offset, samples.size - offset, AudioRecord.READ_NON_BLOCKING)
                check(count >= 0)
                offset += count
                if (offset < samples.size) { Thread.sleep(40); continue }
                offset = 0
                for (i in pcm.indices) pcm[i] = samples[i] / 32768f
                val score = BundledMedia.speech(this, pcm)
                if (!running.get() || !speakerCall(this)) break
                if (score != null) windows++
                if (gate.observe(score)) {
                    status = "Possible synthetic speech. Hang up and call back using a saved number."
                    EventLog.add(EventKind.DEEPFAKE, Severity.HIGH, "Possible synthetic speech", status,
                        score = score ?: 0f, tags = listOf("ai", "voice"))
                    Notifier.alert(this, "Check the caller independently", status, Severity.HIGH, route = "deepfake")
                    return
                }
                state.value = LiveState(true, if (score == null) "No audible signal. Android may restrict call audio."
                    else "$windows windows checked. This cannot verify who is speaking.")
            }
            if (windows == 0) status = "No usable audio. The caller could not be checked."
        } catch (_: InterruptedException) {
            status = "Voice check stopped."
        } catch (_: Throwable) {
            status = "Voice check unavailable. No conclusion."
        } finally {
            runCatching { recorder?.stop() }
            recorder?.release()
            samples.fill(0); pcm.fill(0f)
            if (running.getAndSet(false)) { state.value = LiveState(false, status); stopSelf() }
        }
    }

    override fun onDestroy() {
        if (running.getAndSet(false)) state.value = LiveState(false, "Voice check stopped.")
        worker?.interrupt()
        super.onDestroy()
    }

    data class LiveState(val active: Boolean = false, val message: String = "")
    companion object {
        private const val NEED_CALL = "Start a call and switch to speakerphone first."
        val state = MutableStateFlow(LiveState())
        private fun speakerCall(ctx: Context): Boolean {
            val am = ctx.getSystemService(AudioManager::class.java) ?: return false
            if (am.mode != AudioManager.MODE_IN_CALL && am.mode != AudioManager.MODE_IN_COMMUNICATION) return false
            return if (Build.VERSION.SDK_INT >= 31) am.communicationDevice?.type == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER
            else @Suppress("DEPRECATION") am.isSpeakerphoneOn
        }
        fun start(ctx: Context) {
            if (!speakerCall(ctx)) { state.value = LiveState(false, NEED_CALL); return }
            if (CallWordsService.state.value.active) { state.value = LiveState(false, "The scam talk check is using the microphone. Stop it first."); return }
            if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
                state.value = LiveState(false, "Microphone permission is required."); return
            }
            runCatching { ContextCompat.startForegroundService(ctx, Intent(ctx, CallAudioService::class.java)) }
                .onFailure { state.value = LiveState(false, "Android refused the voice check.") }
        }
        fun stop(ctx: Context) { ctx.stopService(Intent(ctx, CallAudioService::class.java)) }
    }
}
