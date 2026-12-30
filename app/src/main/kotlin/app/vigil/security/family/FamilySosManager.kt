package app.vigil.security.family

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.media.MediaRecorder
import android.net.Uri
import android.os.Build
import android.os.CountDownTimer
import android.util.Log
import androidx.core.content.ContextCompat
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import app.vigil.security.edition.Edition
import app.vigil.security.core.Notifier
import app.vigil.security.sos.SosPlace
import app.vigil.security.sos.SosRequest
import app.vigil.security.sos.SosRules
import app.vigil.security.sos.SosSender
import app.vigil.security.sos.SosSource
import app.vigil.security.sos.SosWords
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Enhanced SOS manager for the family safety system.
 *
 * Capabilities:
 * - 3-second countdown before activation (can cancel)
 * - Sends GPS coordinates + battery + address via SMS to all family contacts
 * - Marks location pushes to the Vigil console as reason "sos" when the device is enrolled (see FamilyLocationService)
 * - Switches location service to high-frequency mode (every 10 s)
 * - Optional audio recording during SOS
 * - Optional auto-call to 911
 * - Continuous location streaming until ended: in the app, on the SOS notice, or by itself after 4 hours
 *
 * A new call for help while an SOS runs texts again (at most once a minute). The texts themselves are [SosSender]'s work.
 */
object FamilySosManager {
    private const val TAG = "FamilySOS"

    private val _state = MutableStateFlow(SosState.IDLE)
    val state: StateFlow<SosState> get() = _state

    private val _countdownSeconds = MutableStateFlow(0)
    val countdownSeconds: StateFlow<Int> get() = _countdownSeconds

    private val _isRecording = MutableStateFlow(false)
    val isRecording: StateFlow<Boolean> get() = _isRecording

    private val _sosStartTime = MutableStateFlow(0L)
    val sosStartTime: StateFlow<Long> get() = _sosStartTime

    private val alert = MutableStateFlow(0L)
    private val notes = MutableStateFlow<List<String>>(emptyList())
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    /** What the last SOS actually did (texts sent, waiting or failed, missing permissions, no recipients...). Shown in the UI. */
    val lastResult: StateFlow<String?> = combine(alert, notes, SosSender.results) { id, extra, all ->
        (listOfNotNull(all.firstOrNull { it.alert == id }?.let(SosWords::status)) + extra).joinToString(" ").ifEmpty { null }
    }.stateIn(scope, SharingStarted.Eagerly, null)
    private fun note(text: String) { notes.value += text }

    // ── Persisted SOS options (the dialog switches are real settings, not UI state) ──
    private fun sp(ctx: Context) = ctx.applicationContext.getSharedPreferences("family_sos", Context.MODE_PRIVATE)
    fun autoCall911(ctx: Context): Boolean = Edition.FULL && sp(ctx).getBoolean("auto_call_911", false)
    fun setAutoCall911(ctx: Context, v: Boolean) { sp(ctx).edit().putBoolean("auto_call_911", v).apply() }
    fun recordAudio(ctx: Context): Boolean = Edition.FULL && sp(ctx).getBoolean("record_audio", false)
    fun setRecordAudio(ctx: Context, v: Boolean) { sp(ctx).edit().putBoolean("record_audio", v).apply() }

    private var countdownTimer: CountDownTimer? = null
    private var mediaRecorder: MediaRecorder? = null
    private var recordingFile: File? = null
    private var expiry: Job? = null

    enum class SosState { IDLE, COUNTDOWN, ACTIVE }

    // ── Trigger SOS ─────────────────────────────────────────────────────────────

    /**
     * Start the 3-second countdown. The user can cancel during the countdown.
     * After countdown completes, SOS activates automatically.
     */
    fun startCountdown(ctx: Context, autoCall911: Boolean? = null, recordAudio: Boolean? = null) {
        if (_state.value == SosState.ACTIVE) { activateImmediate(ctx); return }
        if (_state.value != SosState.IDLE) return
        val app = ctx.applicationContext
        val call = autoCall911 ?: autoCall911(app)
        val rec = recordAudio ?: recordAudio(app)
        alert.value = 0L; notes.value = emptyList()
        _state.value = SosState.COUNTDOWN
        _countdownSeconds.value = 3

        countdownTimer = object : CountDownTimer(3000, 1000) {
            override fun onTick(remaining: Long) {
                _countdownSeconds.value = ((remaining + 999) / 1000).toInt()
            }
            override fun onFinish() {
                _countdownSeconds.value = 0
                activateSos(app, call, rec, SosSource.FAMILY, null)
            }
        }.start()

        EventLog.add(EventKind.FAMILY, Severity.HIGH, "SOS countdown started", "3 seconds to cancel")
    }

    /** Cancel the countdown before SOS activates. */
    fun cancelCountdown() {
        if (_state.value != SosState.COUNTDOWN) return
        countdownTimer?.cancel()
        countdownTimer = null
        _state.value = SosState.IDLE
        _countdownSeconds.value = 0
        EventLog.add(EventKind.FAMILY, Severity.INFO, "SOS cancelled during countdown", "")
    }

    /**
     * Immediate activation (skip countdown): watch and crash. Returns the number of the alert in [SosSender.results].
     * While an SOS runs, a new call for help sends the texts again. It never calls 911 a second time.
     */
    @Synchronized
    fun activateImmediate(ctx: Context, autoCall911: Boolean? = null, recordAudio: Boolean? = null, source: SosSource = SosSource.FAMILY, place: SosPlace? = null): Long {
        val app = ctx.applicationContext
        expireIfDue(app)
        val now = System.currentTimeMillis()
        return when (SosRules.onTrigger(_state.value == SosState.ACTIVE, SosSender.results.value.firstOrNull { it.alert == alert.value }, now)) {
            SosRules.Trigger.TOO_SOON -> alert.value
            SosRules.Trigger.AGAIN -> {
                EventLog.add(EventKind.FAMILY, Severity.CRITICAL, "SOS again", "A new call for help came while an SOS was active, so the texts go again.")
                begin(app, now)
                if (Edition.FULL) follow(app)
                text(app, source, place)
            }
            SosRules.Trigger.START -> {
                countdownTimer?.cancel()
                countdownTimer = null
                _countdownSeconds.value = 0
                activateSos(app, autoCall911 ?: autoCall911(app), recordAudio ?: recordAudio(app), source, place)
            }
        }
    }

    /** Deactivate SOS, stop streaming, stop recording. Texts that still wait for signal do not go any more. */
    @Synchronized
    fun deactivate(ctx: Context) {
        if (_state.value == SosState.IDLE) return
        SosSender.stop(ctx, alert.value)
        finish(ctx, true)
    }

    /** "Stop sharing" on the notice ends everything, so the SOS too. The service itself has stopped already. */
    @Synchronized
    internal fun sharingStopped(ctx: Context) {
        if (_state.value != SosState.ACTIVE) return
        SosSender.stop(ctx, alert.value)
        finish(ctx, false)
    }

    /** An SOS nobody ended is over after 4 hours, so location does not go on for days. Waiting texts are not touched by this. */
    @Synchronized
    internal fun expireIfDue(ctx: Context): Boolean {
        if (_state.value != SosState.ACTIVE || !SosRules.ranOut(_sosStartTime.value, System.currentTimeMillis())) return false
        finish(ctx, true)
        Notifier.alert(ctx.applicationContext, "SOS ended by itself", "It was active for 4 hours. Start it again if you still need help.", Severity.HIGH, "sos")
        return true
    }

    /** Android closed Vigil during an SOS and started the location service again: the SOS goes on, with its End button. False when it is over. */
    @Synchronized
    internal fun resume(ctx: Context): Boolean {
        if (_state.value == SosState.ACTIVE) return true
        val now = System.currentTimeMillis()
        val since = sp(ctx).getLong("since", 0L).takeIf { it > 0 } ?: now
        if (SosRules.ranOut(since, now)) { sp(ctx).edit().remove("since").apply(); FamilySharing.sos(ctx, false); return false }
        alert.value = sp(ctx).getLong("alert", 0L)
        begin(ctx.applicationContext, since)
        SosSender.refresh(ctx)
        return true
    }

    private fun begin(ctx: Context, since: Long) {
        _state.value = SosState.ACTIVE
        _sosStartTime.value = since
        if (!Edition.FULL) return
        sp(ctx).edit().putLong("since", since).commit()   // must survive a killed process
        expiry?.cancel()
        expiry = scope.launch { while (!expireIfDue(ctx) && isActive()) delay(5 * 60_000L) }   // the location service looks too, with the screen off
    }

    private fun finish(ctx: Context, service: Boolean) {
        countdownTimer?.cancel()
        countdownTimer = null
        expiry?.cancel()

        // Stop high-frequency location
        if (Edition.FULL && service) FamilyLocationService.exitSosMode(ctx.applicationContext)

        // Stop recording
        stopRecording()

        val startedAt = _sosStartTime.value
        _state.value = SosState.IDLE
        _sosStartTime.value = 0
        _countdownSeconds.value = 0
        sp(ctx).edit().remove("since").apply()
        SosSender.refresh(ctx)

        EventLog.add(EventKind.FAMILY, Severity.INFO, "SOS deactivated",
            if (startedAt > 0) "Duration: ${formatDuration(System.currentTimeMillis() - startedAt)}" else "")
    }

    // ── Core activation ─────────────────────────────────────────────────────────

    @Synchronized
    private fun activateSos(ctx: Context, autoCall911: Boolean, recordAudio: Boolean, source: SosSource, place: SosPlace?): Long {
        begin(ctx, System.currentTimeMillis())
        notes.value = emptyList()

        EventLog.add(EventKind.FAMILY, Severity.CRITICAL, "SOS ACTIVATED", if (Edition.FULL) "Sending alerts to all family contacts" else "Sending SOS texts to your emergency contacts")

        // The Google Play edition has no live map to follow: it texts the person's own SOS contacts once, and is then
        // ready again. There is no screen to end a running SOS there, so it must not stay "active" and ignore the next one.
        if (!Edition.FULL) return text(ctx, source, place).also { _state.value = SosState.IDLE; _sosStartTime.value = 0 }

        // 1. Switch location service to SOS mode (10-second intervals)
        follow(ctx)

        // 2. Send SMS to all family contacts
        val id = text(ctx, source, place)

        // 3. Optional audio recording
        if (recordAudio) {
            startRecording(ctx)
        }

        // 4. Optional auto-call 911
        if (autoCall911) {
            scope.launch {
                delay(1500) // slight delay so SMS goes first
                call911(ctx)
            }
        }
        return id
    }

    private fun follow(ctx: Context) {
        // ACTION_SOS_MODE itself brings the service to the foreground if it is not running yet.
        if (FamilyLocationService.hasLocationPermission(ctx)) FamilyLocationService.enterSosMode(ctx)
        else if (notes.value.none { it == NO_LOCATION }) note(NO_LOCATION)
    }

    private const val NO_LOCATION = "Location permission is off: SOS cannot track or share your position."

    /** The texts: to members who agreed to be contacted, plus the dedicated SOS contacts. */
    private fun text(ctx: Context, source: SosSource, place: SosPlace?): Long = SosSender.start(ctx) {
        val self = if (Edition.FULL) FamilyLocationStore.getSelf() else null
        val members = if (Edition.FULL) FamilyLocationStore.members.value.filter { !it.isSelf && it.phone.isNotBlank() && it.sharingConsent }.map { it.phone } else emptyList()
        SosRequest(source, Prefs.sosMessage, members + Prefs.sosContacts, from = self?.name?.takeIf { it != "Me" } ?: "a Vigil user",
            wantsPlace = Edition.FULL || Prefs.sosShareLocation, battery = Edition.FULL, place = place.takeIf { Edition.FULL || Prefs.sosShareLocation })
    }.also { alert.value = it; sp(ctx).edit().putLong("alert", it).apply() }

    /** The newest place the location service saw. */
    internal fun lastPlace(): SosPlace? = getCurrentSosLocation()?.let { SosPlace(it.latitude, it.longitude, it.timestamp, it.address) }

    // ── Audio recording ─────────────────────────────────────────────────────────

    private fun startRecording(ctx: Context) {
        if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.RECORD_AUDIO)
            != PackageManager.PERMISSION_GRANTED) {
            note("Audio was not recorded: microphone permission is off.")
            return
        }

        try {
            val dir = File(ctx.filesDir, "sos_recordings")
            dir.mkdirs()
            val timestamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
            recordingFile = File(dir, "sos_$timestamp.m4a")

            mediaRecorder = (if (Build.VERSION.SDK_INT >= 31) {
                MediaRecorder(ctx)
            } else {
                @Suppress("DEPRECATION")
                MediaRecorder()
            }).apply {
                setAudioSource(MediaRecorder.AudioSource.MIC)
                setOutputFormat(MediaRecorder.OutputFormat.MPEG_4)
                setAudioEncoder(MediaRecorder.AudioEncoder.AAC)
                setAudioEncodingBitRate(128_000)
                setAudioSamplingRate(44100)
                setOutputFile(recordingFile!!.absolutePath)
                setMaxDuration(3600_000) // 1 hour max
                prepare()
                start()
            }
            _isRecording.value = true
            EventLog.add(EventKind.FAMILY, Severity.INFO, "SOS audio recording started",
                recordingFile!!.name)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start audio recording", e)
            _isRecording.value = false
            note("Audio recording could not start: ${e.message}")
        }
    }

    private fun stopRecording() {
        try {
            mediaRecorder?.apply {
                stop()
                release()
            }
        } catch (e: Exception) {
            Log.w(TAG, "Error stopping recorder", e)
        }
        mediaRecorder = null
        _isRecording.value = false

        recordingFile?.let { file ->
            if (file.exists() && file.length() > 0) {
                EventLog.add(EventKind.FAMILY, Severity.INFO, "SOS audio recording saved",
                    "${file.name} (${file.length() / 1024} KB)")
            }
        }
    }

    /** Get all saved SOS recordings. */
    fun getRecordings(ctx: Context): List<File> {
        val dir = File(ctx.filesDir, "sos_recordings")
        return dir.listFiles()?.sortedByDescending { it.lastModified() } ?: emptyList()
    }

    /** Delete a specific recording. */
    fun deleteRecording(file: File): Boolean = file.delete()

    // ── Call 911 ────────────────────────────────────────────────────────────────

    private fun call911(ctx: Context) {
        val canCall = ContextCompat.checkSelfPermission(ctx, Manifest.permission.CALL_PHONE) == PackageManager.PERMISSION_GRANTED
        try {
            // Without the call permission, open the dialer pre-filled (the user taps call) instead of failing silently.
            val intent = Intent(if (canCall) Intent.ACTION_CALL else Intent.ACTION_DIAL).apply {
                data = Uri.parse("tel:911")
                flags = Intent.FLAG_ACTIVITY_NEW_TASK
            }
            ctx.startActivity(intent)
            EventLog.add(EventKind.FAMILY, Severity.CRITICAL, if (canCall) "SOS auto-call to 911" else "SOS opened dialer for 911", "")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to call 911", e)
            note("Could not start the 911 call: ${e.message}")
        }
    }

    // ── Helpers ──────────────────────────────────────────────────────────────────

    private fun formatDuration(ms: Long): String {
        val sec = ms / 1000
        val min = sec / 60
        val hr = min / 60
        return when {
            hr > 0 -> "${hr}h ${min % 60}m"
            min > 0 -> "${min}m ${sec % 60}s"
            else -> "${sec}s"
        }
    }

    /** Get the current SOS location for display. */
    fun getCurrentSosLocation(): LocationPoint? = if (Edition.FULL) FamilyLocationService.lastLocation.value else null

    /** Check if SOS is currently active. */
    fun isActive(): Boolean = _state.value == SosState.ACTIVE
}
