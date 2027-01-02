package app.vigil.security.behavioral

import app.vigil.security.i18n.tr
import android.Manifest
import android.app.KeyguardManager
import android.content.Context
import android.content.pm.PackageManager
import android.content.SharedPreferences
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import app.vigil.security.VigilApp
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CaptureRequest
import android.location.Location
import android.media.ImageReader
import android.graphics.ImageFormat
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.os.SystemClock
import android.util.Size
import androidx.core.content.ContextCompat
import app.vigil.security.sos.SosRequest
import app.vigil.security.sos.SosSender
import app.vigil.security.sos.SosSource
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.core.KeystoreCrypto
import app.vigil.security.core.Notifier
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Manages the 3-tier trust response system.
 *
 * Observes [BehavioralEngine.bestMatch] and triggers the appropriate protective
 * actions based on how long the trust score has been low.
 *
 *  Tier 1 — Soft Shield  (instant, trust < 0.4)
 *  Tier 2 — Challenge    (after [challengeDelaySec])
 *  Tier 3 — Lockdown     (after [lockdownDelaySec] or 3 failed challenges)
 *
 * Never performs automatic data wipe.  Wipe is always a manual action from the
 * admin console or the owner directly.
 */
object TrustManager {

    /* ── Configuration ─────────────────────────────────────────────────────── */

    private const val TRUST_THRESHOLD = 0.40f       // below this → Soft Shield
    private const val TRUSTED_THRESHOLD = 0.55f      // above this → identified user
    private const val POLL_MS = 2_000L
    private const val STALE_VERDICT_MS = 90_000L
    /** Unfamiliar windows in a row (each with real touches or typing) before Vigil acts. One odd window is normal:
     *  walking, one-handed use or a new app all change how you type. */
    private const val UNKNOWN_WINDOWS_TO_ACT = 3
    @Volatile private var unknownStreak = 0
    @Volatile private var lastCountedEval = 0L
    private const val COOLDOWN_MS = 5 * 60_000L      // 5 min cooldown after re-verify
    private const val CAPTURE_KEYSTORE = "vigil_capture_key"

    var challengeDelaySec: Int = 30    // Tier 2 delay (configurable in UI)
    var lockdownDelaySec: Int = 120    // Tier 3 delay
    var maxChallengeAttempts: Int = 3

    /* ── Feature toggles (user configurable) ───────────────────────────────── */

    var tier1HideNotifications = true
    var tier1LockVault = true
    var tier1HideSensitiveApps = true
    var tier1SilentCapture = app.vigil.security.edition.Edition.FULL   // Google Play edition: only after the person switches it on
    var tier3AlertFamily = true
    var tier3TrackLocation = true
    var tier3CameraCapture = app.vigil.security.edition.Edition.FULL

    /* ── State ─────────────────────────────────────────────────────────────── */

    enum class TrustState { TRUSTED, SOFT_SHIELD, CHALLENGE_PENDING, CHALLENGE_SHOWN, LOCKDOWN, GUEST_MODE, DISABLED }

    private val _state = MutableStateFlow(TrustState.DISABLED)
    val state: StateFlow<TrustState> get() = _state

    private val _currentProfileName = MutableStateFlow("")
    val currentProfileName: StateFlow<String> get() = _currentProfileName

    private val _challengeFailCount = MutableStateFlow(0)
    val challengeFailCount: StateFlow<Int> get() = _challengeFailCount

    data class TrustEvent(val timestamp: Long, val state: TrustState, val profileName: String, val score: Float)
    private val _history = MutableStateFlow<List<TrustEvent>>(emptyList())
    val history: StateFlow<List<TrustEvent>> get() = _history

    // Show challenge callback — set by the UI layer
    var onShowChallenge: (() -> Unit)? = null
    var onDismissChallenge: (() -> Unit)? = null

    private var appCtx: Context? = null
    private val ctx: Context get() = appCtx ?: VigilApp.instance.applicationContext.also { appCtx = it }
    private var prefs: SharedPreferences? = null
    private val scope = CoroutineScope(Dispatchers.Default + SupervisorJob())
    private val mainHandler = Handler(Looper.getMainLooper())
    private var monitorJob: Job? = null
    @Volatile private var lowTrustSince = 0L              // elapsedRealtime when trust first dropped
    @Volatile private var cooldownUntil = 0L              // elapsedRealtime when cooldown expires
    @Volatile private var guestModeUntil = 0L             // elapsedRealtime when guest mode expires
    @Volatile private var failedAttempts = 0
    private var captureDir: File? = null
    /** Tier whose one-time actions have already run: 0 none, 1 soft shield, 2 challenge, 3 lockdown. */
    @Volatile private var activeTier = 0

    /* ── Lifecycle ─────────────────────────────────────────────────────────── */

    @Synchronized
    fun init(context: Context) {
        if (appCtx != null) return
        appCtx = context.applicationContext
        captureDir = File(ctx.filesDir, "behavioral/captures").also { it.mkdirs() }
        loadSettings()
    }

    @Synchronized
    fun startMonitoring() {
        if (appCtx == null) init(VigilApp.instance)
        if (monitorJob?.isActive == true) return
        _state.value = TrustState.TRUSTED
        monitorJob = scope.launch {
            while (isActive) {
                try { tick() } catch (e: CancellationException) { throw e } catch (_: Exception) {}
                delay(POLL_MS)
            }
        }
    }

    @Synchronized
    fun stopMonitoring() {
        monitorJob?.cancel(); monitorJob = null
        activeTier = 0
        lowTrustSince = 0
        _state.value = TrustState.DISABLED
        _currentProfileName.value = ""
    }

    /**
     * The "Verify it's you" challenge: the owner proves identity with the phone's biometrics or screen lock.
     * Success clears the alert and starts a 5 minute cooldown; failure counts toward lockdown.
     */
    fun verifyOwner(activity: FragmentActivity) {
        val allowed = BiometricManager.Authenticators.BIOMETRIC_WEAK or BiometricManager.Authenticators.DEVICE_CREDENTIAL
        if (BiometricManager.from(activity).canAuthenticate(allowed) != BiometricManager.BIOMETRIC_SUCCESS) {
            EventLog.add(EventKind.BEHAVIORAL, Severity.MEDIUM, "CBA: Challenge could not run", "No screen lock or biometric is set up on this phone")
            return
        }
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) { onChallengeSuccess() }
            override fun onAuthenticationFailed() { onChallengeFailed() }
            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                // Cancelling is not a failed attempt; a lockout or hardware error is.
                if (errorCode != BiometricPrompt.ERROR_USER_CANCELED && errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON &&
                    errorCode != BiometricPrompt.ERROR_CANCELED) onChallengeFailed()
            }
        }
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(tr("Verify it's you"))
            .setSubtitle(tr("ShieldLark noticed unfamiliar touch or typing behavior"))
            .setAllowedAuthenticators(allowed)
            .build()
        BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), callback).authenticate(info)
    }

    /* ── Core tick ─────────────────────────────────────────────────────────── */

    private fun tick() {
        val now = SystemClock.elapsedRealtime()

        // Guest mode active?
        if (guestModeUntil > 0 && now < guestModeUntil) {
            activeTier = 0
            clearTrustedProfileRestrictions()
            transition(TrustState.GUEST_MODE, "Guest", 1f)
            return
        } else if (guestModeUntil > 0) {
            guestModeUntil = 0 // expired
        }

        // Cooldown after owner re-verified?
        if (cooldownUntil > 0 && now < cooldownUntil) {
            activeTier = 0
            transition(TrustState.TRUSTED, "Owner (cooldown)", 1f)
            return
        }

        val match = BehavioralEngine.bestMatch.value

        // The engine only produces a verdict when the user actually touches or types. If the last verdict is old, the
        // phone is idle: pause the escalation clock instead of letting a stale "unknown" slide into lockdown.
        val stale = System.currentTimeMillis() - BehavioralEngine.lastEvalMs.value > STALE_VERDICT_MS
        if (stale && match.state == BehavioralEngine.MatchState.UNKNOWN) {
            if (lowTrustSince != 0L) lowTrustSince += POLL_MS
            return
        }

        when (match.state) {
            BehavioralEngine.MatchState.OWNER -> {
                unknownStreak = 0
                lowTrustSince = 0
                failedAttempts = 0
                activeTier = 0
                clearTrustedProfileRestrictions()
                val name = ProfileStore.getProfile(match.profileId)?.name ?: "Owner"
                transition(TrustState.TRUSTED, name, match.score)
            }

            BehavioralEngine.MatchState.TRUSTED -> {
                unknownStreak = 0
                lowTrustSince = 0
                failedAttempts = 0
                activeTier = 0
                val name = ProfileStore.getProfile(match.profileId)?.name ?: "Trusted"
                transition(TrustState.TRUSTED, name, match.score)
                applyTrustedProfileRestrictions(match.profileId)
            }

            BehavioralEngine.MatchState.LEARNING -> {
                // During learning there is no reliable profile yet, so nothing can be judged
                unknownStreak = 0
                lowTrustSince = 0
                activeTier = 0
                transition(TrustState.TRUSTED, "Learning", match.score)
            }

            BehavioralEngine.MatchState.UNKNOWN -> {
                // Count each new unfamiliar window once; act only after several in a row (one odd window is normal use).
                val evalAt = BehavioralEngine.lastEvalMs.value
                if (evalAt != lastCountedEval) { lastCountedEval = evalAt; unknownStreak++ }
                if (unknownStreak < UNKNOWN_WINDOWS_TO_ACT && activeTier == 0) return
                if (lowTrustSince == 0L) lowTrustSince = now

                val lowDuration = now - lowTrustSince

                when {
                    failedAttempts >= maxChallengeAttempts || lowDuration >= lockdownDelaySec * 1000L -> {
                        // Tier 3: Lockdown (actions run once, on entry)
                        transition(TrustState.LOCKDOWN, "Unknown", match.score)
                        if (activeTier < 3) { activeTier = 3; executeTier3() }
                    }
                    lowDuration >= challengeDelaySec * 1000L -> {
                        // Tier 2: Challenge (once, on entry)
                        if (activeTier < 2) {
                            activeTier = 2
                            transition(TrustState.CHALLENGE_PENDING, "Unknown", match.score)
                            executeTier2()
                        }
                    }
                    else -> {
                        // Tier 1: Soft Shield (once, on entry)
                        transition(TrustState.SOFT_SHIELD, "Unknown", match.score)
                        if (activeTier < 1) { activeTier = 1; executeTier1() }
                    }
                }
            }
        }
    }

    /* ── Tier actions ──────────────────────────────────────────────────────── */

    private fun executeTier1() {
        if (tier1LockVault) {
            try { app.vigil.security.vault.VaultStore.lock() } catch (_: Exception) {}
        }
        if (tier1SilentCapture && _state.value == TrustState.SOFT_SHIELD) {
            captureFrontCamera()
        }
        // Notification hiding and sensitive app hiding are handled by the UI
        // layer observing [state] — those require system APIs that must run
        // on the main thread with the right service context.
        EventLog.add(EventKind.BEHAVIORAL, Severity.LOW, "CBA: Soft Shield activated", "Trust score below threshold")
    }

    private fun executeTier2() {
        _state.value = TrustState.CHALLENGE_SHOWN
        mainHandler.post { onShowChallenge?.invoke() }
        runCatching {
            Notifier.alert(ctx, "Verify it's you",
                "ShieldLark does not recognize how this phone is being used. Open ShieldLark and verify with your fingerprint or screen lock.",
                VigilApp.CH_BEHAVIORAL, Severity.MEDIUM, "behavioral")
        }
        EventLog.add(EventKind.BEHAVIORAL, Severity.MEDIUM, "CBA: Security challenge shown", "Unknown user detected for ${challengeDelaySec}s")
    }

    private fun executeTier3() {
        // The Google Play edition sends no text by itself except the crash SOS the person set up.
        val alert = app.vigil.security.edition.Edition.FULL && tier3AlertFamily
        val sent = if (app.vigil.security.edition.Edition.FULL && alert) sendFamilyAlert() else 0
        if (tier3CameraCapture) {
            captureFrontCamera()
        }
        EventLog.add(EventKind.BEHAVIORAL, Severity.HIGH, "CBA: Lockdown activated", "Unknown user, $failedAttempts failed challenges, texting $sent family contact(s)")
        val familyText = when {
            !app.vigil.security.edition.Edition.FULL -> ""
            !tier3AlertFamily -> "Family alerts are turned off."
            sent > 0 -> "ShieldLark is texting $sent family contact(s)."
            else -> "No family alert could be sent (no emergency contacts, or SMS permission is missing)."
        }
        Notifier.alert(ctx, "Security Lockdown", "An unrecognized user is using this device. $familyText",
            VigilApp.CH_BEHAVIORAL, Severity.HIGH, "behavioral")
    }

    /* ── Challenge responses ───────────────────────────────────────────────── */

    /** Called when the owner successfully verifies via PIN/biometric. */
    fun onChallengeSuccess() {
        clearTrustedProfileRestrictions()
        failedAttempts = 0
        _challengeFailCount.value = 0
        activeTier = 0
        lowTrustSince = 0
        cooldownUntil = SystemClock.elapsedRealtime() + COOLDOWN_MS
        _state.value = TrustState.TRUSTED
        _currentProfileName.value = "Owner"
        mainHandler.post { onDismissChallenge?.invoke() }
        EventLog.add(EventKind.BEHAVIORAL, Severity.INFO, "CBA: Owner verified via challenge", "Cooldown active for 5 min")
    }

    /** Called when the challenge is failed. */
    fun onChallengeFailed() {
        failedAttempts++
        _challengeFailCount.value = failedAttempts
        EventLog.add(EventKind.BEHAVIORAL, Severity.MEDIUM, "CBA: Challenge failed", "Attempt $failedAttempts of $maxChallengeAttempts")
        if (failedAttempts >= maxChallengeAttempts) {
            mainHandler.post { onDismissChallenge?.invoke() }
            // tick() will detect this and trigger Tier 3
        }
    }

    /** Called when the user wants to register the current unknown user as trusted. */
    fun onRegisterAsTrusted(name: String, restrictions: ProfileRestrictions) {
        ProfileStore.createProfile(name, ProfileType.TRUSTED, restrictions)
        onChallengeSuccess()
        EventLog.add(EventKind.BEHAVIORAL, Severity.INFO, "CBA: New trusted profile created", "Name: $name")
    }

    /* ── Guest mode ────────────────────────────────────────────────────────── */

    /** Owner can temporarily disable CBA for a fixed duration. */
    fun enableGuestMode(durationMinutes: Int) {
        guestModeUntil = SystemClock.elapsedRealtime() + durationMinutes * 60_000L
        _state.value = TrustState.GUEST_MODE
        _currentProfileName.value = "Guest (${durationMinutes}m)"
        EventLog.add(EventKind.BEHAVIORAL, Severity.INFO, "CBA: Guest mode enabled", "${durationMinutes} minutes")
    }

    fun cancelGuestMode() {
        guestModeUntil = 0
    }

    fun guestModeRemainingMinutes(): Int {
        val remaining = guestModeUntil - SystemClock.elapsedRealtime()
        return if (remaining > 0) (remaining / 60_000).toInt() + 1 else 0
    }

    /* ── Trusted profile restrictions ──────────────────────────────────────── */

    /** Who is using the phone right now when it's a trusted person (not the owner), with what they may do. Null for the owner. */
    data class ActiveRestrictions(val name: String, val canAccessVault: Boolean, val canAccessSettings: Boolean, val contentFilter: Boolean)
    private val _restrictions = MutableStateFlow<ActiveRestrictions?>(null)
    val restrictions: StateFlow<ActiveRestrictions?> = _restrictions

    /** Applies a trusted person's limits the moment they are recognized: vault locked, Vigil's settings closed, website filter on. */
    private fun applyTrustedProfileRestrictions(profileId: String) {
        val profile = ProfileStore.getProfile(profileId) ?: return
        val r = ActiveRestrictions(profile.name, profile.canAccessVault, profile.canAccessSettings, profile.contentFilterEnabled)
        if (_restrictions.value == r) return
        _restrictions.value = r
        if (!r.canAccessVault) runCatching { app.vigil.security.vault.VaultStore.lock() }
        app.vigil.security.parental.ContentFilter.profileOverride = r.contentFilter
        EventLog.add(EventKind.BEHAVIORAL, Severity.INFO, "Trusted user recognized: ${profile.name}",
            listOfNotNull(if (!r.canAccessVault) "vault locked" else null, if (!r.canAccessSettings) "settings closed" else null, if (r.contentFilter) "website filter on" else null).joinToString(", ").ifBlank { "no limits" })
    }

    /** The owner is back (recognized, verified, or guest mode): lift every trusted-user limit. */
    private fun clearTrustedProfileRestrictions() {
        if (_restrictions.value == null) return
        _restrictions.value = null
        app.vigil.security.parental.ContentFilter.profileOverride = false
    }

    /* ── Front camera capture ──────────────────────────────────────────────── */

    private var lastCaptureMs = 0L

    private fun captureFrontCamera() {
        val now = SystemClock.elapsedRealtime()
        if (now - lastCaptureMs < 30_000) return // max once per 30s
        if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) return

        val cameraManager = ctx.getSystemService(Context.CAMERA_SERVICE) as? CameraManager ?: return
        val frontId: String
        val size: Size
        var sensorDegrees = 270
        try {
            frontId = cameraManager.cameraIdList.firstOrNull { id ->
                cameraManager.getCameraCharacteristics(id).get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_FRONT
            } ?: return
            val map = cameraManager.getCameraCharacteristics(frontId).get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP) ?: return
            // Big enough to recognize a face (about 640x480), not a full-size photo.
            val sizes = map.getOutputSizes(ImageFormat.JPEG)?.toList().orEmpty()
            size = sizes.filter { it.width * it.height >= 640 * 480 }.minByOrNull { it.width * it.height } ?: sizes.maxByOrNull { it.width * it.height } ?: Size(640, 480)
            sensorDegrees = cameraManager.getCameraCharacteristics(frontId).get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 270
        } catch (_: Exception) { return }
        lastCaptureMs = now

        // Everything below is torn down exactly once, whichever callback fires first (or the 10 s watchdog).
        val cameraThread = HandlerThread("CBACapture").also { it.start() }
        val cameraHandler = Handler(cameraThread.looper)
        val imageReader = ImageReader.newInstance(size.width, size.height, ImageFormat.JPEG, 1)
        var device: CameraDevice? = null
        var finished = false
        fun cleanup() {
            synchronized(this) {
                if (finished) return
                finished = true
            }
            try { device?.close() } catch (_: Exception) {}
            try { imageReader.close() } catch (_: Exception) {}
            cameraThread.quitSafely()
        }
        cameraHandler.postDelayed({ cleanup() }, 10_000)

        var exposureStart = 0L
        var session: CameraCaptureSession? = null
        try {
            imageReader.setOnImageAvailableListener({ reader ->
                val image = try { reader.acquireLatestImage() } catch (_: Exception) { null } ?: return@setOnImageAvailableListener
                // The first frames are dark while auto-exposure adjusts: let it settle for about a second.
                if (SystemClock.elapsedRealtime() - exposureStart < 900) { image.close(); return@setOnImageAvailableListener }
                runCatching { session?.stopRepeating() }
                try {
                    val buffer = image.planes[0].buffer
                    val bytes = ByteArray(buffer.remaining())
                    buffer.get(bytes)

                    // Encrypt and save
                    val ts = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
                    val encrypted = KeystoreCrypto.seal(CAPTURE_KEYSTORE, bytes)
                    File(captureDir, "capture_$ts.enc").writeBytes(encrypted)
                } catch (_: Exception) {
                } finally {
                    image.close()
                    cleanup()
                }
            }, cameraHandler)

            @Suppress("MissingPermission")
            cameraManager.openCamera(frontId, object : CameraDevice.StateCallback() {
                override fun onOpened(camera: CameraDevice) {
                    device = camera
                    try {
                        val captureBuilder = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW)
                        captureBuilder.addTarget(imageReader.surface)
                        captureBuilder.set(CaptureRequest.CONTROL_MODE, CaptureRequest.CONTROL_MODE_AUTO)
                        captureBuilder.set(CaptureRequest.JPEG_ORIENTATION, sensorDegrees)   // upright when the phone is held normally

                        @Suppress("DEPRECATION")
                        camera.createCaptureSession(listOf(imageReader.surface), object : CameraCaptureSession.StateCallback() {
                            override fun onConfigured(s: CameraCaptureSession) {
                                session = s; exposureStart = SystemClock.elapsedRealtime()
                                try { s.setRepeatingRequest(captureBuilder.build(), null, cameraHandler) } catch (_: Exception) { cleanup() }
                            }
                            override fun onConfigureFailed(session: CameraCaptureSession) { cleanup() }
                        }, cameraHandler)
                    } catch (_: Exception) {
                        cleanup()
                    }
                }
                override fun onDisconnected(camera: CameraDevice) { device = camera; cleanup() }
                override fun onError(camera: CameraDevice, error: Int) { device = camera; cleanup() }
            }, cameraHandler)
        } catch (_: Exception) {
            cleanup()
        }
    }

    /* ── Family alert ──────────────────────────────────────────────────────── */

    private var lastAlertMs = 0L

    /** Texts every emergency contact. Returns how many are being texted; the log says later whether the texts left. */
    private fun sendFamilyAlert(): Int {
        val now = SystemClock.elapsedRealtime()
        if (now - lastAlertMs < 60_000) return 0 // max once per minute
        val contacts = Prefs.sosContacts
        if (contacts.isEmpty()) return 0
        if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.SEND_SMS) != PackageManager.PERMISSION_GRANTED) {
            EventLog.add(EventKind.BEHAVIORAL, Severity.MEDIUM, "CBA: Family alert not sent", "SMS permission is not granted")
            return 0
        }
        lastAlertMs = now

        SosSender.start(ctx) { SosRequest(SosSource.STRANGER, "[ShieldLark Security Alert] An unrecognized person is using this device.", contacts) }
        return contacts.size
    }

    /* ── State transitions ─────────────────────────────────────────────────── */

    private fun transition(newState: TrustState, profileName: String, score: Float) {
        val oldState = _state.value
        _state.value = newState
        _currentProfileName.value = profileName

        if (oldState != newState) {
            val event = TrustEvent(System.currentTimeMillis(), newState, profileName, score)
            val hist = _history.value.toMutableList()
            hist.add(event)
            // Keep last 500 events
            while (hist.size > 500) hist.removeAt(0)
            _history.value = hist
        }
    }

    /* ── Encrypted capture management ──────────────────────────────────────── */

    /** Returns list of encrypted capture file names (most recent first). */
    fun listCaptures(): List<String> {
        return captureDir?.listFiles { _, name -> name.endsWith(".enc") }
            ?.sortedByDescending { it.lastModified() }
            ?.map { it.name } ?: emptyList()
    }

    /** Decrypts and returns the JPEG bytes for a capture. */
    fun readCapture(filename: String): ByteArray? {
        val file = File(captureDir, filename)
        if (!file.exists()) return null
        return try { KeystoreCrypto.open(CAPTURE_KEYSTORE, file.readBytes()) } catch (_: Exception) { null }
    }

    fun deleteCapture(filename: String) {
        File(captureDir, filename).delete()
    }

    fun deleteAllCaptures() {
        captureDir?.listFiles()?.forEach { it.delete() }
    }

    /* ── Settings persistence ──────────────────────────────────────────────── */

    private fun loadSettings() {
        val p = ctx.getSharedPreferences("vigil_behavioral_trust", Context.MODE_PRIVATE)
        prefs = p
        challengeDelaySec = p.getInt("challenge_delay", challengeDelaySec)
        lockdownDelaySec = p.getInt("lockdown_delay", lockdownDelaySec)
        maxChallengeAttempts = p.getInt("max_attempts", maxChallengeAttempts)
        tier1HideNotifications = p.getBoolean("t1_hide_notif", tier1HideNotifications)
        tier1LockVault = p.getBoolean("t1_lock_vault", tier1LockVault)
        tier1HideSensitiveApps = p.getBoolean("t1_hide_apps", tier1HideSensitiveApps)
        tier1SilentCapture = p.getBoolean("t1_capture", tier1SilentCapture)
        tier3AlertFamily = p.getBoolean("t3_family", tier3AlertFamily)
        tier3TrackLocation = p.getBoolean("t3_location", tier3TrackLocation)
        tier3CameraCapture = p.getBoolean("t3_camera", tier3CameraCapture)
    }

    /** Persists the tier toggles and delays. Call after changing any of the public settings. */
    fun saveSettings() {
        if (appCtx == null) init(VigilApp.instance)
        prefs?.edit()
            ?.putInt("challenge_delay", challengeDelaySec)
            ?.putInt("lockdown_delay", lockdownDelaySec)
            ?.putInt("max_attempts", maxChallengeAttempts)
            ?.putBoolean("t1_hide_notif", tier1HideNotifications)
            ?.putBoolean("t1_lock_vault", tier1LockVault)
            ?.putBoolean("t1_hide_apps", tier1HideSensitiveApps)
            ?.putBoolean("t1_capture", tier1SilentCapture)
            ?.putBoolean("t3_family", tier3AlertFamily)
            ?.putBoolean("t3_location", tier3TrackLocation)
            ?.putBoolean("t3_camera", tier3CameraCapture)
            ?.apply()
    }
}
