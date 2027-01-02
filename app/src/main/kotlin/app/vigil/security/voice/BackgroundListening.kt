package app.vigil.security.voice

import app.vigil.security.identity.PrivacyActivity
import android.Manifest
import android.app.ActivityManager
import android.app.KeyguardManager
import android.app.Notification
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.media.AudioManager
import android.media.AudioRecordingConfiguration
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import android.speech.RecognitionListener
import android.speech.RecognizerIntent
import android.speech.SpeechRecognizer
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.ViewModelStore
import app.vigil.security.R
import app.vigil.security.VigilApp
import app.vigil.security.ai.Creator
import app.vigil.security.ai.LocalLlm
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.ForegroundStart
import app.vigil.security.core.Notifier
import app.vigil.security.edition.Edition
import app.vigil.security.guardian.PhoneReader
import app.vigil.security.i18n.I18n
import app.vigil.security.i18n.tr
import app.vigil.security.license.Licensing
import app.vigil.security.ui.MainActivity
import app.vigil.security.ui.screens.AssistantSession
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date

/*
 * "Keep listening in the background". Off until the person turns it on, and not in the Google Play edition: every way in
 * tests Edition.FULL, and src/play removes the service.
 */

object BackgroundPrefs {
    private fun p(ctx: Context) = ctx.getSharedPreferences("vigil_voice", Context.MODE_PRIVATE)
    // Background recording requires a fresh opt-in after the change to single-turn voice.
    fun on(ctx: Context) = p(ctx).getBoolean("wake_listening_opt_in", false)
    fun setOn(ctx: Context, on: Boolean) = p(ctx).edit().putBoolean("wake_listening_opt_in", on).apply()
    /**
     * Vigil's own ear. The switch that went back to the phone's dictation is gone: that beeps every time it starts, has gaps, and was
     * offered as the cure for not being heard. A setting left from it is ignored.
     */
    fun ownEar(ctx: Context) = app.vigil.security.voice.neural.WakeEar.supported(ctx)
    /** The person's own way of saying "Hey Vigil", as this phone writes it down. */
    fun taught(ctx: Context): Set<String> = p(ctx).getStringSet("wake_taught", null).orEmpty()
    fun teach(ctx: Context, heard: String): Boolean {
        val t = WakePhrase.teachable(heard) ?: return false
        p(ctx).edit().putStringSet("wake_taught", (taught(ctx) + t).toList().takeLast(8).toSet()).apply()
        return true
    }
    fun forgetTaught(ctx: Context) = p(ctx).edit().remove("wake_taught").apply()
    /** "Hey Vigil" before every request, with no follow-ups. */
    fun everyTime(ctx: Context) = p(ctx).getBoolean("wake_each_request", true)
    /** A buzz when "Hey Vigil" was heard. Off: on a table it is a noise, and Vigil answers anyway. */
    fun buzz(ctx: Context) = p(ctx).getBoolean("wake_buzz", false)
    fun setBuzz(ctx: Context, on: Boolean) = p(ctx).edit().putBoolean("wake_buzz", on).apply()
    fun setEveryTime(ctx: Context, on: Boolean) = p(ctx).edit().putBoolean("wake_each_request", on).apply()
}

/** What was asked aloud and needs the screen. Held in memory only, so no other app can put words here. */
object PendingAsk {
    private var held: Pair<Long, String>? = null
    fun put(question: String) { held = SystemClock.elapsedRealtime() to question }
    fun take(): String? {
        val (at, question) = held ?: return null
        held = null
        return question.takeIf { SystemClock.elapsedRealtime() - at < 10 * 60_000L }
    }
}

object BackgroundListening {
    /** True while the service exists, also when paused. */
    val running = MutableStateFlow(false)
    /** Whether it can really hear right now. A service that runs may still be given no sound. */
    val ear = MutableStateFlow(EarState.OFF)
    /** The last words heard that were not "Hey Vigil". In memory only, and kept only while the test on the settings card is open. */
    val lastHeard = MutableStateFlow("")
    @Volatile var testing = false
    /** When "Hey Vigil" was last heard. */
    val called = MutableStateFlow(0L)
    val lastSound = MutableStateFlow(0L)
    /** Why it cannot listen, or blank. Shown on the settings card. */
    val problem = MutableStateFlow("")

    internal const val ONGOING = app.vigil.security.core.NoticeIds.LISTENING
    internal const val NEEDS_SCREEN = app.vigil.security.core.NoticeIds.NEEDS_SCREEN
    private const val RESUME = app.vigil.security.core.NoticeIds.LISTEN_RESUME
    const val EARS_FAILED = "ShieldLark's hearing stopped twice on this phone, so it is off. Tap Try again in Settings, Background listening."

    /** Why this phone or this moment does not allow it, or null. */
    fun blocked(ctx: Context): String? = when {
        PrivacyActivity.paused.value -> "Optional checks are paused in ShieldLark privacy activity."
        !Licensing.has(Licensing.Feature.AI_ASSISTANT) -> "Talking with ShieldLark needs a plan that includes Ask ShieldLark."
        app.vigil.security.voice.neural.Ears.supported(ctx) -> micOrNotice(ctx)
        // Never the phone's recognizer in their place: it beeps.
        app.vigil.security.voice.neural.Ears.fits() -> EARS_FAILED
        Build.VERSION.SDK_INT < 31 || !runCatching { SpeechRecognizer.isOnDeviceRecognitionAvailable(ctx) }.getOrDefault(false) ->
            "This phone has no on-device speech recognition, so ShieldLark cannot listen in the background."
        else -> micOrNotice(ctx)
    }

    private fun micOrNotice(ctx: Context): String? = when {
        ContextCompat.checkSelfPermission(ctx, Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED ->
            "Microphone access is off. Allow it to use background listening."
        // Not having notifications is no reason not to hear: Android still shows its microphone sign and lists the running service.
        else -> null
    }

    /** Android lets a microphone service start only while Vigil is on screen, so call this from a screen. */
    fun start(ctx: Context) {
        if (!Edition.FULL || (!BackgroundPrefs.on(ctx) && !VoicePrefs.keepTalking(ctx))) return
        if (running.value) {
            // There, but it had given up: without this a tap on "Tap to start" did nothing.
            if (problem.value.isNotEmpty() && blocked(ctx) == null) runCatching { ctx.startService(Intent(ctx, VigilListenService::class.java).setAction(VigilListenService.RESUME_LISTENING)) }
            return
        }
        val why = blocked(ctx)
        if (why != null) { problem.value = why; return }
        problem.value = ""
        runCatching { ContextCompat.startForegroundService(ctx, Intent(ctx, VigilListenService::class.java).setAction(VigilListenService.START)) }
            .onFailure { CrashReporter.recordCaught("BackgroundListening.start", it); problem.value = "Android did not allow listening to start. Open ShieldLark and try again." }
        NotificationManagerCompat.from(ctx).cancel(RESUME)
    }

    fun restartWake(ctx: Context) {
        if (!BackgroundPrefs.on(ctx)) return
        if (!running.value) { start(ctx); return }
        runCatching { ctx.startService(Intent(ctx, VigilListenService::class.java).setAction(VigilListenService.RESTART_WAKE)) }
            .onFailure { problem.value = "Could not restart listening. Reopen ShieldLark." }
    }

    /** Lets go of the microphone for a moment, for training. */
    fun hold(ctx: Context, on: Boolean) { if (running.value) runCatching { ctx.startService(Intent(ctx, VigilListenService::class.java).setAction(if (on) VigilListenService.PAUSE else VigilListenService.RESUME_LISTENING)) } }

    fun stop(ctx: Context) {
        BackgroundPrefs.setOn(ctx, false)
        problem.value = ""
        NotificationManagerCompat.from(ctx).cancel(RESUME)
        if (Edition.FULL) ctx.stopService(Intent(ctx, VigilListenService::class.java))
    }

    /** Vigil is on screen: start again if the person had it on. */
    fun resumeIfWanted(ctx: Context) { if (Edition.FULL && BackgroundPrefs.on(ctx)) start(ctx) }

    /** After a restart or update Android does not allow a microphone service to start, so this asks for one tap. */
    fun offerResume(ctx: Context) {
        if (!Edition.FULL || !BackgroundPrefs.on(ctx)) return
        post(ctx, RESUME, tr("Background listening is off"), tr("Android stops it when the phone restarts or ShieldLark updates. Tap to resume."), null)
    }

    /** A silent notice that opens Vigil. It never carries the person's words. */
    internal fun post(ctx: Context, id: Int, title: String, text: String, route: String?) {
        if (!Notifier.canNotify(ctx)) return
        val open = Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        route?.let { open.putExtra("route", it) }
        val n = NotificationCompat.Builder(ctx, VigilApp.CH_SERVICE)
            .setSmallIcon(R.drawable.ic_notif).setContentTitle(tr(title)).setContentText(tr(text))
            .setStyle(NotificationCompat.BigTextStyle().bigText(tr(text))).setAutoCancel(true).setSilent(true)
            .setContentIntent(PendingIntent.getActivity(ctx, id, open, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE))
            .build()
        try { NotificationManagerCompat.from(ctx).notify(id, n) } catch (_: SecurityException) { }
    }
}

/**
 * Waits for "Hey Vigil" with Vigil's own small ear ([app.vigil.security.voice.neural.WakeEar]), or Android's on-device recognizer where that cannot run, then hands the conversation to [VoiceTalk]. All on the main
 * thread. It is never restarted by Android (START_NOT_STICKY): a microphone service may only start while Vigil is on screen.
 */
class VigilListenService : Service(), HandsFree {
    private val main = Handler(Looper.getMainLooper())
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val models = ViewModelStore()
    private val audio by lazy { getSystemService(AudioManager::class.java) }
    private var talk: VoiceTalk? = null
    private var mic: SpeechRecognizer? = null
    private var ear: app.vigil.security.voice.neural.WakeEar? = null
    private val hearing get() = mic != null || ear != null
    /** Vigil's ear listens without a break, so the phone is kept from sleeping for as long as it does. */
    private val awake = object : Runnable {
        override fun run() { if (ear == null) return; runCatching { wake?.acquire(120_000L) }; main.postDelayed(this, 60_000L) }
    }
    private var wake: PowerManager.WakeLock? = null
    private val restart = RestartPolicy()
    private var started = false
    private var paused = false
    private var manualPause = false
    private var openedAt = 0L
    private val checkFrames = object : Runnable {
        override fun run() {
            val own = ear ?: return
            if (!started || paused || conversing || VoiceTalk.screenBusy) return
            val now=SystemClock.elapsedRealtime()
            val stalled=VoiceRecovery.stalled(now,openedAt,own.lastFrame,own.zeroSince)
            if (stalled && VoiceRecovery.restartable(BackgroundPrefs.on(this@VigilListenService),manualPause,
                    inCall(),audio.isMicrophoneMute || BackgroundListening.blocked(this@VigilListenService)!=null)) {
                WakeLog.note("Wake audio stalled. Reopening microphone")
                closeMic()
                BackgroundListening.ear.value=EarState.OFF
                retryAfterError()
                return
            }
            if (!stalled && now-openedAt>=30_000L && own.zeroSince==0L && own.lastFrame>0L) restart.heard()
            main.postDelayed(this,4_000)
        }
    }
    private var conversing = false
    private var status = ""
    private var modeListener: Any? = null

    private val next = Runnable { listen() }
    private val expire = Runnable { if (!BackgroundPrefs.on(this) && !VoiceTalk.screenBusy && !conversing) stopSelf() }
    /** A recognizer that never answers must not leave Vigil deaf with a notice that says it is listening. */
    private val watchdog = Runnable {
        if (mic == null) return@Runnable
        closeMic()
        retryAfterError()
    }

    private fun retryAfterError() {
        val wait = restart.error()
        if (wait == null) giveUp("Speech recognition keeps failing, so ShieldLark stopped listening. Tap Resume to try again.") else schedule(wait)
    }

    private val recordings = object : AudioManager.AudioRecordingCallback() {
        override fun onRecordingConfigChanged(configs: MutableList<AudioRecordingConfiguration>) {
            // Android says itself whether Vigil still gets the sound. As long as it does, somebody else's recording is no reason to stop.
            val inTalk = if (conversing) talk?.micSession ?: 0 else 0
            val own = ear?.session ?: 0
            if (inTalk != 0 && Build.VERSION.SDK_INT >= 29) {
                if (configs.any { it.clientAudioSessionId == inTalk && it.isClientSilenced }) { WakeLog.note("Android gave the microphone to another app"); talk?.stop() }
                return
            }
            if (own != 0 && Build.VERSION.SDK_INT >= 29) configs.firstOrNull { it.clientAudioSessionId == own }?.let { me ->
                if (me.isClientSilenced) { WakeLog.note("Android gave the microphone to another app"); BackgroundListening.ear.value = EarState.SILENCED; closeMic(); show(WAIT_MIC); schedule(3_000) }
                return
            }
            if (!taken(configs)) return
            if (hearing) { closeMic(); show(WAIT_MIC); schedule(3_000) }
            else if (conversing && talk?.phase == Phase.LISTENING) talk?.stop()
        }
    }

    private val screenOff = object : BroadcastReceiver() {
        // An answer to an unlocked question is not finished aloud on a locked phone.
        override fun onReceive(context: Context, intent: Intent) { if (conversing && talk?.personal == true) talk?.stop(); HomeTalk.stop() }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            START -> if (BackgroundPrefs.on(this) || VoicePrefs.keepTalking(this)) begin() else stopSelf()
            RESTART_WAKE -> if (!started) stopSelf() else if (VoiceRecovery.restartable(BackgroundPrefs.on(this),manualPause,conversing || VoiceTalk.screenBusy,
                BackgroundListening.blocked(this)!=null)) {
                paused=false
                closeMic()
                restart.heard()
                CallGuard.somebody()
                BackgroundListening.problem.value = ""
                BackgroundListening.lastHeard.value = ""
                BackgroundListening.called.value = 0L
                BackgroundListening.lastSound.value = 0L
                WakeLog.note("Restarting wake microphone")
                schedule(350)
            }
            PAUSE -> if (started) { manualPause = true; paused = true; BackgroundListening.problem.value = ""; HomeTalk.stop(); talk?.stop(); closeMic(); main.removeCallbacks(next); release(); show(PAUSED) } else stopSelf()
            RESUME_LISTENING -> if (started) { manualPause = false; paused = false; restart.heard(); BackgroundListening.problem.value = ""; show(LISTENING); schedule(0) } else stopSelf()
            STOP -> { HomeTalk.stop(); BackgroundListening.stop(this); stopSelf() }
            else -> stopSelf()
        }
        return START_NOT_STICKY
    }

    private fun begin() {
        if (started) return
        status = LISTENING
        val ok = Edition.FULL && runCatching {
            if (Build.VERSION.SDK_INT >= 30) startForeground(BackgroundListening.ONGOING, notification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE)
            else startForeground(BackgroundListening.ONGOING, notification())
        }.onFailure { CrashReporter.recordCaught("VigilListenService.begin", it) }.isSuccess
        if (!ok) {
            ForegroundStart.satisfy(this, BackgroundListening.ONGOING, ::notification)
            BackgroundListening.problem.value = "Android did not allow listening to start. Open ShieldLark and try again."
            stopSelf()
            return
        }
        started = true
        WakeLog.note("Started")
        BackgroundListening.running.value = true
        val session = ViewModelProvider(models, ViewModelProvider.AndroidViewModelFactory.getInstance(application))[AssistantSession::class.java]
        talk = VoiceTalk(this, session, scope, this)
        wake = getSystemService(PowerManager::class.java).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "vigil:listen").apply { setReferenceCounted(false) }
        audio.registerAudioRecordingCallback(recordings, main)
        ContextCompat.registerReceiver(this, screenOff, IntentFilter(Intent.ACTION_SCREEN_OFF), ContextCompat.RECEIVER_NOT_EXPORTED)
        if (Build.VERSION.SDK_INT >= 31) {
            val calls = AudioManager.OnModeChangedListener { mode ->
                if (mode != AudioManager.MODE_NORMAL) { talk?.stop(); if (hearing) { closeMic(); show(WAIT_CALL); schedule(3_000) } }
            }
            runCatching { audio.addOnModeChangedListener(mainExecutor, calls); modeListener = calls }
        }
        // The orb on the home screen has the microphone first.
        VoiceTalk.onScreenTalk = { busy ->
            main.removeCallbacks(expire)
            if (busy) { talk?.stop(); closeMic(keep = true); main.removeCallbacks(next); show(TALKING) }
            // Background listening is off and the talk is over: gone at once in Vigil, after a while of "Hey Vigil" in another app.
            else if (!BackgroundPrefs.on(this) && AppOpens.shown) stopSelf()
            else { if (!BackgroundPrefs.on(this)) main.postDelayed(expire, EXPIRE_MS); schedule(400) }
        }
        if (VoiceTalk.screenBusy) show(TALKING)
        schedule(0)
    }

    override fun onDestroy() {
        if (started) {
            started = false
            VoiceTalk.onScreenTalk = null
            conversing = false
            talk?.stop()
            closeMic()
            main.removeCallbacks(next)
            main.removeCallbacks(expire)
            release()
            runCatching { audio.unregisterAudioRecordingCallback(recordings) }
            runCatching { unregisterReceiver(screenOff) }
            if (Build.VERSION.SDK_INT >= 31) (modeListener as? AudioManager.OnModeChangedListener)?.let { runCatching { audio.removeOnModeChangedListener(it) } }
        }
        app.vigil.security.voice.neural.Passing.drop()
        BackgroundListening.ear.value = EarState.OFF
        models.clear()
        scope.cancel()
        BackgroundListening.running.value = false
        super.onDestroy()
    }

    // ── Waiting for "Hey Vigil" ──────────────────────────────────────

    private fun schedule(ms: Long) {
        main.removeCallbacks(next)
        if (!started || paused || conversing) return
        // Without this the phone can sleep between two sessions and not wake for the next one.
        runCatching { wake?.acquire(ms + 60_000L) }
        main.postDelayed(next, ms)
    }

    private fun release() { runCatching { if (wake?.isHeld == true) wake?.release() } }

    /** [keep]: somebody else in Vigil goes on with the same microphone session. */
    private fun closeMic(keep: Boolean = false) {
        main.removeCallbacks(watchdog)
        val old = mic
        mic = null
        runCatching { old?.destroy() }
        main.removeCallbacks(awake)
        main.removeCallbacks(checkFrames)
        val own = ear
        ear = null
        if (BackgroundListening.ear.value == EarState.HEARS) BackgroundListening.ear.value = EarState.OFF
        own?.stop(keep)
        if (!keep) app.vigil.security.voice.neural.Passing.drop()
    }

    /**
     * Another app is really recording: a call, a video, a voice note. Assistants that wait for their own word (Bixby, Google)
     * keep a recording open all day and do not mind; counting those kept Vigil from ever listening on phones that have them.
     */
    private fun taken(configs: List<AudioRecordingConfiguration>) = configs.any { it.clientAudioSource < 1997 &&
        it.clientAudioSource != android.media.MediaRecorder.AudioSource.VOICE_RECOGNITION && it.clientAudioSource != android.media.MediaRecorder.AudioSource.VOICE_COMMUNICATION }

    private fun inCall() = PhoneReader.offHook(this) || runCatching { audio.mode != AudioManager.MODE_NORMAL }.getOrDefault(false)

    /** Stays in the notification, paused, with the reason. */
    private fun giveUp(why: String) {
        WakeLog.note("Stopped: $why")
        paused = true
        closeMic(); main.removeCallbacks(next); release()
        BackgroundListening.problem.value = why
        show(why)
    }

    private fun listen() {
        if (!started || paused || conversing || hearing || VoiceTalk.screenBusy) return
        BackgroundListening.blocked(this)?.let { return giveUp(it) }
        if (inCall()) { WakeLog.note("Waiting: a call"); BackgroundListening.ear.value = EarState.OFF; show(WAIT_CALL); release(); schedule(5_000); return }
        // Another assistant's own waiting (Bixby, Google) records too and does not mind. A real recording is left alone.
        // Not for ever, though: some apps keep a recording open all day, and with Vigil on screen the sound is Vigil's.
        if (!AppOpens.shown && taken(audio.activeRecordingConfigurations) && ++waits <= MAX_WAITS) {
            WakeLog.note("Waiting: another app is recording"); BackgroundListening.ear.value = EarState.SILENCED
            show(WAIT_MIC); schedule(1_500); return
        }
        waits = 0
        if (Build.VERSION.SDK_INT < 31) return
        runCatching { wake?.acquire(60_000L) }
        PrivacyActivity.note(PrivacyActivity.Use.WAKE)
        if (BackgroundPrefs.ownEar(this)) {
            lateinit var own: app.vigil.security.voice.neural.WakeEar
            own = app.vigil.security.voice.neural.WakeEar(this,
                onCalled = { handed -> main.post { if (ear === own) { ear = null; main.removeCallbacks(awake); WakeLog.note(if (handed?.sure == false) "Heard something like Hey ShieldLark" else "Heard Hey ShieldLark"); if (handed?.sure != false) cue(); restart.heard(); converse("", 0, handed) } else handed?.drop() } },
                onLost = { main.post { if (ear === own) { WakeLog.note("Listening ended by itself"); closeMic(); retryAfterError() } } },
                onMuted = { muted -> main.post { if (ear === own) { WakeLog.note(if (muted) "The microphone gives only silence" else "Sound is back"); BackgroundListening.ear.value = if (muted) EarState.MUTED else EarState.HEARS } } })
            ear = own
            if (own.start()) {
                openedAt=SystemClock.elapsedRealtime()
                main.postDelayed(checkFrames,4_000)
                WakeLog.note("Listening for Hey ShieldLark"); BackgroundListening.ear.value = EarState.HEARS; show(LISTENING); awake.run() }
            else { WakeLog.note("The microphone could not be opened"); closeMic(); retryAfterError() }
            return
        }
        if (app.vigil.security.voice.neural.Ears.fits()) return giveUp(BackgroundListening.EARS_FAILED)
        val began = SystemClock.elapsedRealtime()
        runCatching {
            val ear = SpeechRecognizer.createOnDeviceSpeechRecognizer(this)
            mic = ear
            ear.setRecognitionListener(object : RecognitionListener {
                private val taught = BackgroundPrefs.taught(this@VigilListenService)
                /** The phrase as already heard while the person was still talking. */
                private var early: WakePhrase.Match? = null
                private fun quiet() { closeMic(); schedule(restart.quiet(SystemClock.elapsedRealtime() - began)) }
                override fun onResults(data: Bundle?) {
                    if (mic !== ear) return
                    val heard = data?.getStringArrayList(SpeechRecognizer.RESULTS_RECOGNITION).orEmpty()
                    // Anything that does not call Vigil is dropped here: not kept, not logged, not answered.
                    val call = heard.firstNotNullOfOrNull { WakePhrase.match(it, taught) } ?: early
                    if (call == null) {
                        if (BackgroundListening.testing) BackgroundListening.lastHeard.value = heard.firstOrNull().orEmpty()
                        quiet(); return
                    }
                    if (early == null) cue()
                    restart.heard()
                    converse(call.rest)
                }
                override fun onError(error: Int) {
                    if (mic !== ear) return
                    // Called, and then nothing more could be made out.
                    early?.let { restart.heard(); converse(it.rest); return }
                    when (error) {
                        SpeechRecognizer.ERROR_NO_MATCH, SpeechRecognizer.ERROR_SPEECH_TIMEOUT -> quiet()
                        SpeechRecognizer.ERROR_LANGUAGE_NOT_SUPPORTED, SpeechRecognizer.ERROR_LANGUAGE_UNAVAILABLE ->
                            if (Build.VERSION.SDK_INT >= 33 && !askedForSpeech) {
                                askedForSpeech = true
                                runCatching { ear.triggerModelDownload(ask()) }
                                BackgroundListening.problem.value = "Your phone needs its offline speech pack. Android was asked to download it; ShieldLark tries again in a minute."
                                mic = null
                                main.postDelayed({ runCatching { ear.destroy() } }, 20_000)
                                schedule(60_000)
                            } else giveUp("This phone has no on-device speech for your language. Add it in the phone's voice input settings.")
                        SpeechRecognizer.ERROR_INSUFFICIENT_PERMISSIONS -> giveUp("Microphone access is off. Allow it to use background listening.")
                        else -> { closeMic(); retryAfterError() }
                    }
                }
                override fun onReadyForSpeech(params: Bundle?) { if (mic === ear) show(LISTENING) }
                override fun onPartialResults(partialResults: Bundle?) {
                    if (mic !== ear) return
                    val call = partialResults?.getStringArrayList(SpeechRecognizer.RESULTS_RECOGNITION).orEmpty().firstNotNullOfOrNull { WakePhrase.match(it, taught) } ?: return
                    // The answer to being called comes at once; what follows is still being said.
                    if (early == null) cue()
                    early = call
                }
                override fun onBeginningOfSpeech() { if (mic === ear) { main.removeCallbacks(watchdog); main.postDelayed(watchdog, 60_000L) } }
                override fun onRmsChanged(rmsdB: Float) {}
                override fun onBufferReceived(buffer: ByteArray?) {}
                override fun onEndOfSpeech() {}
                override fun onEvent(eventType: Int, params: Bundle?) {}
            })
            ear.startListening(ask())
            main.postDelayed(watchdog, 30_000L)
        }.onFailure {
            CrashReporter.recordCaught("VigilListenService.listen", it)
            closeMic()
            retryAfterError()
        }
    }

    private var askedForSpeech = false
    private var waits = 0
    private fun ask() = Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH)
        .putExtra(RecognizerIntent.EXTRA_LANGUAGE_MODEL, RecognizerIntent.LANGUAGE_MODEL_FREE_FORM)
        .putExtra(RecognizerIntent.EXTRA_LANGUAGE, I18n.locale().toLanguageTag())
        .putExtra(RecognizerIntent.EXTRA_PARTIAL_RESULTS, true)
        .putExtra(RecognizerIntent.EXTRA_MAX_RESULTS, 5)
        .putExtra(RecognizerIntent.EXTRA_PREFER_OFFLINE, true)
        // Names the recognizer would not guess by itself.
        .apply { if (Build.VERSION.SDK_INT >= 33) putStringArrayListExtra(RecognizerIntent.EXTRA_BIASING_STRINGS, arrayListOf("Hey ShieldLark", "ShieldLark", "Okay ShieldLark")) }

    /** "I heard you": a short buzz, for those who want it. Vigil answers aloud when nothing follows. */
    private fun cue() {
        BackgroundListening.lastHeard.value = ""
        BackgroundListening.called.value = System.currentTimeMillis()
        if (BackgroundPrefs.buzz(this)) runCatching { getSystemService(android.os.Vibrator::class.java)?.vibrate(android.os.VibrationEffect.createOneShot(60, android.os.VibrationEffect.DEFAULT_AMPLITUDE)) }
    }

    private fun converse(rest: String, wait: Long = 250, handed: app.vigil.security.voice.neural.Handed? = null) {
        closeMic()
        main.removeCallbacks(next)
        // Vigil is open: the orb itself answers, so what is said is seen there too.
        if (rest.isBlank() && AppOpens.shown && !locked()) {
            main.postDelayed({
                if (!started || paused || VoiceTalk.screenBusy) { handed?.drop(); return@postDelayed }
                val orb = HomeTalk.of(this)
                orb.start(called = true, handed = handed)
                if (orb.phase == Phase.IDLE) schedule(1_000)
            }, wait)
            return
        }
        conversing = true
        show(TALKING)
        // The recognizer has to let go of the microphone first.
        main.postDelayed({
            if (!started || !conversing) { handed?.drop(); return@postDelayed }
            runCatching { wake?.acquire(10 * 60_000L) }
            if (paused) handed?.drop()
            if (paused || talk?.startHandsFree(rest, handed) != true) { conversing = false; schedule(1_000) }
        }, wait)
    }

    // ── What VoiceTalk asks ──────────────────────────────────────────

    override val followUpMs = FOLLOW_UP_MS
    override val once: Boolean get() = BackgroundPrefs.everyTime(this)

    override fun locked(): Boolean = getSystemService(KeyguardManager::class.java)?.isKeyguardLocked != false ||
        getSystemService(PowerManager::class.java)?.isInteractive != true

    override fun screenless(): Boolean {
        val state = ActivityManager.RunningAppProcessInfo()
        ActivityManager.getMyMemoryState(state)
        // With Vigil's accessibility service on, Android lets it open apps from the background, so requests are carried
        // out there too. Anything that needs a tap still waits for one, and a locked phone never gets this far.
        return state.importance > ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND &&
            !app.vigil.security.overlay.VigilAccessibilityService.connected.value
    }

    override suspend fun lockedReply(question: String): String {
        val command = app.vigil.security.ai.phone.PhoneCommands.parse(question) != null || app.vigil.security.ai.OwnPrompt.command(question) != null ||
            app.vigil.security.email.memory.MailQuestions.parse(question, emptyList()) != null
        return when (LockedGate.classify(question, command)) {
            LockedGate.Reply.TIME -> DateFormat.getTimeInstance(DateFormat.SHORT, I18n.locale()).format(Date())
            LockedGate.Reply.DATE -> DateFormat.getDateInstance(DateFormat.FULL, I18n.locale()).format(Date())
            LockedGate.Reply.HELLO -> tr("Hi, what can I do for you?")
            LockedGate.Reply.THANKS -> tr("You're welcome.")
            LockedGate.Reply.WHO_MADE -> tr("I am ShieldLark. Samuel Amoah Danquah created me.")
            LockedGate.Reply.ABILITIES -> tr("While your phone is locked I can tell you the time and date and answer general questions. Unlock it for the rest.")
            LockedGate.Reply.REFUSE -> tr("Could you unlock your phone so I can help with that?")
            LockedGate.Reply.ASK -> withContext(Dispatchers.IO) {
                val system = "You are ShieldLark, a voice assistant created by ${Creator.NAME}. Answer the general question in one to three short spoken sentences, in the language it was asked in. " +
                    "The phone is locked: you cannot do anything on it and you know nothing about its owner. If you do not know, say so."   // not the owner's own prompt: whoever asks here may be a stranger
                LocalLlm.aside(this@VigilListenService, system, question)?.let { speakable(Creator.correct(it), limit = 400) }
                    ?: tr("I cannot answer that while your phone is locked.")
            }
        }
    }

    override fun needsScreen(question: String) {
        PendingAsk.put(question)
        BackgroundListening.post(this, BackgroundListening.NEEDS_SCREEN, tr("ShieldLark needs your screen"), tr("Tap to open ShieldLark and finish what you asked."), "assistant")
    }

    override fun ended() {
        if (!conversing) return
        conversing = false
        app.vigil.security.ai.Companion.cutOff = ""
        show(LISTENING)
        schedule(400)
    }

    // ── The notification ─────────────────────────────────────────────

    /**
     * The notice says the same all day. It used to be posted again at every beginning and end of a talk, which some phones and watches
     * make a sound for. Only a pause, or a reason why Vigil cannot listen, changes it; the rest is shown in Vigil itself.
     */
    private fun show(what: String) {
        val text = if (what in PLAIN) LISTENING else what
        if (!started || status == text) return
        status = text
        try { NotificationManagerCompat.from(this).notify(BackgroundListening.ONGOING, notification()) } catch (_: SecurityException) { }
    }

    private fun action(name: String, code: Int) = PendingIntent.getService(this, code, Intent(this, VigilListenService::class.java).setAction(name),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)

    private fun notification(): Notification = NotificationCompat.Builder(this, VigilApp.CH_LISTEN)
        .setSmallIcon(R.drawable.ic_notif)
        .setContentTitle(tr(if (paused) "ShieldLark is not listening" else "ShieldLark is listening"))
        .setContentText(tr(status))
        .setStyle(NotificationCompat.BigTextStyle().bigText(tr(status)))
        .setOngoing(true).setOnlyAlertOnce(true).setSilent(true).setLocalOnly(true).setShowWhen(false).setPriority(NotificationCompat.PRIORITY_LOW)
        .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
        .setContentIntent(PendingIntent.getActivity(this, 1, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE))
        .addAction(0, tr(if (paused) "Resume" else "Pause"), action(if (paused) RESUME_LISTENING else PAUSE, if (paused) 3 else 2))
        .addAction(0, tr("Stop"), action(STOP, 4))
        .build()

    companion object {
        const val RESTART_WAKE = "app.vigil.security.listen.RESTART_WAKE"
        const val START = "app.vigil.security.listen.START"
        const val PAUSE = "app.vigil.security.listen.PAUSE"
        const val RESUME_LISTENING = "app.vigil.security.listen.RESUME"
        const val STOP = "app.vigil.security.listen.STOP"
        /** Tries before Vigil listens beside another recording: half a minute. */
        private const val MAX_WAITS = 20
        const val FOLLOW_UP_MS = 15_000L
        private const val EXPIRE_MS = 30 * 60_000L
        private const val LISTENING = "Say \"Hey ShieldLark\" to talk."
        private const val TALKING = "In a conversation with you."
        private val PLAIN by lazy { setOf(LISTENING, TALKING, WAIT_CALL, WAIT_MIC) }
        private const val PAUSED = "Paused. The microphone is off."
        private const val WAIT_CALL = "Waiting until your call ends."
        private const val WAIT_MIC = "Waiting. Another app is using the microphone."
    }
}
