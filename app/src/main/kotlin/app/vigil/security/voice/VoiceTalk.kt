package app.vigil.security.voice

import app.vigil.security.identity.PrivacyActivity
import android.Manifest
import android.app.Activity
import android.app.Application
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.media.AudioAttributes
import android.media.AudioFocusRequest
import android.media.AudioManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.speech.RecognitionListener
import android.speech.RecognizerIntent
import android.speech.SpeechRecognizer
import android.speech.tts.TextToSpeech
import android.speech.tts.UtteranceProgressListener
import android.view.accessibility.AccessibilityManager
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.core.content.ContextCompat
import app.vigil.security.ai.AssistantIntents
import app.vigil.security.ai.LocalLlm
import app.vigil.security.ai.PersonalAi
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.EventLog
import app.vigil.security.core.FeatureHealth
import app.vigil.security.core.isThreat
import app.vigil.security.guardian.PhoneReader
import app.vigil.security.i18n.I18n
import app.vigil.security.i18n.raw
import app.vigil.security.i18n.tr
import app.vigil.security.incident.IncidentCorrelationEngine
import app.vigil.security.license.Licensing
import app.vigil.security.ui.MainActivity
import app.vigil.security.ui.screens.AssistantSession
import app.vigil.security.voice.neural.Ears
import app.vigil.security.voice.neural.Handed
import app.vigil.security.voice.neural.Hearing
import app.vigil.security.voice.neural.NeuralVoice
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/** The greeting setting and the first name. Kept in this app's own private file and nowhere else. */
object VoicePrefs {
    private fun p(ctx: Context) = ctx.getSharedPreferences("vigil_voice", Context.MODE_PRIVATE)
    fun greetOnOpen(ctx: Context) = p(ctx).getBoolean("greet", false)
    fun setGreetOnOpen(ctx: Context, on: Boolean) = p(ctx).edit().putBoolean("greet", on).apply()
    fun name(ctx: Context) = p(ctx).getString("name", if (app.vigil.security.ai.Creator.ownerBuild()) app.vigil.security.ai.Creator.FIRST_NAME else "").orEmpty().trim()
    fun setName(ctx: Context, name: String) = p(ctx).edit().putString("name", name).apply()
    /** How long a silence ends the person's turn. */
    fun pauseMs(ctx: Context) = p(ctx).getLong("pause", TurnAssembler.DEFAULT_PAUSE_MS).coerceIn(TurnAssembler.MIN_PAUSE_MS, TurnAssembler.MAX_PAUSE_MS)
    fun setPauseMs(ctx: Context, ms: Long) = p(ctx).edit().putLong("pause", ms).apply()
    fun continuous(ctx: Context) = p(ctx).getBoolean("continuous_conversation", false)
    fun setContinuous(ctx: Context, on: Boolean) = p(ctx).edit().putBoolean("continuous_conversation",on).apply()
    fun talkOver(ctx: Context) = p(ctx).getBoolean("interrupt_by_voice", false)
    /** Reads alerts, messages, mail and check results aloud when asked. Off until the person turns it on: others may be in earshot. */
    internal fun readAloud(ctx: Context, group: ReadingGroup) = p(ctx).run {
        getBoolean("read_aloud_${group.name}", getBoolean("read_aloud", app.vigil.security.ai.Creator.ownerBuild()))
    }
    internal fun setReadAloud(ctx: Context, group: ReadingGroup, on: Boolean) =
        p(ctx).edit().putBoolean("read_aloud_${group.name}", on).apply()
    /** The orb's talk goes on when the person opens another app. */
    fun keepTalking(ctx: Context) = p(ctx).getBoolean("continue_offscreen", false)
    fun setKeepTalking(ctx: Context, on: Boolean) = p(ctx).edit().putBoolean("continue_offscreen", on).apply()
    fun setTalkOver(ctx: Context, on: Boolean) = p(ctx).edit().putBoolean("interrupt_by_voice", on).apply()
}

/** Tells [GreetGate] when the app's window goes away and comes back. */
object AppOpens {
    val gate = GreetGate()
    /** Opened with the phone's assistant button: Vigil listens at once. */
    @Volatile var asked = false
    private var watching = false
    /** Before a screen has been seen at all, "shown" is only a guess. */
    val watched get() = watching
    /** A window of Vigil's is on screen. */
    @Volatile var shown = true
        private set
    fun watch(ctx: Context) {
        val app = ctx.applicationContext as? Application ?: return
        if (watching) return
        watching = true
        shown = true
        app.registerActivityLifecycleCallbacks(object : Application.ActivityLifecycleCallbacks {
            override fun onActivityStarted(a: Activity) { if (a is MainActivity) shown = true; if (a is MainActivity) gate.shown(SystemClock.elapsedRealtime()) }
            override fun onActivityStopped(a: Activity) { if (a is MainActivity && !a.isChangingConfigurations) shown = false; if (a is MainActivity && !a.isChangingConfigurations) gate.hidden(SystemClock.elapsedRealtime()) }
            override fun onActivityDestroyed(a: Activity) { if (a is MainActivity && a.isFinishing) gate.closed() }
            override fun onActivityCreated(a: Activity, state: Bundle?) {}
            override fun onActivityResumed(a: Activity) {}
            override fun onActivityPaused(a: Activity) {}
            override fun onActivitySaveInstanceState(a: Activity, out: Bundle) {}
        })
    }
}

/** What a conversation started by "Hey Vigil" in the background needs to know. The home screen's orb has none. */
internal interface HandsFree {
    /** How long a follow-up is waited for. */
    val followUpMs: Long
    /** One answer for each "Hey Vigil". */
    val once: Boolean
    fun locked(): Boolean
    /** No window of Vigil's is on screen, so nothing that opens or controls something may start. */
    fun screenless(): Boolean
    /** The only answer path while locked. */
    suspend fun lockedReply(question: String): String
    fun needsScreen(question: String)
    fun ended()
}

/**
 * One spoken conversation on the home screen, on the main thread. [Conversation] decides; this speaks, listens and asks.
 * The recognizer exists only while the state is LISTENING, and only Android's on-device one is ever created. It is
 * destroyed before Vigil speaks, so Vigil does not write down its own words. While Vigil speaks in an open conversation,
 * [BargeMonitor] listens for loudness only, so the person can talk over it. Only voices that need no network are used.
 * On a tap it greets once and waits: nothing is read out that was not asked for.
 */
class VoiceTalk internal constructor(context: Context, private val session: AssistantSession, private val scope: CoroutineScope,
                                     private val fixed: HandsFree? = null) {
    private val ctx = context.applicationContext
    /** The background listener's rules, or the orb's own while another app is in front. Null on Vigil's screen. */
    private val handsFree: HandsFree? get() = fixed ?: HomeTalk.away(ctx)
    private val audio = ctx.getSystemService(AudioManager::class.java)
    private val main = Handler(Looper.getMainLooper())

    var state by mutableStateOf(TalkState())
        private set
    val phase get() = state.phase
    /** Captions: what was heard and what Vigil says, already in the app's language. */
    var heard by mutableStateOf("")
        private set
    var said by mutableStateOf("")
        private set
    var notice by mutableStateOf("")
        private set
    /** The last answer in writing, shown only on screen. Home has its own chat, so Ask Vigil does not hold it. */
    var written by mutableStateOf("")
        private set
    /** An action from the last answer that waits for the person's tap. */
    var pending by mutableStateOf<app.vigil.security.ai.phone.PhoneAction?>(null)
        private set

    /** The person's tap on the button under the orb. Returns what went wrong, or null. */
    internal fun tapped(action: app.vigil.security.ai.phone.PhoneAction): String? { pending = null; return session.tapped(action) }

    /** What is being said, or was last said, came from the unlocked phone and may be the person's own. */
    internal var personal = false
        private set
    /** The next turn answers a "Yes?" of Vigil's, or was opened by the person's tap. */
    private var resumed = false
    /** Words that followed "Hey Vigil" and open the first turn. */
    private var preload: String? = null

    internal companion object {
        /** After "Hey Vigil" and nothing more. */
        private const val FIRST_WAIT_MS = 10_000L
        /** After the greeting on opening. Longer would take talk in the room for an answer. */
        private const val GREET_WAIT_MS = 10_000L
        /** Going on in the same breath takes less than this. */
        private const val ANSWER_CALL_MS = 950L
        private const val SHORT_SAY = 40
        /** On Vigil's own screen, after an answer. */
        private const val FOLLOW_MS = 30_000L
        /** After a doubtful call, this long for the words that confirm it. */
        private const val CONFIRM_MS = 2_500L
        /** In a noisy room there is no quiet to wait for: this long without a word after the call is enough. */
        private const val NOISY_MS = 4_000L
        /** A following turn this long, in letters, that is still not for Vigil is a television. */
        private const val FLOOD = 240
        /** Ears that never report they are ready are not waited for longer than this. */
        private const val READY_MS = 6_000L
        private val HERE = listOf("Yes?", "I'm here.", "Hey.", "What's up?")
        /** A silence longer than this feels like not having been heard. */
        private const val FILLER_MS = 1_100L
        /** An alarm or a voice message is this long at least. */
        private const val FOCUS_MS = 4_000L
        /** The orb's conversation has the microphone. */
        private var orbBusy = false
        private var dictating: (() -> Unit)? = null
        val screenBusy get() = orbBusy || dictating != null

        internal fun claimDictation(cancel: () -> Unit): Boolean {
            if (screenBusy) return false
            dictating = cancel
            onScreenTalk?.invoke(true)
            return true
        }
        internal fun releaseDictation(cancel: () -> Unit) {
            if (dictating !== cancel) return
            dictating = null
            if (!orbBusy) onScreenTalk?.invoke(false)
        }
        /** Told synchronously, so the background listener lets go before the orb takes the sound. */
        var onScreenTalk: ((Boolean) -> Unit)? = null
    }

    private fun screen(busy: Boolean) {
        if (fixed != null || orbBusy == busy) return
        val previous = screenBusy
        orbBusy = busy
        if (busy) dictating?.invoke()
        if (previous != screenBusy) onScreenTalk?.invoke(screenBusy)
    }

    /** Goes up whenever the conversation starts or ends, so that late callbacks find nothing to do. */
    private var talk = 0
    private var aloud = false
    private var tts: TextToSpeech? = null
    private var voiceReady: Boolean? = null
    private var waiting: (() -> Unit)? = null
    private var mic: SpeechRecognizer? = null
    private var focus: AudioFocusRequest? = null
    private var focusLoss: Job? = null
    private var job: Job? = null
    private var timeout: Job? = null
    private var playbackTimeout: Job? = null
    private var engineGeneration = 0
    private var modeListener: Any? = null

    private var turnParts = TurnAssembler()
    private var ticker: Job? = null
    private var barge: BargeMonitor? = null
    /** Set while listening after Vigil was talked over: what it was saying, and how much of it had been heard. */
    private var cut: Pair<String, Int>? = null
    private var falseStarts = 0
    /** The next Listen follows an interruption by voice. */
    private var byVoice = false
    /** This turn began with a voice over Vigil, which may have been Vigil's own. After a tap it cannot be. */
    private var mayBeEcho = false
    private var retries = 0
    /** For telling how far a reply had been read when it was interrupted. */
    private var spokeAt = 0L
    @Volatile private var spokenChars = -1

    private fun inCall() = PhoneReader.offHook(ctx) || runCatching { audio.mode != AudioManager.MODE_NORMAL }.getOrDefault(false)

    /** The model reads its instructions while the person is still talking. */
    private fun warm() { scope.launch(Dispatchers.IO) { runCatching { Ears.warm(ctx) }; runCatching { LocalLlm.warm(ctx, aloud = true) } } }

    /** Vigil's own ears: one microphone session for the whole talk. Null when this phone or language still needs Android's recognizer. */
    private var ears: Ears? = null
    /** Heard while Vigil was talking or thinking: the beginning of the next turn. */
    private var overheard = ""
    /** "Hey Vigil" opened this talk, and nothing has been said since. */
    private var calledAt = 0L
    private var unsure = false
    /** The small ear had no doubt about "Hey Vigil". */
    /** This turn follows an answer: nobody tapped or called for it. */
    private var following = false
    private var turnBegan = 0L
    /** Follow-ups in a row that were taken without being sure, and stretches of talk left out in this turn. */
    private var guessed = 0
    private var leftOut = 0
    /** Sentences the voice check left out since the person opened this talk. */
    private var doubted = 0
    /** The person was told about it. Once in a talk, or a television would bring it up again and again. */
    private var toldDoubt = false
    private var heardName = false
    private var replayingWake = false
    /** The ears have caught up since the call, or 0. Until then a silence is only Vigil still getting ready. */
    private var readyAt = 0L
    /** This talk began by itself or by a call, and nothing has been said in it yet. */
    private var unanswered = false
    private var tail: OwnTail? = null
    /** Vigil lowered its voice for something that was nobody, this many times. */
    private var flinches = 0
    /** The microphone session of this talk, or 0. */
    internal val micSession get() = ears?.session ?: 0
    private fun log(what: String) = WakeLog.note(what)
    /** Words have come since a voice stopped the reply. */
    private var gotWords = true

    private fun openEars(handed: Handed?): Boolean {
        if (!Ears.supported(ctx)) { handed?.drop(); return false }
        ears?.stop()
        val mine = Ears(ctx, object : Hearing {
            private fun now() = SystemClock.elapsedRealtime()
            private fun mine(text: String) = if (turnParts.empty) afterCall(text) else text
            override fun partial(text: String) {
                if (phase != Phase.LISTENING) { overheard(text, false); return }
                if (turnParts.empty && tail?.drop(text, now()) == true) return
                val t = mine(text)
                if (!gotWords && spokenWords(t).isNotEmpty()) { gotWords = true; dropReply() }   // it was the person: the old reply is over
                turnParts.partial(t, now()); heard = turnParts.caption
            }
            override fun segment(text: String) {
                if (phase != Phase.LISTENING) { overheard(text, true); return }
                if (turnParts.empty && tail?.drop(text, now()) == true) { tail?.over(); log("Left out the end of its own sentence"); return }
                byName(text)
                val whole = mine(text)
                if (!gotWords) { gotWords = true; dropReply() }
                replayingWake = false
                if (acknowledgeName(text, whole)) return
                named(text, whole)
                if (unsure && calledAt != 0L && whole == text) {
                    log("It was not Hey ShieldLark after all")
                    stop(); return
                }
                unsure = false   // the words were there
                if (whole.isNotBlank()) { calledAt = 0L; replayingWake = false; heardName = false; if (unanswered) { unanswered = false; CallGuard.somebody() } }
                val v = turnParts.segment(whole, now())
                heard = turnParts.caption
                verdict(v); flood()
            }
            override fun began() { if (phase == Phase.LISTENING) turnParts.speechBegan(now()) }
            override fun ended() { if (phase == Phase.LISTENING) turnParts.speechEnded(now()) }
            override fun over(maybe: Boolean) {
                // A little quieter while somebody may be talking. If it was nobody twice, not again: that sounds like a bad line.
                val speaking = phase == Phase.SPEAKING
                if (!maybe && NeuralVoice.ducked && speaking) flinches++
                NeuralVoice.ducked = maybe && speaking && flinches < 2 && SystemClock.elapsedRealtime() - spokeAt > TalkOver.SETTLE_MS
            }
            // Loudness alone does not stop Vigil any more: on a phone's own speaker that was too often Vigil itself. Words do.
            override fun ready() { readyAt = now() }
            override fun level(value: Float) { if (phase == Phase.LISTENING) VoiceLevel.set(value) }
            override fun other(text: String) {
                if (phase != Phase.LISTENING) return
                turnParts.discardPartial()
                heard = turnParts.caption
                // Do not let an unrecognized speaker activate a wake session or supply a request.
                if (unsure && calledAt != 0L) { stop(); return }
                log("Left out another voice")
                notice = "I heard a voice that did not sound like yours and left it out. If it was you, say it again closer, or teach ShieldLark your voice again in Settings."
                // The person opened this talk a moment ago. Silence would seem as if nobody heard, so this is said once.
                // Not after a call nobody confirmed or a greeting nobody asked for: then the voice may well be a television.
                if (following || greeted || unsure || toldDoubt || SpokenContext.noise(text)) return
                if (++doubted == 1) turnParts.again(now())   // time to say it again
                // Never said aloud: a television triggered it, and Vigil talked to nobody. The notice on screen is enough.
                if (doubted >= 2 && turnParts.empty) { toldDoubt = true; log("Told you on screen that the voice check had doubts") }
            }
            override fun lost() { ears = null; log("The microphone stopped by itself"); if (phase == Phase.LISTENING) failed("The microphone stopped. Tap the orb to go on.") }
        })
        PrivacyActivity.note(PrivacyActivity.Use.VOICE)
        val ok = if (handed != null) mine.start(handed) else mine.start()
        ears = mine.takeIf { ok }
        return ok
    }

    /** [text] without a "Hey Vigil" in front. */
    private fun afterCall(text: String): String {
        val taught = BackgroundPrefs.taught(ctx)
        return if (calledAt != 0L) WakePhrase.afterDetection(text, taught, replayingWake && !unsure)
            // After an answer the person may call again the way the wake ear knows it: "hey vicho".
            else (WakePhrase.match(text,taught) ?: if (following) WakePhrase.called(text,taught) else null)?.rest ?: text
    }

    /** The call is dealt with. Left standing, it made Vigil say "Yes?" once more after the answer. */
    private fun settled() { calledAt = 0L; replayingWake = false; heardName = false; unsure = false }

    /** Called by name, so this turn is the person's, whatever they say. The name itself is gone from [rest] and cannot tell later. */
    private fun named(raw: String, rest: String) { if (following && rest != raw) { following = false; guessed = 0 } }

    /** "Hey Vigil" in the middle of a television's talk begins a new turn. What was a question already is kept. */
    private fun byName(text: String) {
        if (following && !turnParts.empty && WakePhrase.match(text, BackgroundPrefs.taught(ctx)) != null && !forMe(turnParts.caption)) turnParts.start(SystemClock.elapsedRealtime())
    }

    private fun forMe(text: String, left: Int = guessed) = FollowUp.forVigil(text, said, handsFree == null, (turnParts.wordsAt - turnBegan).coerceAtLeast(0), left)

    /** Talk in the room that was not for Vigil. The second time the talk ends without a word. */
    private fun leaveOut() {
        heard = ""
        log("Left out talk that was not for ShieldLark")
        notice = "I was not sure that was for me. Say Hey ShieldLark, or tap the orb."
        if (++leftOut >= FollowUp.ENOUGH) handle(TalkEvent.Silence)
    }

    /** A newsreader hardly pauses, so the turn would go on for minutes and "Hey Vigil" would not be heard. */
    private fun flood() {
        if (phase == Phase.LISTENING && following && turnParts.caption.length > FLOOD && !forMe(turnParts.caption)) { turnParts.done(); leaveOut() }
    }

    private fun acknowledgeName(raw: String, rest: String): Boolean {
        val now = SystemClock.elapsedRealtime()
        if (!turnParts.wakeOnly(raw, rest, now)) return false
        // The full recognizer confirmed the name, even if the wake detector had doubts.
        calledAt = now
        replayingWake = false
        heardName = true
        unanswered = true
        unsure = false
        following = false; guessed = 0
        gotWords = true
        heard = ""
        CallGuard.somebody()
        BackgroundListening.called.value = System.currentTimeMillis()
        BackgroundListening.lastHeard.value = ""
        log("Wake acknowledged, waiting for a question")
        return true
    }

    /** Words while Vigil talks or thinks. Its own voice has been taken out already; what still sounds like the reply is not the person. */
    private fun overheard(text: String, done: Boolean) {
        val words = spokenWords(text)
        if (words.isEmpty() || !VoicePrefs.talkOver(ctx) || SpokenContext.noise(text)) return
        when (phase) {
            Phase.SPEAKING -> {
                if (!state.listenAfter && state.questions == 0) return
                if (!TalkOver.stops(text, said, SystemClock.elapsedRealtime() - spokeAt, done, open = handsFree == null)) return
                log("You talked over ShieldLark")
                overheard = text
                // Real words, not a noise: the reply is over.
                gotWords = true
                interrupt(voice = false)
            }
            Phase.THINKING -> {
                if (!TalkOver.stops(text, heard, TalkOver.SETTLE_MS, done)) return
                if (app.vigil.security.agent.AgentRunner.active) return
                // A new question replaces the interrupted one. Never concatenate two commands.
                overheard = text
                interrupt(voice = false)
            }
            else -> return
        }
        // The rest of the sentence is still coming in, and replaces this.
        val at = SystemClock.elapsedRealtime()
        val raw = overheard
        val own = afterCall(raw)
        overheard = ""
        if (phase != Phase.LISTENING) return
        if (done && acknowledgeName(raw, own)) return
        if (done) named(raw, own)
        if (done) { val v = turnParts.segment(own, at); heard = turnParts.caption; verdict(v) } else { turnParts.partial(own, at); heard = turnParts.caption }
    }

    private fun canRecognize() = Ears.supported(ctx) || androidRecognizes()
    private fun androidRecognizes() = !Ears.fits() && Build.VERSION.SDK_INT >= 31 && runCatching { SpeechRecognizer.isOnDeviceRecognitionAvailable(ctx) }.getOrDefault(false)

    /** The answer being said. It may still be growing, also while the person talks over it. */
    private class Reply {
        private val sentences = SentenceStream()
        var text = ""
            private set
        var feed = SpeechFeed()
            private set
        var done = false
            private set
        private var last = ""
        fun add(new: List<String>) { new.forEach { text = (text + " " + it).trim(); feed.add(it) } }
        /** [all] holds only finished sentences. True when there was something new. */
        fun grow(all: String): Boolean { if (all == last) return false; last = all; return sentences.finish(all).also(::add).isNotEmpty() }
        fun end() { done = true; feed.close() }
        /** Goes on from [rest] after it was cut off by mistake. */
        fun again(rest: String) { feed.close(); feed = SpeechFeed().also { it.add(rest); if (done) it.close() } }
    }
    private var reply: Reply? = null
    /** Writes the answer. Kept apart from [job], so a noise that stops the voice does not stop the thought. */
    private var writer: Job? = null
    /** Counts what is said, so that a late report about an earlier reply changes nothing. */
    private var saying = 0
    private var filledLast = false
    /** How much of the reply had been said before the voice started again. */
    private var sayBase = 0
    private var firstWait: Long? = null
    /** The first turn answers the greeting that nobody asked for: no answer is no news. */
    private var greeted = false

    /** The person tapped the orb: greet, then listen. [called]: they said "Hey Vigil", and go on talking at once. */
    internal fun start(called: Boolean = false, handed: Handed? = null, fromChat: Boolean = false) {
        if (phase != Phase.IDLE) { handed?.drop(); return }
        if (inCall()) { handed?.drop(); notice = "ShieldLark stays quiet during a call."; return }
        // A greeting that is still being put together gives way to the tap.
        talk++; job?.cancel(); silence()
        notice = ""; heard = ""; said = ""; written = ""; pending = null
        cut = null; falseStarts = 0; retries = 0
        app.vigil.security.ai.Companion.cutOff = ""
        session.forgetWaiting(continueRecent = !called && !locked())
        screen(true)
        val licensed = Licensing.has(Licensing.Feature.AI_ASSISTANT)
        val allowed = ContextCompat.checkSelfPermission(ctx, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
        val listen = licensed && allowed && canRecognize()
        if (!licensed) notice = "Talking with ShieldLark needs a plan that includes Ask ShieldLark."
        else if (Ears.fits() && !Ears.supported(ctx)) notice = BackgroundListening.EARS_FAILED
        else if (!canRecognize()) notice = "This phone has no on-device speech recognition, so ShieldLark cannot listen. You can type in Ask ShieldLark."
        else if (!allowed) notice = "Microphone access is off. You can still type in Ask ShieldLark."
        if (fromChat && !listen) { screen(false); return }
        if (!takeFocus()) { notice = "Another app is using the sound. Try again when it has finished."; handed?.drop(); screen(false); return }
        aloud = true
        val id = ++talk
        flinches = 0; tail = null; guessed = 0; doubted = 0; toldDoubt = false; resumed = false
        log(if (called) "Answering your call" else "Talk started by a tap")
        warm()
        if (listen) openEars(handed) else handed?.drop()
        if ((fromChat || (!called && !VoicePrefs.continuous(ctx))) && listen) { handle(TalkEvent.Called); return }
        if (called && listen) { called(handed); return }
        // One short greeting, then the person is listened to.
        handle(TalkEvent.Start(app.vigil.security.ai.Companion.greeting(ctx), listen))
    }

    private fun called(handed: Handed?) {
        firstWait = FIRST_WAIT_MS
        val now = SystemClock.elapsedRealtime()
        calledAt = now; heardName = false; unanswered = true
        replayingWake = handed?.sure == true
        // Never accept an unconfirmed hit just because two similar sounds were close together.
        unsure = handed != null && CallGuard.needsConfirmation(handed.sure, handed.confirmed, now)
        handle(TalkEvent.Called)
    }

    /** "Hey Vigil" was heard, followed by [rest]. False when no conversation could start. */
    internal fun startHandsFree(rest: String, handed: Handed? = null): Boolean {
        if (fixed == null || phase != Phase.IDLE || inCall() || !canListen()) { handed?.drop(); return false }
        talk++; job?.cancel(); silence()
        notice = ""; heard = ""; said = ""; written = ""; pending = null
        cut = null; falseStarts = 0; retries = 0; personal = false
        app.vigil.security.ai.Companion.cutOff = ""
        session.forgetWaiting()
        if (!takeFocus()) { log("Could not get audio focus for the wake reply"); handed?.drop(); return false }
        aloud = true
        talk++
        flinches = 0; tail = null; guessed = 0; doubted = 0; toldDoubt = false; resumed = false
        log("Answering your call")
        warm()
        openEars(handed)
        // No "Yes?": the tone said it, and the person goes on talking.
        if (rest.isBlank()) called(handed)
        else {
            preload = rest
            state = TalkState(Phase.LISTENING, listenAfter = true)
            beginTurn()
        }
        return true
    }

    /** A tap on the orb: start, talk over Vigil, or say "I am done". */
    fun tapOrb() {
        when (phase) {
            Phase.IDLE -> start()
            Phase.LISTENING -> turnParts.done()?.let {
                if (SpokenContext.noise(it)) stop() else {
                    following = false
                    verdict(TurnAssembler.Verdict.Turn(it))
                }
            } ?: stop()
            // A task on the phone has its own Stop button, and waits for taps of its own.
            Phase.THINKING -> if (!app.vigil.security.agent.AgentRunner.active) interrupt(voice = false)
            Phase.SPEAKING -> interrupt(voice = false)
        }
    }

    private fun canListen() = Licensing.has(Licensing.Feature.AI_ASSISTANT) && canRecognize() &&
        ContextCompat.checkSelfPermission(ctx, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED

    private fun locked() = ctx.getSystemService(android.app.KeyguardManager::class.java)?.isKeyguardLocked == true

    /** Stops the voice or the answer in the making, and listens. */
    private fun interrupt(voice: Boolean) {
        if (phase != Phase.SPEAKING && phase != Phase.THINKING) return
        if (!canListen()) { stop(); return }
        byVoice = voice
        resumed = !voice
        job?.cancel(); timeout?.cancel(); waiting = null
        stopBarge()
        if (phase == Phase.SPEAKING) {
            val chars = sayBase + heardChars()
            cut = said to chars
            app.vigil.security.ai.Companion.cutOff = Echo.upTo(said, chars)
            quiet()
            // A tap is sure. A voice may be an echo, so the answer goes on being written until words are heard.
            if (!voice) dropReply()
        } else {
            cut = null
            dropReply()
            LocalLlm.stop()
        }
        handle(TalkEvent.Interrupt)
    }

    /** Stops the sound and nothing else. */
    private fun quiet() { playbackTimeout?.cancel(); saying++; NeuralVoice.stop(); runCatching { tts?.stop() } }

    private fun dropReply() {
        val open = reply
        reply = null
        writer?.cancel(); writer = null
        open?.feed?.close()
        if (open?.done == false) LocalLlm.stop()
    }

    private fun heardChars(): Int {
        val natural = NeuralVoice.saidSoFar
        if (natural.isNotEmpty()) return natural.length
        if (spokenChars >= 0) return spokenChars
        // An engine that reports no positions: about fourteen characters a second.
        return if (spokeAt == 0L) 0 else ((SystemClock.elapsedRealtime() - spokeAt) * 14 / 1000).toInt()
    }

    private fun startBarge(natural: Boolean) {
        stopBarge()
        ears?.mode = Ears.Mode.DEAF
        if ((!state.listenAfter && state.questions == 0) || !VoicePrefs.talkOver(ctx) || falseStarts >= 2 || !canListen() || (locked() && fixed == null)) return
        val id = talk
        // "Hey." and the greeting are over before anybody could stop them.
        if (said.length <= SHORT_SAY) return
        // The ears can take the natural voice out of the microphone. The phone's own voice cannot be, so then only a tap stops it: listening
        // for loudness needs a second microphone session, which switches the sound of some phones back and forth.
        if (natural && ears != null) { ears?.fresh(); ears?.mode = Ears.Mode.OVER; return }
        if (Ears.fits()) return
        val monitor = BargeMonitor(BargeMonitor.headset(ctx)) { main.post { if (id == talk && phase == Phase.SPEAKING) interrupt(voice = true) } }
        PrivacyActivity.note(PrivacyActivity.Use.VOICE)
        if (monitor.start()) barge = monitor
    }

    private fun stopBarge() { barge?.stop(); barge = null; NeuralVoice.ducked = false }

    /** What seemed to be the person was Vigil itself or a noise: go on with the reply. */
    private fun falseStart(): Boolean {
        val (reply, chars) = cut ?: return false
        cut = null
        app.vigil.security.ai.Companion.cutOff = ""
        if (++falseStarts >= 2) notice = "ShieldLark keeps hearing itself. Tap the orb to interrupt, or use headphones."
        val growing = this.reply
        val rest = Echo.rest(growing?.text ?: reply, chars)
        if (rest.isBlank() && growing?.done != false) return false
        closeMic()
        if (growing != null) {
            sayBase = growing.text.length - rest.length
            growing.again(rest)
            state = state.copy(phase = Phase.SPEAKING)
            said = growing.text
            say(growing.feed)
            return true
        }
        handle(TalkEvent.Resume(rest))
        return true
    }

    /**
     * The greeting when the app is opened. "What's up?" is a question, so Vigil listens for the answer for a few seconds, and goes back to
     * waiting for "Hey Vigil" when there is none. Silent unless the phone welcomes sound.
     */
    fun greetOnOpen() {
        if (phase != Phase.IDLE || inCall()) return
        val id = ++talk
        screen(true)
        job = scope.launch {
            val text = app.vigil.security.ai.Companion.greeting(ctx)
            if (id != talk) return@launch
            val quiet = !mayGreetAloud(inCall(),
                audio.ringerMode == AudioManager.RINGER_MODE_NORMAL,
                runCatching { ctx.getSystemService(NotificationManager::class.java).currentInterruptionFilter > NotificationManager.INTERRUPTION_FILTER_ALL }.getOrDefault(true),
                audio.getStreamVolume(AudioManager.STREAM_MUSIC), audio.isMusicActive,
                ctx.getSystemService(AccessibilityManager::class.java)?.isTouchExplorationEnabled == true)
            val answer = VoicePrefs.continuous(ctx) && canListen()
            notice = if (answer) "" else "Tap the orb to reply."
            if (quiet || !takeFocus()) { said = text; notice = "Tap the orb to reply."; screen(false); return@launch }
            aloud = true
            cut = null; falseStarts = 0; retries = 0; heard = ""; written = ""; pending = null
            flinches = 0; tail = null; guessed = 0; doubted = 0; toldDoubt = false; resumed = false; log("Greeting")
            if (answer) { warm(); openEars(null); firstWait = GREET_WAIT_MS; greeted = true; unanswered = true }
            handle(TalkEvent.Start(text, answer))
        }
    }

    fun stop() {
        if (phase == Phase.IDLE) { talk++; job?.cancel(); silence(); return }
        handle(TalkEvent.Stop)
    }

    private fun handle(event: TalkEvent) {
        val continuous = when {
            fixed != null -> !fixed.once
            handsFree != null -> VoicePrefs.continuous(ctx) && !BackgroundPrefs.everyTime(ctx)
            else -> VoicePrefs.continuous(ctx)
        }
        val (next, action) = Conversation.step(state, event, tr("Goodbye."), continuous)
        val was = phase
        app.vigil.security.core.Quiet.talking = next.phase != Phase.IDLE
        state = next
        when (action) {
            null -> {}
            is TalkAction.Say -> { dropReply(); sayBase = 0; closeMic(); said = action.text; say(action.text) }
            TalkAction.Listen -> { stopBarge(); if (was != Phase.LISTENING) beginTurn() }
            is TalkAction.Ask -> {
                if (!VoicePrefs.talkOver(ctx)) {
                    closeMic()
                    ears?.stop()
                    ears = null
                }
                dropReply()
                heard = action.text
                written = ""
                pending = null
                ask(action.text)
            }
            TalkAction.End -> { dropReply(); if (was == Phase.THINKING && !app.vigil.security.agent.AgentRunner.active) LocalLlm.stop(); talk++; job?.cancel(); silence() }
        }
    }

    /** Closes the microphone, stops the voice and hands the sound back. */
    private fun silence() {
        timeout?.cancel(); waiting = null; closeMic(); stopBarge()
        ears?.stop(keep = BackgroundListening.running.value && !inCall()); ears = null; overheard = ""; calledAt = 0L; replayingWake = false; heardName = false; unsure = false; readyAt = 0L; tail = null
        if (unanswered && !greeted) CallGuard.nobody(SystemClock.elapsedRealtime())
        unanswered = false
        if (aloud) log("Talk ended")
        ticker?.cancel(); cut = null; preload = null; firstWait = null; greeted = false
        dropReply()
        val spoke = aloud
        app.vigil.security.ai.Companion.cutOff = ""
        // Only its own voice: the home screen stops itself when left, and that must not cut off a background answer.
        if (spoke) quiet()
        runCatching { tts?.stop(); tts?.shutdown() }
        engineGeneration++; tts = null; voiceReady = null; aloud = false
        focusLoss?.cancel(); focusLoss = null
        focus?.let { runCatching { audio.abandonAudioFocusRequest(it) } }
        focus = null
        if (Build.VERSION.SDK_INT >= 31) (modeListener as? AudioManager.OnModeChangedListener)?.let { runCatching { audio.removeOnModeChangedListener(it) } }
        modeListener = null
        screen(false)
        if (spoke) fixed?.ended()
    }

    private fun takeFocus(): Boolean {
        val request = AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN_TRANSIENT)
            .setAudioAttributes(attributes())
            .setOnAudioFocusChangeListener({ change ->
                // A notification that rings, or another app's short sound, is no reason to stop talking: Vigil used to cut itself off there.
                focusLoss?.cancel(); focusLoss = null
                when (change) {
                    AudioManager.AUDIOFOCUS_LOSS -> { log("Another app took the sound"); stop() }
                    AudioManager.AUDIOFOCUS_LOSS_TRANSIENT -> { log("Another app is making a sound")
                        val id = talk; focusLoss = scope.launch { delay(FOCUS_MS); if (id == talk && phase == Phase.SPEAKING) { log("It went on, so ShieldLark stopped"); stop() } } }
                    AudioManager.AUDIOFOCUS_LOSS_TRANSIENT_CAN_DUCK -> log("A short sound from another app")
                }
            }, main)
            .build()
        if (audio.requestAudioFocus(request) != AudioManager.AUDIOFOCUS_REQUEST_GRANTED) return false
        focus = request
        if (Build.VERSION.SDK_INT >= 31) {
            val calls = AudioManager.OnModeChangedListener { mode -> if (mode != AudioManager.MODE_NORMAL) stop() }
            runCatching { audio.addOnModeChangedListener(ctx.mainExecutor, calls); modeListener = calls }
        }
        return true
    }

    private fun attributes() = AudioAttributes.Builder()
        .setUsage(AudioAttributes.USAGE_ASSISTANT).setContentType(AudioAttributes.CONTENT_TYPE_SPEECH).build()

    // ── Speaking ─────────────────────────────────────────────────────

    private fun say(text: String) = say(SpeechFeed.of(text))

    private fun say(feed: SpeechFeed) {
        val id = ++saying
        if (inCall()) { stop(); return }
        spokeAt = SystemClock.elapsedRealtime(); spokenChars = -1
        // A missing completion callback on a greeting must not hold the wake session forever.
        playbackTimeout?.cancel()
        if (reply == null) {
            val limit = VoiceRecovery.playbackLimit(said.length)
            playbackTimeout = scope.launch {
                delay(limit)
                if (id == saying && phase == Phase.SPEAKING) { NeuralVoice.stop(); noVoice(id) }
            }
        }
        // The natural voice, where it is set up and this phone is fit for it; the phone's own voice otherwise.
        if (NeuralVoice.speak(ctx, feed, attributes(), done = { finished("$id:last") },
                failed = { rest -> main.post { if (id == saying && phase == Phase.SPEAKING) { feed.putBack(rest); startBarge(false); systemSay(feed) } } })) { startBarge(true); return }
        startBarge(false)
        systemSay(feed)
    }

    private fun systemSay(feed: SpeechFeed) {
        val id = saying
        fun go() {
            val engine = tts
            if (voiceReady != true || engine == null) { noVoice(id); return }
            scope.launch {
                var before = 0
                while (true) {
                    val part = withContext(Dispatchers.IO) { feed.take { id == saying } } ?: break
                    if (id != saying) return@launch
                    var ok = true
                    for (p in part.chunked(TextToSpeech.getMaxSpeechInputLength() - 1)) {
                        ok = ok && runCatching { engine.speak(p, TextToSpeech.QUEUE_ADD, null, "$id:$before") == TextToSpeech.SUCCESS }.getOrDefault(false)
                        before += p.length + 1
                    }
                    if (!ok) { noVoice(id); return@launch }
                }
                // The end is reported after everything in front of it has been heard.
                if (id != saying) return@launch
                if (runCatching { engine.playSilentUtterance(1, TextToSpeech.QUEUE_ADD, "$id:last") != TextToSpeech.SUCCESS }.getOrDefault(true)) {
                    noVoice(id)
                } else {
                    playbackTimeout?.cancel()
                    playbackTimeout = scope.launch {
                        delay(VoiceRecovery.playbackLimit(before))
                        if (saying==id && phase==Phase.SPEAKING) {
                            log("Playback completion timed out")
                            noVoice(id)
                        }
                    }
                }
            }
        }
        if (voiceReady != null) { go(); return }
        waiting = { if (saying==id && phase==Phase.SPEAKING) go() }
        // A previous turn may have been interrupted while Android was still preparing speech.
        // Give the new turn its own deadline even when it shares that pending engine.
        timeout?.cancel()
        timeout = scope.launch {
            delay(8_000)
            if (id==saying && voiceReady==null) noVoice(id)
        }
        if (tts != null) return
        val generation = ++engineGeneration
        try {
            tts = TextToSpeech(ctx) { status ->
                main.post {
                    if (generation != engineGeneration) return@post
                    val engine = tts ?: return@post
                    timeout?.cancel()
                    voiceReady = status == TextToSpeech.SUCCESS && runCatching { prepare(engine) }.getOrDefault(false)
                    val next = waiting
                    waiting = null
                    next?.invoke()
                }
            }
        } catch (_:Exception) {
            noVoice(id)
        }
    }

    private fun prepare(engine: TextToSpeech): Boolean {
        val language = if (I18n.code() == "en") "en" else I18n.code()
        val country = I18n.locale().country
        val voice = engine.voices.orEmpty()
            // Some engines name a voice's language with three letters ("spa"), so both sides are compared in that form.
            .filter { !it.isNetworkConnectionRequired && runCatching { it.locale.isO3Language == java.util.Locale(language).isO3Language }.getOrDefault(false) && TextToSpeech.Engine.KEY_FEATURE_NOT_INSTALLED !in it.features.orEmpty() }
            .sortedWith(compareByDescending<android.speech.tts.Voice> { it.locale.country == country }.thenByDescending { it.quality })
            .firstOrNull() ?: return false
        engine.setAudioAttributes(attributes())
        engine.setOnUtteranceProgressListener(object : UtteranceProgressListener() {
            override fun onStart(utteranceId: String?) {}
            override fun onRangeStart(utteranceId: String?, start: Int, end: Int, frame: Int) {
                // The utterance is named after how much was said before it.
                val before = utteranceId?.substringAfter(':')?.toIntOrNull() ?: return
                spokenChars = before + end
                // This voice does not give its sound away, so the orb moves with each word instead.
                VoiceLevel.set((0.45f + (end - start) * 0.05f).coerceAtMost(0.9f))
            }
            override fun onDone(utteranceId: String?) { finished(utteranceId) }
            @Deprecated("Deprecated in Java") override fun onError(utteranceId: String?) {
                main.post {
                    if (VoiceRecovery.belongs(saying,utteranceId) && phase==Phase.SPEAKING) noVoice(saying)
                }
            }
        })
        return engine.setVoice(voice) == TextToSpeech.SUCCESS
    }

    private fun finished(utterance: String?) {
        main.post {
            // A late report about a reply that was interrupted changes nothing.
            if (utterance != "$saying:last" || phase != Phase.SPEAKING) return@post
            playbackTimeout?.cancel()
            reply = null
            val id = talk
            tail = OwnTail(said, SystemClock.elapsedRealtime())
            stopBarge()
            cut = null
            app.vigil.security.ai.Companion.cutOff = ""
            // Let the speaker fall quiet before the microphone opens.
            job = scope.launch { delay(if (ears == null) 350 else 60); if (id == talk) handle(TalkEvent.Spoken) }
        }
    }

    /** The words stay on the screen, and the conversation goes on without sound. */
    private fun noVoice(id: Int) {
        if (saying!=id || phase!=Phase.SPEAKING) return
        log("Offline playback failed. Returning to listening")
        timeout?.cancel()
        playbackTimeout?.cancel()
        waiting=null
        stopBarge()
        engineGeneration++
        val current=++saying
        runCatching { tts?.stop(); tts?.shutdown() }
        tts=null
        voiceReady=null
        notice = "Voice playback failed. Check media volume and your offline voice. You can still speak."
        val r = reply
        job = scope.launch {
            while (r != null && !r.done && current == saying) delay(100)
            delay(500)
            if (current == saying && phase==Phase.SPEAKING) { reply = null; handle(TalkEvent.Spoken) }
        }
    }

    // ── Listening ────────────────────────────────────────────────────

    private fun closeMic() {
        val old = mic
        mic = null
        runCatching { old?.destroy() }
    }

    private fun failed(text: String) { stop(); notice = text }

    /** A new turn of the person's: it goes on across the recognizer's sessions until they are done. */
    private fun beginTurn() {
        val id = talk
        turnParts = TurnAssembler(VoicePrefs.pauseMs(ctx), idleMs = firstWait ?: handsFree?.followUpMs ?: if (state.questions > 0) FOLLOW_MS else if (!VoicePrefs.continuous(ctx)) 8_000L else TurnAssembler.IDLE_MS, interrupted = cut != null)
        following = state.questions > 0 && cut == null && preload == null && !byVoice && !resumed
        resumed = false; leftOut = 0
        val began = SystemClock.elapsedRealtime()
        turnBegan = began
        turnParts.start(began)
        firstWait = null
        heard = ""; retries = 0
        val afterVoice = byVoice
        byVoice = false
        mayBeEcho = afterVoice
        val first = preload?.let { turnParts.segment(it, began) }
        preload = null
        heard = turnParts.caption
        if (inCall() || (locked() && fixed == null)) { stop(); return }
        if (ears == null && Ears.supported(ctx) && !openEars(null)) return failed("Another app is using the microphone. Try again when it has finished.")
        val own = ears
        if (own != null) { if (own.mode != Ears.Mode.LISTEN && overheard.isEmpty() && !afterVoice) own.fresh(); own.mode = Ears.Mode.LISTEN } else listen()
        ticker?.cancel()
        ticker = scope.launch {
            // "Hey Vigil, stop" or "..., go ahead" is a whole turn already.
            if (first is TurnAssembler.Verdict.Turn && id == talk && phase == Phase.LISTENING) verdict(first)
            while (id == talk && phase == Phase.LISTENING) {
                delay(if (ears != null) 100 else 250)
                if (id != talk || phase != Phase.LISTENING) break
                // Called, and then nothing: say so, or it seems as if nobody heard.
                val now = SystemClock.elapsedRealtime()
                if (turnParts.waiting(now)) continue
                val since = if (calledAt == 0L || ears == null || heardName) calledAt else if (readyAt != 0L) maxOf(readyAt, calledAt) else if (now - calledAt > READY_MS) calledAt else 0L
                if (since != 0L && unsure) {
                    // It only sounded a little like "Hey Vigil", and no words came: nobody called.
                    if (turnParts.caption.isEmpty() && now - since > (if (turnParts.quiet && !turnParts.hasSpeech(now)) CONFIRM_MS else 2 * NOISY_MS)) { log("Only a sound, nobody called"); stop(); break }
                } else if (since != 0L && now - since >= (if (heardName) 350L else ANSWER_CALL_MS) && (turnParts.quiet || (turnParts.caption.isEmpty() && (!turnParts.hasSpeech(now) || now - since >= NOISY_MS)))) {
                    log("Answering Hey ShieldLark")
                    calledAt = 0L; replayingWake = false; heardName = false; firstWait = FIRST_WAIT_MS; resumed = true
                    handle(TalkEvent.Resume(tr(HERE.random()))); break
                }
                // A voice "heard" over Vigil with no words after it was an echo or a noise.
                if (afterVoice && !turnParts.requestedQuiet && (ears == null || !gotWords) && !turnParts.hasSpeech(now) && turnParts.caption.isEmpty() && SystemClock.elapsedRealtime() - began > (if (ears == null) 4_000 else 2_500) && falseStart()) break
                // In the background a noisy room must not hold the follow-up window open.
                val wait = handsFree?.followUpMs
                val lapsed = wait != null && turnParts.lapsed(now, wait)
                verdict(if (lapsed) TurnAssembler.Verdict.Idle else turnParts.tick(SystemClock.elapsedRealtime()))
            }
        }
    }

    private fun verdict(v: TurnAssembler.Verdict) {
        when (v) {
            TurnAssembler.Verdict.Keep -> {}
            TurnAssembler.Verdict.Idle -> {
                val unasked = greeted
                greeted = false
                if (unasked) unanswered = false
                log(if (unasked) "No answer to the greeting" else "Nothing was said for a while")
                handle(TalkEvent.Silence)
                notice = if (unasked) "" else "I stopped listening after a long quiet. Tap the orb to go on."
            }
            is TurnAssembler.Verdict.Turn -> {
                if (unsure && calledAt != 0L) { stop(); return }
                if (SpokenContext.noise(v.text)) {
                    heard = ""
                    log("Ignored an incomplete sound")
                    return
                }
                if (acknowledgeName(v.text, afterCall(v.text))) return
                if (following && WakePhrase.match(v.text, BackgroundPrefs.taught(ctx)) == null) {
                    if (!forMe(v.text)) { leaveOut(); return }
                    guessed = if (forMe(v.text, 1)) 0 else guessed + 1
                } else guessed = 0
                doubted = 0
                settled()
                closeMic(); greeted = false; unanswered = false; CallGuard.somebody()
                log("Heard what you said")
                val reply = cut?.first
                if (ears == null && mayBeEcho && reply != null && Echo.isEcho(v.text, reply) && falseStart()) return
                cut = null
                // A follow-up may say the wake phrase again.
                val text = WakePhrase.match(v.text, BackgroundPrefs.taught(ctx))?.rest?.ifBlank { null } ?: v.text
                heard = text
                handle(TalkEvent.Heard(text))
            }
        }
    }

    /** One session of the recognizer. It ends by itself at a short pause, and another follows while the turn goes on. */
    private fun listen() {
        closeMic()
        if (phase != Phase.LISTENING) return
        if (inCall() || (locked() && fixed == null)) { stop(); return }
        if (Build.VERSION.SDK_INT < 31 || !androidRecognizes()) return failed("On-device dictation is unavailable on this phone.")
        val id = talk
        runCatching {
            val ear = SpeechRecognizer.createOnDeviceSpeechRecognizer(ctx)
            mic = ear
            ear.setRecognitionListener(object : RecognitionListener {
                private fun current() = id == talk && mic === ear
                private fun now() = SystemClock.elapsedRealtime()
                private fun first(data: Bundle?) = data?.getStringArrayList(SpeechRecognizer.RESULTS_RECOGNITION)?.firstOrNull().orEmpty()
                private fun again(wait: Long) {
                    closeMic()
                    scope.launch { delay(wait); if (id == talk && phase == Phase.LISTENING && mic == null) listen() }
                }
                override fun onResults(data: Bundle?) {
                    if (!current()) return
                    retries = 0
                    val raw = first(data)
                    byName(raw)
                    val rest = if (turnParts.empty) afterCall(raw) else raw
                    if (acknowledgeName(raw, rest)) { again(50); return }
                    named(raw, rest)
                    val v = turnParts.segment(rest, now())
                    heard = turnParts.caption
                    again(50)
                    verdict(v); flood()
                }
                override fun onPartialResults(partialResults: Bundle?) {
                    if (!current()) return
                    turnParts.partial(first(partialResults), now())
                    heard = turnParts.caption
                }
                override fun onError(error: Int) {
                    if (!current()) return
                    turnParts.sessionEnded()
                    when (error) {
                        // Only quiet, or a sound that was no words: the person may still be thinking.
                        SpeechRecognizer.ERROR_NO_MATCH, SpeechRecognizer.ERROR_SPEECH_TIMEOUT -> again(100)
                        SpeechRecognizer.ERROR_LANGUAGE_NOT_SUPPORTED, SpeechRecognizer.ERROR_LANGUAGE_UNAVAILABLE ->
                            failed("This phone has no on-device speech for your language. Add it in the phone's voice input settings.")
                        SpeechRecognizer.ERROR_INSUFFICIENT_PERMISSIONS -> failed("Microphone access is off. You can still type in Ask ShieldLark.")
                        // Busy, restarted or disconnected: tried again a few times before giving up.
                        else -> if (++retries <= 4) again(400L * retries)
                            else failed("Could not transcribe locally. Check the installed speech language and try again.")
                    }
                }
                override fun onReadyForSpeech(params: Bundle?) {}
                override fun onBeginningOfSpeech() { if (current()) turnParts.speechBegan(now()) }
                // Android gives about -2 for silence and 10 for a clear voice.
                override fun onRmsChanged(rmsdB: Float) { if (current()) VoiceLevel.set((rmsdB - 1f) / 9f) }
                override fun onBufferReceived(buffer: ByteArray?) {}
                override fun onEndOfSpeech() { if (current()) turnParts.speechEnded(now()) }
                override fun onEvent(eventType: Int, params: Bundle?) {}
            })
            val pause = VoicePrefs.pauseMs(ctx)
            PrivacyActivity.note(PrivacyActivity.Use.VOICE)
            ear.startListening(Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH)
                .putExtra(RecognizerIntent.EXTRA_LANGUAGE_MODEL, RecognizerIntent.LANGUAGE_MODEL_FREE_FORM)
                .putExtra(RecognizerIntent.EXTRA_LANGUAGE, I18n.locale().toLanguageTag())
                .putExtra(RecognizerIntent.EXTRA_PARTIAL_RESULTS, true)
                // Android says these may have no effect; the turn is put together here either way.
                .putExtra(RecognizerIntent.EXTRA_SPEECH_INPUT_COMPLETE_SILENCE_LENGTH_MILLIS, pause)
                .putExtra(RecognizerIntent.EXTRA_SPEECH_INPUT_POSSIBLY_COMPLETE_SILENCE_LENGTH_MILLIS, pause)
                .putExtra(RecognizerIntent.EXTRA_PREFER_OFFLINE, true))
        }.onFailure { CrashReporter.recordCaught("VoiceTalk.listen", it); failed("Could not start local dictation.") }
    }

    // ── Words ────────────────────────────────────────────────────────

    private fun masks() = Masks(tr("a private number"), tr("a link"), tr("an email address"),
        tr("private"), tr("I stopped there because the message is long."))

    /** The same assistant path as typed chat, with its earlier turns and read-only tools. */
    private fun ask(question: String) {
        val id = talk
        val mine = Reply()
        reply = mine
        writer = scope.launch {
            val away = handsFree
            if (away != null) {
                if (away.locked()) {
                    personal = false
                    val text = away.lockedReply(question)
                    if (id == talk) answered(mine, text)
                    return@launch
                }
                personal = true
                session.screenless = { away.screenless() }
            }
            session.handsFree = away != null
            var early: Job? = null
            val here = this
            // A task on the phone takes longer than an answer and has its own limits and Stop button.
            val patience = if (app.vigil.security.agent.AgentFlow.requests(ctx, question) != null) 30 * 60_000L else 120_000L
            val answer = withTimeoutOrNull(patience) {
                snapshotFlow { session.busy }.first { !it }
                if (id != talk) return@withTimeoutOrNull null
                val previous = session.turns.lastOrNull()
                session.send(question, own = true, talking = true)
                // Only now: until the new question has begun, an interrupted answer may still be writing.
                early = here.launch { sayWhileWriting(mine, id) }
                snapshotFlow { session.busy }.first { !it }
                session.turns.lastOrNull()?.takeUnless { it === previous }?.answer
            }
            early?.cancel()
            if (id != talk || reply !== mine) return@launch
            if (answer == null) { LocalLlm.stop(); answered(mine, tr("That is taking too long. Try again.")); return@launch }
            val smallTalk = runCatching { AssistantIntents.classify(I18n.question(question)) }.getOrNull()
                .let { it == AssistantIntents.Intent.GREETING || it == AssistantIntents.Intent.THANKS }
            // A card's model note is written with the earlier turns in front of it, and does not carry their mark.
            val note = answer.card?.aiNote?.takeUnless { session.turns.any { it.answer.quoted } }
            val card = answer.card
            written = when {
                card != null -> (listOf(tr(note ?: card.summary), tr(card.stepsTitle) + ".") + card.steps.map { "• " + tr(it) }).joinToString("\n")
                answer.source == app.vigil.security.ai.AiAssistant.MODEL -> answer.text
                else -> I18n.trWhole(answer.text)
            }
            // A call or draft waits for a tap, so its button is offered under the orb too.
            pending = answer.action?.takeUnless { answer.runNow }
            // The person asked aloud and switched this on: their alerts, messages and mail are read to them. Codes, numbers and
            // links are left out, what holds a secret is never in the text, and a locked phone does not get this far.
            val outLoud = !locked() && card == null && (answer.action == null || answer.source in inboxSources) &&
                (requestedReading(question, answer.source) ||
                    readable(answer.source, answer.quoted, answer.spoken != null) && automaticReading(answer.source) { VoicePrefs.readAloud(ctx, it) })
            val text = if (outLoud) speakable(if (answer.verbatim) answer.text else written, masks(), 1_200) else answer.spoken ?: when (voicing(answer.source, answer.quoted, smallTalk)) {
                Voicing.SCREEN -> when {
                    locked() -> tr("Unlock your phone first.")
                    answer.source == "Vault" -> tr("I keep vault details private. Unlock your vault to check them.")
                    card != null -> speakable(tr(card.summary), masks())
                    answer.source.startsWith("Event log") || answer.source == "Your alerts" ->
                        tr("I found a warning. Say read it aloud when you're ready.")
                    !answer.quoted && answer.source == "ShieldLark local checks" -> speakable(answer.text, masks())
                    else -> tr("This result may include private details. You can use the speaker button to hear it.")
                }
                Voicing.STATUS -> statusText()
                Voicing.ANSWER -> {
                    val full = when {
                        card != null -> tr(note ?: card.summary)
                        answer.source == app.vigil.security.ai.AiAssistant.MODEL -> answer.text
                        else -> tr(answer.text)
                    }
                    speakable(full, masks(), if (card != null) 900 else if (answer.source == app.vigil.security.ai.AiAssistant.MODEL) 1_200 else 600)
                }
            }
            answered(mine, if (handsFree == null) text else background(question, answer, text))
        }
    }

    /** The whole answer is there: what was not said yet is said. */
    private fun answered(r: Reply, text: String) {
        if (reply !== r) return
        r.grow(text)
        r.end()
        when (phase) {
            Phase.THINKING -> begin(r)
            Phase.SPEAKING -> said = r.text
            else -> {}   // talked over: kept in case that was only a noise
        }
    }

    private fun begin(r: Reply) {
        handle(TalkEvent.Begun)
        if (phase != Phase.SPEAKING) return
        closeMic()
        said = r.text
        sayBase = 0
        say(r.feed)
    }

    /** Says each sentence as soon as it is written and checked, so the person does not wait for the last one. */
    private suspend fun sayWhileWriting(r: Reply, id: Int): Unit = kotlinx.coroutines.coroutineScope {
        var filler: Job? = null
        app.vigil.security.ai.AiAssistant.aloud.collect { sure ->
            if (id != talk || reply !== r || sure == null) return@collect
            // Locked in the middle of it, so nothing more is said aloud.
            if (handsFree?.locked() == true) return@collect
            if (sure.isBlank()) {
                filler?.cancel()
                filler = launch {
                    delay(FILLER_MS)
                    if (id != talk || reply !== r || phase != Phase.THINKING || r.text.isNotEmpty() || filledLast) { filledLast = false; return@launch }
                    filledLast = true
                    r.add(listOf(tr(app.vigil.security.ai.SpokenPrompt.FILLERS.random())))
                    begin(r)
                }
                return@collect
            }
            filler?.cancel()
            if (r.grow(speakable(sure, masks(), 1_200))) { if (phase == Phase.THINKING) begin(r) else if (phase == Phase.SPEAKING) said = r.text }
        }
    }

    /** Nothing of a background conversation is on a screen: what has to be seen or tapped is asked again in Vigil. */
    private fun background(question: String, answer: app.vigil.security.ai.Answer, text: String): String {
        val hf = handsFree ?: return text
        // The orb keeps the button for when the person comes back to Vigil.
        if (fixed != null) pending = null
        // Locked while the answer was being worked out.
        if (hf.locked()) { personal = false; return tr("Unlock your phone to hear the answer.") }
        val tap = session.heldForTap || (answer.action != null && !answer.runNow)
        if (!tap || answer.source in inboxSources) return text
        session.forgetWaiting()
        hf.needsScreen(question)
        return tr("I need your confirmation. Tap the ShieldLark notification to continue.")
    }

    private suspend fun statusText(): String = compose("", withHello = false)

    /** The status as it is right now, from the same health list as the rest of the app. */
    private suspend fun compose(name: String, withHello: Boolean): String {
        val items = withContext(Dispatchers.IO) { runCatching { PersonalAi.health(ctx) }.getOrNull() }
        val watching = items?.filter { it.id in WATCHING && it.state != FeatureHealth.State.REQUIRES_LICENSE }
        val now = System.currentTimeMillis()
        val lines = greeting(java.util.Calendar.getInstance().get(java.util.Calendar.HOUR_OF_DAY),
            if (name.isBlank()) "" else raw(name),
            watching?.filter { it.state == FeatureHealth.State.ACTIVE }?.map { tr(it.name) },
            watching?.filter { it.state != FeatureHealth.State.ACTIVE }?.map { tr(it.name) },
            IncidentCorrelationEngine.active.value.size,
            PersonalAi.recent(EventLog.current(), now).count { it.isThreat })
        return (if (withHello) lines else lines.drop(1)).joinToString(" ") { tr(it) }
    }
}
