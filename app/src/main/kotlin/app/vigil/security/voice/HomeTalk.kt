package app.vigil.security.voice

import android.app.ActivityManager
import android.app.Application
import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.os.PowerManager
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.ViewModelStore
import app.vigil.security.edition.Edition
import app.vigil.security.i18n.tr
import app.vigil.security.ui.screens.AssistantSession
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob

/**
 * The home orb's conversation, held by the app and not by its screen, so it can go on when the person opens another app or
 * another screen of Vigil. Android lets the microphone work there only behind a notice the person can see and stop
 * ([VigilListenService], started while Vigil is still on screen). Without that notice the talk ends on leaving, as before.
 */
internal object HomeTalk {
    /** How long Vigil waits for the next words while another app is in front. */
    const val FOLLOW_UP_MS = 30_000L
    private val models = ViewModelStore()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var held: VoiceTalk? = null

    fun session(ctx: Context): AssistantSession =
        ViewModelProvider(models, ViewModelProvider.AndroidViewModelFactory.getInstance(ctx.applicationContext as Application))[AssistantSession::class.java]

    fun of(ctx: Context): VoiceTalk = held ?: VoiceTalk(ctx.applicationContext, session(ctx), scope).also { held = it }

    fun stop() { held?.stop() }

    /** The talk may outlive the screen. */
    fun goesOn(ctx: Context) = Edition.FULL && VoicePrefs.keepTalking(ctx) && BackgroundListening.running.value && !locked(ctx)

    /** Call while Vigil is on screen, once a talk has begun. */
    fun begun(ctx: Context) { if (Edition.FULL && VoicePrefs.keepTalking(ctx) && held?.phase != Phase.IDLE) BackgroundListening.start(ctx) }

    /** Vigil was left, or this screen of it. */
    fun left(ctx: Context) { if (!goesOn(ctx)) stop() }

    /** Back in Vigil with nothing being said: the microphone notice goes, unless background listening is on. */
    fun back(ctx: Context) {
        if (Edition.FULL && BackgroundListening.running.value && !BackgroundPrefs.on(ctx) && (held?.phase ?: Phase.IDLE) == Phase.IDLE)
            ctx.stopService(Intent(ctx, VigilListenService::class.java))
    }

    fun locked(ctx: Context) = ctx.getSystemService(KeyguardManager::class.java)?.isKeyguardLocked != false ||
        ctx.getSystemService(PowerManager::class.java)?.isInteractive != true

    /** No window of Vigil's is on screen, and Android would not let it open one. */
    fun screenless(): Boolean {
        val state = ActivityManager.RunningAppProcessInfo()
        ActivityManager.getMyMemoryState(state)
        return state.importance > ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND &&
            !app.vigil.security.overlay.VigilAccessibilityService.connected.value
    }

    /** The rules for the orb's talk while another app is in front, or null while Vigil itself is. */
    fun away(ctx: Context): HandsFree? = if (AppOpens.shown) null else object : HandsFree {
        override val followUpMs = FOLLOW_UP_MS
        override val once = false
        override fun locked() = HomeTalk.locked(ctx)
        override fun screenless() = HomeTalk.screenless()
        override suspend fun lockedReply(question: String) = tr("Unlock your phone first. I do not act or read private things while it is locked.")
        override fun needsScreen(question: String) {
            PendingAsk.put(question)
            BackgroundListening.post(ctx, BackgroundListening.NEEDS_SCREEN, tr("ShieldLark needs your screen"), tr("Tap to open ShieldLark and finish what you asked."), "assistant")
        }
        override fun ended() {}
    }
}
