@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ai.live

import android.content.Context
import android.graphics.Bitmap
import android.os.PowerManager
import android.os.SystemClock
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AutoAwesome
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import app.vigil.security.ai.AiTier
import app.vigil.security.ai.LocalLlm
import app.vigil.security.core.CrashReporter
import app.vigil.security.core.Prefs
import app.vigil.security.core.Severity
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.i18n.tr
import app.vigil.security.ui.EventNav
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.announced
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.screens.rememberReadAloud
import app.vigil.security.ui.theme.color
import app.vigil.security.ui.toggleRow
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date

/** One look at a time in the whole app, and a card that is left stops only its own look, never the next card's. */
private object LiveDesk {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val turn = Mutex()
    /** Held while a card packs up, so that no new look starts under it. */
    private val packing = Mutex()
    private val open = HashSet<Any>()
    @Volatile private var looking: Any? = null

    fun enter(card: Any) { synchronized(open) { open += card } }

    suspend fun look(ctx: Context, card: Any, scene: LiveScene, frame: Bitmap?): LiveView? = turn.withLock {
        // The card may have been left while it waited for its turn.
        currentCoroutineContext().ensureActive()
        if (!packing.withLock { synchronized(open) { (card in open).also { if (it) looking = card } } }) return@withLock null
        val view = try { LiveAi.look(ctx, scene, frame) } catch (e: Exception) { CrashReporter.recordCaught("LiveAi.look", e); null } finally { looking = null }
        currentCoroutineContext().ensureActive()
        view
    }

    /** Stops this card's look. The model is only told to pack up when no other live card has come up in the meantime. */
    fun leave(ctx: Context, card: Any) {
        synchronized(open) { if (!open.remove(card)) return }
        scope.launch {
            packing.withLock {
                if (synchronized(open) { looking === card || (looking == null && open.isEmpty()) })
                    try { LiveAi.leave(ctx) } catch (e: Exception) { CrashReporter.recordCaught("LiveAi.leave", e) }
            }
        }
    }
}

/**
 * "Vigil's AI · live": what the AI on this phone makes of the screen it is on, while the screen is open. An addition to the
 * detectors on that screen and never their voice: their warnings stay as they are, and this card never sounds calmer.
 *
 * [scene] and [frame] are called about once a second and now and then, off the main thread; [scene] without facts means that
 * nothing is running. [moving] is false for one still picture. Where a screen has two of these cards only one is [active];
 * the other one offers [onTakeOver].
 */
@Composable
fun LiveAiCard(
    kind: LiveKind,
    scene: () -> LiveScene,
    frame: (() -> Bitmap?)? = null,
    modifier: Modifier = Modifier,
    moving: Boolean = true,
    active: Boolean = true,
    onTakeOver: (() -> Unit)? = null,
) {
    if (!remember { Prefs.aiWatchesScans }) return
    var paused by rememberSaveable { mutableStateOf(false) }
    var speak by rememberSaveable { mutableStateOf(false) }
    SectionCard(modifier = modifier) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Filled.AutoAwesome, contentDescription = null, modifier = Modifier.size(20.dp), tint = MaterialTheme.colorScheme.primary)
            Spacer(Modifier.width(8.dp))
            Text("ShieldLark's AI · live", Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.onSurface)
        }
        if (!active) {
            Quiet("The AI is watching another part of this screen.")
            onTakeOver?.let { OutlinedButton(it, Modifier.heightIn(min = 48.dp)) { Text("Watch here instead") } }
        } else key(kind) {
            Live(kind, scene, frame, moving, paused, speak, { paused = it }, { speak = it })
        }
    }
}

@Composable
private fun Quiet(text: String) = Text(text, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)

@Composable
private fun Live(kind: LiveKind, scene: () -> LiveScene, frame: (() -> Bitmap?)?, moving: Boolean, paused: Boolean, speak: Boolean,
                 onPause: (Boolean) -> Unit, onSpeak: (Boolean) -> Unit) {
    val ctx = LocalContext.current.applicationContext
    val owner = LocalLifecycleOwner.current
    val currentScene by rememberUpdatedState(scene)
    val currentFrame by rememberUpdatedState(frame)
    val card = remember { Any() }
    val facts = remember { MutableStateFlow(LiveScene(kind, emptyList())) }
    val state = remember { MutableStateFlow(LiveUi()) }
    val hasFrame = frame != null
    val watch = remember(hasFrame, moving) {
        val power = ctx.getSystemService(PowerManager::class.java)
        LiveWatch<Bitmap>(
            scene = { facts.value },
            frame = if (hasFrame) ({ currentFrame?.let { take -> runCatching(take).onFailure { CrashReporter.recordCaught("LiveAiCard.frame", it) }.getOrNull() } }) else null,
            moving = moving,
            rest = { LiveRest.of(LocalLlm.heat(ctx), AiTier.HOT, power.isPowerSaveMode) },
            available = { LiveAi.available(ctx) },
            installed = { LocalLlm.strongPlanner(ctx) },
            sees = { LiveAi.sees(ctx) },
            look = { s, picture -> LiveDesk.look(ctx, card, s, picture) },
            now = SystemClock::elapsedRealtime,
            sleep = { delay(it) },
            show = { state.value = it },
        )
    }

    if (!paused) {
        DisposableEffect(owner) {
            val watcher = LifecycleEventObserver { _, e ->
                if (e == Lifecycle.Event.ON_RESUME) LiveDesk.enter(card) else if (e == Lifecycle.Event.ON_STOP) LiveDesk.leave(ctx, card)
            }
            owner.lifecycle.addObserver(watcher)
            onDispose { owner.lifecycle.removeObserver(watcher); LiveDesk.leave(ctx, card) }
        }
        LaunchedEffect(owner, watch) {
            owner.lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
                // Read on its own clock, so that a new warning shows at once even while the AI is still busy with a look.
                launch(Dispatchers.Default) {
                    while (true) {
                        try { facts.value = currentScene() } catch (e: Exception) { CrashReporter.recordCaught("LiveAiCard.scene", e) }
                        delay(LiveWatch.TICK_MS)
                    }
                }
                withContext(Dispatchers.IO) { watch.run() }
            }
        }
    }

    val ui by state.collectAsState()
    val now by facts.collectAsState()
    if (ui.phase == LivePhase.NEEDS_MODEL && ui.view == null && !paused) {
        Quiet("The live AI needs Smart or Max on this phone.")
        OutlinedButton({ EventNav.request.value = "assistant" }, Modifier.heightIn(min = 48.dp)) { Text("Get Smart or Max") }
        return
    }

    val concern = ui.concern(now.risk)
    concern?.let { ConcernLine(it) }
    ui.view?.let { v ->
        // The model's own words: shown as they are, never looked up as if they were Vigil's.
        if (v.seeing.isNotBlank()) Text(raw(v.seeing), style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.onSurface)
        if (v.next.isNotBlank()) {
            Text("What to do next", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurface)
            Text(raw(v.next), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurface)
        }
    }
    val status = if (paused) "Paused. The AI is not looking." else when (ui.phase) {
        LivePhase.STARTING -> "Getting ready…"
        LivePhase.LOOKING -> "Looking…"
        LivePhase.WATCHING -> "Watching. It looks again when something changes."
        LivePhase.IDLE -> "Nothing to watch yet. Start a scan or take a picture, and the AI looks along."
        LivePhase.NO_ANSWER -> "The AI had no answer this time. It tries again by itself."
        LivePhase.HEAT -> "Resting while the phone cools down. ShieldLark's own checks keep working."
        LivePhase.SAVER -> "Resting because battery saver is on. ShieldLark's own checks keep working."
        LivePhase.HELD, LivePhase.NEEDS_MODEL -> "The AI can't run right now. ShieldLark's own checks keep working."
    }
    Row(verticalAlignment = Alignment.CenterVertically) {
        if (!paused && ui.phase == LivePhase.LOOKING) { CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp); Spacer(Modifier.width(8.dp)) }
        Quiet(status)
    }
    ui.view?.let { v ->
        val at = DateFormat.getTimeInstance(DateFormat.MEDIUM).format(Date(v.at))
        Text("Last look at $at", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(if (v.byCamera) "It looked at the camera picture and the detectors." else "It used only the detectors, not the camera.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
    FlowRow(horizontalArrangement = Arrangement.spacedBy(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        OutlinedButton({ onPause(!paused) }, Modifier.heightIn(min = 48.dp)) { Text(if (paused) "Resume" else "Pause") }
        Row(Modifier.toggleRow(speak, onChange = onSpeak), verticalAlignment = Alignment.CenterVertically) {
            Text("Speak", color = MaterialTheme.colorScheme.onSurface)
            Spacer(Modifier.width(8.dp))
            Switch(checked = speak, onCheckedChange = null)
        }
    }
    if (speak && !paused) Speaker(concern ?: Concern.NONE, ui.view)
    Text("The AI on this phone can be wrong, and finding nothing is not proof. It adds to ShieldLark's own warnings on this screen and never replaces them.",
        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

private fun words(c: Concern) = when (c) {
    Concern.NONE -> "Nothing stands out right now"
    Concern.LOOK -> "Worth a closer look"
    Concern.WARN -> "Warning: take this seriously"
}

/** Icon and words, never color alone. Only this line is read out by itself, and only when the concern changes. */
@Composable
private fun ConcernLine(c: Concern) {
    val (icon, color) = when (c) {
        Concern.NONE -> Icons.Filled.Visibility to MaterialTheme.colorScheme.onSurface
        Concern.LOOK -> Icons.Filled.Search to Severity.MEDIUM.color()
        Concern.WARN -> Icons.Filled.Warning to Severity.HIGH.color()
    }
    Row(verticalAlignment = Alignment.CenterVertically) {
        Icon(icon, contentDescription = null, modifier = Modifier.size(24.dp), tint = color)
        Spacer(Modifier.width(8.dp))
        Text(words(c), Modifier.announced(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold, color = color)
    }
}

/** Says a concern aloud when it goes up, with the voice that reads the assistant's replies. Works without a network. */
@Composable
private fun Speaker(concern: Concern, view: LiveView?) {
    var problem by remember { mutableStateOf<String?>(null) }
    val say = rememberReadAloud { problem = it }
    val rise = remember { ConcernRise() }
    LaunchedEffect(concern) {
        if (rise.rose(SystemClock.elapsedRealtime(), concern)) {
            val next = view?.takeIf { it.concern == concern }?.next.orEmpty()
            say(tr(words(concern)) + ". " + raw(next))
        }
    }
    problem?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
}
