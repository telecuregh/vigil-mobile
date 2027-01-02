package app.vigil.security.ui.screens

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.vigil.security.i18n.Text
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.toggleRow
import app.vigil.security.voice.BackgroundListening
import app.vigil.security.voice.BackgroundPrefs
import app.vigil.security.voice.EarState

/** Settings: talking with Vigil while it is closed or minimized. Shown only where Edition.FULL. */
@Composable
internal fun BackgroundListeningSettings() {
    val ctx = LocalContext.current.applicationContext
    var every by remember { mutableStateOf(BackgroundPrefs.everyTime(ctx)) }
    var buzz by remember { mutableStateOf(BackgroundPrefs.buzz(ctx)) }
    val running by BackgroundListening.running.collectAsStateWithLifecycle()
    val problem by BackgroundListening.problem.collectAsStateWithLifecycle()
    val switch = rememberBackgroundSwitch()
    val on = switch.on
    fun toggle(wanted: Boolean) = switch.set(wanted)

    SectionCard("Background listening") {
        Row(Modifier.fillMaxWidth().toggleRow(on) { toggle(it) }, verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Keep listening in the background")
                Text("Say \"Hey ShieldLark\" while ShieldLark is closed or minimized. Speech is recognized on this phone.", style = MaterialTheme.typography.bodySmall)
            }
            Switch(checked = on, onCheckedChange = null)
        }
        if (on && !running) {
            Text("Hey ShieldLark is switched on, but listening has stopped.")
            Button({ toggle(true) }) { Text("Start listening again") }
        } else if (on) {
            val ear by BackgroundListening.ear.collectAsStateWithLifecycle()
            when (ear) {
                EarState.HEARS -> Text("Listening for Hey ShieldLark")
                EarState.MUTED -> Text("The microphone is silent. Check Microphone access in Android Quick Settings.")
                EarState.SILENCED -> Text("Another app is using the microphone. ShieldLark will retry automatically.")
                EarState.OFF -> if (problem.isEmpty()) Text("Waiting to listen for Hey ShieldLark")
            }
        }
        var keep by remember { mutableStateOf(app.vigil.security.voice.VoicePrefs.keepTalking(ctx)) }
        Row(Modifier.fillMaxWidth().toggleRow(keep) { keep = it; app.vigil.security.voice.VoicePrefs.setKeepTalking(ctx, it) }, verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Keep talking when I leave ShieldLark")
                Text("A talk you start with the orb goes on while you use other apps. When it ends, \"Hey ShieldLark\" works for 30 more minutes, or until you press Stop.", style = MaterialTheme.typography.bodySmall)
            }
            Switch(checked = keep, onCheckedChange = null)
        }
        Row(Modifier.fillMaxWidth().toggleRow(every) { every = it; BackgroundPrefs.setEveryTime(ctx, it) }, verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Require \"Hey ShieldLark\" every time")
                Text("When off, you can keep talking for about 30 seconds after an answer without saying it again.", style = MaterialTheme.typography.bodySmall)
            }
            Switch(checked = every, onCheckedChange = null)
        }
        Row(Modifier.fillMaxWidth().toggleRow(buzz) { buzz = it; BackgroundPrefs.setBuzz(ctx, it) }, verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Buzz when ShieldLark hears you")
                Text("A short buzz when you say \"Hey ShieldLark\". On a table it can sound like a noise.", style = MaterialTheme.typography.bodySmall)
            }
            Switch(checked = buzz, onCheckedChange = null)
        }
        Text("Make ShieldLark your phone's assistant, and holding the side button opens it listening. In the phone's settings choose Digital assistant app, then ShieldLark.", style = MaterialTheme.typography.bodySmall)
        Button({ runCatching { ctx.startActivity(android.content.Intent(android.provider.Settings.ACTION_VOICE_INPUT_SETTINGS).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)) } }) { Text("Choose the phone's assistant") }
        if (app.vigil.security.voice.neural.WakeTraining.available(ctx)) {
            val trained = remember { app.vigil.security.voice.neural.WakeTraining.trained(ctx) }
            Text(if (trained) "ShieldLark has saved your wake phrase." else "ShieldLark does not know your voice yet. Teach it how you say \"Hey ShieldLark\": it takes half a minute and helps most when it does not hear you.", style = MaterialTheme.typography.bodySmall)
            Button({ app.vigil.security.ui.EventNav.request.value = "train" }) { Text(if (trained) "Teach it again" else "Teach it my voice") }
            val own = app.vigil.security.voice.neural.OwnVoice
            if (own.fits(ctx)) Text(if (own.active(ctx)) "While you talk, ShieldLark listens only to you." else "Does the television confuse it? Under Teach it my voice, turn on Listen only to me.", style = MaterialTheme.typography.bodySmall)
        }
        if (app.vigil.security.voice.neural.Ears.fits() && !app.vigil.security.voice.neural.Ears.supported(ctx))
            Button({ app.vigil.security.voice.neural.Ears.again(ctx); BackgroundListening.problem.value = ""; switch.set(true) }) { Text("Try again") }
        if (on && running && problem.isEmpty()) WakeTest(ctx)
        if (problem.isNotEmpty()) Text(problem, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        Text("This uses noticeably more battery, because the microphone and speech recognition keep running. Android shows its microphone indicator and ShieldLark keeps a notification with Pause and Stop.",
            style = MaterialTheme.typography.bodySmall)
        Text("While the phone is locked, ShieldLark answers only general questions. Anything that needs a tap waits until you open ShieldLark. After a restart or update, tap the notification to start listening again. Some phones close background apps to save battery.",
            style = MaterialTheme.typography.bodySmall)
    }
}

/** Turning "Hey Vigil" on and off, with the permissions it needs. */
internal class BackgroundSwitch(val on: Boolean, val set: (Boolean) -> Unit)

@Composable
internal fun rememberBackgroundSwitch(): BackgroundSwitch {
    val ctx = LocalContext.current.applicationContext
    var on by remember { mutableStateOf(BackgroundPrefs.on(ctx)) }
    val running by BackgroundListening.running.collectAsStateWithLifecycle()
    // The notification's Stop button turns the setting off while this is on screen.
    LaunchedEffect(running) { on = BackgroundPrefs.on(ctx) }
    fun enable() {
        val why = BackgroundListening.blocked(ctx)
        if (why != null) { BackgroundListening.problem.value = why; on = false; BackgroundPrefs.setOn(ctx, false); return }
        on = true
        BackgroundPrefs.setOn(ctx, true)
        BackgroundListening.start(ctx)
    }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { enable() }
    return BackgroundSwitch(on) { wanted ->
        if (!wanted) { on = false; BackgroundListening.stop(ctx) }
        else {
            val needed = listOfNotNull(Manifest.permission.RECORD_AUDIO, Manifest.permission.POST_NOTIFICATIONS.takeIf { Build.VERSION.SDK_INT >= 33 })
                .filter { ContextCompat.checkSelfPermission(ctx, it) != PackageManager.PERMISSION_GRANTED }
            if (needed.isEmpty()) enable() else ask.launch(needed.toTypedArray())
        }
    }
}

/** Shows what this phone hears, and lets the person teach it how they say "Hey Vigil". */
@Composable
private fun WakeTest(ctx: android.content.Context) {
    val heard by BackgroundListening.lastHeard.collectAsStateWithLifecycle()
    val called by BackgroundListening.called.collectAsStateWithLifecycle()
    val openedAt = remember { System.currentTimeMillis() }
    var taught by remember { mutableStateOf(BackgroundPrefs.taught(ctx)) }
    DisposableEffect(Unit) { BackgroundListening.testing = true; onDispose { BackgroundListening.testing = false; BackgroundListening.lastHeard.value = "" } }
    Text("Say \"Hey ShieldLark\" and pause. Wait for a reply before asking a question.", style = MaterialTheme.typography.labelLarge)
    if (heard.isNotEmpty()) {
        Text("Your phone heard:", style = MaterialTheme.typography.bodySmall)
        androidx.compose.material3.Text(heard, style = MaterialTheme.typography.bodyMedium)
        if (app.vigil.security.voice.WakePhrase.teachable(heard) != null)
            androidx.compose.material3.OutlinedButton({ if (BackgroundPrefs.teach(ctx, heard)) { taught = BackgroundPrefs.taught(ctx); BackgroundListening.lastHeard.value = "" } }) { Text("That was me saying Hey ShieldLark") }
    } else if (called >= openedAt) Text("ShieldLark heard you.", style = MaterialTheme.typography.bodySmall)
    val lines by app.vigil.security.voice.WakeLog.lines.collectAsStateWithLifecycle()
    if (lines.isNotEmpty()) {
        Text("What \"Hey ShieldLark\" did", style = MaterialTheme.typography.labelLarge)
        androidx.compose.material3.Text(lines.takeLast(8).joinToString("\n"), style = MaterialTheme.typography.bodySmall)
        androidx.compose.material3.TextButton({
            ctx.getSystemService(android.content.ClipboardManager::class.java)?.setPrimaryClip(android.content.ClipData.newPlainText("Hey ShieldLark", app.vigil.security.voice.WakeLog.report()))
        }) { Text("Copy for support") }
    }
    if (taught.isNotEmpty()) {
        androidx.compose.material3.Text(app.vigil.security.i18n.tr("Also answers to:") + " " + taught.joinToString(", "), style = MaterialTheme.typography.bodySmall)
        androidx.compose.material3.TextButton({ BackgroundPrefs.forgetTaught(ctx); taught = emptySet() }) { Text("Forget these") }
    }
}

/** On the home screen: whether "Hey Vigil" works right now, with one tap to turn it on. */
@Composable
internal fun WakeStatus() {
    val switch = rememberBackgroundSwitch()
    val running by BackgroundListening.running.collectAsStateWithLifecycle()
    val problem by BackgroundListening.problem.collectAsStateWithLifecycle()
    when {
        !switch.on -> androidx.compose.material3.TextButton({ switch.set(true) }) { Text("Answer when I say \"Hey ShieldLark\"") }
        // The line under the orb says that it listens. What is missing is the person's own voice.
        running && problem.isEmpty() -> if (app.vigil.security.voice.neural.WakeTraining.available(LocalContext.current) && !app.vigil.security.voice.neural.WakeTraining.trained(LocalContext.current))
            androidx.compose.material3.TextButton({ app.vigil.security.ui.EventNav.request.value = "train" }) { Text("Does it not hear you? Teach it your voice") }
        else -> androidx.compose.material3.TextButton({ switch.set(true) }) { Text("\"Hey ShieldLark\" is not listening. Tap to start.") }
    }
    if (problem.isNotEmpty()) Text(problem, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
    else if (switch.on && running) {
        val ctx = LocalContext.current
        val sound by BackgroundListening.lastSound.collectAsStateWithLifecycle()
        val called by BackgroundListening.called.collectAsStateWithLifecycle()
        var hint by remember { mutableStateOf("") }
        LaunchedEffect(sound, called) {
            val now = System.currentTimeMillis()
            hint = when {
                now - called in 0L..4_000L -> "Heard Hey ShieldLark"
                now - sound in 0L..3_000L -> "I hear sound. Listening for Hey ShieldLark…"
                else -> ""
            }
            kotlinx.coroutines.delay(3_000)
            hint = ""
        }
        if (hint.isNotEmpty()) Text(hint, style = MaterialTheme.typography.bodySmall)
        androidx.compose.material3.TextButton({ BackgroundListening.restartWake(ctx) }) { Text("Restart Hey ShieldLark") }
        val ear by BackgroundListening.ear.collectAsStateWithLifecycle()
        val why = when (ear) {
            app.vigil.security.voice.EarState.SILENCED -> "\"Hey ShieldLark\" waits: another app is using the microphone. ShieldLark goes on by itself when it is free."
            app.vigil.security.voice.EarState.MUTED -> "ShieldLark is receiving empty audio. Check Microphone access in Quick settings. ShieldLark retries when access is available."
            else -> ""
        }
        if (why.isNotEmpty()) Text(why, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
    }
}
