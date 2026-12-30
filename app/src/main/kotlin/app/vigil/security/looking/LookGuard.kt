package app.vigil.security.looking

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.hardware.display.DisplayManager
import android.os.SystemClock
import android.view.Display
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import app.vigil.security.i18n.Text
import app.vigil.security.ui.announced
import app.vigil.security.ui.asHeading
import kotlinx.coroutines.delay

/** Off until the person turns it on. Kept in its own file. */
object LookingSettings {
    private fun prefs(ctx: Context) = ctx.getSharedPreferences("vigil_looking", Context.MODE_PRIVATE)
    fun on(ctx: Context): Boolean = prefs(ctx).getBoolean("on", false)
    fun set(ctx: Context, on: Boolean) { prefs(ctx).edit().putBoolean("on", on).apply() }
}

/**
 * What the watch has decided, kept outside the screen: turning the phone or changing tabs must not uncover anything.
 * Cleared only by locking.
 */
object LookingMemory {
    var logic = LookingLogic()
        private set
    fun locked() { logic = LookingLogic() }
}

/**
 * Wraps a secret screen. When turned on, the front camera runs only while this screen is in front, a row says so, and a
 * second face covers the screen until the person says otherwise. [content] stays in place under the cover, so nothing
 * typed is lost. [onLock] locks the secrets from the cover.
 */
@Composable
fun LookGuard(onLock: () -> Unit, content: @Composable () -> Unit) {
    val ctx = LocalContext.current
    val owner = LocalLifecycleOwner.current
    fun allowed() = ContextCompat.checkSelfPermission(ctx, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED

    var on by remember { mutableStateOf(LookingSettings.on(ctx)) }
    val logic = remember { LookingMemory.logic }
    var state by remember { mutableStateOf(logic.state(SystemClock.elapsedRealtime())) }
    var failed by remember { mutableStateOf(false) }
    var granted by remember { mutableStateOf(allowed()) }
    var retry by remember { mutableIntStateOf(0) }

    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { ok ->
        granted = ok
        on = ok
        LookingSettings.set(ctx, ok)
    }

    DisposableEffect(on, owner, retry) {
        var watch: FaceWatch? = null
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                granted = allowed()
                if (on && granted && watch == null) {
                    failed = false
                    val rotation = ctx.getSystemService(DisplayManager::class.java).getDisplay(Display.DEFAULT_DISPLAY)?.rotation ?: 0
                    watch = FaceWatch(ctx.applicationContext, rotation,
                        onFrame = { faces, at -> state = logic.frame(faces, at) },
                        onFailed = { failed = true }).also { it.start() }
                }
            } else if (event == Lifecycle.Event.ON_PAUSE) {
                watch?.stop(); watch = null
                state = logic.state(Long.MAX_VALUE)
            }
        }
        owner.lifecycle.addObserver(observer)
        onDispose {
            owner.lifecycle.removeObserver(observer)
            watch?.stop()
        }
    }
    // Notices a camera that stopped sending frames, so the row never claims to watch when it does not.
    LaunchedEffect(on) {
        while (on) {
            delay(1_000)
            state = logic.state(SystemClock.elapsedRealtime())
        }
    }

    Column(Modifier.fillMaxSize()) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp), verticalAlignment = Alignment.CenterVertically) {
            val status = when {
                !on -> "Someone's looking watch is off"
                !granted -> "Not watching: camera permission is off"
                failed -> "Not watching: the camera is not available"
                state == LookingState.CANT_SEE -> "Camera on, but too dark to see. Not watching."
                state == LookingState.STARTING -> "Starting the camera…"
                else -> "Camera on: watching for a second face"
            }
            Text(status, Modifier.weight(1f).announced(), style = MaterialTheme.typography.bodySmall)
            TextButton(onClick = {
                when {
                    on && granted && failed -> { failed = false; retry++ }
                    on && granted -> { on = false; LookingSettings.set(ctx, false) }
                    allowed() -> { granted = true; on = true; LookingSettings.set(ctx, true) }
                    else -> ask.launch(Manifest.permission.CAMERA)
                }
            }) { Text(when { on && granted && failed -> "Try again"; on && granted -> "Turn off"; else -> "Turn on" }) }
        }
        // Not drawn while hidden, so nothing shows in the moment before the cover's window appears.
        Box(Modifier.weight(1f).alpha(if (state == LookingState.HIDDEN) 0f else 1f)) { content() }
    }

    // A dialog of its own, so that it also covers any dialog the secret screen has open.
    if (state == LookingState.HIDDEN) Dialog(
        onDismissRequest = {},
        properties = DialogProperties(dismissOnBackPress = false, dismissOnClickOutside = false, usePlatformDefaultWidth = false),
    ) {
        Surface(Modifier.fillMaxSize()) {
            Column(Modifier.fillMaxSize().padding(32.dp), verticalArrangement = Arrangement.Center, horizontalAlignment = Alignment.CenterHorizontally) {
                Text("Hidden: someone else may be looking", Modifier.asHeading().announced(danger = true),
                    style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(8.dp))
                Text("The camera saw a second face. No picture was saved.")
                Spacer(Modifier.height(24.dp))
                Button(onClick = { logic.showAgain(); state = logic.state(SystemClock.elapsedRealtime()) }) { Text("Show again") }
                Spacer(Modifier.height(8.dp))
                OutlinedButton(onClick = { LookingMemory.locked(); onLock() }) { Text("Lock now") }
            }
        }
    }
}
