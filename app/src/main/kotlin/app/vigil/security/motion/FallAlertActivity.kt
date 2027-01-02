package app.vigil.security.motion

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalContext
import app.vigil.security.core.Prefs
import app.vigil.security.sos.SosManager
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import app.vigil.security.i18n.Text
import app.vigil.security.ui.announced
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.theme.VigilTheme

/** The countdown with a big I'm OK button, over the lock screen. Closing it does not cancel: only I'm OK does. */
class FallAlertActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setShowWhenLocked(true)
        setTurnScreenOn(true)
        setContent { VigilTheme { FallCountdownOverlay(onGone = { finish() }) } }
    }
}

/** Also drawn by the main screen, so there is an I'm OK button even with notifications and display over other apps both off. */
@Composable
fun FallCountdownOverlay(onGone: () -> Unit = {}) {
    val left by MotionWatchService.countdown.collectAsState()
    LaunchedEffect(left) { if (left == null) onGone() }
    val seconds = left ?: return
    app.vigil.security.ui.PrivateContent()
    val owner = androidx.lifecycle.compose.LocalLifecycleOwner.current
    androidx.compose.runtime.DisposableEffect(owner) {
        val observer = androidx.lifecycle.LifecycleEventObserver { _, event ->
            if (event == androidx.lifecycle.Lifecycle.Event.ON_START) MotionWatchService.visiblePrompts.incrementAndGet()
            if (event == androidx.lifecycle.Lifecycle.Event.ON_STOP) MotionWatchService.visiblePrompts.decrementAndGet()
        }
        owner.lifecycle.addObserver(observer)
        onDispose {
            owner.lifecycle.removeObserver(observer)
            if (owner.lifecycle.currentState.isAtLeast(androidx.lifecycle.Lifecycle.State.STARTED)) MotionWatchService.visiblePrompts.decrementAndGet()
        }
    }
    val ctx = LocalContext.current
    fun send(action: String) { runCatching { ctx.startService(Intent(ctx, MotionWatchService::class.java).setAction(action)) } }
    val problem = MotionWording.fallProblem(SosManager.hasPermissions(ctx), Prefs.sosContacts.size, canShow = true)
    Surface(Modifier.fillMaxSize()) {
        Column(Modifier.safeDrawingPadding().verticalScroll(rememberScrollState()).padding(24.dp),
            verticalArrangement = Arrangement.spacedBy(20.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Text("Did you fall?", Modifier.asHeading(), style = MaterialTheme.typography.headlineLarge)
            Text(problem ?: "Texting your SOS contacts in $seconds seconds.", style = MaterialTheme.typography.titleLarge, textAlign = TextAlign.Center)
            Button({ send(MotionWatchService.ACTION_OK) }, Modifier.fillMaxWidth().heightIn(min = 160.dp).announced(danger = true)) {
                Text("I'm OK", style = MaterialTheme.typography.displayMedium)
            }
            OutlinedButton({ send(MotionWatchService.ACTION_HELP) }, Modifier.fillMaxWidth().heightIn(min = 72.dp)) {
                Text("I need help", style = MaterialTheme.typography.titleLarge)
            }
        }
    }
}
