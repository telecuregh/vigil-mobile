package app.vigil.security.ui

import android.content.Context
import android.content.ContextWrapper
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.navigation.NavController
import androidx.navigation.NavHostController
import app.vigil.security.i18n.Text
import app.vigil.security.overlay.OverlayGuard

/** Review the actual content before adding any route. Unknown routes and transitions default to private. */
internal object ScreenCapture {
    private val publicRoutes = setOf("home", "scan", "protect")
    fun shareable(route: String?) = route in publicRoutes
    fun ordinary(current: String?, visible: List<String?>) =
        shareable(current) && current in visible && visible.all(::shareable)
}

/** Main-thread only. Keep the secure flag through the last private frame, including cancelled back gestures. */
internal class CaptureWindow(private val activity: MainActivity) {
    private var ordinary = false
    private var privateViews = 0
    private var pending = false
    private var generation = 0L

    internal fun stateForTest() = "ordinary=$ordinary holds=$privateViews pending=$pending"

    fun destination(allowed: Boolean) {
        ordinary = allowed
        update()
    }

    fun hold(): () -> Unit {
        privateViews++
        update()
        return {
            privateViews--
            update()
        }
    }

    private fun update() {
        if (!ordinary || privateViews > 0) {
            generation++
            pending = false
            OverlayGuard.setCaptureBlocked(activity, true)
            return
        }
        if (pending || !OverlayGuard.captureBlocked(activity)) return
        val decor = activity.window.decorView
        val ticket = ++generation
        pending = true
        val release = Runnable {
            if (ticket == generation) {
                pending = false
                if (ordinary && privateViews == 0 && !activity.isDestroyed && !activity.isFinishing) {
                    OverlayGuard.setCaptureBlocked(activity, false)
                }
            }
        }
        // The minimum SDK is 29. Wait for a clean frame to reach the display before relaxing protection.
        if (decor.isHardwareAccelerated && decor.viewTreeObserver.isAlive) {
            // A renderer can skip an unchanged frame during a navigation transition. Re-arm
            // only while the same public destination is waiting for an actual frame commit.
            fun requestFrame() {
                if (!pending || ticket != generation || activity.isDestroyed || activity.isFinishing) return
                val observer = decor.viewTreeObserver
                if (observer.isAlive && decor.isAttachedToWindow && decor.isShown) {
                    observer.unregisterFrameCommitCallback(release)
                    observer.registerFrameCommitCallback(release)
                    decor.postInvalidateOnAnimation()
                }
                decor.postDelayed({ requestFrame() }, 350)
            }
            requestFrame()
        } else {
            decor.postOnAnimation { decor.postOnAnimation(release) }
        }
    }
}

private tailrec fun Context.hostActivity(): MainActivity? = when (this) {
    is MainActivity -> this
    is ContextWrapper -> baseContext.hostActivity()
    else -> null
}

@Composable
internal fun MirrorPolicy(nav: NavHostController, onboarding: Boolean, current: String?) {
    val capture = LocalContext.current.hostActivity()?.capture ?: return
    val entries by nav.visibleEntries.collectAsState()
    DisposableEffect(nav, capture) {
        val listener = NavController.OnDestinationChangedListener { _, destination, _ ->
            // Apply protection synchronously, before the first frame of the incoming destination.
            if (!ScreenCapture.shareable(destination.route)) capture.destination(false)
        }
        nav.addOnDestinationChangedListener(listener)
        onDispose {
            nav.removeOnDestinationChangedListener(listener)
            capture.destination(false)
        }
    }
    // Read the flow in composition. A SideEffect-only read misses the final frame
    // when the outgoing private entry disappears but the current route stays Home.
    val ordinary = ScreenCapture.ordinary(current, entries.map { it.destination.route })
    SideEffect {
        capture.destination(onboarding || (ordinary && current == nav.currentDestination?.route))
    }
}

/** Multiple private panels can coexist. Closing one must never expose another. */
@Composable
internal fun PrivateContent() {
    val capture = LocalContext.current.hostActivity()?.capture ?: return
    DisposableEffect(capture) {
        val release = capture.hold()
        onDispose { release() }
    }
}

@Composable
internal fun PrivateDetails(content: @Composable ColumnScope.() -> Unit) {
    var open by remember { mutableStateOf(false) }
    TextButton(onClick = { open = true }) { Text("View privately on phone") }
    if (open) {
        PrivateContent()
        AlertDialog(
            onDismissRequest = { open = false },
            properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
            title = { Text("Private details") },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp), content = content)
            },
            confirmButton = { TextButton({ open = false }) { Text("Close") } }
        )
    }
}
