package app.vigil.security.agent

import android.os.Build
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.core.A11y
import app.vigil.security.edition.Edition
import app.vigil.security.guardian.AdvancedProtection
import app.vigil.security.i18n.Text
import app.vigil.security.overlay.VigilAccessibilityService
import app.vigil.security.ui.spoken
import app.vigil.security.ui.toggleRow

/** Turning phone control on, step by step, and the log of what Vigil did. Put it on the assistant's settings screen. */
@Composable
fun ControlSetupCard(modifier: Modifier = Modifier) {
    Column(modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Let ShieldLark do things on this phone", fontWeight = FontWeight.Medium)
        if (!Edition.FULL) {
            Text("This edition of ShieldLark cannot control the phone.", style = MaterialTheme.typography.bodySmall)
            return@Column
        }
        val ctx = LocalContext.current
        val connected by VigilAccessibilityService.connected.collectAsState()
        val running by ControlDriver.running.collectAsState()
        var on by remember { mutableStateOf(ControlStore.enabled(ctx)) }
        var log by remember { mutableStateOf<List<String>?>(null) }
        Text("When you ask, ShieldLark can open apps and web pages, tap, type, scroll and change phone switches. It asks you to tap before it sends, buys, deletes, installs, calls or signs in. It never touches banking, password or code screens. A red Stop button shows the whole time.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)

        Text("Try “Open Clock and tap Timer” or “In Settings, tap Display”. Approve each proposed screen step, or tap Stop. For less specific tasks, use the on-device planning model.",
            style = MaterialTheme.typography.bodySmall)
        if (!connected) {
            if (AdvancedProtection.blocksAccessibility(ctx)) {
                Text("Android's Advanced Protection does not let ShieldLark use Accessibility, so phone control cannot work while it is on.", style = MaterialTheme.typography.bodySmall)
            } else {
                Text(if (Build.VERSION.SDK_INT >= 33)
                    "1. Tap Turn on, then Installed apps, then ShieldLark. If Android says \"Restricted setting\", tap OK.\n" +
                    "2. Open ShieldLark's App info, tap the menu at the top right, then \"Allow restricted settings\", and confirm with your PIN or fingerprint.\n" +
                    "3. Tap Turn on again and switch ShieldLark on."
                else "Tap Turn on, then Installed apps, then ShieldLark, and switch it on.", style = MaterialTheme.typography.bodySmall)
                // Opens Vigil's own explanation and the restricted-settings guide before Android's page.
                Button({ A11y.open(ctx) }, Modifier.fillMaxWidth()) { Text("Turn on") }
            }
        }

        Row(Modifier.fillMaxWidth().toggleRow(on) { v -> on = v; ControlStore.setEnabled(ctx, v); if (!v) ControlDriver.stop(ctx) }.spoken("Let ShieldLark control this phone"),
            horizontalArrangement = Arrangement.SpaceBetween) {
            Text("Let ShieldLark control this phone")
            Switch(checked = on, onCheckedChange = null)
        }
        Text(when {
            !on -> "Off"
            !connected -> "Not working yet: ShieldLark is off in Android's Accessibility settings"
            VigilAccessibilityService.current()?.let { ControlDriver.canGesture(it) } != true -> "Partly working: to let ShieldLark swipe, turn ShieldLark off and on again in Accessibility settings"
            else -> "Ready"
        }, style = MaterialTheme.typography.bodySmall)

        if (running) Button({ ControlDriver.stop(ctx) }, Modifier.fillMaxWidth(),
            colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)) { Text("Stop ShieldLark") }
        OutlinedButton({ log = if (log == null) ControlStore.lines(ctx).asReversed() else null }, Modifier.fillMaxWidth()) {
            Text(if (log == null) "Show what ShieldLark did" else "Hide")
        }
        log?.let { lines ->
            if (lines.isEmpty()) Text("Nothing yet.", style = MaterialTheme.typography.bodySmall)
            else {
                lines.take(60).forEach { Text(it, style = MaterialTheme.typography.bodySmall) }
                TextButton({ ControlStore.clear(ctx); log = emptyList() }) { Text("Clear the list") }
            }
        }
    }
}
