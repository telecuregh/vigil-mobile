package app.vigil.security.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import app.vigil.security.i18n.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.core.IntegrityGuard

/**
 * Warns the honest user when this phone itself is risky for a security app: it's rooted (the Android equivalent of a
 * jailbreak) or something is actively hooking Vigil (Frida/Xposed). On such a phone the vault, app lock and behavioral
 * guard can be bypassed, so the user should know. It's advice, not a lock — Vigil keeps working.
 *
 * The repackaging (signature) signal is deliberately NOT shown here: Google re-signs Play builds, which would make every
 * legitimate store install look "repackaged". That signal is for the server-side Play Integrity check instead.
 */
fun showDeviceRiskBanner(): Boolean = IntegrityGuard.rooted || IntegrityGuard.debugged

@Composable
fun DeviceRiskBanner(onDismiss: () -> Unit) {
    val msg = when {
        IntegrityGuard.rooted && IntegrityGuard.debugged ->
            "This phone is rooted and something is hooking into ShieldLark. On a rooted phone the vault, app lock and intruder protection can be bypassed."
        IntegrityGuard.rooted ->
            "This phone looks rooted. Rooting removes Android's app sandbox, so the vault, app lock and intruder protection are easier to bypass here. Keep anything truly sensitive on a phone that isn't rooted."
        else ->
            "Something is hooking into ShieldLark (a debugging or instrumentation tool like Frida or Xposed). If you didn't set that up, close those tools — they can read what ShieldLark protects."
    }
    Card(
        Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("Device security warning", fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.onErrorContainer)
            Text(msg, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onErrorContainer)
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                TextButton(onClick = onDismiss) { Text("Got it") }
            }
        }
    }
}
