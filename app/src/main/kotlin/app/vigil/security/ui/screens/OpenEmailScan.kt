package app.vigil.security.ui.screens

import android.content.Intent
import app.vigil.security.email.SenderContext
import android.provider.Settings
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.core.Prefs
import app.vigil.security.overlay.VigilAccessibilityService
import app.vigil.security.ui.toggleRow
import app.vigil.security.ui.spoken

/** Easiest email protection: no login. Vigil checks each email the user opens in Gmail, Outlook, Yahoo Mail and others. */
@Composable
fun OpenEmailScanCard() {
    val ctx = LocalContext.current
    val connected by VigilAccessibilityService.connected.collectAsState()
    val gate = app.vigil.security.guardian.rememberProtectionGate()
    var on by remember { mutableStateOf(Prefs.emailScreenScan) }
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text("Check emails as you open them", fontWeight = FontWeight.Medium)
        Text("When you open an email matching a new notification, ShieldLark checks it on your phone " +
            "and warns you if it's a scam or fake invoice. If you connected a mailbox below, ShieldLark finds the same email there first and confirms who really sent it. Nothing in the email is uploaded.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (!app.vigil.security.license.Licensing.has(app.vigil.security.license.Licensing.Feature.EMAIL))
            Text("This check is off because this phone's plan does not include it. It needs Personal or higher: activate it in More, License.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        when {
            !connected -> {
                val restricted = android.os.Build.VERSION.SDK_INT >= 33
                Text(if (restricted)
                    "Turn it on in 2 steps:\n" +
                    "1. Tap \"Turn on\" → Installed apps → ShieldLark. If Android says \"Restricted setting\", tap OK.\n" +
                    "2. Tap \"Allow restricted settings\" → tap ⋮ (top right) → Allow restricted settings. Then tap \"Turn on\" again and switch ShieldLark on."
                else "Tap \"Turn on\" → Installed apps → ShieldLark → switch it on → Allow.",
                    style = MaterialTheme.typography.bodySmall)
                Button({
                    app.vigil.security.core.A11y.open(ctx)
                }, Modifier.fillMaxWidth()) { Text("Turn on") }
                if (restricted) OutlinedButton({
                    runCatching { ctx.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, android.net.Uri.parse("package:" + ctx.packageName)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                }, Modifier.fillMaxWidth()) { Text("Allow restricted settings") }
            }
            else -> Row(Modifier.fillMaxWidth().toggleRow(on) { gate.change(app.vigil.security.guardian.GateItem.EMAILS, it) { v -> on = v; Prefs.emailScreenScan = v } }.spoken("Check emails as you open them"), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(if (on) "On" else "Off", color = if (on) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant)
                Switch(checked = on, onCheckedChange = null)
            }
        }
        if (app.vigil.security.edition.Edition.FULL) {
            var contacts by remember { mutableStateOf(SenderContext.enabled(ctx)) }
            val request = androidx.activity.compose.rememberLauncherForActivityResult(
                androidx.activity.result.contract.ActivityResultContracts.RequestPermission()) { granted ->
                SenderContext.enable(ctx,granted)
                contacts = granted
            }
            Row(Modifier.fillMaxWidth().toggleRow(contacts) { enabled ->
                if (enabled) request.launch(android.Manifest.permission.READ_CONTACTS)
                else { SenderContext.enable(ctx,false); contacts=false }
            }.spoken("Match saved email addresses"),verticalAlignment=androidx.compose.ui.Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Match saved email addresses",fontWeight=FontWeight.Medium)
                    Text("For connected mail, check the exact sender in Android contacts on this device. A match never overrides a warning.",style=MaterialTheme.typography.bodySmall)
                }
                Switch(checked = contacts, onCheckedChange = null)
            }
            var look by remember { mutableStateOf(Prefs.senderLookup) }
            Row(Modifier.fillMaxWidth().toggleRow(look) { v -> look = v; Prefs.senderLookup = v }.spoken("Look up unfamiliar senders"), horizontalArrangement = Arrangement.SpaceBetween) {
                Column(Modifier.weight(1f)) {
                    Text("Look up unfamiliar senders", fontWeight = FontWeight.Medium)
                    Text("ShieldLark rechecks unfamiliar domains in recent warnings against registration and phishing reports. Only the domain is sent for these rechecks. New short links may be checked with their provider.",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Switch(checked = look, onCheckedChange = null)
            }
        }
    }
}

/** This is independent of on-screen reading and of storing message history. */
@Composable
internal fun MailAttachmentSettings() {
    var enabled by remember { mutableStateOf(Prefs.mailAttachmentDownloads) }
    Row(
        Modifier.fillMaxWidth().toggleRow(enabled) { value ->
            Prefs.mailAttachmentDownloads = value
            enabled = value
        }.spoken("Download small attachments for scanning"),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(Modifier.weight(1f).padding(end = 12.dp)) {
            Text("Download small attachments for scanning", fontWeight = FontWeight.Medium)
            Text("Allow extra downloads from connected mail providers for local checks. This can use mobile data. Images on external websites stay blocked.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(checked = enabled, onCheckedChange = null)
    }
    Text("ShieldLark can still check files included in a message when downloads are off. Large, encrypted or unavailable files may be checked only by name.",
        style = MaterialTheme.typography.bodySmall)
}
