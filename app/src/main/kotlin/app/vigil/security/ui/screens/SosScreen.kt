package app.vigil.security.ui.screens

import android.Manifest
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.*
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.core.Prefs
import app.vigil.security.sos.SosManager
import app.vigil.security.sos.SosRules
import app.vigil.security.sos.SosSender
import app.vigil.security.sos.SosSource
import app.vigil.security.sos.SosWords
import app.vigil.security.ui.Bullet
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.announced
import app.vigil.security.ui.asHeading

@Composable
fun SosScreen(setup: Boolean = false) {
    val ctx = LocalContext.current
    var contacts by remember { mutableStateOf(Prefs.sosContacts) }
    var newNumber by remember { mutableStateOf("") }
    var message by remember { mutableStateOf(Prefs.sosMessage) }
    var shareLocation by remember { mutableStateOf(Prefs.sosShareLocation) }
    var status by remember { mutableStateOf<String?>(null) }
    // The newest alert, also one from before this screen was opened, for as long as it is news.
    val sent by SosSender.results.collectAsState()
    val alert = sent.firstOrNull { it.source != SosSource.STRANGER && (it.waiting > 0 || System.currentTimeMillis() - it.at < SosRules.GOOD_FOR) }
    val busy = alert != null && !alert.answered
    var hasSms by remember { mutableStateOf(SosManager.hasPermissions(ctx)) }
    var numberError by remember { mutableStateOf<String?>(null) }
    var hasLoc by remember { mutableStateOf(SosManager.hasLocationPermission(ctx)) }
    val sms = app.vigil.security.ui.rememberPermissionAsk { hasSms = SosManager.hasPermissions(ctx) }
    val loc = app.vigil.security.ui.rememberPermissionAsk { hasLoc = SosManager.hasLocationPermission(ctx) }
    val callLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { /* the dialer opens either way */ }

    rememberOnResume {
        contacts = Prefs.sosContacts
        hasSms = SosManager.hasPermissions(ctx)
        hasLoc = SosManager.hasLocationPermission(ctx)
        shareLocation = Prefs.sosShareLocation
        message = Prefs.sosMessage
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        if (!setup) {
            ToolHeading("Emergency SOS", FeatureSetup.SOS)
            Text("Sends a text to your contacts. Emergency services are not called.", style = MaterialTheme.typography.bodyMedium)
            if (!hasSms || contacts.isEmpty()) OutlinedButton(FeatureSetup.SOS::open, Modifier.fillMaxWidth()) {
                Text("Set up emergency alerts")
            }
            if (shareLocation && !hasLoc) Text("Location access is off.", color = MaterialTheme.colorScheme.error)
            Text(if (shareLocation && hasLoc) "Includes your location" else "Text only")
            Text(app.vigil.security.i18n.raw(message), style = MaterialTheme.typography.bodySmall)
            alert?.let { a -> SosWords.status(a).let { Text(it, Modifier.announced(danger = a.sent < a.total), color = if (a.sent == 0 && a.answered) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary) }
                if (!a.over && a.answered) OutlinedButton({ SosSender.stop(ctx, a.alert) }) { Text("Stop trying") }
            }
            status?.let { Text(it, Modifier.announced(danger = it.startsWith("Could not")), color = if (it.startsWith("Could not")) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary) }

            Button(
                onClick = { status = null; SosManager.start(ctx, SosSource.BUTTON) },
                enabled = !busy && hasSms && contacts.isNotEmpty(),
                modifier = Modifier.fillMaxWidth().heightIn(min = 64.dp),
                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFC62828), contentColor = Color.White)   // a11y-ok: white on this red is 5.6:1
            ) {
                if (busy) CircularProgressIndicator(Modifier.size(20.dp), color = Color.White, strokeWidth = 2.dp)
                else { Icon(Icons.Filled.Warning, null); Spacer(Modifier.width(8.dp)); Text("Send SOS alert", style = MaterialTheme.typography.titleMedium) }
            }
        }
        if (setup) {
            if (!hasSms) SectionCard {
                Text("SOS needs SMS permission to send alerts.", style = MaterialTheme.typography.bodySmall)
                if (sms.blocked) app.vigil.security.ui.PermissionBlocked("SMS")
                else Button({ sms.ask(Manifest.permission.SEND_SMS) }) { Text("Grant permission") }
            }
        }
        if (setup || contacts.isNotEmpty()) SectionCard("Emergency contacts") {
            if (contacts.isEmpty()) Text("No contacts yet — add at least one.", color = MaterialTheme.colorScheme.onSurfaceVariant)
            contacts.forEach { n ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(n, Modifier.weight(1f))
                    if (!setup) IconButton({
                        if (!SosManager.hasCallPermission(ctx)) callLauncher.launch(Manifest.permission.CALL_PHONE)
                        runCatching { ctx.startActivity(SosManager.callIntent(ctx, n)) }.onFailure { status = "Could not start a call: ${it.message}" }
                    }) { Icon(Icons.Filled.Call, "Call") }
                    if (setup) IconButton({ contacts = contacts - n; Prefs.sosContacts = contacts }) { Icon(Icons.Filled.Delete, "Remove", tint = MaterialTheme.colorScheme.error) }
                }
            }
            if (setup) Row(verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(newNumber, { newNumber = it; numberError = null }, Modifier.weight(1f), label = { Text("Phone number") }, singleLine = true,
                    isError = numberError != null, supportingText = numberError?.let { { Text(it) } },
                    keyboardOptions = androidx.compose.foundation.text.KeyboardOptions(keyboardType = androidx.compose.ui.text.input.KeyboardType.Phone))
                TextButton({
                    val n = SosManager.normalizeNumber(newNumber)
                    if (n == null) numberError = "Enter a valid number (7 to 15 digits)"
                    else { contacts = contacts + n; Prefs.sosContacts = contacts; newNumber = "" }
                }) { Text("Add") }
            }
        }

        if (setup) SectionCard("Message") {
            OutlinedTextField(message, { message = it; Prefs.sosMessage = it }, Modifier.fillMaxWidth(), minLines = 2)
            ToggleRow("Include my location", shareLocation) {
                shareLocation = it; Prefs.sosShareLocation = it
                if (it && !hasLoc) loc.ask(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION)
            }
            if (shareLocation && !hasLoc) Text("Location permission is off, so alerts will be sent WITHOUT a map link.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
            if (shareLocation && !hasLoc && loc.blocked) app.vigil.security.ui.PermissionBlocked("Location")
        }

        if (setup) SectionCard("How it works") {
            Bullet("Tapping Send SOS sends your message (plus a map link, if enabled) to every contact above via SMS.")
            Bullet("Calling is separate and explicit: tap the phone icon next to a contact (it opens the dialer if call permission is not granted).")
            Bullet("Works without internet: it's plain SMS, not a data connection.")
            Bullet("With no signal, ShieldLark tries again for 2 hours and tells you when a text has left the phone.")
        }

    }
}
