package app.vigil.security.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.identity.PrivacyActivity
import app.vigil.security.iot.HomeGuardian
import java.text.DateFormat
import java.util.Date

@Composable
internal fun PrivacyActivityScreen(back: () -> Unit, traffic: () -> Unit) {
    val ctx = LocalContext.current
    val home by HomeGuardian.status.collectAsState()
    LaunchedEffect(ctx) { kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { HomeGuardian.load(ctx) } }
    val entries by PrivacyActivity.entries.collectAsState()
    val paused by PrivacyActivity.paused.collectAsState()
    var about by remember { mutableStateOf(false) }
    var clear by remember { mutableStateOf(false) }
    LazyColumn(Modifier.fillMaxSize(),contentPadding=PaddingValues(16.dp),verticalArrangement=Arrangement.spacedBy(12.dp)) {
        item {
            Row(verticalAlignment=Alignment.CenterVertically) {
                TextButton(back) { Text("Back") }
                Text("ShieldLark privacy activity",style=MaterialTheme.typography.titleLarge)
            }
        }
        item {
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp),verticalArrangement=Arrangement.spacedBy(8.dp)) {
                    Text(if (paused) "Optional checks paused" else "Optional checks available",style=MaterialTheme.typography.titleMedium)
                    Text(if (paused) "Home checks, screen scans, listing monitoring, email contact matching and switch reviews are paused. Calls, texts and chat may still check contacts. To restart background listening, use Settings."
                        else "Pauses home checks, screen scans, listing monitoring, email contact matching and switch reviews. Calls, texts and chat may still check contacts. Background listening turns off until you enable it again in Settings.",
                        style=MaterialTheme.typography.bodyMedium)
                    Text("Manual checks, notifications, other protections and requests already in progress may continue.",style=MaterialTheme.typography.bodySmall)
                    Button({ PrivacyActivity.pause(ctx,!paused) }) { Text(if (paused) "Resume optional checks" else "Pause optional checks") }
                }
            }
        }
        item { OutlinedButton(traffic, Modifier.fillMaxWidth()) { Text("See live traffic") } }
        if (home.home != null || home.error) item { ForgetHome() }
        item {
            Text("This session",style=MaterialTheme.typography.titleMedium)
            Text("Up to 50 recent checks. Network entries show attempts. This list clears when ShieldLark’s process ends.",style=MaterialTheme.typography.bodySmall,color=MaterialTheme.colorScheme.onSurfaceVariant)
            TextButton({about=!about}) { Text(if (about) "Hide details" else "What gets recorded?") }
            if (about) {
                Text("Includes AI backup attempts, voice, screen checks, contacts, mail history, privacy notices and listings.",style=MaterialTheme.typography.bodyMedium)
                Text("ShieldLark keeps only the activity type, time and website domain in memory. This record excludes audio, screen text and full URLs.",style=MaterialTheme.typography.bodySmall)
            }
            if (entries.isEmpty()) Text("No recorded activity yet")
            else TextButton({ clear=true }) { Text("Clear activity") }
        }
        items(entries) { entry ->
            Column(Modifier.fillMaxWidth(),verticalArrangement=Arrangement.spacedBy(4.dp)) {
                HorizontalDivider()
                Text(entry.use.title,style=MaterialTheme.typography.titleMedium)
                Text(entry.use.detail, style=MaterialTheme.typography.bodyMedium)
                if (entry.site.isNotEmpty()) Text(raw(entry.site),color=MaterialTheme.colorScheme.primary)
                Text(raw(DateFormat.getDateTimeInstance().format(Date(entry.time))),style=MaterialTheme.typography.labelMedium,color=MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
    if (clear) AlertDialog(onDismissRequest={clear=false},title={Text("Clear privacy activity?")},
        text={Text("This clears only this session’s activity list. Saved cases, settings and other logs stay unchanged.")},
        confirmButton={TextButton({PrivacyActivity.clear();clear=false}) { Text("Clear") }},
        dismissButton={TextButton({clear=false}) { Text("Cancel") }})
}
