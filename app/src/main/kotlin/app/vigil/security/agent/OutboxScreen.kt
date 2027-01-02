@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package app.vigil.security.agent

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.asHeading
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date

internal fun label(s: SendState) = when (s) {
    SendState.QUEUED -> "Waiting for signal. Not sent yet"
    SendState.SENDING -> "Handed to Android. No answer yet"
    SendState.SENT -> "Sent. Android confirmed it left this phone"
    SendState.FAILED -> "Not sent"
    SendState.UNKNOWN -> "Not known. Look in your texting app before you send it again"
    SendState.EXPIRED -> "Not sent. There was no signal for two hours"
    SendState.CHANGED -> "Not sent. They wrote to you first"
    SendState.CANCELLED -> "Cancelled"
}

@Composable
fun OutboxScreen(onBack: () -> Unit) {
    val ctx = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    val changes by Outbox.changes.collectAsState()
    var all by remember { mutableStateOf(emptyList<Sending>()) }
    LaunchedEffect(changes) { all = withContext(Dispatchers.IO) { runCatching { Outbox.all(ctx) }.getOrDefault(emptyList()) } }
    OutboxList(all, onBack, cancel = { id -> scope.launch(Dispatchers.IO) { runCatching { Outbox.cancel(ctx, id) } } }, clear = { scope.launch(Dispatchers.IO) { runCatching { Outbox.clear(ctx) } } })
}

@Composable
internal fun OutboxList(all: List<Sending>, onBack: () -> Unit, cancel: (Long) -> Unit, clear: () -> Unit) {
    val date = remember { DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT) }
    Scaffold(topBar = { TopAppBar(colors = app.vigil.security.ui.securityBarColors(), title = { Text("Texts ShieldLark sent", modifier = Modifier.asHeading(), fontWeight = FontWeight.Bold) },
        navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.Filled.ArrowBack, contentDescription = "Back") } }) }) { pad ->
        LazyColumn(Modifier.fillMaxSize().padding(pad), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            item { Text("Without signal, a text you approved waits up to two hours, then goes once. If they write to you first, ShieldLark asks you again.", style = MaterialTheme.typography.bodyMedium) }
            if (all.isEmpty()) item { Text("Nothing here yet.") }
            items(all.sortedByDescending { it.approvedAt }, key = { it.id }) { s ->
                SectionCard {
                    Text(raw(s.name + if (s.name == s.to) "" else " · " + s.to), fontWeight = FontWeight.SemiBold)
                    if (s.text.isNotBlank()) Text(raw(s.text))
                    Text(label(s.state), fontWeight = FontWeight.Medium, color = if (s.state in setOf(SendState.FAILED, SendState.EXPIRED, SendState.CHANGED, SendState.UNKNOWN)) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface)
                    Text(raw(date.format(Date(s.approvedAt))), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    if (s.state == SendState.QUEUED) OutlinedButton({ cancel(s.id) }) { Text("Do not send") }
                }
            }
            if (all.any { it.state != SendState.QUEUED && it.state != SendState.SENDING }) item { TextButton(clear) { Text("Clear finished texts") } }
        }
    }
}
