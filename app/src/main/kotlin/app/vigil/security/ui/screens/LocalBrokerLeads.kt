package app.vigil.security.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import app.vigil.security.core.EventKind
import app.vigil.security.core.EventLog
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.identity.*
import kotlinx.coroutines.*
import java.text.DateFormat
import java.util.Date

@Composable
internal fun LocalBrokerLeads(onBroker: (String) -> Unit) {
    val context = LocalContext.current.applicationContext
    val events by EventLog.events.collectAsState()
    val registry by produceState<BrokerRegistry?>(null, context) {
        value = withContext(Dispatchers.IO) {
            try { context.assets.open("brokers-2026.json").bufferedReader().use { BrokerRegistry(it.readText()) } }
            catch (e: CancellationException) { throw e }
            catch (_: Exception) { null }
        }
    }
    val saved = events
    val index = registry ?: return
    val matches by produceState(emptyList<BrokerSignal>(), saved, index) {
        value = withContext(Dispatchers.Default) { BrokerSignals.find(saved, index, System.currentTimeMillis()) }
    }
    BrokerLeadList(matches, onBroker)
}

@Composable
internal fun BrokerLeadList(matches: List<BrokerSignal>, onBroker: (String) -> Unit) {
    if (matches.isEmpty()) return
    var review by remember { mutableStateOf(false) }
    TextButton({ review = true }, Modifier.fillMaxWidth()) {
        Text("Review broker domains")
        Text(raw("  (${matches.size})"))
    }
    if (!review) return
    AlertDialog(onDismissRequest = { review = false },
        title = { Text("Broker domains") },
        text = {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                item {
                    Text("Found in saved checks from the last 90 days. A domain match does not prove the broker has your data.")
                }
                items(matches, key = { it.domain }) { match ->
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        HorizontalDivider()
                        Text(raw(match.domain), style = MaterialTheme.typography.titleMedium)
                        Text(when {
                            match.channels.size > 1 -> "Email and link checks"
                            EventKind.EMAIL in match.channels -> "Email check"
                            else -> "Link check"
                        })
                        Text(raw(DateFormat.getDateInstance().format(Date(match.lastSeen))), style = MaterialTheme.typography.bodySmall)
                        match.directory?.let { broker ->
                            Text(raw(broker.name))
                            OutlinedButton({ review = false; onBroker(broker.name) }) { Text("See removal options") }
                        }
                        match.registrations.forEach { RegistryContact(it) }
                    }
                }
            }
        },
        confirmButton = { TextButton({ review = false }) { Text("Close") } })
}
