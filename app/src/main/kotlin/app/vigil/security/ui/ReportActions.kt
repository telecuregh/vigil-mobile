package app.vigil.security.ui

import android.telephony.TelephonyManager
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import app.vigil.security.core.*
import app.vigil.security.enterprise.EnterpriseClient
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import kotlinx.coroutines.*

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun FeedbackActions(event: SecurityEvent, message: String, proof: Boolean = false) {
    val scope = rememberCoroutineScope()
    var saved by remember(event.id) { mutableStateOf<Int?>(null) }
    var busy by remember(event.id) { mutableStateOf(false) }
    var failed by remember(event.id) { mutableStateOf(false) }
    fun save(label: Int) {
        if (busy) return
        busy = true
        scope.launch {
            try {
                withContext(Dispatchers.IO) { Feedback.report(label, event.kind.name, event.source, message, event.score) }
                saved = label
                failed = false
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { failed = true }
            finally { busy = false }
        }
    }
    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp),modifier = Modifier.fillMaxWidth()) {
        if (saved == null) {
            TextButton(enabled = !busy, onClick = { save(1) }) { Text(if (proof) "Yes, a scam" else "Mark as scam") }
            TextButton(enabled = !busy, onClick = { save(0) }) { Text(if (proof) "No, it is real" else "Not a scam") }
            if (failed) Text("Couldn’t save feedback. Try again.", modifier = Modifier.announced())
        } else {
            Text(if (saved == 1) "Marked as scam on this phone" else "Marked as legitimate on this phone",
                modifier = Modifier.announced().fillMaxWidth(), style = MaterialTheme.typography.bodySmall)
            // Older screen-derived email warnings predate the explicit privacy tag.
            if (EventLog.TAG_READ_ON_SCREEN !in event.tags && !(event.kind == EventKind.EMAIL && " · " in event.title)) {
                if (saved == 1) CommunityReportButton(event.kind, event.source)
                saved?.let { HelpVigilLearn(it, event.kind.name, message) }
            }
        }
    }
}

/** No background retries. Closing the preview sends nothing. */
@Composable
internal fun CommunityReportButton(kind: EventKind, source: String,
    send: (ReportTarget) -> Boolean = EnterpriseClient::reportScamToServer) {
    val context = LocalContext.current
    val target = remember(kind, source) {
        val region = if (kind == EventKind.CALL || kind == EventKind.SMS) runCatching {
            context.getSystemService(TelephonyManager::class.java)?.simCountryIso.orEmpty()
        }.getOrDefault("") else ""
        ReportTarget.of(kind,source,region)
    } ?: return
    val scope = rememberCoroutineScope()
    var confirm by remember(target) { mutableStateOf(false) }
    var sending by remember(target) { mutableStateOf(false) }
    var response by remember(target) { mutableStateOf<String?>(null) }
    var complete by remember(target) { mutableStateOf(false) }
    if (!complete) TextButton(enabled = !sending, onClick = { confirm = true }) {
        Text(if (sending) "Sending…" else "Report to ShieldLark")
    }
    response?.let { Text(it, modifier = Modifier.announced(), style = MaterialTheme.typography.bodySmall) }
    if (confirm) AlertDialog(
        onDismissRequest = { confirm = false },
        title = { Text("Share a scam report?") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(raw(target.value), style = MaterialTheme.typography.titleMedium)
                Text("Send this identifier and its type to ShieldLark? It may become public after review. Your message is excluded.")
            }
        },
        confirmButton = {
            TextButton(enabled = !sending, onClick = {
                confirm = false
                sending = true
                response = null
                scope.launch {
                    try {
                        val duplicate = withContext(Dispatchers.IO) { send(target) }
                        response = if (duplicate) "Already reported recently" else "Report submitted for review"
                        complete = true
                    } catch (e: CancellationException) { throw e }
                    catch (_: Exception) { response = "Delivery unconfirmed. Try again." }
                    finally { sending = false }
                }
            }) { Text("Submit report") }
        },
        dismissButton = { TextButton({ confirm = false }) { Text("Cancel") } }
    )
}
