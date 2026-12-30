package app.vigil.security.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.vigil.security.core.Prefs
import app.vigil.security.email.memory.MailAsk
import app.vigil.security.email.memory.MailBoxes
import app.vigil.security.email.memory.MailQuestion
import app.vigil.security.email.memory.MailQuestions
import app.vigil.security.email.memory.MailStore
import app.vigil.security.email.memory.MailSync
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.tr
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.announced
import app.vigil.security.ui.spoken
import app.vigil.security.ui.toggleRow
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date

/** What Vigil knows of every connected mailbox, and a place to ask. [mailboxes] changes when one is added or removed. */
@Composable
internal fun AllMailCard(mailboxes: Any) {
    val ctx = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    var on by remember { mutableStateOf(Prefs.mailMemory) }
    val changed by MailSync.changed.collectAsStateWithLifecycle()
    val failed by MailSync.failed.collectAsStateWithLifecycle()
    val reading by MailSync.reading.collectAsStateWithLifecycle()
    var known by remember { mutableStateOf<List<Pair<String, MailStore.Known>>>(emptyList()) }
    var ask by remember { mutableStateOf("") }
    var mailView by remember { mutableStateOf<app.vigil.security.email.memory.MailPresentation?>(null) }
    var answer by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var sure by remember { mutableStateOf(false) }
    // A mailbox that was just added is read at once.
    LaunchedEffect(mailboxes, on) { if (on) withContext(Dispatchers.IO) { if (MailSync.ready(ctx)) { MailSync.schedule(ctx); MailSync.refresh(ctx, 60_000) } } }
    LaunchedEffect(mailboxes, changed, on) { known = withContext(Dispatchers.IO) { runCatching { MailBoxes.accounts(ctx).map { it to MailStore.get(ctx).known(it) } }.getOrDefault(emptyList()) } }

    SectionCard("Everything in your mail") {
        Text("Vigil reads every mailbox you connect and remembers it on this phone, sealed, so you can ask about any of it: “When is my flight?”, “Who is waiting for my reply?”, “Summarize my email today”. This copy is not sent to Vigil's server. Only two options, each with its own switch, use the server for email: looking up an unfamiliar sender's site name, and the backup AI check of a message that looks doubtful.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Row(Modifier.fillMaxWidth().toggleRow(on) { v -> on = v; Prefs.mailMemory = v; if (!v) scope.launch(Dispatchers.IO) { MailSync.forgetAll(ctx) } }.spoken("Remember my mail"), horizontalArrangement = Arrangement.SpaceBetween) {
            Column(Modifier.weight(1f)) {
                Text("Remember my mail", fontWeight = FontWeight.Medium)
                Text("Turning this off erases what was remembered. Your mailboxes are not changed.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Switch(checked = on, onCheckedChange = null)
        }
        if (on) {
            if (known.isEmpty()) Text("Connect a mailbox above to start.", style = MaterialTheme.typography.bodySmall)
            for ((account, k) in known) Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                androidx.compose.material3.Text(account, fontWeight = FontWeight.Medium)
                val why = failed[account]
                androidx.compose.material3.Text(when {
                    k.count == 0 && why != null -> tr("Could not be read. Check the connection, or disconnect it and connect it again.")
                    k.count == 0 -> tr("Reading the newest emails…")
                    else -> "${k.count} " + tr("emails") + " · ${k.unread} " + tr("unread") + " · " + tr("back to") + " " + DateFormat.getDateInstance(DateFormat.MEDIUM, app.vigil.security.i18n.I18n.locale()).format(Date(k.oldest)) +
                        (if (k.complete) " · " + tr("all read") else "") + (if (why != null) "\n" + tr("New mail could not be checked just now.") else "")
                }, style = MaterialTheme.typography.bodySmall)
            }
            if (known.any { !it.second.complete }) Text(if (reading) "Reading older mail now." else "Older mail is read bit by bit on Wi-Fi. A large mailbox can take some hours.", style = MaterialTheme.typography.bodySmall)
            if (known.any { it.second.count > 0 }) {
                TextButton({ ask = "Compare my emails" }, enabled = !busy) { Text("Compare recent emails by sender") }
                Text("To check one sender, ask “Compare emails from billing@example.com”.", style = MaterialTheme.typography.bodySmall)
                OutlinedTextField(ask, { ask = it }, Modifier.fillMaxWidth(), label = { Text("Ask about your mail") }, singleLine = true)
                Button({
                    busy = true; mailView = null; answer = ""
                    scope.launch {
                        val words = ask.trim()
                        val a = withContext(Dispatchers.IO) { MailAsk.answer(ctx, MailQuestions.parse(words, MailBoxes.accounts(ctx))?.copy(sure = true) ?: MailQuestion(words, MailQuestion.Kind.ASK)) }
                        mailView = a?.mailView?.let { it.copy(footer = listOf(a.note,it.footer).filter(String::isNotBlank).joinToString("\n\n")) }
                        answer = a?.let { listOf(it.text, it.note).filter(String::isNotBlank).joinToString("\n\n") } ?: tr("Not found in your mail.")
                        busy = false
                    }
                }, Modifier.fillMaxWidth(), enabled = !busy && ask.trim().length >= 3) { Text(if (busy) "Looking through your mail…" else "Ask") }
                if (mailView != null) MailCards(mailView!!) else if (answer.isNotEmpty()) SelectionContainer { androidx.compose.material3.Text(answer, Modifier.announced(), style = MaterialTheme.typography.bodyMedium) }
                if (!sure) TextButton({ sure = true }) { Text("Forget all my mail") }
                else Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button({ sure = false; mailView = null; answer = ""; on = false; Prefs.mailMemory = false; scope.launch(Dispatchers.IO) { MailSync.forgetAll(ctx) } }) { Text("Yes, forget it") }
                    OutlinedButton({ sure = false }) { Text("Cancel") }
                }
            }
        }
    }
}

@Composable
internal fun MailCards(view: app.vigil.security.email.memory.MailPresentation) {
    SelectionContainer {
        Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            androidx.compose.material3.Text(view.intro, style = MaterialTheme.typography.bodyMedium)
            for ((category, rows) in view.groups) {
                Text("$category · ${rows.size}", style = MaterialTheme.typography.titleSmall,
                    color = if (category == "Needs review") MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary)
                for (row in rows) {
                    OutlinedCard(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                            Text((if (row.unread) "Unread · " else "") + row.date,
                                color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.labelMedium)
                            androidx.compose.material3.Text(row.subject, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.titleSmall)
                            androidx.compose.material3.Text((if (row.sent) tr("To:") else tr("From:")) + " " + row.sender,
                                style = MaterialTheme.typography.bodyMedium)
                            androidx.compose.material3.Text((if (row.sent) tr("Sent from:") else tr("Received in:")) + " " + row.mailbox,
                                style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
                            if (row.preview.isNotEmpty()) androidx.compose.material3.Text(row.preview, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
            if (view.footer.isNotBlank()) androidx.compose.material3.Text(view.footer, style = MaterialTheme.typography.bodySmall)
        }
    }
}
