package app.vigil.security.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import app.vigil.security.core.Prefs
import app.vigil.security.email.memory.EverydayMail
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
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private data class InboxAccount(
    val address: String,
    val counts: MailStore.Known,
    val frequent: List<EverydayMail.Pattern>,
    val failed: Boolean,
)

/** Disconnecting a mailbox resets all results and cancels pending questions for that set of accounts. */
@Composable
internal fun AllMailCard(mailboxes: List<String>) {
    val ctx = LocalContext.current.applicationContext
    val on = Prefs.mailMemory
    LaunchedEffect(mailboxes, on) {
        if (on) withContext(Dispatchers.IO) {
            if (MailSync.ready(ctx)) {
                MailSync.schedule(ctx)
                MailSync.refresh(ctx, 60_000)
            }
        }
    }
    key(mailboxes, on) {
        LocalInbox(mailboxes) { if (MailSync.allowed(ctx)) MailBoxes.accounts(ctx) else emptyList() }
    }
}

@Composable
internal fun LocalInbox(mailboxes: List<String>, connected: () -> List<String>) {
    val ctx = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    val on = Prefs.mailMemory
    val owner = LocalLifecycleOwner.current
    var snapshot by remember { mutableStateOf<List<InboxAccount>?>(null) }
    var readFailed by remember { mutableStateOf(false) }
    var ask by remember { mutableStateOf("") }
    var mailView by remember { mutableStateOf<app.vigil.security.email.memory.MailPresentation?>(null) }
    var answer by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    // One reader per visible tab. StateFlow conflates bursts of page writes while we read.
    // Never replace a populated list with an empty placeholder during a refresh.
    LaunchedEffect(owner, mailboxes, on) {
        if (!on) return@LaunchedEffect
        owner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            MailSync.changed.collect {
                val next = withContext(Dispatchers.IO) {
                    runCatching {
                        val now = System.currentTimeMillis()
                        val store = MailStore.get(ctx)
                        val active = connected()
                        val failures = MailSync.failed.value
                        val rows = mailboxes.filter { it in active }.map { account ->
                            val counts = store.known(account, app.vigil.security.core.NewMessages.since(account, now), now)
                            val recent = store.recentForComparison(account, now - 90 * EverydayMail.DAY, now)
                            InboxAccount(account, counts, EverydayMail.summarize(ctx, account, recent, now), account in failures)
                        }
                        val stillConnected = connected()
                        rows.filter { it.address in stillConnected }
                    }.getOrNull()
                }
                if (!Prefs.mailMemory) { snapshot = null; mailView = null; answer = "" }
                else if (next != null) snapshot = next
                readFailed = next == null
                delay(500)
            }
        }
    }

    SectionCard("New mail · Last 24 hours") {
        if (on) {
            if (readFailed) Text("Could not read local mail. Check your connected accounts.")
            else if (snapshot == null) Text("Loading inbox…")
            val known = snapshot.orEmpty()
            for ((account, k, frequent, failed) in known) key(account) {
                Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                    androidx.compose.material3.Text(account, fontWeight = FontWeight.Medium)
                    Text(app.vigil.security.i18n.raw(when {
                        k.count == 0 && failed -> tr("Could not be read. Check the connection, or disconnect it and connect it again.")
                        k.count == 0 -> tr("No new mail in the last 24 hours.")
                        else -> "${k.count} " + tr("emails") + " · ${k.unread} " + tr("unread") +
                            (if (failed) "\n" + tr("New mail could not be checked just now.") else "")
                    }), style = MaterialTheme.typography.bodySmall)
                    if (frequent.isNotEmpty() && Prefs.mailMemory) FrequentSenders(account, frequent)
                }
            }
            if (known.any { it.counts.count > 0 }) {
                OutlinedButton({
                    busy = true
                    mailView = null
                    answer = ""
                    scope.launch {
                        try {
                            val result = withContext(Dispatchers.IO) { runCatching { MailAsk.review(ctx) }.getOrNull() }
                            if (on && Prefs.mailMemory) {
                                mailView = result
                                if (result == null) answer = tr("Could not read local mail. Check your connected accounts.")
                            }
                        } finally { busy = false }
                    }
                }, Modifier.fillMaxWidth(), enabled = !busy) { Text("Review new email checks") }
                TextButton({ ask = "What are my emails asking me to do?" }, enabled = !busy) { Text("Explain requests in new mail") }
                TextButton({ ask = "Compare my emails" }, enabled = !busy) { Text("Compare recent emails by sender") }
                Text("To check one sender, ask “Compare emails from billing@example.com”.", style = MaterialTheme.typography.bodySmall)
                OutlinedTextField(ask, { ask = it }, Modifier.fillMaxWidth(), label = { Text("Ask about your mail") }, singleLine = true)
                Button({
                    busy = true; mailView = null; answer = ""
                    scope.launch {
                        try {
                            val words = ask.trim()
                            val a = withContext(Dispatchers.IO) {
                                runCatching {
                                    MailAsk.answer(ctx, MailQuestions.parse(words, MailBoxes.accounts(ctx))?.copy(sure = true)
                                        ?: MailQuestion(words, MailQuestion.Kind.ASK))
                                }.getOrNull()
                            }
                            if (Prefs.mailMemory) {
                                mailView = a?.mailView?.let { it.copy(footer = listOf(a.note, it.footer).filter(String::isNotBlank).joinToString("\n\n")) }
                                answer = a?.let { listOf(it.text, it.note).filter(String::isNotBlank).joinToString("\n\n") } ?: tr("Not found in your mail.")
                            }
                        } finally { busy = false }
                    }
                }, Modifier.fillMaxWidth(), enabled = !busy && ask.trim().length >= 3) { Text(if (busy) "Looking through your mail…" else "Ask") }
                if (mailView != null) MailCards(mailView!!) else if (answer.isNotEmpty()) SelectionContainer { androidx.compose.material3.Text(answer, Modifier.announced(), style = MaterialTheme.typography.bodyMedium) }
            }
        }
    }
}

@Composable
internal fun MailPrivacySettings() {
    val ctx = LocalContext.current.applicationContext
    var on by remember { mutableStateOf(Prefs.mailMemory) }
    var sure by remember { mutableStateOf(false) }
    fun clear() {
        sure = false
        on = false
        Prefs.mailMemory = false
        java.util.concurrent.Executors.newSingleThreadExecutor().apply {
            execute { MailSync.forgetAll(ctx) }
            shutdown()
        }
    }
    SectionCard("Mail privacy") {
        Text("ShieldLark shows new mail from each connected account. Earlier emails stay encrypted on this phone so ShieldLark can highlight changes from the same sender. Only optional sender lookups and backup AI checks use the server.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Row(Modifier.fillMaxWidth().toggleRow(on) { v ->
            if (!v) sure = true
            else { on = true; Prefs.mailMemory = true; MailSync.schedule(ctx) }
        }.spoken("Remember my mail"), horizontalArrangement = Arrangement.SpaceBetween) {
            Column(Modifier.weight(1f)) {
                Text("Remember my mail", fontWeight = FontWeight.Medium)
                Text("Turning this off erases what was remembered. Your mailboxes are not changed.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Switch(checked = on, onCheckedChange = null)
        }
        if (on) {
            if (!sure) TextButton({ sure = true }) { Text("Forget all my mail") }
            else Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button({ clear() }) { Text("Yes, forget it") }
                OutlinedButton({ sure = false }) { Text("Cancel") }
            }
        }
    }
}

@Composable
internal fun FrequentSenders(account: String, patterns: List<EverydayMail.Pattern>) {
    var expanded by remember(account) { mutableStateOf(false) }
    val changed = patterns.any { it.changedTo.isNotBlank() }
    TextButton(onClick = { expanded = !expanded }) {
        Text(when {
            expanded -> "Hide frequent senders"
            changed -> "Frequent senders · New payment wording"
            else -> "Frequent senders"
        })
    }
    if (expanded) {
        for (entry in patterns) {
            HorizontalDivider(Modifier.padding(vertical = 5.dp))
            androidx.compose.material3.Text(entry.sender, style = MaterialTheme.typography.bodyMedium)
            androidx.compose.material3.Text(tr(entry.kind) + " · " + entry.days + " " + tr("days seen"),
                style = MaterialTheme.typography.labelMedium)
            if (entry.changedTo.isNotBlank()) {
                androidx.compose.material3.Text(tr("New wording") + " · " + tr(entry.changedTo),
                    style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
            }
        }
        Text("Up to 250 recent messages over 90 days on this phone. Frequency does not verify identity.",
            style = MaterialTheme.typography.bodySmall)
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
                            row.request?.let { request ->
                                HorizontalDivider(Modifier.padding(vertical = 4.dp))
                                Text("What they want", style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold)
                                androidx.compose.material3.Text(request.action, style = MaterialTheme.typography.bodyMedium)
                                if (request.reason.isNotBlank()) {
                                    Text("Stated reason", style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold)
                                    androidx.compose.material3.Text(request.reason, style = MaterialTheme.typography.bodyMedium)
                                }
                                val how = listOf(request.method,request.pressure).filter { it.isNotEmpty() }.joinToString(" · ")
                                if (how.isNotEmpty()) androidx.compose.material3.Text(how, style = MaterialTheme.typography.bodySmall)
                                request.targets.forEach { target ->
                                    androidx.compose.material3.Text(target.value, style = MaterialTheme.typography.bodyMedium)
                                    if (target.note.isNotBlank()) androidx.compose.material3.Text(target.note, style = MaterialTheme.typography.bodySmall)
                                }
                            }
                            if (row.comparison.isNotBlank()) {
                                Surface(color = MaterialTheme.colorScheme.secondaryContainer, shape = MaterialTheme.shapes.medium) {
                                    Column(Modifier.fillMaxWidth().padding(12.dp)) {
                                        Text("How it fits your history", style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold)
                                        androidx.compose.material3.Text(row.comparison, style = MaterialTheme.typography.bodyMedium)
                                    }
                                }
                            }
                            row.request?.let {
                                Text("How to verify", color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold)
                                androidx.compose.material3.Text(it.verify, style = MaterialTheme.typography.bodyMedium)
                            }
                            if (row.preview.isNotEmpty()) androidx.compose.material3.Text(row.preview, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
            if (view.footer.isNotBlank()) androidx.compose.material3.Text(view.footer, style = MaterialTheme.typography.bodySmall)
        }
    }
}
