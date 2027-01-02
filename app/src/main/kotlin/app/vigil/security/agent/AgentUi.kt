package app.vigil.security.agent

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import android.content.Context
import app.vigil.security.ai.PersonalAi
import app.vigil.security.ai.Subscriptions
import app.vigil.security.core.EventLog
import app.vigil.security.core.Severity
import app.vigil.security.core.isThreat
import app.vigil.security.edition.Edition
import app.vigil.security.ui.EventNav
import java.time.LocalDate
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.raw
import app.vigil.security.ui.toggleRow

/** The running task with its Approve and Stop buttons, and tasks whose time has come. Draws nothing when there is neither. */
@Composable
fun AgentCard(canRun: Boolean, run: (String) -> Unit) {
    val ctx = LocalContext.current.applicationContext
    val status by AgentRunner.status.collectAsStateWithLifecycle()
    val changes by TaskStore.changes.collectAsStateWithLifecycle()
    val due = remember(changes, status.running) { TaskStore.all(ctx).filter { it.waiting } }
    if (status.running) Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp).heightIn(max = 260.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("Working on your task", fontWeight = FontWeight.Bold)
            status.plan.forEach { Text(raw((if (it.done) "✓ " else "• ") + it.task), style = MaterialTheme.typography.bodySmall) }
            status.lines.takeLast(5).forEach { Text(raw(it), style = MaterialTheme.typography.bodySmall) }
            status.approval?.let {
                Text("Needs your tap", fontWeight = FontWeight.SemiBold)
                Text(raw(it), style = MaterialTheme.typography.bodyMedium)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button({ AgentRunner.approve(true) }) { Text("Approve") }
                    OutlinedButton({ AgentRunner.approve(false) }) { Text("Cancel") }
                }
            }
            Button({ AgentRunner.stop() }) { Text("Stop") }
        }
    }
    due.take(3).forEach { task ->
        Card(Modifier.fillMaxWidth()) {
            Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Scheduled task is ready")
                    Text(raw(task.text), style = MaterialTheme.typography.bodySmall)
                }
                TextButton({ TaskStore.setWaiting(ctx, task.id, false); run(task.text) }, enabled = canRun) { Text("Run") }
                TextButton({ TaskStore.setWaiting(ctx, task.id, false) }) { Text("Dismiss") }
            }
        }
    }
}

/** New findings from Vigil's detectors and payment dates in the next week. Draws nothing when there are none. */
@Composable
fun AgentFindingsCard() {
    val ctx = LocalContext.current.applicationContext
    val events = app.vigil.security.ui.screens.currentActivity()
    val subscriptions by Subscriptions.items.collectAsStateWithLifecycle()
    val prefs = remember { ctx.getSharedPreferences("vigil_agent", Context.MODE_PRIVATE) }
    var seen by remember { mutableStateOf(prefs.getLong("findings_seen", 0)) }
    var dismissed by remember { mutableStateOf(prefs.getStringSet("findings_dates", emptySet()).orEmpty()) }
    LaunchedEffect(Unit) { withContext(Dispatchers.IO) { runCatching { Subscriptions.load(ctx) } } }
    val found = remember(events, subscriptions, seen, dismissed) {
        Findings.pick(
            events.filter { it.isThreat }.map { Findings.Event(it.title, it.ts, it.severity >= Severity.MEDIUM, PersonalAi.eventRoute(it.kind)) },
            Subscriptions.due(subscriptions, LocalDate.now()).map { Findings.Due(it.service, it.date) },
            seen, dismissed, System.currentTimeMillis())
    }
    if (found.isEmpty()) return
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Found for you", fontWeight = FontWeight.Bold)
            app.vigil.security.ui.PrivateDetails {
                found.forEach { f ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(raw(f.title + if (f.times > 1) " (${f.times})" else ""), style = MaterialTheme.typography.bodyMedium)
                            if (f.date.isNotEmpty()) { Text("Subscription date", style = MaterialTheme.typography.bodySmall); Text(raw(f.date), style = MaterialTheme.typography.bodySmall) }
                        }
                        TextButton({ EventNav.request.value = f.route }) { Text("Review") }
                    }
                }
                TextButton({
                    seen = System.currentTimeMillis()
                    dismissed = dismissed + found.filter { it.date.isNotEmpty() }.map { Findings.key(it.title, it.date) }
                    prefs.edit().putLong("findings_seen", seen).putStringSet("findings_dates", dismissed).apply()
                }) { Text("Dismiss these") }
            }
        }
    }
}

/** The advanced-brain switch with its notice, saved tasks, and the record of what was done. */
@Composable
fun AgentSettings(onClose: () -> Unit) {
    val ctx = LocalContext.current.applicationContext
    var advanced by remember { mutableStateOf(Brain.enabled(ctx)) }
    var asking by remember { mutableStateOf(false) }
    var log by remember { mutableStateOf(AgentLog.all(ctx)) }
    val changes by TaskStore.changes.collectAsStateWithLifecycle()
    val tasks = remember(changes) { TaskStore.all(ctx) }
    val factChanges by FactStore.changes.collectAsStateWithLifecycle()
    val facts = remember(factChanges) { FactStore.all(ctx) }
    var editing by remember { mutableStateOf<Fact?>(null) }
    var draft by remember { mutableStateOf("") }
    AlertDialog(onDismissRequest = onClose, confirmButton = { TextButton(onClose) { Text("Done") } }, title = { Text("Assistant tasks") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(if (Edition.FULL) "ShieldLark can switch settings, open apps, use your browser and work through tasks step by step. Sending, deleting, installing and calls wait for your tap. Paying, signing in, signing and giving permission are left to you. It does not act in banking or password apps and never types passwords or codes."
                    else "This edition of ShieldLark from Google Play cannot control the phone.")
                Text("The AI on this phone is small. It handles short tasks and often fails at long ones.", style = MaterialTheme.typography.bodySmall)
                Row(Modifier.fillMaxWidth().toggleRow(advanced) { on -> if (on) asking = true else { Brain.set(ctx, false); advanced = false } },
                    verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Advanced brain", fontWeight = FontWeight.SemiBold)
                        Text("A strong AI through your ShieldLark server, for harder tasks and questions. Off unless you turn it on.", style = MaterialTheme.typography.bodySmall)
                    }
                    Switch(checked = advanced, onCheckedChange = null)
                }
                HorizontalDivider()
                ControlSetupCard()
                HorizontalDivider()
                Text("What I remember", fontWeight = FontWeight.SemiBold)
                if (facts.isEmpty()) Text("Nothing. Say for example: remember that my work address is 12 Main Street.", style = MaterialTheme.typography.bodySmall)
                facts.forEach { fact ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(raw(Facts.show(fact)), Modifier.weight(1f), style = MaterialTheme.typography.bodySmall)
                        TextButton({ editing = fact; draft = fact.value }) { Text("Edit") }
                        TextButton({ FactStore.save(ctx, FactStore.all(ctx) - fact) }) { Text("Remove") }
                    }
                }
                HorizontalDivider()
                LearningSection()
                HorizontalDivider()
                Text("Saved tasks and routines", fontWeight = FontWeight.SemiBold)
                if (tasks.isEmpty()) Text("None yet. Say for example: every day at 8 am check my alerts.", style = MaterialTheme.typography.bodySmall)
                tasks.forEach { task ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(raw(task.name + ": " + task.text), Modifier.weight(1f), style = MaterialTheme.typography.bodySmall)
                        TextButton({ TaskStore.remove(ctx, task.id) }) { Text("Remove") }
                    }
                }
                HorizontalDivider()
                Text("What the assistant did", fontWeight = FontWeight.SemiBold)
                if (log.isEmpty()) Text("Nothing yet.", style = MaterialTheme.typography.bodySmall)
                else {
                    log.takeLast(40).asReversed().forEach { Text(raw(it), style = MaterialTheme.typography.bodySmall) }
                    TextButton({ AgentLog.clear(ctx); log = emptyList() }) { Text("Clear this record") }
                }
            }
        })
    editing?.let { fact ->
        AlertDialog(onDismissRequest = { editing = null }, title = { Text("Change what I remember") },
            text = { OutlinedTextField(draft, { draft = it.take(200) }) },
            dismissButton = { TextButton({ editing = null }) { Text("Cancel") } },
            confirmButton = {
                Button({ FactStore.save(ctx, FactStore.all(ctx).map { if (it == fact) fact.copy(value = draft.trim()) else it }); editing = null },
                    enabled = draft.isNotBlank() && !Facts.secret(fact.key + " " + draft)) { Text("Save") }
            })
    }
    if (asking) AlertDialog(onDismissRequest = { asking = false }, title = { Text("Turn on Advanced brain?") },
        text = { Text("Your requests, the things you asked me to remember, recent answers, and the words on the screen while a task runs or a page is read will go to your ShieldLark server and from there to the AI company set up on it. Email addresses, phone numbers and long numbers are removed first, and banking and password screens are never sent. Names, messages and other text on those screens are sent.") },
        dismissButton = { TextButton({ asking = false }) { Text("Cancel") } },
        confirmButton = { Button({ Brain.set(ctx, true); advanced = true; asking = false }) { Text("Turn on") } })
}
