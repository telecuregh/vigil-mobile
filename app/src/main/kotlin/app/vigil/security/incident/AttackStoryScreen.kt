@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.incident

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import app.vigil.security.i18n.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import app.vigil.security.i18n.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import app.vigil.security.core.EventLog
import app.vigil.security.core.SecurityEvent
import app.vigil.security.core.Severity
import app.vigil.security.ui.Bullet
import app.vigil.security.ui.EventDetailDialog
import app.vigil.security.ui.EventNav
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.SeverityChip
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Calendar
import java.util.Date
import app.vigil.security.ui.roomyLines
import androidx.compose.ui.semantics.Role
import app.vigil.security.ui.asHeading

/** "2:14 PM" for today, "Dec 18, 2:14 PM" for any other day. */
private fun clock(ts: Long): String {
    val then = Calendar.getInstance().apply { timeInMillis = ts }
    val now = Calendar.getInstance()
    val sameDay = then.get(Calendar.YEAR) == now.get(Calendar.YEAR) && then.get(Calendar.DAY_OF_YEAR) == now.get(Calendar.DAY_OF_YEAR)
    return if (sameDay) DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(ts))
    else DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(ts))
}

private fun Story.chipSeverity(): Severity = if (band >= 2) Severity.CRITICAL else Severity.HIGH

/**
 * Attack stories: what Vigil's tools found when their results are read together. Attacks in progress come first,
 * with what to do now; then what Vigil is watching; then what is over. Every number and line comes from the engine.
 */
@Composable
fun AttackStoryScreen(onBack: () -> Unit = {}) {
    val all by IncidentCorrelationEngine.stories.collectAsState()
    val events by EventLog.events.collectAsState()
    // Catch up with history and the clock when the screen opens, so a story that went quiet is not shown as live.
    LaunchedEffect(Unit) { IncidentCorrelationEngine.refresh() }

    var outlook by remember(all) { mutableStateOf<NextRisk.Outlook?>(null) }
    var connection by remember(all) { mutableStateOf<ChannelContext.Match?>(null) }
    var priority by remember(all) { mutableStateOf<ReviewOrder.Entry?>(null) }
    LaunchedEffect(all) {
        while (true) {
            val (top,forecast,linked) = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
                val now=System.currentTimeMillis()
                val ranked = ReviewOrder.rank(all,now)
                Triple(ranked.firstOrNull(), NextRisk.assess(all,now), ChannelContext.latest(ranked))
            }
            connection=linked
            priority=top
            outlook=forecast
            kotlinx.coroutines.delay(60_000)
        }
    }
    val active = all.filter { it.state == StoryState.ACTIVE }.sortedByDescending { it.score }
    // A single alert is not a story yet: it is listed here only once a second sign has joined it.
    val watching = all.filter { it.state == StoryState.FORMING && it.eventIds.size >= 2 }
    val single = all.count { it.state == StoryState.FORMING && it.eventIds.size < 2 }
    val history = all.filter { it.state == StoryState.CLOSED && (it.wasActive || it.eventIds.size >= 2) }.take(40)

    var detail by remember { mutableStateOf<SecurityEvent?>(null) }
    detail?.let { e -> EventDetailDialog(e) { detail = null } }
    // A line in a story opens the alert behind it. The alert may be gone from the activity log (dismissed, or pushed
    // out by newer ones); such a line is shown as plain text, so nothing on screen looks tappable and then does nothing.
    val byId = remember(events) { events.associateBy { it.id } }
    val open = StoryLinks(eventOf = { s -> byId[s.eventId] }, show = { e -> detail = e })

    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back") }
                Text("Attack stories", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
            }
            Text("One call, one text or one new app can be nothing. ShieldLark reads what all its tools find together and tells you when they add up to an attack.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        priority?.let { entry ->
            item {
                SectionCard(title = "Review first") {
                    Text(entry.reason, fontWeight = FontWeight.SemiBold)
                    Text(entry.instruction ?: "Check the original warning before taking action.")
                    byId[entry.main.eventId]?.let { event ->
                        TextButton(onClick = { detail=event }) { Text("Review the warning") }
                    }
                }
            }
        }
        connection?.let { pair ->
            item {
                SectionCard(title = "Across your channels · Last 24 hours") {
                    Text(pair.explanation)
                    Text(pair.step, fontWeight = FontWeight.SemiBold)
                    listOf(pair.first, pair.last).forEach { signal ->
                        val label = "${ChannelContext.channel(signal)?.label} · ${clock(signal.ts)}"
                        val event = byId[signal.eventId]
                        if (event != null) TextButton(onClick = { detail = event }) { Text("Review $label") }
                        else Text(label, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
        outlook?.takeUnless { it.eventId == connection?.last?.eventId && !it.learned }?.let { risk ->
            item {
                SectionCard(title = "What to watch for") {
                    Text(risk.why())
                    Text(risk.path.watch)
                    Text(risk.path.step, fontWeight = FontWeight.SemiBold)
                    byId[risk.eventId]?.let { event ->
                        TextButton(onClick = { detail=event }) { Text("Review the warning") }
                    }
                }
            }
        }
        if (IncidentCorrelationEngine.storageError) item {
            Text("ShieldLark could not open its saved stories on this phone. New ones are kept only until the app restarts.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        }

        if (active.isEmpty() && watching.isEmpty() && history.isEmpty() && priority==null && !IncidentCorrelationEngine.storageError) item {
            SectionCard(title = "No attack in progress") {
                Text("Nothing ShieldLark has found so far connects into an attack.", style = MaterialTheme.typography.bodyMedium)
                Text(
                    if (single == 0) "When two or more warning signs belong together, the story appears here with what to do."
                    else if (single == 1) "1 single alert is being watched for a follow-up. You can see it under Cases, in Full history."
                    else "$single single alerts are being watched for a follow-up. You can see them under Cases, in Full history.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        if (active.isNotEmpty()) {
            item { SectionTitle(if (active.size == 1) "Happening now" else "Happening now (${active.size})") }
            items(active, key = { it.id }) { s -> ActiveStory(s, open) }
        }
        if (watching.isNotEmpty()) {
            item { SectionTitle("Watching") }
            items(watching, key = { it.id }) { s -> WatchedStory(s, open) }
        }
        if (single > 0 && (active.isNotEmpty() || watching.isNotEmpty() || history.isNotEmpty())) item {
            Text(if (single == 1) "1 single alert is also being watched for a follow-up." else "$single single alerts are also being watched for a follow-up.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (history.isNotEmpty()) {
            item { SectionTitle("Earlier") }
            items(history, key = { it.id }) { s -> ClosedStory(s, open) }
        }
    }
}

/** How a timeline line reaches the alert behind it: [eventOf] finds it (null when it is gone), [show] opens it. */
private class StoryLinks(val eventOf: (Signal) -> SecurityEvent?, val show: (SecurityEvent) -> Unit)

@Composable
private fun SectionTitle(text: String) {
    Text(text, Modifier.asHeading(), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
}

@Composable
private fun ActiveStory(s: Story, open: StoryLinks) {
    SectionCard {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            SeverityChip(s.chipSeverity(), "Attack in progress")
            Spacer(Modifier.weight(1f))
            Text("Score ${s.score} of 100", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Text(s.title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
        Text(s.summary, style = MaterialTheme.typography.bodyMedium)

        if (s.actions.isNotEmpty()) {
            Text("What to do now", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            s.actions.forEachIndexed { i, a -> ActionRow(i, a) }
        }
        Timeline(s, open)
        CloseButtons(s)
    }
}

/** A step to take. One with a screen behind it is a button; the first is the filled one. */
@Composable
private fun ActionRow(index: Int, action: StoryAction) {
    val route = action.route
    if (route == null) { Bullet(action.text, MaterialTheme.colorScheme.onSurface); return }
    val go = { EventNav.request.value = route }
    if (index == 0) Button(onClick = go, modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp)) { ActionLabel(action.text) }
    else OutlinedButton(onClick = go, modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp)) { ActionLabel(action.text) }
}

@Composable
private fun RowScope.ActionLabel(text: String) {
    Text(text, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
    Icon(Icons.Filled.ChevronRight, contentDescription = null, modifier = Modifier.size(18.dp))
}

@Composable
private fun Timeline(s: Story, open: StoryLinks) {
    Text("What happened", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
    // Marker signals describe another signal of the same event, so they are shown under it, not as a step of their own.
    val steps = s.timeline.filter { !it.type.marker }.ifEmpty { s.timeline }
    steps.forEach { step ->
        val event = open.eventOf(step)
        val row = if (event != null) Modifier.fillMaxWidth().clickable(role = Role.Button) { open.show(event) } else Modifier.fillMaxWidth()
        Row(row.padding(vertical = 3.dp)) {
            Text(clock(step.ts), Modifier.width(96.dp), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Column(Modifier.weight(1f)) {
                Text(step.line.ifBlank { StoryText.phrase(step).replaceFirstChar { it.uppercase() } }, style = MaterialTheme.typography.bodyMedium,
                    maxLines = roomyLines(3), overflow = TextOverflow.Ellipsis)
                s.signals.filter { it.type.marker && it.eventId == step.eventId }.forEach {
                    Text(it.line, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                if (step.strength == Strength.HINT)
                    Text("On its own this can be harmless.", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
    s.why.lastOrNull()?.let {
        Text("Why ShieldLark connected these: ${it.replaceFirstChar { c -> c.lowercase() }}.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun CloseButtons(s: Story) {
    val scope = rememberCoroutineScope()
    var confirm by remember(s.id) { mutableStateOf(false) }
    if (confirm) AlertDialog(
        onDismissRequest = { confirm = false },
        title = { Text("This was you?") },
        text = { Text("ShieldLark will close this and will not warn you about the same thing again for 30 days. Only choose this if you made these changes yourself, on your own, without anyone on a call or in a message telling you to.") },
        confirmButton = { TextButton(onClick = { confirm = false; scope.launch { IncidentCorrelationEngine.thisWasMe(s.id) } }) { Text("Yes, this was me") } },
        dismissButton = { TextButton(onClick = { confirm = false }) { Text("Cancel") } },
    )
    FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        OutlinedButton(onClick = { confirm = true }, modifier = Modifier.weight(1f)) { Text("This was me") }
        Button(onClick = { scope.launch { IncidentCorrelationEngine.resolve(s.id) } }, modifier = Modifier.weight(1f)) { Text("Resolved") }
    }
}

@Composable
private fun WatchedStory(s: Story, open: StoryLinks) {
    SectionCard {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            SeverityChip(Severity.MEDIUM, "Watching")
            Spacer(Modifier.weight(1f))
            Text("Score ${s.score} of 100", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Text(s.title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        Text(s.summary, style = MaterialTheme.typography.bodyMedium)
        Text(
            if (s.muted) "This matches something you said was your own doing, so ShieldLark is not alerting you about it."
            else StoryText.watchingFor(s.forming) ?: "Not enough to call it an attack. ShieldLark will alert you if more signs join these.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Timeline(s, open)
        CloseButtons(s)
    }
}

@Composable
private fun ClosedStory(s: Story, open: StoryLinks) {
    val scope = rememberCoroutineScope()
    var expanded by remember(s.id) { mutableStateOf(false) }
    SectionCard {
        Text(s.title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        Text(
            when (s.closeReason) {
                CloseReason.THIS_WAS_ME -> "You said this was you"
                CloseReason.RESOLVED -> "Resolved"
                CloseReason.CLEARED -> "You cleared every sign in it"
                else -> "Ended with no further signs"
            } + " · " + clock(s.changedAt) + (if (s.wasActive) " · reached ${s.score} of 100" else ""),
            style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (s.summary.isNotBlank()) Text(s.summary, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = if (expanded) Int.MAX_VALUE else 2, overflow = TextOverflow.Ellipsis)
        if (expanded && s.signals.isNotEmpty()) Timeline(s, open)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            if (s.signals.isNotEmpty()) TextButton(onClick = { expanded = !expanded }) { Text(if (expanded) "Hide details" else "Show what happened") }
            // Taking back "this was me" also takes back the 30-day mute.
            if (s.closeReason == CloseReason.THIS_WAS_ME && s.signals.isNotEmpty()) TextButton(onClick = {
                scope.launch { IncidentCorrelationEngine.updateStatus(s.id, IncidentCorrelationEngine.IncidentStatus.OPEN, "user") }
            }) { Text("That was not me") }
        }
    }
}

/**
 * The card for Home: shown only while an attack is in progress, and gone the moment there is none. It collects its
 * own state, so the screen that hosts it needs to pass nothing but where to go.
 */
@Composable
fun AttackStoryBanner(onOpen: () -> Unit) {
    val active by IncidentCorrelationEngine.active.collectAsState()
    LaunchedEffect(Unit) { IncidentCorrelationEngine.refresh() }
    val top = active.maxByOrNull { it.score } ?: return
    Card(
        onClick = onOpen,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SeverityChip(top.chipSeverity(), if (active.size == 1) "Attack in progress" else "${active.size} attacks in progress")
            }
            Text(top.title, fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.onErrorContainer)
            Text(top.summary, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onErrorContainer, maxLines = roomyLines(3), overflow = TextOverflow.Ellipsis)
            top.actions.firstOrNull()?.let {
                Text("First: ${it.text}", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.onErrorContainer)
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                TextButton(onClick = onOpen) { Text("See what to do") }
            }
        }
    }
}
