package app.vigil.security.knowledge

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material.icons.filled.BarChart
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.SignalCellularAlt
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import app.vigil.security.i18n.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import app.vigil.security.i18n.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.vigil.security.ui.Bullet
import app.vigil.security.ui.FeatureToggleRow
import app.vigil.security.ui.SectionCard
import app.vigil.security.ui.StatusTile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date
import app.vigil.security.ui.roomyLines
import androidx.compose.ui.semantics.Role
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.SideBySide

private fun whenText(ms: Long): String = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(ms))

private fun categoryName(category: String) = when (category) {
    "scam" -> "Scam"
    "incident" -> "What to do"
    "howto" -> "How-to"
    "topic" -> "Topic"
    "term" -> "Glossary"
    "reporting" -> "Reporting"
    else -> category.replace('-', ' ').replace('_', ' ').replaceFirstChar { it.uppercase() }
}

/**
 * The body of a knowledge card: what it is, the signs, what to do now, who to report to and where the facts came from.
 * Every line comes from the playbook. Only the "In short" note, when there is one, was written by the on-device
 * model, and it is labeled as such. Used by the assistant's answers and by the playbook viewer on this screen.
 */
@Composable
fun AnswerCardContent(card: AnswerCard) {
    val uri = LocalUriHandler.current
    SelectionContainer {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (card.recency.isNotEmpty()) Text(card.recency, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
            card.aiNote?.takeIf { it.isNotBlank() }?.let { note ->
                Surface(color = MaterialTheme.colorScheme.secondaryContainer, shape = RoundedCornerShape(12.dp)) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("In short · written by the on-device AI", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSecondaryContainer)
                        Text(note, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSecondaryContainer)
                        Text("It can be wrong. The steps below are the checked guidance.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSecondaryContainer)
                    }
                }
            }
            if (card.writtenFor.isNotEmpty()) Text("This guidance was written for ${card.writtenFor}. Contacts and rules may differ where you are.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.tertiary)
            if (card.summary.isNotEmpty()) Text(card.summary, style = MaterialTheme.typography.bodyMedium)
            if (card.signs.isNotEmpty()) {
                Text(card.signsTitle, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                card.signs.forEach { Bullet(it) }
            }
            if (card.steps.isNotEmpty()) {
                Text(card.stepsTitle, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                card.steps.forEachIndexed { i, step ->
                    Row(Modifier.padding(vertical = 1.dp)) {
                        Text("${i + 1}.", Modifier.width(26.dp), fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.primary)
                        Text(step, style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
        }
    }
    if (card.report.isNotEmpty()) {
        Text("Who to report to", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
        card.report.forEach { link ->
            if (link.url.isEmpty()) SelectionContainer { Text(link.label, style = MaterialTheme.typography.bodyMedium) }
            else TextButton({ runCatching { uri.openUri(link.url) } }, contentPadding = PaddingValues(0.dp)) { Text(link.label) }
        }
    }
    if (card.related.isNotEmpty()) Text("Related: " + card.related.joinToString("; "), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    Text(card.footer(), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

/**
 * Knowledge updates: how current the on-phone security knowledge is, what it holds (real counts from the loaded
 * pack), when Vigil last checked for a newer one and what happened, a "Check now" button, the playbooks themselves,
 * and the optional "Help improve detection" switch.
 */
@Composable
fun KnowledgeScreen(onBack: () -> Unit = {}) {
    val ctx = LocalContext.current.applicationContext
    val status by KnowledgeHub.status.collectAsStateWithLifecycle()
    var all by remember { mutableStateOf<List<Playbook>>(emptyList()) }
    var shown by remember { mutableStateOf<List<Playbook>>(emptyList()) }
    var filter by remember { mutableStateOf("") }
    var open by remember { mutableStateOf<Playbook?>(null) }
    var country by remember { mutableStateOf("") }

    LaunchedEffect(Unit) { KnowledgeHub.init(ctx) }
    LaunchedEffect(status.loaded, status.version, status.playbooks) {
        val (list, where) = withContext(Dispatchers.IO) { KnowledgeHub.newest(PackLimits.MAX_PLAYBOOKS) to KnowledgeHub.country(ctx) }
        all = list
        country = where
    }
    LaunchedEffect(filter, all) {
        val wanted = filter.trim()
        shown = if (wanted.length < 2) all.take(LIST_SIZE) else withContext(Dispatchers.IO) {
            val found = KnowledgeHub.search(wanted, country).map { it.playbook }
            // A few letters of a title should find it even when they are not a whole question.
            (found + all.filter { p -> p.title.contains(wanted, true) || p.keywords.any { it.contains(wanted, true) } }).distinctBy { it.id }.take(LIST_SIZE)
        }
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) { Icon(Icons.Filled.ArrowBack, "Back") }
            Text("Knowledge updates", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        }

        SectionCard("Security knowledge on this phone") {
            if (!status.loaded) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                    Text("Reading the knowledge on this phone…", style = MaterialTheme.typography.bodyMedium)
                }
            } else {
                Text(if (status.version > 0) "Version ${status.version}" else "Built-in knowledge", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                val issued = AnswerCards.date(status.issuedAt)
                Text(when {
                    status.version > 0 && issued.isNotEmpty() -> "Signed by ShieldLark and issued $issued."
                    status.version > 0 -> "Signed by ShieldLark."
                    issued.isNotEmpty() -> "This came with the app and is dated $issued. No newer update has been downloaded yet."
                    else -> "This came with the app. No newer update has been downloaded yet."
                }, style = MaterialTheme.typography.bodyMedium)
                SideBySide(pieces = arrayOf(
                    { StatusTile("Playbooks", true, status.playbooks.toString(), it) },
                    { StatusTile("Wording patterns", true, status.patterns.toString(), it) },
                    { StatusTile("Indicators", true, status.indicators.toString(), it) }))
                Text("Playbooks are what Ask ShieldLark answers from. Wording patterns help spot new scam texts. Indicators are known bad sites, links, files and numbers.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (status.quietPatterns > 0) Text("${status.quietPatterns} of the wording patterns are still on trial: they are counted but never shown.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (status.skippedPatterns > 0) Text("${status.skippedPatterns} wording patterns were left out because the update was larger than this phone accepts.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.tertiary)
                if (status.note.isNotEmpty()) Text(status.note, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.tertiary)
            }
        }

        SectionCard("Updates") {
            Text(if (status.lastCheck > 0) "Last checked ${whenText(status.lastCheck)}" else "ShieldLark has not checked for an update yet.", style = MaterialTheme.typography.bodyMedium)
            if (status.lastFailure.isNotEmpty()) Text(status.lastFailure, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
            else if (status.lastResult.isNotEmpty()) Text(status.lastResult, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (status.lastFailure.isNotEmpty() && status.lastSuccess > 0) Text("Last successful check ${whenText(status.lastSuccess)}.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (!status.updatesAllowed) {
                Text("Knowledge updates are not included in your plan. The built-in knowledge keeps working.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.tertiary)
            } else {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Button(onClick = { KnowledgeHub.checkNow(ctx) }, enabled = !status.checking) { Text(if (status.checking) "Checking…" else "Check now") }
                    if (status.checking) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                }
                Text("ShieldLark checks about once a day. An update is used only if ShieldLark signed it, it is newer than what the phone has and it arrives unchanged. " +
                    "An update can add knowledge and detections; it cannot switch a protection off or mark anything safe.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                FeatureToggleRow(Icons.Filled.SignalCellularAlt, "Also update on mobile data", "Off: the daily check waits for Wi-Fi.",
                    checked = status.mobileData, onCheckedChange = { KnowledgeHub.setMobileData(ctx, it) })
                if (!status.mobileData) FeatureToggleRow(Icons.Filled.SignalCellularAlt, "Small updates without Wi-Fi", "After 3 days without a check, use mobile data for updates up to 2 MB, never while roaming. This keeps warnings about hacked companies coming.",
                    checked = status.mobileBackup, onCheckedChange = { KnowledgeHub.setMobileBackup(ctx, it) })
            }
        }

        SectionCard("Help improve detection") {
            FeatureToggleRow(Icons.Filled.BarChart, "Share pattern counts", "Off unless you turn it on.",
                checked = status.improveDetection, onCheckedChange = { KnowledgeHub.setImproveDetection(ctx, it) }, enabled = status.updatesAllowed)
            Text("When this is on, ShieldLark tells its server how many messages matched each wording pattern and how many of those you marked \"not a scam\". " +
                "That is all: a pattern name and two numbers. No message text, sender, contact or location is sent. It helps new patterns get tested before they are allowed to warn anyone. " +
                "Turning it off deletes the counts kept on this phone.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }

        SectionCard("Playbooks") {
            if (status.loaded && all.isEmpty()) {
                Text("No playbooks are loaded. Tap Check now when you are online.", style = MaterialTheme.typography.bodyMedium)
            } else {
                OutlinedTextField(filter, { filter = it.take(80) }, label = { Text("Find a playbook") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                Text(if (filter.trim().length < 2) "Newest first" else if (shown.isEmpty()) "Nothing matches \"${filter.trim()}\"." else "${shown.size} found",
                    style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                shown.forEachIndexed { i, p ->
                    if (i > 0) HorizontalDivider()
                    Row(Modifier.fillMaxWidth().clickable(role = Role.Button) { open = p }.padding(vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(p.title, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium, maxLines = roomyLines(2), overflow = TextOverflow.Ellipsis)
                            Text(listOf(categoryName(p.category), AnswerCards.date(p.updated)).filter { it.isNotEmpty() }.joinToString(" · "),
                                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        Spacer(Modifier.width(8.dp))
                        Icon(Icons.Filled.ChevronRight, null, Modifier.size(20.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                if (filter.trim().length < 2 && all.size > shown.size) Text("Showing the newest ${shown.size} of ${all.size}. Type above to find the others.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }

    open?.let { p ->
        val card = remember(p.id, country, status.version) {
            AnswerCards.build(SearchHit(p, 0.0, 1.0), emptyList(), country, status.version, status.issuedAt)
        }
        AlertDialog(onDismissRequest = { open = null }, confirmButton = { TextButton({ open = null }) { Text("Close") } },
            title = { Text(p.title) },
            text = {
                Column(Modifier.heightIn(max = 480.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    AnswerCardContent(card)
                }
            })
    }
}

private const val LIST_SIZE = 25
