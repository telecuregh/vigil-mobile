@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.raw
import android.Manifest
import android.content.Intent
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import app.vigil.security.core.Prefs
import app.vigil.security.overlay.OverlayGuard
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.vigil.security.core.Severity
import app.vigil.security.scamintel.ScamAdvice
import app.vigil.security.scamintel.ScamIntelligence
import app.vigil.security.scamintel.ScamPatternDatabase
import app.vigil.security.scamintel.ScamPatternDatabase.ScamCategory
import app.vigil.security.ui.CircularScoreIndicator
import app.vigil.security.ui.theme.readable
import app.vigil.security.ui.toggleRow
import app.vigil.security.ui.roomyLines
import androidx.compose.ui.semantics.Role
import app.vigil.security.ui.announced
import app.vigil.security.ui.decorative
import app.vigil.security.ui.asHeading

@Composable
fun ScamIntelScreen() {
    val ctx = LocalContext.current
    val history by ScamIntelligence.history.collectAsState()
    val stats by ScamIntelligence.stats.collectAsState()
    var selectedTab by remember { mutableIntStateOf(0) }
    var showCheckDialog by remember { mutableStateOf(false) }
    var showDetailFor by remember { mutableStateOf<ScamIntelligence.DetectionRecord?>(null) }
    var showEncyclopedia by remember { mutableStateOf<ScamCategory?>(null) }

    val tabs = listOf("Dashboard", "Detections", "Learn", "Settings")

    Column(Modifier.fillMaxSize()) {
        // Tab row
        ScrollableTabRow(selectedTab, edgePadding = 0.dp) {
            tabs.forEachIndexed { i, title ->
                Tab(selectedTab == i, onClick = { selectedTab = i }) {
                    Text(title, Modifier.padding(12.dp), style = MaterialTheme.typography.labelLarge)
                }
            }
        }

        when (selectedTab) {
            0 -> DashboardTab(stats, history, onCheck = { showCheckDialog = true }, onDetectionClick = { showDetailFor = it })
            1 -> DetectionsTab(history, onDetailClick = { showDetailFor = it })
            2 -> LearnTab(onCategoryClick = { showEncyclopedia = it })
            3 -> SettingsTab()
        }
    }

    // Manual check dialog
    if (showCheckDialog) {
        ManualCheckDialog(onDismiss = { showCheckDialog = false })
    }

    // Detection detail dialog
    showDetailFor?.let { record ->
        DetectionDetailDialog(record, onDismiss = { showDetailFor = null })
    }

    // Encyclopedia detail
    showEncyclopedia?.let { cat ->
        EncyclopediaDialog(cat, onDismiss = { showEncyclopedia = null })
    }
}

@Composable
private fun DashboardTab(
    stats: ScamIntelligence.Stats,
    history: List<ScamIntelligence.DetectionRecord>,
    onCheck: () -> Unit,
    onDetectionClick: (ScamIntelligence.DetectionRecord) -> Unit
) {
    LazyColumn(
        Modifier.fillMaxSize().padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // Stats cards
        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                StatCard("Scams Caught", stats.totalDetected.toString(), Color(0xFFFF5252).readable(), Modifier.weight(1f))
                StatCard("Messages Checked", stats.totalScanned.toString(), Color(0xFF4CAF50).readable(), Modifier.weight(1f))
            }
        }

        // Automatic screening: texts and chat/email notifications are scored as they arrive, no pasting needed
        item { AutoScreeningCard() }

        // Quick actions
        item {
            Card(
                Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer)
            ) {
                Row(
                    Modifier.fillMaxWidth().padding(16.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("Check something manually", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        Text("Optional: paste text from anywhere Vigil cannot see", style = MaterialTheme.typography.bodySmall)
                    }
                    FilledTonalButton(onClick = onCheck) {
                        Icon(Icons.Filled.Search, null, Modifier.size(18.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Check")
                    }
                }
            }
        }

        // Category breakdown
        if (stats.byCategory.isNotEmpty()) {
            item {
                Text("Scams by Type", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
            }
            val sorted = stats.byCategory.entries.sortedByDescending { it.value }
            items(sorted.toList()) { (catName, count) ->
                val cat = runCatching { ScamCategory.valueOf(catName) }.getOrNull() ?: return@items
                Row(
                    Modifier.fillMaxWidth().padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(cat.icon, fontSize = 20.sp)
                    Spacer(Modifier.width(8.dp))
                    Text(cat.label, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.errorContainer
                    ) {
                        Text("$count", Modifier.padding(horizontal = 10.dp, vertical = 2.dp),
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onErrorContainer)
                    }
                }
            }
        }

        // Recent detections
        item {
            Text("Recent Detections", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
        }
        if (history.isEmpty()) {
            item {
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                        Icon(Icons.Filled.Shield, null, Modifier.size(48.dp), tint = MaterialTheme.colorScheme.primary)
                        Spacer(Modifier.height(8.dp))
                        Text("No scams detected yet", style = MaterialTheme.typography.bodyLarge)
                        Text("Texts and chat notifications that Vigil screens, plus messages you check here, appear when they match a scam category.", style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        } else {
            items(history.take(10)) { record ->
                DetectionCard(record, onClick = { onDetectionClick(record) })
            }
        }
    }
}

@Composable
private fun StatCard(label: String, value: String, color: Color, modifier: Modifier) {
    Card(modifier) {
        Column(Modifier.padding(16.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Text(value, style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold, color = color)
            Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun DetectionCard(record: ScamIntelligence.DetectionRecord, onClick: () -> Unit) {
    val cat = runCatching { ScamCategory.valueOf(record.category) }.getOrNull()
    val sevColor = when (record.severity) {
        "CRITICAL" -> Color(0xFFFF1744).readable()
        "HIGH" -> Color(0xFFFF5252).readable()
        "MEDIUM" -> Color(0xFFFFA726).readable()
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }

    Card(Modifier.fillMaxWidth().clickable(role = Role.Button, onClick = onClick)) {
        Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(cat?.icon ?: "⚠️", fontSize = 24.sp)
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(cat?.label ?: record.category, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                if (record.senderInfo.isNotBlank()) {
                    Text("From: ${record.senderInfo}", style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis)
                }
                Text(record.messageExcerpt.take(60) + if (record.messageExcerpt.length > 60) "..." else "",
                    style = MaterialTheme.typography.bodySmall, maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis)
            }
            Spacer(Modifier.width(8.dp))
            Column(horizontalAlignment = Alignment.End) {
                Surface(shape = RoundedCornerShape(8.dp), color = sevColor.copy(alpha = 0.15f)) {
                    Text(record.severity, Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                        color = sevColor, style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold)
                }
                Text("${(record.confidence * 100).toInt()}%", style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun DetectionsTab(
    history: List<ScamIntelligence.DetectionRecord>,
    onDetailClick: (ScamIntelligence.DetectionRecord) -> Unit
) {
    if (history.isEmpty()) {
        Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Icon(Icons.Filled.CheckCircle, null, Modifier.size(64.dp), tint = Color(0xFF4CAF50).readable())
                Spacer(Modifier.height(12.dp))
                Text("All clear", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall)
                Text("No scam detections yet", style = MaterialTheme.typography.bodyMedium)
            }
        }
    } else {
        LazyColumn(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            items(history) { record ->
                DetectionCard(record, onClick = { onDetailClick(record) })
            }
        }
    }
}

@Composable
private fun LearnTab(onCategoryClick: (ScamCategory) -> Unit) {
    LazyColumn(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item {
            Text("Scam Encyclopedia", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Text("Tap a category to learn how to spot and avoid it",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.height(8.dp))
        }
        items(ScamCategory.entries.toList()) { cat ->
            val advice = ScamAdvice.getAdvice(cat)
            Card(
                Modifier.fillMaxWidth().clickable(role = Role.Button) { onCategoryClick(cat) },
            ) {
                Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(cat.icon, fontSize = 28.sp)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(cat.label, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)
                        Text(advice.headline, style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = roomyLines(2), overflow = TextOverflow.Ellipsis)
                    }
                    Icon(Icons.Filled.ChevronRight, null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }
}

@Composable
private fun SettingsTab() {
    val enabledCategories = remember {
        mutableStateMapOf<ScamCategory, Boolean>().apply {
            ScamCategory.entries.forEach { put(it, ScamIntelligence.isCategoryEnabled(it)) }
        }
    }
    var confirmClear by remember { mutableStateOf(false) }
    if (confirmClear) AlertDialog(
        onDismissRequest = { confirmClear = false },
        title = { Text("Clear detection history?") },
        text = { Text("Removes every saved detection. Category sensitivity adjustments from your feedback are kept.") },
        confirmButton = { TextButton({ ScamIntelligence.clearHistory(); confirmClear = false }) { Text("Clear") } },
        dismissButton = { TextButton({ confirmClear = false }) { Text("Cancel") } },
    )

    LazyColumn(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        item {
            Text("Detection Settings", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Text("Toggle scam categories on or off", style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.height(12.dp))
        }
        items(ScamCategory.entries.toList()) { cat ->
            Row(
                Modifier.fillMaxWidth().toggleRow(enabledCategories[cat] == true) { enabledCategories[cat] = it; ScamIntelligence.setCategoryEnabled(cat, it) }.padding(vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(cat.icon, fontSize = 20.sp)
                Spacer(Modifier.width(8.dp))
                Column(Modifier.weight(1f)) {
                    Text(cat.label, style = MaterialTheme.typography.bodyMedium)
                    Text("Risk: ${cat.riskTier}", style = MaterialTheme.typography.labelSmall,
                        color = when (cat.riskTier) {
                            "CRITICAL" -> Color(0xFFFF1744).readable()
                            "HIGH" -> Color(0xFFFF5252).readable()
                            else -> MaterialTheme.colorScheme.onSurfaceVariant
                        })
                }
                Switch(checked = enabledCategories[cat] == true, onCheckedChange = null)
            }
        }
        item {
            Spacer(Modifier.height(16.dp))
            Text("Pattern Database", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
            Text("Version: ${ScamPatternDatabase.VERSION} • ${ScamPatternDatabase.TOTAL_PATTERNS} patterns across ${ScamCategory.entries.size} categories. Matching is local; patterns are compiled into the app and only change with an app update.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.height(12.dp))
            OutlinedButton({ confirmClear = true }, Modifier.fillMaxWidth()) { Text("Clear detection history") }
        }
    }
}

@Composable
private fun ManualCheckDialog(onDismiss: () -> Unit) {
    var text by remember { mutableStateOf("") }
    var result by remember { mutableStateOf<ScamIntelligence.ScamVerdict?>(null) }
    var checked by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Check a Message") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedTextField(
                    text, { text = it },
                    Modifier.fillMaxWidth().heightIn(min = 120.dp),
                    label = { Text("Paste suspicious message here") },
                    maxLines = 10
                )

                if (checked) {
                    if (result != null) {
                        val v = result!!
                        val sevColor = when (v.severity) {
                            Severity.CRITICAL -> Color(0xFFFF1744).readable()
                            Severity.HIGH -> Color(0xFFFF5252).readable()
                            Severity.MEDIUM -> Color(0xFFFFA726).readable()
                            else -> Color(0xFF4CAF50).readable()
                        }
                        Card(Modifier.announced(danger = v.severity >= Severity.HIGH), colors = CardDefaults.cardColors(containerColor = sevColor.copy(alpha = 0.1f))) {
                            Column(Modifier.padding(12.dp)) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Text(v.category.icon, Modifier.decorative(), fontSize = 24.sp)
                                    Spacer(Modifier.width(8.dp))
                                    Text(v.category.label, fontWeight = FontWeight.Bold, color = sevColor)
                                }
                                Spacer(Modifier.height(4.dp))
                                Text("Confidence: ${(v.confidence * 100).toInt()}%", style = MaterialTheme.typography.bodySmall)
                                Spacer(Modifier.height(4.dp))
                                Text(v.advice.headline, style = MaterialTheme.typography.bodySmall,
                                    fontWeight = FontWeight.SemiBold)
                                Spacer(Modifier.height(4.dp))
                                v.findings.take(5).forEach { f ->
                                    Text("• ${f.patternDescription}", style = MaterialTheme.typography.bodySmall)
                                }
                            }
                        }
                    } else {
                        Card(Modifier.announced(), colors = CardDefaults.cardColors(containerColor = Color(0xFF4CAF50).readable().copy(alpha = 0.1f))) {
                            Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Filled.CheckCircle, null, tint = Color(0xFF4CAF50).readable())
                                Spacer(Modifier.width(8.dp))
                                Text("No known scam patterns matched. That is not a guarantee: if money or personal details are involved, verify through an official channel.", color = Color(0xFF2E7D32).readable(), fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            Button(onClick = {
                result = ScamIntelligence.manualCheck(text)
                checked = true
            }, enabled = text.length >= 15) {
                Text("Analyze")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Close") }
        }
    )
}

@Composable
private fun DetectionDetailDialog(record: ScamIntelligence.DetectionRecord, onDismiss: () -> Unit) {
    val cat = runCatching { ScamCategory.valueOf(record.category) }.getOrNull()
    val advice = cat?.let { ScamAdvice.getAdvice(it) }
    val clipboard = LocalClipboardManager.current

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(cat?.icon ?: "⚠️", fontSize = 24.sp)
                Spacer(Modifier.width(8.dp))
                Text(cat?.label ?: record.category)
            }
        },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                // Severity + confidence
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("${record.severity} · ${(record.confidence * 100).toInt()}% confidence", style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.SemiBold)
                }

                // Message excerpt
                if (record.messageExcerpt.isNotBlank()) {
                    Text("Message:", fontWeight = FontWeight.Bold)
                    SelectionContainer {
                        Text(raw(record.messageExcerpt), style = MaterialTheme.typography.bodySmall)
                    }
                }

                // Advice
                if (advice != null) {
                    Divider()
                    Text("What to do:", fontWeight = FontWeight.Bold, color = Color(0xFF4CAF50).readable())
                    advice.actionSteps.forEach { Text("✓ $it", style = MaterialTheme.typography.bodySmall) }

                    Spacer(Modifier.height(4.dp))
                    Text("Warning signs:", fontWeight = FontWeight.Bold, color = Color(0xFFFF5252).readable())
                    advice.warningSignsList.forEach { Text("✗ $it", style = MaterialTheme.typography.bodySmall) }

                    // Share warning button
                    Spacer(Modifier.height(4.dp))
                    OutlinedButton(onClick = {
                        val warningText = "⚠️ ${advice.title}: ${advice.headline}\n\n${advice.actionSteps.joinToString("\n") { "• $it" }}"
                        clipboard.setText(AnnotatedString(warningText))
                    }, Modifier.fillMaxWidth()) {
                        Icon(Icons.Filled.Share, null, Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Copy Warning to Share")
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("Close") }
        },
        dismissButton = {
            FlowRow {
                TextButton(onClick = { ScamIntelligence.submitFeedback(record, true); onDismiss() }) { Text(if (record.userFeedback == 1) "Confirmed" else "It was a scam") }
                TextButton(onClick = { ScamIntelligence.submitFeedback(record, false); onDismiss() }) { Text(if (record.userFeedback == -1) "Marked safe" else "Not a scam") }
                TextButton(onClick = { ScamIntelligence.deleteRecord(record); onDismiss() }) { Text("Delete") }
            }
        }
    )
}

@Composable
private fun EncyclopediaDialog(category: ScamCategory, onDismiss: () -> Unit) {
    val advice = ScamAdvice.getAdvice(category)
    val clipboard = LocalClipboardManager.current

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(category.icon, fontSize = 28.sp)
                Spacer(Modifier.width(8.dp))
                Column {
                    Text(category.label, style = MaterialTheme.typography.titleMedium)
                    Text("Risk: ${category.riskTier}", style = MaterialTheme.typography.labelSmall,
                        color = when (category.riskTier) {
                            "CRITICAL" -> Color(0xFFFF1744).readable()
                            "HIGH" -> Color(0xFFFF5252).readable()
                            else -> Color(0xFFFFA726).readable()
                        })
                }
            }
        },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(advice.headline, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.bodyLarge)

                Divider()
                Text("How to protect yourself:", fontWeight = FontWeight.Bold, color = Color(0xFF4CAF50).readable())
                advice.actionSteps.forEach { Text("✓ $it", style = MaterialTheme.typography.bodySmall) }

                Spacer(Modifier.height(4.dp))
                Text("Red flags:", fontWeight = FontWeight.Bold, color = Color(0xFFFF5252).readable())
                advice.warningSignsList.forEach { Text("✗ $it", style = MaterialTheme.typography.bodySmall) }

                Spacer(Modifier.height(4.dp))
                Text("Where to report:", fontWeight = FontWeight.Bold)
                advice.reportingContacts.forEach { target ->
                    Text("• ${target.name} (${target.contact}) — ${target.region}",
                        style = MaterialTheme.typography.bodySmall)
                }

                Spacer(Modifier.height(8.dp))
                OutlinedButton(onClick = {
                    val warningText = "⚠️ ${advice.title}: ${advice.headline}\n\n${advice.actionSteps.joinToString("\n") { "• $it" }}"
                    clipboard.setText(AnnotatedString(warningText))
                }, Modifier.fillMaxWidth()) {
                    Icon(Icons.Filled.Share, null, Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Copy Warning to Share")
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("Done") }
        }
    )
}


/** Live status + one-tap setup for automatic message screening (SMS receiver and notification listener). */
@Composable
private fun AutoScreeningCard() {
    val ctx = LocalContext.current
    var tick by remember { mutableIntStateOf(0) }
    rememberOnResume { tick++ }
    val gate = app.vigil.security.guardian.rememberProtectionGate()
    var smsOn by remember { mutableStateOf(Prefs.smsScreening) }
    var notifOn by remember { mutableStateOf(Prefs.notifScreening) }
    val smsPerm = remember(tick) { ctx.hasPerm(Manifest.permission.RECEIVE_SMS) }
    val listenerOn = remember(tick) { runCatching { OverlayGuard.isNotificationListenerEnabled(ctx) }.getOrDefault(false) }
    val permLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { tick++ }
    val smsActive = smsOn && smsPerm
    val notifActive = notifOn && listenerOn

    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Automatic screening", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
            Text(
                if (smsActive || notifActive) "Vigil checks incoming messages for you. You never need to copy and paste them."
                else "Turn these on and Vigil checks every incoming message for you, with no copy and paste.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            ToggleRow("Text messages (SMS)", smsOn, "smsScreening") { gate.change(app.vigil.security.guardian.GateItem.TEXTS, it) { v -> smsOn = v; Prefs.smsScreening = v } }
            if (smsOn && !smsPerm) {
                Text("SMS permission is missing, so texts are not being checked yet.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                OutlinedButton(onClick = { try { permLauncher.launch(if (app.vigil.security.edition.Edition.FULL) arrayOf(Manifest.permission.RECEIVE_SMS, Manifest.permission.READ_SMS, Manifest.permission.READ_CONTACTS) else arrayOf(Manifest.permission.RECEIVE_SMS, Manifest.permission.READ_CONTACTS)) } catch (_: Exception) { } }) { Text("Grant SMS permission") }
            }
            ToggleRow("WhatsApp, Telegram, Messenger, email apps", notifOn, "notifScreening") { gate.change(app.vigil.security.guardian.GateItem.CHATS, it) { v -> notifOn = v; Prefs.notifScreening = v } }
            if (notifOn && !listenerOn) {
                Text("Notification access is off, so chat and email messages are not being checked yet.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                OutlinedButton(onClick = { ctx.safeStart(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)) }) { Text("Open notification access") }
            }
            if (smsActive && notifActive) Text("Active: texts and chat/email notifications are screened as they arrive.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
        }
    }
}
