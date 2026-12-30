package app.vigil.security.ui.screens

import app.vigil.security.i18n.raw
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import app.vigil.security.evidence.EvidenceRepository
import app.vigil.security.gateway.AiSecurityGateway
import app.vigil.security.policy.SecurityPolicyEngine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import app.vigil.security.ui.roomyLines
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.barTitleStyle

private fun fmt(ts: Long): String =
    SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault()).format(Date(ts))

/* ── Evidence Center ───────────────────────────────────────────────── */

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun EvidenceCenterScreen(onBack: () -> Unit = {}) {
    var records by remember { mutableStateOf(EvidenceRepository.all()) }
    var integrity by remember { mutableStateOf<EvidenceRepository.IntegrityReport?>(null) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Evidence Center", modifier = Modifier.asHeading(), style = barTitleStyle(), fontWeight = FontWeight.Bold) },
                navigationIcon = {
                    IconButton(onClick = onBack) { Icon(Icons.Filled.ArrowBack, "Back") }
                },
                actions = {
                    IconButton(onClick = {
                        records = EvidenceRepository.all()
                        integrity = EvidenceRepository.verifyIntegrity()
                    }) { Icon(Icons.Filled.Refresh, "Refresh") }
                }
            )
        }
    ) { pad ->
        LazyColumn(Modifier.padding(pad).fillMaxSize(), contentPadding = PaddingValues(16.dp)) {
            item {
                integrity?.let { rep ->
                    Card(Modifier.fillMaxWidth().padding(bottom = 12.dp)) {
                        Column(Modifier.padding(16.dp)) {
                            Text(
                                if (rep.valid) "Integrity: OK" else "Integrity: ISSUES",
                                fontWeight = FontWeight.Bold,
                                color = if (rep.valid) MaterialTheme.colorScheme.primary
                                else MaterialTheme.colorScheme.error
                            )
                            Text("${rep.totalRecords} records · chain tip ${rep.lastHash.take(12)}…")
                            rep.brokenLinks.take(3).forEach {
                                Text(it, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.error)
                            }
                        }
                    }
                } ?: run {
                    LaunchedEffect(Unit) { integrity = EvidenceRepository.verifyIntegrity() }
                }
                Text("${records.size} evidence records", style = MaterialTheme.typography.bodyMedium)
                Spacer(Modifier.height(8.dp))
            }
            if (records.isEmpty()) {
                item {
                    Text(
                        "Evidence is stored automatically when detectors raise threat events. AI predictions are flagged and never treated as forensic proof.",
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            items(records, key = { it.id }) { r ->
                Card(Modifier.fillMaxWidth().padding(vertical = 4.dp), shape = RoundedCornerShape(12.dp)) {
                    Column(Modifier.padding(16.dp)) {
                        Row {
                            Text(r.kind, fontWeight = FontWeight.SemiBold)
                            Spacer(Modifier.weight(1f))
                            Text(r.strength.name, style = MaterialTheme.typography.labelSmall)
                        }
                        Text(r.title, maxLines = roomyLines(2), overflow = TextOverflow.Ellipsis)
                        Text(
                            "conf ${"%.2f".format(r.confidence)} · ${fmt(r.createdAt)} · hash ${r.payloadHash.take(12)}…",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (r.analysisResults.any { it.isAiPrediction }) {
                            Text("Contains AI prediction (not forensic proof)", style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }
            }
        }
    }
}

/* ── AI Gateway decisions ──────────────────────────────────────────── */

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AiGatewayScreen(onBack: () -> Unit = {}) {
    var decisions by remember { mutableStateOf(AiSecurityGateway.getRecentDecisions()) }
    var policies by remember { mutableStateOf(SecurityPolicyEngine.all()) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("AI Security Gateway", modifier = Modifier.asHeading(), style = barTitleStyle(), fontWeight = FontWeight.Bold) },
                navigationIcon = {
                    IconButton(onClick = onBack) { Icon(Icons.Filled.ArrowBack, "Back") }
                },
                actions = {
                    IconButton(onClick = {
                        decisions = AiSecurityGateway.getRecentDecisions()
                        policies = SecurityPolicyEngine.all()
                    }) { Icon(Icons.Filled.Refresh, "Refresh") }
                }
            )
        }
    ) { pad ->
        Column(Modifier.padding(pad).fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
            Text(
                "Vigil checks what the AI reads and what it tries to do. The AI cannot turn off your protections or approve its own requests.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(Modifier.height(16.dp))
            var showRules by remember { mutableStateOf(false) }
            TextButton({ showRules = !showRules }) {
                Text(if (showRules) "Hide rules" else "View active rules (${policies.count { it.enforce }})")
            }
            if (showRules) policies.filter { it.enforce }.forEach { p ->
                Text("• ${p.name} · ${p.action} (priority ${p.priority})", style = MaterialTheme.typography.bodySmall)
            }
            Spacer(Modifier.height(12.dp))
            Text("Recent AI checks", fontWeight = FontWeight.SemiBold)
            if (decisions.isEmpty()) {
                Text("No decisions yet. One is recorded each time Vigil's AI reads a message or an email.", color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            decisions.forEach { d ->
                Card(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                    Column(Modifier.padding(12.dp)) {
                        var expanded by remember(d.id) { mutableStateOf(false) }
                        val outcome = when (d.action) {
                            AiSecurityGateway.Action.ALLOW -> "Allowed"
                            AiSecurityGateway.Action.ALLOW_WITH_WARNING -> "Allowed with a warning"
                            AiSecurityGateway.Action.BLOCK -> "Blocked"
                            AiSecurityGateway.Action.REQUIRE_APPROVAL -> "Approval required"
                            AiSecurityGateway.Action.SANITIZE_AND_ALLOW -> "Filtered before use"
                        }
                        val source = when (d.channel) {
                            "tool_call" -> "AI tool request"
                            "model_output" -> "AI response"
                            "prompt" -> "AI instructions"
                            else -> d.channel.replace('_', ' ').replaceFirstChar { it.uppercase() }
                        }
                        Text(outcome, fontWeight = FontWeight.Bold,
                            color = if (d.action == AiSecurityGateway.Action.BLOCK) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface)
                        Text("$source · ${fmt(d.timestamp)}", style = MaterialTheme.typography.bodySmall)
                        if (d.policyOverrideAttempted) {
                            Text("Vigil blocked an attempt to bypass your protection rules.", color = MaterialTheme.colorScheme.error)
                        }
                        if (expanded) {
                            Text("Risk score: ${(d.riskScore * 100).toInt()} out of 100", style = MaterialTheme.typography.bodyMedium)
                            d.findings.forEach { Text(raw(it.description), style = MaterialTheme.typography.bodySmall) }
                            if (d.inputPreview.isNotBlank()) {
                                Text("Input preview", fontWeight = FontWeight.SemiBold)
                                Text(raw(d.inputPreview), style = MaterialTheme.typography.bodySmall)
                            }
                        }
                        TextButton({ expanded = !expanded }) { Text(if (expanded) "Hide details" else "Show details") }
                    }
                }
            }
        }
    }
}

@Composable
private fun SeverityChip(name: String) {
    val color = when (name) {
        "CRITICAL", "HIGH" -> MaterialTheme.colorScheme.error
        "MEDIUM" -> MaterialTheme.colorScheme.tertiary
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    Surface(shape = RoundedCornerShape(6.dp), color = color.copy(alpha = 0.15f)) {
        Text(name, Modifier.padding(horizontal = 8.dp, vertical = 2.dp), color = color, style = MaterialTheme.typography.labelSmall)
    }
}
