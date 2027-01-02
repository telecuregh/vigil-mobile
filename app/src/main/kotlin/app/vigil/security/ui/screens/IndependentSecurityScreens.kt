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
import app.vigil.security.gateway.GuardPrefs
import app.vigil.security.gateway.AiAppReview
import app.vigil.security.identity.IdentityStore
import app.vigil.security.identity.IdentityType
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
    var records by remember { mutableStateOf(emptyList<EvidenceRepository.EvidenceRecord>()) }
    var refresh by remember { mutableStateOf(0) }
    var loading by remember { mutableStateOf(true) }
    var failed by remember { mutableStateOf(false) }
    var verifiedAt by remember { mutableStateOf<Long?>(null) }
    var integrity by remember { mutableStateOf<EvidenceRepository.IntegrityReport?>(null) }
    LaunchedEffect(refresh) {
        loading = true
        failed = false
        try {
            val snapshot = withContext(Dispatchers.IO) { EvidenceRepository.reviewedSnapshot() }
            records = snapshot.first
            integrity = snapshot.second
            if (snapshot.second.valid) verifiedAt = System.currentTimeMillis()
        } catch (cancel: kotlinx.coroutines.CancellationException) {
            throw cancel
        } catch (_: Exception) {
            failed = true
            integrity = null
        } finally { loading = false }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                colors = app.vigil.security.ui.securityBarColors(),
                title = { Text("Evidence Center", modifier = Modifier.asHeading(), style = barTitleStyle(), fontWeight = FontWeight.Bold) },
                navigationIcon = {
                    IconButton(onClick = onBack) { Icon(Icons.Filled.ArrowBack, "Back") }
                },
                actions = {
                    IconButton(enabled = !loading, onClick = { refresh++ }) { Icon(Icons.Filled.Refresh, "Refresh") }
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
                }
                if (loading) LinearProgressIndicator(Modifier.fillMaxWidth())
                if (failed) Text("Could not load evidence. Tap Refresh to retry.", color = MaterialTheme.colorScheme.error)
                verifiedAt?.let { Text("Last verified: "+fmt(it), style = MaterialTheme.typography.bodySmall) }
                Text("${records.size} evidence records", style = MaterialTheme.typography.bodyMedium)
                Spacer(Modifier.height(8.dp))
            }
            if (records.isEmpty() && !loading && !failed) {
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
                            "conf ${if (r.confidence > 0f) "%.2f".format(r.confidence) else "unknown"} · ${fmt(r.createdAt)} · hash ${r.payloadHash.take(12)}…",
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
fun AiGatewayScreen(onBack: () -> Unit = {}, openIdentity: () -> Unit = {}) {
    var decisions by remember { mutableStateOf(AiSecurityGateway.getRecentDecisions()) }
    var policies by remember { mutableStateOf(SecurityPolicyEngine.all()) }

    Scaffold(
        topBar = {
            TopAppBar(
                colors = app.vigil.security.ui.securityBarColors(),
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
                "Review ShieldLark’s AI decisions and choose which access to allow.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(Modifier.height(16.dp))
            app.vigil.security.ui.SettingsGate { UserAiControls(openIdentity) }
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
                Text("No AI decisions recorded yet.", color = MaterialTheme.colorScheme.onSurfaceVariant)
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
                            "user_control" -> d.inputPreview
                            "tool_call" -> "AI tool request"
                            "model_output" -> "AI response"
                            "prompt" -> "AI instructions"
                            else -> d.channel.replace('_', ' ').replaceFirstChar { it.uppercase() }
                        }
                        Text(outcome, fontWeight = FontWeight.Bold,
                            color = if (d.action == AiSecurityGateway.Action.BLOCK) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface)
                        Text("$source · ${fmt(d.timestamp)}", style = MaterialTheme.typography.bodySmall)
                        if (d.policyOverrideAttempted) {
                            Text("ShieldLark blocked an attempt to bypass your protection rules.", color = MaterialTheme.colorScheme.error)
                        }
                        if (expanded) {
                            Text("Risk score: ${(d.riskScore * 100).toInt()} out of 100", style = MaterialTheme.typography.bodyMedium)
                            d.findings.forEach { Text(raw(it.description), style = MaterialTheme.typography.bodySmall) }
                            if (d.channel != "user_control" && d.inputPreview.isNotBlank()) {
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

@Composable
private fun UserAiControls(openIdentity: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var lookups by remember { mutableStateOf(GuardPrefs.lookups(ctx)) }
    var backup by remember { mutableStateOf(GuardPrefs.serverBackup(ctx)) }
    var report by remember { mutableStateOf<AiAppReview.Result?>(null) }
    var busy by remember { mutableStateOf(false) }
    var settingsError by remember { mutableStateOf(false) }
    val identities by IdentityStore.identities.collectAsState()
    val breaches by IdentityStore.breaches.collectAsState()
    val emails = identities.filter { it.type == IdentityType.EMAIL }
    val open = breaches.count { !it.dismissed && !it.resolved && emails.any { e -> e.id == it.identityId } }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            var checkingText by remember { mutableStateOf(false) }
            Button({ checkingText = true }, Modifier.fillMaxWidth()) { Text("Check a request from another AI") }
            if (checkingText) AiRequestReview(identities.map { it.value }) { checkingText = false }
            Text("Your AI controls", modifier = Modifier.asHeading(), fontWeight = FontWeight.Bold)
            Text("Allow Ask ShieldLark to read your score, alert counts, protection status, guides and features or check text you supply. These lookups cannot make changes.")
            OutlinedButton({
                GuardPrefs.setLookups(ctx, !lookups)
                lookups = GuardPrefs.lookups(ctx)
            }, Modifier.fillMaxWidth()) {
                Text(if (lookups) "Turn off AI lookups" else "Allow local AI lookups")
            }
            Text(if (backup) "Server backup for scam checks is enabled for " + app.vigil.security.ai.AiScamCheck.serverHost()
                else "Server checks are off. You can opt in through Settings.")
            if (backup) OutlinedButton({
                GuardPrefs.setServerBackup(ctx, false)
                backup = false
            }, Modifier.fillMaxWidth()) { Text("Turn off server checks") }
            if (backup) Text("Recognized identity details and private codes stay out of server scam checks. Detection can miss sensitive text. Leave backup off to keep these checks local.")
            HorizontalDivider()
            Text("Identity protection", modifier = Modifier.asHeading(), fontWeight = FontWeight.Bold)
            if (emails.isEmpty()) Text("No email address is being monitored.")
            else {
                Text("Saved email addresses · ${emails.size}    Unresolved findings · $open")
                val pending = emails.count { it.lastChecked == 0L }
                if (pending > 0) Text("Never checked · $pending")
                emails.map { it.lastChecked }.filter { it > 0 }.minOrNull()?.let {
                    Text("Oldest completed email check · ${fmt(it)}")
                }
            }
            if (emails.isNotEmpty()) Text("Only email addresses support breach checks. This summary uses saved results.")
            OutlinedButton(openIdentity, Modifier.fillMaxWidth()) { Text("Review identity protection") }
            HorizontalDivider()
            Text("Other AI apps", modifier = Modifier.asHeading(), fontWeight = FontWeight.Bold)
            Text("On request, check Android usage history for ChatGPT, Claude, Gemini, Perplexity and DeepSeek. Results stay on this screen. App activity and current permissions cannot show what was read, sent or recorded. Browser sessions are excluded.")
            OutlinedButton({
                busy = true
                settingsError = false
                scope.launch {
                    report = withContext(Dispatchers.IO) { AiAppReview.read(ctx.applicationContext) }
                    busy = false
                }
            }, Modifier.fillMaxWidth(), enabled = !busy) {
                Text(if (busy) "Checking activity…" else "Check the last 24 hours")
            }
            report?.let { result ->
                Text(result.message)
                if (result.needsAccess) TextButton({
                    settingsError = runCatching {
                        ctx.startActivity(android.content.Intent(android.provider.Settings.ACTION_USAGE_ACCESS_SETTINGS))
                    }.isFailure
                }) { Text("Review Android usage access") }
                result.entries.forEach { item ->
                    Text(raw(item.name + " · " + fmt(item.last)), fontWeight = FontWeight.SemiBold)
                    Text(when {
                        item.grants == null -> "Android did not expose the permissions."
                        item.grants.isEmpty() -> "None of the six reviewed permissions were visible as granted."
                        else -> "Granted permissions · " + item.grants.joinToString()
                    })
                    TextButton({
                        settingsError = runCatching {
                            ctx.startActivity(android.content.Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                android.net.Uri.fromParts("package", item.pkg, null)))
                        }.isFailure
                    }) { Text("Review ${item.name} in Android settings") }
                }
                if (settingsError) Text("Android could not open these settings.")
                TextButton({ report = null }) { Text("Clear this view") }
            }
        }
    }
}

@Composable
private fun AiRequestReview(saved: List<String>, close: () -> Unit) {
    var text by remember { mutableStateOf("") }
    var findings by remember { mutableStateOf<List<String>?>(null) }
    LaunchedEffect(text, saved) {
        val input = text
        findings = null
        if (input.isBlank() || input.length !in 8..6000) return@LaunchedEffect
        kotlinx.coroutines.delay(450)
        findings = withContext(Dispatchers.Default) {
            runCatching { app.vigil.security.gateway.UserAiPolicy.review(input, saved) + app.vigil.security.payment.PaymentReview.tactics(input) }
                .getOrElse { listOf("Could not check this request. Verify it independently.") }
        }
    }
    AlertDialog(onDismissRequest = close, title = { Text("Check an AI request") }, text = {
        Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Paste what the assistant asked you to do. Omit passwords and codes. This English check runs locally and clears when closed.")
            OutlinedTextField(text, { text = it; findings = null }, maxLines = 5,
                label = { Text("Request from the assistant") })
            when {
                    text.length > 6000 -> Text("Use up to 6,000 characters.")
                    text.length < 8 -> Text("ShieldLark AI checks automatically from 8 characters.")
                    findings == null -> Text("Checking…")
                }
            findings?.let { results ->
                results.forEach { Text(it) }
                if (results.isEmpty()) Text("No specific warning found. This cannot verify the assistant or its intentions.")
            }
        }
    }, confirmButton = { TextButton(close) { Text("Close and clear") } })
}
