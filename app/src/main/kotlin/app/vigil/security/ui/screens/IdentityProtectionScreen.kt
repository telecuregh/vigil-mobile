@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class, androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.tr
import app.vigil.security.i18n.raw
import android.content.Intent
import android.widget.Toast
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.vigil.security.identity.BreachMonitor
import app.vigil.security.identity.BreachRecord
import app.vigil.security.identity.BreachSeverity
import app.vigil.security.identity.BrokerRemovalRecord
import app.vigil.security.identity.BrokerRemovalStatus
import app.vigil.security.identity.DataBroker
import app.vigil.security.identity.DataBrokerRemoval
import app.vigil.security.identity.IdentityStore
import app.vigil.security.identity.IdentityType
import app.vigil.security.identity.MonitoredIdentity
import app.vigil.security.identity.OptOutMethod
import app.vigil.security.identity.PasswordBreachResult
import app.vigil.security.ui.theme.Mint
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Date
import app.vigil.security.ui.theme.readable
import app.vigil.security.ui.roomyLines
import app.vigil.security.ui.picture
import app.vigil.security.ui.decorative
import app.vigil.security.ui.asHeading

// ============================================================================
// IdentityProtectionScreen — Identity Monitor
//
// Everything on this screen comes from IdentityStore (persisted scan results and the user's own tracking
// of broker opt-outs). Nothing is assumed clean: until a scan has really completed the score is shown as
// "not scanned", and every limitation (what is and isn't checked) is stated on the screen.
// ============================================================================

@Composable
fun IdentityProtectionScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val identities by IdentityStore.identities.collectAsState()
    val breaches by IdentityStore.breaches.collectAsState()
    val passwordBreaches by IdentityStore.passwordBreaches.collectAsState()
    val brokerRemovals by IdentityStore.brokerRemovals.collectAsState()
    val lastScan by IdentityStore.lastFullScan.collectAsState()
    val scanIssues by BreachMonitor.lastScanIssues.collectAsState()

    var selectedTab by remember { mutableIntStateOf(0) }
    var showAddDialog by remember { mutableStateOf(false) }
    var scanning by remember { mutableStateOf(false) }
    var progress by remember { mutableStateOf("") }
    var scanSummary by remember { mutableStateOf<String?>(null) }

    val scanned = lastScan > 0L
    val unresolved = breaches.count { !it.resolved && !it.dismissed }
    val critical = breaches.count { it.severity == BreachSeverity.CRITICAL && !it.resolved && !it.dismissed }
    val healthScore = remember(identities, breaches, passwordBreaches, brokerRemovals, lastScan) { IdentityStore.healthScore() }

    fun runScan() {
        if (scanning) return
        scanning = true; scanSummary = null; progress = "Starting…"
        scope.launch {
            try {
                val r = BreachMonitor.runFullScan(checkPasswords = true) { c, t -> progress = "Step $c of $t" }
                scanSummary = "Emails checked · ${r.emailsChecked}    Passwords checked · ${r.passwordsChecked}\n" +
                    "New breaches · ${r.newBreachesFound}    Compromised passwords · ${r.passwordsCompromised}" + r.emailSources.joinToString(" · ", prefix = if (r.emailSources.isEmpty()) "" else "\n")
            } catch (e: Exception) {
                scanSummary = "Scan failed: ${e.message ?: e.javaClass.simpleName}"
            } finally {
                scanning = false
            }
        }
    }

    val tabs = listOf("Overview", "Breaches", "Passwords", "Data Brokers")

    Column(Modifier.fillMaxSize()) {
        Text(
            "Identity Protection",
            style = MaterialTheme.typography.titleLarge,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(start = 16.dp, top = 12.dp, end = 16.dp).asHeading(),
        )

        FlowRow(
            Modifier.fillMaxWidth().padding(horizontal = 16.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Button(onClick = { runScan() }, enabled = !scanning, modifier = Modifier.weight(1f)) {
                if (scanning) {
                    CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
                    Spacer(Modifier.width(8.dp))
                    Text(progress)
                } else {
                    Icon(Icons.Filled.Search, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("Scan now")
                }
            }
            OutlinedButton(onClick = {
                val report = IdentityStore.exportReport()
                val send = Intent(Intent.ACTION_SEND).apply {
                    type = "text/plain"
                    putExtra(Intent.EXTRA_SUBJECT, "ShieldLark identity report")
                    putExtra(Intent.EXTRA_TEXT, report)
                }
                runCatching { ctx.startActivity(Intent.createChooser(send, tr("Share report")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                    .onFailure { Toast.makeText(ctx, tr("No app can share the report"), Toast.LENGTH_SHORT).show() }
            }) { Icon(Icons.Outlined.Share, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("Share report") }
        }

        scanSummary?.let {
            Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary, modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp))
        }
        if (!scanning && scanIssues.isNotEmpty()) {
            Column(Modifier.padding(horizontal = 16.dp, vertical = 4.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                scanIssues.forEach {
                    Row(verticalAlignment = Alignment.Top) {
                        Icon(Icons.Outlined.Info, null, Modifier.size(14.dp).padding(top = 2.dp), tint = Color(0xFFFFC107).readable())
                        Spacer(Modifier.width(6.dp))
                        Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }

        ScrollableTabRow(edgePadding = 0.dp, selectedTabIndex = selectedTab, containerColor = Color.Transparent, contentColor = MaterialTheme.colorScheme.primary) {
            tabs.forEachIndexed { i, title ->
                Tab(selected = selectedTab == i, onClick = { selectedTab = i }) {
                    Text(title, Modifier.padding(12.dp), style = MaterialTheme.typography.labelLarge, maxLines = roomyLines(1))
                }
            }
        }

        when (selectedTab) {
            0 -> IdentityOverviewTab(identities, breaches, onAdd = { showAddDialog = true }) {
                IdentityHealthGauge(healthScore, scanned, unresolved, critical, lastScan)
            }
            1 -> IdentityBreachesTab(breaches, scanned)
            2 -> IdentityPasswordsTab(passwordBreaches, lastScan)
            3 -> BrokerWorkspace(identities)
        }
    }

    if (showAddDialog) IdentityAddDialog(onDismiss = { showAddDialog = false })
}

// ============================================================================
// Health Gauge
// ============================================================================

@Composable
private fun IdentityHealthGauge(score: Int, scanned: Boolean, breachCount: Int, criticalCount: Int, lastScan: Long) {
    val animatedProgress by animateFloatAsState(
        targetValue = if (scanned) score / 100f else 0f,
        animationSpec = tween(1000, easing = FastOutSlowInEasing),
        label = "healthAnim",
    )
    val gaugeColor = when {
        !scanned -> MaterialTheme.colorScheme.onSurfaceVariant
        score >= 80 -> Color(0xFF4CAF50).readable()
        score >= 50 -> Color(0xFFFFC107).readable()
        else -> Color(0xFFFF5252).readable()
    }
    app.vigil.security.ui.SectionCard("Identity health") {
        if (scanned) {
            Text("$score / 100", style = MaterialTheme.typography.headlineMedium, color = gaugeColor)
            LinearProgressIndicator(progress = { animatedProgress.coerceIn(0f,1f) },
                modifier = Modifier.fillMaxWidth(), color = gaugeColor)
        }
        if (!scanned) {
            Text(
                "No completed scan yet. Add an email or unlock your vault, then choose Scan now.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        } else {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                if (breachCount > 0) IdentityChip("$breachCount unresolved breach${if (breachCount == 1) "" else "es"}", Color(0xFFFF5252).readable())
                if (criticalCount > 0) IdentityChip("$criticalCount critical", Color(0xFFFF1744).readable())
                if (breachCount == 0) IdentityChip("No active breaches found", Mint)
            }
            Text(
                "Last scan: ${DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(lastScan))}",
                style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 4.dp),
            )
        }
    }
}

@Composable
private fun IdentityChip(text: String, color: Color) {
    Surface(shape = RoundedCornerShape(8.dp), color = color.copy(alpha = 0.12f)) {
        Text(text, Modifier.padding(horizontal = 10.dp, vertical = 4.dp), style = MaterialTheme.typography.labelSmall, color = color, fontWeight = FontWeight.Medium)
    }
}

// ============================================================================
// Overview Tab
// ============================================================================

@Composable
private fun IdentityOverviewTab(identities: List<MonitoredIdentity>, breaches: List<BreachRecord>, onAdd: () -> Unit, header: @Composable () -> Unit) {
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item { header() }
        item { ExposureCard() }
        item {
            Card(Modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f))) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("What is actually checked", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                    Text("• Vault passwords: against HaveIBeenPwned's Pwned Passwords list. Only the first 5 characters of each password's SHA-1 hash are sent (k-anonymity).", style = MaterialTheme.typography.bodySmall)
                    Text("• ShieldLark sends your email to XposedOrNot and its fingerprint to LeakCheck. Requires Premium or organization access.", style = MaterialTheme.typography.bodySmall)
                    Text("• Nothing else is monitored: not phone numbers, usernames, cards or ID documents.", style = MaterialTheme.typography.bodySmall)
                    Text("• ShieldLark does not search the dark web.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        item {
            FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Monitored Identities", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                FilledTonalButton(onClick = onAdd, contentPadding = PaddingValues(horizontal = 16.dp, vertical = 0.dp)) {
                    Icon(Icons.Filled.Add, null, Modifier.size(16.dp)); Spacer(Modifier.width(4.dp)); Text("Add")
                }
            }
        }
        if (identities.isEmpty()) {
            item {
                Text("No identities yet. Add an email address to check it for breaches.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        items(identities, key = { it.id }) { identity ->
            IdentityItemCard(identity, breaches.count { it.identityId == identity.id && !it.resolved && !it.dismissed })
        }
        item { Spacer(Modifier.height(16.dp)) }
    }
}

@Composable
private fun IdentityItemCard(identity: MonitoredIdentity, activeBreaches: Int) {
    var confirmRemove by remember { mutableStateOf(false) }
    val typeIcon = when (identity.type) {
        IdentityType.EMAIL -> Icons.Outlined.Email
        IdentityType.PHONE -> Icons.Outlined.Phone
        IdentityType.USERNAME -> Icons.Outlined.Person
    }
    val checkable = identity.type == IdentityType.EMAIL
    val checked = identity.lastChecked > 0L
    val (statusText, statusColor) = when {
        !checkable -> "Not monitored. You can remove it" to MaterialTheme.colorScheme.onSurfaceVariant
        !checked -> "Not checked yet" to MaterialTheme.colorScheme.onSurfaceVariant
        activeBreaches > 0 -> "$activeBreaches breach${if (activeBreaches == 1) "" else "es"}" to Color(0xFFFF5252).readable()
        else -> "No breaches found" to Mint
    }

    Card(Modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f))) {
        Row(Modifier.fillMaxWidth().padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(40.dp).clip(RoundedCornerShape(10.dp)).background(statusColor.copy(alpha = 0.12f)), contentAlignment = Alignment.Center) {
                Icon(typeIcon, null, Modifier.size(20.dp), tint = statusColor)
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(identity.label.ifEmpty { identity.type.label }, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                Text(raw(identity.value), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis)
                Text(
                    statusText + if (checked) " · checked ${DateFormat.getDateInstance(DateFormat.SHORT).format(Date(identity.lastChecked))}" else "",
                    style = MaterialTheme.typography.labelSmall, color = statusColor,
                )
            }
            IconButton(onClick = { confirmRemove = true }) { Icon(Icons.Outlined.Delete, "Remove", tint = MaterialTheme.colorScheme.error) }
        }
    }
    if (confirmRemove) {
        AlertDialog(
            onDismissRequest = { confirmRemove = false },
            title = { Text("Stop monitoring?") },
            text = { Text("${identity.value} and its stored breach results will be removed from this device.") },
            confirmButton = { TextButton({ IdentityStore.removeIdentity(identity.id); confirmRemove = false }) { Text("Remove", color = MaterialTheme.colorScheme.error) } },
            dismissButton = { TextButton({ confirmRemove = false }) { Text("Cancel") } },
        )
    }
}

// ============================================================================
// Breaches Tab
// ============================================================================

@Composable
private fun IdentityBreachesTab(breaches: List<BreachRecord>, scanned: Boolean) {
    if (breaches.isEmpty()) {
        Box(Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Icon(if (scanned) Icons.Outlined.Shield else Icons.Outlined.HelpOutline, null, Modifier.size(48.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(12.dp))
                Text(
                    if (scanned) "No breaches were found in the last scan" else "Not scanned yet",
                    style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    if (scanned) "This only covers the email addresses and passwords that could be checked — see Overview." else "Run a scan to look up your email addresses and vault passwords.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        return
    }
    val sorted = remember(breaches) { breaches.sortedWith(compareByDescending<BreachRecord> { !it.resolved && !it.dismissed }.thenByDescending { it.severity.weight }.thenByDescending { it.discoveredAt }) }
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        items(sorted, key = { it.id }) { IdentityBreachCard(it) }
        item { Spacer(Modifier.height(16.dp)) }
    }
}

@Composable
private fun IdentityBreachCard(breach: BreachRecord) {
    val sevColor = when (breach.severity) {
        BreachSeverity.CRITICAL -> Color(0xFFFF1744).readable()
        BreachSeverity.HIGH -> Color(0xFFFF5252).readable()
        BreachSeverity.MEDIUM -> Color(0xFFFFC107).readable()
        BreachSeverity.LOW -> Color(0xFF4CAF50).readable()
    }
    var expanded by remember { mutableStateOf(false) }

    Card(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp), onClick = { expanded = !expanded },
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f))) {
        Column(Modifier.fillMaxWidth().padding(16.dp)) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(10.dp).clip(CircleShape).background(sevColor))
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(raw(breach.breachName), style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
                    Text(listOf(breach.breachDomain, breach.breachDate).filter { it.isNotBlank() }.joinToString(" - ").ifBlank { "Details not provided" },
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                IdentityChip(breach.severity.label, sevColor)
            }
            if (breach.resolved || breach.dismissed) {
                Text(if (breach.resolved) "Resolved" else "Dismissed", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 4.dp))
            }
            if (expanded) {
                Spacer(Modifier.height(10.dp))
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.3f))
                Spacer(Modifier.height(10.dp))
                Text("Affected: ${breach.identityValue}", style = MaterialTheme.typography.labelMedium)
                if (breach.exposedDataTypes.isNotEmpty()) {
                    Text("Exposed: ${breach.exposedDataTypes.joinToString(", ")}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error, modifier = Modifier.padding(top = 4.dp))
                }
                if (breach.recordsExposed > 0) {
                    Text("${"%,d".format(breach.recordsExposed)} accounts in this breach", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                if (breach.description.isNotBlank()) {
                    Text(breach.description, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 6.dp))
                }
                if (breach.recommendation.isNotBlank()) {
                    Surface(Modifier.fillMaxWidth().padding(top = 8.dp), shape = RoundedCornerShape(8.dp), color = Mint.copy(alpha = 0.10f)) {
                        Row(Modifier.padding(10.dp), verticalAlignment = Alignment.Top) {
                            Icon(Icons.Outlined.Lightbulb, null, Modifier.size(16.dp), tint = Mint)
                            Spacer(Modifier.width(8.dp))
                            Text(breach.recommendation, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
                FlowRow(Modifier.fillMaxWidth().padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (!breach.resolved) OutlinedButton(onClick = { IdentityStore.resolveBreach(breach.id) }, Modifier.weight(1f)) { Text("Mark resolved") }
                    if (!breach.dismissed && !breach.resolved) OutlinedButton(onClick = { IdentityStore.dismissBreach(breach.id) }, Modifier.weight(1f)) { Text("Dismiss") }
                }
            }
        }
    }
}

// ============================================================================
// Passwords Tab
// ============================================================================

@Composable
private fun IdentityPasswordsTab(results: List<PasswordBreachResult>, lastScan: Long) {
    if (results.isEmpty()) {
        Box(Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Icon(Icons.Outlined.Key, null, Modifier.size(48.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(12.dp))
                Text("No vault passwords checked yet", style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text("Unlock your vault, then tap Scan now. Each password is checked against HaveIBeenPwned without sending the password itself.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        return
    }
    val compromised = results.filter { it.breachCount > 0 }.sortedByDescending { it.breachCount }
    val unknown = results.count { it.breachCount < 0 }
    val clean = results.count { it.breachCount == 0 }
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                IdentityStat("Compromised", "${compromised.size}", Color(0xFFFF5252).readable(), Modifier.weight(1f))
                IdentityStat("Not found", "$clean", Mint, Modifier.weight(1f))
                IdentityStat("Unknown", "$unknown", Color(0xFFFFC107).readable(), Modifier.weight(1f))
            }
            Text("Checked ${DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(lastScan))}. \"Unknown\" means the lookup failed (offline?) and the password is NOT confirmed safe.",
                style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 6.dp))
        }
        items(compromised, key = { it.vaultItemId.ifEmpty { it.passwordHash } }) { r ->
            Card(Modifier.fillMaxWidth(), shape = RoundedCornerShape(12.dp), colors = CardDefaults.cardColors(containerColor = Color(0xFFFF5252).readable().copy(alpha = 0.08f))) {
                Row(Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Filled.Warning, null, tint = Color(0xFFFF5252).readable())
                    Spacer(Modifier.width(12.dp))
                    Column {
                        Text(r.vaultItemTitle.ifBlank { "Vault item" }, fontWeight = FontWeight.Medium)
                        Text("Seen ${"%,d".format(r.breachCount)} times in known breaches — change it now.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                    }
                }
            }
        }
        item { Spacer(Modifier.height(16.dp)) }
    }
}

@Composable
private fun IdentityStat(label: String, value: String, color: Color, modifier: Modifier = Modifier) {
    Surface(modifier = modifier, shape = RoundedCornerShape(12.dp), color = color.copy(alpha = 0.10f)) {
        Column(Modifier.padding(12.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Text(value, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold, color = color)
            Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

// ============================================================================
// Data Brokers Tab
// ============================================================================

@Composable
internal fun BrokerRemovalScreen(startInTracker: Boolean = false, back: () -> Unit) {
    BrokerFrame(back) { BrokerWorkspace(startInTracker = startInTracker) }
}

@Composable
internal fun BrokerFrame(back: () -> Unit, content: @Composable () -> Unit) {
    Column(Modifier.fillMaxSize()) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 12.dp),verticalAlignment = Alignment.CenterVertically) {
            TextButton(back) { Text("Back") }
            Text("Data Broker Removal", Modifier.weight(1f).asHeading(), style = MaterialTheme.typography.titleLarge)
        }
        content()
    }
}

@Composable
internal fun IdentityDataBrokersTab(
    brokerRemovals: Map<String, BrokerRemovalRecord>,
    allBrokers: List<DataBroker>,
    identities: List<MonitoredIdentity>,
    initialSearch: String = "",
    initialName: String = "",
) {
    val ctx = LocalContext.current
    var guides by remember { mutableStateOf(false) }
    var fullName by remember { mutableStateOf(initialName) }
    var email by remember { mutableStateOf(identities.firstOrNull { it.type == IdentityType.EMAIL }?.value.orEmpty()) }
    var search by remember(initialSearch) { mutableStateOf(initialSearch) }
    var filter by remember { mutableStateOf("All") }
    val now = System.currentTimeMillis()
    val visible = allBrokers.filter { b ->
        val record = brokerRemovals[b.id]
        val status = record?.status ?: BrokerRemovalStatus.NOT_STARTED
        val matches = listOf(b.name,b.website,b.category.label).any { it.contains(search.trim(),ignoreCase=true) }
        matches && when (filter) {
            "Needs review" -> DataBrokerRemoval.due(record,now)
            "Not started" -> status == BrokerRemovalStatus.NOT_STARTED
            "Submitted" -> status == BrokerRemovalStatus.REQUESTED || status == BrokerRemovalStatus.PENDING
            "Removed" -> status == BrokerRemovalStatus.CONFIRMED
            else -> true
        }
    }
    fun statusOf(b: DataBroker) = brokerRemovals[b.id]?.status ?: BrokerRemovalStatus.NOT_STARTED
    val total = allBrokers.size.coerceAtLeast(1)
    val removed = allBrokers.count { statusOf(it) == BrokerRemovalStatus.CONFIRMED }
    val submitted = allBrokers.count { statusOf(it) == BrokerRemovalStatus.REQUESTED || statusOf(it) == BrokerRemovalStatus.PENDING }
    val failed = allBrokers.count { statusOf(it) == BrokerRemovalStatus.FAILED || statusOf(it) == BrokerRemovalStatus.REAPPEARED }
    val notStarted = allBrokers.size - removed - submitted - failed

    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            TextButton({ guides = !guides }) { Text(if (guides) "Hide guides" else "Removal guides and California DROP") }
        }
        if (guides) item {
            Card(Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f))) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("How this works", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                    Text(
                        "Free to use. Find a broker, review its listing and submit a request. Mark it removed only after you verify it. ShieldLark cannot see every listing or guarantee deletion.",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    LinearProgressIndicator(progress = { removed.toFloat() / total }, Modifier.fillMaxWidth().height(8.dp).clip(RoundedCornerShape(4.dp)), color = Mint)
                    Text("$removed of ${allBrokers.size} marked as removed by you", style = MaterialTheme.typography.bodySmall)
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        IdentityStat("Not started", "$notStarted", Color(0xFFFFC107).readable(), Modifier.weight(1f))
                        IdentityStat("Submitted", "$submitted", Color(0xFF42A5F5).readable(), Modifier.weight(1f))
                        IdentityStat("Removed", "$removed", Mint, Modifier.weight(1f))
                        IdentityStat("Failed", "$failed", Color(0xFFFF5252).readable(), Modifier.weight(1f))
                    }
                }
            }
        }
        if (guides) item {
            Card(Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f))) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Live in California?", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                    Text("Eligible California residents can make one free DROP request to participating registered brokers. Identity verification and exemptions apply.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    OutlinedButton(onClick = {
                        runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(DataBrokerRemoval.CALIFORNIA_DROP)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                            .onFailure { Toast.makeText(ctx, tr("No browser available to open this"), Toast.LENGTH_LONG).show() }
                    }) { Text("Open privacy.ca.gov/drop") }
                }
            }
        }
        if (guides) item {
            Text("Find exposed contact details", style = MaterialTheme.typography.titleMedium)
            Text("Where available, Google can monitor search results. A search removal can leave the original page online.", style = MaterialTheme.typography.bodySmall)
            OutlinedButton({
                runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse("https://support.google.com/websearch/answer/12719076"))) }
                    .onFailure { Toast.makeText(ctx,tr("No browser available to open this"),Toast.LENGTH_LONG).show() }
            }) { Text("Google Results about you") }
        }
        item {
            OutlinedTextField(search,{ search=it.take(100) },Modifier.fillMaxWidth(),singleLine=true,label={ Text("Search brokers by name or category") })
            FlowRow(horizontalArrangement=Arrangement.spacedBy(6.dp)) {
                listOf("All","Needs review","Not started","Submitted","Removed").forEach { name ->
                    FilterChip(filter==name,{ filter=name },{ Text(name) })
                }
            }
            Text("Review submitted requests after 30 days and removed listings after 90 days.",style=MaterialTheme.typography.bodySmall)
            Text("Data brokers · " + visible.size, style=MaterialTheme.typography.titleMedium)
            if (visible.isEmpty()) Text("No brokers match this view.")
        }
        if (visible.any { it.optOutMethod == OptOutMethod.EMAIL }) item {
            var emailOptions by remember { mutableStateOf(initialSearch.isNotEmpty()) }
            if (visible.size > 1) TextButton({ emailOptions = !emailOptions }) { Text("Email request details") }
            if (emailOptions || visible.size == 1) {
                OutlinedTextField(
                    value = fullName, onValueChange = { fullName = it.filterNot(Char::isISOControl).take(160) },
                    label = { Text("Name for email requests") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(email, { email = it.trim().take(254) }, Modifier.fillMaxWidth(),
                    label = { Text("Email for removal requests") }, singleLine = true)
                Text("These fields are optional for web forms. Only the email draft uses them. Review the recipient before sending.", style=MaterialTheme.typography.bodySmall)
            }
        }
        items(visible, key = { it.id }) { broker ->
            IdentityBrokerCard(broker, brokerRemovals[broker.id], fullName, email, initialSearch == broker.name)
        }
        item { Spacer(Modifier.height(16.dp)) }
    }
}

@Composable
private fun IdentityBrokerCard(broker: DataBroker, record: BrokerRemovalRecord?, userName: String, userEmail: String, initiallyExpanded: Boolean) {
    val ctx = LocalContext.current
    var expanded by remember { mutableStateOf(initiallyExpanded) }
    val status = record?.status ?: BrokerRemovalStatus.NOT_STARTED
    val statusColor = when (status) {
        BrokerRemovalStatus.CONFIRMED -> Mint
        BrokerRemovalStatus.REQUESTED, BrokerRemovalStatus.PENDING -> Color(0xFF42A5F5).readable()
        BrokerRemovalStatus.FAILED, BrokerRemovalStatus.REAPPEARED -> Color(0xFFFF5252).readable()
        BrokerRemovalStatus.NOT_STARTED -> Color(0xFFFFC107).readable()
    }

    Card(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(12.dp), onClick = { expanded = !expanded },
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f))) {
        Column(Modifier.fillMaxWidth().padding(14.dp)) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(36.dp).clip(RoundedCornerShape(8.dp)).background(statusColor.copy(alpha = 0.12f)), contentAlignment = Alignment.Center) {
                    Icon(
                        when (status) {
                            BrokerRemovalStatus.CONFIRMED -> Icons.Filled.CheckCircle
                            BrokerRemovalStatus.FAILED, BrokerRemovalStatus.REAPPEARED -> Icons.Filled.Error
                            BrokerRemovalStatus.REQUESTED, BrokerRemovalStatus.PENDING -> Icons.Outlined.Schedule
                            BrokerRemovalStatus.NOT_STARTED -> Icons.Outlined.RemoveCircleOutline
                        }, null, Modifier.size(18.dp), tint = statusColor,
                    )
                }
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(raw(broker.name), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium, maxLines = roomyLines(1), overflow = TextOverflow.Ellipsis)
                    Text("${broker.category.label} · ${broker.optOutMethod.label}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                IdentityChip(status.label, statusColor)
            }
            if (expanded) {
                Spacer(Modifier.height(10.dp))
                Text(broker.description, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                broker.instructions.forEachIndexed { i, step ->
                    Text("${i + 1}. $step", style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 3.dp))
                }
                if (broker.removalEmail.isNotBlank()) Text("Website: ${broker.website}", style = MaterialTheme.typography.labelSmall, modifier = Modifier.padding(top = 4.dp))
                Text("Never send a copy of your ID or your Social Security number unless the company's own page asks for it.", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 4.dp))
                Text("Source: ${broker.source}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                record?.notes?.takeIf { it.isNotBlank() }?.let { Text("Note: $it", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(top = 4.dp)) }

                Button(
                    onClick = {
                        if (broker.optOutMethod == OptOutMethod.EMAIL && (userName.isBlank() || !EMAIL_PATTERN.matches(userEmail))) {
                            Toast.makeText(ctx, tr("Enter your name and a valid email above first"), Toast.LENGTH_LONG).show()
                            return@Button
                        }
                        val intent = DataBrokerRemoval.requestRemoval(broker, userEmail, userName.ifBlank { "Name" })
                        runCatching { ctx.startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                            .onFailure { Toast.makeText(ctx, tr("No app available to open this (browser / email)"), Toast.LENGTH_LONG).show() }
                    },
                    modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                ) { Text(if (broker.optOutMethod == OptOutMethod.EMAIL) "Compose opt-out email" else "Open opt-out page") }

                Text("Record your progress:", style = MaterialTheme.typography.labelMedium, modifier = Modifier.padding(top = 10.dp))
                FlowRow(Modifier.fillMaxWidth().padding(top = 4.dp), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    OutlinedButton({ IdentityStore.updateBrokerStatus(broker.id, BrokerRemovalStatus.REQUESTED) }, Modifier.weight(1f), contentPadding = PaddingValues(4.dp), enabled = status != BrokerRemovalStatus.REQUESTED) { Text("Submitted", fontSize = 12.sp, maxLines = roomyLines(1)) }
                    OutlinedButton({ IdentityStore.updateBrokerStatus(broker.id, BrokerRemovalStatus.CONFIRMED) }, Modifier.weight(1f), contentPadding = PaddingValues(4.dp), enabled = status != BrokerRemovalStatus.CONFIRMED || DataBrokerRemoval.due(record,System.currentTimeMillis())) { Text("Removed", fontSize = 12.sp, maxLines = roomyLines(1)) }
                    OutlinedButton({ IdentityStore.updateBrokerStatus(broker.id, BrokerRemovalStatus.FAILED) }, Modifier.weight(1f), contentPadding = PaddingValues(4.dp), enabled = status != BrokerRemovalStatus.FAILED) { Text("Failed", fontSize = 12.sp, maxLines = roomyLines(1)) }
                }
                if (status == BrokerRemovalStatus.CONFIRMED) {
                    OutlinedButton({ IdentityStore.updateBrokerStatus(broker.id, BrokerRemovalStatus.REAPPEARED) }) { Text("Listing reappeared") }
                }
                if (status != BrokerRemovalStatus.NOT_STARTED) {
                    TextButton({ IdentityStore.updateBrokerStatus(broker.id, BrokerRemovalStatus.NOT_STARTED) }) { Text("Reset") }
                }
            }
        }
    }
}

// ============================================================================
// Add Identity Dialog
// ============================================================================

private val EMAIL_PATTERN = Regex("^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$")

@Composable
private fun IdentityAddDialog(onDismiss: () -> Unit) {
    val type = IdentityType.EMAIL   // the only one that can be checked (IdentityType.MONITORED)
    var value by remember { mutableStateOf("") }
    var label by remember { mutableStateOf("") }
    val trimmed = value.trim()
    val valid = EMAIL_PATTERN.matches(trimmed)

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Add an email address to check", fontWeight = FontWeight.Bold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedTextField(
                    value = value, onValueChange = { value = it }, label = { Text(type.label) }, singleLine = true,
                    isError = value.isNotBlank() && !valid, modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = label, onValueChange = { label = it }, label = { Text("Label (optional)") },
                    placeholder = { Text("e.g., Work email") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        confirmButton = {
            Button(onClick = { IdentityStore.addIdentity(type = type, value = trimmed, label = label.trim()); onDismiss() }, enabled = valid) { Text("Add") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}
