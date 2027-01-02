@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.raw
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.identity.BreachDatabase
import app.vigil.security.identity.BreachMonitor
import app.vigil.security.identity.BreachSeverity
import app.vigil.security.identity.IdentityStore
import app.vigil.security.identity.IdentityType
import app.vigil.security.ui.SectionCard
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Date
import app.vigil.security.ui.theme.readable
import app.vigil.security.ui.asHeading

/**
 * Breach monitor screen. Passwords are checked against HIBP Pwned Passwords (k-anonymity, no account needed);
 * email lookups go through the ShieldLark server's breach providers (premium licence or org enrolment). Nothing is
 * shown as "clean" unless a check really completed.
 */
@Composable
fun BreachMonitorScreen() {
    val scope = rememberCoroutineScope()
    val identities by IdentityStore.identities.collectAsState()
    val breaches by IdentityStore.breaches.collectAsState()
    val passwordBreaches by IdentityStore.passwordBreaches.collectAsState()
    val lastScan by IdentityStore.lastFullScan.collectAsState()
    val scanIssues by BreachMonitor.lastScanIssues.collectAsState()

    var scanning by remember { mutableStateOf(false) }
    var scanProgress by remember { mutableStateOf("") }
    var showAddDialog by remember { mutableStateOf(false) }
    var newIdentityValue by remember { mutableStateOf("") }
    var newType by remember { mutableStateOf(IdentityType.EMAIL) }

    val activeBreaches = breaches.filter { !it.dismissed && !it.resolved }
    val criticalCount = activeBreaches.count { it.severity == BreachSeverity.CRITICAL }
    val highCount = activeBreaches.count { it.severity == BreachSeverity.HIGH }

    LazyColumn(
        Modifier.fillMaxSize().padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Text("Breach Monitor", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        }

        // ── Status card ────────────────────────────────────────────────
        item {
            Card(
                Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(
                    containerColor = when {
                        criticalCount > 0 -> Color(0xFF3D1212)   // a11y-ok: dark panel, everything on it is checked below
                        highCount > 0 -> Color(0xFF3D2D12)   // a11y-ok: dark panel
                        activeBreaches.isNotEmpty() -> Color(0xFF2D3D12)   // a11y-ok: dark panel
                        lastScan == 0L -> Color(0xFF1F2937)   // a11y-ok: dark panel
                        else -> Color(0xFF122D1A)   // a11y-ok: dark panel
                    }
                ),
                shape = RoundedCornerShape(16.dp)
            ) {
                Column(Modifier.padding(20.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            when {
                                criticalCount > 0 -> Icons.Filled.Error
                                highCount > 0 -> Icons.Filled.Warning
                                activeBreaches.isNotEmpty() -> Icons.Filled.Info
                                lastScan == 0L -> Icons.Filled.HelpOutline
                                else -> Icons.Filled.CheckCircle
                            },
                            null, Modifier.size(32.dp),
                            tint = when {
                                criticalCount > 0 -> Color(0xFFEF4444)   // a11y-on: #3D1212 icon
                                highCount > 0 -> Color(0xFFF59E0B)   // a11y-on: #3D2D12 icon
                                activeBreaches.isNotEmpty() -> Color(0xFF60A5FA)   // a11y-on: #2D3D12 icon
                                lastScan == 0L -> Color(0xFF9CA3AF)   // a11y-on: #1F2937 icon
                                else -> Color(0xFF22C55E)   // a11y-on: #122D1A icon
                            }
                        )
                        Spacer(Modifier.width(12.dp))
                        Column {
                            Text(
                                when {
                                    activeBreaches.isEmpty() && identities.isEmpty() && lastScan == 0L -> "Add emails to start monitoring"
                                    activeBreaches.isEmpty() && lastScan == 0L -> "Not scanned yet — tap Check Now"
                                    activeBreaches.isEmpty() -> "No breaches found in the last scan"
                                    else -> "${activeBreaches.size} active breach${if (activeBreaches.size > 1) "es" else ""}"
                                },
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold,
                                color = Color.White
                            )
                            if (lastScan > 0) {
                                Text(
                                    "Last checked: ${DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(lastScan))}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = Color.White
                                )
                            }
                        }
                    }
                    if (criticalCount > 0) {
                        Spacer(Modifier.height(8.dp))
                        Text("$criticalCount critical — passwords exposed. Change them immediately.",
                            color = Color(0xFFFCA5A5), style = MaterialTheme.typography.bodySmall)   // a11y-on: #3D1212
                    }
                }
            }
        }

        item {
            SectionCard("Hacked companies") {
                Text("ShieldLark compares the logins in your vault with a signed list of hacked companies, on this phone, and tells you which password to change.", style = MaterialTheme.typography.bodySmall)
                OutlinedButton(onClick = { app.vigil.security.ui.EventNav.request.value = "hacked_sites" }) { Text("Compare my logins") }
            }
        }

        // ── Monitored identities ───────────────────────────────────────
        item {
            SectionCard("Monitored Identities") {
                if (identities.isEmpty()) {
                    Text("No identities being monitored yet. Add your email addresses to check for breaches.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                identities.forEach { id ->
                    Row(Modifier.fillMaxWidth().padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            when (id.type) {
                                IdentityType.EMAIL -> Icons.Filled.Email
                                IdentityType.PHONE -> Icons.Filled.Phone
                                IdentityType.USERNAME -> Icons.Filled.Person
                            },
                            null, Modifier.size(20.dp), tint = MaterialTheme.colorScheme.primary
                        )
                        Spacer(Modifier.width(8.dp))
                        Column(Modifier.weight(1f)) {
                            Text(raw(id.value), style = MaterialTheme.typography.bodyMedium)
                            if (id.label.isNotBlank()) {
                                Text(raw(id.label), style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                        val idBreaches = breaches.count { it.identityId == id.id && !it.dismissed }
                        when {
                            idBreaches > 0 -> Badge { Text("$idBreaches") }
                            id.type == IdentityType.EMAIL && id.lastChecked > 0L ->
                                Icon(Icons.Filled.CheckCircle, "Checked, no breaches", Modifier.size(16.dp), tint = Color(0xFF22C55E).readable())
                            else -> Text(if (id.type == IdentityType.EMAIL) "not checked" else "can't check",
                                style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        IconButton(onClick = { IdentityStore.removeIdentity(id.id) }, Modifier.size(48.dp)) {
                            Icon(Icons.Filled.Delete, "Remove ${id.value}", Modifier.size(18.dp), tint = MaterialTheme.colorScheme.error)
                        }
                    }
                }
                Spacer(Modifier.height(8.dp))
                FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    OutlinedButton(onClick = { showAddDialog = true }, Modifier.weight(1f)) {
                        Icon(Icons.Filled.Add, null, Modifier.size(18.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Add identity")
                    }
                    Button(
                        onClick = {
                            scanning = true; scanProgress = "Starting scan…"
                            scope.launch {
                                try {
                                    val r = BreachMonitor.runFullScan(checkPasswords = true) { completed, total ->
                                        scanProgress = "Checking $completed / $total..."
                                    }
                                    scanProgress = "Emails checked · ${r.emailsChecked}    Passwords checked · ${r.passwordsChecked}" + r.emailSources.joinToString(" · ", prefix = if (r.emailSources.isEmpty()) "" else "\n")
                                } catch (e: Exception) {
                                    scanProgress = "Scan failed: ${e.message ?: e.javaClass.simpleName}"
                                } finally {
                                    scanning = false
                                }
                            }
                        },
                        enabled = !scanning
                    ) {
                        if (scanning) {
                            CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
                            Spacer(Modifier.width(6.dp))
                        }
                        Text(if (scanning) "Scanning…" else "Check now")
                    }
                }
                if (scanProgress.isNotBlank()) {
                    Spacer(Modifier.height(4.dp))
                    Text(scanProgress, style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary)
                }
                if (scanning) LinearProgressIndicator(Modifier.fillMaxWidth().padding(top = 4.dp))
                if (!scanning) scanIssues.forEach {
                    Text("• $it", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }

        // ── Password health ────────────────────────────────────────────
        if (passwordBreaches.isNotEmpty()) {
            item {
                SectionCard("Password Health") {
                    val compromised = passwordBreaches.filter { it.breachCount > 0 }
                    val unknown = passwordBreaches.count { it.breachCount < 0 }
                    if (compromised.isEmpty() && unknown == 0) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Filled.CheckCircle, null, tint = Color(0xFF22C55E).readable())
                            Spacer(Modifier.width(8.dp))
                            Text("None of ${passwordBreaches.size} checked vault passwords were found in HIBP")
                        }
                    } else if (compromised.isEmpty()) {
                        Text("Passwords left unchecked · $unknown. Check your connection and try again.",
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                    } else {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Filled.Warning, null, tint = Color(0xFFEF4444).readable())
                            Spacer(Modifier.width(8.dp))
                            Text("${compromised.size} password${if (compromised.size > 1) "s" else ""} found in breach databases",
                                fontWeight = FontWeight.Bold)
                        }
                        Text("These passwords have appeared in data breaches. Change them immediately.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error)
                    }
                }
            }
        }

        // ── Active breaches list ───────────────────────────────────────
        if (activeBreaches.isNotEmpty()) {
            item {
                Text("Active Breaches", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold)
            }
            items(activeBreaches.sortedByDescending { it.severity.weight }) { breach ->
                Card(
                    Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(
                        containerColor = when (breach.severity) {
                            BreachSeverity.CRITICAL -> MaterialTheme.colorScheme.errorContainer
                            BreachSeverity.HIGH -> MaterialTheme.colorScheme.tertiaryContainer
                            else -> MaterialTheme.colorScheme.surfaceVariant
                        },
                        contentColor = MaterialTheme.colorScheme.onSurface,
                    ),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Column(Modifier.padding(16.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            SuggestionChip(
                                onClick = {},
                                label = { Text(breach.severity.label, style = MaterialTheme.typography.labelSmall) },
                                colors = SuggestionChipDefaults.suggestionChipColors(
                                    containerColor = when (breach.severity) {
                                        BreachSeverity.CRITICAL -> Color(0xFFEF4444).readable().copy(alpha = 0.2f)
                                        BreachSeverity.HIGH -> Color(0xFFF59E0B).readable().copy(alpha = 0.2f)
                                        else -> MaterialTheme.colorScheme.surfaceVariant
                                    }
                                )
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(breach.breachName, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                        }
                        Spacer(Modifier.height(8.dp))
                        Text("Affected: ${breach.identityValue}", style = MaterialTheme.typography.bodySmall)
                        Text("Domain: ${breach.breachDomain}", style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Text("Date: ${breach.breachDate}", style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                        if (breach.exposedDataTypes.isNotEmpty()) {
                            Text("Exposed: ${breach.exposedDataTypes.joinToString(", ")}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error)
                        }
                        if (breach.recommendation.isNotBlank()) {
                            Spacer(Modifier.height(8.dp))
                            Text(breach.recommendation, style = MaterialTheme.typography.bodySmall,
                                fontWeight = FontWeight.Medium, color = MaterialTheme.colorScheme.primary)
                        }
                        if (breach.recordsExposed > 0) {
                            Text("${breach.recordsExposed.formatCount()} records exposed",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
        }

        // ── Built-in database info ─────────────────────────────────────
        item {
            SectionCard("How checks work") {
                Text("Vault passwords: checked against HaveIBeenPwned's Pwned Passwords list. Only the first 5 characters of each password's SHA-1 hash leave your phone. Needs the vault unlocked and a network connection.",
                    style = MaterialTheme.typography.bodySmall)
                Text("ShieldLark sends your email to XposedOrNot and its fingerprint to LeakCheck. Checks run about daily when online.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text("Phone numbers and usernames can be saved but not checked. ShieldLark does not search the dark web. The ${BreachDatabase.KNOWN_BREACHES.size} breaches in the built-in reference list are not matched against you.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }

        // Bottom spacer
        item { Spacer(Modifier.height(32.dp)) }
    }

    // ── Add identity dialog ────────────────────────────────────────────
    if (showAddDialog) {
        AlertDialog(
            onDismissRequest = { showAddDialog = false },
            title = { Text("Add Identity to Monitor") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        IdentityType.MONITORED.forEach { type ->
                            FilterChip(
                                selected = newType == type,
                                onClick = { newType = type },
                                label = { Text(type.label) }
                            )
                        }
                    }
                    OutlinedTextField(
                        newIdentityValue, { newIdentityValue = it },
                        Modifier.fillMaxWidth(),
                        label = {
                            Text(when (newType) {
                                IdentityType.EMAIL -> "Email address"
                                IdentityType.PHONE -> "Phone number"
                                IdentityType.USERNAME -> "Username"
                            })
                        },
                        singleLine = true
                    )
                }
            },
            confirmButton = {
                val v = newIdentityValue.trim()
                val valid = when (newType) {
                    IdentityType.EMAIL -> Regex("^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$").matches(v)
                    IdentityType.PHONE -> v.count { it.isDigit() } >= 7
                    IdentityType.USERNAME -> v.length >= 2
                }
                Button(
                    onClick = {
                        IdentityStore.addIdentity(newType, v)
                        newIdentityValue = ""; showAddDialog = false
                    },
                    enabled = valid
                ) { Text("Add") }
            },
            dismissButton = { TextButton({ showAddDialog = false }) { Text("Cancel") } }
        )
    }
}

private fun Long.formatCount(): String = when {
    this >= 1_000_000_000 -> String.format("%.1fB", this / 1_000_000_000.0)
    this >= 1_000_000 -> String.format("%.1fM", this / 1_000_000.0)
    this >= 1_000 -> String.format("%.1fK", this / 1_000.0)
    else -> this.toString()
}
