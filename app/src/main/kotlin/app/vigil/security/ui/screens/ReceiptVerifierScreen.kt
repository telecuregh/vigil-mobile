@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.tr
import android.net.Uri
import androidx.activity.compose.LocalOnBackPressedDispatcherOwner
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.vigil.security.core.Prefs
import app.vigil.security.receipt.PaymentTemplates
import app.vigil.security.receipt.ReceiptScanner
import app.vigil.security.receipt.ReceiptVerifier
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import app.vigil.security.ui.theme.readable
import app.vigil.security.ui.toggleRow
import app.vigil.security.ui.expands
import androidx.compose.ui.semantics.Role
import app.vigil.security.ui.asHeading

private val AuthenticGreen: Color @Composable @ReadOnlyComposable get() = Color(0xFF2ECC71).readable()
private val SuspiciousYellow: Color @Composable @ReadOnlyComposable get() = Color(0xFFF1C40F).readable()
private val ForgedRed: Color @Composable @ReadOnlyComposable get() = Color(0xFFE74C3C).readable()
private val InconclusiveGray: Color @Composable @ReadOnlyComposable get() = Color(0xFF7F8C8D).readable()
private val InfoBlue: Color @Composable @ReadOnlyComposable get() = Color(0xFF3498DB).readable()

@Composable @ReadOnlyComposable
private fun colorFor(a: String) = when (a) {
    "AUTHENTIC" -> InfoBlue
    "SUSPICIOUS" -> SuspiciousYellow
    "LIKELY_FORGED", "FORGED" -> ForgedRed
    else -> InconclusiveGray
}

private fun labelFor(a: String) = when (a) {
    "AUTHENTIC" -> "PAYMENT UNCONFIRMED"
    "SUSPICIOUS" -> "SUSPICIOUS"
    "LIKELY_FORGED" -> "POSSIBLE TAMPERING"
    "FORGED" -> "STRONG SIGNS OF TAMPERING"
    else -> "PAYMENT UNCONFIRMED"
}

private fun iconFor(a: String) = when (a) {
    "AUTHENTIC" -> Icons.Filled.Info
    "SUSPICIOUS" -> Icons.Filled.Warning
    "LIKELY_FORGED", "FORGED" -> Icons.Filled.Cancel
    else -> Icons.Filled.HelpOutline
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ReceiptVerifierScreen(onBack: (() -> Unit)? = null) {
    val scope = rememberCoroutineScope()
    val context = androidx.compose.ui.platform.LocalContext.current
    val dispatcher = LocalOnBackPressedDispatcherOwner.current?.onBackPressedDispatcher
    val goBack: () -> Unit = onBack ?: { dispatcher?.onBackPressed(); Unit }

    var selectedTab by remember { mutableIntStateOf(0) }
    val tabs = listOf("Check", "History", "Providers", "Settings")

    val history by ReceiptScanner.history.collectAsState()
    val stats by ReceiptScanner.stats.collectAsState()

    var pickedUri by remember { mutableStateOf<Uri?>(null) }
    var receiptText by remember { mutableStateOf("") }
    var isScanning by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var verdict by remember { mutableStateOf<ReceiptVerifier.ReceiptVerdict?>(null) }

    val focus = androidx.compose.ui.platform.LocalFocusManager.current
    fun runScan(uri: Uri?) {
        if (isScanning) return
        val input = receiptText
        if (input.length > 12000 || (uri == null && input.isBlank())) return
        focus.clearFocus()
        isScanning = true
        error = null
        verdict = null
        scope.launch {
            try {
                val res = withContext(Dispatchers.Default) {
                    if (uri == null) ReceiptScanner.scanTextResult(input)
                    else ReceiptScanner.scanUriResult(context, uri, input.takeIf { it.isNotBlank() }, "manual")
                }
                if (receiptText == input) res.onSuccess { verdict = it }
                    .onFailure { error = "Could not check this receipt. Try again." }
            } finally { isScanning = false }
        }
    }

    val imagePicker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri: Uri? ->
        if (uri != null) { pickedUri = uri; runScan(uri) }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                colors = app.vigil.security.ui.securityBarColors(),
                title = { Text("Receipt Verifier", modifier = Modifier.asHeading(), fontWeight = FontWeight.Bold) },
                navigationIcon = { IconButton(onClick = goBack) { Icon(Icons.Filled.ArrowBack, contentDescription = "Back") } },
            )
        },
        floatingActionButton = {
            if (!isScanning && receiptText.length <= 12000) ExtendedFloatingActionButton(
                onClick = {
                    selectedTab = 0
                    try { imagePicker.launch("image/*") }
                    catch (e: Exception) { verdict = null; error = "No image picker available" }
                },
                // This button hides its own text from screen readers and speaks the icon's label instead.
                icon = { Icon(Icons.Filled.Image, contentDescription = "Choose receipt image") },
                text = { Text("Choose receipt image") },
                containerColor = MaterialTheme.colorScheme.primary,
            )
        },
    ) { padding ->
        Column(Modifier.fillMaxSize().padding(padding)) {
            ScrollableTabRow(selectedTabIndex = selectedTab, edgePadding = 8.dp) {
                tabs.forEachIndexed { i, title -> Tab(selected = selectedTab == i, onClick = { selectedTab = i }, text = { Text(title) }) }
            }
            when (selectedTab) {
                0 -> CheckTab(
                    stats, isScanning, error, verdict, receiptText, { receiptText = it; verdict = null; error = null },
                    { runScan(null) },
                    pickedUri != null && !isScanning, { pickedUri?.let { runScan(it) } },
                )
                1 -> HistoryTab(history)
                2 -> ProvidersTab()
                else -> SettingsTab(onCleared = { verdict = null; receiptText = ""; pickedUri = null; error = null })
            }
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════
// CHECK TAB: live result of the file that was just analysed
// ═══════════════════════════════════════════════════════════════════════

@Composable
private fun CheckTab(
    stats: ReceiptScanner.ScanStats,
    isScanning: Boolean,
    error: String?,
    verdict: ReceiptVerifier.ReceiptVerdict?,
    text: String,
    onText: (String) -> Unit,
    onCheckText: () -> Unit,
    canRescan: Boolean,
    onRescan: () -> Unit,
) {
    val listState = androidx.compose.foundation.lazy.rememberLazyListState()
    LaunchedEffect(verdict, error) {
        if (verdict != null || error != null) listState.animateScrollToItem(2)
    }
    LazyColumn(Modifier.fillMaxSize().padding(16.dp), state = listState, verticalArrangement = Arrangement.spacedBy(12.dp), contentPadding = PaddingValues(bottom = 88.dp)) {
        item {
            FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                StatBox("Checked", stats.totalScanned, MaterialTheme.colorScheme.primary)
                StatBox("No signs", stats.authenticConfirmed, InfoBlue)
                StatBox("Suspicious", stats.suspiciousCaught, SuspiciousYellow)
                StatBox("High risk", stats.forgedCaught, ForgedRed)
                StatBox("Unclear", stats.inconclusive, InconclusiveGray)
            }
        }
        item {
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Check a payment alert or receipt", fontWeight = FontWeight.SemiBold)
                    Text("A message or screenshot can be made up. Open your wallet or bank app yourself and check the amount and recipient before sending money back or handing over goods.",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    OutlinedTextField(text, onText, Modifier.fillMaxWidth(), minLines = 3, maxLines = 8,
                        enabled = !isScanning, isError = text.length > 12000,
                        placeholder = { Text("Paste a MoMo alert, payment request or receipt…") })
                    if (text.length > 12000) Text("Use 12,000 characters or fewer.", color = MaterialTheme.colorScheme.error)
                    Button(onClick = onCheckText, enabled = !isScanning && text.isNotBlank() && text.length <= 12000) {
                        Text("Check payment text")
                    }
                    Text("Image checks do not read the words in a screenshot. Paste its text to check both. Leave out PINs and passwords.",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    if (canRescan && text.length <= 12000) OutlinedButton(onRescan) { Text("Re-check last image with this text") }
                }
            }
        }
        if (isScanning) item {
            Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer)) {
                Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    CircularProgressIndicator(Modifier.size(24.dp), strokeWidth = 2.dp)
                    Text("Checking the receipt…", fontWeight = FontWeight.Bold)
                }
            }
        }
        error?.let { e -> item { Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)) { Text(e, Modifier.padding(16.dp), color = MaterialTheme.colorScheme.onErrorContainer) } } }
        if (verdict == null && !isScanning && error == null) item {
            Text("Check text alone or choose a receipt image. The check runs on this device.", color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        verdict?.let { v ->
            item { VerdictCard(v) }
            val layers = v.verificationResult?.layers.orEmpty()
            item {
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text("What was checked", fontWeight = FontWeight.Bold)
                        layers.forEach { l ->
                            Column {
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    val c = when { !l.evaluated -> InconclusiveGray; l.passed -> AuthenticGreen; else -> ForgedRed }
                                    Icon(when { !l.evaluated -> Icons.Filled.RemoveCircleOutline; l.passed -> Icons.Filled.CheckCircle; else -> Icons.Filled.Cancel }, null, tint = c, modifier = Modifier.size(18.dp))
                                    Text(l.name, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                                    Text(if (l.evaluated) (if (l.passed) "no issue found" else "issue found") else "not evaluated", style = MaterialTheme.typography.labelSmall, color = c)
                                }
                                val detail = l.findings.joinToString("\n").ifBlank { l.note }
                                if (detail.isNotBlank()) Text(detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(start = 26.dp))
                                if (l.evaluated && l.findings.isNotEmpty() && l.note.isNotBlank()) Text(l.note, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(start = 26.dp))
                            }
                        }
                    }
                }
            }
            if (v.fields.isNotEmpty()) item {
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("Fields found in the text", fontWeight = FontWeight.Bold)
                        v.fields.forEach { (k, value) -> Text("${k.replaceFirstChar { it.uppercase() }}: $value", style = MaterialTheme.typography.bodySmall) }
                    }
                }
            }
            v.heatmap?.let { hm ->
                item {
                    Card(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(16.dp)) {
                            Text("Error-level map", fontWeight = FontWeight.Bold)
                            Text("Brighter areas compress differently from the rest of the image. Uniform = normal; isolated bright patches deserve a closer look.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Spacer(Modifier.height(8.dp))
                            Image(hm.asImageBitmap(), tr("Error level analysis map"), Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp)), contentScale = ContentScale.FillWidth, filterQuality = FilterQuality.None)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun StatBox(label: String, value: Int, color: Color) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text("$value", fontWeight = FontWeight.Bold, fontSize = 20.sp, color = color)
        Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun VerdictCard(v: ReceiptVerifier.ReceiptVerdict) {
    val name = v.authenticity.name
    val color = colorFor(name)
    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = color.copy(alpha = 0.12f))) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Icon(iconFor(name), null, tint = color, modifier = Modifier.size(32.dp))
                Column {
                    Text(labelFor(name), fontWeight = FontWeight.Bold, color = color, fontSize = 18.sp)
                    Text(v.provider?.let { "Format resembles $it" } ?: "Provider unclear", style = MaterialTheme.typography.bodySmall)
                    v.verificationResult?.layers?.let { layers ->
                        Text("Checks completed · ${layers.count { it.evaluated }} of ${layers.size}", style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
            Text("Payment unconfirmed. Check the transaction in your own account.", fontWeight = FontWeight.Bold)
            Text(v.recommendation, style = MaterialTheme.typography.bodyMedium)
            if (v.findings.isNotEmpty()) {
                HorizontalDivider()
                v.findings.sortedByDescending { it.severity }.forEach { f ->
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("•", color = if (f.severity >= 0.7f) ForgedRed else SuspiciousYellow)
                        Text(f.description, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════
// HISTORY TAB (persisted by ReceiptScanner)
// ═══════════════════════════════════════════════════════════════════════

@Composable
private fun HistoryTab(history: List<ReceiptScanner.ScanRecord>) {
    if (history.isEmpty()) {
        Box(Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
            Text("No receipts checked yet.", color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
        }
        return
    }
    LazyColumn(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        items(history.asReversed()) { rec -> HistoryCard(rec) }
    }
}

@Composable
private fun HistoryCard(rec: ReceiptScanner.ScanRecord) {
    var expanded by remember { mutableStateOf(false) }
    val color = colorFor(rec.authenticity)
    Card(Modifier.fillMaxWidth().animateContentSize().expands(expanded).clickable(role = Role.Button) { expanded = !expanded }) {
        Column(Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Icon(iconFor(rec.authenticity), null, tint = color)
                Column(Modifier.weight(1f)) {
                    Text(rec.provider ?: "Unidentified provider", fontWeight = FontWeight.SemiBold)
                    Text(
                        java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.MEDIUM, java.text.DateFormat.SHORT).format(java.util.Date(rec.timestamp)) +
                            " · " + when { rec.source == "manual" -> "picked by you"; rec.source.startsWith("auto:") -> "auto: " + rec.source.removePrefix("auto:"); else -> rec.source },
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Surface(shape = RoundedCornerShape(6.dp), color = color.copy(alpha = 0.15f)) {
                    Text(labelFor(rec.authenticity), Modifier.padding(horizontal = 8.dp, vertical = 4.dp), style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight.Bold, color = color)
                }
            }
            if (expanded) {
                Spacer(Modifier.height(8.dp)); HorizontalDivider(); Spacer(Modifier.height(8.dp))
                if (rec.topFinding.isNotBlank()) Text(rec.topFinding, style = MaterialTheme.typography.bodySmall)
                rec.layers.forEach { l ->
                    Text("${l.name}: " + when { !l.evaluated -> "not evaluated"; l.passed -> "no issue"; else -> "issue found" }, style = MaterialTheme.typography.labelMedium)
                }
                rec.fields.forEach { (k, v) -> Text("${k.replaceFirstChar { it.uppercase() }}: $v", style = MaterialTheme.typography.bodySmall) }
                Spacer(Modifier.height(6.dp))
                Text(rec.recommendation, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════
// PROVIDERS TAB: exactly the templates compiled into this build
// ═══════════════════════════════════════════════════════════════════════

@Composable
private fun ProvidersTab() {
    LazyColumn(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item {
            Text(
                "ShieldLark recognizes ${PaymentTemplates.ALL_TEMPLATES.size} provider names. A matching name or transaction format cannot confirm a payment.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        items(PaymentTemplates.ALL_TEMPLATES) { t ->
            Card(Modifier.fillMaxWidth()) {
                Row(Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Icon(Icons.Outlined.Receipt, null, tint = InfoBlue, modifier = Modifier.size(24.dp))
                    Column(Modifier.weight(1f)) {
                        Text(t.name, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                        if (t.currencySymbols.isNotEmpty()) Text(t.currencySymbols.joinToString(", "), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════
// SETTINGS TAB
// ═══════════════════════════════════════════════════════════════════════

@Composable
private fun SettingsTab(onCleared: () -> Unit) {
    var autoScan by remember { mutableStateOf(Prefs.receiptAutoScan) }
    var confirmClear by remember { mutableStateOf(false) }
    if (confirmClear) {
        AlertDialog(
            onDismissRequest = { confirmClear = false },
            title = { Text("Clear receipt history?") },
            text = { Text("Deletes every saved result and resets the counters. This cannot be undone.") },
            confirmButton = { TextButton({ ReceiptScanner.clearHistory(); onCleared(); confirmClear = false }) { Text("Clear", color = ForgedRed) } },
            dismissButton = { TextButton({ confirmClear = false }) { Text("Cancel") } },
        )
    }
    LazyColumn(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item {
            Card(Modifier.fillMaxWidth()) {
                Row(Modifier.fillMaxWidth().toggleRow(autoScan) { autoScan = it; Prefs.receiptAutoScan = it }.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Check payment alerts and receipts", fontWeight = FontWeight.SemiBold)
                        Text(
                            "Checks eligible message text and receipt previews on this device. Chat previews require notification access. For image checks, share the original file. A screenshot cannot prove payment.",
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(checked = autoScan, onCheckedChange = null)
                }
            }
        }
        item {
            OutlinedButton({ confirmClear = true }, Modifier.fillMaxWidth(), colors = ButtonDefaults.outlinedButtonColors(contentColor = ForgedRed)) {
                Icon(Icons.Filled.DeleteForever, null, Modifier.size(18.dp)); Spacer(Modifier.width(8.dp)); Text("Clear scan history")
            }
        }
    }
}
