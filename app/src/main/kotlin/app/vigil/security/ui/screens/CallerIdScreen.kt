@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.tr
import app.vigil.security.i18n.raw
import android.Manifest
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.vigil.security.callerid.CallerId
import app.vigil.security.callerid.CallerInfo
import app.vigil.security.callerid.NumberReview
import app.vigil.security.callerid.PublicCallReports
import app.vigil.security.screening.CallReport
import app.vigil.security.screening.VoiceIndex
import app.vigil.security.core.Severity
import app.vigil.security.core.Prefs
import app.vigil.security.screening.NumberIntel
import app.vigil.security.ui.SectionCard
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date
import app.vigil.security.ui.asHeading
import app.vigil.security.ui.announced

import android.app.role.RoleManager
import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import app.vigil.security.callerid.CallerIdOverlay
import app.vigil.security.callerid.RecentCaller
import app.vigil.security.callerid.RecentCallers
import app.vigil.security.license.Licensing

@Composable
private fun InfoCard(info: CallerInfo, review: NumberReview, busy: Boolean, report: (String, String?) -> Unit) {
    var details by remember(info.number) { mutableStateOf(false) }
    var name by remember(info.number) { mutableStateOf("") }
    var blocked by remember(info.number) { mutableStateOf(NumberIntel.isBlocked(info.number)) }
    val ctx = LocalContext.current
    val local = review.local
    val notice = local.warning
    val scope = rememberCoroutineScope()
    var online by remember(info.number) { mutableStateOf<CallReport?>(null) }
    var fetching by remember(info.number) { mutableStateOf(false) }
    var message by remember(info.number) { mutableStateOf<String?>(null) }
    var confirm by remember(info.number) { mutableStateOf(false) }
    val canCheck = VoiceIndex.US.matches(info.number) && info.nameSource != "contacts" && !local.inContacts && notice == null
    val externalReport = online.takeIf { canCheck }
    val behavior = local.callReport
    val category = when {
        externalReport?.scam == true -> externalReport.headline
        behavior?.caution == true -> behavior.headline
        externalReport?.caution == true -> externalReport.headline
        info.spamReports > 0 && info.category == "telemarketing" -> "Telemarketing reported"
        externalReport != null && externalReport.headline != "Unwanted call reported" -> externalReport.headline
        else -> behavior?.headline ?: externalReport?.headline
    }
    if (canCheck && confirm) AlertDialog(
        onDismissRequest = { confirm = false },
        title = { Text("Check public reports?") },
        text = { Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(raw(info.number))
            Text("Send this number to ShieldLark to check complaints. No call history or names are sent.")
        } },
        confirmButton = { TextButton(onClick = {
            if (!fetching) {
                confirm = false
                fetching = true
                message = null
                scope.launch {
                    try {
                        online = withContext(Dispatchers.IO) { PublicCallReports.check(ctx,info.number) }
                        if (online == null) message = if (behavior != null) "No additional reports found." else "No public reports found. Caller identity is unverified."
                    } catch (e: kotlinx.coroutines.CancellationException) { throw e }
                    catch (_: Exception) { message = "Public reports unavailable. Try again." }
                    finally { fetching = false }
                }
            }
        }) { Text("Check now") } },
        dismissButton = { TextButton({ confirm = false }) { Text("Cancel") } }
    )
    SectionCard {
        val warning = when {
            notice != null -> "FCA scam warning"
            blocked -> "Blocked"
            local.severity >= Severity.HIGH -> "High risk"
            info.isSpam -> "Likely spam"
            externalReport?.caution == true || behavior?.caution == true -> category
            info.isSuspicious || local.severity >= Severity.MEDIUM -> "Possible spam"
            else -> null
        }
        if (warning != null) Text(warning, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.error, fontWeight = FontWeight.Bold)
        val title = info.name?.let { raw(it) } ?: when {
            notice != null -> "Impersonation reported"
            category != null && warning != category -> category
            warning != null -> "Unsaved number"
            else -> "Unknown caller"
        }
        Text(title, modifier = Modifier.announced(), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        Text(raw(info.number), style = MaterialTheme.typography.bodyMedium)
        info.sourceLabel()?.let { Text(it, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        if (notice != null) {
            Text(raw("${notice.alias} · ${notice.issued}"), style = MaterialTheme.typography.bodyMedium)
            Text("Don’t call back or share codes.", fontWeight = FontWeight.Medium)
            TextButton({ ctx.safeStart(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(notice.source))) }) {
                Text("View FCA warning")
            }
        } else {
            if (info.isSpam || info.isSuspicious || info.fccComplaints > 0 || info.spamReports > 0)
                info.detail().takeIf { it.isNotBlank() }?.let { Text(it) }
            if (info.name != null && category != null && warning != category) Text(category)
            if (behavior != null && !(behavior.voiceOnly && externalReport?.voiceOnly == true))
                Text(behavior.detail, style = MaterialTheme.typography.bodyMedium)
            if (externalReport != null) Text(externalReport.detail, style = MaterialTheme.typography.bodyMedium)
            if (local.severity >= Severity.MEDIUM && !blocked && behavior?.caution != true) local.reasons.firstOrNull()?.let { Text(it) }
            if (info.name == null) {
                review.hint?.let { Text("Number prefix · $it", style = MaterialTheme.typography.bodySmall) }
                if (warning == null && category == null && message == null && info.fccComplaints == 0 && info.spamReports == 0)
                    Text(local.note ?: "No scam or marketing evidence found on this phone.", style = MaterialTheme.typography.bodySmall)
            }
        }
        if (canCheck) {
            message?.let { Text(it, modifier = Modifier.announced(), style = MaterialTheme.typography.bodySmall) }
            if (online == null) TextButton(enabled = !busy && !fetching, onClick = { confirm = true }) {
                Text(if (fetching) "Checking reports…" else "Check public reports")
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (app.vigil.security.screening.PhoneNumbers.canBlock(info.number)) OutlinedButton(onClick = {
                if (blocked) NumberIntel.unblock(info.number) else NumberIntel.block(info.number)
                blocked = NumberIntel.isBlocked(info.number)
            }) { Text(if (blocked) "Unblock" else "Block") }
            TextButton({ details = !details }) { Text(if (details) "Hide details" else "Details") }
        }
        if (details) {
            if (info.name != null) review.hint?.let { Text("Number prefix · $it", style = MaterialTheme.typography.bodySmall) }
            local.reasons.drop(1).take(2).forEach { Text(it, style = MaterialTheme.typography.bodySmall) }
            Text("Caller ID can be spoofed.", style = MaterialTheme.typography.bodySmall)
            if (info.nameSource != "contacts" && Licensing.has(Licensing.Feature.CALLER_ID)) {
                HorizontalDivider()
                Text("Share a report with ShieldLark", fontWeight = FontWeight.SemiBold)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(enabled = !busy, onClick = { report("spam", null) }) { Text("Spam") }
                    OutlinedButton(enabled = !busy, onClick = { report("safe", null) }) { Text("Not spam") }
                }
                OutlinedTextField(name, { name = it.take(60) }, label = { Text("Suggested name") },
                    singleLine = true, modifier = Modifier.fillMaxWidth())
                TextButton(enabled = !busy && name.trim().length >= 2, onClick = {
                    report("safe", name.trim())
                }) { Text("Share name as not spam") }
            } else if (info.nameSource != "contacts") {
                app.vigil.security.ui.CommunityReportButton(app.vigil.security.core.EventKind.CALL, info.number)
            }
        }
    }
}

@Composable
fun CallerIdScreen(setup: Boolean = false) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var tab by remember(setup) { mutableIntStateOf(if (setup) 2 else 0) }
    var refresh by remember { mutableIntStateOf(0) }
    var query by remember { mutableStateOf("") }
    var review by remember { mutableStateOf<NumberReview?>(null) }
    var result by remember { mutableStateOf<CallerInfo?>(null) }
    var msg by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var recents by remember { mutableStateOf<List<RecentCaller>?>(null) }
    var loading by remember { mutableStateOf(false) }
    val owner = androidx.compose.ui.platform.LocalLifecycleOwner.current
    DisposableEffect(owner) {
        val observer = androidx.lifecycle.LifecycleEventObserver { _, e ->
            if (e == androidx.lifecycle.Lifecycle.Event.ON_RESUME) refresh++
        }
        owner.lifecycle.addObserver(observer)
        onDispose { owner.lifecycle.removeObserver(observer) }
    }
    val contacts = remember(refresh) { ctx.hasPerm(Manifest.permission.READ_CONTACTS) }
    val hasLog = remember(refresh) { ctx.hasPerm(Manifest.permission.READ_CALL_LOG) }
    val popup = remember(refresh) { CallerIdOverlay.canShow(ctx) }
    val phone = remember(refresh) { ctx.hasPerm(Manifest.permission.READ_PHONE_STATE) }
    val role = remember(refresh) { ctx.hasScreeningRole() }
    val screening = remember(refresh) { Prefs.callScreening }
    val configured = role && screening
    val licensed = Licensing.has(Licensing.Feature.CALLER_ID)
    var online by remember { mutableStateOf(Prefs.callerIdOnline) }
    val permission = app.vigil.security.ui.rememberPermissionAsk { refresh++ }
    val roleRequest = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { refresh++ }

    fun edit(text: String) {
        query = text.take(32)
        review = null
        result = null
        msg = null
    }
    LaunchedEffect(query, refresh) {
        val input = query.trim()
        if (input.count(Char::isDigit) < 7) return@LaunchedEffect
        kotlinx.coroutines.delay(300)
        val current = withContext(Dispatchers.IO) { CallerId.review(ctx, input) }
        review = current
        if (current == null) {
            result = null
            msg = "Check the number and country code."
        } else if (!busy && (result == null || current.info.nameSource == "contacts" || result?.nameSource == "contacts")) {
            result = current.info
            msg = null
        }
    }
    LaunchedEffect(tab, refresh) {
        recents = null
        if (!hasLog || tab != 1) return@LaunchedEffect
        loading = true
        recents = withContext(Dispatchers.IO) { RecentCallers.read(ctx) }
        loading = false
    }

    Column(Modifier.fillMaxSize()) {
        if (!setup) ToolHeading("Caller ID", FeatureSetup.CALLER, Modifier.padding(horizontal = 16.dp, vertical = 6.dp))
        if (!setup) TabRow(selectedTabIndex = tab) {
            listOf("Lookup", "Recent").forEachIndexed { i, label ->
                Tab(selected = tab == i, onClick = { tab = i }, text = { Text(label) })
            }
        }
        key(tab) {
            Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                when (tab) {
                    0 -> {
                        SectionCard {
                            OutlinedTextField(query, ::edit, label = { Text("Phone number") }, singleLine = true,
                                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Phone),
                                enabled = !busy, modifier = Modifier.fillMaxWidth())
                            if (review == null && msg == null) Text("Checks automatically on this phone.", style = MaterialTheme.typography.bodySmall)
                            if (review != null && result?.nameSource != "contacts" && licensed && review?.local?.warning == null) {
                                Text("Unknown numbers go to ShieldLark and may reach its carrier provider.", style = MaterialTheme.typography.bodySmall)
                                Button(enabled = !busy && query.count(Char::isDigit) >= 7, modifier = Modifier.fillMaxWidth(), onClick = {
                                    busy = true
                                    msg = null
                                    scope.launch {
                                        try {
                                            CallerId.lookup(ctx, query).onSuccess {
                                                result = it
                                                if (it.name == null && !it.isSuspicious && !it.isSpam && review?.local?.callReport == null && it.spamReports == 0 && it.fccComplaints == 0) msg = "No directory match"
                                            }.onFailure { msg = it.message }
                                        } finally { busy = false }
                                    }
                                }) { Text(if (busy) "Looking up…" else "Look up") }
                            }
                            msg?.let { Text(it, modifier = Modifier.announced(), style = MaterialTheme.typography.bodyMedium) }
                        }
                        val evidence = review
                        result?.takeIf { it.number == evidence?.info?.number }?.let { r ->
                            InfoCard(r, checkNotNull(evidence), busy) { verdict, name ->
                                busy = true
                                scope.launch {
                                    try {
                                        CallerId.report(ctx, r.number, verdict, name).onSuccess { result = it; msg = "Report sent" }
                                            .onFailure { msg = "Could not send report" }
                                    } finally { busy = false }
                                }
                            }
                        }
                        if (!contacts || !configured || !popup || !online) {
                            OutlinedButton(FeatureSetup.CALLER::open, modifier = Modifier.fillMaxWidth()) { Text("Set up caller ID") }
                        }
                    }
                    1 -> SectionCard("Recent callers") {
                        when {
                            !hasLog -> {
                                Text("Call history stays on this phone.", style = MaterialTheme.typography.bodySmall)
                                OutlinedButton(FeatureSetup.CALLER::open) { Text("Caller ID settings") }
                            }
                            loading -> LinearProgressIndicator(Modifier.fillMaxWidth())
                            recents == null -> Text("Call history unavailable")
                            recents.isNullOrEmpty() -> Text("No recent calls found.")
                            else -> recents.orEmpty().forEach { call ->
                                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                    Column(Modifier.weight(1f)) {
                                        Text(call.info?.name?.let { raw(it) } ?: call.number?.let { raw(it) } ?: "Hidden number", fontWeight = FontWeight.SemiBold)
                                        if (call.info?.name != null && call.number != null) Text(raw(call.number), style = MaterialTheme.typography.bodySmall)
                                        if (call.publicWarning) Text("FCA scam warning", color = MaterialTheme.colorScheme.error)
                                        else if (call.info?.isSpam == true || call.info?.isSuspicious == true) Text("Possible spam", color = MaterialTheme.colorScheme.error)
                                        else call.report?.let { report ->
                                            Text(report.headline, color = if (report.caution) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary)
                                        }
                                        Text(DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(call.time)),
                                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    }
                                    call.number?.let { n ->
                                        TextButton(enabled = !busy, onClick = { edit(n); result = call.info; tab = 0 }) { Text("Open") }
                                    }
                                }
                            }
                        }
                    }
                    else -> {
                        SectionCard("Incoming calls") {
                            if (!screening) Button({ Prefs.callScreening = true; refresh++ }) { Text("Enable call screening") }
                            if (!role) Button({
                                val request = runCatching { ctx.getSystemService(RoleManager::class.java).createRequestRoleIntent(RoleManager.ROLE_CALL_SCREENING) }.getOrNull()
                                if (request == null || runCatching { roleRequest.launch(request) }.isFailure)
                                    ctx.safeStart(Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS))
                            }) { Text("Set as call screening app") }
                            if (configured) Text("Call screening on", fontWeight = FontWeight.Medium)
                            HorizontalDivider()
                            if (contacts) Text("Contact names on") else {
                                Text("Match saved names on this phone.", style = MaterialTheme.typography.bodySmall)
                                OutlinedButton({ permission.ask(Manifest.permission.READ_CONTACTS) }) { Text("Allow contacts") }
                            }
                            if (popup) Text("Caller ID popup on") else OutlinedButton({
                                ctx.safeStart(Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, android.net.Uri.parse("package:" + ctx.packageName)))
                            }) { Text("Allow caller popup") }
                            if (popup && !phone) OutlinedButton({ permission.ask(Manifest.permission.READ_PHONE_STATE) }) { Text("Allow automatic dismissal") }
                            if (permission.blocked) app.vigil.security.ui.PermissionBlocked("Phone")
                        }
                        if (!hasLog) SectionCard("Call history") {
                            Text("Call history stays on this phone.", style = MaterialTheme.typography.bodySmall)
                            if (permission.blocked) app.vigil.security.ui.PermissionBlocked("Call logs")
                            else Button({ permission.ask(Manifest.permission.READ_CALL_LOG) }) { Text("Allow call history") }
                        }
                        SectionCard("Online lookup") {
                            Text("Sends unknown incoming numbers to ShieldLark and possibly its carrier provider.", style = MaterialTheme.typography.bodySmall)
                            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                Text("Look up unknown callers", modifier = Modifier.weight(1f))
                                Switch(checked = online, enabled = online || (configured && licensed),
                                    onCheckedChange = { online = it; Prefs.callerIdOnline = it },
                                    modifier = Modifier.semantics { contentDescription = tr("Look up unknown callers") })
                            }
                        }
                    }
                }
            }
        }
    }
}
