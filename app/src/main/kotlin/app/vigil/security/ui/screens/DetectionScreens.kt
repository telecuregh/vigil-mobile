@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package app.vigil.security.ui.screens

import app.vigil.security.i18n.tr
import app.vigil.security.i18n.raw
import android.Manifest
import android.app.role.RoleManager
import android.content.Intent
import android.content.pm.PackageManager
import android.media.AudioFormat
import android.media.AudioRecord
import android.media.MediaCodec
import android.media.MediaExtractor
import android.media.MediaFormat
import android.media.MediaRecorder
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Email
import androidx.compose.material.icons.outlined.LinkOff
import androidx.compose.material3.*
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import app.vigil.security.license.Licensing
import app.vigil.security.core.*
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import app.vigil.security.deepfake.VoiceFeaturizer
import app.vigil.security.email.EmailOAuthManager
import app.vigil.security.email.EmailReport
import app.vigil.security.email.EmailScanner
import app.vigil.security.email.EmailSyncWorker
import app.vigil.security.ml.ScamAnalyzer
import app.vigil.security.ml.LinkOpening
import app.vigil.security.ml.ScamJudge.Outcome as AiOutcome
import app.vigil.security.ml.TextVerdict
import app.vigil.security.ml.UrlAnalyzer
import app.vigil.security.ml.UrlVerdict
import app.vigil.security.overlay.OverlayGuard
import app.vigil.security.screening.NumberIntel
import app.vigil.security.ui.*
import app.vigil.security.ui.theme.color
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

// ---------------- Feature 1: Calls & texts ----------------
/** The most of a shared email that goes into the text box: megabytes there freeze the screen. The whole text is still checked. */
private const val SHOWN_CHARS = 60_000

@Composable
private fun StatusAction(text: String, button: String, onClick: () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(text, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        OutlinedButton(onClick = onClick) { Text(button) }
    }
}

@Composable
fun ScreeningScreen() {
    val ctx = LocalContext.current
    val events = app.vigil.security.ui.screens.currentActivity()
    val scope = rememberCoroutineScope()
    var tick by remember { mutableIntStateOf(0) }
    rememberOnResume { tick++ }
    var text by remember { mutableStateOf("") }
    var verdict by remember { mutableStateOf<TextVerdict?>(null) }
    var textProof by remember { mutableStateOf<app.vigil.security.proof.CaseFile?>(null) }
    var textBusy by remember { mutableStateOf(false) }
    var textError by remember { mutableStateOf<String?>(null) }
    var aiBusy by remember { mutableStateOf(false) }
    var aiRead by remember { mutableStateOf<Pair<AiOutcome, String>?>(null) }
    LaunchedEffect(text) {
        val msg = text
        verdict = null
        textProof = null
        textError = null
        aiRead = null
        aiBusy = false
        textBusy = msg.isNotBlank()
        if (!textBusy) return@LaunchedEffect
        kotlinx.coroutines.delay(550)
        val res = withContext(Dispatchers.Default) { runCatching { ScamAnalyzer.analyze(ctx, msg) } }
        textBusy = false
        val v = res.getOrNull()
        verdict = v
        if (v != null) textProof = withContext(Dispatchers.Default) { runCatching { app.vigil.security.proof.Proofs.message(ctx, msg, v) }.getOrNull() }
        if (v == null) {
            textError = "Could not check this text: ${res.exceptionOrNull()?.message ?: "unknown error"}"
            res.exceptionOrNull()?.let { CrashReporter.recordCaught("ScreeningScreen.analyse", it) }
        }
        // Never submit a partially typed request to the optional server.
        if (v != null && app.vigil.security.ai.AiScamCheck.available(ctx) && app.vigil.security.ai.LocalLlm.canJudge(ctx)) {
            aiBusy = true
            val r = withContext(Dispatchers.IO) { runCatching { app.vigil.security.ai.AiScamCheck.ask(ctx, msg, "message", false, phoneOnly = true) }.getOrNull() }
            aiBusy = false
            aiRead = when {
                r == null -> AiOutcome.NONE to "ShieldLark's AI couldn't read it right now (offline, or today's AI checks are used up)."
                else -> {
                    val d = app.vigil.security.ml.ScamJudge.decide(r.verdict, msg, false)
                    val where = app.vigil.security.ai.AiScamCheck.place(r.engine)
                    when {
                        d.outcome == AiOutcome.ALERT -> AiOutcome.ALERT to "Scam (AI read $where). ${d.evidence}"
                        d.outcome == AiOutcome.CHECK -> AiOutcome.CHECK to "Be careful (AI read $where). ${d.evidence}"
                        r.unread -> AiOutcome.NONE to tr(app.vigil.security.ai.AiScamCheck.PART)
                        r.verdict.label == "safe" -> AiOutcome.NONE to "ShieldLark's AI ($where) found nothing that looks like a scam. That is not proof that it is safe."
                        else -> AiOutcome.NONE to "ShieldLark's AI ($where) had doubts but couldn't point to them in the message, so ShieldLark doesn't count them."
                    }
                }
            }
        }
    }
    var callerName by remember { mutableStateOf<String?>(null) }
    var numError by remember { mutableStateOf<String?>(null) }
    var number by remember { mutableStateOf("") }
    var numVerdict by remember { mutableStateOf<app.vigil.security.screening.NumberVerdict?>(null) }
    LaunchedEffect(number, tick) {
        val input = number.trim()
        numError = null
        callerName = null
        numVerdict = null
        if (input.isBlank()) return@LaunchedEffect
        kotlinx.coroutines.delay(500)
        val res = withContext(Dispatchers.IO) {
            runCatching {
                val n = NumberIntel.assessCall(ctx, input)
                val name = app.vigil.security.screening.NameAndSpamDetector.assessName(input)
                if (name.score > n.score || name.isLikelyScamName) {
                    n.copy(
                        severity = maxOf(n.severity, name.severity),
                        score = maxOf(n.score, name.score),
                        reasons = (n.reasons + name.reasons).distinct()
                    )
                } else n
            }
        }
        if (input.count(Char::isDigit) >= 7 && input.none(Char::isLetter)) {
            callerName = withContext(Dispatchers.IO) { app.vigil.security.callerid.CallerId.known(ctx, input)?.name }
        }
        numVerdict = res.getOrNull()
        if (numVerdict == null) numError = "Could not assess: ${res.exceptionOrNull()?.message ?: "unknown error"}"
    }
    var blocked by remember { mutableStateOf(NumberIntel.blocklist().toList().sorted()) }
    val list = events.filter { it.kind == EventKind.CALL || it.kind == EventKind.SMS || it.kind == EventKind.MESSAGE }
    var tab by androidx.compose.runtime.saveable.rememberSaveable { mutableIntStateOf(0) }
    Column(Modifier.fillMaxSize()) {
        ToolHeading("Calls & texts", FeatureSetup.CALLS, Modifier.padding(horizontal = 16.dp, vertical = 6.dp))
        TabRow(selectedTabIndex = tab) {
            listOf("Messages", "Numbers", "Recent").forEachIndexed { index, title ->
                Tab(tab == index, { tab = index }, text = { Text(title) })
            }
        }
        key(tab) {
            LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                if (tab == 0) item {
                    SectionCard("Check a message") {
                        Text("ShieldLark AI checks as you type or paste. Drafts stay on this device.", style = MaterialTheme.typography.bodySmall)
                        OutlinedTextField(text, { text = it; verdict = null; aiRead = null; textProof = null }, Modifier.fillMaxWidth(), minLines = 3, placeholder = { Text("Paste a text, chat message or call transcript…") })
                        if (textBusy || aiBusy) Text(if (aiBusy) "ShieldLark AI is reading…" else "Checking…")
                        textError?.let { Text(it, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
                        verdict?.let { v -> TextVerdictView(v) }
                        // The message verdict already shows the scanner score. Keep the
                        // action guidance without displaying a second, different scale.
                        textProof?.let { ProofView(it, showActionScore = false) }
                        aiRead?.let { (o, line) ->
                            Text(line, style = MaterialTheme.typography.bodyMedium, fontWeight = if (o == AiOutcome.NONE) FontWeight.Normal else FontWeight.SemiBold,
                                color = when (o) { AiOutcome.ALERT -> Severity.HIGH.color(); AiOutcome.CHECK -> Severity.MEDIUM.color(); AiOutcome.NONE -> MaterialTheme.colorScheme.onSurfaceVariant })
                        }
                        if (verdict != null && aiRead == null && !aiBusy && !app.vigil.security.ai.AiScamCheck.available(ctx)) Text(
                            when {
                                !Licensing.has(Licensing.Feature.AI_CHECK) -> "A second AI opinion is available on paid plans."
                                !Prefs.aiScamCheck -> "Turn on AI scam check in Settings to have ShieldLark's AI read messages too."
                                else -> "Install Smart or Max in Ask ShieldLark for a second on-device opinion."
                            }, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                if (tab == 1) item {
                    SectionCard("Check a phone number or sender name") {
                        OutlinedTextField(number, { number = it; numVerdict = null; callerName = null }, Modifier.fillMaxWidth(), singleLine = true, placeholder = { Text("+1876… or IRS / PayPal Support") })
                        numError?.let { Text(it, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
                        numVerdict?.let { v ->
                            callerName?.let { Text(raw(it), fontWeight = FontWeight.Bold, style = MaterialTheme.typography.titleLarge) }
                            ScoreBar(v.score, v.severity)
                            v.reasons.forEach { Bullet(it) }
                            if (app.vigil.security.screening.PhoneNumbers.canBlock(number)) FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                OutlinedButton({ NumberIntel.block(number); blocked = NumberIntel.blocklist().toList().sorted(); tick++ }) { Text("Block") }
                                OutlinedButton({ NumberIntel.unblock(number); blocked = NumberIntel.blocklist().toList().sorted(); tick++ }) { Text("Unblock") }
                            } }
                    }
                }
                if (tab == 1 && blocked.isNotEmpty()) item {
                    SectionCard("Your block list") {
                        blocked.forEach { n ->
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Text(n, Modifier.weight(1f))
                                TextButton({ NumberIntel.unblock(n); blocked = NumberIntel.blocklist().toList().sorted() }) { Text("Unblock") }
                            }
                        }
                    }
                }
                if (tab != 2) return@LazyColumn
                item {
                    FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("Screened recently", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                        if (list.isNotEmpty()) TextButton(onClick = { scope.launch(Dispatchers.IO) { EventLog.clearKinds(EventKind.CALL, EventKind.SMS, EventKind.MESSAGE) } }) { Text("Clear all") }
                    }
                }
                // Dedup by (kind, source): keep the most recent event per (kind, source) pair, show a count badge for duplicates.
                val grouped = list.groupBy { it.kind to it.source }.values.sortedByDescending { it.first().ts }
                if (grouped.isEmpty()) item { Text("No calls or messages screened yet.", color = MaterialTheme.colorScheme.onSurfaceVariant) }
                items(grouped.size) { i ->
                    val group = grouped[i]; val e = group.first(); val count = group.size
                    SectionCard {
                        if (count > 1) Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                            Text("×$count", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        EventRow(e, onDismiss = { scope.launch(Dispatchers.IO) { EventLog.dismiss(e.id) } })
                    }
                }
                    }
        }
    }
}


internal data class PreviewSources(val sms: Boolean, val texting: Boolean, val chat: Boolean, val email: Boolean) {
    companion object {
        fun available(smsOn: Boolean, smsPerm: Boolean, previewsOn: Boolean, access: Boolean,
                      connected: Boolean, chatPlan: Boolean, mailPlan: Boolean): PreviewSources {
            val ready = previewsOn && access && connected
            return PreviewSources(smsOn && smsPerm, ready && smsOn, ready && chatPlan, ready && mailPlan)
        }
    }
}

@Composable
internal fun MessageCoverage(smsOn: Boolean, smsPerm: Boolean, notifOn: Boolean, listenerOn: Boolean) {
    val connected by app.vigil.security.screening.VigilNotificationListener.connectionState.collectAsState()
    val chatPlan = Licensing.has(Licensing.Feature.NOTIFICATION_GUARD)
    val mailPlan = Licensing.has(Licensing.Feature.EMAIL)
    val sources = PreviewSources.available(smsOn, smsPerm, notifOn, listenerOn, connected, chatPlan, mailPlan)
    val style = MaterialTheme.typography.bodySmall
    fun preview(enabled: Boolean, plan: Boolean, forTexts: Boolean = false): String = tr(when {
        enabled -> "On"
        forTexts && !smsOn -> "SMS screening is off"
        !plan -> "Requires a supported plan"
        !notifOn -> "Preview screening is off"
        !listenerOn -> "Notification access is off"
        else -> "Waiting for Android to reconnect"
    })
    Text(tr("Incoming SMS") + " · " + tr(when {
        sources.sms -> "On"
        !smsOn -> "Off"
        else -> "SMS permission missing"
    }), style = style)
    Text(tr("Texting app previews including RCS") + " · " + preview(sources.texting, true, true), style = style)
    Text(tr("Chat previews") + " · " + preview(sources.chat, chatPlan), style = style)
    Text(tr("Email previews") + " · " + preview(sources.email, mailPlan), style = style)
    if (notifOn) Text("Only visible notification text can be checked. Hidden or shortened messages may be missed.", style = style)
    if (!app.vigil.security.core.Notifier.canAlert(LocalContext.current))
        Text("Android is blocking ShieldLark notifications", style = style, color = MaterialTheme.colorScheme.error)
}

@Composable
internal fun ScreeningSetup() {
    val ctx = LocalContext.current
    var tick by remember { mutableIntStateOf(0) }
    rememberOnResume { tick++ }
    val gate = app.vigil.security.guardian.rememberProtectionGate()
    var callOn by remember { mutableStateOf(Prefs.callScreening) }; var smsOn by remember { mutableStateOf(Prefs.smsScreening) }
    var notifOn by remember { mutableStateOf(Prefs.notifScreening) }; var reject by remember { mutableStateOf(Prefs.autoRejectHighRisk) }
    // What is REALLY running right now (re-read after returning from system settings)
    val roleHeld = remember(tick) { ctx.hasScreeningRole() }
    val smsPerm = remember(tick) { ctx.hasPerm(Manifest.permission.RECEIVE_SMS) }
    val listenerOn = remember(tick) { runCatching { OverlayGuard.isNotificationListenerEnabled(ctx) }.getOrDefault(false) }
    val contactsPerm = remember(tick) { ctx.hasPerm(Manifest.permission.READ_CONTACTS) }
    val callLogPerm = remember(tick) { ctx.hasPerm(Manifest.permission.READ_CALL_LOG) }
    val perms = app.vigil.security.ui.rememberPermissionAsk { tick++ }
    val people = app.vigil.security.ui.rememberPermissionAsk { tick++ }
    val roleLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { tick++ }
    SetupOptions {
        SectionCard("Automatic screening") {
            Text("ShieldLark automatically checks for scams, phishing and social engineering.", style = MaterialTheme.typography.bodyMedium)
            ToggleRow("Screen incoming calls", callOn, "callScreening") { gate.change(app.vigil.security.guardian.GateItem.CALLS, it) { v -> callOn = v; Prefs.callScreening = v } }
            ToggleRow("Auto-reject critical-risk calls", reject) { reject = it; Prefs.autoRejectHighRisk = it }
            ToggleRow("Screen SMS on arrival", smsOn, "smsScreening") { gate.change(app.vigil.security.guardian.GateItem.TEXTS, it) { v -> smsOn = v; Prefs.smsScreening = v } }
            ToggleRow("Screen message and email previews", notifOn, "notifScreening") { gate.change(app.vigil.security.guardian.GateItem.CHATS, it) { v -> notifOn = v; Prefs.notifScreening = v } }
            if (callOn && !roleHeld) StatusAction("Call screening is switched on, but ShieldLark is not your call screening app, so calls are NOT being screened.", "Set as call screening app") {
                val roleIntent = runCatching { ctx.getSystemService(RoleManager::class.java).createRequestRoleIntent(RoleManager.ROLE_CALL_SCREENING) }.getOrNull()
                if (roleIntent != null) { try { roleLauncher.launch(roleIntent) } catch (_: Exception) { ctx.safeStart(Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS)) } }
                else ctx.safeStart(Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS))
            }
            if (smsOn && !smsPerm) StatusAction("SMS permission is missing. Only visible previews may be checked.", "Grant SMS permission") {
                if (app.vigil.security.edition.Edition.FULL) perms.ask(Manifest.permission.RECEIVE_SMS, Manifest.permission.READ_SMS) else perms.ask(Manifest.permission.RECEIVE_SMS)
            }
            if (smsOn && !smsPerm && perms.blocked) app.vigil.security.ui.PermissionBlocked("SMS")
            if (notifOn && !listenerOn) StatusAction("Notification access is off, so chat and email notifications are NOT being screened.", "Open notification access") {
                ctx.safeStart(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
            }
            MessageCoverage(smsOn, smsPerm, notifOn, listenerOn)
        }
        if (!contactsPerm || !callLogPerm) SectionCard("Caller matching") {
            Text(when {
                contactsPerm -> "Allow call history to check recent calls."
                callLogPerm -> "Allow contacts to show saved names."
                else -> "Allow contacts and call history for more matches."
            }, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (people.blocked) app.vigil.security.ui.PermissionBlocked("Contacts and Call logs")
            else OutlinedButton({ people.ask(Manifest.permission.READ_CONTACTS, Manifest.permission.READ_CALL_LOG) }) { Text("Grant access") }
        }
        SectionCard("Screen watching") { ScreenWatchCard() }
    }
}

@Composable
fun ToggleRow(label: String, value: Boolean, lockKey: String? = null, onChange: (Boolean) -> Unit) {
    val locked = lockKey != null && app.vigil.security.enterprise.EnterpriseClient.locked(lockKey)
    Row(Modifier.fillMaxWidth().toggleRow(value, enabled = !locked, onChange = onChange), verticalAlignment = Alignment.CenterVertically) { Text(label + if (locked) "  (set by your organization)" else "", Modifier.weight(1f)); Switch(checked = value, onCheckedChange = null, enabled = !locked)}
}

@Composable
fun TextVerdictView(v: TextVerdict) {
    ScoreBar(v.score, v.severity)
    Text(v.summary, Modifier.announced(danger = v.severity >= Severity.HIGH), fontWeight = FontWeight.Medium)
    if (v.verdictStage == app.vigil.security.ml.PromotionContext.STAGE) {
        Text("I found a sales offer. Limited availability or a discount alone doesn't establish fraud.")
    } else v.patterns.forEach { Bullet(it.label, v.severity.color()) }
    v.urls.forEach { u -> UrlVerdictView(u, compact = true) }
}

// ---------------- Feature 3: Links ----------------
@Composable
fun LinksScreen(pending: MutableState<Intent?>) {
    val ctx = LocalContext.current
    val events = app.vigil.security.ui.screens.currentActivity()
    var url by remember { mutableStateOf("") }
    var verdict by remember { mutableStateOf<UrlVerdict?>(null) }
    var fromIntent by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var checkError by remember { mutableStateOf<String?>(null) }
    var onlineNote by remember { mutableStateOf<String?>(null) }
    var onlineOn by remember { mutableStateOf(Prefs.onlineLinkCheck) }
    rememberOnResume { onlineOn = Prefs.onlineLinkCheck }
    /** Analysis runs off the main thread and can never take the app down: any failure becomes a visible message. */
    suspend fun check(raw: String, label: String, draft: Boolean = false) {
        busy = true; checkError = null
        val res = withContext(Dispatchers.IO) { runCatching {
            if (!draft) app.vigil.security.email.DomainAge.before(ctx, app.vigil.security.email.DomainAge.hosts(raw))
            UrlAnalyzer.analyze(ctx, raw)
        } }
        var v = res.getOrNull()
        onlineNote = null
        if (!draft && v != null && Prefs.onlineLinkCheck && Licensing.has(Licensing.Feature.LIVE_LINKS)) {
            // Online check: reported as phishing/malware anywhere? a copy of a famous site? Failure never blocks the offline verdict.
            // The server judges the site in the address it is given, so the link itself is asked about first, and then the
            // address inside it when that is the one Vigil worries about. The answers can only add to each other.
            val coverageNotes = linkedSetOf<String>()
            val opened = v!!.url; val about = v!!.finalUrl
            for (address in if (v!!.openHost == v!!.displayHost) listOf(opened) else listOf(opened, about)) {
            val on = withContext(Dispatchers.IO) { app.vigil.security.enterprise.EnterpriseClient.checkLinkOnline(address) }
            on.onSuccess { j ->
                val verdictStr = j["verdict"]?.jsonPrimitive?.contentOrNull
                val sources = j["flaggedBy"]?.jsonArray?.mapNotNull { it.jsonPrimitive.contentOrNull }.orEmpty()
                val look = j["lookalike"] as? JsonObject
                val target = look?.get("target")?.jsonPrimitive?.contentOrNull
                val kind = look?.get("kind")?.jsonPrimitive?.contentOrNull
                val strong = look?.get("strength")?.jsonPrimitive?.contentOrNull == "high"
                val trustedSite = app.vigil.security.ml.TrustedSites.matches(app.vigil.security.ml.UrlFeaturizer.parse(app.vigil.security.ml.UrlRedirects.canonical(address)).host)
                val coverage = j["coverage"]?.jsonPrimitive?.contentOrNull
                val fresh = (j["sources"] as? kotlinx.serialization.json.JsonArray)?.size ?: 0
                val hints = (j["hints"] as? kotlinx.serialization.json.JsonArray)?.mapNotNull { it.jsonPrimitive.contentOrNull }.orEmpty()
                if (coverage != "current" || fresh == 0) coverageNotes += when (coverage) {
                    "partial" -> "Online check incomplete. Only some sources are current."
                    "stale" -> "Online threat lists are out of date."
                    else -> "Online coverage unavailable. Rely on the local check only."
                }
                if (verdictStr == "suspicious") {
                    coverageNotes += "Unconfirmed reports. Verify the address before continuing."
                    coverageNotes += hints.take(3).map { it.take(240) }
                }
                if (verdictStr == "malicious") {
                    v = v!!.copy(score = 1f, severity = Severity.CRITICAL, basis = app.vigil.security.core.WarningBasis.LINK_REPORT, reasons = listOf("Reported as phishing/malware by: ${sources.joinToString(", ")}") + v!!.reasons)
                } else if (look != null && target != null && !trustedSite) {
                    val sev = if (strong) Severity.HIGH else Severity.MEDIUM
                    if (sev > v!!.severity) v = v!!.copy(score = maxOf(v!!.score, if (strong) 0.9f else 0.55f), severity = sev, reasons = listOf("Looks like a copy of $target: $kind") + v!!.reasons)
                    else v = v!!.copy(reasons = listOf("Looks like a copy of $target: $kind") + v!!.reasons)
                }
            }.onFailure { coverageNotes += "Online check unavailable. Rely on the local check only." }
            }
            onlineNote = coverageNotes.joinToString("\n").ifBlank {
                if (v!!.severity < Severity.MEDIUM) "No matches in the current online sources. This cannot guarantee safety." else ""
            }.takeIf { it.isNotBlank() }
        }
        busy = false
        verdict = v
        if (v == null) {
            checkError = "Could not check this link: ${res.exceptionOrNull()?.message ?: "unknown error"}"
            res.exceptionOrNull()?.let { CrashReporter.recordCaught("LinksScreen.check", it) }
        } else if (!draft) withContext(Dispatchers.IO) { runCatching { val e = EventLog.add(EventKind.LINK, v.severity, "$label: ${v.displayHost}", v.reasons.joinToString("\n"), v.host, v.score, v.reasons); app.vigil.security.proof.ProofStore.keep(ctx, e) { app.vigil.security.proof.Proofs.site(v) } } }
    }
    var requested by remember { mutableIntStateOf(0) }
    var explicit by remember { mutableStateOf(false) }
    LaunchedEffect(pending.value) {
        val i = pending.value ?: return@LaunchedEffect
        if (i.action == Intent.ACTION_VIEW && i.data != null) {
            url = i.data.toString()
            fromIntent = true
            explicit = true
            requested++
            pending.value = null
        }
    }
    LaunchedEffect(url, requested) {
        val input = url
        verdict = null
        checkError = null
        onlineNote = null
        busy = input.isNotBlank()
        if (!busy) return@LaunchedEffect
        val draft = !explicit
        if (draft) kotlinx.coroutines.delay(500)
        check(input, if (fromIntent) "Link opened via ShieldLark" else "Link checked manually", draft)
    }
    // The web filter never blocks a trusted site as dangerous, so trusting one is the parent's choice.
    val lock = app.vigil.security.parental.rememberParentalLock()
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        ToolHeading("Link safety checker", FeatureSetup.LINKS)
        SectionCard {
            OutlinedTextField(url, { if (it != url) { explicit = false; fromIntent = false; verdict = null; url = it } }, Modifier.fillMaxWidth(), singleLine = true, placeholder = { Text("https://…") })
            Text(if (busy) "Checking…" else "ShieldLark AI checks automatically on this device.", style = MaterialTheme.typography.bodySmall)
            if (onlineOn && Licensing.has(Licensing.Feature.LIVE_LINKS) && !explicit && verdict != null)
                Button({ explicit = true; requested++ }, enabled = !busy) { Text("Also check online") }
            checkError?.let { Text(it, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
            verdict?.let { v ->
                UrlVerdictView(v)
                if (!v.safe) ProofView(remember(v) { app.vigil.security.proof.Proofs.site(v) })
                onlineNote?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                if (!v.safe && !app.vigil.security.ml.TrustedSites.matches(v.host)) {
                    OutlinedButton(onClick = { lock.run("trust a site") { if (app.vigil.security.ml.TrustedSites.add(v.host) == null) checkError = ANYONES_PLACE
                        else { requested++ } } }) { Text("This is my site - trust ${v.host.removePrefix("www.")}") }
                }
                val step = remember(url, v, busy) { LinkOpening.step(url, v, busy) }
                var confirm by remember(url, requested, v) { mutableStateOf(false) }
                fun current() = pending.value == null && verdict === v && step == LinkOpening.step(url, v, busy)
                fun decline() {
                    confirm = false
                    if (fromIntent) (ctx as? android.app.Activity)?.finish()
                    else { verdict = null; url = ""; explicit = false }
                }
                when (step) {
                    LinkOpening.Step.WAIT -> if (!busy) Text("The full address could not be checked.")
                    LinkOpening.Step.READY -> FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = { if (current()) openInRealBrowser(ctx, v.url) }) { Text("Open in browser") }
                        if (fromIntent) OutlinedButton(onClick = { decline() }) { Text("Don't open") }
                    }
                    else -> {
                        val warning = if (step == LinkOpening.Step.CONFIRM_DESTINATION)
                            "The final destination is unknown." else "This link has warning signs."
                        Text(warning, modifier = Modifier.announced(danger = true))
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(onClick = { decline() }) { Text("Don't open") }
                            TextButton(onClick = { if (current()) confirm = true }) { Text("Review before opening") }
                        }
                        if (confirm && current()) AlertDialog(
                            onDismissRequest = { confirm = false },
                            title = { Text(warning) },
                            text = {
                                Column {
                                    Text(raw(v.displayHost), fontWeight = FontWeight.SemiBold)
                                    Text("Use the official app or a saved bookmark instead.")
                                }
                            },
                            confirmButton = { Button(onClick = { decline() }) { Text("Don't open") } },
                            dismissButton = {
                                TextButton(onClick = {
                                    if (confirm && current()) {
                                        confirm = false
                                        openInRealBrowser(ctx, v.url)
                                    }
                                }) { Text("Open anyway (not recommended)") }
                            }
                        )
                    }
                }
            }
        }
        Text("Recent link checks", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        events.filter { it.kind == EventKind.LINK }.take(30).forEach { SectionCard { EventRow(it) } }
    }
}


@Composable
internal fun LinkSetup() {
    val ctx = LocalContext.current
    var onlineOn by remember { mutableStateOf(Prefs.onlineLinkCheck) }
    var trusted by remember { mutableStateOf(app.vigil.security.ml.TrustedSites.all()) }
    var trustInput by remember { mutableStateOf("") }
    var trustNote by remember { mutableStateOf("") }
    var tick by remember { mutableIntStateOf(0) }
    rememberOnResume { tick++ }
    val isDefault = remember(tick) { runCatching { ctx.packageManager.resolveActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com")), 0)?.activityInfo?.packageName == ctx.packageName }.getOrDefault(false) }
    val browserRoleLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { tick++ }
    // The web filter never blocks a trusted site as dangerous, so trusting one is the parent's choice.
    val lock = app.vigil.security.parental.rememberParentalLock()
    SetupOptions {
        SectionCard("Online check") {
            if (Licensing.has(Licensing.Feature.LIVE_LINKS)) ToggleRow("Also check links online (threat lists + look-alike detection)", onlineOn) { onlineOn = it; Prefs.onlineLinkCheck = it }
            else Text("Premium adds live phishing lists and online look-alike checks. The checks above run on your phone.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text("The check on this phone always runs first. With this on, the site and page address of each link you explicitly check online or open through ShieldLark also go to ShieldLark's server. The part after ? or # is left out, because it can hold a sign-in code. The server compares the address with phishing lists and, where that is set up, asks Google Safe Browsing.", style = MaterialTheme.typography.bodySmall)
        }
        SectionCard("Trusted sites") {
            Text("Your own web apps and work sites. Links to these (and their subdomains) are never flagged. Add only domains you control or fully trust.", style = MaterialTheme.typography.bodySmall)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(trustInput, { trustInput = it }, Modifier.weight(1f), singleLine = true, placeholder = { Text("example.com") })
                Button(onClick = { lock.run("trust a site") { if (app.vigil.security.ml.TrustedSites.add(trustInput) != null) { trustInput = ""; trusted = app.vigil.security.ml.TrustedSites.all(); trustNote = "" } else trustNote = ANYONES_PLACE } }, enabled = trustInput.isNotBlank()) { Text("Trust") }
            }
            if (trustNote.isNotEmpty()) Text(trustNote, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            trusted.forEach { d ->
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text(d, Modifier.weight(1f))
                    TextButton(onClick = { app.vigil.security.ml.TrustedSites.remove(d); trusted = app.vigil.security.ml.TrustedSites.all() }) { Text("Remove") }
                }
            }
        }
        SectionCard("Check links before opening") {
            Text("Set ShieldLark as the default link handler. Some apps open links internally and skip this check.", style = MaterialTheme.typography.bodySmall)
            OutlinedButton(onClick = {
                val roleIntent = runCatching { ctx.getSystemService(RoleManager::class.java).takeIf { it.isRoleAvailable(RoleManager.ROLE_BROWSER) }?.createRequestRoleIntent(RoleManager.ROLE_BROWSER) }.getOrNull()
                if (roleIntent != null) { try { browserRoleLauncher.launch(roleIntent) } catch (_: Exception) { ctx.safeStart(Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS), Intent(Settings.ACTION_SETTINGS)) } }
                else ctx.safeStart(Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS), Intent(Settings.ACTION_SETTINGS))
            }) { Text(if (isDefault) "Active ✓ (change)" else "Set as default link handler") }
        }
    }
}

fun openInRealBrowser(ctx: android.content.Context, rawUrl: String) {
    val url = app.vigil.security.ml.UrlRedirects.openable(rawUrl)
    // Only ever hand http(s) links to another app (never javascript:, intent:, file:, ...)
    if (!(url.startsWith("https://", true) || url.startsWith("http://", true))) return
    val i = Intent(Intent.ACTION_VIEW, Uri.parse(url)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    val targets = runCatching { ctx.packageManager.queryIntentActivities(i, 0).map { it.activityInfo.packageName }.filter { it != ctx.packageName }.distinct() }.getOrDefault(emptyList())
    if (targets.isEmpty()) { ctx.safeStart(i); return }
    if (targets.size == 1) { ctx.safeStart(Intent(i).setPackage(targets[0])); return }
    val chooser = Intent.createChooser(Intent(i).setPackage(null), tr("Open with")).apply {
        putExtra(Intent.EXTRA_EXCLUDE_COMPONENTS, arrayOf(android.content.ComponentName(ctx, app.vigil.security.ui.MainActivity::class.java)))
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }
    ctx.safeStart(chooser)
}

@Composable
fun UrlVerdictView(v: UrlVerdict, compact: Boolean = false) {
    Column(if (compact) Modifier else Modifier.announced(danger = v.severity >= Severity.HIGH), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        if (!compact) ScoreBar(v.score, v.severity) else Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) { SeverityChip(v.severity); Text(raw(v.displayHost), fontWeight = FontWeight.Medium) }
        if (!compact) Text(raw(v.displayHost), fontWeight = FontWeight.SemiBold)
        if (v.registrationNote.isNotBlank()) Text(tr(v.registrationNote), style = MaterialTheme.typography.bodySmall)
        v.government?.let {
            Text(raw(tr("U.S. government domain") + " · " + it.organization), style = MaterialTheme.typography.bodySmall)
            Text("The registry identifies the domain only.", style = MaterialTheme.typography.bodySmall)
        }
        if (!v.safe) Text(v.basis.label, style = MaterialTheme.typography.labelLarge, color = v.severity.color())
        if (v.openHost != v.displayHost) Text("Opens ${v.openHost} first, then can go on to ${v.displayHost}", style = MaterialTheme.typography.bodySmall)
        v.reasons.take(if (compact) 2 else 8).forEach { Bullet(it) }
    }
}

// ---------------- Feature 4: Email ----------------
@Composable
fun EmailScreen(pending: MutableState<Intent?>) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val events = app.vigil.security.ui.screens.currentActivity()
    var raw by remember { mutableStateOf("") }
    var report by remember { mutableStateOf<EmailReport?>(null) }

    var tab by androidx.compose.runtime.saveable.rememberSaveable { mutableIntStateOf(0) }
    var epoch by remember { mutableIntStateOf(0) }
    rememberOnResume { epoch++ }
    val boxes = remember(epoch) { app.vigil.security.email.memory.MailBoxes.accounts(ctx) }
    val lapsed = remember(epoch) { boxes.any { app.vigil.security.email.MailSignIn.isLapsed(ctx, it) } }
    val inbox = app.vigil.security.edition.Edition.FULL && boxes.isNotEmpty() && Prefs.mailMemory
    val selected = if (tab == 2 && !inbox) 0 else tab
    var scanError by remember { mutableStateOf<String?>(null) }
    var mailProof by remember { mutableStateOf<app.vigil.security.proof.CaseFile?>(null) }
    var scanJob by remember { mutableStateOf<kotlinx.coroutines.Job?>(null) }
    var scanning by remember { mutableStateOf(false) }
    fun scan(r: String, eml: Boolean, draft: Boolean = false) {
        scanJob?.cancel()
        scanError = null
        report = null
        mailProof = null
        scanning = r.isNotBlank()
        if (!scanning) return
        scanJob = scope.launch {
            if (draft) kotlinx.coroutines.delay(650)
            val rep = withContext(Dispatchers.Default) { try { if (eml) EmailScanner.scanEml(ctx, r) else EmailScanner.scanRaw(ctx, r.lineSequence().firstOrNull()?.take(80) ?: "", "", r) } catch (e: Exception) { null } }
            scanning = false
            report = rep
            mailProof = rep?.let { r1 -> withContext(Dispatchers.Default) { runCatching { app.vigil.security.proof.Proofs.mail(ctx, r1) }.getOrNull() } }
            if (rep == null) scanError = "Could not scan this message"
            else if (!draft) withContext(Dispatchers.IO) { runCatching { EventLog.add(EventKind.EMAIL, rep.severity, "Email scanned: ${rep.summary}", rep.findings.joinToString("\n"), rep.from, rep.score, rep.eventTags) } }
        }
    }
    /** Reads a (size-capped) text/.eml file off the main thread. */
    suspend fun readText(u: Uri): String? = withContext(Dispatchers.IO) {
        try {
            ctx.contentResolver.openInputStream(u)?.use { input ->
                val out = ByteArrayOutputStream(); val buf = ByteArray(16 * 1024); var total = 0
                while (true) { val n = input.read(buf); if (n < 0) break; total += n; if (total > 8 * 1024 * 1024) return@use null; out.write(buf, 0, n) }
                out.toString(Charsets.UTF_8.name())
            }
        } catch (_: Exception) { null }
    }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri -> uri?.let { u -> scope.launch {
        val txt = readText(u)
        if (txt == null) scanError = "Could not read that file (unreadable or over 8 MB)" else { raw = txt.take(SHOWN_CHARS); scan(txt, true) }
    } } }
    LaunchedEffect(pending.value) {
        val i = pending.value ?: return@LaunchedEffect
        if (i.action == Intent.ACTION_SEND || i.action == Intent.ACTION_PROCESS_TEXT) {
            pending.value = null
            tab = 0
            scope.launch {
                val stream = runCatching { @Suppress("DEPRECATION") i.getParcelableExtra<Uri>(Intent.EXTRA_STREAM) }.getOrNull()
                val txt = i.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)?.toString() ?: i.getStringExtra(Intent.EXTRA_TEXT)
                if (stream != null) { val t = readText(stream); if (t == null) scanError = "Could not read the shared file" else { raw = t.take(SHOWN_CHARS); scan(t, true) } }
                else if (!txt.isNullOrBlank()) {
                    val whole = (i.getStringExtra(Intent.EXTRA_SUBJECT)?.let { "$it\n" } ?: "") + txt
                    raw = whole.take(SHOWN_CHARS); scan(whole, whole.contains("\nFrom:") || whole.startsWith("From:") || whole.contains("Received:"))
                }
            }
        }
    }
    Column(Modifier.fillMaxSize()) {
        ToolHeading("Email scanner", FeatureSetup.EMAIL, Modifier.padding(horizontal = 16.dp, vertical = 6.dp))
        TabRow(selectedTabIndex = selected) {
            val tabs = if (inbox) listOf("Check", "Recent", "Inbox") else listOf("Check", "Recent")
            tabs.forEachIndexed { i, label ->
                Tab(selected == i, { tab = i }, text = { Text(label) })
            }
        }
        key(selected) {
            SetupOptions {
                if (lapsed) TextButton(FeatureSetup.EMAIL::open) {
                    Icon(Icons.Outlined.Email, null)
                    Spacer(Modifier.width(8.dp))
                    Text("Reconnect in Email settings")
                }
                when (selected) {
                    0 -> {
                        SectionCard {
                            OutlinedTextField(raw, { raw = it; scan(it, it.contains("\nFrom:") || it.startsWith("From:"), draft = true) },
                                Modifier.fillMaxWidth(), minLines = 3, maxLines = 6, label = { Text("Paste an email") })
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                OutlinedButton({ picker.launch(arrayOf("message/rfc822", "text/plain", "*/*")) }) { Text("Open .eml file") }
                                if (raw.isNotEmpty()) TextButton({ raw = ""; scan("", false) }) { Text("Clear") }
                            }
                            if (scanning) LinearProgressIndicator(Modifier.fillMaxWidth())
                            else if (raw.isBlank()) Text("Checks automatically as you paste.", style = MaterialTheme.typography.bodySmall)
                        }
                        scanError?.let { Text(it, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.error) }
                        report?.let { r ->
                            ScoreBar(r.score, r.severity); Text(r.summary, fontWeight = FontWeight.SemiBold)
                            if (r.from.isNotBlank()) Text("From: ${r.from}", style = MaterialTheme.typography.bodySmall)
                            val p = mailProof
                            if (p != null) ProofView(p) else {
                            r.findings.forEach { Bullet(it, r.severity.color()) }
                            if (r.links.isNotEmpty()) { Text("Links (${r.links.size})", fontWeight = FontWeight.Medium); r.links.take(10).forEach { UrlVerdictView(it, compact = true) } }
                            if (r.attachments.isNotEmpty()) Text("Attachments: " + r.attachments.joinToString(), style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                    1 -> {
                        val recentMail = events.filter { it.kind == EventKind.EMAIL }.take(30)
                        var showOlder by remember { mutableStateOf(false) }
                        recentMail.take(if (showOlder) 30 else 3).forEach { SectionCard { EventRow(it) } }
                        if (recentMail.size > 3) TextButton({ showOlder = !showOlder }) { Text(if (showOlder) "Show fewer" else "Show earlier checks") }
                        if (recentMail.isEmpty()) Text("No recent email checks.")
                    }
                    2 -> AllMailCard(boxes)
                }
            }
        }
    }
}

@Composable
internal fun EmailSetup(pending: MutableState<Intent?>) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    // OAuth state
    var signedIn by remember { mutableStateOf(EmailOAuthManager.accounts(ctx)) }
    val googleConnected = signedIn.any { it.provider == EmailOAuthManager.Provider.GOOGLE }
    val msConnected = signedIn.any { it.provider == EmailOAuthManager.Provider.MICROSOFT }
    var imapTick by remember { mutableIntStateOf(0) }
    val imapConnected = remember(imapTick) { app.vigil.security.email.ImapMail.isConnected(ctx) }
    var stats by remember { mutableStateOf(EmailOAuthManager.getScanStats(ctx)) }
    var oauthBusy by remember { mutableStateOf(false) }
    var oauthMsg by remember { mutableStateOf("") }
    /** The Google account being added, and the one that Google would not let in, which can use an app password instead. */
    var wanted by remember { mutableStateOf<String?>(null) }
    var refused by remember { mutableStateOf("") }

    LaunchedEffect(signedIn, imapTick) {
        if (app.vigil.security.edition.Edition.FULL && Prefs.mailMemory) withContext(Dispatchers.IO) {
            if (app.vigil.security.email.memory.MailSync.ready(ctx)) app.vigil.security.email.memory.MailSync.schedule(ctx)
        }
    }

    val accountChanges by app.vigil.security.email.MailHealth.changes.collectAsState()
    LaunchedEffect(accountChanges) {
        stats = EmailOAuthManager.getScanStats(ctx)
    }
    // Refresh state when returning from OAuth flow
    fun refreshOAuthState() {
        signedIn = EmailOAuthManager.accounts(ctx)
        stats = EmailOAuthManager.getScanStats(ctx)

        // Manage the sync worker based on connected accounts
        if (signedIn.isNotEmpty() || app.vigil.security.email.ImapMail.isConnected(ctx)) {
            EmailSyncWorker.enqueue(ctx)
        } else {
            EmailSyncWorker.cancel(ctx)
        }
    }

    var tab by androidx.compose.runtime.saveable.rememberSaveable { mutableIntStateOf(0) }
    LaunchedEffect(pending.value) {
        val i = pending.value ?: return@LaunchedEffect
        // Handle OAuth callback
        if (i.action == Intent.ACTION_VIEW && i.data?.scheme == "app.vigil.security" && (i.data?.host == "oauth2callback" || i.data?.path == "/oauth2callback")) {
            tab = 0
            oauthBusy = true
            try {
                val result = EmailOAuthManager.handleCallback(ctx, i.data!!)
                if (result != null) { oauthMsg = ""; refreshOAuthState() }
                else oauthMsg = "Outlook sign-in did not finish: " + EmailOAuthManager.lastError.ifBlank { "please try again" }
            } finally {
                oauthBusy = false
                if (pending.value === i) pending.value = null
            }
        }
    }
    suspend fun finishGoogle(o: app.vigil.security.email.GoogleMailAuth.Outcome) {
        when (o) {
            is app.vigil.security.email.GoogleMailAuth.Outcome.Token -> {
                if (EmailOAuthManager.saveGoogleAccess(ctx, o.accessToken, wanted)) { oauthMsg = ""; refused = ""; refreshOAuthState() }
                else { oauthMsg = "Gmail sign-in did not finish: " + EmailOAuthManager.lastError.ifBlank { "could not read your Gmail address" }; refused = wanted.orEmpty() }
            }
            is app.vigil.security.email.GoogleMailAuth.Outcome.Failed -> { oauthMsg = "Gmail sign-in did not finish: " + o.message; refused = wanted.orEmpty() }
            is app.vigil.security.email.GoogleMailAuth.Outcome.NeedsUser -> oauthMsg = "Gmail sign-in did not finish: Google asked again for permission"
        }
    }
    val googleConsent = rememberLauncherForActivityResult(ActivityResultContracts.StartIntentSenderForResult()) { res ->
        scope.launch {
            // Backed out, or Google blocked the account. While Google reviews Vigil's Gmail access (Gmail is a "restricted"
            // scope), only the accounts on the project's test list can grant it; any other account sees "Access blocked".
            if (res.resultCode != android.app.Activity.RESULT_OK) {
                oauthMsg = "Gmail wasn't connected. If Google said \"Access blocked\", it only lets approved test accounts in this way for now. " +
                    "An app password works for every Gmail, as many as you have: use the form just below."
                refused = wanted.orEmpty()
            }
            else finishGoogle(app.vigil.security.email.GoogleMailAuth.fromIntent(ctx, res.data))
            oauthBusy = false
        }
    }
    fun connectGoogle(email: String?) {
        oauthBusy = true; oauthMsg = ""; wanted = email
        scope.launch {
            when (val o = app.vigil.security.email.GoogleMailAuth.authorize(ctx, email)) {
                is app.vigil.security.email.GoogleMailAuth.Outcome.NeedsUser -> runCatching {
                    googleConsent.launch(androidx.activity.result.IntentSenderRequest.Builder(o.pendingIntent.intentSender).build())
                }.onFailure { oauthBusy = false; oauthMsg = "Could not open Google sign-in: ${it.message}" }
                else -> { finishGoogle(o); oauthBusy = false }
            }
        }
    }
    // Android's own account list, so a second and third Gmail can be chosen.
    val chooseGoogle = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        app.vigil.security.email.GoogleMailAuth.chosen(res.data)?.let { connectGoogle(it) }
    }
    Column(Modifier.fillMaxSize()) {
        val tabs = if (app.vigil.security.edition.Edition.FULL) listOf("Accounts", "Screening", "Privacy") else listOf("Accounts", "Screening")
        TabRow(selectedTabIndex = tab) {
            tabs.forEachIndexed { i, label ->
                Tab(tab == i, { tab = i }, text = { Text(label) })
            }
        }
        key(tab) { SetupOptions {
            when (tab) {
                0 -> SectionCard("Connected accounts") {
                    val boxes = signedIn.size + remember(imapTick) { app.vigil.security.email.ImapMail.accounts(ctx).size }
                    if (boxes > 0) Text("Automatic checks cover new mail from the last 24 hours, starting when you connect.", style = MaterialTheme.typography.bodySmall)
                    for (a in signedIn) Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(if (a.provider == EmailOAuthManager.Provider.GOOGLE) "Google" else "Microsoft", fontWeight = FontWeight.Medium)
                            androidx.compose.material3.Text(a.email.ifBlank { app.vigil.security.i18n.tr("Connected") }, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            MailboxCoverage(a.provider.name.lowercase(), a.email)
                        }
                        TextButton(onClick = {
                            scope.launch {
                                val removed = withContext(Dispatchers.IO) {
                                    EmailOAuthManager.disconnect(ctx, a.provider, a.email).also {
                                        if (it) app.vigil.security.email.memory.MailSync.forget(ctx, a.email)
                                    }
                                }
                                if (removed) {
                                    oauthMsg = ""
                                    refreshOAuthState()
                                } else oauthMsg = "Could not disconnect this mailbox. Please try again."
                            }
                        }) {
                            Icon(Icons.Outlined.LinkOff, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Disconnect")
                        }
                    }
                    OutlinedButton(
                        onClick = {
                            // Android's own Google account sheet; read-only Gmail access, no password typed into Vigil.
                            runCatching { chooseGoogle.launch(app.vigil.security.email.GoogleMailAuth.chooser()) }.onFailure { connectGoogle(null) }
                        },
                        modifier = Modifier.fillMaxWidth(), enabled = !oauthBusy,
                    ) {
                        Icon(Icons.Outlined.Email, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(if (oauthBusy) "Connecting..." else if (googleConnected) "Add another Gmail" else "Connect Gmail (read-only)")
                    }
                    OutlinedButton(
                        onClick = {
                            EmailOAuthManager.bind(ctx); oauthMsg = ""
                            val intent = EmailOAuthManager.buildAuthIntent(EmailOAuthManager.Provider.MICROSOFT)
                            if (!ctx.safeStart(intent)) oauthMsg = "No browser available to sign in"
                        },
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !oauthBusy && EmailOAuthManager.isConfigured(EmailOAuthManager.Provider.MICROSOFT),
                    ) {
                        Icon(Icons.Outlined.Email, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(if (msConnected) "Add another Outlook" else "Connect Outlook (read-only)")
                    }
                    if (!EmailOAuthManager.isConfigured(EmailOAuthManager.Provider.MICROSOFT))
                        Text("Outlook sign-in is unavailable on this build.", style = MaterialTheme.typography.bodySmall)
                    // Any other mailbox (Yahoo, iCloud, AOL, work mail, or Gmail without Google sign-in): IMAP with an app password.
                    Spacer(Modifier.height(8.dp))
                    ImapConnectCard(offer = refused, onChanged = {
                        imapTick++
                        // Start or stop background mail checks as soon as a mailbox is added or removed.
                        if (googleConnected || msConnected || app.vigil.security.email.ImapMail.isConnected(ctx)) EmailSyncWorker.enqueue(ctx) else EmailSyncWorker.cancel(ctx)
                    })
                    Spacer(Modifier.height(4.dp))
                    Text("Read-only: ShieldLark can read new mail to check it for scams. It cannot send, delete, move or change anything, and you can disconnect any time.",
                        style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    if (oauthMsg.isNotBlank()) Text(oauthMsg, modifier = Modifier.announced(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                    // Scan stats
                    if (googleConnected || msConnected || imapConnected) {
                        Spacer(Modifier.height(8.dp))
                        HorizontalDivider()
                        Spacer(Modifier.height(8.dp))
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Text("${stats.scanned}", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                                Text("Scanned", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Text(
                                    "${stats.threats}",
                                    style = MaterialTheme.typography.titleLarge,
                                    fontWeight = FontWeight.Bold,
                                    color = if (stats.threats > 0) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface
                                )
                                Text("Threats", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }

                    if (oauthBusy) {
                        Spacer(Modifier.height(8.dp))
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                            Text("Connecting...", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
                1 -> {
                    SectionCard("Email checks") { OpenEmailScanCard() }
                    SectionCard("Attachments") { MailAttachmentSettings() }
                    SectionCard("Screen watching") { ScreenWatchCard() }
                }
                2 -> MailPrivacySettings()
            }
        } }
    }
}


// ---------------- Feature 2: Voice-clone scams ----------------
/**
 * Voice-clone scams. Vigil used to score voices with a model trained on simulated numbers, not real recordings, so its
 * "AI voice" percentages were not reliable in either direction. It now does only what can be proven: the carrier's
 * caller-ID verdict and known scam numbers on every call, plus the checks that beat a cloned voice.
 */
@Composable
fun DeepfakeScreen() {
    val events = app.vigil.security.ui.screens.currentActivity()
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        ToolHeading("Voice-clone scams", FeatureSetup.CALLS)
        SectionCard { VoiceCheckControls() }
        SectionCard("When a familiar voice asks for money or codes") {
            Bullet("Hang up and call them back on the number you have saved.")
            Bullet("Ask for your family safe word: a word you agreed on in person, never by text.")
            Bullet("A recording or video call can be imitated. Check the request independently.")
            Bullet("Never send money, codes or gift cards because a voice told you to, even a familiar one.")
        }
        val history = events.filter { it.kind == EventKind.DEEPFAKE || (it.kind == EventKind.CALL && ("impersonation" in it.tags || it.detail.contains("carrier says", ignoreCase = true))) }.take(20)
        if (history.isNotEmpty()) {
            Text("History", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            history.forEach { SectionCard { EventRow(it) } }
        }
    }
}

/** Records [seconds] of 16 kHz mono from the mic (used only for the manual test). */
fun recordMic(seconds: Int): FloatArray? {
    val sr = VoiceFeaturizer.SR
    val min = AudioRecord.getMinBufferSize(sr, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT)
    val rec = runCatching { AudioRecord(MediaRecorder.AudioSource.MIC, sr, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT, maxOf(min, sr)) }.getOrNull() ?: return null
    if (rec.state != AudioRecord.STATE_INITIALIZED) return null
    val total = sr * seconds; val buf = ShortArray(total); var got = 0
    rec.startRecording()
    while (got < total) { val r = rec.read(buf, got, total - got); if (r <= 0) break; got += r }
    rec.stop(); rec.release()
    return FloatArray(got) { buf[it] / 32768f }
}

/** Decodes any audio/video file with MediaCodec to 16 kHz mono float PCM (first 60 s). */
fun decodeToPcm16k(ctx: android.content.Context, uri: Uri): FloatArray? {
    val ex = MediaExtractor(); ex.setDataSource(ctx, uri, null)
    var track = -1; var fmt: MediaFormat? = null
    for (i in 0 until ex.trackCount) { val f = ex.getTrackFormat(i); if (f.getString(MediaFormat.KEY_MIME)?.startsWith("audio/") == true) { track = i; fmt = f; break } }
    if (track < 0 || fmt == null) return null
    ex.selectTrack(track)
    val codec = MediaCodec.createDecoderByType(fmt.getString(MediaFormat.KEY_MIME)!!); codec.configure(fmt, null, null, 0); codec.start()
    val out = ByteArrayOutputStream(); val info = MediaCodec.BufferInfo(); var eos = false
    var sr = fmt.getInteger(MediaFormat.KEY_SAMPLE_RATE); var ch = fmt.getInteger(MediaFormat.KEY_CHANNEL_COUNT)
    val maxBytes = 60 * 48000 * 2 * 2
    while (!eos && out.size() < maxBytes) {
        val inIdx = codec.dequeueInputBuffer(10_000)
        if (inIdx >= 0) { val ib = codec.getInputBuffer(inIdx)!!; val n = ex.readSampleData(ib, 0)
            if (n < 0) codec.queueInputBuffer(inIdx, 0, 0, 0, MediaCodec.BUFFER_FLAG_END_OF_STREAM) else { codec.queueInputBuffer(inIdx, 0, n, ex.sampleTime, 0); ex.advance() } }
        val outIdx = codec.dequeueOutputBuffer(info, 10_000)
        if (outIdx >= 0) { val ob = codec.getOutputBuffer(outIdx)!!; val b = ByteArray(info.size); ob.get(b); out.write(b); codec.releaseOutputBuffer(outIdx, false); if (info.flags and MediaCodec.BUFFER_FLAG_END_OF_STREAM != 0) eos = true }
        else if (outIdx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) { val f = codec.outputFormat; sr = f.getInteger(MediaFormat.KEY_SAMPLE_RATE); ch = f.getInteger(MediaFormat.KEY_CHANNEL_COUNT) }
    }
    codec.stop(); codec.release(); ex.release()
    val bb = ByteBuffer.wrap(out.toByteArray()).order(ByteOrder.LITTLE_ENDIAN)
    val frames = bb.remaining() / 2 / ch
    val mono = FloatArray(frames) { var s = 0f; repeat(ch) { s += bb.short / 32768f }; s / ch }
    if (sr == 16000) return mono
    val ratio = sr / 16000.0; val n = (frames / ratio).toInt()
    return FloatArray(n) { i -> val p = i * ratio; val i0 = p.toInt().coerceAtMost(frames - 1); val i1 = (i0 + 1).coerceAtMost(frames - 1); val t = (p - i0).toFloat(); mono[i0] * (1 - t) + mono[i1] * t }
}

internal const val SIGN_IN_ENDED = "The sign-in has ended. New mail here is not being checked. Connect this mailbox again."
private const val ANYONES_PLACE = "ShieldLark cannot trust this address. It is not a full site address, or it is a place where anyone can put a page. Enter the full address of your own site."
