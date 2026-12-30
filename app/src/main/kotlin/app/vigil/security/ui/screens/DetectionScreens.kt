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
    var numError by remember { mutableStateOf<String?>(null) }
    var number by remember { mutableStateOf("") }
    var numVerdict by remember { mutableStateOf<app.vigil.security.screening.NumberVerdict?>(null) }
    var blocked by remember { mutableStateOf(NumberIntel.blocklist().toList().sorted()) }
    val gate = app.vigil.security.guardian.rememberProtectionGate()
    var callOn by remember { mutableStateOf(Prefs.callScreening) }; var smsOn by remember { mutableStateOf(Prefs.smsScreening) }
    var notifOn by remember { mutableStateOf(Prefs.notifScreening) }; var reject by remember { mutableStateOf(Prefs.autoRejectHighRisk) }
    val list = events.filter { it.kind == EventKind.CALL || it.kind == EventKind.SMS || it.kind == EventKind.MESSAGE }

    // What is REALLY running right now (re-read after returning from system settings)
    val roleHeld = remember(tick) { ctx.hasScreeningRole() }
    val smsPerm = remember(tick) { ctx.hasPerm(Manifest.permission.RECEIVE_SMS) }
    val listenerOn = remember(tick) { runCatching { OverlayGuard.isNotificationListenerEnabled(ctx) }.getOrDefault(false) }
    val contactsPerm = remember(tick) { ctx.hasPerm(Manifest.permission.READ_CONTACTS) }
    val callLogPerm = remember(tick) { ctx.hasPerm(Manifest.permission.READ_CALL_LOG) }
    val perms = app.vigil.security.ui.rememberPermissionAsk { tick++ }
    val people = app.vigil.security.ui.rememberPermissionAsk { tick++ }
    val roleLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { tick++ }

    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item { Text("Calls & texts", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold) }
        item {
            SectionCard("Screen watching") { ScreenWatchCard() }
            SectionCard("Real-time screening") {
                ToggleRow("Screen incoming calls", callOn, "callScreening") { gate.change(app.vigil.security.guardian.GateItem.CALLS, it) { v -> callOn = v; Prefs.callScreening = v } }
                ToggleRow("Auto-reject critical-risk calls", reject) { reject = it; Prefs.autoRejectHighRisk = it }
                ToggleRow("Screen SMS on arrival", smsOn, "smsScreening") { gate.change(app.vigil.security.guardian.GateItem.TEXTS, it) { v -> smsOn = v; Prefs.smsScreening = v } }
                ToggleRow(if (Licensing.has(Licensing.Feature.NOTIFICATION_GUARD)) "Screen chat & email notifications" else "Screen texting app notifications (Premium adds chat apps and email)", notifOn, "notifScreening") { gate.change(app.vigil.security.guardian.GateItem.CHATS, it) { v -> notifOn = v; Prefs.notifScreening = v } }
                if (callOn && !roleHeld) StatusAction("Call screening is switched on, but Vigil is not your call screening app, so calls are NOT being screened.", "Set as call screening app") {
                    val roleIntent = runCatching { ctx.getSystemService(RoleManager::class.java).createRequestRoleIntent(RoleManager.ROLE_CALL_SCREENING) }.getOrNull()
                    if (roleIntent != null) { try { roleLauncher.launch(roleIntent) } catch (_: Exception) { ctx.safeStart(Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS)) } }
                    else ctx.safeStart(Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS))
                }
                if (smsOn && !smsPerm) StatusAction("SMS permission is missing, so texts are NOT being screened.", "Grant SMS permission") {
                    if (app.vigil.security.edition.Edition.FULL) perms.ask(Manifest.permission.RECEIVE_SMS, Manifest.permission.READ_SMS) else perms.ask(Manifest.permission.RECEIVE_SMS)
                }
                if (smsOn && !smsPerm && perms.blocked) app.vigil.security.ui.PermissionBlocked("SMS")
                if (notifOn && !listenerOn) StatusAction("Notification access is off, so chat and email notifications are NOT being screened.", "Open notification access") {
                    ctx.safeStart(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
                }
                if (callOn && roleHeld && smsOn && smsPerm && notifOn && listenerOn) Text("All three screens are active.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
                val aiWhere = app.vigil.security.ai.AiScamCheck.engineLabel(ctx)
                if (Licensing.has(Licensing.Feature.AI_CHECK) && Prefs.aiScamCheck && !app.vigil.security.ai.LocalLlm.canJudge(ctx))
                    StatusAction("Vigil's AI is not reading your messages on this phone yet. The Fast model can only chat: screening needs Smart or Max.", "Get Smart or Max") {
                        app.vigil.security.ui.EventNav.request.value = "assistant"
                    }
                Text(
                    when {
                        !Licensing.has(Licensing.Feature.AI_CHECK) -> "Every paid plan adds Vigil's AI, which reads messages the rules don't flag when they mention money, a link, a number or a request, however they're worded."
                        !Prefs.aiScamCheck || aiWhere.isBlank() -> "Vigil's AI check is off: turn on AI scam check in Settings so it reads messages the rules don't flag."
                        else -> "Vigil's AI (runs $aiWhere) reads what the rules don't flag: texts, chats, emails, messages you open, pictures you check, documents and web pages on sites Vigil doesn't know. Up to ${app.vigil.security.ai.AiScamCheck.dailyCap(ctx)} reads a day."
                    },
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        item {
            SectionCard("Check something by hand (optional)") {
                OutlinedTextField(text, { text = it }, Modifier.fillMaxWidth(), minLines = 3, placeholder = { Text("Paste a text, chat message or call transcript…") })
                Button(onClick = { scope.launch {
                    textBusy = true; textError = null; aiRead = null; textProof = null
                    val msg = text
                    val res = withContext(Dispatchers.Default) { runCatching { ScamAnalyzer.analyze(ctx, msg) } }
                    textBusy = false
                    val v = res.getOrNull()
                    verdict = v
                    if (v != null) textProof = withContext(Dispatchers.Default) { runCatching { app.vigil.security.proof.Proofs.message(ctx, msg, v) }.getOrNull() }
                    if (v == null) {
                        textError = "Could not check this text: ${res.exceptionOrNull()?.message ?: "unknown error"}"
                        res.exceptionOrNull()?.let { CrashReporter.recordCaught("ScreeningScreen.analyse", it) }
                    } else withContext(Dispatchers.IO) { runCatching { EventLog.add(EventKind.MESSAGE, v.severity, "Message checked manually: ${v.summary}", v.patterns.joinToString("\n") { it.label }, "", v.score, v.patterns.map { it.label }) } }
                    // Vigil's AI reads it too: it understands wording the rules were never given.
                    if (v != null && app.vigil.security.ai.AiScamCheck.available(ctx)) {
                        aiBusy = true
                        val r = withContext(Dispatchers.IO) { runCatching { app.vigil.security.ai.AiScamCheck.ask(ctx, msg, "message", false) }.getOrNull() }
                        aiBusy = false
                        aiRead = when {
                            r == null -> AiOutcome.NONE to "Vigil's AI couldn't read it right now (offline, or today's AI checks are used up)."
                            else -> {
                                val d = app.vigil.security.ml.ScamJudge.decide(r.verdict, msg, false)
                                val where = app.vigil.security.ai.AiScamCheck.place(r.engine)
                                when {
                                    d.outcome == AiOutcome.ALERT -> AiOutcome.ALERT to "Scam (AI read $where). ${d.evidence}"
                                    d.outcome == AiOutcome.CHECK -> AiOutcome.CHECK to "Be careful (AI read $where). ${d.evidence}"
                                    r.unread -> AiOutcome.NONE to tr(app.vigil.security.ai.AiScamCheck.PART)
                                    r.verdict.label == "safe" -> AiOutcome.NONE to "Vigil's AI ($where) found nothing that looks like a scam. That is not proof that it is safe."
                                    else -> AiOutcome.NONE to "Vigil's AI ($where) had doubts but couldn't point to them in the message, so Vigil doesn't count them."
                                }
                            }
                        }
                    }
                } }, enabled = text.isNotBlank() && !textBusy && !aiBusy) { Text(if (textBusy) "Checking…" else if (aiBusy) "Vigil's AI is reading…" else "Check message") }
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
                        !Licensing.has(Licensing.Feature.AI_CHECK) -> "Vigil's AI read is part of every paid plan."
                        !Prefs.aiScamCheck -> "Turn on AI scam check in Settings to have Vigil's AI read messages too."
                        else -> "To have Vigil's AI read messages, turn on the server backup in Settings or install the on-device AI in Ask Vigil."
                    }, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        item {
            SectionCard("Check a phone number or sender name") {
                Text(
                    "Numbers: wangiri/premium seeds, blocklists, burst patterns. Names: IRS, banks, Apple, PayPal, delivery brands, and other common impersonations.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(number, { number = it }, Modifier.fillMaxWidth(), singleLine = true, placeholder = { Text("+1876… or IRS / PayPal Support") })
                Button(onClick = { scope.launch {
                    numError = null
                    val res = withContext(Dispatchers.IO) {
                        runCatching {
                            val n = NumberIntel.assess(ctx, number)
                            val name = app.vigil.security.screening.NameAndSpamDetector.assessName(number)
                            if (name.score > n.score || name.isLikelyScamName) {
                                n.copy(
                                    severity = maxOf(n.severity, name.severity),
                                    score = maxOf(n.score, name.score),
                                    reasons = (n.reasons + name.reasons).distinct()
                                )
                            } else n
                        }
                    }
                    numVerdict = res.getOrNull()
                    if (numVerdict == null) numError = "Could not assess: ${res.exceptionOrNull()?.message ?: "unknown error"}"
                } }, enabled = number.isNotBlank()) { Text("Assess") }
                numError?.let { Text(it, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
                if (!contactsPerm || !callLogPerm) {
                    Text("Contacts / call-log permission is not granted, so saved-contact and recent-call checks are skipped.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    if (people.blocked) app.vigil.security.ui.PermissionBlocked("Contacts and Call logs")
                    else OutlinedButton({ people.ask(Manifest.permission.READ_CONTACTS, Manifest.permission.READ_CALL_LOG) }) { Text("Grant access") }
                }
                numVerdict?.let { v -> ScoreBar(v.score, v.severity); v.reasons.forEach { Bullet(it) }
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        OutlinedButton({ NumberIntel.block(v.number); blocked = NumberIntel.blocklist().toList().sorted(); scope.launch { numVerdict = withContext(Dispatchers.IO) { runCatching { NumberIntel.assess(ctx, v.number) }.getOrNull() } } }) { Text("Block") }
                        OutlinedButton({ NumberIntel.unblock(v.number); blocked = NumberIntel.blocklist().toList().sorted(); scope.launch { numVerdict = withContext(Dispatchers.IO) { runCatching { NumberIntel.assess(ctx, v.number) }.getOrNull() } } }) { Text("Unblock") }
                    } }
            }
        }
        if (blocked.isNotEmpty()) item {
            SectionCard("Your block list") {
                blocked.forEach { n ->
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text(n, Modifier.weight(1f))
                        TextButton({ NumberIntel.unblock(n); blocked = NumberIntel.blocklist().toList().sorted() }) { Text("Unblock") }
                    }
                }
            }
        }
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
    var trusted by remember { mutableStateOf(app.vigil.security.ml.TrustedSites.all()) }
    var trustInput by remember { mutableStateOf("") }
    var trustNote by remember { mutableStateOf("") }
    /** Analysis runs off the main thread and can never take the app down: any failure becomes a visible message. */
    suspend fun check(raw: String, label: String) {
        busy = true; checkError = null
        val res = withContext(Dispatchers.Default) { runCatching { UrlAnalyzer.analyze(ctx, raw) } }
        var v = res.getOrNull()
        onlineNote = null
        if (v != null && Prefs.onlineLinkCheck && Licensing.has(Licensing.Feature.LIVE_LINKS)) {
            // Online check: reported as phishing/malware anywhere? a copy of a famous site? Failure never blocks the offline verdict.
            // The server judges the site in the address it is given, so the link itself is asked about first, and then the
            // address inside it when that is the one Vigil worries about. The answers can only add to each other.
            var allClean = true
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
                if (verdictStr != "clean") allClean = false
                if (verdictStr == "malicious") {
                    v = v!!.copy(score = 1f, severity = Severity.CRITICAL, reasons = listOf("Reported as phishing/malware by: ${sources.joinToString(", ")}") + v!!.reasons)
                } else if (look != null && target != null && !trustedSite) {
                    val sev = if (strong) Severity.HIGH else Severity.MEDIUM
                    if (sev > v!!.severity) v = v!!.copy(score = maxOf(v!!.score, if (strong) 0.9f else 0.55f), severity = sev, reasons = listOf("Looks like a copy of $target: $kind") + v!!.reasons)
                    else v = v!!.copy(reasons = listOf("Looks like a copy of $target: $kind") + v!!.reasons)
                } else if (verdictStr == "clean" && allClean) {
                    onlineNote = "Online check: not reported on the threat lists and not a copy of a well-known site."
                }
            }.onFailure { allClean = false; onlineNote = "Online check unavailable (${it.message?.take(80)}); showing the offline result only." }
            }
            if (!allClean) onlineNote = onlineNote?.takeUnless { it.startsWith("Online check: not reported") }
        }
        busy = false
        verdict = v
        if (v == null) {
            checkError = "Could not check this link: ${res.exceptionOrNull()?.message ?: "unknown error"}"
            res.exceptionOrNull()?.let { CrashReporter.recordCaught("LinksScreen.check", it) }
        } else withContext(Dispatchers.IO) { runCatching { val e = EventLog.add(EventKind.LINK, v.severity, "$label: ${v.displayHost}", v.reasons.joinToString("\n"), v.host, v.score, v.reasons); app.vigil.security.proof.ProofStore.keep(ctx, e) { app.vigil.security.proof.Proofs.site(v) } } }
    }
    val scope = rememberCoroutineScope()
    LaunchedEffect(pending.value) {
        val i = pending.value ?: return@LaunchedEffect
        if (i.action == Intent.ACTION_VIEW && i.data != null) {
            url = i.data.toString(); fromIntent = true; pending.value = null
            check(url, "Link opened via Vigil")
        }
    }
    var tick by remember { mutableIntStateOf(0) }
    rememberOnResume { tick++ }
    val isDefault = remember(tick) { runCatching { ctx.packageManager.resolveActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com")), 0)?.activityInfo?.packageName == ctx.packageName }.getOrDefault(false) }
    val browserRoleLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { tick++ }
    // The web filter never blocks a trusted site as dangerous, so trusting one is the parent's choice.
    val lock = app.vigil.security.parental.rememberParentalLock()
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Link safety checker", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        SectionCard {
            OutlinedTextField(url, { url = it }, Modifier.fillMaxWidth(), singleLine = true, placeholder = { Text("https://…") })
            Button(onClick = { scope.launch { check(url, "Link checked manually") } }, enabled = url.isNotBlank() && !busy) { Text(if (busy) "Checking…" else "Check link") }
            checkError?.let { Text(it, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
            verdict?.let { v ->
                UrlVerdictView(v)
                if (!v.safe) ProofView(remember(v) { app.vigil.security.proof.Proofs.site(v) })
                onlineNote?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                if (!v.safe && !app.vigil.security.ml.TrustedSites.matches(v.host)) {
                    OutlinedButton(onClick = { lock.run("trust a site") { if (app.vigil.security.ml.TrustedSites.add(v.host) == null) checkError = ANYONES_PLACE
                        else { trusted = app.vigil.security.ml.TrustedSites.all(); scope.launch { check(url, "Link checked manually") } } } }) { Text("This is my site - trust ${v.host.removePrefix("www.")}") }
                }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Button(onClick = { openInRealBrowser(ctx, v.url) }, colors = if (v.safe) ButtonDefaults.buttonColors() else ButtonDefaults.buttonColors(containerColor = v.severity.color())) { Text(if (v.safe) "Open in browser" else "Open anyway (not recommended)") }
                    if (fromIntent) OutlinedButton(onClick = { (ctx as? android.app.Activity)?.finish() }) { Text("Don't open") }
                }
            }
        }
        SectionCard("Online check") {
            if (Licensing.has(Licensing.Feature.LIVE_LINKS)) ToggleRow("Also check links online (threat lists + look-alike detection)", onlineOn) { onlineOn = it; Prefs.onlineLinkCheck = it }
            else Text("Premium adds live phishing lists and online look-alike checks. The checks above run on your phone.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text("The check on this phone always runs first. With this on, the site and page address of each link you check or open through Vigil also go to Vigil's server. The part after ? or # is left out, because it can hold a sign-in code. The server compares the address with phishing lists and, where that is set up, asks Google Safe Browsing.", style = MaterialTheme.typography.bodySmall)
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
        SectionCard("Make every link pass through Vigil") {
            Text("Set Vigil as your default browser handler: each tapped link is checked on this phone first, and online too if the online check above is on, then handed to your real browser.", style = MaterialTheme.typography.bodySmall)
            OutlinedButton(onClick = {
                val roleIntent = runCatching { ctx.getSystemService(RoleManager::class.java).takeIf { it.isRoleAvailable(RoleManager.ROLE_BROWSER) }?.createRequestRoleIntent(RoleManager.ROLE_BROWSER) }.getOrNull()
                if (roleIntent != null) { try { browserRoleLauncher.launch(roleIntent) } catch (_: Exception) { ctx.safeStart(Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS), Intent(Settings.ACTION_SETTINGS)) } }
                else ctx.safeStart(Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS), Intent(Settings.ACTION_SETTINGS))
            }) { Text(if (isDefault) "Active ✓ (change)" else "Set as default link handler") }
        }
        Text("Recent link checks", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        events.filter { it.kind == EventKind.LINK }.take(30).forEach { SectionCard { EventRow(it) } }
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

    var scanError by remember { mutableStateOf<String?>(null) }
    var mailProof by remember { mutableStateOf<app.vigil.security.proof.CaseFile?>(null) }
    fun scan(r: String, eml: Boolean) { scope.launch {
        scanError = null
        val rep = withContext(Dispatchers.Default) { try { if (eml) EmailScanner.scanEml(ctx, r) else EmailScanner.scanRaw(ctx, r.lineSequence().firstOrNull()?.take(80) ?: "", "", r) } catch (e: Exception) { null } }
        report = rep
        mailProof = rep?.let { r1 -> withContext(Dispatchers.Default) { runCatching { app.vigil.security.proof.Proofs.mail(ctx, r1) }.getOrNull() } }
        if (rep == null) scanError = "Could not scan this message"
        else withContext(Dispatchers.IO) { runCatching { EventLog.add(EventKind.EMAIL, rep.severity, "Email scanned: ${rep.summary}", rep.findings.joinToString("\n"), rep.from, rep.score, rep.eventTags) } } } }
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
        // Handle OAuth callback
        if (i.action == Intent.ACTION_VIEW && i.data?.scheme == "app.vigil.security" && (i.data?.host == "oauth2callback" || i.data?.path == "/oauth2callback")) {
            pending.value = null
            oauthBusy = true
            val result = EmailOAuthManager.handleCallback(ctx, i.data!!)
            oauthBusy = false
            if (result != null) { oauthMsg = ""; refreshOAuthState() }
            else oauthMsg = "Outlook sign-in did not finish: " + EmailOAuthManager.lastError.ifBlank { "please try again" }
            return@LaunchedEffect
        }
        if (i.action == Intent.ACTION_SEND || i.action == Intent.ACTION_PROCESS_TEXT) {
            pending.value = null
            val stream = runCatching { @Suppress("DEPRECATION") i.getParcelableExtra<Uri>(Intent.EXTRA_STREAM) }.getOrNull()
            val txt = i.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)?.toString() ?: i.getStringExtra(Intent.EXTRA_TEXT)
            if (stream != null) { val t = readText(stream); if (t == null) scanError = "Could not read the shared file" else { raw = t.take(SHOWN_CHARS); scan(t, true) } }
            else if (!txt.isNullOrBlank()) {
                val whole = (i.getStringExtra(Intent.EXTRA_SUBJECT)?.let { "$it\n" } ?: "") + txt
                raw = whole.take(SHOWN_CHARS); scan(whole, whole.contains("\nFrom:") || whole.startsWith("From:") || whole.contains("Received:"))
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
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Email scanner", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)

        // --- Connected accounts section ---
        SectionCard("Connected accounts") {
            Text(
                "Connect every mailbox you have: several Gmail, Outlook, Yahoo, iCloud or work accounts. Vigil checks new mail for scams and can answer questions from all of them. " +
                    "It reads them directly from your mail provider, on this phone.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(Modifier.height(8.dp))

            val boxes = signedIn.size + remember(imapTick) { app.vigil.security.email.ImapMail.accounts(ctx).size }
            if (boxes > 1) Text("$boxes mailboxes connected. All of them are checked.", fontWeight = FontWeight.Medium)
            for (a in signedIn) Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(if (a.provider == EmailOAuthManager.Provider.GOOGLE) "Google" else "Microsoft", fontWeight = FontWeight.Medium)
                    androidx.compose.material3.Text(a.email.ifBlank { app.vigil.security.i18n.tr("Connected") }, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    if (remember(signedIn, stats) { app.vigil.security.email.MailSignIn.isLapsed(ctx, a.email) }) Text(SIGN_IN_ENDED, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                }
                TextButton(onClick = {
                    EmailOAuthManager.disconnect(ctx, a.provider, a.email)
                    refreshOAuthState()
                    scope.launch(Dispatchers.IO) { app.vigil.security.email.memory.MailStore.get(ctx).forget(a.email) }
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
                Text("Not configured: this build has no Microsoft OAuth client ID, so Outlook sign-in is unavailable. Paste or share a message below instead.", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)

            // Any other mailbox (Yahoo, iCloud, AOL, work mail, or Gmail without Google sign-in): IMAP with an app password.
            Spacer(Modifier.height(8.dp))
            ImapConnectCard(offer = refused, onChanged = {
                imapTick++
                // Start or stop background mail checks as soon as a mailbox is added or removed.
                if (googleConnected || msConnected || app.vigil.security.email.ImapMail.isConnected(ctx)) EmailSyncWorker.enqueue(ctx) else EmailSyncWorker.cancel(ctx)
            })
            Spacer(Modifier.height(4.dp))
            Text("Read-only: Vigil can read new mail to check it for scams. It cannot send, delete, move or change anything, and you can disconnect any time.",
                style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (oauthMsg.isNotBlank()) Text(oauthMsg, modifier = Modifier.announced(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
            Spacer(Modifier.height(8.dp))
            OpenEmailScanCard()
            Spacer(Modifier.height(8.dp))
            ScreenWatchCard()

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

        if (app.vigil.security.edition.Edition.FULL) AllMailCard(signedIn to imapTick)

        // --- Existing manual section ---
        SectionCard("How it connects to your mail app") {
            Bullet("Automatic: enable notification access and new-mail notifications are screened as they arrive, by Vigil's rules and then Vigil's AI.")
            Bullet("Automatic: with the accessibility service on, links visible on screen in Gmail/Outlook/etc. are checked.")
            Bullet("Manual: in any mail app choose Share → Vigil, or open a .eml file here. Headers (SPF/DKIM/DMARC, Reply-To, Return-Path) are checked when present.")
        }
        SectionCard {
            OutlinedTextField(raw, { raw = it }, Modifier.fillMaxWidth(), minLines = 4, placeholder = { Text("Paste the email (raw source with headers works best)…") })
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Button(onClick = { scan(raw, raw.contains("\nFrom:") || raw.startsWith("From:")) }, enabled = raw.isNotBlank()) { Text("Scan") }
                OutlinedButton(onClick = { picker.launch(arrayOf("message/rfc822", "text/plain", "*/*")) }) { Text("Open .eml file") }
            }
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
        scanError?.let { Text(it, modifier = Modifier.announced(), color = MaterialTheme.colorScheme.error) }
        Text("Recently scanned", modifier = Modifier.asHeading(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        events.filter { it.kind == EventKind.EMAIL }.take(30).forEach { SectionCard { EventRow(it) } }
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
    val ctx = LocalContext.current
    val events = app.vigil.security.ui.screens.currentActivity()
    // Re-read when the person comes back from Android's settings, so the status is never stale.
    var tick by remember { mutableIntStateOf(0) }
    rememberOnResume { tick++ }
    val screeningRole = remember(tick) { runCatching { ctx.getSystemService(android.app.role.RoleManager::class.java).isRoleHeld(android.app.role.RoleManager.ROLE_CALL_SCREENING) }.getOrDefault(false) }
    val roleLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { tick++ }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Voice-clone scams", modifier = Modifier.asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        SectionCard { VoiceCheckControls() }
        SectionCard("When call screening is enabled") {
            Bullet("Vigil checks available carrier verification signals and known scam numbers.")
            if (Prefs.callScreening && screeningRole) Text("✓ On: every call gets these checks.", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold)
            else {
                Text(if (!Prefs.callScreening) "Off: call screening is turned off, so calls aren't checked."
                     else "Not running yet: Android hasn't made Vigil your caller ID & spam app, so calls aren't checked.",
                    style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.error)
                Button({
                    Prefs.callScreening = true
                    val ri = if (screeningRole) null else runCatching { ctx.getSystemService(android.app.role.RoleManager::class.java).createRequestRoleIntent(android.app.role.RoleManager.ROLE_CALL_SCREENING) }.getOrNull()
                    if (ri != null) roleLauncher.launch(ri) else tick++
                }, shape = androidx.compose.foundation.shape.RoundedCornerShape(14.dp)) { Text("Turn on call checks") }
            }
        }
        SectionCard("When a familiar voice asks for money or codes") {
            Bullet("Hang up and call them back on the number you have saved.")
            Bullet("Ask for your family safe word: a word you agreed on in person, never by text.")
            Bullet("Ask for a live check: in Deepfake Shield → Proof of Humanity they record a short video saying a random phrase, and Vigil signs it.")
            Bullet("Never send money, codes or gift cards because a voice told you to, even a familiar one.")
        }
        val history = events.filter { it.kind == EventKind.DEEPFAKE || (it.kind == EventKind.CALL && it.detail.contains("carrier says", ignoreCase = true)) }.take(20)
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
private const val ANYONES_PLACE = "Vigil cannot trust this address. It is not a full site address, or it is a place where anyone can put a page. Enter the full address of your own site."
