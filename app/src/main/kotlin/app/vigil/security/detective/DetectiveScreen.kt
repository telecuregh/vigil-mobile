@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)
package app.vigil.security.detective

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.navigation.NavHostController
import app.vigil.security.core.*
import app.vigil.security.gateway.UserAiPolicy
import app.vigil.security.i18n.Text
import app.vigil.security.i18n.Icon
import app.vigil.security.i18n.raw
import app.vigil.security.incident.IncidentCorrelationEngine
import app.vigil.security.lookat.*
import app.vigil.security.ml.ScamAnalyzer
import app.vigil.security.payment.*
import app.vigil.security.ui.*
import kotlinx.coroutines.*
import java.io.File
import java.text.DateFormat
import java.util.Date

private fun whenSeen(at: Long) = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(at))
private enum class Tab(val label: String) { CHECK("Check this"), HISTORY("What changed?"), RECOVER("I already acted") }
private data class Assessment(val severity: Severity, val evidence: List<String>, val sites: List<String>, val partial: Boolean)
private fun assess(ctx: Context, input: String): Assessment {
    val v = ScamAnalyzer.analyze(ctx,input)
    val findings = (v.evidence.ifEmpty { if (v.severity >= Severity.MEDIUM) listOf(v.summary) else emptyList() } + PaymentReview.tactics(input) + Detective.advice(input) +
        Detective.progression(input)).distinct()
    return Assessment(v.severity, findings, v.urls.map { it.displayHost }.distinct(), v.unread)
}

@Composable
internal fun DetectiveScreen(nav: NavHostController, pending: MutableState<Intent?>) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var tab by remember { mutableStateOf(Tab.CHECK) }
    val list = rememberLazyListState()
    val events by EventLog.events.collectAsState()
    val report by UpdateReview.report.collectAsState()
    val stories by IncidentCorrelationEngine.stories.collectAsState()
    val payments by PaymentGuard.cases.collectAsState()
    val payees by PaymentGuard.payees.collectAsState()
    var time by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(Unit) { while (true) { delay(60_000); time = System.currentTimeMillis() } }
    val current = remember(events, report, payments, time) {
        Detective.recent(UpdateReview.current(events, report), System.currentTimeMillis(), payments)
    }
    var anchor by remember { mutableStateOf<Long?>(null) }
    val case = remember(anchor, current, stories, payments, time) {
        anchor?.let { Detective.investigate(it, current, stories, payments, System.currentTimeMillis()) }
    }
    var selected by remember(anchor) { mutableStateOf(emptySet<Long>()) }
    var open by remember { mutableStateOf<Long?>(null) }
    current.firstOrNull { it.id == open }?.let { EventDetailDialog(it) { open = null } }
    var body by remember { mutableStateOf("") }
    var other by remember { mutableStateOf("") }
    var mode by remember { mutableStateOf("Message") }
    var picture by remember { mutableStateOf<LookReport?>(null) }
    var imageUri by remember { mutableStateOf<Uri?>(null) }
    var problem by remember { mutableStateOf("") }
    var assessment by remember(body) { mutableStateOf<Assessment?>(null) }
    var checkError by remember(body) { mutableStateOf(false) }
    var payeeId by remember { mutableStateOf<String?>(null) }
    var compared by remember(body, payeeId) { mutableStateOf<String?>(null) }
    var saving by remember { mutableStateOf(false) }
    fun clearInput() {
        body = ""; other = ""; picture = null; imageUri = null; problem = ""; payeeId = null; mode = "Message"
    }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri != null) { clearInput(); imageUri = uri }
    }
    LaunchedEffect(pending.value) {
        val i = pending.value ?: return@LaunchedEffect
        if (i.action != Intent.ACTION_SEND && i.action != Intent.ACTION_PROCESS_TEXT) return@LaunchedEffect
        if (i.action == Intent.ACTION_SEND && i.type?.startsWith("image/") != true &&
            (i.type != "text/plain" || i.hasExtra(Intent.EXTRA_STREAM) || i.hasExtra(Intent.EXTRA_SUBJECT))) return@LaunchedEffect
        clearInput()
        tab = Tab.CHECK
        runCatching {
            if (i.type?.startsWith("image/") == true) {
                @Suppress("DEPRECATION")
                val uri = i.getParcelableExtra<Uri>(Intent.EXTRA_STREAM) ?: error("Missing image")
                require(uri.scheme == "content" && i.flags and Intent.FLAG_GRANT_READ_URI_PERMISSION != 0)
                require(uri.authority?.startsWith(ctx.packageName) == false &&
                    ctx.checkUriPermission(uri, android.os.Process.myPid(), android.os.Process.myUid(),
                        Intent.FLAG_GRANT_READ_URI_PERMISSION) == android.content.pm.PackageManager.PERMISSION_GRANTED)
                imageUri = uri
            } else {
                val value = i.getCharSequenceExtra(if (i.action == Intent.ACTION_PROCESS_TEXT) Intent.EXTRA_PROCESS_TEXT else Intent.EXTRA_TEXT)
                require(value != null && value.length in 1..6000)
                body = value.toString()
            }
        }.onFailure { problem = "Could not read the shared item. Select a screenshot or paste up to 6,000 characters." }
        pending.value = null
        scope.launch { list.scrollToItem(0) }
    }
    LaunchedEffect(imageUri) {
        val uri = imageUri ?: return@LaunchedEffect
        val result = withContext(Dispatchers.IO) {
            runCatching {
                require(uri.scheme == "content" && ctx.contentResolver.getType(uri)?.startsWith("image/") == true)
                LookCheck.run(ctx, LookReader.read(ctx, uri), false)
            }.getOrNull()
        }
        imageUri = null
        picture = result
        if (result == null) problem = "Unable to read that image. Try a clearer screenshot."
        else if (result.text.length > 6000) problem = "Long image. Paste one section at a time for a text review."
        else body = result.text
    }
    LaunchedEffect(body) {
        val input = body
        if (input.isBlank() || input.length > 6000) return@LaunchedEffect
        delay(450)
        assessment = withContext(Dispatchers.Default) { runCatching { assess(ctx, input) }.getOrNull() }
        checkError = assessment == null
    }
    var modelNote by remember(body) { mutableStateOf<String?>(null) }
    LaunchedEffect(body, assessment) {
        val input = body
        if (assessment == null || picture != null || !app.vigil.security.ml.ScamJudge.worthAsking(input)) return@LaunchedEffect
        delay(600)
        modelNote = withContext(Dispatchers.IO) {
            runCatching { app.vigil.security.ai.AiScamCheck.look(ctx,input,"message") }.getOrNull()
                ?.takeIf { it.outcome != app.vigil.security.ml.ScamJudge.Outcome.NONE }?.evidence
        }
    }
    LaunchedEffect(tab, anchor) { list.scrollToItem(0) }
    val payee = payees.firstOrNull { it.id == payeeId }
    LazyColumn(Modifier.fillMaxSize(), state = list, contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton({ nav.popBackStack() }) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") }
                Text("ShieldLark Detective", Modifier.weight(1f).asHeading(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Tab.entries.forEach { t -> FilterChip(tab == t, { tab = t }, { Text(t.label) }) }
            }
        }
        when (tab) {
            Tab.CHECK -> {
                item {
                    SectionCard("Check a request") {
                        Text("Paste a request or choose a screenshot. For a conversation, put each message on its own line. Leave out passwords and private codes.", style = MaterialTheme.typography.bodyMedium)
                        OutlinedTextField(body, { body = it; problem = ""; picture = null }, Modifier.fillMaxWidth(), enabled = imageUri == null && !saving,
                            label = { Text("Text or link") }, minLines = 3, maxLines = 7)
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton({ pick.launch("image/*") }, enabled = imageUri == null && !saving) { Text("Screenshot") }
                            TextButton({ clearInput() }, enabled = !saving) { Text("Clear") }
                        }
                        if (problem.isNotEmpty()) Text(problem, color = MaterialTheme.colorScheme.error)
                        if (imageUri != null) Text("Reading image…")
                        else if (body.length > 6000) Text("Use up to 6,000 characters.")
                        else if (checkError) Text("The text check failed. Verify the request independently.")
                        else if (body.isNotBlank() && assessment == null) Text("Checking on this phone…")
                    }
                }
                picture?.let { image -> item {
                    SectionCard("Image and QR check") {
                        Text(image.headline, fontWeight = FontWeight.SemiBold)
                        image.findings.forEach { Bullet(it.why) }
                        image.todo.forEach { Bullet(it) }
                        image.notChecked.forEach { Text("Unchecked · $it") }
                    }
                } }
                assessment?.let { result -> item {
                    SectionCard("ShieldLark AI findings") {
                        if (result.severity >= Severity.MEDIUM) SeverityChip(result.severity)
                        Text(if (result.severity >= Severity.MEDIUM || modelNote != null)
                            "Pause before responding. Verify through a separate trusted channel."
                        else "Verify the sender independently before acting.", fontWeight = FontWeight.SemiBold)
                        modelNote?.let { Bullet(it) }
                        if (result.evidence.isEmpty() && modelNote == null) Text("No specific tactic identified. The sender and request remain unverified.")
                        result.evidence.forEach { Bullet(it) }
                        result.sites.forEach { Text(raw("Website · $it")) }
                        if (result.partial) Text("Only part of the text was analyzed.")
                        Text("Do not use contact details from this request to verify it.", style = MaterialTheme.typography.bodySmall)
                    }
                } }
                item {
                    SectionCard("Verify independently") {
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            listOf("Message","Payee","Wallet","AI request").forEach { name -> FilterChip(mode == name, { mode = name }, { Text(name) }) }
                        }
                        when (mode) {
                            "Payee" -> {
                                Text("Choose the expected recipient yourself. Saving a check can create a masked callback case on this device.")
                                payees.forEach { p -> FilterChip(payeeId == p.id, { payeeId = p.id }, { Text(raw(p.name)) }, enabled = !saving) }
                                if (payee != null) {
                                    PaymentReview.changes(payments,payee.id,time).forEach { Bullet(it) }
                                    val confirmed = payee.destinations.filter { it.verifiedAt in 1..time }
                                    if (confirmed.isEmpty()) Text("No callback-confirmed destinations on file.")
                                    confirmed.forEach { Text("Confirmed · ••" + it.last4.takeLast(4) + " · " + whenSeen(it.verifiedAt)) }
                                    TrustedContacts(payee, time)
                                    Button({
                                        val input = body
                                        val id = payee.id
                                        saving = true
                                        scope.launch {
                                            val result = withContext(Dispatchers.Default) { runCatching { PaymentGuard.checkAccount(id,input,"Invoice").explanation }.getOrNull() }
                                            if (input == body && id == payeeId) compared = when {
                                                PaymentGuard.storageError -> "Unable to save reliably. Verify independently."
                                                else -> result ?: "Comparison unavailable."
                                            }
                                            saving = false
                                        }
                                    }, enabled = !saving && body.length in 6..6000 && !PaymentGuard.storageError) { Text("Compare and save check") }
                                    compared?.let { Text(it) }
                                }
                                OutlinedButton({ nav.go("payment") }) { Text("Trusted payees and callbacks") }
                            }
                            "Wallet" -> {
                                Text("Paste a separate record from your own wallet. Use the same account perspective for both. Matching text cannot prove settlement.")
                                OutlinedTextField(other, { other = it }, Modifier.fillMaxWidth(), label = { Text("Wallet record") }, maxLines = 4)
                                if (body.isNotBlank() && body.length <= 6000 && other.isNotBlank() && other.length <= 6000)
                                    Detective.compareWallet(body,other).forEach { Bullet(it) }
                                if (other.length > 6000) Text("Use up to 6,000 characters for the wallet record.")
                                Text("Supported amounts start with GHS, KES, NGN, USD, EUR or GBP.", style = MaterialTheme.typography.bodySmall)
                            }
                            "AI request" -> {
                                if (body.isNotBlank() && body.length <= 6000) {
                                    val advice = remember(body) { UserAiPolicy.review(body, emptyList()) }
                                    advice.forEach { Bullet(it) }
                                    Text("Preview with common contact details, links and numbers removed. Names and secrets can remain.")
                                    Text(raw(remember(body) { Detective.redact(body) }))
                                }
                                OutlinedButton({ nav.go("ai_gateway") }) { Text("Review AI access") }
                            }
                            else -> {
                                Text("For a bank or employer, use a number saved independently or visit its official app. ShieldLark cannot confirm a person’s identity.")
                                OutlinedButton({ nav.go("payment") }) { Text("Find a saved callback number") }
                            }
                        }
                    }
                }
                item {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TextButton({ nav.go("look") }) { Text("Camera and QR") }
                        TextButton({ nav.go("filescan") }) { Text("Scan a document") }
                        TextButton({ nav.go("email") }) { Text("Check email headers") }
                    }
                }
            }
            Tab.HISTORY -> {
                if (case == null) {
                    item {
                        Text("Choose a warning from the last 30 days.", style = MaterialTheme.typography.titleMedium)
                        if (current.isEmpty()) Text("No eligible warnings are saved. Check which protections have access.")
                        TextButton({ nav.go("protect") }) { Text("Review protections") }
                    }
                    items(current) { e ->
                        SectionCard {
                            Text(raw(e.title), fontWeight = FontWeight.SemiBold)
                            Text(whenSeen(e.ts))
                            OutlinedButton({ anchor = e.id }) { Text("Investigate") }
                        }
                    }
                } else {
                    item {
                        TextButton({ anchor = null }) { Text("Choose another warning") }
                        SectionCard("Recorded connections") {
                            Text(case.reason)
                            Text(case.unknown, style = MaterialTheme.typography.bodySmall)
                            Text("Select the observations you want in a report.")
                        }
                    }
                    items(case.entries) { entry ->
                        val e = entry.event
                        SectionCard {
                            Text(whenSeen(e.ts), style = MaterialTheme.typography.labelMedium)
                            Text(raw(e.title), fontWeight = FontWeight.Bold)
                            entry.signals.distinctBy { it.type }.forEach { Bullet(it.line.ifBlank { it.type.name.replace('_',' ').lowercase() }) }
                            entry.payment?.let { c ->
                                payees.firstOrNull { it.id == c.payeeId }?.let { p ->
                                    Detective.compare(p,c,time).forEach { Bullet(it) }
                                    TrustedContacts(p,time,c.openedAt)
                                }
                                TextButton({ nav.go("payment") }) { Text("Review callback receipts") }
                            }
                            TextButton({ open = e.id }) { Text("View original finding") }
                            FilterChip(e.id in selected, { selected = if (e.id in selected) selected - e.id else selected + e.id }, { Text("Include in report") })
                        }
                    }
                    item {
                        SectionCard("Device warnings since this event") {
                            Text("Timing alone cannot establish a connection. Showing up to 25 logged warnings.")
                            if (case.changes.isEmpty()) Text("No matching device warnings recorded. Earlier history may be unavailable.")
                            case.changes.forEach { Bullet(whenSeen(it.at) + " · " + it.label) }
                            OutlinedButton({ nav.go("log") }) { Text("Full activity log") }
                        }
                        Button({ tab = Tab.RECOVER },Modifier.fillMaxWidth()) { Text("Recovery and report") }
                    }
                }
            }
            Tab.RECOVER -> item { RecoveryPanel(case,selected) { tab = Tab.HISTORY } }
        }
    }
}

@Composable
private fun TrustedContacts(p: TrustedPayee, now: Long, before: Long = now) {
    val ctx = LocalContext.current
    var error by remember(p.id) { mutableStateOf(false) }
    fun eligibleFor(contact: TrustedPayee, at: Long) = contact.callbackPhones(at).filter { (contact.phoneAddedAt[it] ?: contact.createdAt) in 1 until before && it.matches(Regex("""\+?[0-9]{6,15}""")) }
    val eligible = eligibleFor(p,now)
    if (eligible.isEmpty()) Text("No eligible saved number. Use a separate trusted source.")
    eligible.forEach { number ->
        OutlinedButton({
            val latest = PaymentGuard.payee(p.id)
            error = latest == null || number !in eligibleFor(latest,System.currentTimeMillis()) ||
                runCatching { ctx.startActivity(Intent(Intent.ACTION_DIAL, Uri.fromParts("tel",number,null))) }.isFailure
        }) { Text(raw("Open dialer · saved number $number")) }
    }
    if (error) Text("The saved contact changed or the dialer is unavailable.")
}

private object Checklist {
    @Synchronized fun update(file: File, change: ((Set<String>) -> Set<String>)? = null): Set<String> {
        val store = PrivateRecords(file)
        val prior = store.read { text -> text.lines().filter(String::isNotBlank).toSet() }.orEmpty()
        val next = change?.invoke(prior) ?: return prior
        store.write(next.joinToString("\n"))
        return next
    }
}

@Composable
private fun RecoveryPanel(case: Detective.Case?, selected: Set<Long>, history: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var plan by remember { mutableStateOf(Recovery.PAID) }
    var done by remember { mutableStateOf(emptySet<String>()) }
    var busy by remember { mutableStateOf(true) }
    var failed by remember { mutableStateOf(false) }
    fun update(change: ((Set<String>) -> Set<String>)? = null) {
        busy = true
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching { Checklist.update(File(ctx.filesDir,"detective.v1"),change) }
            }
            failed = result.isFailure
            result.getOrNull()?.let { done = it }
            busy = false
        }
    }
    LaunchedEffect(Unit) { update() }
    val prefix = plan.name + "_"
    val included = case?.entries.orEmpty().count { it.event.id in selected }
    var includeSteps by remember(plan, case, done) { mutableStateOf(false) }
    val steps = plan.steps.filterIndexed { i,_ -> includeSteps && prefix+i in done }
    var preview by remember(case, selected, plan, steps) { mutableStateOf<String?>(null) }
    var snapshot by remember { mutableStateOf<String?>(null) }
    var message by remember { mutableStateOf("") }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri ->
        val copy = snapshot
        snapshot = null
        if (uri == null || copy == null || uri.scheme != "content") message = "No report saved."
        else scope.launch {
            val ok = withContext(Dispatchers.IO) {
                runCatching {
                    requireNotNull(ctx.contentResolver.openOutputStream(uri,"wt")).bufferedWriter(Charsets.UTF_8).use { it.write(copy) }
                }.isSuccess
            }
            message = if (ok) "Report saved." else "Could not save the report."
        }
    }
    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        SectionCard("Start recovery") {
            Text("Each checklist is saved on this phone across incidents. Clear it before starting a new one.")
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Recovery.entries.forEach { p -> FilterChip(plan == p, { plan = p }, { Text(p.label) }) }
            }
            plan.steps.forEachIndexed { i, step ->
                val code = prefix+i
                Row(Modifier.fillMaxWidth().toggleRow(code in done, !busy, androidx.compose.ui.semantics.Role.Checkbox) { checked ->
                    update { if (checked) it + code else it - code }
                }, verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(code in done, onCheckedChange = null, enabled = !busy)
                    Text(step,Modifier.weight(1f))
                }
            }
            if (failed) Text("Could not access saved progress. Retry before relying on this list.")
            TextButton({ update { codes -> codes.filterNot { it.startsWith(prefix) }.toSet() } }, enabled = !busy) { Text("Clear this checklist") }
        }
        SectionCard("Prepare a report") {
            Text("Selected observations · " + included)
            TextButton(history) { Text("Choose observations") }
            if (done.any { it.startsWith(prefix) }) {
                FilterChip(includeSteps, { includeSteps = !includeSteps }, { Text("Include completed steps from this checklist") })
            }
            if (preview == null) {
                Button({ preview = Detective.draft(case,selected,steps); message = "" }) { Text("Preview report") }
            } else {
                Text("Review before saving. Leave out private codes. Edits are lost when you leave this screen or change selections.")
                OutlinedTextField(preview.orEmpty(), { preview = it }, Modifier.fillMaxWidth(), minLines = 6, maxLines = 14, label = { Text("Report draft") })
                Text("The saved text file is outside ShieldLark’s protection. Choose a private location.")
                Button({
                    snapshot = preview
                    message = ""
                    runCatching { save.launch("ShieldLark-report.txt") }.onFailure { snapshot = null; message = "No file picker available." }
                }, enabled = snapshot == null && !preview.isNullOrBlank()) { Text("Save reviewed report") }
            }
            if (message.isNotEmpty()) Text(message)
        }
    }
}
